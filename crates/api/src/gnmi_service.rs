//! `OpenConfig` gNMI surface: read-only telemetry plus a transaction-backed Set subset.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustbgpd_fsm::SessionState;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Notify, broadcast, mpsc};
use tokio_stream::Stream;
#[cfg(test)]
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::actor_read::peer_manager_operator_read;
use crate::audit::{gnmi_set_summary, set_request_summary};
use crate::authz::{AuthTier, ResolvedPrincipal};
use crate::config_service::stream::IDLE_TIMEOUT;
use crate::gnmi;
use crate::gnmi_ext;
use crate::health_probe::DaemonGate;
use crate::peer_types::{
    EnqueuedOperatorQuery, PeerInfo, PeerKey, PeerManagerCommand, PeerManagerOperatorQuery,
    SessionEvent, SessionLifecycleEventType,
};
use crate::runtime_config_settlement::OwnedRuntimeConfigRequestContext;
use crate::server::{
    GnmiSetCommitAction, GnmiSetFn, GnmiSetOperation, GnmiSetTransaction, read_only_rejection,
};

const GNMI_VERSION: &str = "0.10.0";
const DEFAULT_NETWORK_INSTANCE: &str = "DEFAULT";
const DEFAULT_PROTOCOL_NAME: &str = "BGP";
const MAX_SUBSCRIPTIONS: usize = 16;
const SUBSCRIBE_CHANNEL_DEPTH: usize = 16;
/// Encoded-byte ceiling on queued `Subscribe` responses per stream (~1 MiB
/// protobuf wire size, roughly 10 MiB of in-memory update structs). A render
/// is admitted while queued bytes are below this threshold and the 16-slot
/// channel has space, so queued output is bounded to just under 1 MiB plus one
/// full render; further `SAMPLE`, `POLL`, and `ON_CHANGE` heartbeat renders
/// pause before rendering until the client drains below budget and frees a
/// channel slot.
const SUBSCRIBE_STREAM_MAX_QUEUED_BYTES: usize = 1024 * 1024;
const MIN_PERIODIC_INTERVAL: Duration = Duration::from_secs(1);
/// Upper bound on a client-requested `STREAM` sample or heartbeat interval.
/// Rejects absurd values (a client could otherwise request an interval of
/// centuries) so a subscription always refreshes within a sane bound.
const MAX_PERIODIC_INTERVAL: Duration = Duration::from_hours(1);
/// Application-level ceiling on concurrent `Subscribe` streams. `MAX_SUBSCRIPTIONS`
/// bounds the paths within a single request; this bounds how many open streams the
/// target will service at once so a flood of collectors cannot exhaust resources.
const MAX_CONCURRENT_SUBSCRIPTIONS: usize = 64;
/// Paths one `Get` may carry, matching Subscribe's [`MAX_SUBSCRIPTIONS`].
/// Each all-neighbors path renders every neighbor, so the path count
/// multiplies the response.
const MAX_GET_PATHS: usize = MAX_SUBSCRIPTIONS;
/// Leaf updates one `Get`, or one `Subscribe` snapshot or tick, may render. A
/// full-state all-neighbors path costs ten updates per neighbor, so this
/// serves a whole roster of 6,553 neighbors; a larger render is refused before
/// it starts.
const MAX_RENDER_UPDATES: usize = 65_536;
/// Renders running at once, shared by `Get` and `Subscribe`. Further renders
/// wait for a slot before taking a peer snapshot. This bounds the memory held
/// by concurrent renders to this many [`MAX_RENDER_UPDATES`] responses, except
/// for a `SAMPLE` stream with `suppress_redundant` or `heartbeat_interval`:
/// it filters a copy of the shared render per due path, so one render can
/// transiently hold up to [`MAX_SUBSCRIPTIONS`] times that.
const RENDER_SLOTS: usize = 4;
/// A `Subscribe` render whose work (see
/// [`GnmiService::render_subscription_queries`]) is at most this many entries
/// runs inline on its stream task; a larger one moves to the blocking pool,
/// where the handoff costs less than the work.
const INLINE_SUBSCRIBE_RENDER_UPDATES: usize = 1_024;

/// Preserve a periodic path's monotonic phase while skipping every deadline
/// that passed during delayed work. The remainder avoids an unbounded catch-up
/// loop even after a long stall.
fn rearm_periodic_deadline(
    deadline: tokio::time::Instant,
    interval: Duration,
    completed: tokio::time::Instant,
) -> tokio::time::Instant {
    let elapsed = completed.saturating_duration_since(deadline);
    let interval_nanos = interval.as_nanos();
    let until_next = interval_nanos - elapsed.as_nanos() % interval_nanos;
    completed
        + Duration::new(
            u64::try_from(until_next / 1_000_000_000).expect("periodic interval fits u64 seconds"),
            (until_next % 1_000_000_000) as u32,
        )
}

fn rearm_controlled_sample_deadlines(
    sample_deadlines: &mut [tokio::time::Instant],
    heartbeat_deadlines: &mut [Option<tokio::time::Instant>],
    sample_intervals: &[Duration],
    controls: &[StreamControl; MAX_SUBSCRIPTIONS],
    completed: tokio::time::Instant,
) {
    for index in 0..sample_deadlines.len() {
        if sample_deadlines[index] <= completed {
            sample_deadlines[index] = rearm_periodic_deadline(
                sample_deadlines[index],
                sample_intervals[index],
                completed,
            );
        }
        if let Some(deadline) = heartbeat_deadlines[index]
            && deadline <= completed
        {
            heartbeat_deadlines[index] = Some(rearm_periodic_deadline(
                deadline,
                controls[index]
                    .heartbeat_interval
                    .expect("heartbeat deadline has interval"),
                completed,
            ));
        }
    }
}

fn rearm_heartbeat_deadlines(
    deadlines: &mut [Option<tokio::time::Instant>],
    controls: &[StreamControl; MAX_SUBSCRIPTIONS],
    completed: tokio::time::Instant,
) {
    for (index, deadline) in deadlines.iter_mut().enumerate() {
        if let Some(expired) = *deadline
            && expired <= completed
        {
            *deadline = Some(rearm_periodic_deadline(
                expired,
                controls[index]
                    .heartbeat_interval
                    .expect("heartbeat deadline has interval"),
                completed,
            ));
        }
    }
}

fn initial_heartbeat_deadlines(
    plan: &SubscriptionPlan,
) -> [Option<tokio::time::Instant>; MAX_SUBSCRIPTIONS] {
    let now = tokio::time::Instant::now();
    let mut deadlines = [None; MAX_SUBSCRIPTIONS];
    if let Some(controls) = plan.stream_controls.as_deref() {
        for (deadline, control) in deadlines.iter_mut().zip(controls).take(plan.paths.len()) {
            *deadline = control.heartbeat_interval.map(|interval| now + interval);
        }
    }
    deadlines
}

fn next_heartbeat_deadline(
    snapshot_pending: bool,
    deadlines: &[Option<tokio::time::Instant>],
) -> Option<tokio::time::Instant> {
    (!snapshot_pending)
        .then(|| deadlines.iter().flatten().copied().min())
        .flatten()
}

type PeerSnapshotFuture = Pin<Box<dyn Future<Output = Result<Vec<PeerInfo>, Status>> + Send>>;
type PeerSnapshotFn = Arc<dyn Fn() -> PeerSnapshotFuture + Send + Sync>;
type SessionEventsFuture =
    Pin<Box<dyn Future<Output = Result<broadcast::Receiver<Arc<SessionEvent>>, Status>> + Send>>;
type SessionEventsFn = Arc<dyn Fn() -> SessionEventsFuture + Send + Sync>;

/// Periodic renders omit these leaves without invalidating collector state.
/// A strict read passes no set and fails at the first unknown leaf instead.
type UnknownPaths = std::collections::HashSet<CanonicalPath>;

struct RenderedSnapshot {
    responses: Vec<gnmi::SubscribeResponse>,
    unknown: UnknownPaths,
}

/// A heartbeat render running in its own task. Dropping it aborts the task,
/// so a stream that ends (client gone, lag, failed send) leaves no render-slot
/// waiter or render behind for a collector that is no longer there.
struct HeartbeatSnapshotTask(tokio::task::JoinHandle<Result<RenderedSnapshot, Status>>);

impl Drop for HeartbeatSnapshotTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn due_heartbeat_indices(
    deadlines: &[Option<tokio::time::Instant>; MAX_SUBSCRIPTIONS],
) -> Vec<usize> {
    let now = tokio::time::Instant::now();
    deadlines
        .iter()
        .enumerate()
        .filter_map(|(index, deadline)| {
            deadline
                .is_some_and(|deadline| deadline <= now)
                .then_some(index)
        })
        .collect()
}

/// Render a heartbeat in its own task. The stream loop may block on a slow
/// client's send while the render is in flight; the task still finishes and
/// frees its shared render slot instead of holding it until the loop polls.
/// The returned guard aborts the task when the stream drops it.
fn spawn_heartbeat_snapshot(
    service: &GnmiService,
    plan: &SubscriptionPlan,
    due: Vec<usize>,
) -> HeartbeatSnapshotTask {
    let service = service.clone();
    let plan = plan.clone();
    HeartbeatSnapshotTask(tokio::spawn(async move {
        service
            .render_tracked_subscription_snapshot(&plan, Some(&due), false, None)
            .await
    }))
}

/// gNMI target for the supported `OpenConfig` telemetry and Set subset.
#[derive(Clone)]
pub struct GnmiService {
    asn: u32,
    router_id: String,
    /// Listener ceiling. `Set` is guarded explicitly like every other
    /// mutating service, in addition to the authz tier cap on `gnmi.gNMI/Set`.
    max_tier: AuthTier,
    peer_snapshot: PeerSnapshotFn,
    initial_roster_gate: Option<DaemonGate>,
    /// Bounds concurrent `Subscribe` streams; a permit is held for the lifetime
    /// of each open stream.
    subscribe_slots: Arc<tokio::sync::Semaphore>,
    /// Per-listener shutdown watch. POLL/STREAM subscriptions end with
    /// `UNAVAILABLE` and release their permits when the listener stops.
    shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    /// Bounds concurrent `Get` and `Subscribe` renders (see [`RENDER_SLOTS`]).
    render_slots: Arc<tokio::sync::Semaphore>,
    /// Subscribes to the peer manager's live session-event broadcast for
    /// `Subscribe ON_CHANGE`.
    session_events: SessionEventsFn,
    /// Optional daemon-owned transaction bridge for gNMI Set. When unset, Set
    /// remains fail-closed with `UNIMPLEMENTED`; production wires this to the
    /// OpenConfig-to-candidate-TOML bridge.
    set_handler: Option<GnmiSetFn>,
}

struct StreamByteBudget {
    queued_bytes: AtomicUsize,
    queued_items: Arc<AtomicUsize>,
    max_bytes: usize,
    notify: Notify,
    #[cfg(test)]
    enqueued: Notify,
}

impl StreamByteBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            queued_bytes: AtomicUsize::new(0),
            queued_items: Arc::new(AtomicUsize::new(0)),
            max_bytes,
            notify: Notify::new(),
            #[cfg(test)]
            enqueued: Notify::new(),
        }
    }

    fn charge(&self, bytes: usize) {
        self.queued_bytes.fetch_add(bytes, Ordering::AcqRel);
        #[cfg(test)]
        self.enqueued.notify_waiters();
    }

    fn release(&self, bytes: usize) {
        let mut current = self.queued_bytes.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(bytes);
            match self.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    debug_assert!(
                        current >= bytes,
                        "Subscribe stream byte budget underflowed releasing {bytes} bytes from {current}"
                    );
                    break;
                }
                Err(observed) => current = observed,
            }
        }
        self.notify.notify_waiters();
    }

    fn has_room(&self) -> bool {
        self.queued_bytes.load(Ordering::Acquire) < self.max_bytes
    }

    #[cfg(test)]
    fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }
}

struct BudgetGuard {
    bytes: usize,
    budget: Arc<StreamByteBudget>,
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

struct QueuedItemGuard {
    queued_items: Arc<AtomicUsize>,
}

impl Drop for QueuedItemGuard {
    fn drop(&mut self) {
        self.queued_items.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct BudgetedSubscribeItem {
    item: Result<gnmi::SubscribeResponse, Status>,
    _guard: BudgetGuard,
    _queued: QueuedItemGuard,
}

#[derive(Clone)]
pub(crate) struct SubscribeSender {
    tx: mpsc::Sender<BudgetedSubscribeItem>,
    budget: Arc<StreamByteBudget>,
}

impl SubscribeSender {
    pub(crate) async fn send(
        &self,
        item: Result<gnmi::SubscribeResponse, Status>,
    ) -> Result<(), ()> {
        let bytes = item.as_ref().map_or(0, prost::Message::encoded_len);
        self.budget.charge(bytes);
        let guard = BudgetGuard {
            bytes,
            budget: Arc::clone(&self.budget),
        };
        let permit = self.tx.reserve().await.map_err(|_| ())?;
        let queued_items = Arc::clone(&self.budget.queued_items);
        queued_items.fetch_add(1, Ordering::AcqRel);
        let budgeted = BudgetedSubscribeItem {
            item,
            _guard: guard,
            _queued: QueuedItemGuard { queued_items },
        };
        permit.send(budgeted);
        Ok(())
    }

    fn has_budget(&self) -> bool {
        self.budget.has_room() && self.tx.capacity() > 0
    }

    async fn wait_for_budget(&self) -> bool {
        loop {
            if self.tx.is_closed() {
                return false;
            }
            if self.budget.has_room() {
                return self.tx.reserve().await.is_ok();
            }
            let notified = self.budget.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.budget.has_room() {
                return self.tx.reserve().await.is_ok();
            }
            tokio::select! {
                () = self.tx.closed() => return false,
                () = notified => {}
            }
        }
    }

    async fn wait_until_budget_ready(&self) {
        let notified = self.budget.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.has_budget() || self.tx.is_closed() {
            return;
        }
        tokio::select! {
            () = self.tx.closed() => {}
            () = notified => {}
        }
    }

    async fn closed(&self) {
        self.tx.closed().await;
    }

    pub(crate) fn downgrade(&self) -> SubscribeQueueProbe {
        SubscribeQueueProbe {
            queued_items: Arc::clone(&self.budget.queued_items),
        }
    }
}

/// Non-owning probe for a bounded Subscribe response queue. Holding it does not
/// keep the producer task alive; the shared item counter is decremented when
/// each queued item is consumed or dropped, including while the producer has
/// already exited.
#[derive(Clone)]
pub(crate) struct SubscribeQueueProbe {
    queued_items: Arc<AtomicUsize>,
}

impl SubscribeQueueProbe {
    pub(crate) fn queued_items(&self) -> usize {
        self.queued_items.load(Ordering::Acquire)
    }
}

pub(crate) struct SubscribeReceiver {
    rx: mpsc::Receiver<BudgetedSubscribeItem>,
    #[cfg(test)]
    budget: Arc<StreamByteBudget>,
}

impl SubscribeReceiver {
    #[cfg(test)]
    pub(crate) async fn recv(&mut self) -> Option<Result<gnmi::SubscribeResponse, Status>> {
        self.rx
            .recv()
            .await
            .map(|BudgetedSubscribeItem { item, .. }| item)
    }

    #[cfg(test)]
    pub(crate) fn try_recv(
        &mut self,
    ) -> Result<Result<gnmi::SubscribeResponse, Status>, mpsc::error::TryRecvError> {
        self.rx
            .try_recv()
            .map(|BudgetedSubscribeItem { item, .. }| item)
    }

    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.budget.queued_bytes()
    }

    #[cfg(test)]
    pub(crate) async fn wait_until_non_empty(&self) {
        loop {
            let notified = self.budget.enqueued.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.budget.queued_bytes() > 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Stream for SubscribeReceiver {
    type Item = Result<gnmi::SubscribeResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx
            .poll_recv(cx)
            .map(|opt| opt.map(|BudgetedSubscribeItem { item, .. }| item))
    }
}

fn shutdown_status() -> Status {
    Status::unavailable("gRPC server shutting down")
}

/// A Subscribe response stream that ends with `UNAVAILABLE` as soon as its
/// listener shuts down, even if no producer item is ready or the client is
/// not reading.
struct ShutdownSubscribeStream {
    inner: SubscribeReceiver,
    shutdown: Pin<Box<dyn Future<Output = ()> + Send>>,
    signal: Option<tokio::sync::watch::Receiver<bool>>,
    terminated: bool,
}

impl ShutdownSubscribeStream {
    fn new(inner: SubscribeReceiver, shutdown: Option<tokio::sync::watch::Receiver<bool>>) -> Self {
        Self {
            inner,
            signal: shutdown.clone(),
            shutdown: match shutdown {
                Some(rx) => Box::pin(crate::server::await_shutdown(rx)),
                None => Box::pin(std::future::pending()),
            },
            terminated: false,
        }
    }

    /// Whether the condition `await_shutdown` waits for holds now. Its future
    /// can still be pending then: `watch` sets the value first and wakes its
    /// waiters one group at a time, and a spent task budget also delays it.
    fn is_shutting_down(&self) -> bool {
        self.signal
            .as_ref()
            .is_some_and(|rx| *rx.borrow() || rx.has_changed().is_err())
    }
}

impl Stream for ShutdownSubscribeStream {
    type Item = Result<gnmi::SubscribeResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.terminated {
            return Poll::Ready(None);
        }
        if self.shutdown.as_mut().poll(cx).is_ready() {
            self.terminated = true;
            return Poll::Ready(Some(Err(shutdown_status())));
        }
        let item = ready!(Pin::new(&mut self.inner).poll_next(cx));
        // The producer drops its sender on the same signal, possibly before
        // `shutdown` is woken. Check the signal before reporting a clean end.
        if item.is_none() && self.is_shutting_down() {
            self.terminated = true;
            return Poll::Ready(Some(Err(shutdown_status())));
        }
        Poll::Ready(item)
    }
}

/// A completed ONCE snapshot keeps its stream permit until the response
/// iterator is drained, then releases it even if the handle is still held.
struct OnceSubscribeStream {
    responses: std::vec::IntoIter<Result<gnmi::SubscribeResponse, Status>>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Stream for OnceSubscribeStream {
    type Item = Result<gnmi::SubscribeResponse, Status>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(response) = this.responses.next() {
            Poll::Ready(Some(response))
        } else {
            let _ = this.permit.take();
            Poll::Ready(None)
        }
    }
}

pub(crate) fn subscribe_channel(depth: usize) -> (SubscribeSender, SubscribeReceiver) {
    let budget = Arc::new(StreamByteBudget::new(SUBSCRIBE_STREAM_MAX_QUEUED_BYTES));
    let (tx, rx) = mpsc::channel(depth);
    (
        SubscribeSender {
            tx,
            budget: Arc::clone(&budget),
        },
        SubscribeReceiver {
            rx,
            #[cfg(test)]
            budget,
        },
    )
}

type SubscribeStream =
    Pin<Box<dyn Stream<Item = Result<gnmi::SubscribeResponse, Status>> + Send + 'static>>;

async fn forward_responses(
    responses: Result<Vec<gnmi::SubscribeResponse>, Status>,
    tx: &SubscribeSender,
) -> bool {
    let responses = match responses {
        Ok(responses) => responses,
        Err(err) => {
            let _ = tx.send(Err(err)).await;
            return false;
        }
    };
    for response in responses {
        if tx.send(Ok(response)).await.is_err() {
            return false;
        }
    }
    true
}

impl GnmiService {
    /// Create a gNMI service backed by the daemon's peer manager.
    #[must_use]
    pub fn new(
        asn: u32,
        router_id: String,
        max_tier: AuthTier,
        peer_mgr_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
    ) -> Self {
        Self::new_with_operator_queries(asn, router_id, max_tier, peer_mgr_tx, None)
    }

    /// Create a service whose live peer snapshots use the operator lane when
    /// configured, retaining the ordinary command fallback for embedders.
    #[must_use]
    pub fn new_with_operator_queries(
        asn: u32,
        router_id: String,
        max_tier: AuthTier,
        peer_mgr_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
        operator_tx: Option<tokio::sync::mpsc::Sender<EnqueuedOperatorQuery>>,
    ) -> Self {
        let session_peer_mgr_tx = peer_mgr_tx.clone();
        let session_operator_tx = operator_tx.clone();
        let mut service = Self::with_peer_snapshot(asn, router_id, move || {
            let peer_mgr_tx = peer_mgr_tx.clone();
            let operator_tx = operator_tx.clone();
            Box::pin(async move {
                peer_manager_operator_read(&peer_mgr_tx, operator_tx.as_ref(), |reply| {
                    PeerManagerOperatorQuery::ListPeers { reply }
                })
                .await
            })
        });
        service.session_events = Arc::new(move || {
            let peer_mgr_tx = session_peer_mgr_tx.clone();
            let operator_tx = session_operator_tx.clone();
            Box::pin(async move {
                peer_manager_operator_read(&peer_mgr_tx, operator_tx.as_ref(), |reply| {
                    PeerManagerOperatorQuery::SubscribeSessionEvents { reply }
                })
                .await
            })
        });
        service.max_tier = max_tier;
        service
    }

    /// gNMI keys a neighbor by its address. An interface-only neighbor with
    /// no learned address has none (ADR-0142), so it is left out until it
    /// binds one.
    // Unbound interface-only neighbors are invisible to gNMI;
    // give them an interface key when gNMI learns that identity.
    pub(crate) fn with_peer_snapshot<F, Fut>(
        asn: u32,
        router_id: impl Into<String>,
        peer_snapshot: F,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<PeerInfo>, Status>> + Send + 'static,
    {
        Self {
            asn,
            router_id: router_id.into(),
            max_tier: AuthTier::OperatorOnly,
            peer_snapshot: Arc::new(move || {
                let snapshot = peer_snapshot();
                Box::pin(async move { snapshot.await.map(addressed_peers) })
            }),
            initial_roster_gate: None,
            subscribe_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SUBSCRIPTIONS)),
            shutdown: None,
            render_slots: Arc::new(tokio::sync::Semaphore::new(RENDER_SLOTS)),
            session_events: Arc::new(|| {
                Box::pin(async {
                    Err(Status::unavailable(
                        "gNMI ON_CHANGE session event source is not wired",
                    ))
                })
            }),
            set_handler: None,
        }
    }

    /// End POLL and STREAM subscriptions with `UNAVAILABLE` when the gRPC
    /// listener shuts down or restarts.
    #[must_use]
    pub(crate) fn with_shutdown(mut self, shutdown: tokio::sync::watch::Receiver<bool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    fn shutdown_signal(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        match self.shutdown.clone() {
            Some(rx) => Box::pin(crate::server::await_shutdown(rx)),
            None => Box::pin(std::future::pending()),
        }
    }

    /// Install the daemon-owned gNMI Set transaction bridge.
    #[must_use]
    pub fn with_set_handler(mut self, handler: Option<GnmiSetFn>) -> Self {
        self.set_handler = handler;
        self
    }

    /// Use the daemon's initial roster boundary for concrete-neighbor Gets.
    #[must_use]
    pub fn with_initial_roster_gate(mut self, gate: DaemonGate) -> Self {
        self.initial_roster_gate = Some(gate);
        self
    }

    #[cfg(feature = "fuzz-support")]
    #[must_use]
    pub(crate) fn with_max_tier_for_fuzz(mut self, tier: AuthTier) -> Self {
        self.max_tier = tier;
        self
    }

    #[cfg(feature = "fuzz-support")]
    #[must_use]
    pub(crate) fn with_session_events_for_fuzz<F, Fut>(mut self, session_events: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<
                Output = Result<
                    tokio::sync::broadcast::Receiver<Arc<crate::peer_types::SessionEvent>>,
                    Status,
                >,
            > + Send
            + 'static,
    {
        self.session_events = Arc::new(move || Box::pin(session_events()));
        self
    }

    #[cfg(feature = "fuzz-support")]
    pub(crate) fn subscribe_slot_permits(&self) -> (usize, usize) {
        (
            self.subscribe_slots.available_permits(),
            MAX_CONCURRENT_SUBSCRIPTIONS,
        )
    }

    #[cfg(feature = "fuzz-support")]
    pub(crate) fn render_slot_permits(&self) -> (usize, usize) {
        (self.render_slots.available_permits(), RENDER_SLOTS)
    }

    pub(crate) async fn subscribe_from_stream<S>(
        &self,
        mut inbound: S,
    ) -> Result<SubscribeStream, Status>
    where
        S: Stream<Item = Result<gnmi::SubscribeRequest, Status>> + Unpin + Send + 'static,
    {
        use tokio_stream::StreamExt as _;

        // Bound concurrent streams from handler entry, independent of the
        // per-request path cap. A silent stream waiting for its first frame
        // must occupy a slot; invalid requests release it on error.
        let permit = Arc::clone(&self.subscribe_slots)
            .try_acquire_owned()
            .map_err(|_| {
                Status::resource_exhausted("gNMI Subscribe stream limit reached; try again later")
            })?;
        let mut stopped = self.shutdown_signal();
        let first = tokio::select! {
            biased;
            () = &mut stopped => return Err(shutdown_status()),
            first = tokio::time::timeout(IDLE_TIMEOUT, inbound.next()) => match first {
                Ok(first) => first.transpose()?,
                Err(_) => {
                    return Err(Status::deadline_exceeded(
                        "gNMI Subscribe first request exceeded idle deadline",
                    ));
                }
            },
        }
        .ok_or_else(|| Status::invalid_argument("missing initial Subscribe request"))?;
        let list = match first.request {
            Some(gnmi::subscribe_request::Request::Subscribe(list)) => list,
            Some(gnmi::subscribe_request::Request::Poll(_)) => {
                return Err(Status::invalid_argument(
                    "first Subscribe request must carry a subscription list",
                ));
            }
            None => return Err(Status::invalid_argument("empty Subscribe request")),
        };
        let plan = parse_subscription_list(&list)?;

        match plan.mode {
            gnmi::subscription_list::Mode::Once => {
                let mut stopped = self.shutdown_signal();
                let responses = tokio::select! {
                    biased;
                    () = &mut stopped => return Err(shutdown_status()),
                    responses = self.render_subscription_snapshot(&plan, None, true) => responses?,
                };
                Ok(Box::pin(OnceSubscribeStream {
                    responses: responses
                        .into_iter()
                        .map(Ok::<_, Status>)
                        .collect::<Vec<_>>()
                        .into_iter(),
                    permit: Some(permit),
                }))
            }
            gnmi::subscription_list::Mode::Poll => {
                let service = self.clone();
                let (tx, rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
                let stream = ShutdownSubscribeStream::new(rx, self.shutdown.clone());
                let mut stopped = self.shutdown_signal();
                tokio::spawn(async move {
                    // Hold the concurrency permit for the lifetime of the task.
                    let _permit = permit;
                    tokio::select! {
                        biased;
                        () = &mut stopped => {}
                        () = service.run_poll(plan, inbound, tx) => {}
                    }
                });
                Ok(Box::pin(stream))
            }
            gnmi::subscription_list::Mode::Stream => {
                let service = self.clone();
                let (tx, rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
                let stream = ShutdownSubscribeStream::new(rx, self.shutdown.clone());
                let error_tx = tx.clone();
                let stream_mode = plan.stream_mode;
                let mut stopped = self.shutdown_signal();
                tokio::spawn(async move {
                    // Hold the concurrency permit for the lifetime of the task.
                    let _permit = permit;
                    let producer = async move {
                        match stream_mode {
                            Some(gnmi::SubscriptionMode::OnChange) => {
                                service.run_on_change(plan, tx).await;
                            }
                            // SAMPLE is the default for any STREAM
                            // subscription whose `mode` field is unset or
                            // set to SAMPLE. TARGET_DEFINED is rejected
                            // upstream by validate_subscription_mode.
                            _ => service.run_stream_sample(plan, tx).await,
                        }
                    };
                    tokio::pin!(producer);
                    let mut inbound = inbound;
                    tokio::select! {
                        biased;
                        () = &mut stopped => {}
                        () = async {
                            let error = tokio::select! {
                                () = &mut producer => return,
                                error = Self::stream_inbound_error(&mut inbound) => error,
                            };
                            let _ = error_tx.send(Err(error)).await;
                        } => {}
                    }
                });
                Ok(Box::pin(stream))
            }
        }
    }

    async fn render_get(&self, request: gnmi::GetRequest) -> Result<gnmi::GetResponse, Status> {
        validate_get_request(&request)?;
        let encoding = gnmi::Encoding::try_from(request.encoding).unwrap_or(gnmi::Encoding::Json);

        // Parse every requested path before touching any snapshot so a malformed
        // or unsupported path fails fast without a peer-manager round-trip.
        // Paths that select the same data render once.
        let mut queries = Vec::with_capacity(request.path.len());
        for path in &request.path {
            let query = parse_supported_path(&combine_paths(request.prefix.as_ref(), path)?)?;
            if !queries.contains(&query) {
                queries.push(query);
            }
        }

        // Wait for a render slot before the snapshot, so queued Gets hold no
        // roster copy.
        let permit = Arc::clone(&self.render_slots)
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("gNMI Get render slots closed"))?;

        // Snapshot before ListPeers: registration may finish during that read.
        let initial_roster_pending = self
            .initial_roster_gate
            .as_ref()
            .is_some_and(DaemonGate::initial_roster_pending);

        // Snapshot peers once per request (a multi-path Get otherwise fans out
        // one peer-manager round-trip per neighbor path); sort once for stable
        // ordering across the whole response.
        let peers = if queries.iter().any(SupportedPath::needs_peers) {
            let mut peers = (self.peer_snapshot)().await?;
            peers.sort_by_key(|peer| peer.address);
            Some(peers)
        } else {
            None
        };

        check_render_budget("Get", &queries, peers.as_ref().map_or(0, Vec::len))?;

        // Up to MAX_RENDER_UPDATES leaves: render on the blocking pool so a large
        // roster never holds an async worker.
        let service = self.clone();
        let notifications = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut notifications = Vec::with_capacity(queries.len());
            for query in &queries {
                let updates = service
                    .render_query(query, peers.as_deref(), encoding, None)
                    .map_err(|status| {
                        if initial_roster_pending
                            && matches!(query, SupportedPath::Neighbor { .. })
                            && status.code() == tonic::Code::NotFound
                        {
                            Status::unavailable("initial configured-peer roster not installed")
                        } else {
                            status
                        }
                    })?;
                notifications.push(gnmi::Notification {
                    timestamp: now_nanos(),
                    prefix: None,
                    update: updates,
                    delete: Vec::new(),
                    atomic: false,
                });
            }
            Ok::<_, Status>(notifications)
        })
        .await
        .map_err(|error| Status::internal(format!("gNMI Get render failed: {error}")))??;

        Ok(gnmi::GetResponse {
            notification: notifications,
            // `error` is the deprecated top-level error field; per-RPC errors are
            // returned as a gRPC `Status` instead.
            #[allow(deprecated)]
            error: None,
            extension: Vec::new(),
        })
    }

    fn render_query(
        &self,
        query: &SupportedPath,
        peers: Option<&[PeerInfo]>,
        encoding: gnmi::Encoding,
        mut unknown: Option<&mut UnknownPaths>,
    ) -> Result<Vec<gnmi::Update>, Status> {
        match query {
            SupportedPath::Global { leaf } => Ok(render_global_updates(
                self.asn,
                &self.router_id,
                leaf.as_ref().copied(),
                encoding,
            )),
            SupportedPath::Neighbor { peer, select } => {
                let peers = peers.unwrap_or(&[]);
                render_neighbor_updates(peers, self.asn, peer, *select, encoding)
            }
            SupportedPath::AllNeighbors { select } => {
                let peers = peers.unwrap_or(&[]);
                let mut updates = Vec::new();
                for peer in peers {
                    updates.extend(render_one_neighbor_updates(
                        peer,
                        self.asn,
                        *select,
                        encoding,
                        unknown.as_deref_mut(),
                    )?);
                }
                Ok(updates)
            }
        }
    }

    /// Subscription variant of [`Self::render_query`]: an absent neighbor
    /// yields an empty snapshot instead of `NOT_FOUND`. Intentional
    /// divergence from Get — a subscription may be opened before the peer
    /// comes up (or across a peer's removal and re-add) and must keep
    /// streaming once it appears, while a one-shot Get for a neighbor that
    /// does not exist is an addressing error.
    fn render_subscription_query(
        &self,
        query: &SupportedPath,
        peers: Option<&[PeerInfo]>,
        encoding: gnmi::Encoding,
        unknown: Option<&mut UnknownPaths>,
    ) -> Result<Vec<gnmi::Update>, Status> {
        match (query, peers) {
            (SupportedPath::Neighbor { peer: key, select }, Some(peers)) => {
                match peers.iter().find(|peer| peer_info_key(peer) == *key) {
                    Some(peer) => {
                        render_one_neighbor_updates(peer, self.asn, *select, encoding, unknown)
                    }
                    None => Ok(Vec::new()),
                }
            }
            _ => self.render_query(query, peers, encoding, unknown),
        }
    }

    async fn render_subscription_snapshot(
        &self,
        plan: &SubscriptionPlan,
        due_paths: Option<&[usize]>,
        include_sync: bool,
    ) -> Result<Vec<gnmi::SubscribeResponse>, Status> {
        self.render_tracked_subscription_snapshot(plan, due_paths, include_sync, None)
            .await
            .map(|snapshot| snapshot.responses)
    }

    /// Render each of `queries` once for one `Subscribe` snapshot or tick, then
    /// hand the results, in `queries` order, to `finish`. The peer snapshot is
    /// taken once (global-only renders skip it) under a render slot, and the
    /// render is refused past [`MAX_RENDER_UPDATES`].
    ///
    /// The render and `finish` run on the blocking pool when their work
    /// exceeds [`INLINE_SUBSCRIBE_RENDER_UPDATES`]. That work counts the planned
    /// updates once per due path that `finish` filters (`fan_out`), the
    /// per-path state entries `finish` walks or drops (`retained`), which can
    /// dwarf the render after the roster shrinks, and the roster traversal:
    /// sorting the snapshot and searching it once per concrete-neighbor path,
    /// which costs a whole roster even when a path renders ten updates.
    ///
    /// The refusal ends the stream, as every render error does: on the
    /// initial snapshot it arrives before any update or `sync_response`, and on
    /// a later tick (the roster grew) it ends the stream rather than skipping
    /// the tick, because gNMI 0.10 has no non-terminal error notification and
    /// a silently skipped tick would leave the collector holding stale values.
    async fn render_subscription_queries<R: Send + 'static>(
        &self,
        queries: Vec<SupportedPath>,
        encoding: gnmi::Encoding,
        fan_out: usize,
        retained: usize,
        mut unknown: Option<UnknownPaths>,
        finish: impl FnOnce(Vec<Vec<gnmi::Update>>, UnknownPaths) -> R + Send + 'static,
    ) -> Result<R, Status> {
        let permit = Arc::clone(&self.render_slots)
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("gNMI render slots closed"))?;
        let peers = if queries.iter().any(SupportedPath::needs_peers) {
            Some((self.peer_snapshot)().await?)
        } else {
            None
        };
        let roster = peers.as_ref().map_or(0, Vec::len);
        let planned = check_render_budget("Subscribe", &queries, roster)?;
        let traversed = roster_traversal(&queries, roster);
        let service = self.clone();
        let render = move || {
            let _permit = permit;
            // Sorted here so an offloaded render sorts on the blocking pool.
            let peers = peers.map(|mut peers| {
                peers.sort_by_key(|peer| peer.address);
                peers
            });
            let rendered = queries
                .iter()
                .map(|query| {
                    service.render_subscription_query(
                        query,
                        peers.as_deref(),
                        encoding,
                        unknown.as_mut(),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(finish(rendered, unknown.unwrap_or_default()))
        };
        if subscription_render_inline(planned, fan_out, retained.saturating_add(traversed)) {
            render()
        } else {
            tokio::task::spawn_blocking(render).await.map_err(|error| {
                Status::internal(format!("gNMI Subscribe render failed: {error}"))
            })?
        }
    }

    /// `SAMPLE` tracks delivered `peer-as` leaves per subscription path.
    /// `ON_CHANGE` heartbeats reconcile their own presence map after rendering.
    async fn render_tracked_subscription_snapshot(
        &self,
        plan: &SubscriptionPlan,
        due_paths: Option<&[usize]>,
        include_sync: bool,
        mut delivered: Option<&mut Vec<DeliveredPeerAs>>,
    ) -> Result<RenderedSnapshot, Status> {
        let mut updates = Vec::new();
        let mut deletes = Vec::new();
        let mut unknown = UnknownPaths::new();
        if !plan.updates_only {
            let (queries, due) = due_queries(plan, |index| {
                due_paths.is_none_or(|due| due.contains(&index))
            });
            // The per-path state moves to the render and back.
            let mut tracked = delivered.as_deref_mut().map(std::mem::take);
            let (fan_out, retained) = tracked.as_deref().map_or((1, 0), |tracked| {
                (due.len(), retained_sample_entries(&[], tracked))
            });
            // Only periodic reads have another chance to report a missing value.
            let heartbeat =
                plan.stream_mode == Some(gnmi::SubscriptionMode::OnChange) && due_paths.is_some();
            let periodic = heartbeat || plan.stream_mode == Some(gnmi::SubscriptionMode::Sample);
            (updates, deletes, tracked, unknown) = self
                .render_subscription_queries(
                    queries,
                    plan.encoding,
                    fan_out,
                    retained,
                    periodic.then(UnknownPaths::new),
                    move |rendered, unknown| {
                        let mut deletes = Vec::new();
                        if let Some(delivered) = tracked.as_mut() {
                            for (index, query) in due {
                                let source = &rendered[query];
                                deletes.extend(delivered[index].track(source, source, &unknown));
                            }
                        }
                        let updates =
                            deduplicate_update_paths(rendered.into_iter().flatten().collect());
                        // Only the heartbeat loop reconciles presence outside the render.
                        let unknown = if heartbeat {
                            unknown
                        } else {
                            UnknownPaths::new()
                        };
                        (updates, deduplicate_paths(deletes), tracked, unknown)
                    },
                )
                .await?;
            if let (Some(delivered), Some(tracked)) = (delivered, tracked) {
                *delivered = tracked;
            }
        }

        let mut responses = Vec::new();
        if !updates.is_empty() || !deletes.is_empty() {
            responses.push(update_response(updates, deletes));
        }
        if include_sync {
            responses.push(sync_response());
        }
        Ok(RenderedSnapshot { responses, unknown })
    }

    async fn render_controlled_sample_snapshot(
        &self,
        plan: &SubscriptionPlan,
        due: &[Option<bool>; MAX_SUBSCRIPTIONS],
        withhold_updates: bool,
        include_sync: bool,
        caches: &mut Vec<Option<SampleValueCache>>,
        delivered: &mut Vec<DeliveredPeerAs>,
    ) -> Result<Vec<gnmi::SubscribeResponse>, Status> {
        let force = *due;
        let (queries, due) = due_queries(plan, |index| force[index].is_some());
        // The per-path state moves to the render and back.
        let retained = retained_sample_entries(caches, delivered);
        let fan_out = due.len();
        let state = (std::mem::take(caches), std::mem::take(delivered));
        let (updates, deletes);
        (updates, deletes, *caches, *delivered) = self
            .render_subscription_queries(
                queries,
                plan.encoding,
                fan_out,
                retained,
                Some(UnknownPaths::new()),
                move |rendered, unknown| {
                    let (mut caches, mut delivered) = state;
                    let mut updates = Vec::new();
                    let mut deletes = Vec::new();
                    // Each due path filters its own copy of a shared
                    // render, so a tick costs at most MAX_SUBSCRIPTIONS times the
                    // rendered bound; merge paths with identical controls if that
                    // ever matters.
                    for (index, query) in due {
                        let source = &rendered[query];
                        let force = force[index].expect("due path has a force flag");
                        // A withheld rendering still seeds the cache, but delivers nothing.
                        let mut sent = filter_sample_source_updates(
                            source.clone(),
                            force,
                            caches[index].as_mut(),
                            &unknown,
                        );
                        if withhold_updates {
                            sent.clear();
                        }
                        deletes.extend(delivered[index].track(source, &sent, &unknown));
                        updates.extend(sent);
                    }
                    let updates = deduplicate_update_paths(updates);
                    let deletes = deduplicate_paths(deletes);
                    // A delete clears the leaf from the collector for every subscription
                    // path: none may suppress its return as unchanged, nor delete it again.
                    for path in &deletes {
                        let identity = CanonicalPath::from(path);
                        for cache in caches.iter_mut().flatten() {
                            cache.0.remove(&identity);
                        }
                        for delivered in &mut delivered {
                            delivered.0.remove(&identity);
                        }
                    }
                    (updates, deletes, caches, delivered)
                },
            )
            .await?;

        let mut responses = Vec::new();
        if !updates.is_empty() || !deletes.is_empty() {
            responses.push(update_response(updates, deletes));
        }
        if include_sync {
            responses.push(sync_response());
        }
        Ok(responses)
    }

    /// Render a snapshot and forward it (then any error) over `tx`. Returns
    /// `false` when the task should stop (client gone or render error).
    async fn forward_snapshot(
        &self,
        plan: &SubscriptionPlan,
        due_paths: Option<&[usize]>,
        include_sync: bool,
        tx: &SubscribeSender,
        delivered: Option<&mut Vec<DeliveredPeerAs>>,
    ) -> bool {
        match self
            .render_tracked_subscription_snapshot(plan, due_paths, include_sync, delivered)
            .await
        {
            Ok(snapshot) => {
                for response in snapshot.responses {
                    if tx.send(Ok(response)).await.is_err() {
                        return false;
                    }
                }
                true
            }
            Err(err) => {
                let _ = tx.send(Err(err)).await;
                false
            }
        }
    }

    /// POLL task: emit the initial data tree once, then a fresh snapshot per
    /// Poll request, until the client disconnects.
    async fn run_poll<S>(self, plan: SubscriptionPlan, mut inbound: S, tx: SubscribeSender)
    where
        S: Stream<Item = Result<gnmi::SubscribeRequest, Status>> + Unpin,
    {
        use tokio_stream::StreamExt as _;

        if !self.forward_snapshot(&plan, None, true, &tx, None).await {
            return;
        }
        loop {
            match inbound.next().await {
                Some(Ok(gnmi::SubscribeRequest {
                    request: Some(gnmi::subscribe_request::Request::Poll(_)),
                    ..
                })) => {
                    if !tx.wait_for_budget().await {
                        return;
                    }
                    if !self.forward_snapshot(&plan, None, true, &tx, None).await {
                        return;
                    }
                }
                Some(Ok(_)) => {
                    let _ = tx
                        .send(Err(Status::invalid_argument(
                            "POLL subscription accepts only Poll requests after setup",
                        )))
                        .await;
                    return;
                }
                None => return,
                Some(Err(err)) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            }
        }
    }

    /// Wait for a request after a STREAM subscription's initial list. A clean
    /// client half-close (`None`) is normal and leaves the server streaming;
    /// any further request is rejected.
    async fn stream_inbound_error<S>(inbound: &mut S) -> Status
    where
        S: Stream<Item = Result<gnmi::SubscribeRequest, Status>> + Unpin,
    {
        use tokio_stream::StreamExt as _;
        loop {
            match inbound.next().await {
                Some(Ok(_)) => {
                    return Status::invalid_argument(
                        "STREAM subscription accepts only its initial SubscriptionList",
                    );
                }
                Some(Err(err)) => return err,
                None => std::future::pending::<()>().await,
            }
        }
    }

    /// STREAM/SAMPLE task: emit an initial snapshot + sync, then render paths at
    /// their own sample intervals, exiting promptly when the client disconnects.
    async fn run_stream_sample(self, mut plan: SubscriptionPlan, tx: SubscribeSender) {
        if plan.stream_controls.is_some() {
            self.run_controlled_stream_sample(plan, tx).await;
            return;
        }
        let mut delivered = vec![DeliveredPeerAs::default(); plan.paths.len()];
        if !self
            .forward_snapshot(&plan, None, true, &tx, Some(&mut delivered))
            .await
        {
            return;
        }
        // `updates_only` suppresses initial data, not later SAMPLE ticks.
        plan.updates_only = false;
        let now = tokio::time::Instant::now();
        let mut deadlines: Vec<_> = plan
            .sample_intervals
            .iter()
            .map(|interval| now + *interval)
            .collect();
        loop {
            let deadline = *deadlines.iter().min().expect("SAMPLE plan has paths");
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {}
                () = tx.closed() => return,
            }
            if !tx.wait_for_budget().await {
                return;
            }
            let now = tokio::time::Instant::now();
            let due: Vec<_> = deadlines
                .iter()
                .enumerate()
                .filter_map(|(index, deadline)| (*deadline <= now).then_some(index))
                .collect();
            if !self
                .forward_snapshot(&plan, Some(&due), false, &tx, Some(&mut delivered))
                .await
            {
                return;
            }
            // Preserve each path's monotonic phase while skipping every period
            // missed during a delayed render.
            let completed = tokio::time::Instant::now();
            for index in due {
                deadlines[index] = rearm_periodic_deadline(
                    deadlines[index],
                    plan.sample_intervals[index],
                    completed,
                );
            }
        }
    }

    async fn run_controlled_stream_sample(self, mut plan: SubscriptionPlan, tx: SubscribeSender) {
        let controls = plan
            .stream_controls
            .take()
            .expect("controlled SAMPLE plan has controls");
        let mut caches = controls
            .iter()
            .map(|control| control.suppress_redundant.then(SampleValueCache::default))
            .collect::<Vec<_>>();
        let mut delivered = vec![DeliveredPeerAs::default(); plan.paths.len()];

        let mut initial_due = [Some(true); MAX_SUBSCRIPTIONS];
        if plan.updates_only {
            for (due, cache) in initial_due.iter_mut().zip(&caches) {
                *due = cache.is_some().then_some(false);
            }
        }
        let initial = self
            .render_controlled_sample_snapshot(
                &plan,
                &initial_due,
                plan.updates_only,
                true,
                &mut caches,
                &mut delivered,
            )
            .await;
        if !forward_responses(initial, &tx).await {
            return;
        }
        plan.updates_only = false;

        let now = tokio::time::Instant::now();
        let mut sample_deadlines = plan
            .sample_intervals
            .iter()
            .map(|interval| now + *interval)
            .collect::<Vec<_>>();
        let mut heartbeat_deadlines = controls
            .iter()
            .map(|control| control.heartbeat_interval.map(|interval| now + interval))
            .collect::<Vec<_>>();
        loop {
            let deadline = sample_deadlines
                .iter()
                .copied()
                .chain(heartbeat_deadlines.iter().flatten().copied())
                .min()
                .expect("SAMPLE plan has paths");
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {}
                () = tx.closed() => return,
            }
            if !tx.wait_for_budget().await {
                return;
            }
            let now = tokio::time::Instant::now();
            let mut due = [None; MAX_SUBSCRIPTIONS];
            for (index, (sample, heartbeat)) in sample_deadlines
                .iter()
                .zip(&heartbeat_deadlines)
                .enumerate()
            {
                let sample_due = *sample <= now;
                let heartbeat_due = heartbeat.is_some_and(|deadline| deadline <= now);
                due[index] = (sample_due || heartbeat_due).then_some(heartbeat_due);
            }
            let rendered = self
                .render_controlled_sample_snapshot(
                    &plan,
                    &due,
                    false,
                    false,
                    &mut caches,
                    &mut delivered,
                )
                .await;
            if !forward_responses(rendered, &tx).await {
                return;
            }

            let completed = tokio::time::Instant::now();
            rearm_controlled_sample_deadlines(
                &mut sample_deadlines,
                &mut heartbeat_deadlines,
                &plan.sample_intervals,
                &controls,
                completed,
            );
        }
    }

    /// `STREAM` / `ON_CHANGE` task: emit an initial snapshot of the
    /// session-state leaf for every peer the subscription targets, a
    /// `sync_response` marker, then stream a fresh leaf Update for every live
    /// session-state transition until the client disconnects or the live
    /// broadcast lags.
    ///
    /// Reconnect semantics: gNMI carries no cursor on reconnect, so a fresh
    /// subscription starts a fresh initial snapshot and the disconnect window
    /// is not replayed. Broadcast lag closes with `DataLoss` so the collector
    /// reconnects without `updates_only` and resyncs from a full initial
    /// snapshot.
    #[expect(
        clippy::too_many_lines,
        reason = "presence-aware live events and heartbeat reconciliation share one select loop"
    )]
    async fn run_on_change(self, mut plan: SubscriptionPlan, tx: SubscribeSender) {
        // Subscribe before the initial snapshot so no transition that lands
        // between the snapshot read and the first receive is lost.
        let mut broadcast_rx = match (self.session_events)().await {
            Ok(rx) => rx,
            Err(error) => {
                let _ = tx.send(Err(error)).await;
                return;
            }
        };

        // Initial snapshot — one Update per configured peer (including
        // non-Established peers; the contract is "baseline the world,
        // then stream transitions"). Empty peer set is fine; the
        // sync_response still flushes downstream.
        let started_updates_only = plan.updates_only;
        let mut presence = HashMap::new();
        if !self
            .forward_on_change_snapshot(&plan, &tx, &mut presence)
            .await
        {
            return;
        }
        if tx.send(Ok(sync_response())).await.is_err() {
            return;
        }
        plan.updates_only = false;

        // Heartbeats anchor after sync; live events neither satisfy nor rearm them.
        let mut heartbeat_deadlines = initial_heartbeat_deadlines(&plan);
        let mut heartbeat_snapshot: Option<HeartbeatSnapshotTask> = None;
        let mut heartbeat_due = Vec::new();
        loop {
            let heartbeat_deadline =
                next_heartbeat_deadline(heartbeat_snapshot.is_some(), &heartbeat_deadlines);
            // Sample budget state once before select! so the heartbeat arm and
            // its budget-wait companion are strictly complementary even if the
            // receiver drains between guard evaluations.
            let budget_ready = tx.has_budget();
            tokio::select! {
                event = broadcast_rx.recv() => match event {
                    Ok(event) => {
                        if let Some(observation) = build_session_state_on_change(&plan, &event) {
                                let (path, update) = match observation {
                                    SessionStateObservation::Update(update) => (
                                        update.path.clone().expect("session-state Update has a path"),
                                        Some(update),
                                    ),
                                    SessionStateObservation::Delete(path) => (path, None),
                                };
                                let identity = CanonicalPath::from(&path);
                                if heartbeat_snapshot.is_some()
                                    && due_paths_cover(&plan, &heartbeat_due, &identity)
                                {
                                    // Dropping the guard aborts the superseded render.
                                    heartbeat_snapshot = None;
                                }
                                let is_update = update.is_some();
                                let response = match update {
                                    Some(update) => update_response(vec![update], Vec::new()),
                                    None if presence.contains_key(&identity) || started_updates_only => {
                                        update_response(Vec::new(), vec![path.clone()])
                                    }
                                    None => continue,
                                };
                                if tx.send(Ok(response)).await.is_err() {
                                    return;
                                }
                                if is_update {
                                    presence.insert(identity, path);
                                } else {
                                    presence.remove(&identity);
                                }
                        }
                    }
                    Err(RecvError::Lagged(missed)) => {
                        // ON_CHANGE does not paper over gaps. Close with
                        // DataLoss so the collector reconnects without
                        // updates_only and gets a full initial snapshot.
                        let _ = tx
                            .send(Err(Status::data_loss(format!(
                                "gNMI ON_CHANGE broadcast lagged by {missed} events; \
                                 reconnect without updates_only to resync from a full initial snapshot"
                            ))))
                            .await;
                        return;
                    }
                    Err(RecvError::Closed) => return,
                },
                rendered = async {
                    (&mut heartbeat_snapshot
                        .as_mut()
                        .expect("heartbeat snapshot arm is guarded")
                        .0)
                        .await
                }, if heartbeat_snapshot.is_some() => {
                    heartbeat_snapshot = None;
                    let RenderedSnapshot { mut responses, unknown } = match rendered {
                        Ok(Ok(snapshot)) => snapshot,
                        Ok(Err(error)) => {
                            let _ = tx.send(Err(error)).await;
                            return;
                        }
                        Err(error) => {
                            let error = Status::internal(format!(
                                "gNMI heartbeat render failed: {error}"
                            ));
                            let _ = tx.send(Err(error)).await;
                            return;
                        }
                    };
                    let refreshed = update_paths(&responses);
                    let removed = presence
                        .iter()
                        .filter(|(identity, _)| {
                            due_paths_cover(&plan, &heartbeat_due, identity)
                                && !refreshed.contains_key(identity)
                                && !unknown.contains(identity)
                        })
                        .map(|(identity, path)| (identity.clone(), path.clone()))
                        .collect::<Vec<_>>();
                    if !removed.is_empty() {
                        let paths = removed.iter().map(|(_, path)| path.clone()).collect();
                        responses.push(update_response(Vec::new(), paths));
                    }
                    for response in responses {
                        if tx.send(Ok(response)).await.is_err() {
                            return;
                        }
                    }
                    presence.extend(refreshed);
                    for (identity, _) in removed {
                        presence.remove(&identity);
                    }
                    let completed = tokio::time::Instant::now();
                    rearm_heartbeat_deadlines(
                        &mut heartbeat_deadlines,
                        plan.stream_controls
                            .as_deref()
                            .expect("heartbeat plan has stream controls"),
                        completed,
                    );
                },
                () = async {
                    tokio::time::sleep_until(
                        heartbeat_deadline.expect("heartbeat arm is guarded"),
                    ).await;
                }, if heartbeat_deadline.is_some() && budget_ready => {
                    heartbeat_due = due_heartbeat_indices(&heartbeat_deadlines);
                    heartbeat_snapshot = Some(spawn_heartbeat_snapshot(
                        &self,
                        &plan,
                        heartbeat_due.clone(),
                    ));
                },
                () = tx.wait_until_budget_ready(), if heartbeat_deadline.is_some() && !budget_ready => {},
                () = tx.closed() => return,
            }
        }
    }

    /// Emit the initial Updates for an `ON_CHANGE` subscription — one
    /// `session-state` leaf Update per peer the plan's paths target, through
    /// the bounded snapshot renderer the heartbeats share. Returns `false`
    /// when the client dropped or the render failed (in which case the caller
    /// stops without sending `sync_response`).
    async fn forward_on_change_snapshot(
        &self,
        plan: &SubscriptionPlan,
        tx: &SubscribeSender,
        presence: &mut HashMap<CanonicalPath, gnmi::Path>,
    ) -> bool {
        let responses = self.render_subscription_snapshot(plan, None, false).await;
        let present = responses.as_deref().map(update_paths).unwrap_or_default();
        if !forward_responses(responses, tx).await {
            return false;
        }
        presence.extend(present);
        true
    }

    /// Spawn the STREAM-mode subscription described by `list` and return the
    /// response channel plus a non-owning queue-depth probe. This is the
    /// dial-out reuse seam: the dial-out client
    /// drives the exact `Subscribe` update-generation tasks (`SAMPLE` /
    /// `ON_CHANGE`) a dial-in collector would, then forwards the channel over
    /// its device-initiated connection. The spawned task exits when the
    /// returned receiver is dropped, so each (re)connection gets a fresh
    /// initial snapshot + `sync_response` — the same resync contract dial-in
    /// reconnects have.
    ///
    /// # Errors
    /// Returns the same `Status` a dial-in `Subscribe` would for an invalid
    /// or non-STREAM subscription list.
    pub(crate) fn spawn_stream_subscription(
        &self,
        list: &gnmi::SubscriptionList,
    ) -> Result<SpawnedStreamSubscription, Status> {
        let plan = validate_stream_subscription_list(list)?;
        let (tx, rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        let queue_probe = tx.downgrade();
        let service = self.clone();
        tokio::spawn(async move {
            match plan.stream_mode {
                Some(gnmi::SubscriptionMode::OnChange) => service.run_on_change(plan, tx).await,
                _ => service.run_stream_sample(plan, tx).await,
            }
        });
        Ok(SpawnedStreamSubscription {
            responses: rx,
            queue_probe,
        })
    }
}

/// One spawned dial-out subscription plus a non-owning probe for its bounded
/// response queue. The probe shares only the queued-item counter, not the
/// producer sender, and remains accurate after the producer exits.
pub(crate) struct SpawnedStreamSubscription {
    pub(crate) responses: SubscribeReceiver,
    pub(crate) queue_probe: SubscribeQueueProbe,
}

/// Validate a dial-out subscription list without spawning anything — shared
/// by config-load validation (fail fast on a bad `[gnmi_dialout]` path or
/// mode) and by [`GnmiService::spawn_stream_subscription`]. Dial-out only
/// makes sense as STREAM: ONCE/POLL are request/response shapes driven by a
/// dial-in client.
pub(crate) fn validate_stream_subscription_list(
    list: &gnmi::SubscriptionList,
) -> Result<SubscriptionPlan, Status> {
    let plan = parse_subscription_list(list)?;
    if plan.mode != gnmi::subscription_list::Mode::Stream {
        return Err(Status::invalid_argument(
            "dial-out subscriptions require STREAM mode",
        ));
    }
    Ok(plan)
}

fn supported_models() -> Vec<gnmi::ModelData> {
    vec![
        gnmi::ModelData {
            name: "openconfig-network-instance".to_string(),
            organization: "OpenConfig working group".to_string(),
            version: "4.7.0".to_string(),
        },
        gnmi::ModelData {
            name: "openconfig-bgp".to_string(),
            organization: "OpenConfig working group".to_string(),
            version: "9.9.1".to_string(),
        },
        gnmi::ModelData {
            name: "openconfig-policy-types".to_string(),
            organization: "OpenConfig working group".to_string(),
            version: "3.3.0".to_string(),
        },
    ]
}

fn supported_encodings() -> Vec<i32> {
    vec![gnmi::Encoding::Json as i32, gnmi::Encoding::JsonIetf as i32]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GlobalLeaf {
    As,
    RouterId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NeighborLeaf {
    NeighborAddress,
    Enabled,
    PeerAs,
    LocalAs,
    SessionState,
    EstablishedTransitions,
    UpdatesSent,
    UpdatesReceived,
    NotificationsSent,
    NotificationsReceived,
}

impl NeighborLeaf {
    /// Whether rendering this leaf depends on a live session observation
    /// rather than manager-owned configuration or lifetime totals.
    fn requires_session(self, peer: &PeerInfo) -> bool {
        match self {
            NeighborLeaf::SessionState | NeighborLeaf::EstablishedTransitions => true,
            NeighborLeaf::PeerAs => {
                peer.remote_asn_mode != crate::peer_types::RemoteAsnMode::Numeric
            }
            NeighborLeaf::NeighborAddress
            | NeighborLeaf::Enabled
            | NeighborLeaf::LocalAs
            | NeighborLeaf::UpdatesSent
            | NeighborLeaf::UpdatesReceived
            | NeighborLeaf::NotificationsSent
            | NeighborLeaf::NotificationsReceived => false,
        }
    }
}

/// The set of neighbor leaves a path selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NeighborSelect {
    /// The full supported `state` leaf set (bare `.../neighbor[..]` or `.../state`).
    AllState,
    /// All `messages` counters (a bare `.../state/messages` container Get).
    Messages,
    /// Only the `messages/sent` counters (bare `.../messages/sent` container).
    MessagesSent,
    /// Only the `messages/received` counters (bare `.../messages/received`).
    MessagesReceived,
    /// A single specific leaf.
    One(NeighborLeaf),
}

impl NeighborSelect {
    /// Expand this selection into the concrete ordered list of leaves to render.
    fn leaves(self) -> Vec<NeighborLeaf> {
        match self {
            NeighborSelect::AllState => vec![
                NeighborLeaf::NeighborAddress,
                NeighborLeaf::Enabled,
                NeighborLeaf::PeerAs,
                NeighborLeaf::LocalAs,
                NeighborLeaf::SessionState,
                NeighborLeaf::EstablishedTransitions,
                NeighborLeaf::UpdatesSent,
                NeighborLeaf::UpdatesReceived,
                NeighborLeaf::NotificationsSent,
                NeighborLeaf::NotificationsReceived,
            ],
            NeighborSelect::Messages => vec![
                NeighborLeaf::UpdatesSent,
                NeighborLeaf::UpdatesReceived,
                NeighborLeaf::NotificationsSent,
                NeighborLeaf::NotificationsReceived,
            ],
            NeighborSelect::MessagesSent => {
                vec![NeighborLeaf::UpdatesSent, NeighborLeaf::NotificationsSent]
            }
            NeighborSelect::MessagesReceived => vec![
                NeighborLeaf::UpdatesReceived,
                NeighborLeaf::NotificationsReceived,
            ],
            NeighborSelect::One(leaf) => vec![leaf],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SupportedPath {
    Global {
        leaf: Option<GlobalLeaf>,
    },
    Neighbor {
        /// The keyed neighbor: a bare address, or `address%interface` for a
        /// scoped (IPv6 link-local) neighbor.
        peer: PeerKey,
        select: NeighborSelect,
    },
    AllNeighbors {
        select: NeighborSelect,
    },
}

impl SupportedPath {
    /// Whether rendering this path requires the peer snapshot (global state is
    /// served from static config and needs no peer-manager round-trip).
    fn needs_peers(&self) -> bool {
        matches!(
            self,
            SupportedPath::Neighbor { .. } | SupportedPath::AllNeighbors { .. }
        )
    }

    /// Upper bound on the updates this path renders against `peers` neighbors.
    fn max_updates(&self, peers: usize) -> usize {
        match self {
            SupportedPath::Global { leaf: Some(_) } => 1,
            SupportedPath::Global { leaf: None } => 2,
            SupportedPath::Neighbor { select, .. } => select.leaves().len(),
            SupportedPath::AllNeighbors { select } => peers.saturating_mul(select.leaves().len()),
        }
    }
}

/// Refuse a `Get` or `Subscribe` render whose distinct `queries` would render
/// more than [`MAX_RENDER_UPDATES`] against `peers` neighbors; otherwise
/// return the planned update count.
fn check_render_budget(
    rpc: &str,
    queries: &[SupportedPath],
    peers: usize,
) -> Result<usize, Status> {
    let planned = queries
        .iter()
        .map(|query| query.max_updates(peers))
        .fold(0_usize, usize::saturating_add);
    if planned > MAX_RENDER_UPDATES {
        return Err(Status::resource_exhausted(format!(
            "gNMI {rpc} would render {planned} updates, over the limit of \
             {MAX_RENDER_UPDATES}; request fewer paths or specific neighbors"
        )));
    }
    Ok(planned)
}

/// Whether a `Subscribe` render stays on its stream task: the planned updates,
/// filtered once per due path, plus the other entries the render walks
/// (retained per-path state, roster traversal), fit
/// [`INLINE_SUBSCRIBE_RENDER_UPDATES`].
fn subscription_render_inline(planned: usize, fan_out: usize, walked: usize) -> bool {
    planned
        .saturating_mul(fan_out.max(1))
        .saturating_add(walked)
        <= INLINE_SUBSCRIBE_RENDER_UPDATES
}

/// Roster entries a render visits outside the planned updates: one pass to
/// sort the snapshot, and one search per distinct path. Approximates each
/// path as a full pass, which is exact for concrete-neighbor paths.
fn roster_traversal(queries: &[SupportedPath], roster: usize) -> usize {
    if queries.iter().any(SupportedPath::needs_peers) {
        roster.saturating_mul(queries.len().saturating_add(1))
    } else {
        0
    }
}

/// Entries a `SAMPLE` stream carries between renders: cached values and
/// delivered `peer-as` leaves, across every subscription path.
fn retained_sample_entries(
    caches: &[Option<SampleValueCache>],
    delivered: &[DeliveredPeerAs],
) -> usize {
    let values = caches.iter().flatten().map(|cache| cache.0.len());
    let peer_as = delivered.iter().map(|path| path.0.len());
    values.chain(peer_as).fold(0, usize::saturating_add)
}

/// The distinct queries among a plan's due paths, and each due path's index
/// paired with its query's position. Paths that select the same data render
/// once and share the result.
fn due_queries(
    plan: &SubscriptionPlan,
    is_due: impl Fn(usize) -> bool,
) -> (Vec<SupportedPath>, Vec<(usize, usize)>) {
    let mut queries: Vec<SupportedPath> = Vec::new();
    let mut due = Vec::new();
    for (index, query) in plan.paths.iter().enumerate() {
        if !is_due(index) {
            continue;
        }
        let position = queries
            .iter()
            .position(|known| known == query)
            .unwrap_or_else(|| {
                queries.push(query.clone());
                queries.len() - 1
            });
        due.push((index, position));
    }
    (queries, due)
}

#[derive(Clone, Debug)]
pub(crate) struct SubscriptionPlan {
    mode: gnmi::subscription_list::Mode,
    /// Per-subscription delivery mode. v1 `ON_CHANGE` is a homogeneous
    /// plan attribute (the upstream `parse_subscription_list` already
    /// rejects mixed `ON_CHANGE` / `SAMPLE` subscriptions within one
    /// `SubscriptionList` for `STREAM` mode by requiring every
    /// subscription's path be the supported leaf), so storing one
    /// value here is enough.
    stream_mode: Option<gnmi::SubscriptionMode>,
    paths: Vec<SupportedPath>,
    updates_only: bool,
    /// Accepted interval for each path in a STREAM/SAMPLE plan, in `paths` order.
    sample_intervals: Vec<Duration>,
    stream_controls: Option<Box<[StreamControl; MAX_SUBSCRIPTIONS]>>,
    encoding: gnmi::Encoding,
}

#[derive(Clone, Copy, Debug, Default)]
struct StreamControl {
    suppress_redundant: bool,
    heartbeat_interval: Option<Duration>,
}

fn validate_get_request(request: &gnmi::GetRequest) -> Result<(), Status> {
    if request.path.is_empty() {
        return Err(Status::invalid_argument(
            "gNMI Get requires at least one path",
        ));
    }
    if request.path.len() > MAX_GET_PATHS {
        return Err(Status::invalid_argument(format!(
            "gNMI Get supports at most {MAX_GET_PATHS} paths",
        )));
    }
    let data_type = gnmi::get_request::DataType::try_from(request.r#type).map_err(|_| {
        Status::invalid_argument(format!("unknown gNMI Get data type {}", request.r#type))
    })?;
    match data_type {
        // gNMI `ALL` means config + state. rustbgpd has no config datastore (Set
        // is closed; ADR-0070), so this is a state-only operational target: it
        // serves the state subset for `ALL`/`STATE`/`OPERATIONAL`. `ALL` is the
        // collector default, so it must not be rejected — there is simply no
        // config half to add. `CONFIG` alone has nothing to return.
        gnmi::get_request::DataType::All
        | gnmi::get_request::DataType::State
        | gnmi::get_request::DataType::Operational => {}
        gnmi::get_request::DataType::Config => {
            return Err(Status::unimplemented(
                "gNMI Get supports operational state only",
            ));
        }
    }

    validate_encoding(request.encoding)
}

fn validate_encoding(raw: i32) -> Result<(), Status> {
    let encoding = gnmi::Encoding::try_from(raw)
        .map_err(|_| Status::invalid_argument(format!("unknown gNMI encoding {raw}")))?;
    match encoding {
        gnmi::Encoding::Json | gnmi::Encoding::JsonIetf => Ok(()),
        _ => Err(Status::unimplemented(format!(
            "gNMI encoding {} is not supported",
            encoding.as_str_name()
        ))),
    }
}

fn normalize_set_request(request: gnmi::SetRequest) -> Result<GnmiSetTransaction, Status> {
    let gnmi::SetRequest {
        prefix,
        delete,
        replace,
        update,
        extension,
        union_replace,
    } = request;

    let has_union_replace = !union_replace.is_empty();
    let has_ordered_ops = !delete.is_empty() || !replace.is_empty() || !update.is_empty();
    if has_union_replace && has_ordered_ops {
        return Err(Status::invalid_argument(
            "gNMI Set union_replace cannot be combined with delete, replace, or update",
        ));
    }
    if has_union_replace {
        return Err(Status::unimplemented(
            "gNMI Set union_replace is not supported",
        ));
    }
    let commit_action = parse_set_commit_action(extension)?;

    let mut operations = Vec::with_capacity(delete.len() + replace.len() + update.len());
    for path in delete {
        operations.push(GnmiSetOperation::Delete(normalize_set_path(
            prefix.as_ref(),
            &path,
        )?));
    }
    for item in replace {
        operations.push(GnmiSetOperation::Replace(normalize_set_update(
            prefix.as_ref(),
            item,
            "replace",
        )?));
    }
    for item in update {
        operations.push(GnmiSetOperation::Update(normalize_set_update(
            prefix.as_ref(),
            item,
            "update",
        )?));
    }
    validate_commit_operation_shape(commit_action.as_ref(), operations.is_empty())?;

    Ok(GnmiSetTransaction {
        prefix,
        operations,
        commit_action,
    })
}

fn parse_set_commit_action(
    extension: Vec<gnmi_ext::Extension>,
) -> Result<Option<GnmiSetCommitAction>, Status> {
    if extension.is_empty() {
        return Ok(None);
    }
    if extension.len() != 1 {
        return Err(Status::invalid_argument(
            "gNMI Set accepts at most one commit-confirmed extension",
        ));
    }
    let extension = extension.into_iter().next().expect("checked length");
    match extension.ext {
        Some(gnmi_ext::extension::Ext::Commit(commit)) => parse_commit_extension(commit).map(Some),
        Some(_) => Err(Status::unimplemented(
            "gNMI Set supports only the commit-confirmed extension",
        )),
        None => Err(Status::invalid_argument(
            "gNMI Set extension requires a value",
        )),
    }
}

fn parse_commit_extension(commit: gnmi_ext::Commit) -> Result<GnmiSetCommitAction, Status> {
    let confirm_id = commit.id;
    if confirm_id.trim().is_empty() {
        return Err(Status::invalid_argument(
            "gNMI commit-confirmed extension requires a non-empty id",
        ));
    }
    let action = commit.action.ok_or_else(|| {
        Status::invalid_argument("gNMI commit-confirmed extension requires an action")
    })?;
    match action {
        gnmi_ext::commit::Action::Commit(request) => Ok(GnmiSetCommitAction::Commit {
            confirm_id,
            confirm_timeout_seconds: rollback_duration_seconds(request.rollback_duration)?,
        }),
        gnmi_ext::commit::Action::Confirm(_) => Ok(GnmiSetCommitAction::Confirm { confirm_id }),
        gnmi_ext::commit::Action::Cancel(_) => Ok(GnmiSetCommitAction::Cancel { confirm_id }),
        gnmi_ext::commit::Action::SetRollbackDuration(request) => {
            Ok(GnmiSetCommitAction::SetRollbackDuration {
                confirm_id,
                confirm_timeout_seconds: required_rollback_duration_seconds(
                    request.rollback_duration,
                )?,
            })
        }
    }
}

fn rollback_duration_seconds(duration: Option<::prost_types::Duration>) -> Result<u32, Status> {
    let Some(duration) = duration else {
        return Ok(0);
    };
    if duration.seconds <= 0 || duration.nanos != 0 {
        return Err(Status::invalid_argument(
            "gNMI commit-confirmed rollback_duration must be positive whole seconds",
        ));
    }
    u32::try_from(duration.seconds).map_err(|_| {
        Status::invalid_argument("gNMI commit-confirmed rollback_duration is too large")
    })
}

fn required_rollback_duration_seconds(
    duration: Option<::prost_types::Duration>,
) -> Result<u32, Status> {
    let Some(duration) = duration else {
        return Err(Status::invalid_argument(
            "gNMI commit-confirmed rollback_duration is required",
        ));
    };
    rollback_duration_seconds(Some(duration))
}

fn validate_commit_operation_shape(
    action: Option<&GnmiSetCommitAction>,
    operations_empty: bool,
) -> Result<(), Status> {
    match action {
        None if operations_empty => Err(Status::invalid_argument(
            "gNMI Set requires at least one delete, replace, or update operation",
        )),
        Some(GnmiSetCommitAction::Commit { .. }) if operations_empty => Err(
            Status::invalid_argument("gNMI commit-confirmed request requires Set operations"),
        ),
        Some(
            GnmiSetCommitAction::Confirm { .. }
            | GnmiSetCommitAction::Cancel { .. }
            | GnmiSetCommitAction::SetRollbackDuration { .. },
        ) if !operations_empty => Err(Status::invalid_argument(
            "gNMI commit-confirmed confirm/cancel/rollback-duration requests must not include Set operations",
        )),
        _ => Ok(()),
    }
}

fn normalize_set_update(
    prefix: Option<&gnmi::Path>,
    mut update: gnmi::Update,
    op_name: &str,
) -> Result<gnmi::Update, Status> {
    #[allow(deprecated)]
    if update.value.is_some() {
        return Err(Status::invalid_argument(format!(
            "gNMI Set {op_name} uses deprecated Value; use TypedValue"
        )));
    }
    let Some(value) = update.val.as_ref() else {
        return Err(Status::invalid_argument(format!(
            "gNMI Set {op_name} requires a TypedValue"
        )));
    };
    if value.value.is_none() {
        return Err(Status::invalid_argument(format!(
            "gNMI Set {op_name} requires a TypedValue value"
        )));
    }
    let path = update
        .path
        .take()
        .ok_or_else(|| Status::invalid_argument(format!("gNMI Set {op_name} requires a path")))?;
    update.path = Some(normalize_set_path(prefix, &path)?);
    Ok(update)
}

fn normalize_set_path(
    prefix: Option<&gnmi::Path>,
    path: &gnmi::Path,
) -> Result<gnmi::Path, Status> {
    if !path.target.is_empty() {
        return Err(Status::invalid_argument(
            "gNMI path target is only supported on the prefix",
        ));
    }
    let full_path = combine_paths(prefix, path)?;
    if !full_path.origin.is_empty() && full_path.origin != "openconfig" {
        return Err(Status::invalid_argument(format!(
            "unsupported gNMI Set origin {}",
            full_path.origin
        )));
    }
    Ok(full_path)
}

/// Build the all-success per-op `UpdateResult` list from the normalized
/// request. Sound only because the Set bridge is atomic: on any failure the
/// RPC errors and this response is discarded, so these results are never sent
/// for a partially applied transaction.
fn set_response_from_operations(operations: &[GnmiSetOperation]) -> gnmi::SetResponse {
    gnmi::SetResponse {
        prefix: None,
        response: operations
            .iter()
            .map(GnmiSetOperation::to_update_result)
            .collect(),
        #[allow(deprecated)]
        message: None,
        timestamp: 0,
        extension: Vec::new(),
    }
}

impl GnmiSetOperation {
    fn to_update_result(&self) -> gnmi::UpdateResult {
        let (path, op) = match self {
            GnmiSetOperation::Delete(path) => {
                (Some(path.clone()), gnmi::update_result::Operation::Delete)
            }
            GnmiSetOperation::Replace(update) => {
                (update.path.clone(), gnmi::update_result::Operation::Replace)
            }
            GnmiSetOperation::Update(update) => {
                (update.path.clone(), gnmi::update_result::Operation::Update)
            }
        };
        gnmi::UpdateResult {
            #[allow(deprecated)]
            timestamp: 0,
            path,
            #[allow(deprecated)]
            message: None,
            op: op as i32,
        }
    }
}

fn parse_subscription_list(list: &gnmi::SubscriptionList) -> Result<SubscriptionPlan, Status> {
    validate_encoding(list.encoding)?;
    let encoding = gnmi::Encoding::try_from(list.encoding).map_err(|_| {
        Status::invalid_argument(format!("unknown gNMI encoding {}", list.encoding))
    })?;
    let mode = gnmi::subscription_list::Mode::try_from(list.mode)
        .map_err(|_| Status::invalid_argument(format!("unknown Subscribe mode {}", list.mode)))?;
    if list.subscription.is_empty() {
        return Err(Status::invalid_argument(
            "gNMI Subscribe requires at least one subscription",
        ));
    }
    if list.subscription.len() > MAX_SUBSCRIPTIONS {
        return Err(Status::invalid_argument(format!(
            "gNMI Subscribe supports at most {MAX_SUBSCRIPTIONS} paths",
        )));
    }

    let mut paths = Vec::with_capacity(list.subscription.len());
    let mut sample_intervals = Vec::with_capacity(list.subscription.len());
    let mut stream_mode: Option<gnmi::SubscriptionMode> = None;
    let mut has_stream_controls = false;
    let mut stream_controls = [StreamControl::default(); MAX_SUBSCRIPTIONS];
    for (index, subscription) in list.subscription.iter().enumerate() {
        let path = subscription
            .path
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("subscription path is required"))?;
        let full_path = combine_paths(list.prefix.as_ref(), path)?;
        let this_mode = gnmi::SubscriptionMode::try_from(subscription.mode).map_err(|_| {
            Status::invalid_argument(format!("unknown subscription mode {}", subscription.mode))
        })?;
        if mode == gnmi::subscription_list::Mode::Stream {
            let raw_nanos = subscription.sample_interval;
            if this_mode == gnmi::SubscriptionMode::TargetDefined && raw_nanos != 0 {
                return Err(Status::invalid_argument(format!(
                    "gNMI subscription {} TARGET_DEFINED sample_interval {raw_nanos}ns must be zero",
                    index + 1
                )));
            }
            let requested = if this_mode == gnmi::SubscriptionMode::Sample && raw_nanos != 0 {
                let requested = Duration::from_nanos(raw_nanos);
                if !(MIN_PERIODIC_INTERVAL..=MAX_PERIODIC_INTERVAL).contains(&requested) {
                    return Err(Status::invalid_argument(format!(
                        "gNMI subscription {} sample_interval {raw_nanos}ns is outside supported \
                         range [{}ns, {}ns]",
                        index + 1,
                        MIN_PERIODIC_INTERVAL.as_nanos(),
                        MAX_PERIODIC_INTERVAL.as_nanos()
                    )));
                }
                requested
            } else {
                MIN_PERIODIC_INTERVAL
            };
            sample_intervals.push(requested);
        }

        validate_subscription_controls(mode, this_mode, subscription)?;
        has_stream_controls |= mode == gnmi::subscription_list::Mode::Stream
            && (subscription.suppress_redundant || subscription.heartbeat_interval != 0);
        stream_controls[index] = StreamControl {
            suppress_redundant: subscription.suppress_redundant,
            heartbeat_interval: (subscription.heartbeat_interval != 0)
                .then(|| Duration::from_nanos(subscription.heartbeat_interval)),
        };

        // Validate the mode against the fully-joined path so the
        // ON_CHANGE leaf check still works when the subscription
        // splits prefix and tail across `list.prefix` + `path`.
        validate_subscription_mode(mode, subscription, &full_path)?;
        paths.push(parse_supported_path(&full_path)?);

        if mode == gnmi::subscription_list::Mode::Stream {
            // Reject mixed STREAM modes within one SubscriptionList:
            // the v1 dispatch picks SAMPLE *or* ON_CHANGE for the
            // whole task, not per-path. Two same-mode subscriptions
            // are fine.
            match stream_mode {
                None => stream_mode = Some(this_mode),
                Some(existing) if existing == this_mode => {}
                Some(_) => {
                    return Err(Status::unimplemented(
                        "STREAM Subscribe mixes SAMPLE and ON_CHANGE subscriptions; \
                         v1 requires a single mode per stream",
                    ));
                }
            }
        }
    }

    Ok(SubscriptionPlan {
        mode,
        stream_mode,
        paths,
        updates_only: list.updates_only,
        sample_intervals,
        stream_controls: has_stream_controls.then(|| Box::new(stream_controls)),
        encoding,
    })
}

fn validate_subscription_controls(
    list_mode: gnmi::subscription_list::Mode,
    mode: gnmi::SubscriptionMode,
    subscription: &gnmi::Subscription,
) -> Result<(), Status> {
    let nondefault = subscription.suppress_redundant || subscription.heartbeat_interval != 0;
    if matches!(
        list_mode,
        gnmi::subscription_list::Mode::Once | gnmi::subscription_list::Mode::Poll
    ) && nondefault
    {
        return Err(Status::invalid_argument(
            "gNMI suppress_redundant and heartbeat_interval require STREAM",
        ));
    }
    if mode == gnmi::SubscriptionMode::TargetDefined {
        return Ok(());
    }
    if mode == gnmi::SubscriptionMode::OnChange && subscription.suppress_redundant {
        return Err(Status::invalid_argument(
            "gNMI ON_CHANGE suppress_redundant is not supported",
        ));
    }
    let requested = Duration::from_nanos(subscription.heartbeat_interval);
    if subscription.heartbeat_interval != 0
        && !(MIN_PERIODIC_INTERVAL..=MAX_PERIODIC_INTERVAL).contains(&requested)
    {
        return Err(Status::invalid_argument(format!(
            "gNMI heartbeat_interval {}ns is outside supported range \
             [{}ns, {}ns]",
            subscription.heartbeat_interval,
            MIN_PERIODIC_INTERVAL.as_nanos(),
            MAX_PERIODIC_INTERVAL.as_nanos()
        )));
    }
    Ok(())
}

fn validate_subscription_mode(
    list_mode: gnmi::subscription_list::Mode,
    subscription: &gnmi::Subscription,
    full_path: &gnmi::Path,
) -> Result<(), Status> {
    let mode = gnmi::SubscriptionMode::try_from(subscription.mode).map_err(|_| {
        Status::invalid_argument(format!("unknown subscription mode {}", subscription.mode))
    })?;
    match list_mode {
        gnmi::subscription_list::Mode::Once | gnmi::subscription_list::Mode::Poll => {
            if mode == gnmi::SubscriptionMode::OnChange {
                Err(Status::unimplemented(
                    "gNMI Subscribe ON_CHANGE requires STREAM mode",
                ))
            } else {
                Ok(())
            }
        }
        gnmi::subscription_list::Mode::Stream => match mode {
            gnmi::SubscriptionMode::Sample => Ok(()),
            // ADR-0070 deferral, resolved by the ADR-0072 follow-up
            // sprint: v1 supports ON_CHANGE only on the
            // `…/neighbor[neighbor-address=…]/state/session-state`
            // leaf (and its all-neighbors form). Other leaves stay
            // SAMPLE/POLL-only — they need either a separate event
            // source (counters) or a state-source that v1 does not
            // expose on the lifecycle event payload (`enabled`).
            gnmi::SubscriptionMode::OnChange => {
                if !is_on_change_supported_path(full_path) {
                    return Err(Status::unimplemented(
                        "gNMI Subscribe ON_CHANGE in v1 covers only \
                         neighbor[neighbor-address=*]/state/session-state",
                    ));
                }
                Ok(())
            }
            gnmi::SubscriptionMode::TargetDefined => Err(Status::unimplemented(
                "gNMI Subscribe TARGET_DEFINED is not supported",
            )),
        },
    }
}

/// True when `path` (relative or absolute, relying on the prefix
/// joining done elsewhere) selects the
/// `…/neighbor[neighbor-address=…]/state/session-state` leaf — the
/// only ON_CHANGE-supported path in v1.
///
/// Inspects raw `PathElem`s rather than relying on `parse_supported_path`
/// so the check stays in sync with the path parser's wildcard +
/// concrete-address handling (`neighbor-address=*` and no-key both
/// mean all-neighbors).
fn is_on_change_supported_path(path: &gnmi::Path) -> bool {
    let Some(neighbor_pos) = path.elem.iter().position(|e| e.name == "neighbor") else {
        return false;
    };
    let tail = &path.elem[neighbor_pos..];
    // Expect `neighbor[…]/state/session-state` — three elements
    // exactly. A bare `…/neighbor` or `…/neighbor/state` Get-style
    // path is not a leaf, so ON_CHANGE refuses it.
    if tail.len() != 3 {
        return false;
    }
    tail[1].name == "state" && tail[2].name == "session-state"
}

fn combine_paths(prefix: Option<&gnmi::Path>, path: &gnmi::Path) -> Result<gnmi::Path, Status> {
    // `Path.element` is the deprecated legacy string form; we only support `PathElem`.
    #[allow(deprecated)]
    if prefix.is_some_and(|prefix| !prefix.element.is_empty()) || !path.element.is_empty() {
        return Err(Status::invalid_argument(
            "legacy string path elements are not supported; use PathElem",
        ));
    }

    let mut elem = prefix.map_or_else(Vec::new, |prefix| prefix.elem.clone());
    elem.extend(path.elem.clone());
    Ok(gnmi::Path {
        #[allow(deprecated)]
        element: Vec::new(),
        origin: path
            .origin
            .clone()
            .if_empty(prefix.map_or(String::new(), |prefix| prefix.origin.clone())),
        target: path
            .target
            .clone()
            .if_empty(prefix.map_or(String::new(), |prefix| prefix.target.clone())),
        elem,
    })
}

trait EmptyFallback {
    fn if_empty(self, fallback: Self) -> Self;
}

impl EmptyFallback for String {
    fn if_empty(self, fallback: Self) -> Self {
        if self.is_empty() { fallback } else { self }
    }
}

fn parse_supported_path(path: &gnmi::Path) -> Result<SupportedPath, Status> {
    // Reject the deprecated legacy string path form; structured `PathElem` only.
    #[allow(deprecated)]
    if !path.element.is_empty() {
        return Err(Status::invalid_argument(
            "legacy string path elements are not supported; use PathElem",
        ));
    }
    if !path.origin.is_empty() && path.origin != "openconfig" {
        return Err(Status::invalid_argument(format!(
            "unsupported gNMI origin {}",
            path.origin
        )));
    }

    let elem = &path.elem;
    // The shortest supported path reaches the `{global,neighbors}` selector at
    // element index 5 (the `bgp` container is element 4):
    // `network-instances/network-instance/protocols/protocol/bgp/{global,neighbors}`.
    // a subtree Get above `/state` (e.g. `.../bgp/global`) is valid and renders
    // the whole supported subtree, so bound-check per level rather than demanding
    // a full leaf path.
    if elem.len() < 6 {
        return Err(Status::unimplemented("unsupported OpenConfig path"));
    }
    expect_no_keys(&elem[0], "network-instances")?;
    expect_key_alias(
        &elem[1],
        "network-instance",
        "name",
        &[DEFAULT_NETWORK_INSTANCE, "default"],
    )?;
    expect_no_keys(&elem[2], "protocols")?;
    expect_protocol_key(&elem[3])?;
    expect_no_keys(&elem[4], "bgp")?;

    match elem[5].name.as_str() {
        "global" => {
            expect_no_keys(&elem[5], "global")?;
            parse_global_path(&elem[6..])
        }
        "neighbors" => {
            expect_no_keys(&elem[5], "neighbors")?;
            parse_neighbors_path(&elem[6..])
        }
        _ => Err(Status::unimplemented("unsupported OpenConfig BGP path")),
    }
}

fn parse_global_path(tail: &[gnmi::PathElem]) -> Result<SupportedPath, Status> {
    // A bare `.../bgp/global` subtree Get renders both supported global leaves.
    if tail.is_empty() {
        return Ok(SupportedPath::Global { leaf: None });
    }
    expect_no_keys(&tail[0], "state")?;
    let leaf = match tail.get(1).map(|elem| elem.name.as_str()) {
        None => None,
        Some("as") if tail.len() == 2 => Some(GlobalLeaf::As),
        Some("router-id") if tail.len() == 2 => Some(GlobalLeaf::RouterId),
        Some(_) => {
            return Err(Status::unimplemented(
                "unsupported OpenConfig BGP global state path",
            ));
        }
    };
    if let Some(elem) = tail.get(1) {
        ensure_no_extra_leaf_keys(elem)?;
    }
    Ok(SupportedPath::Global { leaf })
}

fn parse_neighbors_path(tail: &[gnmi::PathElem]) -> Result<SupportedPath, Status> {
    // A bare `.../bgp/neighbors` subtree Get renders every neighbor's full
    // supported leaf set.
    if tail.is_empty() {
        return Ok(SupportedPath::AllNeighbors {
            select: NeighborSelect::AllState,
        });
    }
    let neighbor = &tail[0];
    if neighbor.name != "neighbor" {
        return Err(Status::unimplemented(
            "unsupported OpenConfig BGP neighbors path",
        ));
    }
    // `neighbor-address=*` is the explicit wildcard spelling that gnmic
    // and most OpenConfig collectors emit when subscribing to every
    // neighbor; `neighbor` with no keys is the equivalent shorthand.
    // Both map to `AllNeighbors` so collectors can use either form.
    // OpenConfig `inet:ip-address` admits a zone: an IPv6 link-local
    // neighbor is keyed `fe80::1%eth0`, and a bare link-local key is refused
    // like every other neighbor selector.
    let address = match neighbor.key.get("neighbor-address") {
        Some(raw) if raw == "*" => None,
        // An explicit key must name a neighbor: an empty one is malformed,
        // not a wildcard.
        Some(raw) => Some(crate::peer_selector::require_neighbor(
            "neighbor-address key",
            raw,
            "",
            None,
        )?),
        None if neighbor.key.is_empty() => None,
        None => {
            return Err(Status::invalid_argument(
                "neighbor key must be neighbor-address",
            ));
        }
    };
    if neighbor.key.len() > usize::from(!neighbor.key.is_empty()) {
        return Err(Status::invalid_argument(
            "neighbor supports only the neighbor-address key",
        ));
    }

    if tail.len() == 1 {
        // A bare `.../neighbor[addr]` (or `.../neighbors/neighbor`) renders the
        // full supported state leaf set.
        return Ok(match address {
            Some(peer) => SupportedPath::Neighbor {
                peer,
                select: NeighborSelect::AllState,
            },
            None => SupportedPath::AllNeighbors {
                select: NeighborSelect::AllState,
            },
        });
    }
    expect_no_keys(&tail[1], "state")?;
    let select = parse_neighbor_state_leaf(&tail[2..])?;
    Ok(match address {
        Some(peer) => SupportedPath::Neighbor { peer, select },
        None => SupportedPath::AllNeighbors { select },
    })
}

fn parse_neighbor_state_leaf(tail: &[gnmi::PathElem]) -> Result<NeighborSelect, Status> {
    // A bare `.../state` container Get renders the full supported state leaf set.
    if tail.is_empty() {
        return Ok(NeighborSelect::AllState);
    }
    let first = &tail[0];
    match first.name.as_str() {
        "neighbor-address" if tail.len() == 1 => {
            ensure_no_extra_leaf_keys(first)?;
            Ok(NeighborSelect::One(NeighborLeaf::NeighborAddress))
        }
        "enabled" if tail.len() == 1 => {
            ensure_no_extra_leaf_keys(first)?;
            Ok(NeighborSelect::One(NeighborLeaf::Enabled))
        }
        "peer-as" if tail.len() == 1 => {
            ensure_no_extra_leaf_keys(first)?;
            Ok(NeighborSelect::One(NeighborLeaf::PeerAs))
        }
        "local-as" if tail.len() == 1 => {
            ensure_no_extra_leaf_keys(first)?;
            Ok(NeighborSelect::One(NeighborLeaf::LocalAs))
        }
        "session-state" if tail.len() == 1 => {
            ensure_no_extra_leaf_keys(first)?;
            Ok(NeighborSelect::One(NeighborLeaf::SessionState))
        }
        "established-transitions" if tail.len() == 1 => {
            ensure_no_extra_leaf_keys(first)?;
            Ok(NeighborSelect::One(NeighborLeaf::EstablishedTransitions))
        }
        "messages" => {
            expect_no_keys(first, "messages")?;
            parse_neighbor_messages_leaf(&tail[1..])
        }
        _ => Err(Status::unimplemented(
            "unsupported OpenConfig BGP neighbor state path",
        )),
    }
}

fn parse_neighbor_messages_leaf(tail: &[gnmi::PathElem]) -> Result<NeighborSelect, Status> {
    // A bare `.../state/messages` container renders only the message counters,
    // not the whole state subtree.
    if tail.is_empty() {
        return Ok(NeighborSelect::Messages);
    }
    expect_name_no_keys(&tail[0], &["sent", "received"])?;
    match (
        tail[0].name.as_str(),
        tail.get(1).map(|elem| elem.name.as_str()),
    ) {
        // A bare `.../messages/sent` or `.../messages/received` container renders
        // only that direction's counters.
        ("sent", None) => Ok(NeighborSelect::MessagesSent),
        ("received", None) => Ok(NeighborSelect::MessagesReceived),
        ("sent", Some("UPDATE")) if tail.len() == 2 => {
            ensure_no_extra_leaf_keys(&tail[1])?;
            Ok(NeighborSelect::One(NeighborLeaf::UpdatesSent))
        }
        ("received", Some("UPDATE")) if tail.len() == 2 => {
            ensure_no_extra_leaf_keys(&tail[1])?;
            Ok(NeighborSelect::One(NeighborLeaf::UpdatesReceived))
        }
        ("sent", Some("NOTIFICATION")) if tail.len() == 2 => {
            ensure_no_extra_leaf_keys(&tail[1])?;
            Ok(NeighborSelect::One(NeighborLeaf::NotificationsSent))
        }
        ("received", Some("NOTIFICATION")) if tail.len() == 2 => {
            ensure_no_extra_leaf_keys(&tail[1])?;
            Ok(NeighborSelect::One(NeighborLeaf::NotificationsReceived))
        }
        _ => Err(Status::unimplemented(
            "unsupported OpenConfig BGP neighbor message counter path",
        )),
    }
}

fn expect_no_keys(elem: &gnmi::PathElem, name: &str) -> Result<(), Status> {
    if elem.name != name {
        return Err(Status::unimplemented("unsupported OpenConfig path"));
    }
    ensure_no_extra_leaf_keys(elem)
}

fn expect_name_no_keys(elem: &gnmi::PathElem, names: &[&str]) -> Result<(), Status> {
    if !names.contains(&elem.name.as_str()) {
        return Err(Status::unimplemented("unsupported OpenConfig path"));
    }
    ensure_no_extra_leaf_keys(elem)
}

fn expect_key_alias(
    elem: &gnmi::PathElem,
    name: &str,
    key: &str,
    values: &[&str],
) -> Result<(), Status> {
    if elem.name != name {
        return Err(Status::unimplemented("unsupported OpenConfig path"));
    }
    if elem.key.len() != 1 || !elem.key.contains_key(key) {
        return Err(Status::invalid_argument(format!(
            "{name} requires only the {key} key",
        )));
    }
    let value = &elem.key[key];
    if values.iter().any(|candidate| value == candidate) {
        Ok(())
    } else {
        Err(Status::not_found(format!(
            "{name}[{key}={value}] is not present",
        )))
    }
}

fn expect_protocol_key(elem: &gnmi::PathElem) -> Result<(), Status> {
    if elem.name != "protocol" {
        return Err(Status::unimplemented("unsupported OpenConfig path"));
    }
    if elem.key.len() != 2 || !elem.key.contains_key("identifier") || !elem.key.contains_key("name")
    {
        return Err(Status::invalid_argument(
            "protocol requires identifier and name keys",
        ));
    }
    let identifier = &elem.key["identifier"];
    if !matches!(
        identifier.as_str(),
        "BGP" | "openconfig-policy-types:BGP" | "oc-pol-types:BGP"
    ) {
        return Err(Status::not_found(format!(
            "protocol identifier {identifier} is not present",
        )));
    }
    let name = &elem.key["name"];
    if name != DEFAULT_PROTOCOL_NAME {
        return Err(Status::not_found(format!(
            "protocol name {name} is not present"
        )));
    }
    Ok(())
}

fn ensure_no_extra_leaf_keys(elem: &gnmi::PathElem) -> Result<(), Status> {
    if elem.key.is_empty() {
        Ok(())
    } else {
        Err(Status::invalid_argument(format!(
            "{} does not accept keys",
            elem.name
        )))
    }
}

fn render_global_updates(
    asn: u32,
    router_id: &str,
    leaf: Option<GlobalLeaf>,
    encoding: gnmi::Encoding,
) -> Vec<gnmi::Update> {
    let as_update = || leaf_update(global_leaf_path("as"), &LeafValue::U32(asn), encoding);
    let router_id_update = || {
        leaf_update(
            global_leaf_path("router-id"),
            &LeafValue::Str(router_id.to_string()),
            encoding,
        )
    };
    match leaf {
        Some(GlobalLeaf::As) => vec![as_update()],
        Some(GlobalLeaf::RouterId) => vec![router_id_update()],
        None => vec![as_update(), router_id_update()],
    }
}

/// Get-path neighbor rendering: an absent neighbor is `NOT_FOUND`. Subscribe
/// intentionally diverges (empty snapshot, keeps streaming) — see
/// `GnmiService::render_subscription_query` for the rationale.
fn render_neighbor_updates(
    peers: &[PeerInfo],
    local_as: u32,
    key: &PeerKey,
    select: NeighborSelect,
    encoding: gnmi::Encoding,
) -> Result<Vec<gnmi::Update>, Status> {
    let peer = peers
        .iter()
        .find(|peer| peer_info_key(peer) == *key)
        .ok_or_else(|| Status::not_found(format!("neighbor {key} not found")))?;
    render_one_neighbor_updates(peer, local_as, select, encoding, None)
}

fn render_one_neighbor_updates(
    peer: &PeerInfo,
    local_as: u32,
    select: NeighborSelect,
    encoding: gnmi::Encoding,
    mut unknown: Option<&mut UnknownPaths>,
) -> Result<Vec<gnmi::Update>, Status> {
    let key = peer_info_key(peer);
    let mut updates = Vec::new();
    for leaf in select.leaves() {
        if peer.stale && leaf.requires_session(peer) {
            let Some(unknown) = unknown.as_deref_mut() else {
                return Err(Status::unavailable(format!(
                    "neighbor {key} session observation is unavailable"
                )));
            };
            unknown.insert(CanonicalPath::from(&neighbor_leaf_path(&key, leaf)));
        } else if let Some(value) = neighbor_leaf_value(peer, local_as, leaf) {
            updates.push(leaf_update(
                neighbor_leaf_path(&key, leaf),
                &value,
                encoding,
            ));
        }
    }
    Ok(updates)
}

/// A leaf's value, `None` when the neighbor has none to report.
fn neighbor_leaf_value(peer: &PeerInfo, local_as: u32, leaf: NeighborLeaf) -> Option<LeafValue> {
    Some(match leaf {
        NeighborLeaf::NeighborAddress => LeafValue::Str(peer_info_key(peer).label()),
        NeighborLeaf::Enabled => LeafValue::Bool(peer.enabled),
        // A configured number is the peer's AS. With `remote_asn = "external"`
        // or `"internal"` the AS is the one the session negotiated, and there
        // is none while the session is down: the leaf is absent, never 0.
        NeighborLeaf::PeerAs => LeafValue::U32(match peer.remote_asn_mode {
            crate::peer_types::RemoteAsnMode::Numeric => peer.remote_asn,
            crate::peer_types::RemoteAsnMode::External
            | crate::peer_types::RemoteAsnMode::Internal => peer.negotiated_remote_asn?,
        }),
        // Session effective local AS: per-neighbor/peer-group `local_asn`
        // override when set, otherwise `[global].asn`.
        NeighborLeaf::LocalAs => LeafValue::U32(peer.local_asn.unwrap_or(local_as)),
        NeighborLeaf::SessionState => LeafValue::Str(session_state_name(peer.state).to_string()),
        // `flap_count` counts transitions out of Established. Every ended
        // session entered Established first, so transitions into Established
        // are that count plus one while the current session is Established.
        NeighborLeaf::EstablishedTransitions => LeafValue::U64(
            peer.flap_count
                .saturating_add(u64::from(peer.state == SessionState::Established)),
        ),
        NeighborLeaf::UpdatesSent => LeafValue::U64(peer.updates_sent),
        NeighborLeaf::UpdatesReceived => LeafValue::U64(peer.updates_received),
        NeighborLeaf::NotificationsSent => LeafValue::U64(peer.notifications_sent),
        NeighborLeaf::NotificationsReceived => LeafValue::U64(peer.notifications_received),
    })
}

fn session_state_name(state: SessionState) -> &'static str {
    match state {
        SessionState::Idle => "IDLE",
        SessionState::Connect => "CONNECT",
        SessionState::Active => "ACTIVE",
        SessionState::OpenSent => "OPENSENT",
        SessionState::OpenConfirm => "OPENCONFIRM",
        SessionState::Established => "ESTABLISHED",
    }
}

enum SessionStateObservation {
    Update(gnmi::Update),
    Delete(gnmi::Path),
}

/// Classify one live session event as a leaf Update or authoritative
/// peer-removal delete, returning `None` when it is outside the plan's peer
/// scope or does not change the supported leaf.
fn build_session_state_on_change(
    plan: &SubscriptionPlan,
    event: &SessionEvent,
) -> Option<SessionStateObservation> {
    // NOTIFICATION events do not carry a session-state transition.
    let SessionEvent::Lifecycle(event) = event else {
        return None;
    };
    // A pending collision does not change the managed neighbor's state.
    if event.session_role.as_deref() == Some("inbound_candidate") {
        return None;
    }
    let label = event.peer_label.as_deref();
    // The paths served here are those of the global table.
    if PeerKey::label_vrf(label).is_some() {
        return None;
    }
    let interface = PeerKey::label_interface(label).to_string();
    let peer = PeerKey::new(event.peer, Some(interface), None);
    let targets_peer = plan.paths.iter().any(|query| match query {
        SupportedPath::Neighbor { peer: key, .. } => *key == peer,
        SupportedPath::AllNeighbors { .. } => true,
        SupportedPath::Global { .. } => false,
    });
    if !targets_peer {
        return None;
    }
    let path = neighbor_leaf_path(&peer, NeighborLeaf::SessionState);
    if event.event_type == SessionLifecycleEventType::PeerRemoved {
        return Some(SessionStateObservation::Delete(path));
    }
    let new_state = event.new_state?;
    let update = leaf_update(
        path,
        &LeafValue::Str(session_state_name(new_state).to_string()),
        plan.encoding,
    );
    Some(SessionStateObservation::Update(update))
}

fn global_leaf_path(leaf: &str) -> gnmi::Path {
    mounted_path(&[pe("bgp"), pe("global"), pe("state"), pe(leaf)])
}

/// The configured identity of a peer snapshot row.
fn peer_info_key(peer: &PeerInfo) -> PeerKey {
    peer.key()
}

/// A neighbor leaf path keyed by the neighbor's address, scoped as
/// `address%interface` for an IPv6 link-local neighbor.
fn neighbor_leaf_path(peer: &PeerKey, leaf: NeighborLeaf) -> gnmi::Path {
    let mut elems = vec![
        pe("bgp"),
        pe("neighbors"),
        keyed_pe("neighbor", "neighbor-address", &peer.label()),
        pe("state"),
    ];
    match leaf {
        NeighborLeaf::NeighborAddress => elems.push(pe("neighbor-address")),
        NeighborLeaf::Enabled => elems.push(pe("enabled")),
        NeighborLeaf::PeerAs => elems.push(pe("peer-as")),
        NeighborLeaf::LocalAs => elems.push(pe("local-as")),
        NeighborLeaf::SessionState => elems.push(pe("session-state")),
        NeighborLeaf::EstablishedTransitions => elems.push(pe("established-transitions")),
        NeighborLeaf::UpdatesSent => {
            elems.push(pe("messages"));
            elems.push(pe("sent"));
            elems.push(pe("UPDATE"));
        }
        NeighborLeaf::UpdatesReceived => {
            elems.push(pe("messages"));
            elems.push(pe("received"));
            elems.push(pe("UPDATE"));
        }
        NeighborLeaf::NotificationsSent => {
            elems.push(pe("messages"));
            elems.push(pe("sent"));
            elems.push(pe("NOTIFICATION"));
        }
        NeighborLeaf::NotificationsReceived => {
            elems.push(pe("messages"));
            elems.push(pe("received"));
            elems.push(pe("NOTIFICATION"));
        }
    }
    mounted_path(&elems)
}

fn mounted_path(tail: &[gnmi::PathElem]) -> gnmi::Path {
    let mut elem = vec![
        pe("network-instances"),
        keyed_pe("network-instance", "name", DEFAULT_NETWORK_INSTANCE),
        pe("protocols"),
        protocol_pe(),
    ];
    elem.extend_from_slice(tail);
    gnmi::Path {
        #[allow(deprecated)]
        element: Vec::new(),
        origin: String::new(),
        elem,
        target: String::new(),
    }
}

fn pe(name: &str) -> gnmi::PathElem {
    gnmi::PathElem {
        name: name.to_string(),
        key: HashMap::new(),
    }
}

fn keyed_pe(name: &str, key: &str, value: &str) -> gnmi::PathElem {
    gnmi::PathElem {
        name: name.to_string(),
        key: HashMap::from([(key.to_string(), value.to_string())]),
    }
}

fn protocol_pe() -> gnmi::PathElem {
    // `protocol[identifier=BGP][name=BGP]` is hardcoded: rustbgpd runs a single,
    // conventionally-named BGP instance, so the protocol name is always `BGP`.
    gnmi::PathElem {
        name: "protocol".to_string(),
        key: HashMap::from([
            ("identifier".to_string(), "BGP".to_string()),
            ("name".to_string(), DEFAULT_PROTOCOL_NAME.to_string()),
        ]),
    }
}

/// A typed `OpenConfig` leaf value, carried until it is JSON-encoded for the
/// requested gNMI encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LeafValue {
    /// A JSON-string leaf (`router-id`, `neighbor-address`, `session-state`).
    Str(String),
    /// A uint32 leaf rendered as a bare JSON number (`as`, `peer-as`, `local-as`).
    U32(u32),
    /// A uint64 leaf; RFC7951 requires uint64/int64 to be JSON *strings*
    /// (`established-transitions`, the `messages` counters).
    U64(u64),
    /// A boolean leaf rendered as a JSON literal (`enabled`).
    Bool(bool),
}

impl LeafValue {
    /// Render this leaf as a single RFC7951 JSON value (the form used by both
    /// `JSON_IETF` and, for this small scalar set, `JSON`).
    fn to_json_bytes(&self) -> Vec<u8> {
        match self {
            LeafValue::Str(value) => json_quote(value).into_bytes(),
            LeafValue::U32(value) => value.to_string().into_bytes(),
            // RFC7951: 64-bit integers are encoded as JSON strings.
            LeafValue::U64(value) => format!("\"{value}\"").into_bytes(),
            LeafValue::Bool(value) => if *value { "true" } else { "false" }
                .to_string()
                .into_bytes(),
        }
    }
}

/// Quote and escape a string as a JSON string literal.
fn json_quote(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                // `write!` to a String is infallible.
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct CanonicalPath {
    origin: String,
    target: String,
    element: Vec<String>,
    elem: Vec<(String, Vec<(String, String)>)>,
}

#[derive(Default)]
struct SampleValueCache(HashMap<CanonicalPath, gnmi::TypedValue>);

/// The `peer-as` leaves one `SAMPLE` subscription path delivered and the
/// collector still holds. `peer-as` is the one neighbor leaf that can
/// vanish while its neighbor stays (an `external`/`internal` neighbor whose
/// session went down), and a `SAMPLE` tick that merely omits it would leave
/// the last AS in the collector's tree.
#[derive(Clone, Default)]
struct DeliveredPeerAs(HashMap<CanonicalPath, gnmi::Path>);

impl DeliveredPeerAs {
    /// One rendering of the path: `source` is everything it rendered and
    /// `sent` what went out. Delete only delivered leaves known to be absent.
    fn track(
        &mut self,
        source: &[gnmi::Update],
        sent: &[gnmi::Update],
        unknown: &UnknownPaths,
    ) -> Vec<gnmi::Path> {
        let peer_as = |updates: &[gnmi::Update]| {
            updates
                .iter()
                .filter_map(|update| update.path.as_ref())
                .filter(|path| path.elem.last().is_some_and(|elem| elem.name == "peer-as"))
                .map(|path| (CanonicalPath::from(path), path.clone()))
                .collect::<HashMap<_, _>>()
        };
        let present = peer_as(source);
        let mut deletes = Vec::new();
        self.0.retain(|identity, path| {
            let kept = present.contains_key(identity) || unknown.contains(identity);
            if !kept {
                deletes.push(path.clone());
            }
            kept
        });
        self.0.extend(peer_as(sent));
        deletes
    }
}

fn filter_sample_source_updates(
    updates: Vec<gnmi::Update>,
    force: bool,
    cache: Option<&mut SampleValueCache>,
    unknown: &UnknownPaths,
) -> Vec<gnmi::Update> {
    let Some(cache) = cache else {
        return updates;
    };
    let mut filtered = Vec::with_capacity(updates.len());
    let mut current = HashMap::with_capacity(updates.len());
    for update in updates {
        let emit = match (update.path.as_ref(), update.val.as_ref()) {
            (Some(path), Some(value)) => {
                let identity = CanonicalPath::from(path);
                let changed = cache.0.get(&identity) != Some(value);
                current.insert(identity, value.clone());
                force || changed
            }
            _ => true,
        };
        if emit {
            filtered.push(update);
        }
    }
    // Carry forward only previously known values, even on a forced heartbeat.
    current.extend(unknown.iter().filter_map(|path| cache.0.remove_entry(path)));
    cache.0 = current;
    filtered
}

impl From<&gnmi::Path> for CanonicalPath {
    fn from(path: &gnmi::Path) -> Self {
        let elem = path
            .elem
            .iter()
            .map(|elem| {
                let mut keys = elem
                    .key
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect::<Vec<_>>();
                keys.sort_unstable();
                (elem.name.clone(), keys)
            })
            .collect();
        Self {
            origin: path.origin.clone(),
            target: path.target.clone(),
            #[allow(deprecated)]
            element: path.element.clone(),
            elem,
        }
    }
}

fn due_paths_cover(plan: &SubscriptionPlan, due: &[usize], identity: &CanonicalPath) -> bool {
    due.iter().any(|index| match &plan.paths[*index] {
        SupportedPath::Neighbor { peer, .. } => {
            identity == &CanonicalPath::from(&neighbor_leaf_path(peer, NeighborLeaf::SessionState))
        }
        SupportedPath::AllNeighbors { .. } => true,
        SupportedPath::Global { .. } => false,
    })
}

fn update_paths(responses: &[gnmi::SubscribeResponse]) -> HashMap<CanonicalPath, gnmi::Path> {
    responses
        .iter()
        .filter_map(|response| match response.response.as_ref() {
            Some(gnmi::subscribe_response::Response::Update(notification)) => Some(notification),
            _ => None,
        })
        .flat_map(|notification| &notification.update)
        .filter_map(|update| update.path.as_ref())
        .map(|path| (CanonicalPath::from(path), path.clone()))
        .collect()
}

/// Collapse duplicate fully resolved paths within one Notification. The first
/// path position is stable, while the final rendered Update supplies its value.
fn deduplicate_paths(paths: Vec<gnmi::Path>) -> Vec<gnmi::Path> {
    let mut seen = std::collections::HashSet::with_capacity(paths.len());
    paths
        .into_iter()
        .filter(|path| seen.insert(CanonicalPath::from(path)))
        .collect()
}

fn deduplicate_update_paths(updates: Vec<gnmi::Update>) -> Vec<gnmi::Update> {
    let mut positions = HashMap::with_capacity(updates.len());
    let mut output: Vec<gnmi::Update> = Vec::with_capacity(updates.len());
    for update in updates {
        if let Some(path) = update.path.as_ref() {
            let identity = CanonicalPath::from(path);
            if let Some(index) = positions.get(&identity).copied() {
                output[index] = update;
                continue;
            }
            positions.insert(identity, output.len());
        }
        output.push(update);
    }
    output
}

fn leaf_update(path: gnmi::Path, value: &LeafValue, encoding: gnmi::Encoding) -> gnmi::Update {
    let json = value.to_json_bytes();
    // The requested encoding selects which `TypedValue` oneof carries the leaf:
    // a Get for JSON_IETF/JSON must return RFC7951/JSON bytes, not the scalar
    // PROTO oneof variants (string_val/uint_val/bool_val).
    let typed = match encoding {
        gnmi::Encoding::JsonIetf => gnmi::typed_value::Value::JsonIetfVal(json),
        _ => gnmi::typed_value::Value::JsonVal(json),
    };
    gnmi::Update {
        path: Some(path),
        // `value` is the deprecated pre-`TypedValue` field; we populate `val`.
        #[allow(deprecated)]
        value: None,
        val: Some(gnmi::TypedValue { value: Some(typed) }),
        duplicates: 0,
    }
}

fn update_response(updates: Vec<gnmi::Update>, delete: Vec<gnmi::Path>) -> gnmi::SubscribeResponse {
    gnmi::SubscribeResponse {
        response: Some(gnmi::subscribe_response::Response::Update(
            gnmi::Notification {
                timestamp: now_nanos(),
                update: updates,
                delete,
                ..Default::default()
            },
        )),
        ..Default::default()
    }
}

fn sync_response() -> gnmi::SubscribeResponse {
    gnmi::SubscribeResponse {
        response: Some(gnmi::subscribe_response::Response::SyncResponse(true)),
        extension: Vec::new(),
    }
}

fn now_nanos() -> i64 {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

#[tonic::async_trait]
impl gnmi::g_nmi_server::GNmi for GnmiService {
    async fn capabilities(
        &self,
        _request: Request<gnmi::CapabilityRequest>,
    ) -> Result<Response<gnmi::CapabilityResponse>, Status> {
        Ok(Response::new(gnmi::CapabilityResponse {
            supported_models: supported_models(),
            supported_encodings: supported_encodings(),
            g_nmi_version: GNMI_VERSION.to_string(),
            extension: Vec::new(),
        }))
    }

    async fn get(
        &self,
        request: Request<gnmi::GetRequest>,
    ) -> Result<Response<gnmi::GetResponse>, Status> {
        Ok(Response::new(self.render_get(request.into_inner()).await?))
    }

    async fn set(
        &self,
        request: Request<gnmi::SetRequest>,
    ) -> Result<Response<gnmi::SetResponse>, Status> {
        set_request_summary(&request, gnmi_set_summary(request.get_ref()));
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let Some(set_handler) = &self.set_handler else {
            return Err(Status::unimplemented("gNMI Set is not supported"));
        };
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let transaction = normalize_set_request(request.into_inner())?;
        // The bridge applies the whole request as one candidate config through
        // the transaction controller, so Set is all-or-nothing (as the gNMI
        // spec requires): a failed transaction surfaces as a gRPC error and no
        // SetResponse is returned. Per-op results built from the request are
        // therefore only ever sent when every operation was applied — partial
        // apply is unrepresentable by construction, not misreported.
        let mut response = set_response_from_operations(&transaction.operations);
        let (context, _attachment) =
            OwnedRuntimeConfigRequestContext::unary_with_principal(principal);
        let outcome = set_handler(transaction, context)
            .await
            .map_err(crate::server::GnmiSetError::into_status)?;
        response.timestamp = now_nanos();
        response.extension = outcome.extensions;
        Ok(Response::new(response))
    }

    type SubscribeStream = SubscribeStream;

    async fn subscribe(
        &self,
        request: Request<tonic::Streaming<gnmi::SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        Ok(Response::new(
            self.subscribe_from_stream(request.into_inner()).await?,
        ))
    }
}

/// The rows gNMI can key: every one but an unbound interface-only
/// neighbor's. The paths are those of the global table, so a neighbor in a
/// VRF has none.
fn addressed_peers(mut peers: Vec<PeerInfo>) -> Vec<PeerInfo> {
    peers.retain(|peer| {
        peer.vrf.is_none()
            && peer
                .interface_only
                .as_ref()
                .is_none_or(|state| state.learned_address.is_some())
    });
    peers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::peer_info;
    use gnmi::g_nmi_server::GNmi as _;
    use std::net::IpAddr;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    /// The producer drops its sender on the shutdown signal, so a response
    /// stream can see that signal only after its own shutdown check. Repeated
    /// for every remaining task budget: closing the channel spends budget too.
    #[tokio::test]
    async fn shutdown_between_polls_still_ends_the_stream_with_its_status() {
        use tokio_stream::StreamExt as _;

        for spent in 0..128 {
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let (tx, rx) = subscribe_channel(1);
            let mut stream = ShutdownSubscribeStream::new(rx, Some(stopped));
            let mut signal =
                std::mem::replace(&mut stream.shutdown, Box::pin(std::future::ready(())));
            let mut tx = Some(tx);
            stream.shutdown = Box::pin(std::future::poll_fn(move |cx| {
                let polled = signal.as_mut().poll(cx);
                if tx.take().is_some() {
                    assert!(polled.is_pending());
                    stop.send(true).unwrap();
                }
                polled
            }));

            tokio::task::yield_now().await; // Start with a fresh budget.
            for _ in 0..spent {
                tokio::task::consume_budget().await;
            }
            let status = stream
                .next()
                .await
                .expect("stream ended without the shutdown status")
                .unwrap_err();
            assert_eq!(status.code(), tonic::Code::Unavailable, "spent {spent}");
            assert!(stream.next().await.is_none());
        }
    }

    /// `watch` wakes its waiters in groups, one after another. A producer in
    /// an early group can drop its sender while the response stream's own
    /// waiter still reads as pending. The waker here runs inside that window.
    /// Groups are random, so repeat until every order has occurred.
    #[test]
    fn producer_woken_before_the_stream_still_ends_it_with_the_shutdown_status() {
        type Polled = Poll<Option<Result<gnmi::SubscribeResponse, Status>>>;
        struct ProducerExit {
            tx: Mutex<Option<SubscribeSender>>,
            stream: Mutex<ShutdownSubscribeStream>,
            polled: Mutex<Option<Polled>>,
        }
        impl std::task::Wake for ProducerExit {
            fn wake(self: Arc<Self>) {
                self.tx.lock().unwrap().take();
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let polled = Pin::new(&mut *self.stream.lock().unwrap()).poll_next(&mut cx);
                *self.polled.lock().unwrap() = Some(polled);
            }
        }

        for _ in 0..64 {
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let (tx, rx) = subscribe_channel(1);
            let mut producer = std::pin::pin!(crate::server::await_shutdown(stopped.clone()));
            let mut stream = ShutdownSubscribeStream::new(rx, Some(stopped));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(Pin::new(&mut stream).poll_next(&mut cx).is_pending());
            let exit = Arc::new(ProducerExit {
                tx: Mutex::new(Some(tx)),
                stream: Mutex::new(stream),
                polled: Mutex::new(None),
            });
            let waker = std::task::Waker::from(Arc::clone(&exit));
            let mut cx = Context::from_waker(&waker);
            assert!(producer.as_mut().poll(&mut cx).is_pending());

            stop.send(true).unwrap();

            match exit.polled.lock().unwrap().take() {
                Some(Poll::Ready(Some(Err(status)))) => {
                    assert_eq!(status.code(), tonic::Code::Unavailable);
                }
                other => panic!("stream ended without the shutdown status: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn stream_end_without_shutdown_stays_clean() {
        use tokio_stream::StreamExt as _;

        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let (tx, rx) = subscribe_channel(1);
        let mut stream = ShutdownSubscribeStream::new(rx, Some(stopped));
        drop(tx);
        assert!(stream.next().await.is_none());
    }

    fn test_service(peers: Vec<PeerInfo>) -> GnmiService {
        GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = peers.clone();
            async move { Ok(peers) }
        })
    }

    fn test_peer(address: IpAddr) -> PeerInfo {
        let mut peer = peer_info(address);
        peer.add_path_send_max = 1;
        peer.updates_received = 11;
        peer.updates_sent = 12;
        peer.notifications_received = 2;
        peer.notifications_sent = 3;
        peer.flap_count = 4;
        peer
    }

    fn get_request(path: gnmi::Path) -> Request<gnmi::GetRequest> {
        Request::new(gnmi::GetRequest {
            prefix: None,
            path: vec![path],
            r#type: gnmi::get_request::DataType::State as i32,
            encoding: gnmi::Encoding::JsonIetf as i32,
            use_models: Vec::new(),
            extension: Vec::new(),
        })
    }

    /// Decode each leaf's `JSON_IETF` value (the encoding used by `get_request`)
    /// into its raw JSON text.
    fn json_ietf_values(response: &gnmi::GetResponse) -> Vec<String> {
        response
            .notification
            .iter()
            .flat_map(|notification| &notification.update)
            .map(
                |update| match update.val.as_ref().unwrap().value.as_ref().unwrap() {
                    gnmi::typed_value::Value::JsonIetfVal(bytes) => {
                        String::from_utf8(bytes.clone()).unwrap()
                    }
                    other => panic!("expected json_ietf_val, got {other:?}"),
                },
            )
            .collect()
    }

    fn subscription_list(
        mode: gnmi::subscription_list::Mode,
        subscription_mode: gnmi::SubscriptionMode,
        path: gnmi::Path,
    ) -> gnmi::SubscriptionList {
        gnmi::SubscriptionList {
            prefix: None,
            subscription: vec![gnmi::Subscription {
                path: Some(path),
                mode: subscription_mode as i32,
                sample_interval: 0,
                suppress_redundant: false,
                heartbeat_interval: 0,
            }],
            qos: None,
            mode: mode as i32,
            allow_aggregation: false,
            use_models: Vec::new(),
            encoding: gnmi::Encoding::JsonIetf as i32,
            updates_only: false,
        }
    }

    fn relative_path(names: &[&str]) -> gnmi::Path {
        gnmi::Path {
            #[allow(deprecated)]
            element: Vec::new(),
            origin: String::new(),
            target: String::new(),
            elem: names.iter().map(|name| pe(name)).collect(),
        }
    }

    fn set_update(path: gnmi::Path, json: &[u8]) -> gnmi::Update {
        gnmi::Update {
            path: Some(path),
            #[allow(deprecated)]
            value: None,
            val: Some(gnmi::TypedValue {
                value: Some(gnmi::typed_value::Value::JsonIetfVal(json.to_vec())),
            }),
            duplicates: 0,
        }
    }

    fn empty_typed_set_update(path: gnmi::Path) -> gnmi::Update {
        gnmi::Update {
            path: Some(path),
            #[allow(deprecated)]
            value: None,
            val: Some(gnmi::TypedValue { value: None }),
            duplicates: 0,
        }
    }

    fn commit_extension(action: crate::gnmi_ext::commit::Action) -> crate::gnmi_ext::Extension {
        crate::gnmi_ext::Extension {
            ext: Some(crate::gnmi_ext::extension::Ext::Commit(
                crate::gnmi_ext::Commit {
                    id: "deploy-42".to_string(),
                    action: Some(action),
                },
            )),
        }
    }

    #[tokio::test]
    async fn capabilities_advertises_version_models_and_encodings() {
        let response = test_service(Vec::new())
            .capabilities(Request::new(gnmi::CapabilityRequest {
                extension: Vec::new(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.g_nmi_version, GNMI_VERSION);
        assert_eq!(
            response.supported_encodings,
            vec![gnmi::Encoding::Json as i32, gnmi::Encoding::JsonIetf as i32]
        );
        let model_names = response
            .supported_models
            .iter()
            .map(|model| model.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            model_names,
            vec![
                "openconfig-network-instance",
                "openconfig-bgp",
                "openconfig-policy-types"
            ]
        );
        let model_versions = response
            .supported_models
            .iter()
            .map(|model| {
                (
                    model.name.as_str(),
                    model.organization.as_str(),
                    model.version.as_str(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            model_versions,
            vec![
                (
                    "openconfig-network-instance",
                    "OpenConfig working group",
                    "4.7.0"
                ),
                ("openconfig-bgp", "OpenConfig working group", "9.9.1"),
                (
                    "openconfig-policy-types",
                    "OpenConfig working group",
                    "3.3.0"
                )
            ]
        );
    }

    #[tokio::test]
    async fn get_rejects_empty_path_list() {
        let get_err = test_service(Vec::new())
            .get(Request::new(gnmi::GetRequest {
                prefix: None,
                path: Vec::new(),
                r#type: gnmi::get_request::DataType::State as i32,
                encoding: gnmi::Encoding::JsonIetf as i32,
                use_models: Vec::new(),
                extension: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(get_err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn set_is_stably_closed() {
        let err = test_service(Vec::new())
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: Vec::new(),
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        assert!(err.message().contains("not supported"));
    }

    #[tokio::test]
    async fn set_with_hook_normalizes_operations_and_builds_response() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let hook_captured = Arc::clone(&captured);
        let hook: crate::server::GnmiSetFn = Arc::new(move |transaction, context| {
            assert!(
                context
                    .response_attached()
                    .load(std::sync::atomic::Ordering::Acquire)
            );
            assert_eq!(
                context.principal().map(|principal| &**principal),
                Some("gnmi-operator")
            );
            hook_captured.lock().unwrap().push(transaction);
            Box::pin(async { Ok(crate::server::GnmiSetOutcome::default()) })
        });
        let prefix = mounted_path(&[]);
        let mut request = Request::new(gnmi::SetRequest {
            prefix: Some(prefix.clone()),
            delete: vec![relative_path(&["neighbors"])],
            replace: vec![set_update(
                relative_path(&["neighbors", "neighbor", "config", "description"]),
                br#""ixp client""#,
            )],
            update: vec![set_update(
                relative_path(&["neighbors", "neighbor", "config", "peer-group"]),
                br#""rs-clients""#,
            )],
            extension: Vec::new(),
            union_replace: Vec::new(),
        });
        request
            .extensions_mut()
            .insert(crate::authz::ResolvedPrincipal::new("gnmi-operator"));
        let response = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(request)
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.response.len(), 3);
        assert_eq!(
            response.response[0].op,
            gnmi::update_result::Operation::Delete as i32
        );
        assert_eq!(
            response.response[1].op,
            gnmi::update_result::Operation::Replace as i32
        );
        assert_eq!(
            response.response[2].op,
            gnmi::update_result::Operation::Update as i32
        );
        assert!(response.prefix.is_none());
        assert_eq!(response.extension.len(), 0);

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let transaction = &captured[0];
        assert_eq!(transaction.prefix, Some(prefix));
        assert!(transaction.commit_action.is_none());
        assert_eq!(transaction.operations.len(), 3);
        match &transaction.operations[0] {
            crate::server::GnmiSetOperation::Delete(path) => {
                assert_eq!(path.elem[0].name, "network-instances");
                assert_eq!(path.elem.last().unwrap().name, "neighbors");
            }
            _ => panic!("expected delete operation"),
        }
        match &transaction.operations[1] {
            crate::server::GnmiSetOperation::Replace(update) => {
                assert_eq!(
                    update.path.as_ref().unwrap().elem.last().unwrap().name,
                    "description"
                );
            }
            _ => panic!("expected replace operation"),
        }
        match &transaction.operations[2] {
            crate::server::GnmiSetOperation::Update(update) => {
                assert_eq!(
                    update.path.as_ref().unwrap().elem.last().unwrap().name,
                    "peer-group"
                );
            }
            _ => panic!("expected update operation"),
        }
    }

    #[tokio::test]
    async fn set_cancellation_detaches_but_does_not_cancel_daemon_hook() {
        let (started, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let daemon_release = Arc::clone(&release);
        let (continued, mut continued_rx) = tokio::sync::mpsc::unbounded_channel();
        let hook: crate::server::GnmiSetFn = Arc::new(move |_, context| {
            let attached = context.response_attached();
            let started = started.clone();
            let daemon_release = Arc::clone(&daemon_release);
            let continued = continued.clone();
            Box::pin(async move {
                tokio::spawn(async move {
                    assert!(attached.load(Ordering::Acquire));
                    started.send(Arc::clone(&attached)).unwrap();
                    daemon_release.acquire().await.unwrap().forget();
                    assert!(!attached.load(Ordering::Acquire));
                    continued.send(()).unwrap();
                    Ok(crate::server::GnmiSetOutcome::default())
                })
                .await
                .unwrap()
            })
        });
        let service = test_service(Vec::new()).with_set_handler(Some(hook));
        let rpc = tokio::spawn(async move {
            service
                .set(Request::new(gnmi::SetRequest {
                    prefix: Some(mounted_path(&[])),
                    delete: vec![relative_path(&["neighbors"])],
                    replace: Vec::new(),
                    update: Vec::new(),
                    extension: Vec::new(),
                    union_replace: Vec::new(),
                }))
                .await
        });
        let attached = started_rx.recv().await.unwrap();
        assert!(attached.load(Ordering::Acquire));
        rpc.abort();
        assert!(rpc.await.unwrap_err().is_cancelled());
        assert!(!attached.load(Ordering::Acquire));
        release.add_permits(1);
        continued_rx.recv().await.unwrap();
    }

    #[tokio::test]
    async fn set_rejects_union_replace_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("union_replace must reject before invoking the hook");
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: Vec::new(),
                union_replace: vec![set_update(relative_path(&["bgp"]), b"{}")],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        assert!(err.message().contains("union_replace"));
    }

    #[tokio::test]
    async fn set_rejects_empty_request_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("empty Set request must reject before invoking the hook");
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: Vec::new(),
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("requires at least one"));
    }

    #[tokio::test]
    async fn set_with_commit_request_forwards_confirmed_apply_action() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let hook_captured = Arc::clone(&captured);
        let hook: crate::server::GnmiSetFn = Arc::new(move |transaction, _context| {
            hook_captured.lock().unwrap().push(transaction);
            Box::pin(async { Ok(crate::server::GnmiSetOutcome::default()) })
        });
        let response = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: vec![set_update(relative_path(&["bgp"]), b"{}")],
                extension: vec![commit_extension(crate::gnmi_ext::commit::Action::Commit(
                    crate::gnmi_ext::CommitRequest {
                        rollback_duration: Some(::prost_types::Duration {
                            seconds: 120,
                            nanos: 0,
                        }),
                    },
                ))],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.response.len(), 1);
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].operations.len(), 1);
        assert_eq!(
            captured[0].commit_action,
            Some(crate::server::GnmiSetCommitAction::Commit {
                confirm_id: "deploy-42".to_string(),
                confirm_timeout_seconds: 120,
            })
        );
    }

    #[tokio::test]
    async fn set_with_commit_confirm_forwards_empty_transaction_action() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let hook_captured = Arc::clone(&captured);
        let hook: crate::server::GnmiSetFn = Arc::new(move |transaction, _context| {
            hook_captured.lock().unwrap().push(transaction);
            Box::pin(async { Ok(crate::server::GnmiSetOutcome::default()) })
        });
        let response = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: vec![commit_extension(crate::gnmi_ext::commit::Action::Confirm(
                    crate::gnmi_ext::CommitConfirm {},
                ))],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.response.len(), 0);
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(captured[0].operations.is_empty());
        assert_eq!(
            captured[0].commit_action,
            Some(crate::server::GnmiSetCommitAction::Confirm {
                confirm_id: "deploy-42".to_string(),
            })
        );
    }

    #[tokio::test]
    async fn set_with_commit_cancel_forwards_empty_transaction_action() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let hook_captured = Arc::clone(&captured);
        let hook: crate::server::GnmiSetFn = Arc::new(move |transaction, _context| {
            hook_captured.lock().unwrap().push(transaction);
            Box::pin(async { Ok(crate::server::GnmiSetOutcome::default()) })
        });
        test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: vec![commit_extension(crate::gnmi_ext::commit::Action::Cancel(
                    crate::gnmi_ext::CommitCancel {},
                ))],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap();

        let captured = captured.lock().unwrap();
        assert_eq!(
            captured[0].commit_action,
            Some(crate::server::GnmiSetCommitAction::Cancel {
                confirm_id: "deploy-42".to_string(),
            })
        );
    }

    #[tokio::test]
    async fn set_with_commit_rollback_reset_forwards_empty_transaction_action() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let hook_captured = Arc::clone(&captured);
        let hook: crate::server::GnmiSetFn = Arc::new(move |transaction, _context| {
            hook_captured.lock().unwrap().push(transaction);
            Box::pin(async { Ok(crate::server::GnmiSetOutcome::default()) })
        });
        test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: vec![commit_extension(
                    crate::gnmi_ext::commit::Action::SetRollbackDuration(
                        crate::gnmi_ext::CommitSetRollbackDuration {
                            rollback_duration: Some(::prost_types::Duration {
                                seconds: 180,
                                nanos: 0,
                            }),
                        },
                    ),
                )],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap();

        let captured = captured.lock().unwrap();
        assert_eq!(
            captured[0].commit_action,
            Some(crate::server::GnmiSetCommitAction::SetRollbackDuration {
                confirm_id: "deploy-42".to_string(),
                confirm_timeout_seconds: 180,
            })
        );
    }

    #[tokio::test]
    async fn set_rejects_unknown_extensions_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("extensions must reject before invoking the hook");
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: vec![crate::gnmi_ext::Extension { ext: None }],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("extension requires a value"));
    }

    #[tokio::test]
    async fn set_rejects_commit_action_shape_errors_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("commit action shape errors must reject before invoking the hook");
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook.clone()))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: vec![commit_extension(crate::gnmi_ext::commit::Action::Commit(
                    crate::gnmi_ext::CommitRequest {
                        rollback_duration: None,
                    },
                ))],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("requires Set operations"));

        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: vec![set_update(relative_path(&["bgp"]), b"{}")],
                extension: vec![commit_extension(crate::gnmi_ext::commit::Action::Cancel(
                    crate::gnmi_ext::CommitCancel {},
                ))],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("must not include Set operations"));

        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("rollback-duration shape errors must reject before invoking the hook");
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: vec![set_update(relative_path(&["bgp"]), b"{}")],
                extension: vec![commit_extension(
                    crate::gnmi_ext::commit::Action::SetRollbackDuration(
                        crate::gnmi_ext::CommitSetRollbackDuration {
                            rollback_duration: Some(::prost_types::Duration {
                                seconds: 120,
                                nanos: 0,
                            }),
                        },
                    ),
                )],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("must not include Set operations"));
    }

    #[tokio::test]
    async fn set_rejects_commit_rollback_reset_missing_duration_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("rollback-duration validation errors must reject before invoking the hook");
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: Vec::new(),
                update: Vec::new(),
                extension: vec![commit_extension(
                    crate::gnmi_ext::commit::Action::SetRollbackDuration(
                        crate::gnmi_ext::CommitSetRollbackDuration {
                            rollback_duration: None,
                        },
                    ),
                )],
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("rollback_duration is required"));
    }

    #[tokio::test]
    async fn set_rejects_empty_typed_value_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("empty typed value must reject before invoking the hook");
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: Vec::new(),
                replace: vec![empty_typed_set_update(relative_path(&["bgp"]))],
                update: Vec::new(),
                extension: Vec::new(),
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("TypedValue value"));
    }

    #[tokio::test]
    async fn set_rejects_non_openconfig_origin_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("bad origin must reject before invoking the hook");
        });
        let mut path = relative_path(&["bgp"]);
        path.origin = "vendor".to_string();
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: vec![path],
                replace: Vec::new(),
                update: Vec::new(),
                extension: Vec::new(),
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("unsupported gNMI Set origin"));
    }

    /// Read-only listeners must reject Set explicitly (like every other
    /// mutating service), independent of the authz tier cap on
    /// `gnmi.gNMI/Set`.
    #[tokio::test]
    async fn set_on_read_only_listener_is_rejected_before_hook() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            panic!("read-only listeners must reject Set before invoking the hook");
        });
        let mut service = test_service(Vec::new()).with_set_handler(Some(hook));
        service.max_tier = crate::authz::AuthTier::SensitiveRead;
        let err = service
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: vec![relative_path(&["network-instances"])],
                replace: Vec::new(),
                update: Vec::new(),
                extension: Vec::new(),
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn set_hook_error_maps_to_grpc_status() {
        let hook: crate::server::GnmiSetFn = Arc::new(|_, _| {
            Box::pin(async {
                Err(crate::server::GnmiSetError::FailedPrecondition(
                    "confirmed transaction pending".to_string(),
                ))
            })
        });
        let err = test_service(Vec::new())
            .with_set_handler(Some(hook))
            .set(Request::new(gnmi::SetRequest {
                prefix: None,
                delete: vec![relative_path(&["network-instances"])],
                replace: Vec::new(),
                update: Vec::new(),
                extension: Vec::new(),
                union_replace: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("confirmed transaction pending"));
    }

    #[tokio::test]
    async fn get_global_state_renders_supported_leaves() {
        let response = test_service(Vec::new())
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("global"),
                pe("state"),
            ])))
            .await
            .unwrap()
            .into_inner();

        // `as` is a uint32 (bare JSON number); `router-id` is a JSON string.
        assert_eq!(
            json_ietf_values(&response),
            vec!["65001".to_string(), "\"192.0.2.1\"".to_string()]
        );
    }

    #[tokio::test]
    async fn get_neighbor_state_renders_supported_leaves() {
        let peer = test_peer("203.0.113.2".parse().unwrap());
        let response = test_service(vec![peer])
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "203.0.113.2"),
                pe("state"),
            ])))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.notification[0].update.len(), 10);
        // RFC7951: uint32 leaves (peer-as/local-as) are bare numbers; uint64
        // counters (established-transitions, the messages counters) are quoted
        // strings; enabled is a bool literal; address/session-state are strings.
        assert_eq!(
            json_ietf_values(&response),
            vec![
                "\"203.0.113.2\"".to_string(),
                "true".to_string(),
                "65002".to_string(),
                "65001".to_string(),
                "\"ESTABLISHED\"".to_string(),
                "\"5\"".to_string(),
                "\"12\"".to_string(),
                "\"11\"".to_string(),
                "\"3\"".to_string(),
                "\"2\"".to_string(),
            ]
        );
    }

    /// A link-local neighbor is keyed `address%interface`, as the
    /// `OpenConfig` `inet:ip-address` type allows: the scoped key selects it
    /// and renders it back, a bare link-local key is refused, and another
    /// interface on the same address is not this neighbor.
    #[tokio::test]
    async fn get_link_local_neighbor_requires_and_renders_its_scope() {
        let mut peer = test_peer("fe80::1".parse().unwrap());
        peer.interface = Some("eth0".to_string());
        let service = test_service(vec![peer]);
        let path = |key: &str| {
            mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", key),
                pe("state"),
                pe("neighbor-address"),
            ])
        };

        let response = service
            .get(get_request(path("fe80::1%eth0")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            json_ietf_values(&response),
            vec!["\"fe80::1%eth0\"".to_string()]
        );
        let update = &response.notification[0].update[0];
        let neighbor = update
            .path
            .as_ref()
            .unwrap()
            .elem
            .iter()
            .find(|elem| elem.name == "neighbor")
            .unwrap();
        assert_eq!(neighbor.key["neighbor-address"], "fe80::1%eth0");

        let bare = service.get(get_request(path("fe80::1"))).await.unwrap_err();
        assert_eq!(bare.code(), tonic::Code::InvalidArgument, "{bare}");
        // An explicit empty key is malformed, never every neighbor.
        let empty = service.get(get_request(path(""))).await.unwrap_err();
        assert_eq!(empty.code(), tonic::Code::InvalidArgument, "{empty}");
        let other = service
            .get(get_request(path("fe80::1%eth1")))
            .await
            .unwrap_err();
        assert_eq!(other.code(), tonic::Code::NotFound, "{other}");
    }

    #[tokio::test]
    async fn get_neighbor_message_leaf_renders_single_counter() {
        let peer = test_peer("203.0.113.2".parse().unwrap());
        let response = test_service(vec![peer])
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "203.0.113.2"),
                pe("state"),
                pe("messages"),
                pe("sent"),
                pe("UPDATE"),
            ])))
            .await
            .unwrap()
            .into_inner();

        // A uint64 counter is a quoted JSON string under RFC7951.
        assert_eq!(json_ietf_values(&response), vec!["\"12\"".to_string()]);
    }

    #[tokio::test]
    async fn path_parser_accepts_documented_aliases() {
        let response = test_service(Vec::new())
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("global"),
                pe("state"),
                pe("as"),
            ])))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(json_ietf_values(&response), vec!["65001".to_string()]);

        let alias_path = gnmi::Path {
            #[allow(deprecated)]
            element: Vec::new(),
            origin: String::new(),
            target: String::new(),
            elem: vec![
                pe("network-instances"),
                keyed_pe("network-instance", "name", "default"),
                pe("protocols"),
                gnmi::PathElem {
                    name: "protocol".to_string(),
                    key: HashMap::from([
                        (
                            "identifier".to_string(),
                            "openconfig-policy-types:BGP".to_string(),
                        ),
                        ("name".to_string(), "BGP".to_string()),
                    ]),
                },
                pe("bgp"),
                pe("global"),
                pe("state"),
                pe("router-id"),
            ],
        };
        let response = test_service(Vec::new())
            .get(get_request(alias_path))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            json_ietf_values(&response),
            vec!["\"192.0.2.1\"".to_string()]
        );
    }

    #[tokio::test]
    async fn get_maps_unsupported_missing_and_malformed_paths() {
        let unsupported = test_service(Vec::new())
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("global"),
                pe("state"),
                pe("total-prefixes"),
            ])))
            .await
            .unwrap_err();
        assert_eq!(unsupported.code(), tonic::Code::Unimplemented);

        let missing = test_service(Vec::new())
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "203.0.113.2"),
                pe("state"),
            ])))
            .await
            .unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);

        let malformed = test_service(Vec::new())
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "bad-key", "203.0.113.2"),
                pe("state"),
            ])))
            .await
            .unwrap_err();
        assert_eq!(malformed.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn leaf_values_render_rfc7951_json() {
        let json = |value: LeafValue| String::from_utf8(value.to_json_bytes()).unwrap();
        // String leaf → quoted JSON string.
        assert_eq!(
            json(LeafValue::Str("ESTABLISHED".to_string())),
            "\"ESTABLISHED\""
        );
        // uint32 leaf → bare JSON number.
        assert_eq!(json(LeafValue::U32(65001)), "65001");
        // uint64 leaf → quoted JSON string (RFC7951).
        assert_eq!(json(LeafValue::U64(42)), "\"42\"");
        // bool leaf → JSON literal.
        assert_eq!(json(LeafValue::Bool(true)), "true");
        assert_eq!(json(LeafValue::Bool(false)), "false");
        // Strings are escaped.
        assert_eq!(json(LeafValue::Str("a\"b\\c".to_string())), r#""a\"b\\c""#);
    }

    #[tokio::test]
    async fn get_uses_requested_encoding_oneof() {
        // JSON_IETF → json_ietf_val.
        let response = test_service(Vec::new())
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("global"),
                pe("state"),
                pe("as"),
            ])))
            .await
            .unwrap()
            .into_inner();
        let value = response.notification[0].update[0]
            .val
            .as_ref()
            .unwrap()
            .value
            .clone()
            .unwrap();
        assert_eq!(
            value,
            gnmi::typed_value::Value::JsonIetfVal(b"65001".to_vec())
        );

        // JSON → json_val.
        let json_request = Request::new(gnmi::GetRequest {
            prefix: None,
            path: vec![mounted_path(&[
                pe("bgp"),
                pe("global"),
                pe("state"),
                pe("as"),
            ])],
            r#type: gnmi::get_request::DataType::State as i32,
            encoding: gnmi::Encoding::Json as i32,
            use_models: Vec::new(),
            extension: Vec::new(),
        });
        let response = test_service(Vec::new())
            .get(json_request)
            .await
            .unwrap()
            .into_inner();
        let value = response.notification[0].update[0]
            .val
            .as_ref()
            .unwrap()
            .value
            .clone()
            .unwrap();
        assert_eq!(value, gnmi::typed_value::Value::JsonVal(b"65001".to_vec()));
    }

    #[tokio::test]
    async fn get_bgp_global_subtree_renders_both_leaves() {
        let response = test_service(Vec::new())
            .get(get_request(mounted_path(&[pe("bgp"), pe("global")])))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            json_ietf_values(&response),
            vec!["65001".to_string(), "\"192.0.2.1\"".to_string()]
        );
    }

    #[tokio::test]
    async fn get_bgp_neighbors_subtree_renders_all_neighbors() {
        let peers = vec![
            test_peer("203.0.113.2".parse().unwrap()),
            test_peer("203.0.113.3".parse().unwrap()),
        ];
        let response = test_service(peers)
            .get(get_request(mounted_path(&[pe("bgp"), pe("neighbors")])))
            .await
            .unwrap()
            .into_inner();
        // Two neighbors, ten supported state leaves each.
        assert_eq!(response.notification[0].update.len(), 20);
        // First leaf of each neighbor is its (sorted) address.
        let values = json_ietf_values(&response);
        assert_eq!(values[0], "\"203.0.113.2\"".to_string());
        assert_eq!(values[10], "\"203.0.113.3\"".to_string());
    }

    /// An unbound interface-only neighbor has no address to key; the
    /// subtree lists only the neighbors gNMI can name.
    #[tokio::test]
    async fn neighbors_subtree_leaves_out_an_unbound_interface_only_neighbor() {
        let mut unbound = test_peer(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
        unbound.interface = Some("swp1".into());
        unbound.interface_only = Some(crate::peer_types::InterfaceOnlyState {
            discovery: crate::peer_types::NeighborDiscoveryState::AwaitingDiscovery,
            learned_address: None,
        });
        let response = test_service(vec![test_peer("203.0.113.2".parse().unwrap()), unbound])
            .get(get_request(mounted_path(&[pe("bgp"), pe("neighbors")])))
            .await
            .unwrap()
            .into_inner();
        // Mutation-red: keeping the row renders `neighbor-address=::%swp1`.
        assert_eq!(response.notification[0].update.len(), 10);
    }

    #[tokio::test]
    async fn get_messages_container_renders_only_counters() {
        let peer = test_peer("203.0.113.2".parse().unwrap());
        let response = test_service(vec![peer])
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "203.0.113.2"),
                pe("state"),
                pe("messages"),
            ])))
            .await
            .unwrap()
            .into_inner();
        // Only the four message counters (updates sent/received, notifications
        // sent/received) — not the full state subtree.
        assert_eq!(response.notification[0].update.len(), 4);
        assert_eq!(
            json_ietf_values(&response),
            vec![
                "\"12\"".to_string(),
                "\"11\"".to_string(),
                "\"3\"".to_string(),
                "\"2\"".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn multi_path_get_snapshots_peers_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            async move { Ok(vec![test_peer("203.0.113.2".parse().unwrap())]) }
        });

        let request = Request::new(gnmi::GetRequest {
            prefix: None,
            path: vec![
                mounted_path(&[
                    pe("bgp"),
                    pe("neighbors"),
                    keyed_pe("neighbor", "neighbor-address", "203.0.113.2"),
                    pe("state"),
                ]),
                mounted_path(&[pe("bgp"), pe("neighbors")]),
            ],
            r#type: gnmi::get_request::DataType::All as i32,
            encoding: gnmi::Encoding::JsonIetf as i32,
            use_models: Vec::new(),
            extension: Vec::new(),
        });
        service.get(request).await.unwrap();
        // Two neighbor paths, but the peer snapshot is fetched exactly once.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// An all-neighbors prefix plus many empty paths: each path would render
    /// the whole roster.
    fn empty_paths_under_all_neighbors(count: usize) -> Request<gnmi::GetRequest> {
        Request::new(gnmi::GetRequest {
            prefix: Some(mounted_path(&[pe("bgp"), pe("neighbors")])),
            path: vec![gnmi::Path::default(); count],
            r#type: gnmi::get_request::DataType::State as i32,
            encoding: gnmi::Encoding::JsonIetf as i32,
            use_models: Vec::new(),
            extension: Vec::new(),
        })
    }

    #[tokio::test]
    async fn get_path_count_is_bounded_before_the_peer_snapshot() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            async move { Ok(vec![test_peer("203.0.113.2".parse().unwrap())]) }
        });

        let error = service
            .get(empty_paths_under_all_neighbors(MAX_GET_PATHS + 1))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(error.message(), "gNMI Get supports at most 16 paths");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // At the bound the identical combined paths render once.
        let response = service
            .get(empty_paths_under_all_neighbors(MAX_GET_PATHS))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(response.notification.len(), 1);
        assert_eq!(response.notification[0].update.len(), 10);
    }

    #[tokio::test]
    async fn get_rendered_update_count_is_bounded() {
        // A full-state neighbor renders ten leaves, so 6,553 neighbors fit
        // MAX_RENDER_UPDATES and one more does not.
        let roster = |count: u32| -> Vec<PeerInfo> {
            (0..count)
                .map(|index| test_peer(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + index))))
                .collect()
        };
        let all_neighbors = || get_request(mounted_path(&[pe("bgp"), pe("neighbors")]));

        let response = test_service(roster(6_553))
            .get(all_neighbors())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.notification[0].update.len(), 65_530);

        let error = test_service(roster(6_554))
            .get(all_neighbors())
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            error.message(),
            "gNMI Get would render 65540 updates, over the limit of 65536; \
             request fewer paths or specific neighbors"
        );
    }

    fn numbered_roster(count: u32) -> Vec<PeerInfo> {
        (0..count)
            .map(|index| test_peer(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + index))))
            .collect()
    }

    fn all_neighbors_path() -> gnmi::Path {
        mounted_path(&[pe("bgp"), pe("neighbors")])
    }

    /// `list` with its one subscription repeated `count` times.
    fn repeated(mut list: gnmi::SubscriptionList, count: usize) -> gnmi::SubscriptionList {
        list.subscription = vec![list.subscription[0].clone(); count];
        list
    }

    fn over_bound_message(planned: usize) -> String {
        format!(
            "gNMI Subscribe would render {planned} updates, over the limit of 65536; \
             request fewer paths or specific neighbors"
        )
    }

    #[tokio::test]
    async fn subscribe_refuses_a_snapshot_over_the_render_bound() {
        // Load-bearing break: dropping the budget check in the shared
        // subscription renderer streams data for every mode instead.
        let full_state = |mode, subscription_mode| {
            subscription_list(mode, subscription_mode, all_neighbors_path())
        };
        let cases = [
            (
                full_state(
                    gnmi::subscription_list::Mode::Once,
                    gnmi::SubscriptionMode::TargetDefined,
                ),
                6_554,
                65_540,
            ),
            (
                full_state(
                    gnmi::subscription_list::Mode::Poll,
                    gnmi::SubscriptionMode::TargetDefined,
                ),
                6_554,
                65_540,
            ),
            (
                full_state(
                    gnmi::subscription_list::Mode::Stream,
                    gnmi::SubscriptionMode::Sample,
                ),
                6_554,
                65_540,
            ),
            (
                controlled_sample_list(all_neighbors_path(), true, 0, 1_000_000_000),
                6_554,
                65_540,
            ),
            // ON_CHANGE renders one session-state leaf per neighbor.
            (
                stream_on_change_list(neighbor_session_state_wildcard_path()),
                65_537,
                65_537,
            ),
        ];
        for (list, neighbors, planned) in cases {
            let (service, _events) = live_service(numbered_roster(neighbors));
            let mut harness = serve(service).await;
            let status = subscribe_outage_status(&mut harness.client, list).await;
            assert_eq!(status.code(), tonic::Code::ResourceExhausted);
            assert_eq!(status.message(), over_bound_message(planned));
        }
    }

    #[tokio::test]
    async fn subscribe_renders_identical_paths_once_against_the_bound() {
        // Load-bearing break: rendering each of the 16 identical paths counts
        // 160,000 planned updates and refuses both snapshots.
        let service = test_service(numbered_roster(1_000));

        let once = parse_subscription_list(&repeated(
            subscription_list(
                gnmi::subscription_list::Mode::Once,
                gnmi::SubscriptionMode::TargetDefined,
                all_neighbors_path(),
            ),
            MAX_SUBSCRIPTIONS,
        ))
        .unwrap();
        let responses = service
            .render_subscription_snapshot(&once, None, true)
            .await
            .unwrap();
        assert_eq!(subscribe_updates(responses[0].clone()).len(), 10_000);

        // A suppressing stream keeps per-path state across the blocking-pool
        // render: the second, unforced tick finds nothing changed.
        let controlled = parse_subscription_list(&repeated(
            controlled_sample_list(all_neighbors_path(), true, 0, 0),
            MAX_SUBSCRIPTIONS,
        ))
        .unwrap();
        let mut caches = (0..MAX_SUBSCRIPTIONS)
            .map(|_| Some(SampleValueCache::default()))
            .collect::<Vec<_>>();
        let mut delivered = vec![DeliveredPeerAs::default(); MAX_SUBSCRIPTIONS];
        let initial = service
            .render_controlled_sample_snapshot(
                &controlled,
                &[Some(true); MAX_SUBSCRIPTIONS],
                false,
                true,
                &mut caches,
                &mut delivered,
            )
            .await
            .unwrap();
        assert_eq!(subscribe_updates(initial[0].clone()).len(), 10_000);
        assert!(
            caches
                .iter()
                .all(|cache| cache.as_ref().unwrap().0.len() == 10_000)
        );
        assert_eq!(delivered.len(), MAX_SUBSCRIPTIONS);
        let unchanged = service
            .render_controlled_sample_snapshot(
                &controlled,
                &[Some(false); MAX_SUBSCRIPTIONS],
                false,
                false,
                &mut caches,
                &mut delivered,
            )
            .await
            .unwrap();
        assert_eq!(unchanged, Vec::new());
    }

    #[tokio::test(start_paused = true)]
    async fn subscribe_stream_ends_when_the_roster_outgrows_the_render_bound() {
        // Load-bearing break: without the per-render budget check, the tick
        // after the roster grows renders 65,540 updates instead of ending the
        // stream with RESOURCE_EXHAUSTED.
        use std::sync::atomic::AtomicU32;

        for list in [
            subscription_list(
                gnmi::subscription_list::Mode::Stream,
                gnmi::SubscriptionMode::Sample,
                all_neighbors_path(),
            ),
            controlled_sample_list(all_neighbors_path(), true, 0, 1_000_000_000),
        ] {
            let neighbors = Arc::new(AtomicU32::new(1));
            let roster = Arc::clone(&neighbors);
            let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
                let peers = numbered_roster(roster.load(Ordering::SeqCst));
                async move { Ok(peers) }
            });
            let plan = parse_subscription_list(&list).unwrap();
            let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
            let stream = tokio::spawn(service.run_stream_sample(plan, tx));

            let initial = rx.recv().await.unwrap().unwrap();
            assert_eq!(subscribe_updates(initial).len(), 10);
            assert_eq!(
                rx.recv().await.unwrap().unwrap().response,
                Some(gnmi::subscribe_response::Response::SyncResponse(true))
            );
            neighbors.store(6_554, Ordering::SeqCst);
            let status = rx.recv().await.unwrap().unwrap_err();
            assert_eq!(status.code(), tonic::Code::ResourceExhausted);
            assert_eq!(status.message(), over_bound_message(65_540));
            assert!(rx.recv().await.is_none());
            stream.await.unwrap();
        }
    }

    #[tokio::test]
    async fn subscribe_renders_wait_for_the_shared_render_slots() {
        // Load-bearing break: a subscription render that skips the slots Get
        // holds takes its peer snapshot while every slot is busy.
        use std::sync::atomic::AtomicUsize;

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            async move { Ok(numbered_roster(1)) }
        });
        let held = Arc::clone(&service.render_slots)
            .acquire_many_owned(u32::try_from(RENDER_SLOTS).unwrap())
            .await
            .unwrap();
        let plan = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            all_neighbors_path(),
        ))
        .unwrap();
        let render = tokio::spawn({
            let service = service.clone();
            async move {
                service
                    .render_subscription_snapshot(&plan, None, true)
                    .await
            }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(held);
        assert_eq!(render.await.unwrap().unwrap().len(), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concrete_neighbor_get_is_unavailable_until_initial_roster_completes() {
        let gate = DaemonGate::new();
        gate.arm_initial_roster();
        let peer: IpAddr = "203.0.113.2".parse().unwrap();
        let path = mounted_path(&[
            pe("bgp"),
            pe("neighbors"),
            keyed_pe("neighbor", "neighbor-address", "203.0.113.2"),
            pe("state"),
        ]);
        let absent = test_service(Vec::new()).with_initial_roster_gate(gate.clone());
        assert_eq!(
            absent
                .get(get_request(path.clone()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        test_service(vec![test_peer(peer)])
            .with_initial_roster_gate(gate.clone())
            .get(get_request(path.clone()))
            .await
            .unwrap();
        gate.complete_initial_roster();
        assert_eq!(
            absent.get(get_request(path)).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
    }

    #[tokio::test]
    async fn global_only_get_does_not_snapshot_peers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            async move { Ok(Vec::new()) }
        });
        service
            .get(get_request(mounted_path(&[pe("bgp"), pe("global")])))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn subscribe_plan_accepts_once_poll_and_sample() {
        let path = mounted_path(&[pe("bgp"), pe("global"), pe("state")]);

        let once = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            path.clone(),
        ))
        .unwrap();
        assert_eq!(once.mode, gnmi::subscription_list::Mode::Once);

        let poll = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Poll,
            gnmi::SubscriptionMode::TargetDefined,
            path.clone(),
        ))
        .unwrap();
        assert_eq!(poll.mode, gnmi::subscription_list::Mode::Poll);

        let stream = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Stream,
            gnmi::SubscriptionMode::Sample,
            path,
        ))
        .unwrap();
        assert_eq!(stream.mode, gnmi::subscription_list::Mode::Stream);
        assert_eq!(stream.sample_intervals, vec![MIN_PERIODIC_INTERVAL]);
    }

    #[test]
    fn subscribe_plan_rejects_on_change_target_defined_and_too_many_paths() {
        let path = mounted_path(&[pe("bgp"), pe("global"), pe("state")]);
        let on_change = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Stream,
            gnmi::SubscriptionMode::OnChange,
            path.clone(),
        ))
        .unwrap_err();
        assert_eq!(on_change.code(), tonic::Code::Unimplemented);

        let target_defined = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Stream,
            gnmi::SubscriptionMode::TargetDefined,
            path.clone(),
        ))
        .unwrap_err();
        assert_eq!(target_defined.code(), tonic::Code::Unimplemented);

        let mut target_defined_nonzero = subscription_list(
            gnmi::subscription_list::Mode::Stream,
            gnmi::SubscriptionMode::TargetDefined,
            path.clone(),
        );
        target_defined_nonzero.subscription[0].sample_interval = 1_000_000_000;
        let err = parse_subscription_list(&target_defined_nonzero).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            err.message(),
            "gNMI subscription 1 TARGET_DEFINED sample_interval 1000000000ns must be zero"
        );

        let mut too_many = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            path.clone(),
        );
        too_many.subscription = (0..=MAX_SUBSCRIPTIONS)
            .map(|_| gnmi::Subscription {
                path: Some(path.clone()),
                mode: gnmi::SubscriptionMode::TargetDefined as i32,
                sample_interval: 0,
                suppress_redundant: false,
                heartbeat_interval: 0,
            })
            .collect();
        let err = parse_subscription_list(&too_many).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn subscribe_snapshot_reuses_get_renderer_and_emits_sync() {
        let service = test_service(Vec::new());
        let plan = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        ))
        .unwrap();

        let responses = service
            .render_subscription_snapshot(&plan, None, true)
            .await
            .unwrap();
        assert_eq!(responses.len(), 2);
        assert!(matches!(
            responses[0].response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        assert_eq!(
            responses[1].response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
    }

    #[test]
    fn update_path_dedup_is_canonical_stable_and_last_wins() {
        fn path(keys: &[(&str, &str)], leaf: &str) -> gnmi::Path {
            gnmi::Path {
                #[allow(deprecated)]
                element: vec!["legacy".to_string()],
                origin: "openconfig".to_string(),
                target: "router-a".to_string(),
                elem: vec![
                    gnmi::PathElem {
                        name: "neighbor".to_string(),
                        key: keys
                            .iter()
                            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                            .collect(),
                    },
                    pe(leaf),
                ],
            }
        }

        let first = path(&[("address", "10.0.0.2"), ("afi", "ipv4")], "state");
        let equivalent = path(&[("afi", "ipv4"), ("address", "10.0.0.2")], "state");
        let distinct_key = path(&[("address", "10.0.0.3"), ("afi", "ipv4")], "state");
        let distinct_leaf = path(&[("address", "10.0.0.2"), ("afi", "ipv4")], "counters");
        let mut distinct_order = first.clone();
        distinct_order.elem.swap(0, 1);
        let mut distinct_origin = first.clone();
        distinct_origin.origin = "other".to_string();
        let mut distinct_target = first.clone();
        distinct_target.target = "router-b".to_string();
        let mut distinct_legacy = first.clone();
        #[allow(deprecated)]
        distinct_legacy.element.push("tail".to_string());
        let non_overlap = global_leaf_path("as");
        let mut final_update = set_update(equivalent, b"\"final\"");
        final_update.duplicates = 7;

        let output = deduplicate_update_paths(vec![
            set_update(first, b"\"first\""),
            set_update(distinct_key.clone(), b"1"),
            set_update(distinct_leaf.clone(), b"2"),
            set_update(distinct_order.clone(), b"3"),
            set_update(distinct_origin.clone(), b"4"),
            set_update(distinct_target.clone(), b"5"),
            set_update(distinct_legacy.clone(), b"6"),
            set_update(non_overlap.clone(), b"7"),
            final_update.clone(),
        ]);
        assert_eq!(
            output,
            vec![
                final_update,
                set_update(distinct_key, b"1"),
                set_update(distinct_leaf, b"2"),
                set_update(distinct_order, b"3"),
                set_update(distinct_origin, b"4"),
                set_update(distinct_target, b"5"),
                set_update(distinct_legacy, b"6"),
                set_update(non_overlap, b"7"),
            ]
        );
    }

    #[tokio::test]
    async fn subscription_snapshots_deduplicate_identical_and_overlapping_paths() {
        let service = test_service(Vec::new());
        let subtree = mounted_path(&[pe("bgp"), pe("global"), pe("state")]);
        let leaf = global_leaf_path("router-id");
        for (outer_mode, path_mode) in [
            (
                gnmi::subscription_list::Mode::Once,
                gnmi::SubscriptionMode::TargetDefined,
            ),
            (
                gnmi::subscription_list::Mode::Poll,
                gnmi::SubscriptionMode::TargetDefined,
            ),
            (
                gnmi::subscription_list::Mode::Stream,
                gnmi::SubscriptionMode::Sample,
            ),
        ] {
            let mut list = subscription_list(outer_mode, path_mode, subtree.clone());
            let duplicate = list.subscription[0].clone();
            let mut overlapping_leaf = duplicate.clone();
            overlapping_leaf.path = Some(leaf.clone());
            list.subscription.extend([duplicate, overlapping_leaf]);
            let plan = parse_subscription_list(&list).unwrap();
            let mut responses = service
                .render_subscription_snapshot(&plan, None, true)
                .await
                .unwrap();
            assert_eq!(
                subscribe_paths(responses.remove(0)),
                vec![Some(global_leaf_path("as")), Some(leaf.clone())],
                "{outer_mode:?}"
            );
        }
    }

    /// Build a single-path STREAM/SAMPLE subscription list with an explicit
    /// `sample_interval` (in nanoseconds) so the interval-floor logic is testable.
    fn stream_sample_list(sample_interval_nanos: u64) -> gnmi::SubscriptionList {
        gnmi::SubscriptionList {
            prefix: None,
            subscription: vec![gnmi::Subscription {
                path: Some(mounted_path(&[pe("bgp"), pe("global"), pe("state")])),
                mode: gnmi::SubscriptionMode::Sample as i32,
                sample_interval: sample_interval_nanos,
                suppress_redundant: false,
                heartbeat_interval: 0,
            }],
            qos: None,
            mode: gnmi::subscription_list::Mode::Stream as i32,
            allow_aggregation: false,
            use_models: Vec::new(),
            encoding: gnmi::Encoding::JsonIetf as i32,
            updates_only: false,
        }
    }

    fn controlled_sample_list(
        path: gnmi::Path,
        suppress_redundant: bool,
        sample_interval: u64,
        heartbeat_interval: u64,
    ) -> gnmi::SubscriptionList {
        let mut list = stream_sample_list(sample_interval);
        list.subscription[0].path = Some(path);
        list.subscription[0].suppress_redundant = suppress_redundant;
        list.subscription[0].heartbeat_interval = heartbeat_interval;
        list
    }

    fn two_interval_neighbor_sample_list() -> (gnmi::SubscriptionList, gnmi::Path, gnmi::Path) {
        let fast_path = neighbor_session_state_path("10.0.0.2");
        let slow_path = neighbor_leaf_path(
            &PeerKey::new("10.0.0.3".parse().unwrap(), None, None),
            NeighborLeaf::PeerAs,
        );
        let mut list = stream_sample_list(1_000_000_000);
        list.subscription[0].path = Some(fast_path.clone());
        let mut slow = list.subscription[0].clone();
        slow.path = Some(slow_path.clone());
        slow.sample_interval = 2_000_000_000;
        list.subscription.push(slow);
        (list, fast_path, slow_path)
    }

    #[test]
    fn stream_sample_intervals_accept_zero_and_supported_range() {
        for (raw_nanos, expected) in [
            (0, MIN_PERIODIC_INTERVAL),
            (1_000_000_000, Duration::from_secs(1)),
            (5_000_000_000, Duration::from_secs(5)),
            (3_600_000_000_000, MAX_PERIODIC_INTERVAL),
        ] {
            let plan = parse_subscription_list(&stream_sample_list(raw_nanos)).unwrap();
            assert_eq!(plan.sample_intervals, vec![expected]);
            assert!(plan.stream_controls.is_none());
        }
    }

    #[test]
    fn stream_sample_intervals_reject_nonzero_outside_supported_range() {
        for raw_nanos in [1, 999_999_999, 3_600_000_000_001, u64::MAX] {
            let err = parse_subscription_list(&stream_sample_list(raw_nanos)).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert_eq!(
                err.message(),
                format!(
                    "gNMI subscription 1 sample_interval {raw_nanos}ns is outside supported range \
                     [1000000000ns, 3600000000000ns]"
                )
            );
        }
    }

    #[test]
    fn stream_controls_validate_bounds_and_subscription_modes() {
        let path = neighbor_session_state_path("10.0.0.2");
        for heartbeat in [1_000_000_000, 3_600_000_000_000] {
            let list = controlled_sample_list(path.clone(), true, 1_000_000_000, heartbeat);
            let plan = parse_subscription_list(&list).unwrap();
            let controls = plan.stream_controls.unwrap();
            assert!(controls[0].suppress_redundant);
            assert_eq!(
                controls[0].heartbeat_interval,
                Some(Duration::from_nanos(heartbeat))
            );
        }
        for heartbeat in [1, 999_999_999, 3_600_000_000_001, u64::MAX] {
            let list = controlled_sample_list(path.clone(), false, 0, heartbeat);
            let error = parse_subscription_list(&list).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("heartbeat_interval"));
        }
        for outer in [
            gnmi::subscription_list::Mode::Once,
            gnmi::subscription_list::Mode::Poll,
        ] {
            for (suppress, heartbeat) in [(true, 0), (false, 1_000_000_000)] {
                let mut list =
                    subscription_list(outer, gnmi::SubscriptionMode::TargetDefined, path.clone());
                list.subscription[0].suppress_redundant = suppress;
                list.subscription[0].heartbeat_interval = heartbeat;
                assert_eq!(
                    parse_subscription_list(&list).unwrap_err().code(),
                    tonic::Code::InvalidArgument
                );
            }
        }

        let mut on_change = stream_on_change_list(path.clone());
        on_change.subscription[0].suppress_redundant = true;
        assert_eq!(
            parse_subscription_list(&on_change).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        for heartbeat in [1_000_000_000, 3_600_000_000_000] {
            let mut on_change = stream_on_change_list(path.clone());
            on_change.subscription[0].heartbeat_interval = heartbeat;
            let plan = parse_subscription_list(&on_change).unwrap();
            assert_eq!(
                plan.stream_controls.unwrap()[0].heartbeat_interval,
                Some(Duration::from_nanos(heartbeat))
            );
        }
        for heartbeat in [1, 999_999_999, 3_600_000_000_001, u64::MAX] {
            let mut on_change = stream_on_change_list(path.clone());
            on_change.subscription[0].heartbeat_interval = heartbeat;
            let error = parse_subscription_list(&on_change).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("heartbeat_interval"));
        }
    }

    // --- Subscribe RPC-level harness ---------------------------------------
    //
    // Drives the real `subscribe` RPC over an in-process TCP server+client so the
    // bidi stream (and interactive POLL) exercise the full codec path, matching
    // the CLI crate's mock-server pattern.

    use crate::gnmi::g_nmi_client::GNmiClient;
    use crate::gnmi::g_nmi_server::GNmiServer;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::transport::{Channel, Server};

    struct SubscribeHarness {
        client: GNmiClient<Channel>,
        shutdown: Option<oneshot::Sender<()>>,
    }

    impl Drop for SubscribeHarness {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown.take() {
                let _ = tx.send(());
            }
        }
    }

    async fn serve(service: GnmiService) -> SubscribeHarness {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            Server::builder()
                .add_service(GNmiServer::new(service))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        let channel = Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        SubscribeHarness {
            client: GNmiClient::new(channel),
            shutdown: Some(shutdown_tx),
        }
    }

    fn subscribe_msg(list: gnmi::SubscriptionList) -> gnmi::SubscribeRequest {
        gnmi::SubscribeRequest {
            request: Some(gnmi::subscribe_request::Request::Subscribe(list)),
            extension: Vec::new(),
        }
    }

    fn poll_msg() -> gnmi::SubscribeRequest {
        gnmi::SubscribeRequest {
            request: Some(gnmi::subscribe_request::Request::Poll(gnmi::Poll {})),
            extension: Vec::new(),
        }
    }

    /// Hang preventer for waits on something that must eventually happen: a
    /// Subscribe response, a terminal status, a fixture or task finishing. It
    /// is not a latency bound. The module's `SAMPLE` cadence windows are
    /// timing properties and keep their own bounds.
    const HANG_GUARD: Duration = Duration::from_secs(30);

    /// Load-bearing hang guard: removing a timer or terminal status makes callers red.
    async fn next_bounded(
        stream: &mut tonic::Streaming<gnmi::SubscribeResponse>,
    ) -> Result<Option<gnmi::SubscribeResponse>, Status> {
        tokio::time::timeout(HANG_GUARD, stream.message())
            .await
            .expect("Subscribe response timed out")
    }

    async fn assert_sync(stream: &mut tonic::Streaming<gnmi::SubscribeResponse>) {
        assert_eq!(
            next_bounded(stream).await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
    }

    fn subscribe_notification(response: gnmi::SubscribeResponse) -> gnmi::Notification {
        let Some(gnmi::subscribe_response::Response::Update(notification)) = response.response
        else {
            panic!("expected Subscribe Update, got {response:?}");
        };
        notification
    }

    fn subscribe_updates(response: gnmi::SubscribeResponse) -> Vec<gnmi::Update> {
        subscribe_notification(response).update
    }

    fn subscribe_deletes(response: gnmi::SubscribeResponse) -> Vec<gnmi::Path> {
        subscribe_notification(response).delete
    }

    fn subscribe_paths(response: gnmi::SubscribeResponse) -> Vec<Option<gnmi::Path>> {
        subscribe_updates(response)
            .into_iter()
            .map(|update| update.path)
            .collect()
    }

    /// Drive a real Subscribe client until the peer-snapshot outage reaches it.
    /// This goes red if a Subscribe path emits data/sync, closes cleanly, hangs,
    /// or changes the shared actor-read status contract.
    async fn subscribe_outage_status(
        client: &mut GNmiClient<Channel>,
        list: gnmi::SubscriptionList,
    ) -> Status {
        let result = client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await;
        match result {
            Err(status) => status,
            Ok(response) => {
                let mut stream = response.into_inner();
                match tokio::time::timeout(HANG_GUARD, stream.message()).await {
                    Ok(Err(status)) => status,
                    Ok(Ok(Some(response))) => {
                        panic!("actor outage emitted a Subscribe response: {response:?}")
                    }
                    Ok(Ok(None)) => panic!("actor outage closed Subscribe cleanly"),
                    Err(elapsed) => panic!("actor outage left Subscribe waiting: {elapsed}"),
                }
            }
        }
    }

    /// Exercise every neighbor snapshot surface through the TCP gNMI server.
    /// This goes red if `GnmiService::new` stops using the shared fail-closed
    /// actor-read mapping, including the old `INTERNAL` mapping.
    async fn assert_peer_snapshot_outage(service: GnmiService, expected_message: &str) {
        let mut harness = serve(service).await;
        let path = neighbor_session_state_wildcard_path();
        let error = harness
            .client
            .get(get_request(path.clone()))
            .await
            .expect_err("neighbor Get must fail when its actor snapshot is unavailable");
        let mut errors = vec![("Get", error)];

        let subscriptions = [
            (
                "Subscribe ONCE",
                subscription_list(
                    gnmi::subscription_list::Mode::Once,
                    gnmi::SubscriptionMode::TargetDefined,
                    path.clone(),
                ),
            ),
            (
                "Subscribe POLL",
                subscription_list(
                    gnmi::subscription_list::Mode::Poll,
                    gnmi::SubscriptionMode::TargetDefined,
                    path.clone(),
                ),
            ),
            (
                "Subscribe STREAM/SAMPLE",
                subscription_list(
                    gnmi::subscription_list::Mode::Stream,
                    gnmi::SubscriptionMode::Sample,
                    path.clone(),
                ),
            ),
            ("Subscribe STREAM/ON_CHANGE", stream_on_change_list(path)),
        ];
        for (surface, mut list) in subscriptions {
            if surface != "Subscribe STREAM/ON_CHANGE" {
                let mut global = list.subscription[0].clone();
                global.path = Some(mounted_path(&[pe("bgp"), pe("global"), pe("state")]));
                list.subscription.insert(0, global);
            }
            let error = subscribe_outage_status(&mut harness.client, list).await;
            errors.push((surface, error));
        }
        for (surface, error) in errors {
            assert_eq!(error.code(), tonic::Code::Unavailable, "{surface}");
            assert_eq!(error.message(), expected_message, "{surface}");
        }
    }

    #[tokio::test]
    async fn operator_peer_snapshots_serve_every_gnmi_surface_with_commands_parked() {
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
        let (operator_tx, mut operator_rx) = tokio::sync::mpsc::channel::<EnqueuedOperatorQuery>(1);
        let actor = tokio::spawn(async move {
            // Get plus the four subscription bootstrap paths all share this
            // live snapshot callback, and ON_CHANGE also subscribes to session
            // events. The ordinary receiver stays parked.
            let (session_events, _) = broadcast::channel(1);
            for _ in 0..6 {
                let query = operator_rx.recv().await.expect("expected operator read");
                match query.query {
                    PeerManagerOperatorQuery::ListPeers { reply } => {
                        let peer = test_peer("203.0.113.2".parse().unwrap());
                        reply.send(vec![peer]).unwrap();
                    }
                    PeerManagerOperatorQuery::SubscribeSessionEvents { reply } => {
                        reply.send(session_events.subscribe()).unwrap();
                    }
                    _ => panic!("expected live ListPeers or SubscribeSessionEvents query"),
                }
            }
            session_events
        });
        let service = GnmiService::new_with_operator_queries(
            65001,
            "192.0.2.1".into(),
            crate::authz::AuthTier::SensitiveRead,
            peer_tx,
            Some(operator_tx),
        );
        let mut harness = serve(service).await;
        let path = neighbor_session_state_wildcard_path();
        let response = harness.client.get(get_request(path.clone())).await.unwrap();
        assert_eq!(json_ietf_values(response.get_ref()), ["\"ESTABLISHED\""]);
        for list in [
            subscription_list(
                gnmi::subscription_list::Mode::Once,
                gnmi::SubscriptionMode::TargetDefined,
                path.clone(),
            ),
            subscription_list(
                gnmi::subscription_list::Mode::Poll,
                gnmi::SubscriptionMode::TargetDefined,
                path.clone(),
            ),
            subscription_list(
                gnmi::subscription_list::Mode::Stream,
                gnmi::SubscriptionMode::Sample,
                path.clone(),
            ),
            stream_on_change_list(path),
        ] {
            let mut stream = harness
                .client
                .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
                .await
                .unwrap()
                .into_inner();
            let updates = subscribe_updates(next_bounded(&mut stream).await.unwrap().unwrap());
            assert_eq!(updates.len(), 1);
            assert_eq!(
                updates[0].val.as_ref().unwrap().value,
                Some(gnmi::typed_value::Value::JsonIetfVal(
                    b"\"ESTABLISHED\"".to_vec()
                ))
            );
            assert_sync(&mut stream).await;
        }
        assert!(matches!(
            peer_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        let _session_events = actor.await.unwrap();
        drop(harness);
    }

    #[tokio::test]
    async fn operator_peer_snapshot_outages_do_not_fall_back_on_any_gnmi_surface() {
        for drop_reply in [false, true] {
            let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
            let (operator_tx, mut operator_rx) =
                tokio::sync::mpsc::channel::<EnqueuedOperatorQuery>(1);
            let actor = tokio::spawn(async move {
                if drop_reply {
                    // Get, ONCE, POLL and SAMPLE read peers; ON_CHANGE fails
                    // on its session-event subscription first.
                    for _ in 0..5 {
                        let query = operator_rx.recv().await.expect("expected operator read");
                        assert!(matches!(
                            query.query,
                            PeerManagerOperatorQuery::ListPeers { .. }
                                | PeerManagerOperatorQuery::SubscribeSessionEvents { .. }
                        ));
                    }
                }
            });
            // In the send-failure case the configured lane is closed before
            // any RPC starts; a healthy ordinary channel must not hide that.
            if !drop_reply {
                operator_tx.closed().await;
            }
            let service = GnmiService::new_with_operator_queries(
                65001,
                "192.0.2.1".into(),
                crate::authz::AuthTier::SensitiveRead,
                peer_tx,
                Some(operator_tx),
            );
            assert_peer_snapshot_outage(
                service,
                if drop_reply {
                    "peer manager dropped reply"
                } else {
                    "peer manager unavailable"
                },
            )
            .await;
            assert!(peer_rx.try_recv().is_err());
            actor.await.unwrap();
        }
    }

    #[tokio::test]
    async fn peer_snapshot_send_failures_are_unavailable_on_every_gnmi_surface() {
        // Load-bearing break: restoring the constructor's INTERNAL send-error
        // mapping makes Get and all four Subscribe surfaces fail this matrix.
        let (peer_tx, peer_rx) = tokio::sync::mpsc::channel(1);
        drop(peer_rx);
        let service = GnmiService::new(
            65001,
            "192.0.2.1".to_string(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        );
        assert_peer_snapshot_outage(service, "peer manager unavailable").await;
    }

    #[tokio::test]
    async fn peer_snapshot_reply_drops_are_unavailable_on_every_gnmi_surface() {
        // Load-bearing break: restoring the constructor's INTERNAL reply-error
        // mapping makes Get and all four Subscribe surfaces fail this matrix.
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(5);
        let actor = tokio::spawn(async move {
            for _ in 0..5 {
                let command = peer_rx.recv().await.expect("expected peer-manager read");
                assert!(matches!(
                    command,
                    PeerManagerCommand::ListPeers { .. }
                        | PeerManagerCommand::SubscribeSessionEvents { .. }
                ));
            }
        });
        let service = GnmiService::new(
            65001,
            "192.0.2.1".to_string(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        );
        assert_peer_snapshot_outage(service, "peer manager dropped reply").await;
        tokio::time::timeout(HANG_GUARD, actor)
            .await
            .expect("peer-manager fixture did not finish")
            .expect("peer-manager fixture failed");
    }

    #[tokio::test]
    async fn subscribe_once_streams_update_then_sync_then_ends() {
        let mut harness = serve(test_service(Vec::new())).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        );
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();

        let first = stream.message().await.unwrap().unwrap();
        assert!(matches!(
            first.response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        let second = stream.message().await.unwrap().unwrap();
        assert_eq!(
            second.response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        // ONCE closes the stream after the sync.
        assert!(stream.message().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn tcp_subscribe_deduplicates_overlapping_snapshot_paths() {
        // Load-bearing break: bypassing the final snapshot dedup emits the
        // subtree's router-id twice more instead of this exact two-leaf set.
        let subtree = mounted_path(&[pe("bgp"), pe("global"), pe("state")]);
        let leaf = global_leaf_path("router-id");
        let mut list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            subtree,
        );
        let duplicate = list.subscription[0].clone();
        let mut overlapping_leaf = duplicate.clone();
        overlapping_leaf.path = Some(leaf.clone());
        list.subscription.extend([duplicate, overlapping_leaf]);

        let mut harness = serve(test_service(Vec::new())).await;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            subscribe_paths(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![Some(global_leaf_path("as")), Some(leaf)]
        );
        assert_sync(&mut stream).await;
        assert!(next_bounded(&mut stream).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn subscribe_once_absent_neighbor_syncs_then_ends() {
        // Load-bearing break: delegating an absent concrete neighbor directly
        // to strict Get rendering returns NOT_FOUND instead of sync then EOF.
        let mut harness = serve(test_service(Vec::new())).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            neighbor_session_state_path("10.0.0.2"),
        );
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        assert_sync(&mut stream).await;
        assert!(next_bounded(&mut stream).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn subscribe_once_mixed_global_and_absent_neighbor_keeps_global() {
        // Load-bearing break: aborting or skipping the whole mixed plan either
        // returns NOT_FOUND or loses the global Updates before sync and EOF.
        let mut harness = serve(test_service(Vec::new())).await;
        let mut list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        );
        let mut absent = list.subscription[0].clone();
        absent.path = Some(neighbor_session_state_path("10.0.0.2"));
        list.subscription.push(absent);
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        let response = next_bounded(&mut stream).await.unwrap().unwrap();
        let Some(gnmi::subscribe_response::Response::Update(notification)) = response.response
        else {
            panic!("expected global Updates, got {response:?}");
        };
        assert_eq!(
            notification.update,
            render_global_updates(65001, "192.0.2.1", None, gnmi::Encoding::JsonIetf)
        );
        assert_sync(&mut stream).await;
        assert!(next_bounded(&mut stream).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn subscribe_poll_sends_initial_snapshot_then_per_poll() {
        let mut harness = serve(test_service(Vec::new())).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Poll,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        );
        // A channel-backed request stream so we can interleave Poll requests.
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx.send(subscribe_msg(list)).await.unwrap();
        let mut stream = harness
            .client
            .subscribe(ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();

        // POLL emits the initial data tree once, then a sync.
        let first = stream.message().await.unwrap().unwrap();
        assert!(matches!(
            first.response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        assert_eq!(
            stream.message().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );

        // A Poll triggers a fresh snapshot (update + sync).
        req_tx.send(poll_msg()).await.unwrap();
        assert!(matches!(
            stream.message().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        assert_eq!(
            stream.message().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
    }

    #[tokio::test]
    async fn subscribe_poll_rejects_a_non_poll_request_after_setup() {
        let mut harness = serve(test_service(Vec::new())).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Poll,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        );
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx.send(subscribe_msg(list.clone())).await.unwrap();
        let mut stream = harness
            .client
            .subscribe(ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            next_bounded(&mut stream).await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        assert_sync(&mut stream).await;

        // Only Poll is accepted after the initial list; another list is a
        // protocol error that ends the stream.
        req_tx.send(subscribe_msg(list)).await.unwrap();
        let error = next_bounded(&mut stream).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            error.message(),
            "POLL subscription accepts only Poll requests after setup"
        );
        assert!(next_bounded(&mut stream).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn subscribe_poll_absent_neighbor_later_appears_then_outage() {
        // Load-bearing break: strict or tombstoned absence prevents empty sync,
        // later exact peer Update, or the following actor UNAVAILABLE status.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let call = snapshot_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                match call {
                    0 => Ok(Vec::new()),
                    1 => Ok(vec![test_peer("10.0.0.2".parse().unwrap())]),
                    _ => Err(Status::unavailable("scripted peer outage")),
                }
            }
        });
        let mut harness = serve(service).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Poll,
            gnmi::SubscriptionMode::TargetDefined,
            neighbor_session_state_path("10.0.0.2"),
        );
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(3);
        req_tx.send(subscribe_msg(list)).await.unwrap();
        let mut stream = harness
            .client
            .subscribe(ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();
        assert_sync(&mut stream).await;
        req_tx.send(poll_msg()).await.unwrap();
        let response = next_bounded(&mut stream).await.unwrap().unwrap();
        let Some(gnmi::subscribe_response::Response::Update(notification)) = response.response
        else {
            panic!("expected appeared-peer Update, got {response:?}");
        };
        assert_eq!(
            notification.update,
            vec![leaf_update(
                neighbor_leaf_path(
                    &PeerKey::new("10.0.0.2".parse().unwrap(), None, None),
                    NeighborLeaf::SessionState
                ),
                &LeafValue::Str("ESTABLISHED".to_string()),
                gnmi::Encoding::JsonIetf,
            )]
        );
        assert_sync(&mut stream).await;
        req_tx.send(poll_msg()).await.unwrap();
        let error = next_bounded(&mut stream).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "scripted peer outage");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn subscribe_stream_sample_emits_initial_sync_and_resamples() {
        let mut harness = serve(test_service(Vec::new())).await;
        // 1s floor; a couple of ticks is enough to confirm resampling.
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(stream_sample_list(
                0,
            ))]))
            .await
            .unwrap()
            .into_inner();

        // First sample: update then sync.
        assert!(matches!(
            stream.message().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        assert_eq!(
            stream.message().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        // Second sample (after the floor): a fresh update, no repeated sync.
        assert!(matches!(
            stream.message().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        // Dropping the client end lets the sample task exit promptly via select!.
        drop(stream);
    }

    #[tokio::test(start_paused = true)]
    async fn stream_sample_schedules_each_path_and_batches_co_due_peer_reads() {
        // Load-bearing break: collapsing these intervals to one shared 2s timer
        // loses the 1s Update; rendering all paths per wake adds the slow path at
        // 1s, while snapshotting per path makes the 2s call count four, not three.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let peers = vec![
            test_peer("10.0.0.2".parse().unwrap()),
            test_peer("10.0.0.3".parse().unwrap()),
        ];
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peers = peers.clone();
            async move { Ok(peers) }
        });
        let (list, fast_path, slow_path) = two_interval_neighbor_sample_list();
        let plan = parse_subscription_list(&list).unwrap();
        assert!(plan.stream_controls.is_none());
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_stream_sample(plan, tx));
        tokio::task::yield_now().await;

        let initial = subscribe_updates(rx.try_recv().unwrap().unwrap());
        assert_eq!(initial.len(), 2);
        assert_eq!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let started = tokio::time::Instant::now();

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(fast_path.clone())]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(fast_path.clone()), Some(slow_path)]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Wake 1.5s late for the 3s deadline. Both paths render once at 4.5s,
        // then the fast path retains its original phase and fires at 5s.
        tokio::time::advance(Duration::from_millis(2_500)).await;
        tokio::task::yield_now().await;
        assert_eq!(subscribe_updates(rx.try_recv().unwrap().unwrap()).len(), 2);
        assert!(rx.try_recv().is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(fast_path)]
        );
        assert_eq!(
            tokio::time::Instant::now() - started,
            Duration::from_secs(5)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn controlled_sample_updates_only_seeds_then_heartbeat_forces_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let peer = test_peer("10.0.0.2".parse().unwrap());
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peer = peer.clone();
            async move { Ok(vec![peer]) }
        });
        let mut list = controlled_sample_list(
            neighbor_session_state_path("10.0.0.2"),
            true,
            1_000_000_000,
            2_000_000_000,
        );
        list.updates_only = true;
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_stream_sample(plan, tx));
        tokio::task::yield_now().await;

        assert_eq!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(subscribe_updates(rx.try_recv().unwrap().unwrap()).len(), 1);
        assert!(rx.try_recv().is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn controlled_sample_skips_other_deadlines_crossed_during_render() {
        // Load-bearing break: rearming only paths due before the render leaves
        // the 2s path overdue when the 1s render completes at 2.5s, causing an
        // immediate third snapshot instead of skipping that missed period.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let render_started = Arc::new(tokio::sync::Notify::new());
        let snapshot_started = Arc::clone(&render_started);
        let release_render = Arc::new(tokio::sync::Notify::new());
        let snapshot_release = Arc::clone(&release_render);
        let peers = vec![
            test_peer("10.0.0.2".parse().unwrap()),
            test_peer("10.0.0.3".parse().unwrap()),
        ];
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let call = snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let started = Arc::clone(&snapshot_started);
            let release = Arc::clone(&snapshot_release);
            let peers = peers.clone();
            async move {
                if call == 1 {
                    started.notify_one();
                    release.notified().await;
                }
                Ok(peers)
            }
        });
        let (mut list, _, _) = two_interval_neighbor_sample_list();
        for subscription in &mut list.subscription {
            subscription.suppress_redundant = true;
        }
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_stream_sample(plan, tx));
        tokio::task::yield_now().await;
        assert_eq!(subscribe_updates(rx.try_recv().unwrap().unwrap()).len(), 2);
        assert_eq!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::advance(Duration::from_secs(1)).await;
        render_started.notified().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_millis(1_500)).await;
        release_render.notify_one();
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(rx.try_recv().is_err());

        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn controlled_sample_evicts_absence_and_emits_same_value_reappearance() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let peers = Arc::new(Mutex::new(vec![test_peer("10.0.0.2".parse().unwrap())]));
        let snapshot = Arc::clone(&peers);
        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peers = snapshot.lock().unwrap().clone();
            async move { Ok(peers) }
        });
        let path = neighbor_session_state_path("10.0.0.2");
        let list = controlled_sample_list(path.clone(), true, 1_000_000_000, 0);
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_stream_sample(plan, tx));
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(path.clone())]
        );
        assert_eq!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());
        peers.lock().unwrap().clear();
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());
        peers
            .lock()
            .unwrap()
            .push(test_peer("10.0.0.2".parse().unwrap()));
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(path)]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    fn external_peer(negotiated: Option<u32>) -> PeerInfo {
        let mut peer = test_peer("10.0.0.2".parse().unwrap());
        peer.remote_asn_mode = crate::peer_types::RemoteAsnMode::External;
        peer.negotiated_remote_asn = negotiated;
        peer
    }

    /// `peer-as` is the configured number for a numeric neighbor and the
    /// session's AS for an `external`/`internal` one, absent (never 0) while
    /// that session is down.
    #[test]
    fn peer_as_follows_the_remote_asn_mode() {
        let peer_as = |peer: &PeerInfo| {
            neighbor_leaf_value(peer, 65001, NeighborLeaf::PeerAs).map(|value| match value {
                LeafValue::U32(asn) => asn,
                _ => panic!("peer-as is a uint32"),
            })
        };
        let numeric = test_peer("10.0.0.3".parse().unwrap());
        assert_eq!(peer_as(&numeric), Some(numeric.remote_asn));
        // Mutation-red: reading `remote_asn` reports 0, or the last OPEN's AS
        // after the session dropped.
        assert_eq!(peer_as(&external_peer(None)), None);
        assert_eq!(peer_as(&external_peer(Some(65009))), Some(65009));
        let mut internal = external_peer(None);
        internal.remote_asn_mode = crate::peer_types::RemoteAsnMode::Internal;
        assert_eq!(peer_as(&internal), None);
        internal.negotiated_remote_asn = Some(65001);
        assert_eq!(peer_as(&internal), Some(65001));
    }

    /// Get omits the leaf for a down `external` neighbor and renders the
    /// rest of its state.
    #[tokio::test]
    async fn get_omits_peer_as_for_a_down_external_neighbor() {
        let state = |peer: PeerInfo| async move {
            let response = test_service(vec![peer])
                .get(get_request(mounted_path(&[
                    pe("bgp"),
                    pe("neighbors"),
                    keyed_pe("neighbor", "neighbor-address", "10.0.0.2"),
                    pe("state"),
                ])))
                .await
                .unwrap()
                .into_inner();
            json_ietf_values(&response)
        };
        let down = state(external_peer(None)).await;
        assert_eq!(down.len(), 9);
        assert!(!down.contains(&"0".to_string()), "{down:?}");
        let up = state(external_peer(Some(65009))).await;
        assert_eq!(up[2], "65009");
    }

    /// `SAMPLE`, plain and with `suppress_redundant`: an initially absent
    /// leaf stays silent, it appears when the session establishes, a down
    /// session deletes it exactly (gNMI's delete for data that no longer
    /// exists, so the collector does not keep the last AS), and it reappears
    /// afterwards. `ON_CHANGE` does not cover `peer-as`.
    #[tokio::test(start_paused = true)]
    async fn sampled_peer_as_is_deleted_when_the_session_goes_down() {
        let path = neighbor_leaf_path(
            &PeerKey::new("10.0.0.2".parse().unwrap(), None, None),
            NeighborLeaf::PeerAs,
        );
        for suppress_redundant in [false, true] {
            let peers = Arc::new(Mutex::new(vec![external_peer(None)]));
            let snapshot = Arc::clone(&peers);
            let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
                let peers = snapshot.lock().unwrap().clone();
                async move { Ok(peers) }
            });
            let list = controlled_sample_list(path.clone(), suppress_redundant, 1_000_000_000, 0);
            let plan = parse_subscription_list(&list).unwrap();
            let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
            tokio::spawn(service.run_stream_sample(plan, tx));
            tokio::task::yield_now().await;
            // Down: the initial snapshot carries no peer-as, only the sync.
            assert_eq!(
                rx.try_recv().unwrap().unwrap().response,
                Some(gnmi::subscribe_response::Response::SyncResponse(true)),
                "suppress_redundant={suppress_redundant}"
            );
            let mut tick = async |peer: PeerInfo| {
                *peers.lock().unwrap() = vec![peer];
                tokio::time::advance(Duration::from_secs(1)).await;
                tokio::task::yield_now().await;
                rx.try_recv()
                    .ok()
                    .map(|response| subscribe_notification(response.unwrap()))
            };
            let still_down = tick(external_peer(None)).await;
            assert!(still_down.is_none(), "never delivered, never deleted");
            let up = tick(external_peer(Some(65009))).await.expect("established");
            assert_eq!(up.update.len(), 1);
            assert_eq!(up.update[0].path, Some(path.clone()));
            // Mutation-red: omitting the leaf leaves the collector at 65009.
            let down = tick(external_peer(None)).await.expect("a delete on down");
            assert_eq!(
                (down.update.len(), down.delete.as_slice()),
                (0, std::slice::from_ref(&path)),
                "suppress_redundant={suppress_redundant}"
            );
            assert!(tick(external_peer(None)).await.is_none(), "deleted once");
            let again = tick(external_peer(Some(65009))).await.expect("reappears");
            assert_eq!(again.update.len(), 1);
        }

        let on_change = parse_subscription_list(&stream_on_change_list(path)).unwrap_err();
        assert_eq!(on_change.code(), tonic::Code::Unimplemented);
    }

    /// Overlapping `suppress_redundant` subscriptions on one `peer-as` leaf
    /// (2 s and 3 s): the 2 s sample's delete evicts the leaf from the 3 s
    /// subscription's cache too, so when the session comes back with the
    /// same AS before the 3 s sample, that sample restores the leaf instead
    /// of suppressing it as unchanged.
    #[tokio::test(start_paused = true)]
    async fn a_peer_as_delete_evicts_every_overlapping_sample_cache() {
        let path = neighbor_leaf_path(
            &PeerKey::new("10.0.0.2".parse().unwrap(), None, None),
            NeighborLeaf::PeerAs,
        );
        let peers = Arc::new(Mutex::new(vec![external_peer(Some(65009))]));
        let snapshot = Arc::clone(&peers);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = snapshot.lock().unwrap().clone();
            async move { Ok(peers) }
        });
        let mut list = controlled_sample_list(path.clone(), true, 2_000_000_000, 0);
        let mut slower = list.subscription[0].clone();
        slower.sample_interval = 3_000_000_000;
        list.subscription.push(slower);
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_stream_sample(plan, tx));
        tokio::task::yield_now().await;
        let initial = subscribe_notification(rx.try_recv().unwrap().unwrap());
        assert_eq!(initial.update.len(), 1, "both subscriptions deliver it");
        assert_eq!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        let mut advance = async |seconds| {
            tokio::time::advance(Duration::from_secs(seconds)).await;
            tokio::task::yield_now().await;
            rx.try_recv()
                .ok()
                .map(|response| subscribe_notification(response.unwrap()))
        };
        // t=2: the 2 s sample finds the session down and deletes the leaf.
        *peers.lock().unwrap() = vec![external_peer(None)];
        let down = advance(2).await.expect("a delete at 2 s");
        assert_eq!(down.delete.as_slice(), std::slice::from_ref(&path));
        // The session is back with the same AS before the 3 s sample.
        *peers.lock().unwrap() = vec![external_peer(Some(65009))];
        // Mutation-red: an unevicted 3 s cache suppresses it as unchanged,
        // and the collector keeps no peer-as.
        let restored = advance(1).await.expect("the 3 s sample restores it");
        assert_eq!(restored.update.len(), 1);
        assert_eq!(restored.update[0].path, Some(path));
    }

    #[tokio::test]
    async fn controlled_updates_only_seed_propagates_snapshot_error_before_sync() {
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", || async {
            Err(Status::unavailable("seed snapshot unavailable"))
        });
        let mut list = controlled_sample_list(
            neighbor_session_state_path("10.0.0.2"),
            true,
            1_000_000_000,
            0,
        );
        list.updates_only = true;
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_stream_sample(plan, tx));
        let error = rx.recv().await.unwrap().unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "seed snapshot unavailable");
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn tcp_controlled_sample_suppresses_unchanged_then_heartbeats() {
        // Load-bearing breaks: dropping parsed controls reaches the 1s read as
        // an Update; bypassing controlled dispatch or heartbeat forcing misses
        // the accepted 2s refresh.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let peer = test_peer("10.0.0.2".parse().unwrap());
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peer = peer.clone();
            async move { Ok(vec![peer]) }
        });
        let path = neighbor_session_state_path("10.0.0.2");
        let list = controlled_sample_list(path.clone(), true, 1_000_000_000, 2_000_000_000);
        let mut harness = serve(service).await;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            subscribe_paths(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![Some(path.clone())]
        );
        assert_sync(&mut stream).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(1_500), stream.message())
                .await
                .is_err(),
            "unchanged 1s SAMPLE unexpectedly emitted"
        );
        let heartbeat = tokio::time::timeout(Duration::from_secs(1), stream.message())
            .await
            .expect("accepted 2s heartbeat missed its cadence")
            .unwrap()
            .unwrap();
        assert_eq!(subscribe_paths(heartbeat), vec![Some(path)]);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn overlapping_sample_sources_filter_before_dedup_with_private_caches() {
        // Load-bearing breaks: suppressing after final dedup loses the concrete
        // heartbeat; sharing one cache makes the wildcard's second peer look new.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let peers = vec![
            test_peer("10.0.0.2".parse().unwrap()),
            test_peer("10.0.0.3".parse().unwrap()),
        ];
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peers = peers.clone();
            async move { Ok(peers) }
        });
        let concrete = neighbor_session_state_path("10.0.0.2");
        let mut list = controlled_sample_list(concrete.clone(), true, 2_000_000_000, 1_000_000_000);
        let mut wildcard = list.subscription[0].clone();
        wildcard.path = Some(neighbor_session_state_wildcard_path());
        wildcard.sample_interval = 1_000_000_000;
        wildcard.heartbeat_interval = 0;
        list.subscription.push(wildcard);
        let plan = parse_subscription_list(&list).unwrap();
        let controls = plan.stream_controls.as_ref().unwrap();
        let mut caches = controls
            .iter()
            .map(|control| control.suppress_redundant.then(SampleValueCache::default))
            .collect::<Vec<_>>();
        let mut delivered = vec![DeliveredPeerAs::default(); plan.paths.len()];
        let initial = service
            .render_controlled_sample_snapshot(
                &plan,
                &[Some(true); MAX_SUBSCRIPTIONS],
                false,
                true,
                &mut caches,
                &mut delivered,
            )
            .await
            .unwrap();
        assert_eq!(subscribe_updates(initial[0].clone()).len(), 2);
        let mut due = [None; MAX_SUBSCRIPTIONS];
        due[0] = Some(true);
        due[1] = Some(false);
        let sampled = service
            .render_controlled_sample_snapshot(
                &plan,
                &due,
                false,
                false,
                &mut caches,
                &mut delivered,
            )
            .await
            .unwrap();
        assert_eq!(
            subscribe_paths(sampled.into_iter().next().unwrap()),
            vec![Some(concrete)]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tcp_subscribe_preserves_distinct_sample_intervals() {
        // Real TCP proof that parsing and dispatch reach the per-path scheduler.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(vec![
                    test_peer("10.0.0.2".parse().unwrap()),
                    test_peer("10.0.0.3".parse().unwrap()),
                ])
            }
        });
        let (list, fast_path, slow_path) = two_interval_neighbor_sample_list();
        let mut harness = serve(service).await;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            subscribe_updates(stream.message().await.unwrap().unwrap()).len(),
            2
        );
        assert_sync(&mut stream).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let fast = tokio::time::timeout(Duration::from_millis(1_500), stream.message())
            .await
            .expect("fast path missed its 1s window")
            .unwrap()
            .unwrap();
        assert_eq!(subscribe_paths(fast), vec![Some(fast_path.clone())]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let both = tokio::time::timeout(Duration::from_millis(1_500), stream.message())
            .await
            .expect("co-due paths missed their 2s window")
            .unwrap()
            .unwrap();
        assert_eq!(
            subscribe_paths(both),
            vec![Some(fast_path), Some(slow_path)]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn tcp_subscribe_rejects_invalid_second_interval_before_snapshot() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            async move { Ok(Vec::new()) }
        });
        let (mut list, _, _) = two_interval_neighbor_sample_list();
        list.subscription[1].sample_interval = 999_999_999;
        let mut harness = serve(service).await;
        let status = match harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
        {
            Err(status) => status,
            Ok(response) => response
                .into_inner()
                .message()
                .await
                .expect_err("invalid second interval must precede Update or sync_response"),
        };
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            status.message(),
            "gNMI subscription 2 sample_interval 999999999ns is outside supported range \
             [1000000000ns, 3600000000000ns]"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn subscribe_stream_sample_survives_absence_then_emits_peer() {
        // Load-bearing break: strict absent-neighbor rendering closes SAMPLE
        // with NOT_FOUND before a peer appearing after initial sync can emit.
        let peers = Arc::new(Mutex::new(Vec::new()));
        let snapshot = Arc::clone(&peers);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = snapshot.lock().unwrap().clone();
            async move { Ok(peers) }
        });
        let mut harness = serve(service).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Stream,
            gnmi::SubscriptionMode::Sample,
            neighbor_session_state_path("10.0.0.2"),
        );
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        assert_sync(&mut stream).await;
        peers
            .lock()
            .unwrap()
            .push(test_peer("10.0.0.2".parse().unwrap()));
        let response = next_bounded(&mut stream).await.unwrap().unwrap();
        let Some(gnmi::subscribe_response::Response::Update(notification)) = response.response
        else {
            panic!("expected appeared-peer Update, got {response:?}");
        };
        assert_eq!(notification.update.len(), 1);
    }

    #[tokio::test]
    async fn updates_only_once_is_sync_only_without_actor_reads() {
        // Load-bearing break: clearing `updates_only` for ONCE emits data and
        // queues ListPeers instead of ending immediately after sync.
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
        let mut harness = serve(GnmiService::new(
            65001,
            "192.0.2.1".into(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        ))
        .await;
        let mut list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            neighbor_session_state_wildcard_path(),
        );
        list.updates_only = true;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            next_bounded(&mut stream).await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert!(next_bounded(&mut stream).await.unwrap().is_none());
        assert!(matches!(
            peer_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        drop(stream);
        drop(harness);
    }

    #[tokio::test]
    async fn updates_only_poll_is_sync_only_without_actor_reads() {
        // Load-bearing break: clearing `updates_only` in POLL emits data and
        // queues ListPeers during the initial phase or either explicit poll.
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
        let mut harness = serve(GnmiService::new(
            65001,
            "192.0.2.1".into(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        ))
        .await;
        let mut list = subscription_list(
            gnmi::subscription_list::Mode::Poll,
            gnmi::SubscriptionMode::TargetDefined,
            neighbor_session_state_wildcard_path(),
        );
        list.updates_only = true;
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(3);
        req_tx.send(subscribe_msg(list)).await.unwrap();
        let mut stream = harness
            .client
            .subscribe(ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();
        for phase in 0..3 {
            assert_eq!(
                next_bounded(&mut stream).await.unwrap().unwrap().response,
                Some(gnmi::subscribe_response::Response::SyncResponse(true))
            );
            assert!(matches!(
                peer_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
            if phase < 2 {
                req_tx.send(poll_msg()).await.unwrap();
            }
        }
        drop(req_tx);
        assert!(next_bounded(&mut stream).await.unwrap().is_none());
        drop(stream);
        drop(harness);
    }

    #[tokio::test]
    async fn updates_only_stream_sample_resumes_updates_after_initial_sync() {
        // Load-bearing break: removing the updates_only clear suppresses all
        // reads; strict absence closes before the later peer and dropped reply.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(3);
        let calls = Arc::new(AtomicUsize::new(0));
        let actor_calls = Arc::clone(&calls);
        let actor = tokio::spawn(async move {
            for call in 1..=3 {
                let PeerManagerCommand::ListPeers { reply } = peer_rx.recv().await.unwrap() else {
                    panic!("expected ListPeers command");
                };
                actor_calls.store(call, Ordering::SeqCst);
                if call == 1 {
                    reply.send(Vec::new()).unwrap();
                } else if call == 2 {
                    reply
                        .send(vec![test_peer("10.0.0.2".parse().unwrap())])
                        .unwrap();
                }
            }
        });
        let mut harness = serve(GnmiService::new(
            65001,
            "192.0.2.1".into(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        ))
        .await;
        let mut list = subscription_list(
            gnmi::subscription_list::Mode::Stream,
            gnmi::SubscriptionMode::Sample,
            neighbor_session_state_path("10.0.0.2"),
        );
        list.updates_only = true;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            next_bounded(&mut stream).await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let sampled = tokio::time::timeout(Duration::from_secs(4), stream.message())
            .await
            .expect("two SAMPLE cycles timed out")
            .unwrap()
            .unwrap();
        let Some(gnmi::subscribe_response::Response::Update(notification)) = sampled.response
        else {
            panic!("expected sampled neighbor Update, got {sampled:?}");
        };
        assert_ne!(notification.update.len(), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let error = next_bounded(&mut stream).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "peer manager dropped reply");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        tokio::time::timeout(HANG_GUARD, actor)
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        drop(harness);
    }

    // --- ADR-0072 follow-up: Subscribe ON_CHANGE -------------------------

    fn neighbor_session_state_path(addr: &str) -> gnmi::Path {
        mounted_path(&[
            pe("bgp"),
            pe("neighbors"),
            keyed_pe("neighbor", "neighbor-address", addr),
            pe("state"),
            pe("session-state"),
        ])
    }

    fn neighbor_session_state_wildcard_path() -> gnmi::Path {
        mounted_path(&[
            pe("bgp"),
            pe("neighbors"),
            keyed_pe("neighbor", "neighbor-address", "*"),
            pe("state"),
            pe("session-state"),
        ])
    }

    fn stream_on_change_list(path: gnmi::Path) -> gnmi::SubscriptionList {
        gnmi::SubscriptionList {
            prefix: None,
            subscription: vec![gnmi::Subscription {
                path: Some(path),
                mode: gnmi::SubscriptionMode::OnChange as i32,
                sample_interval: 0,
                suppress_redundant: false,
                heartbeat_interval: 0,
            }],
            qos: None,
            mode: gnmi::subscription_list::Mode::Stream as i32,
            allow_aggregation: false,
            use_models: Vec::new(),
            encoding: gnmi::Encoding::JsonIetf as i32,
            updates_only: false,
        }
    }

    async fn next_on_change(rx: &mut SubscribeReceiver) -> Result<gnmi::SubscribeResponse, Status> {
        tokio::time::timeout(HANG_GUARD, rx.recv())
            .await
            .expect("ON_CHANGE response timed out")
            .expect("ON_CHANGE stream closed without status")
    }

    #[test]
    fn path_parser_accepts_wildcard_neighbor_address() {
        // Regression: gnmic and most OpenConfig collectors emit
        // `neighbor[neighbor-address=*]` to mean "all neighbors".
        // Both the explicit `*` and the no-key shorthand must lower
        // to the same `AllNeighbors` internal representation.
        let wildcard = parse_supported_path(&neighbor_session_state_wildcard_path()).unwrap();
        assert!(matches!(
            wildcard,
            SupportedPath::AllNeighbors {
                select: NeighborSelect::One(NeighborLeaf::SessionState)
            }
        ));

        let no_key = parse_supported_path(&mounted_path(&[
            pe("bgp"),
            pe("neighbors"),
            pe("neighbor"),
            pe("state"),
            pe("session-state"),
        ]))
        .unwrap();
        assert_eq!(no_key, wildcard);
    }

    #[test]
    fn validate_subscription_mode_accepts_on_change_for_session_state() {
        let path = neighbor_session_state_path("10.0.0.2");
        let subscription = gnmi::Subscription {
            path: Some(path.clone()),
            mode: gnmi::SubscriptionMode::OnChange as i32,
            sample_interval: 0,
            suppress_redundant: false,
            heartbeat_interval: 0,
        };
        validate_subscription_mode(gnmi::subscription_list::Mode::Stream, &subscription, &path)
            .expect("ON_CHANGE on the supported leaf must be accepted");

        // Wildcard form likewise.
        let wildcard = neighbor_session_state_wildcard_path();
        let subscription_wild = gnmi::Subscription {
            path: Some(wildcard.clone()),
            mode: gnmi::SubscriptionMode::OnChange as i32,
            sample_interval: 0,
            suppress_redundant: false,
            heartbeat_interval: 0,
        };
        validate_subscription_mode(
            gnmi::subscription_list::Mode::Stream,
            &subscription_wild,
            &wildcard,
        )
        .expect("ON_CHANGE on the wildcard form must be accepted");
    }

    #[test]
    fn validate_subscription_mode_rejects_on_change_for_other_leaves() {
        let path = mounted_path(&[
            pe("bgp"),
            pe("neighbors"),
            keyed_pe("neighbor", "neighbor-address", "10.0.0.2"),
            pe("state"),
            pe("peer-as"),
        ]);
        let subscription = gnmi::Subscription {
            path: Some(path.clone()),
            mode: gnmi::SubscriptionMode::OnChange as i32,
            sample_interval: 0,
            suppress_redundant: false,
            heartbeat_interval: 0,
        };
        let err =
            validate_subscription_mode(gnmi::subscription_list::Mode::Stream, &subscription, &path)
                .expect_err("ON_CHANGE on peer-as must be Unimplemented in v1");
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        assert!(
            err.message().contains("session-state"),
            "v1 rejection should mention the supported leaf so operators know what works"
        );
    }

    #[test]
    fn validate_subscription_mode_rejects_on_change_in_poll_and_once_modes() {
        let path = neighbor_session_state_path("10.0.0.2");
        let subscription = gnmi::Subscription {
            path: Some(path.clone()),
            mode: gnmi::SubscriptionMode::OnChange as i32,
            sample_interval: 0,
            suppress_redundant: false,
            heartbeat_interval: 0,
        };
        for outer in [
            gnmi::subscription_list::Mode::Once,
            gnmi::subscription_list::Mode::Poll,
        ] {
            let err = validate_subscription_mode(outer, &subscription, &path)
                .expect_err("ON_CHANGE outside STREAM must be rejected");
            assert_eq!(err.code(), tonic::Code::Unimplemented);
        }
    }

    #[test]
    fn parse_subscription_list_rejects_mixed_sample_and_on_change() {
        // STREAM with one SAMPLE and one ON_CHANGE subscription is
        // not v1-supported — the dispatch picks one mode for the
        // whole task.
        let list = gnmi::SubscriptionList {
            prefix: None,
            subscription: vec![
                gnmi::Subscription {
                    path: Some(neighbor_session_state_path("10.0.0.2")),
                    mode: gnmi::SubscriptionMode::OnChange as i32,
                    sample_interval: 0,
                    suppress_redundant: false,
                    heartbeat_interval: 0,
                },
                gnmi::Subscription {
                    path: Some(mounted_path(&[pe("bgp"), pe("global"), pe("state")])),
                    mode: gnmi::SubscriptionMode::Sample as i32,
                    sample_interval: 0,
                    suppress_redundant: false,
                    heartbeat_interval: 0,
                },
            ],
            qos: None,
            mode: gnmi::subscription_list::Mode::Stream as i32,
            allow_aggregation: false,
            use_models: Vec::new(),
            encoding: gnmi::Encoding::JsonIetf as i32,
            updates_only: false,
        };
        let err = parse_subscription_list(&list).expect_err("mixed modes must be rejected");
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }

    impl GnmiService {
        fn with_test_session_events(
            mut self,
            events: &broadcast::Sender<Arc<SessionEvent>>,
        ) -> Self {
            let events = events.clone();
            self.session_events = Arc::new(move || {
                let rx = events.subscribe();
                Box::pin(async move { Ok(rx) })
            });
            self
        }
    }

    fn session_event(
        event_type: crate::peer_types::SessionLifecycleEventType,
        new_state: Option<SessionState>,
    ) -> Arc<SessionEvent> {
        Arc::new(SessionEvent::Lifecycle(
            crate::peer_types::SessionLifecycleEvent {
                event_type,
                peer: "10.0.0.2".parse().unwrap(),
                peer_label: None,
                timestamp_unix_ms: 1_000,
                old_state: Some(SessionState::Established),
                new_state,
                session_role: Some("primary".to_string()),
                reason: "gNMI test event".to_string(),
            },
        ))
    }

    #[test]
    fn on_change_ignores_pending_collision_candidates() {
        let plan = parse_subscription_list(&stream_on_change_list(neighbor_session_state_path(
            "10.0.0.2",
        )))
        .unwrap();
        let mut event = session_event(
            crate::peer_types::SessionLifecycleEventType::StateChanged,
            Some(SessionState::OpenConfirm),
        );
        let SessionEvent::Lifecycle(row) = Arc::get_mut(&mut event).unwrap() else {
            unreachable!()
        };
        row.session_role = Some("inbound_candidate".into());
        assert!(build_session_state_on_change(&plan, &event).is_none());
        let SessionEvent::Lifecycle(row) = Arc::get_mut(&mut event).unwrap() else {
            unreachable!()
        };
        row.session_role = Some("primary".into());
        row.old_state = None;
        assert!(matches!(
            build_session_state_on_change(&plan, &event),
            Some(SessionStateObservation::Update(_))
        ));
    }

    fn live_service(peers: Vec<PeerInfo>) -> (GnmiService, broadcast::Sender<Arc<SessionEvent>>) {
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = peers.clone();
            async move { Ok(peers) }
        })
        .with_test_session_events(&events);
        (service, events)
    }

    #[tokio::test(start_paused = true)]
    async fn on_change_heartbeat_frees_its_render_slot_while_a_send_blocks() {
        // Load-bearing break: polling the heartbeat render only from the
        // stream loop leaves its shared render slot held for as long as the
        // loop waits on a client that stopped reading.
        use crate::peer_types::SessionLifecycleEventType::Lost;
        use std::sync::atomic::AtomicUsize;

        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (snapshot_calls, snapshot_gate) = (Arc::clone(&calls), Arc::clone(&gate));
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            // The initial snapshot answers; every later one waits on the gate.
            let gated = snapshot_calls.fetch_add(1, Ordering::SeqCst) > 0;
            let gate = Arc::clone(&snapshot_gate);
            async move {
                if gated {
                    gate.acquire().await.unwrap().forget();
                }
                Ok(vec![
                    test_peer("10.0.0.2".parse().unwrap()),
                    test_peer("10.0.0.3".parse().unwrap()),
                ])
            }
        })
        .with_test_session_events(&events);
        // A heartbeat path on 10.0.0.3, and a plain path on 10.0.0.2, the
        // peer `session_event` names.
        let mut list = stream_on_change_list(neighbor_session_state_path("10.0.0.3"));
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let mut without_heartbeat = list.subscription[0].clone();
        without_heartbeat.path = Some(neighbor_session_state_path("10.0.0.2"));
        without_heartbeat.heartbeat_interval = 0;
        list.subscription.push(without_heartbeat);
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(1);
        let stream = tokio::spawn(service.clone().run_on_change(plan, tx));
        assert_eq!(
            subscribe_updates(rx.recv().await.unwrap().unwrap()).len(),
            2
        );
        assert_eq!(
            rx.recv().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );

        // The heartbeat render takes a slot and waits on its peer snapshot.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(service.render_slots.available_permits(), RENDER_SLOTS - 1);
        // Events on the plain path fill the channel; the loop blocks in send.
        for _ in 0..3 {
            events
                .send(session_event(Lost, Some(SessionState::Idle)))
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        gate.add_permits(1);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(service.render_slots.available_permits(), RENDER_SLOTS);

        drop(rx);
        stream.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn ended_on_change_stream_leaves_no_heartbeat_render_behind() {
        // Load-bearing break: a detached heartbeat task outlives its stream,
        // waits for a render slot, and then renders a snapshot for a client
        // that is gone.
        use std::sync::atomic::AtomicUsize;

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            async move { Ok(vec![test_peer("10.0.0.2".parse().unwrap())]) }
        })
        .with_test_session_events(&events);
        let mut list = stream_on_change_list(neighbor_session_state_path("10.0.0.2"));
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        let stream = tokio::spawn(service.clone().run_on_change(plan, tx));
        assert_eq!(
            subscribe_updates(rx.recv().await.unwrap().unwrap()).len(),
            1
        );
        assert_eq!(
            rx.recv().await.unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Every slot is busy, so the heartbeat render queues for one.
        let held = Arc::clone(&service.render_slots)
            .acquire_many_owned(u32::try_from(RENDER_SLOTS).unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        // The client goes away and the stream ends.
        drop(rx);
        stream.await.unwrap();
        drop(held);
        tokio::time::sleep(Duration::from_millis(10)).await;

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(service.render_slots.available_permits(), RENDER_SLOTS);
    }

    #[test]
    fn concrete_neighbor_paths_count_their_roster_search() {
        // Load-bearing break: counting only the planned updates keeps sixteen
        // searches of a 65,536-neighbor roster (one update each) inline.
        let mut list = stream_on_change_list(neighbor_session_state_path("10.0.1.0"));
        list.subscription = (0..MAX_SUBSCRIPTIONS)
            .map(|index| gnmi::Subscription {
                path: Some(neighbor_session_state_path(&format!("10.0.1.{index}"))),
                ..list.subscription[0].clone()
            })
            .collect();
        let plan = parse_subscription_list(&list).unwrap();
        let (queries, _) = due_queries(&plan, |_| true);
        let planned = check_render_budget("Subscribe", &queries, 65_536).unwrap();
        assert_eq!(planned, MAX_SUBSCRIPTIONS);
        assert!(subscription_render_inline(planned, 1, 0));
        let traversed = roster_traversal(&queries, 65_536);
        assert_eq!(traversed, 65_536 * (MAX_SUBSCRIPTIONS + 1));
        assert!(!subscription_render_inline(planned, 1, traversed));

        let global = parse_subscription_list(&subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        ))
        .unwrap();
        assert_eq!(roster_traversal(&global.paths, 65_536), 0);
    }

    #[tokio::test]
    async fn retained_sample_state_counts_toward_moving_a_render_off_the_runtime() {
        // Load-bearing break: deciding on rendered updates alone keeps a tick
        // that drops 176,000 retained entries on the stream task once the
        // roster shrinks to nothing.
        use std::sync::atomic::AtomicU32;

        let neighbors = Arc::new(AtomicU32::new(1_000));
        let roster = Arc::clone(&neighbors);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = numbered_roster(roster.load(Ordering::SeqCst));
            async move { Ok(peers) }
        });
        let plan = parse_subscription_list(&repeated(
            controlled_sample_list(all_neighbors_path(), true, 0, 0),
            MAX_SUBSCRIPTIONS,
        ))
        .unwrap();
        let mut caches = (0..MAX_SUBSCRIPTIONS)
            .map(|_| Some(SampleValueCache::default()))
            .collect::<Vec<_>>();
        let mut delivered = vec![DeliveredPeerAs::default(); MAX_SUBSCRIPTIONS];
        service
            .render_controlled_sample_snapshot(
                &plan,
                &[Some(true); MAX_SUBSCRIPTIONS],
                false,
                true,
                &mut caches,
                &mut delivered,
            )
            .await
            .unwrap();

        // Ten cached leaves and one delivered `peer-as` per neighbor and path.
        let retained = retained_sample_entries(&caches, &delivered);
        assert_eq!(retained, MAX_SUBSCRIPTIONS * 11_000);
        assert!(subscription_render_inline(0, MAX_SUBSCRIPTIONS, 0));
        assert!(!subscription_render_inline(0, MAX_SUBSCRIPTIONS, retained));

        // The shrink tick itself: every delivered `peer-as` is deleted once and
        // the state comes back from the blocking pool empty.
        neighbors.store(0, Ordering::SeqCst);
        let shrunk = service
            .render_controlled_sample_snapshot(
                &plan,
                &[Some(false); MAX_SUBSCRIPTIONS],
                false,
                false,
                &mut caches,
                &mut delivered,
            )
            .await
            .unwrap();
        assert_eq!(subscribe_deletes(shrunk[0].clone()).len(), 1_000);
        assert_eq!(retained_sample_entries(&caches, &delivered), 0);
        assert_eq!(caches.len(), MAX_SUBSCRIPTIONS);
    }

    #[tokio::test]
    async fn subscribe_on_change_works_through_the_production_constructor() {
        // Load-bearing break: requiring an optional event store (or any
        // opt-in wiring beyond the peer-manager channel) before ON_CHANGE
        // starts fails this stream before the snapshot.
        use crate::peer_types::SessionLifecycleEventType::Lost;

        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(4);
        let events = broadcast::channel(16).0;
        let actor_events = events.clone();
        let actor = tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::ListPeers { reply } => {
                        let mut peer = test_peer("10.0.0.2".parse().unwrap());
                        peer.state = SessionState::Established;
                        let _ = reply.send(vec![peer]);
                    }
                    PeerManagerCommand::SubscribeSessionEvents { reply } => {
                        let _ = reply.send(actor_events.subscribe());
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });
        let service = GnmiService::new(
            65001,
            "192.0.2.1".to_string(),
            crate::authz::AuthTier::SensitiveRead,
            peer_tx,
        );
        let mut harness = serve(service).await;
        let path = neighbor_session_state_path("10.0.0.2");
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(
                stream_on_change_list(path.clone()),
            )]))
            .await
            .unwrap()
            .into_inner();
        let updates = subscribe_updates(next_bounded(&mut stream).await.unwrap().unwrap());
        assert_eq!(updates.len(), 1);
        assert_eq!(
            updates[0].val.as_ref().unwrap().value,
            Some(gnmi::typed_value::Value::JsonIetfVal(
                b"\"ESTABLISHED\"".to_vec()
            ))
        );
        assert_sync(&mut stream).await;

        events
            .send(session_event(Lost, Some(SessionState::Idle)))
            .unwrap();
        let updates = subscribe_updates(next_bounded(&mut stream).await.unwrap().unwrap());
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].path, Some(path));
        assert_eq!(
            updates[0].val.as_ref().unwrap().value,
            Some(gnmi::typed_value::Value::JsonIetfVal(b"\"IDLE\"".to_vec()))
        );
        drop(stream);
        drop(harness);
        actor.abort();
    }

    #[tokio::test]
    async fn on_change_broadcast_lag_closes_with_data_loss() {
        // Load-bearing break: skipping a lagged receive and continuing
        // delivers the newest transition instead of DATA_LOSS.
        use crate::peer_types::SessionLifecycleEventType::StateChanged;

        let events = broadcast::channel(1).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", || async {
            Ok(vec![test_peer("10.0.0.2".parse().unwrap())])
        })
        .with_test_session_events(&events);
        let plan = parse_subscription_list(&stream_on_change_list(
            neighbor_session_state_wildcard_path(),
        ))
        .unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        let task = tokio::spawn(service.run_on_change(plan, tx));
        assert!(matches!(
            next_on_change(&mut rx).await.unwrap().response,
            Some(gnmi::subscribe_response::Response::Update(_))
        ));
        assert!(matches!(
            next_on_change(&mut rx).await.unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        ));

        // The current-thread runtime cannot poll the subscriber between these
        // sends, so the one-slot broadcast overwrites two transitions.
        for state in [
            SessionState::Connect,
            SessionState::Active,
            SessionState::Idle,
        ] {
            events
                .send(session_event(StateChanged, Some(state)))
                .unwrap();
        }
        let error = next_on_change(&mut rx).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::DataLoss);
        assert!(error.message().contains("lagged by 2 events"), "{error}");
        tokio::time::timeout(HANG_GUARD, task)
            .await
            .expect("ON_CHANGE stream did not terminate after lag")
            .unwrap();
    }

    #[tokio::test]
    async fn on_change_delivers_a_transition_that_lands_during_the_snapshot_read() {
        // Load-bearing break: subscribing to the session broadcast after the
        // initial snapshot loses the transition, and the sentinel arrives
        // first.
        use crate::peer_types::SessionLifecycleEventType::{Lost, StateChanged};

        let events = broadcast::channel(16).0;
        let read_events = events.clone();
        // The read observes ESTABLISHED; the session drops before the
        // snapshot reaches the client.
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let mut peer = test_peer("10.0.0.2".parse().unwrap());
            peer.state = SessionState::Established;
            let _ = read_events.send(session_event(Lost, Some(SessionState::Idle)));
            async move { Ok(vec![peer]) }
        })
        .with_test_session_events(&events);
        let mut harness = serve(service).await;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(
                stream_on_change_list(neighbor_session_state_path("10.0.0.2")),
            )]))
            .await
            .unwrap()
            .into_inner();
        let state = |response| {
            let updates = subscribe_updates(response);
            assert_eq!(updates.len(), 1);
            updates[0].val.clone().unwrap().value
        };
        let json = |value: &[u8]| Some(gnmi::typed_value::Value::JsonIetfVal(value.to_vec()));

        assert_eq!(
            state(next_bounded(&mut stream).await.unwrap().unwrap()),
            json(b"\"ESTABLISHED\"")
        );
        assert_sync(&mut stream).await;
        events
            .send(session_event(StateChanged, Some(SessionState::Connect)))
            .unwrap();
        assert_eq!(
            state(next_bounded(&mut stream).await.unwrap().unwrap()),
            json(b"\"IDLE\""),
            "the transition behind the snapshot must follow sync_response"
        );
        assert_eq!(
            state(next_bounded(&mut stream).await.unwrap().unwrap()),
            json(b"\"CONNECT\"")
        );
    }

    #[tokio::test]
    async fn subscribe_on_change_emits_initial_snapshot_then_sync() {
        // Initial sync contract: one Update per configured peer
        // (including non-Established peers), then sync_response. The
        // wildcard subscription targets all peers.
        let mut peer_a = test_peer("10.0.0.2".parse().unwrap());
        peer_a.state = SessionState::Established;
        let mut peer_b = test_peer("10.0.0.3".parse().unwrap());
        peer_b.state = SessionState::Idle;
        let (service, _events) = live_service(vec![peer_a, peer_b]);
        let mut harness = serve(service).await;

        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(
                stream_on_change_list(neighbor_session_state_wildcard_path()),
            )]))
            .await
            .unwrap()
            .into_inner();

        let first = stream.message().await.unwrap().unwrap();
        let Some(gnmi::subscribe_response::Response::Update(update)) = first.response else {
            panic!("expected initial Update batch, got {first:?}");
        };
        assert_eq!(
            update.update.len(),
            2,
            "one Update per peer in the snapshot"
        );
        // The sort by address means 10.0.0.2 (Established) comes first.
        // Decode the JSON_IETF value to confirm the state strings round-trip.
        let states: Vec<String> = update
            .update
            .iter()
            .map(|u| match u.val.as_ref().unwrap().value.as_ref().unwrap() {
                gnmi::typed_value::Value::JsonIetfVal(bytes) => {
                    String::from_utf8(bytes.clone()).unwrap()
                }
                _ => panic!("unexpected encoding"),
            })
            .collect();
        assert_eq!(states, vec!["\"ESTABLISHED\"", "\"IDLE\""]);

        let second = stream.message().await.unwrap().unwrap();
        assert_eq!(
            second.response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );

        drop(stream);
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn on_change_heartbeats_batch_co_due_paths_and_skip_late_periods() {
        // Load-bearing breaks: bypassing ON_CHANGE timer dispatch loses the 1s
        // Update; completion-relative rearm loses the fixed-phase 5s Update;
        // rendering co-due paths separately raises the snapshot call count.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let peers = vec![
            test_peer("10.0.0.2".parse().unwrap()),
            test_peer("10.0.0.3".parse().unwrap()),
        ];
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peers = peers.clone();
            async move { Ok(peers) }
        })
        .with_test_session_events(&events);
        let fast_path = neighbor_session_state_path("10.0.0.2");
        let slow_path = neighbor_session_state_path("10.0.0.3");
        let mut list = stream_on_change_list(fast_path.clone());
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let mut slow = list.subscription[0].clone();
        slow.path = Some(slow_path.clone());
        slow.heartbeat_interval = 2_000_000_000;
        list.subscription.push(slow);
        let mut absent = list.subscription[0].clone();
        absent.path = Some(neighbor_session_state_path("10.0.0.4"));
        list.subscription.push(absent);
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_on_change(plan, tx));
        tokio::task::yield_now().await;

        assert_eq!(subscribe_updates(rx.try_recv().unwrap().unwrap()).len(), 2);
        assert_eq!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let started = tokio::time::Instant::now();

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(fast_path.clone())]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(fast_path.clone()), Some(slow_path.clone())]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        tokio::time::advance(Duration::from_millis(2_500)).await;
        tokio::task::yield_now().await;
        assert_eq!(subscribe_updates(rx.try_recv().unwrap().unwrap()).len(), 2);
        assert!(rx.try_recv().is_err(), "late wake burst more than once");
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(fast_path)]
        );
        assert_eq!(
            tokio::time::Instant::now() - started,
            Duration::from_secs(5)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        drop(rx);
    }

    #[tokio::test(start_paused = true)]
    async fn on_change_heartbeat_deletes_only_due_absent_present_paths() {
        // Load-bearing breaks: removing heartbeat absence reconciliation emits
        // nothing; reconciling every subscribed path also deletes the 2s peer.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let initial = vec![
            test_peer("10.0.0.2".parse().unwrap()),
            test_peer("10.0.0.3".parse().unwrap()),
        ];
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = if snapshot_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                initial.clone()
            } else {
                Vec::new()
            };
            async move { Ok(peers) }
        })
        .with_test_session_events(&events);
        let fast = neighbor_session_state_path("10.0.0.2");
        let slow = neighbor_session_state_path("10.0.0.3");
        let mut list = stream_on_change_list(fast.clone());
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let mut second = list.subscription[0].clone();
        second.path = Some(slow.clone());
        second.heartbeat_interval = 2_000_000_000;
        list.subscription.push(second);
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_on_change(plan, tx));
        tokio::task::yield_now().await;
        assert_eq!(subscribe_updates(rx.try_recv().unwrap().unwrap()).len(), 2);
        assert!(matches!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        ));

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_deletes(rx.try_recv().unwrap().unwrap()),
            vec![fast]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_deletes(rx.try_recv().unwrap().unwrap()),
            vec![slow]
        );
        assert!(rx.try_recv().is_err(), "1s path delete repeated at 2s");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        drop(rx);
    }

    #[tokio::test(start_paused = true)]
    async fn on_change_updates_only_reads_first_snapshot_at_heartbeat() {
        // Load-bearing break: retaining updates_only after sync drops the first
        // heartbeat; reading the baseline before sync increments the call count.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let peer = test_peer("10.0.0.2".parse().unwrap());
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peer = peer.clone();
            async move { Ok(vec![peer]) }
        })
        .with_test_session_events(&events);
        let path = neighbor_session_state_path("10.0.0.2");
        let mut list = stream_on_change_list(path.clone());
        list.updates_only = true;
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_on_change(plan, tx));
        tokio::task::yield_now().await;

        assert_eq!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            vec![Some(path)]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(rx);
    }

    #[tokio::test(start_paused = true)]
    async fn on_change_heartbeat_preserves_actor_error_status() {
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", || async {
            Err(Status::unavailable("heartbeat snapshot unavailable"))
        })
        .with_test_session_events(&events);
        let mut list = stream_on_change_list(neighbor_session_state_path("10.0.0.2"));
        list.updates_only = true;
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        tokio::spawn(service.run_on_change(plan, tx));
        tokio::task::yield_now().await;

        assert!(matches!(
            rx.try_recv().unwrap().unwrap().response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        let error = rx.try_recv().unwrap().unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "heartbeat snapshot unavailable");
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn tcp_on_change_dispatches_accepted_heartbeat() {
        // Real TCP control/dispatch proof: the parsed ON_CHANGE control must
        // reach its timer branch and cause a second actor-backed Update.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let peer = test_peer("10.0.0.2".parse().unwrap());
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let peer = peer.clone();
            async move { Ok(vec![peer]) }
        })
        .with_test_session_events(&events);
        let path = neighbor_session_state_path("10.0.0.2");
        let mut list = stream_on_change_list(path.clone());
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let mut harness = serve(service).await;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            subscribe_paths(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![Some(path.clone())]
        );
        assert_sync(&mut stream).await;
        assert_eq!(
            subscribe_paths(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![Some(path)]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        drop(stream);
        drop(harness);
    }

    #[tokio::test]
    async fn on_change_initial_snapshot_deduplicates_wildcard_and_concrete_paths() {
        let address = "10.0.0.2";
        let service = test_service(vec![test_peer(address.parse().unwrap())]);
        let mut list = stream_on_change_list(neighbor_session_state_wildcard_path());
        let mut concrete = list.subscription[0].clone();
        concrete.path = Some(neighbor_session_state_path(address));
        list.subscription.push(concrete);
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(1);
        let mut presence = HashMap::new();

        assert!(
            service
                .forward_on_change_snapshot(&plan, &tx, &mut presence)
                .await
        );
        drop(tx);
        assert_eq!(
            subscribe_paths(rx.recv().await.unwrap().unwrap()),
            vec![Some(neighbor_session_state_path(address))]
        );
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn on_change_failed_initial_send_does_not_seed_presence() {
        // Load-bearing break: inserting the initial paths before the channel
        // send leaves both rosters populated after this forced send failure.
        let service = test_service(vec![test_peer("10.0.0.2".parse().unwrap())]);
        let plan = parse_subscription_list(&stream_on_change_list(neighbor_session_state_path(
            "10.0.0.2",
        )))
        .unwrap();
        let (tx, rx) = subscribe_channel(1);
        drop(rx);
        let mut presence = HashMap::new();

        assert!(
            !service
                .forward_on_change_snapshot(&plan, &tx, &mut presence)
                .await
        );
        assert!(presence.is_empty());
    }

    #[tokio::test]
    async fn tcp_removal_presence_is_bounded_and_rearms_after_add() {
        // Load-bearing breaks: removing Unknown+updates_only suppresses the
        // first delete; retaining Present after it queues another heartbeat
        // delete; failing to mark PeerAdded Present suppresses the final delete.
        // Treating another empty-state event as removal exposes PeerDisabled.
        // Emitting Unknown on a normal empty baseline exposes the second stream.
        use crate::peer_types::SessionLifecycleEventType::{
            PeerAdded, PeerDisabled, PeerRemoved, StateChanged,
        };

        let events = broadcast::channel(64).0;
        // Heartbeat renders block on this gate. Without it, any wall-clock
        // stall that leaves a heartbeat due while the peer is Present lets
        // the render reconcile presence against the always-empty snapshot
        // and interleave a delete ahead of the awaited update.
        let render_permits = Arc::new(tokio::sync::Semaphore::new(0));
        let render_gate = Arc::clone(&render_permits);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let gate = Arc::clone(&render_gate);
            async move {
                gate.acquire_owned().await.unwrap().forget();
                Ok(Vec::new())
            }
        })
        .with_test_session_events(&events);
        let path = neighbor_session_state_path("10.0.0.2");
        let mut list = stream_on_change_list(path.clone());
        list.updates_only = true;
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let mut harness = serve(service).await;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        assert_sync(&mut stream).await;

        events.send(session_event(PeerRemoved, None)).unwrap();
        assert_eq!(
            subscribe_deletes(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![path.clone()]
        );

        events
            .send(session_event(PeerAdded, Some(SessionState::Idle)))
            .unwrap();
        let updates = subscribe_updates(next_bounded(&mut stream).await.unwrap().unwrap());
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].path, Some(path.clone()));
        let gnmi::typed_value::Value::JsonIetfVal(value) =
            updates[0].val.as_ref().unwrap().value.as_ref().unwrap()
        else {
            panic!("expected JSON_IETF session state")
        };
        assert_eq!(value, b"\"IDLE\"");

        for event in [
            session_event(PeerDisabled, None),
            session_event(StateChanged, Some(SessionState::Established)),
        ] {
            events.send(event).unwrap();
        }
        let updates = subscribe_updates(next_bounded(&mut stream).await.unwrap().unwrap());
        assert_eq!(updates.len(), 1);
        let gnmi::typed_value::Value::JsonIetfVal(value) =
            updates[0].val.as_ref().unwrap().value.as_ref().unwrap()
        else {
            panic!("expected JSON_IETF session state")
        };
        assert_eq!(value, b"\"ESTABLISHED\"");

        events.send(session_event(PeerRemoved, None)).unwrap();
        assert_eq!(
            subscribe_deletes(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![path.clone()]
        );
        // One permit: the absent-phase heartbeat this sleep proves silent.
        render_permits.add_permits(1);
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        events
            .send(session_event(PeerAdded, Some(SessionState::Idle)))
            .unwrap();
        assert_eq!(
            subscribe_paths(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![Some(path.clone())]
        );
        drop(stream);

        // The second stream's initial snapshot renders once; a straggling
        // first-stream heartbeat pending at drop can consume at most one.
        render_permits.add_permits(2);
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(
                stream_on_change_list(path.clone()),
            )]))
            .await
            .unwrap()
            .into_inner();
        assert_sync(&mut stream).await;
        for event in [
            session_event(PeerRemoved, None),
            session_event(PeerAdded, Some(SessionState::Idle)),
        ] {
            events.send(event).unwrap();
        }
        assert_eq!(
            subscribe_paths(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![Some(path.clone())]
        );
        events.send(session_event(PeerRemoved, None)).unwrap();
        assert_eq!(
            subscribe_deletes(next_bounded(&mut stream).await.unwrap().unwrap()),
            vec![path]
        );
        drop(stream);
        drop(harness);
    }

    #[tokio::test]
    async fn subscribe_on_change_streams_session_transitions() {
        // Load-bearing break: retaining the pending actor heartbeat lets its
        // stale ESTABLISHED render block and then overwrite the live IDLE event.
        use crate::peer_types::SessionLifecycleEventType::Lost;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls = Arc::clone(&calls);
        let render_started = Arc::new(tokio::sync::Notify::new());
        let snapshot_started = Arc::clone(&render_started);
        let release_render = Arc::new(tokio::sync::Notify::new());
        let snapshot_release = Arc::clone(&release_render);
        let events = broadcast::channel(64).0;
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let call = snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let started = Arc::clone(&snapshot_started);
            let release = Arc::clone(&snapshot_release);
            async move {
                let mut peer = test_peer("10.0.0.2".parse().unwrap());
                if call == 0 {
                    peer.state = SessionState::Established;
                    return Ok(vec![peer]);
                }
                if call == 1 {
                    peer.state = SessionState::Established;
                    started.notify_one();
                    release.notified().await;
                } else {
                    peer.state = SessionState::Idle;
                }
                Ok(vec![peer])
            }
        })
        .with_test_session_events(&events);
        let mut harness = serve(service).await;

        let mut list = stream_on_change_list(neighbor_session_state_path("10.0.0.2"));
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            subscribe_paths(next_bounded(&mut stream).await.unwrap().unwrap()).len(),
            1
        );
        assert_sync(&mut stream).await;
        tokio::time::timeout(HANG_GUARD, render_started.notified())
            .await
            .expect("heartbeat snapshot did not start");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        events
            .send(session_event(Lost, Some(SessionState::Idle)))
            .unwrap();

        // The event must remain deliverable while the actor-backed heartbeat
        // snapshot is deliberately held.
        let response = tokio::time::timeout(HANG_GUARD, stream.message())
            .await
            .expect("ON_CHANGE Update did not arrive (hang guard)")
            .unwrap()
            .unwrap();
        let Some(gnmi::subscribe_response::Response::Update(notif)) = response.response else {
            panic!("expected Update, got {response:?}");
        };
        assert_eq!(notif.update.len(), 1);
        let val = match notif.update[0]
            .val
            .as_ref()
            .unwrap()
            .value
            .as_ref()
            .unwrap()
        {
            gnmi::typed_value::Value::JsonIetfVal(bytes) => {
                String::from_utf8(bytes.clone()).unwrap()
            }
            other => panic!("unexpected encoding {other:?}"),
        };
        assert_eq!(val, "\"IDLE\"");

        let heartbeat = next_bounded(&mut stream).await.unwrap().unwrap();
        let replacement = subscribe_updates(heartbeat);
        assert_eq!(replacement.len(), 1);
        let gnmi::typed_value::Value::JsonIetfVal(value) =
            replacement[0].val.as_ref().unwrap().value.as_ref().unwrap()
        else {
            panic!("expected JSON_IETF session state")
        };
        assert_eq!(value, b"\"IDLE\"");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        drop(stream);
        drop(harness);
    }

    #[tokio::test]
    async fn subscribe_concurrency_cap_returns_resource_exhausted() {
        // A service whose concurrency ceiling is exhausted by a single live
        // stream rejects the next Subscribe with RESOURCE_EXHAUSTED.
        let mut service = test_service(Vec::new());
        service.subscribe_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let mut harness = serve(service).await;

        // Open a long-lived STREAM that holds the only permit. Keep the stream
        // handle alive (it owns the permit) for the rest of the test.
        let mut held = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(stream_sample_list(
                0,
            ))]))
            .await
            .unwrap()
            .into_inner();
        // Drain the first sample so the server task is definitely running and
        // holding its permit before the second subscribe races in.
        let _ = held.message().await.unwrap();

        // The handler rejects before opening the response stream, so the status
        // surfaces either on the initial `subscribe` call or on the first
        // `message()` of the returned (trailers-only) stream.
        let err = match harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(stream_sample_list(
                0,
            ))]))
            .await
        {
            Err(status) => status,
            Ok(response) => response
                .into_inner()
                .message()
                .await
                .expect_err("expected a RESOURCE_EXHAUSTED status, got a message"),
        };
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    }

    /// An authenticated client can hold a Subscribe handler open without ever
    /// sending a first frame. That silent request must still occupy one of the
    /// stream slots or it bypasses the concurrency cap and its queue bounds.
    #[tokio::test]
    async fn silent_subscribe_request_holds_a_stream_slot_before_first_frame() {
        let mut service = test_service(Vec::new());
        service.subscribe_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slots = Arc::clone(&service.subscribe_slots);
        let entered = Arc::new(AtomicUsize::new(0));
        let entered_interceptor = Arc::clone(&entered);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(GNmiServer::with_interceptor(service, move |request| {
                    entered_interceptor.fetch_add(1, Ordering::SeqCst);
                    Ok(request)
                }))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        let channel = Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut silent_client = GNmiClient::new(channel.clone());
        let (request_tx, request_rx) = tokio::sync::mpsc::channel::<gnmi::SubscribeRequest>(1);
        let silent = tokio::spawn(async move {
            silent_client
                .subscribe(ReceiverStream::new(request_rx))
                .await
        });
        tokio::time::timeout(HANG_GUARD, async {
            while entered.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("silent Subscribe must reach the server");
        let mut acquired = false;
        for _ in 0..1_000 {
            if slots.available_permits() == 0 {
                acquired = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            acquired,
            "silent Subscribe awaiting its first frame must occupy a stream slot"
        );

        let list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        );
        let mut active_client = GNmiClient::new(channel.clone());
        let result = active_client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await;
        let Err(status) = result else {
            panic!("silent Subscribe awaiting its first frame must hold the single stream slot");
        };
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);

        silent.abort();
        let _ = silent.await;
        drop(request_tx);
        drop(active_client);
        drop(channel);
        let _ = shutdown_tx.send(());
        tokio::time::timeout(HANG_GUARD, server)
            .await
            .expect("test server did not stop")
            .unwrap();
    }

    /// A completed ONCE snapshot holds its stream slot until its responses are
    /// drained, then releases the slot even while the response handle lives.
    #[tokio::test]
    async fn once_subscribe_releases_its_stream_slot_when_drained() {
        use tokio_stream::StreamExt as _;

        let mut service = test_service(Vec::new());
        service.subscribe_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        );
        let mut first = service
            .subscribe_from_stream(tokio_stream::iter(vec![Ok(subscribe_msg(list.clone()))]))
            .await
            .unwrap();
        assert_eq!(service.subscribe_slots.available_permits(), 0);
        let Err(error) = service
            .subscribe_from_stream(tokio_stream::iter(vec![Ok(subscribe_msg(list.clone()))]))
            .await
        else {
            panic!("undrained ONCE stream must occupy the only slot")
        };
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        while first.next().await.is_some() {}
        assert_eq!(service.subscribe_slots.available_permits(), 1);
        let second = service
            .subscribe_from_stream(tokio_stream::iter(vec![Ok(subscribe_msg(list))]))
            .await
            .expect("drained ONCE handle must not occupy the slot");
        assert_eq!(service.subscribe_slots.available_permits(), 0);
        drop(second);
        assert_eq!(service.subscribe_slots.available_permits(), 1);
        drop(first);
    }

    /// A silent Subscribe left open past the first-frame idle deadline fails
    /// with `DEADLINE_EXCEEDED` and releases its single stream slot for the next
    /// Subscribe. Time is paused once the handler owns the slot, so the test
    /// advances past `IDLE_TIMEOUT` without sleeping.
    #[tokio::test]
    async fn silent_subscribe_first_frame_timeout_releases_stream_slot() {
        let mut service = test_service(Vec::new());
        service.subscribe_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slots = Arc::clone(&service.subscribe_slots);
        let entered = Arc::new(AtomicUsize::new(0));
        let entered_interceptor = Arc::clone(&entered);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(GNmiServer::with_interceptor(service, move |request| {
                    entered_interceptor.fetch_add(1, Ordering::SeqCst);
                    Ok(request)
                }))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        let channel = Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut silent_client = GNmiClient::new(channel.clone());
        let (request_tx, request_rx) = tokio::sync::mpsc::channel::<gnmi::SubscribeRequest>(1);
        let mut silent = tokio::spawn(async move {
            silent_client
                .subscribe(ReceiverStream::new(request_rx))
                .await
        });
        tokio::time::timeout(HANG_GUARD, async {
            while entered.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            while slots.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("silent Subscribe must reach the handler and acquire the slot");

        tokio::time::pause();
        tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
        let result = tokio::time::timeout(IDLE_TIMEOUT + HANG_GUARD, &mut silent)
            .await
            .expect("silent Subscribe did not finish after the idle deadline")
            .expect("silent Subscribe task panicked");
        let Err(status) = result else {
            panic!("silent Subscribe must fail with DEADLINE_EXCEEDED");
        };
        assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
        tokio::time::resume();

        let list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[pe("bgp"), pe("global"), pe("state")]),
        );
        let mut active_client = GNmiClient::new(channel.clone());
        let active = tokio::time::timeout(
            HANG_GUARD,
            active_client.subscribe(tokio_stream::iter(vec![subscribe_msg(list)])),
        )
        .await
        .expect("successor Subscribe hung after the timed-out slot release")
        .expect("successor Subscribe must acquire the released stream slot");

        tokio::time::timeout(HANG_GUARD, async {
            while slots.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed-out and completed streams must release the single slot");

        drop(active);
        drop(active_client);
        drop(request_tx);
        drop(channel);
        let _ = shutdown_tx.send(());
        tokio::time::timeout(HANG_GUARD, server)
            .await
            .expect("test server did not stop")
            .unwrap();
    }

    fn wide_peer_service(peer_count: usize) -> (GnmiService, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::AtomicUsize;

        let render_count = Arc::new(AtomicUsize::new(0));
        let renders = Arc::clone(&render_count);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let seq = renders.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                Ok((0..peer_count)
                    .map(|i| {
                        let b2 = u8::try_from((i >> 8) & 0xff).unwrap();
                        let b3 = u8::try_from(i & 0xff).unwrap();
                        let mut peer = test_peer(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                            198, 51, b2, b3,
                        )));
                        peer.updates_sent = u64::try_from(seq).unwrap();
                        peer
                    })
                    .collect())
            }
        });
        (service, render_count)
    }

    #[tokio::test(start_paused = true)]
    async fn stream_sample_paused_reader_bounds_queued_bytes_and_recovers() {
        const PEER_COUNT: usize = 1_000;
        let (service, render_count) = wide_peer_service(PEER_COUNT);
        let mut list = stream_sample_list(1_000_000_000);
        list.subscription[0].path = Some(all_neighbors_path());
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        let task = tokio::spawn(service.run_stream_sample(plan, tx));

        // Wait deterministically for the blocking-pool initial render to enqueue,
        // then advance paused time 30 s with rx never polled.
        rx.wait_until_non_empty().await;
        for _ in 0..30 {
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        // Only the initial snapshot rendered and queued (10,000 updates, ~1.8 MiB
        // encoded), instead of 16+ snapshots (~160,000 updates) piling up.
        assert_eq!(
            render_count.load(Ordering::SeqCst),
            1,
            "stalled reader must pause further SAMPLE renders once queued bytes hit the budget"
        );
        let queued = rx.queued_bytes();
        assert!(
            queued > SUBSCRIBE_STREAM_MAX_QUEUED_BYTES,
            "1,000-peer snapshot must exceed the 1 MiB byte budget on its own (got {queued} bytes)"
        );

        // Recovery: draining the stalled snapshot + sync releases the byte
        // budget and delivers one fresh post-stall sample with no catch-up burst.
        let initial = rx.recv().await.unwrap().unwrap();
        let initial_bytes = prost::Message::encoded_len(&initial);
        assert_eq!(subscribe_updates(initial).len(), PEER_COUNT * 10);
        let sync = rx.recv().await.unwrap().unwrap();
        let sync_bytes = prost::Message::encoded_len(&sync);
        assert_eq!(
            sync.response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        // Queued bytes while stalled must stay within budget + one full render.
        assert!(
            queued <= SUBSCRIBE_STREAM_MAX_QUEUED_BYTES + initial_bytes + sync_bytes,
            "queued bytes {queued} exceeded budget + one render ({})",
            SUBSCRIBE_STREAM_MAX_QUEUED_BYTES + initial_bytes + sync_bytes
        );
        assert_eq!(rx.queued_bytes(), 0);

        // Producer wakes immediately and renders one fresh snapshot (seq == 2).
        let recovered = rx.recv().await.unwrap().unwrap();
        assert_eq!(subscribe_updates(recovered).len(), PEER_COUNT * 10);
        assert_eq!(render_count.load(Ordering::SeqCst), 2);

        // Missed ticks were coalesced: no burst arrives before the next 1 s period.
        tokio::time::advance(Duration::from_millis(500)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(rx.try_recv().is_err());

        drop(rx);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn controlled_stream_sample_paused_reader_bounds_queued_bytes_and_recovers() {
        const PEER_COUNT: usize = 1_000;
        let (service, render_count) = wide_peer_service(PEER_COUNT);
        let mut list = stream_sample_list(1_000_000_000);
        list.subscription[0].path = Some(all_neighbors_path());
        list.subscription[0].suppress_redundant = true;
        list.subscription[0].heartbeat_interval = 2_000_000_000;
        let plan = parse_subscription_list(&list).unwrap();
        assert!(plan.stream_controls.is_some());
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        let task = tokio::spawn(service.run_stream_sample(plan, tx));

        rx.wait_until_non_empty().await;
        for _ in 0..10 {
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(
            render_count.load(Ordering::SeqCst),
            1,
            "stalled reader must pause controlled SAMPLE renders once queued bytes hit the budget"
        );
        let queued = rx.queued_bytes();
        let initial = rx.recv().await.unwrap().unwrap();
        let initial_bytes = prost::Message::encoded_len(&initial);
        assert_eq!(subscribe_updates(initial).len(), PEER_COUNT * 10);
        let sync = rx.recv().await.unwrap().unwrap();
        let sync_bytes = prost::Message::encoded_len(&sync);
        assert_eq!(
            sync.response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert!(queued <= SUBSCRIBE_STREAM_MAX_QUEUED_BYTES + initial_bytes + sync_bytes);
        assert_eq!(rx.queued_bytes(), 0);

        // Draining wakes the stalled controlled SAMPLE loop and emits a fresh heartbeat/sample.
        let recovered = rx.recv().await.unwrap().unwrap();
        assert_ne!(subscribe_updates(recovered).len(), 0);
        assert_eq!(render_count.load(Ordering::SeqCst), 2);

        drop(rx);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn poll_paused_reader_bounds_queued_bytes_and_recovers() {
        const PEER_COUNT: usize = 1_000;
        let (service, render_count) = wide_peer_service(PEER_COUNT);
        let list = subscription_list(
            gnmi::subscription_list::Mode::Poll,
            gnmi::SubscriptionMode::TargetDefined,
            all_neighbors_path(),
        );
        let plan = parse_subscription_list(&list).unwrap();
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(8);
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        let task = tokio::spawn(service.run_poll(plan, ReceiverStream::new(req_rx), tx));

        rx.wait_until_non_empty().await;
        // Pipeline four Poll requests while the reader stays paused.
        for _ in 0..4 {
            req_tx
                .send(Ok(gnmi::SubscribeRequest {
                    request: Some(gnmi::subscribe_request::Request::Poll(gnmi::Poll {})),
                    extension: Vec::new(),
                }))
                .await
                .unwrap();
        }
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            render_count.load(Ordering::SeqCst),
            1,
            "stalled POLL reader must pause pipelined Poll renders once queued bytes hit the budget"
        );
        let queued = rx.queued_bytes();

        let initial = rx.recv().await.unwrap().unwrap();
        let initial_bytes = prost::Message::encoded_len(&initial);
        let sync = rx.recv().await.unwrap().unwrap();
        let sync_bytes = prost::Message::encoded_len(&sync);
        assert_eq!(
            sync.response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert!(queued <= SUBSCRIBE_STREAM_MAX_QUEUED_BYTES + initial_bytes + sync_bytes);
        assert_eq!(rx.queued_bytes(), 0);

        // Draining unblocks the first pipelined Poll immediately.
        let polled = rx.recv().await.unwrap().unwrap();
        assert_eq!(subscribe_updates(polled).len(), PEER_COUNT * 10);
        assert_eq!(render_count.load(Ordering::SeqCst), 2);

        drop(req_tx);
        drop(rx);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn on_change_heartbeat_paused_reader_bounds_bytes_and_recovers_on_quiet_network() {
        // 6,000 peers × 1 session-state leaf each exceeds 1 MiB encoded bytes
        // on the initial ON_CHANGE snapshot (well below MAX_RENDER_UPDATES).
        const PEER_COUNT: usize = 6_000;
        let events = broadcast::channel(16).0;
        let (service, render_count) = wide_peer_service(PEER_COUNT);
        let service = service.with_test_session_events(&events);
        let mut list = stream_on_change_list(neighbor_session_state_wildcard_path());
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let plan = parse_subscription_list(&list).unwrap();
        let (tx, mut rx) = subscribe_channel(SUBSCRIBE_CHANNEL_DEPTH);
        let task = tokio::spawn(service.run_on_change(plan, tx));

        rx.wait_until_non_empty().await;
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(
            render_count.load(Ordering::SeqCst),
            1,
            "stalled ON_CHANGE reader must suppress heartbeat renders once queued bytes hit budget"
        );
        let queued = rx.queued_bytes();
        assert!(
            queued > SUBSCRIBE_STREAM_MAX_QUEUED_BYTES,
            "6,000-peer ON_CHANGE snapshot must exceed 1 MiB (got {queued} bytes)"
        );

        // Drain the initial snapshot + sync with zero session events on a quiet
        // network: the budget-wait arm must wake and fire the overdue heartbeat.
        let initial = rx.recv().await.unwrap().unwrap();
        let initial_bytes = prost::Message::encoded_len(&initial);
        assert_eq!(subscribe_updates(initial).len(), PEER_COUNT);
        let sync = rx.recv().await.unwrap().unwrap();
        let sync_bytes = prost::Message::encoded_len(&sync);
        assert_eq!(
            sync.response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
        assert!(queued <= SUBSCRIBE_STREAM_MAX_QUEUED_BYTES + initial_bytes + sync_bytes);
        assert_eq!(rx.queued_bytes(), 0);

        let heartbeat = rx.recv().await.unwrap().unwrap();
        assert_eq!(subscribe_updates(heartbeat).len(), PEER_COUNT);
        assert_eq!(render_count.load(Ordering::SeqCst), 2);

        drop(rx);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn stale_neighbor_session_is_unavailable_without_hiding_other_reads() {
        let mut stale_peer = test_peer("10.0.0.2".parse().unwrap());
        stale_peer.state = SessionState::Idle;
        stale_peer.stale = true;
        stale_peer.flap_count = 1;
        stale_peer.remote_asn_mode = crate::peer_types::RemoteAsnMode::External;
        stale_peer.negotiated_remote_asn = None;
        let mut healthy = test_peer("10.0.0.3".parse().unwrap());
        healthy.state = SessionState::Established;
        healthy.remote_asn_mode = crate::peer_types::RemoteAsnMode::External;
        healthy.negotiated_remote_asn = Some(65009);

        let service = test_service(vec![stale_peer, healthy]);
        let stale_key = PeerKey::new("10.0.0.2".parse().unwrap(), None, None);

        let unknown_state = service
            .get(get_request(neighbor_session_state_path("10.0.0.2")))
            .await
            .unwrap_err();
        assert_eq!(
            unknown_state.code(),
            tonic::Code::Unavailable,
            "{unknown_state}"
        );
        let full_state = service
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "10.0.0.2"),
                pe("state"),
            ])))
            .await
            .unwrap_err();
        assert_eq!(full_state.code(), tonic::Code::Unavailable, "{full_state}");
        let negotiated_peer_as = service
            .get(get_request(neighbor_leaf_path(
                &stale_key,
                NeighborLeaf::PeerAs,
            )))
            .await
            .unwrap_err();
        assert_eq!(
            negotiated_peer_as.code(),
            tonic::Code::Unavailable,
            "{negotiated_peer_as}"
        );
        let transitions = service
            .get(get_request(neighbor_leaf_path(
                &stale_key,
                NeighborLeaf::EstablishedTransitions,
            )))
            .await
            .unwrap_err();
        assert_eq!(
            transitions.code(),
            tonic::Code::Unavailable,
            "{transitions}"
        );
        let all_neighbors = service
            .get(get_request(all_neighbors_path()))
            .await
            .unwrap_err();
        assert_eq!(
            all_neighbors.code(),
            tonic::Code::Unavailable,
            "{all_neighbors}"
        );

        // Manager-owned leaves on the stale row stay available.
        let enabled = service
            .get(get_request(neighbor_leaf_path(
                &stale_key,
                NeighborLeaf::Enabled,
            )))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(json_ietf_values(&enabled), vec!["true".to_string()]);
        let updates = service
            .get(get_request(neighbor_leaf_path(
                &stale_key,
                NeighborLeaf::UpdatesSent,
            )))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(json_ietf_values(&updates), vec!["\"12\"".to_string()]);

        // A different healthy keyed peer is unaffected.
        let healthy_state = service
            .get(get_request(neighbor_session_state_path("10.0.0.3")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            json_ietf_values(&healthy_state),
            vec!["\"ESTABLISHED\"".to_string()]
        );
    }

    #[tokio::test]
    async fn observed_idle_is_authoritative_and_stale_numeric_peer_as_remains_readable() {
        let global = test_service(Vec::new())
            .get(get_request(mounted_path(&[
                pe("bgp"),
                pe("global"),
                pe("state"),
            ])))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            json_ietf_values(&global),
            vec!["65001".to_string(), "\"192.0.2.1\"".to_string()]
        );

        let mut observed_idle = test_peer("10.0.0.5".parse().unwrap());
        observed_idle.state = SessionState::Idle;
        observed_idle.stale = false;
        let observed = test_service(vec![observed_idle])
            .get(get_request(neighbor_session_state_path("10.0.0.5")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(json_ietf_values(&observed), vec!["\"IDLE\"".to_string()]);

        let mut stale_numeric = test_peer("10.0.0.4".parse().unwrap());
        stale_numeric.state = SessionState::Idle;
        stale_numeric.stale = true;
        let numeric_peer_as = test_service(vec![stale_numeric])
            .get(get_request(neighbor_leaf_path(
                &PeerKey::new("10.0.0.4".parse().unwrap(), None, None),
                NeighborLeaf::PeerAs,
            )))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            json_ietf_values(&numeric_peer_as),
            vec!["65002".to_string()]
        );
    }

    fn changing_peers(peers: Vec<PeerInfo>) -> (GnmiService, Arc<Mutex<Vec<PeerInfo>>>) {
        let peers = Arc::new(Mutex::new(peers));
        let snapshot = Arc::clone(&peers);
        let service = GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = snapshot.lock().unwrap().clone();
            async move { Ok(peers) }
        });
        (service, peers)
    }

    async fn next_second() {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }

    fn assert_silent(rx: &mut SubscribeReceiver) {
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stale_wildcard_sample_keeps_known_leaves_and_recovers() {
        let mut stale = external_peer(None);
        stale.stale = true;
        let healthy = test_peer("10.0.0.3".parse().unwrap());
        let (service, peers) = changing_peers(vec![stale, healthy]);
        let list = controlled_sample_list(all_neighbors_path(), false, 1_000_000_000, 0);
        // Dial-out uses this same producer as dial-in STREAM.
        let mut rx = service.spawn_stream_subscription(&list).unwrap().responses;
        tokio::task::yield_now().await;
        let key = PeerKey::new("10.0.0.2".parse().unwrap(), None, None);
        let mut expected = NeighborSelect::AllState.leaves();
        expected.retain(|leaf| {
            !matches!(
                leaf,
                NeighborLeaf::SessionState
                    | NeighborLeaf::EstablishedTransitions
                    | NeighborLeaf::PeerAs
            )
        });
        let mut paths: Vec<_> = expected
            .into_iter()
            .map(|leaf| neighbor_leaf_path(&key, leaf))
            .collect();
        let healthy_key = PeerKey::new("10.0.0.3".parse().unwrap(), None, None);
        paths.extend(
            NeighborSelect::AllState
                .leaves()
                .into_iter()
                .map(|leaf| neighbor_leaf_path(&healthy_key, leaf)),
        );
        for initial in [true, false] {
            let notification = subscribe_notification(rx.try_recv().unwrap().unwrap());
            assert_eq!(notification.delete, [] as [gnmi::Path; 0]);
            assert!(
                notification
                    .update
                    .iter()
                    .filter_map(|u| u.path.as_ref())
                    .eq(&paths)
            );
            if initial {
                assert_eq!(rx.try_recv().unwrap().unwrap(), sync_response());
                next_second().await;
            }
        }
        peers.lock().unwrap()[0] = external_peer(Some(65009));
        next_second().await;
        let recovered = subscribe_notification(rx.try_recv().unwrap().unwrap());
        assert_eq!(recovered.delete, [] as [gnmi::Path; 0]);
        for leaf in [
            NeighborLeaf::SessionState,
            NeighborLeaf::EstablishedTransitions,
            NeighborLeaf::PeerAs,
        ] {
            let path = neighbor_leaf_path(&key, leaf);
            assert!(
                recovered
                    .update
                    .iter()
                    .any(|u| u.path.as_ref() == Some(&path))
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stale_sample_syncs_without_empty_updates() {
        let mut stale = external_peer(None);
        stale.stale = true;
        let (service, peers) = changing_peers(vec![stale]);
        let path = neighbor_session_state_path("10.0.0.2");
        let list = controlled_sample_list(path.clone(), false, 1_000_000_000, 0);
        let mut rx = service.spawn_stream_subscription(&list).unwrap().responses;
        tokio::task::yield_now().await;
        assert_eq!(rx.try_recv().unwrap().unwrap(), sync_response());
        next_second().await;
        assert_silent(&mut rx);
        peers.lock().unwrap()[0].stale = false;
        next_second().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            [Some(path)]
        );
    }

    async fn check_stale_peer_as(suppress: bool, heartbeat: u64) {
        let path = neighbor_leaf_path(
            &PeerKey::new("10.0.0.2".parse().unwrap(), None, None),
            NeighborLeaf::PeerAs,
        );
        let (service, peers) = changing_peers(vec![external_peer(Some(65009))]);
        let list = controlled_sample_list(path.clone(), suppress, 1_000_000_000, heartbeat);
        let mut rx = service.spawn_stream_subscription(&list).unwrap().responses;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            [Some(path.clone())]
        );
        assert_eq!(rx.try_recv().unwrap().unwrap(), sync_response());

        let mut stale = external_peer(None);
        stale.stale = true;
        peers.lock().unwrap()[0] = stale.clone();
        next_second().await;
        assert_silent(&mut rx);
        if suppress {
            next_second().await; // Forced heartbeat while unknown.
            assert_silent(&mut rx);
            peers.lock().unwrap()[0] = external_peer(Some(65009));
            next_second().await;
            assert_silent(&mut rx); // Same AS: the cache survived both ticks.
            peers.lock().unwrap()[0] = stale;
            next_second().await;
            assert_silent(&mut rx);
        }
        peers.lock().unwrap()[0] = external_peer(None);
        next_second().await;
        let down = subscribe_notification(rx.try_recv().unwrap().unwrap());
        assert_eq!(down.update, [] as [gnmi::Update; 0]);
        assert_eq!(down.delete, [path]);
        next_second().await;
        assert_silent(&mut rx);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_sample_deletes_peer_as_only_on_real_absence() {
        check_stale_peer_as(false, 0).await;
    }

    #[tokio::test(start_paused = true)]
    async fn stale_sample_heartbeat_preserves_suppression_and_delivered_peer_as() {
        check_stale_peer_as(true, 2_000_000_000).await;
    }

    #[tokio::test(start_paused = true)]
    async fn stale_on_change_heartbeat_preserves_presence_until_removal() {
        let events = broadcast::channel(64).0;
        let (service, peers) = changing_peers(vec![external_peer(Some(65009))]);
        let path = neighbor_session_state_path("10.0.0.2");
        let mut list = stream_on_change_list(path.clone());
        list.subscription[0].heartbeat_interval = 1_000_000_000;
        let mut rx = service
            .with_test_session_events(&events)
            .spawn_stream_subscription(&list)
            .unwrap()
            .responses;
        tokio::task::yield_now().await;
        assert_eq!(
            subscribe_paths(rx.try_recv().unwrap().unwrap()),
            [Some(path.clone())]
        );
        assert_eq!(rx.try_recv().unwrap().unwrap(), sync_response());
        peers.lock().unwrap()[0].stale = true;
        next_second().await;
        assert_silent(&mut rx);
        peers.lock().unwrap().clear();
        next_second().await;
        assert_eq!(subscribe_deletes(rx.try_recv().unwrap().unwrap()), [path]);
        next_second().await;
        assert_silent(&mut rx);
    }

    #[tokio::test]
    async fn stale_requested_snapshots_and_initial_on_change_are_unavailable() {
        let mut stale = external_peer(None);
        stale.stale = true;
        let (service, _events) = live_service(vec![stale]);
        let mut harness = serve(service).await;
        let path = neighbor_session_state_wildcard_path();
        let error = harness
            .client
            .get(get_request(path.clone()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        for list in [
            subscription_list(
                gnmi::subscription_list::Mode::Once,
                gnmi::SubscriptionMode::TargetDefined,
                path.clone(),
            ),
            subscription_list(
                gnmi::subscription_list::Mode::Poll,
                gnmi::SubscriptionMode::TargetDefined,
                path.clone(),
            ),
            stream_on_change_list(path),
        ] {
            let error = subscribe_outage_status(&mut harness.client, list).await;
            assert_eq!(error.code(), tonic::Code::Unavailable);
        }
    }

    #[tokio::test]
    async fn stream_sample_rejects_second_subscription_list_and_keeps_half_closed_stream() {
        let service = test_service(vec![test_peer("10.0.0.2".parse().unwrap())]);
        let mut harness = serve(service).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Stream,
            gnmi::SubscriptionMode::Sample,
            neighbor_session_state_path("10.0.0.2"),
        );
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx.send(subscribe_msg(list.clone())).await.unwrap();
        req_tx.send(subscribe_msg(list.clone())).await.unwrap();
        let mut duplicate = harness
            .client
            .subscribe(ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();
        let error = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match next_bounded(&mut duplicate).await {
                    Ok(Some(_)) => {}
                    Ok(None) => panic!("duplicate STREAM/SAMPLE list closed cleanly"),
                    Err(status) => break status,
                }
            }
        })
        .await
        .expect("duplicate STREAM/SAMPLE list did not end with InvalidArgument");
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");

        let mut half_closed = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        let initial = next_bounded(&mut half_closed).await.unwrap().unwrap();
        assert_eq!(subscribe_paths(initial).len(), 1);
        assert_sync(&mut half_closed).await;
        let tick = tokio::time::timeout(Duration::from_secs(3), half_closed.message())
            .await
            .expect("half-closed STREAM/SAMPLE stopped sampling")
            .unwrap()
            .unwrap();
        assert_eq!(subscribe_paths(tick).len(), 1);
        drop(req_tx);
    }

    #[tokio::test]
    async fn stream_on_change_rejects_second_subscription_list_and_keeps_half_closed_stream() {
        let (service, events) = live_service(vec![test_peer("10.0.0.2".parse().unwrap())]);
        let mut harness = serve(service).await;
        let list = stream_on_change_list(neighbor_session_state_wildcard_path());
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx.send(subscribe_msg(list.clone())).await.unwrap();
        req_tx.send(subscribe_msg(list.clone())).await.unwrap();
        let mut duplicate = harness
            .client
            .subscribe(ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();
        let error = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match next_bounded(&mut duplicate).await {
                    Ok(Some(_)) => {}
                    Ok(None) => panic!("duplicate STREAM/ON_CHANGE list closed cleanly"),
                    Err(status) => break status,
                }
            }
        })
        .await
        .expect("duplicate STREAM/ON_CHANGE list did not end with InvalidArgument");
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");

        let mut half_closed = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        let initial = next_bounded(&mut half_closed).await.unwrap().unwrap();
        assert_eq!(subscribe_paths(initial).len(), 1);
        assert_sync(&mut half_closed).await;
        events
            .send(session_event(
                crate::peer_types::SessionLifecycleEventType::StateChanged,
                Some(SessionState::Idle),
            ))
            .unwrap();
        let update = next_bounded(&mut half_closed).await.unwrap().unwrap();
        assert_eq!(subscribe_paths(update).len(), 1);
        drop(req_tx);
    }

    async fn subscribe_call_status(
        harness: &mut SubscribeHarness,
        list: gnmi::SubscriptionList,
    ) -> Status {
        match harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
        {
            Err(status) => status,
            Ok(response) => response
                .into_inner()
                .message()
                .await
                .expect_err("expected Subscribe to fail before any response"),
        }
    }

    #[tokio::test]
    async fn keyed_unkeyed_containers_are_rejected_for_get_and_subscribe() {
        let service = test_service(vec![test_peer("10.0.0.2".parse().unwrap())]);
        let mut harness = serve(service).await;
        let paths = [
            mounted_path(&[pe("bgp"), keyed_pe("global", "bogus", "1"), pe("state")]),
            mounted_path(&[
                pe("bgp"),
                keyed_pe("neighbors", "bogus", "1"),
                keyed_pe("neighbor", "neighbor-address", "10.0.0.2"),
                pe("state"),
            ]),
            mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "10.0.0.2"),
                pe("state"),
                keyed_pe("messages", "bogus", "1"),
            ]),
        ];
        for path in paths {
            let get = harness
                .client
                .get(get_request(path.clone()))
                .await
                .unwrap_err();
            assert_eq!(get.code(), tonic::Code::InvalidArgument, "{get}");
            let list = subscription_list(
                gnmi::subscription_list::Mode::Once,
                gnmi::SubscriptionMode::TargetDefined,
                path.clone(),
            );
            let subscribe = subscribe_call_status(&mut harness, list).await;
            assert_eq!(
                subscribe.code(),
                tonic::Code::InvalidArgument,
                "{subscribe}"
            );
        }

        for path in [
            mounted_path(&[pe("bgp"), pe("global"), pe("state"), pe("total-prefixes")]),
            mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "10.0.0.2"),
                pe("state"),
                pe("total-prefixes"),
            ]),
            mounted_path(&[pe("bgp"), keyed_pe("bogus", "bogus", "1")]),
        ] {
            let get = harness
                .client
                .get(get_request(path.clone()))
                .await
                .unwrap_err();
            assert_eq!(get.code(), tonic::Code::Unimplemented, "{get}");
            let list = subscription_list(
                gnmi::subscription_list::Mode::Once,
                gnmi::SubscriptionMode::TargetDefined,
                path.clone(),
            );
            let subscribe = subscribe_call_status(&mut harness, list).await;
            assert_eq!(subscribe.code(), tonic::Code::Unimplemented, "{subscribe}");
        }
    }

    #[tokio::test]
    async fn established_transitions_counts_entries_into_established() {
        let transitions = |state: SessionState, flap_count: u64| {
            let mut peer = test_peer("10.0.0.2".parse().unwrap());
            peer.state = state;
            peer.flap_count = flap_count;
            match neighbor_leaf_value(&peer, 65001, NeighborLeaf::EstablishedTransitions) {
                Some(LeafValue::U64(value)) => value,
                other => panic!("expected uint64 established-transitions, got {other:?}"),
            }
        };
        assert_eq!(transitions(SessionState::Established, 0), 1);
        assert_eq!(transitions(SessionState::Idle, 1), 1);
        assert_eq!(transitions(SessionState::Established, 1), 2);
        assert_eq!(transitions(SessionState::Idle, 0), 0);

        let mut peer = test_peer("10.0.0.2".parse().unwrap());
        peer.state = SessionState::Established;
        peer.flap_count = 1;
        let response = test_service(vec![peer])
            .get(get_request(neighbor_leaf_path(
                &PeerKey::new("10.0.0.2".parse().unwrap(), None, None),
                NeighborLeaf::EstablishedTransitions,
            )))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(json_ietf_values(&response), vec!["\"2\"".to_string()]);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        clippy::err_expect,
        reason = "one table of gNMI request-validation refusals; result payloads omit Debug"
    )]
    fn gnmi_request_validation_refusals_name_field_and_fix() {
        let check = |error: Status, code: tonic::Code, expected: &str| {
            assert_eq!(error.code(), code, "{error}");
            assert!(error.message().contains(expected), "{error}");
        };
        let valid_path = mounted_path(&[pe("bgp"), pe("global"), pe("state")]);

        let get = |r#type: i32| gnmi::GetRequest {
            path: vec![valid_path.clone()],
            r#type,
            encoding: gnmi::Encoding::JsonIetf as i32,
            ..Default::default()
        };
        check(
            validate_get_request(&get(999)).unwrap_err(),
            tonic::Code::InvalidArgument,
            "unknown gNMI Get data type 999",
        );
        check(
            validate_get_request(&get(gnmi::get_request::DataType::Config as i32)).unwrap_err(),
            tonic::Code::Unimplemented,
            "gNMI Get supports operational state only",
        );
        check(
            validate_encoding(999).unwrap_err(),
            tonic::Code::InvalidArgument,
            "unknown gNMI encoding 999",
        );
        check(
            validate_encoding(gnmi::Encoding::Proto as i32).unwrap_err(),
            tonic::Code::Unimplemented,
            "gNMI encoding PROTO is not supported",
        );
        check(
            validate_stream_subscription_list(&subscription_list(
                gnmi::subscription_list::Mode::Poll,
                gnmi::SubscriptionMode::TargetDefined,
                valid_path.clone(),
            ))
            .err()
            .expect("dial-out poll mode must fail"),
            tonic::Code::InvalidArgument,
            "dial-out subscriptions require STREAM mode",
        );

        check(
            parse_set_commit_action(vec![
                gnmi_ext::Extension { ext: None },
                gnmi_ext::Extension { ext: None },
            ])
            .err()
            .expect("two extensions must fail"),
            tonic::Code::InvalidArgument,
            "gNMI Set accepts at most one commit-confirmed extension",
        );
        check(
            parse_set_commit_action(vec![gnmi_ext::Extension {
                ext: Some(gnmi_ext::extension::Ext::Depth(gnmi_ext::Depth {
                    level: 1,
                })),
            }])
            .err()
            .expect("non-commit extension must fail"),
            tonic::Code::Unimplemented,
            "gNMI Set supports only the commit-confirmed extension",
        );
        check(
            parse_commit_extension(gnmi_ext::Commit {
                id: " ".into(),
                action: None,
            })
            .err()
            .expect("empty commit id must fail"),
            tonic::Code::InvalidArgument,
            "gNMI commit-confirmed extension requires a non-empty id",
        );
        check(
            parse_commit_extension(gnmi_ext::Commit {
                id: "id".into(),
                action: None,
            })
            .err()
            .expect("missing commit action must fail"),
            tonic::Code::InvalidArgument,
            "gNMI commit-confirmed extension requires an action",
        );
        check(
            rollback_duration_seconds(Some(prost_types::Duration {
                seconds: 0,
                nanos: 0,
            }))
            .unwrap_err(),
            tonic::Code::InvalidArgument,
            "gNMI commit-confirmed rollback_duration must be positive whole seconds",
        );
        check(
            rollback_duration_seconds(Some(prost_types::Duration {
                seconds: i64::from(u32::MAX) + 1,
                nanos: 0,
            }))
            .unwrap_err(),
            tonic::Code::InvalidArgument,
            "gNMI commit-confirmed rollback_duration is too large",
        );

        check(
            normalize_set_request(gnmi::SetRequest {
                delete: vec![valid_path.clone()],
                union_replace: vec![gnmi::Update::default()],
                ..Default::default()
            })
            .err()
            .expect("union_replace with delete must fail"),
            tonic::Code::InvalidArgument,
            "gNMI Set union_replace cannot be combined with delete, replace, or update",
        );
        #[allow(deprecated)]
        let deprecated_update = gnmi::Update {
            path: Some(valid_path.clone()),
            value: Some(gnmi::Value::default()),
            ..Default::default()
        };
        check(
            normalize_set_update(None, deprecated_update, "update")
                .err()
                .expect("deprecated Value must fail"),
            tonic::Code::InvalidArgument,
            "gNMI Set update uses deprecated Value; use TypedValue",
        );
        check(
            normalize_set_update(
                None,
                gnmi::Update {
                    path: Some(valid_path.clone()),
                    ..Default::default()
                },
                "update",
            )
            .err()
            .expect("missing TypedValue must fail"),
            tonic::Code::InvalidArgument,
            "gNMI Set update requires a TypedValue",
        );
        check(
            normalize_set_update(
                None,
                gnmi::Update {
                    val: Some(gnmi::TypedValue {
                        value: Some(gnmi::typed_value::Value::StringVal("x".into())),
                    }),
                    ..Default::default()
                },
                "update",
            )
            .err()
            .expect("missing update path must fail"),
            tonic::Code::InvalidArgument,
            "gNMI Set update requires a path",
        );
        let mut targeted = valid_path.clone();
        targeted.target = "router-a".into();
        check(
            normalize_set_path(None, &targeted).unwrap_err(),
            tonic::Code::InvalidArgument,
            "gNMI path target is only supported on the prefix",
        );

        let mut bad_mode = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            valid_path.clone(),
        );
        bad_mode.mode = 999;
        check(
            parse_subscription_list(&bad_mode)
                .err()
                .expect("unknown list mode must fail"),
            tonic::Code::InvalidArgument,
            "unknown Subscribe mode 999",
        );
        let mut missing_path = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            valid_path.clone(),
        );
        missing_path.subscription[0].path = None;
        check(
            parse_subscription_list(&missing_path)
                .err()
                .expect("missing subscription path must fail"),
            tonic::Code::InvalidArgument,
            "subscription path is required",
        );
        let mut bad_subscription_mode = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            valid_path.clone(),
        );
        bad_subscription_mode.subscription[0].mode = 999;
        check(
            parse_subscription_list(&bad_subscription_mode)
                .err()
                .expect("unknown subscription mode must fail"),
            tonic::Code::InvalidArgument,
            "unknown subscription mode 999",
        );
        check(
            validate_subscription_mode(
                gnmi::subscription_list::Mode::Once,
                &gnmi::Subscription {
                    mode: 999,
                    ..Default::default()
                },
                &valid_path,
            )
            .unwrap_err(),
            tonic::Code::InvalidArgument,
            "unknown subscription mode 999",
        );

        #[allow(deprecated)]
        let legacy = gnmi::Path {
            element: vec!["legacy".into()],
            ..Default::default()
        };
        check(
            combine_paths(None, &legacy).unwrap_err(),
            tonic::Code::InvalidArgument,
            "legacy string path elements are not supported; use PathElem",
        );
        check(
            parse_supported_path(&legacy).unwrap_err(),
            tonic::Code::InvalidArgument,
            "legacy string path elements are not supported; use PathElem",
        );
        let bad_origin = gnmi::Path {
            origin: "bogus".into(),
            ..Default::default()
        };
        check(
            parse_supported_path(&bad_origin).unwrap_err(),
            tonic::Code::InvalidArgument,
            "unsupported gNMI origin bogus",
        );
        check(
            parse_neighbors_path(&[pe("bogus")])
                .err()
                .expect("bad neighbor element must fail"),
            tonic::Code::Unimplemented,
            "unsupported OpenConfig BGP neighbors path",
        );
        let extra_key = gnmi::PathElem {
            name: "neighbor".into(),
            key: HashMap::from([
                ("neighbor-address".into(), "*".into()),
                ("extra".into(), "x".into()),
            ]),
        };
        check(
            parse_neighbors_path(&[extra_key])
                .err()
                .expect("extra neighbor key must fail"),
            tonic::Code::InvalidArgument,
            "neighbor supports only the neighbor-address key",
        );
        check(
            parse_neighbor_messages_leaf(&[pe("sent"), pe("UPDATE"), pe("extra")])
                .err()
                .expect("bad message path must fail"),
            tonic::Code::Unimplemented,
            "unsupported OpenConfig BGP neighbor message counter path",
        );
        check(
            expect_no_keys(&pe("bogus"), "messages").unwrap_err(),
            tonic::Code::Unimplemented,
            "unsupported OpenConfig path",
        );
        check(
            expect_name_no_keys(&pe("bogus"), &["sent", "received"]).unwrap_err(),
            tonic::Code::Unimplemented,
            "unsupported OpenConfig path",
        );
        check(
            expect_key_alias(&pe("bogus"), "protocol", "identifier", &["BGP"]).unwrap_err(),
            tonic::Code::Unimplemented,
            "unsupported OpenConfig path",
        );
        check(
            expect_key_alias(&pe("protocol"), "protocol", "identifier", &["BGP"]).unwrap_err(),
            tonic::Code::InvalidArgument,
            "protocol requires only the identifier key",
        );
        check(
            expect_key_alias(
                &keyed_pe("protocol", "identifier", "ISIS"),
                "protocol",
                "identifier",
                &["BGP"],
            )
            .unwrap_err(),
            tonic::Code::NotFound,
            "protocol[identifier=ISIS] is not present",
        );
        check(
            expect_protocol_key(&pe("bogus")).unwrap_err(),
            tonic::Code::Unimplemented,
            "unsupported OpenConfig path",
        );
        check(
            expect_protocol_key(&pe("protocol")).unwrap_err(),
            tonic::Code::InvalidArgument,
            "protocol requires identifier and name keys",
        );
        let protocol = |identifier: &str, name: &str| gnmi::PathElem {
            name: "protocol".into(),
            key: HashMap::from([
                ("identifier".into(), identifier.into()),
                ("name".into(), name.into()),
            ]),
        };
        check(
            expect_protocol_key(&protocol("ISIS", "BGP")).unwrap_err(),
            tonic::Code::NotFound,
            "protocol identifier ISIS is not present",
        );
        check(
            expect_protocol_key(&protocol("BGP", "OTHER")).unwrap_err(),
            tonic::Code::NotFound,
            "protocol name OTHER is not present",
        );
    }

    #[tokio::test]
    async fn get_and_subscribe_neighbor_local_as_uses_session_local_asn() {
        let mut custom = test_peer("203.0.113.2".parse().unwrap());
        custom.local_asn = Some(65100);
        let default_peer = test_peer("203.0.113.3".parse().unwrap());

        let service = test_service(vec![custom.clone(), default_peer.clone()]);

        // Get: neighbor with local_asn reports 65100; neighbor without reports global 65001.
        for (addr, expected) in [("203.0.113.2", "65100"), ("203.0.113.3", "65001")] {
            let response = service
                .get(get_request(mounted_path(&[
                    pe("bgp"),
                    pe("neighbors"),
                    keyed_pe("neighbor", "neighbor-address", addr),
                    pe("state"),
                    pe("local-as"),
                ])))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                json_ietf_values(&response),
                vec![expected.to_string()],
                "gNMI Get local-as for {addr}"
            );
        }

        // Subscribe ONCE: neighbor with local_asn streams 65100.
        let mut harness = serve(test_service(vec![custom, default_peer])).await;
        let list = subscription_list(
            gnmi::subscription_list::Mode::Once,
            gnmi::SubscriptionMode::TargetDefined,
            mounted_path(&[
                pe("bgp"),
                pe("neighbors"),
                keyed_pe("neighbor", "neighbor-address", "203.0.113.2"),
                pe("state"),
                pe("local-as"),
            ]),
        );
        let mut stream = harness
            .client
            .subscribe(tokio_stream::iter(vec![subscribe_msg(list)]))
            .await
            .unwrap()
            .into_inner();
        let first = stream.message().await.unwrap().unwrap();
        let Some(gnmi::subscribe_response::Response::Update(notification)) = first.response else {
            panic!("expected Subscribe Update notification");
        };
        assert_eq!(notification.update.len(), 1);
        let Some(gnmi::typed_value::Value::JsonIetfVal(bytes)) = notification.update[0]
            .val
            .as_ref()
            .and_then(|v| v.value.as_ref())
        else {
            panic!("expected JSON_IETF value");
        };
        assert_eq!(std::str::from_utf8(bytes).unwrap(), "65100");
        let second = stream.message().await.unwrap().unwrap();
        assert_eq!(
            second.response,
            Some(gnmi::subscribe_response::Response::SyncResponse(true))
        );
    }
}
