use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustbgpd_api::peer_types::{
    CatalogMutationError, ConfigEvent, DynamicNeighborInfo, EnqueuedOperatorQuery,
    OwnedCatalogMutation, OwnedCatalogMutationOutcome, OwnedHotUpdatePeerOutcome,
    OwnedNeighborMutation, OwnedNeighborMutationError, OwnedNeighborMutationOutcome, PeerKey,
    PeerManagerCommand, PeerManagerNeighborConfig, PeerManagerOperatorQuery,
    PeerManagerReadinessQuery, PeerReconcileAuthority, PeerReconfigureError, PolicyEvent,
    RuntimeConfigDiff, RuntimeConfigDiffError, RuntimeConfigTransactionPlanError, SessionEvent,
    SessionLifecycleEvent,
};
use rustbgpd_api::server::ConfigTransactionApplyError;
use rustbgpd_bmp::BmpEvent;
use rustbgpd_fsm::PeerConfig;
use rustbgpd_policy::PolicyChain;
use rustbgpd_rib::{OutboundPrefixLimitOwner, PeerId, RibUpdate};
use rustbgpd_telemetry::{BgpMetrics, LogThrottle};
use rustbgpd_transport::SessionNotification;
use rustbgpd_transport::{
    PeerHandle, SessionLifecycleNotification,
    SessionNotificationEvent as TransportNotificationEvent, SessionNotificationReceiver,
    SessionNotificationSender, SessionQueryOutcome, TransportConfig, session_notification_channel,
};
use rustbgpd_wire::{Afi, Safi};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

#[cfg(test)]
use crate::config::BGP_PORT;
use crate::config::{Config, DIAL_PORT, raw_config_document_bounded};
use crate::policy_admin::{
    global_policy_chains_from_config, named_neighbor_set_from_config,
    named_neighbor_sets_from_config, named_peer_group_from_config, named_peer_groups_from_config,
    named_policies_from_config, named_policy_from_config, neighbor_policy_chains_from_config,
};

mod admission;
mod bfd;
mod bmp;
mod conditional;
mod configured_owners;
mod connection_log;
mod dampening_control;
mod dynamic;
mod events;
pub(crate) mod generation;
mod inbound;
mod lifecycle;
mod link_failover;
mod notifications;
mod peer_table;
mod policy;
mod queries;
mod reconcile;
mod recovery;
mod retained_dynamic;
mod rotation;
pub(crate) use dynamic::in_dynamic_range;
pub(crate) use policy::reset_sessions_without_route_refresh;
pub(crate) use rotation::TCP_AO_AWAITING_PEER_PREFIX;
mod snapshot;
mod unnumbered;
pub(crate) use unnumbered::{Unnumbered, UnnumberedRuntime};
#[cfg(test)]
pub(crate) mod test_support;
mod update_group_plan;

use dynamic::{AcceptedDynamicRange, DeadLetteredPending, DynamicRange};
use peer_table::{ManagedPeer, PeerTable};

/// Build a future directly on the heap and pin it there.
///
/// `Box::pin(make_future())` in an unoptimized build first writes the whole
/// future into a slot of the calling poll function's frame, and every such
/// call keeps its own slot. A handler with many large arms then needs a
/// frame of their sum on each poll, whichever arm runs. Built inside this
/// call, the future's slot is in a frame that is gone before it is polled.
pub(super) fn boxed<F: Future>(make: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(make())
}

const DEFAULT_HOLD_TIME: u16 = rustbgpd_fsm::DEFAULT_HOLD_TIME;
const DEFAULT_CONNECT_RETRY_TIME: u16 = crate::config::DEFAULT_CONNECT_RETRY_TIME;
const BMP_STATS_INTERVAL_SECS: u64 = 60;

/// The current policy-transaction phase used to label operator-read waits.
/// Labels `bgp_peer_manager_operator_query_wait_seconds{seam}`; the set is
/// closed and every value is pre-registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OperatorReadSeam {
    /// No marked policy command overlapped the read's send-to-service interval.
    Unfenced,
    /// Policy preflight, cohort selection, destination prestage and session setup.
    Prestage,
    /// A forward reload awaiting the cohort RIB transition.
    ForwardTransition,
    /// A reload's authoritative commit batches.
    CommitBatches,
    /// A rejected reload's rollback.
    Rollback,
}

impl OperatorReadSeam {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Unfenced => "unfenced",
            Self::Prestage => "prestage",
            Self::ForwardTransition => "forward_transition",
            Self::CommitBatches => "commit_batches",
            Self::Rollback => "rollback",
        }
    }
}

/// Hard deadline for any single per-peer `query_state` request. Bounded so a
/// session task that's parked on TCP write back-pressure can't hang an admin
/// path (`ListPeers`, `GetPeerState`, periodic BMP stats). 100ms is well
/// above any healthy session-task command latency (typically <1ms) and well
/// below the 5-minute soak-harness gRPC health-check cadence, so a single
/// stalled peer surfaces as `stale = true` instead of as a wedged RPC.
const PEER_QUERY_TIMEOUT: Duration = Duration::from_millis(100);

/// One retry allowance shared by every clean-convergence state check in a
/// settlement-owned policy cohort. A first 100 ms miss may be load rather
/// than session loss; it is retried at most once, and the retries together
/// spend at most this much time. Work between state checks is not charged.
const CLEAN_STATE_QUERY_WINDOW: Duration = Duration::from_secs(2);

/// Hard deadline for any single peer-session policy hot-apply (import or
/// export). Larger than [`PEER_QUERY_TIMEOUT`] because applying a policy
/// chain involves more session-side work than a state read, but still
/// bounded so a stalled peer can't park the peer-manager actor mid-reload.
/// If a policy update fails this deadline, the new policy still applies on
/// the peer's next session restart — the warn! is just a heads-up.
const PEER_POLICY_UPDATE_TIMEOUT: Duration = Duration::from_millis(500);

/// Hard deadline for any single peer-session lifecycle command send or
/// shutdown join driven by the `PeerManager` actor. The session command channel
/// is bounded, so a session task parked on TCP write back-pressure can stop
/// draining it; actor paths must fail/log within this deadline instead of
/// blocking every peer's RPC/reconcile work behind one stalled session.
const PEER_LIFECYCLE_COMMAND_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum number of independently owned peers drained at once during
/// process shutdown, and of per-peer command chains in flight in one sweep
/// ([`bounded_fan_out`]). Each peer still drains a pending inbound candidate
/// before its primary session, preserving the collision-owner ordering, while
/// the fixed cross-peer cap prevents the daemon's shutdown time, or a sweep,
/// from growing as `peer_count * PEER_LIFECYCLE_COMMAND_TIMEOUT` under
/// transport back-pressure.
const PEER_SHUTDOWN_CONCURRENCY: usize = 64;

/// Run independent per-peer command chains with at most
/// [`PEER_SHUTDOWN_CONCURRENCY`] in flight; outputs come back in input order.
///
/// For chains of steps that each keep their own deadline from when they
/// start, such as a delete's pending shutdown, Cease and primary shutdown,
/// and whose steps start real work, such as a session teardown or a Route
/// Refresh. Sessions parked on a full RIB mailbox (ADR-0078) keep draining
/// their command channels: parked mutations refuse explicitly, and reads and
/// closes keep running. A chain whose step waits on a session that does not
/// finish promptly still holds a slot until its steps time out while every
/// other chain passes it, so W such sessions cost
/// `ceil(W / PEER_SHUTDOWN_CONCURRENCY)` chain windows however many peers the
/// sweep covers. A single command per peer needs no cap: send them all at
/// once with `join_all` and they share one window.
fn bounded_fan_out<F: Future>(
    chains: impl IntoIterator<Item = F>,
) -> impl Future<Output = Vec<F::Output>> {
    use futures::StreamExt as _;
    let chains = futures::stream::iter(chains.into_iter().enumerate())
        .map(|(index, chain)| async move { (index, chain.await) })
        .buffer_unordered(PEER_SHUTDOWN_CONCURRENCY)
        .collect::<Vec<_>>();
    async move {
        let mut outputs = chains.await;
        outputs.sort_unstable_by_key(|(index, _)| *index);
        outputs.into_iter().map(|(_, output)| output).collect()
    }
}

/// Readiness requests serviced after each bounded policy-transaction step.
/// A small fixed budget prevents probe traffic from starving forward policy
/// progress while still keeping the unchanged 200 ms end-to-end deadline.
const READINESS_QUERY_BUDGET_PER_POLICY_STEP: usize = 1;
/// How many events of one kind (BFD state changes, session notifications,
/// notification events) a policy walk takes from its queue at one seam. A
/// unit has at least two seams, so this is a bound per seam, not per unit.
/// It does not bound what a served handler drains on its own: session
/// lifecycle events are drained whole, and a notification round that
/// retires, replaces or promotes a session, or a BFD Down that retires a
/// pending inbound session, handles every session notification queued at
/// that moment. `events_served` counts each of those as handled, except a
/// notification the walk holds.
const OWNED_WALK_EVENT_BUDGET: usize = 8;

// A new BFD Down can overwrite a queued level without another wake. Slice
// the wait rather than consuming a held Up to wake it.
const OWNED_EVENT_SLICE: Duration = Duration::from_millis(25);

struct RestoredPrimary {
    acknowledged: u64,
    owner: u64,
    import: Option<PolicyChain>,
    export: Option<PolicyChain>,
}

/// A resolved policy snapshot's walk owns the actor: what it has served at
/// its seams, and the notifications it holds until it ends.
pub(super) struct OwnedWalkEvents {
    /// Notifications that would retire a dynamic peer, the end of a session
    /// task whose changed import the walk is rolling back, and the OPEN of a
    /// retained member's reconnect or collision candidate, whose verdict can
    /// move the member to another RIB identity. Removing a captured peer
    /// mid-walk, replacing its session or changing its identity would make
    /// the walk's rollback inexact, so they go back on the notification
    /// channel when the walk ends.
    held: Vec<SessionNotification>,
    /// Peers whose import policy the walk set out to change. Only the
    /// session that ran the candidate can prove its rollback; a replacement
    /// cannot (`rollback_session_owns`).
    changed_imports: BTreeSet<PeerKey>,
    /// Scoped to this walk: only a successor installed with both restored
    /// chains can take over the acknowledging primary's session proof.
    restored_primaries: BTreeMap<PeerKey, RestoredPrimary>,
    /// When the walk last finished serving events, or began.
    served_at: tokio::time::Instant,
    /// Longest interval between two such instants.
    gap_max: Duration,
    /// Events handled while the walk owned the actor, however they were
    /// reached: a session notification or lifecycle event is counted by
    /// its handler, so one a served handler drains on its own counts too.
    /// A held notification is not counted, and a synthetic re-entry for an
    /// event already counted is not counted again.
    events_served: u64,
    service: Duration,
}

/// One walk's event service, for its phase log line.
#[derive(Default)]
pub(super) struct OwnedWalkService {
    pub(super) gap_max_us: u64,
    pub(super) events_served: u64,
    pub(super) service_us: u64,
}

/// Hard deadline for RIB channel admission and reply on a single-peer policy
/// edit. Also used by per-peer outbound refresh and other bounded RIB steps.
/// Bounded so a wedged RIB task cannot park the
/// peer-manager actor (and therefore SIGHUP reload / gRPC policy apply)
/// forever.
///
/// It is not a claim that the RIB answers quickly. These commands queue on
/// the RIB manager's primary lane, which is not polled while route chunks
/// pend, and an export-policy replacement then performs a full Loc-RIB
/// distribution pass of its own — seconds at route-server scale under load.
/// Five seconds is therefore only defensible for one command whose latency
/// an operator is waiting on directly. Every `O(peers)` policy walk is
/// bounded by a [`RIB_BATCH_REPLY_TIMEOUT`] budget instead: shared across
/// all steps of a knob fan-out, and measured from the last completed step
/// in an export-policy snapshot's walk and its rollback.
const RIB_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Ordered primary-lane RIB updates queued while the mailbox was full, so a
/// deletion never holds the actor on mailbox admission.
///
/// Every later update the actor sends through the ordered path
/// (`send_rib_update`, or a flush before a direct send) goes behind them. No
/// session starts under a label one of them reaps until it is admitted, nor
/// any session while one of them has no label. Inbound connections are refused
/// meanwhile (see `refuse_inbound_behind_deferred_cleanup`). An
/// interface-only bind that would wait for mailbox room (a cleanup queued under its interface's
/// label, or no room for its `RebindPeer`) is retried on the reconcile timer
/// or, from an inbound connection, refused.
///
/// Every `await_with_readiness*` wait and a session's bounded shutdown
/// drive the oldest one's reservation, sending it once it is
/// granted while keeping its place among waiting senders. The BMP tick sends
/// it only if it is already granted (`send_if_granted`), and peer-manager
/// shutdown gives it back. The other bounded waits (session start, stop,
/// state, purge-reset and collision-dump commands, and the session reads of
/// `GetPeerState` and `ListPeers`) do neither: a reservation granted while
/// one of them waits holds one slot until the next drive. That leaves the
/// other slots of any mailbox above capacity 1; at capacity 1, a test-only
/// setting, such a wait can run out its own timeout.
///
/// Depth is bounded by state, not by network event rate. While the queue is
/// not empty, the only inbound connection that creates a RIB identity is a
/// retained neighbor's reconnect from another AS, which allocates one
/// handle in place of the retained one it releases. A new dynamic neighbor,
/// a collision candidate beside a retained reconnect, and a new identity
/// after an eviction are refused; a retained neighbor's reconnect from its
/// own AS resumes the identity it kept. Static adds wait for the cleanup
/// under their label. The entries are then:
/// - at most three per identity (its `PeerDeleted`, its `ReleasePeer` and the
///   removal of its outbound limit) that existed when the mailbox filled or
///   that an operator or reconcile change has created since;
/// - at most five for an interface-only neighbor being removed: a retired
///   endpoint's deletion, the removal's final deletion, its `ReleasePeer`,
///   its End-of-RIB grace retirement and the removal of its outbound limit;
/// - one removal of an outbound limit per peer group deleted over the API that
///   had one from the configuration file or a config transaction (the API adds
///   groups and neighbors without one);
/// - one `ReleasePeer` per refused operator or reconcile add, or per
///   interface-only bind that fails to start;
/// - one late `PeerDown` per crash replacement made while the mailbox is
///   full; a peer's crashes are bounded by the crash latch
///   (`SESSION_CRASH_LATCH` in `SESSION_CRASH_WINDOW`);
/// - the update a `send_rib_update` call owns while it flushes.
///
/// Admission is not processing: a new session under a reaped label starts
/// once the deletion is admitted, so it can emit before the RIB handles that
/// deletion. That is safe because the RIB reaps only the families it writes
/// (`BgpMetrics::reap_rib_peer_series`), whose new series come after the
/// deletion in its order; this actor reaped the rest when it deleted the
/// neighbor.
///
/// The queue never leaves the actor; only `sender` moves into a flush's
/// wait, so a dropped flush loses nothing but its reservation, which the run
/// loop restores. `send_rib_update` queues its own update before it
/// flushes, so a dropped call would still deliver it later; no caller drops
/// one, and cancellable callers (planning) flush and then send directly.
#[derive(Default)]
struct DeferredRibUpdates {
    /// Oldest first, each with the `peer` metric label its handling reaps.
    queue: VecDeque<(Option<String>, RibUpdate)>,
    /// Admission for the oldest: set while `queue` is not empty, except while
    /// a flush has moved it into its wait. A reservation in progress survives
    /// a dropped wait, so the update keeps its place among waiting senders.
    sender: Option<tokio_util::sync::PollSender<RibUpdate>>,
}

impl DeferredRibUpdates {
    /// Whether a wait should drive the oldest update's reservation: there is
    /// one, and no flush owns the sender.
    fn ready(&self) -> bool {
        self.sender.is_some() && !self.queue.is_empty()
    }

    /// Wait for room and send the oldest update. Cancel-safe: the sender
    /// stays in place while it waits, and the send follows the reservation
    /// without another suspension point. `false` once the RIB has exited.
    async fn send_oldest(&mut self) -> bool {
        debug_assert!(self.ready(), "polled with nothing to send");
        std::future::poll_fn(|cx| self.poll_send_oldest(cx)).await
    }

    fn poll_send_oldest(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<bool> {
        let Some(port) = self.sender.as_mut() else {
            return std::task::Poll::Ready(true);
        };
        let reserved = std::task::ready!(port.poll_reserve(cx)).is_ok();
        let port = self.sender.take().expect("still in place after the wait");
        std::task::Poll::Ready(self.send_reserved(port, reserved))
    }

    /// Send the oldest update on `port`'s reservation, keeping `port` while
    /// updates remain. A RIB that has exited (`!reserved`, or a failed send)
    /// discards them all, so no wait polls a closed channel again.
    fn send_reserved(
        &mut self,
        mut port: tokio_util::sync::PollSender<RibUpdate>,
        reserved: bool,
    ) -> bool {
        let sent = reserved
            && self
                .queue
                .pop_front()
                .is_some_and(|(_, update)| port.send_item(update).is_ok());
        if !sent {
            self.queue.clear();
        }
        self.sender = (!self.queue.is_empty()).then_some(port);
        sent
    }

    /// Give back a reservation in progress, granted or not, and with it the
    /// update's place among waiting senders. Only for peer-manager shutdown,
    /// whose sessions need every slot for their final `PeerDown` and after
    /// which nothing is sent. The update stays queued.
    fn release_reservation(&mut self) {
        if let Some(port) = self.sender.as_mut() {
            port.abort_send();
        }
    }

    /// Before a short wait that cannot drive the reservation: send the oldest
    /// update if its reservation is already granted, so the wait does not sit
    /// beside an unused slot, and otherwise keep its place among waiting
    /// senders. A grant during the wait leaves one slot unused until the next
    /// drive, which matters only at a mailbox capacity of 1.
    fn send_if_granted(&mut self) {
        use futures::FutureExt as _;
        if !self.ready() {
            return;
        }
        if let Some(sent) = self.send_oldest().now_or_never()
            && !sent
        {
            debug!("RIB exited: discarding deferred RIB updates");
        }
    }

    /// Whether `interface`'s End-of-RIB grace retirement is queued.
    fn retires_eor_grace(&self, interface: &str) -> bool {
        self.queue.iter().any(|(_, update)| {
            matches!(update, RibUpdate::RetireEorGraceInterface { interface: queued } if &**queued == interface)
        })
    }

    /// Whether a queued update must reach the RIB before a session starts
    /// under `label`: it reaps that label, or it has none, so that nothing
    /// tells which sessions depend on it.
    fn reaps(&self, label: &str) -> bool {
        self.queue
            .iter()
            .any(|(reaps, _)| reaps.as_deref().is_none_or(|reaped| reaped == label))
    }
}

/// The VRF of the neighbor `peer` names, `None` for the global table.
fn vrf_of(peer: PeerId) -> Option<Arc<str>> {
    peer.endpoint().and_then(|endpoint| endpoint.vrf)
}

/// The RIB of one VRF, with its own ordered queue: a VRF whose mailbox is
/// full delays no neighbor of another VRF or of the global table.
struct VrfRib {
    tx: mpsc::Sender<RibUpdate>,
    /// What the VRF's kernel routes keep forwarding over a restart.
    forwarding_state: Arc<crate::forwarding_state::ForwardingState>,
    deferred: DeferredRibUpdates,
    outbound_refresher: Option<lifecycle::OutboundRefresher>,
    /// The configuration no longer has the VRF; see [`PeerManager::park_vrfs`].
    parked: bool,
}

impl VrfRib {
    fn new(table: crate::vrf_runtime::VrfTable) -> Self {
        Self {
            tx: table.rib_tx,
            forwarding_state: table.forwarding_state,
            deferred: DeferredRibUpdates::default(),
            outbound_refresher: None,
            parked: false,
        }
    }
}

/// The RIBs of the running VRFs, by VRF name.
#[derive(Default)]
struct VrfRibs(BTreeMap<Arc<str>, VrfRib>);

impl VrfRibs {
    /// [`DeferredRibUpdates::ready`] for any VRF.
    fn ready(&self) -> bool {
        self.0.values().any(|rib| rib.deferred.ready())
    }

    /// [`DeferredRibUpdates::send_oldest`] for whichever VRF has room first.
    async fn send_oldest(&mut self) -> bool {
        std::future::poll_fn(|cx| {
            for rib in self.0.values_mut().filter(|rib| rib.deferred.ready()) {
                if let std::task::Poll::Ready(sent) = rib.deferred.poll_send_oldest(cx) {
                    return std::task::Poll::Ready(sent);
                }
            }
            std::task::Poll::Pending
        })
        .await
    }
}

/// Stall timeout for the RIB walks of one policy transaction: the batched
/// authoritative export-policy apply
/// (`RibUpdate::ReplacePeerExportPoliciesAuthoritatively`), the paced
/// commands that follow it, the per-peer remainder steps and the rollback
/// restore each get this long after the previous one completed; the other
/// `O(peers)` RIB walks share it as one absolute deadline. One
/// command carries the whole fallback cohort, so unlike the inline replies
/// above it legitimately performs a destination-table build plus a
/// cohort-wide emission — seconds at route-server scale. Twice the clean
/// transition's 60-second pre-commit ownership budget, and still bounded
/// so a wedged RIB task cannot park the peer-manager actor forever.
const RIB_BATCH_REPLY_TIMEOUT: Duration = Duration::from_mins(2);

/// ADR-0073: deadline for an `ExplainImportPolicy` round-trip to a
/// session task. Bounded for the same reason as the policy-update
/// timeout — a session parked on TCP back-pressure must not park the
/// peer-manager actor. The typed outcome prevents that timeout from
/// masquerading as a missing session.
const EXPLAIN_QUERY_TIMEOUT: Duration = Duration::from_millis(500);

/// Whether the caller of `query` has dropped its reply.
fn operator_query_abandoned(query: &PeerManagerOperatorQuery) -> bool {
    match query {
        PeerManagerOperatorQuery::ListPeers { reply } => reply.is_closed(),
        PeerManagerOperatorQuery::GetPeerState { reply, .. } => reply.is_closed(),
        PeerManagerOperatorQuery::HasPeerAddress { reply, .. } => reply.is_closed(),
        PeerManagerOperatorQuery::SubscribeSessionEvents { reply } => reply.is_closed(),
        PeerManagerOperatorQuery::SubscribePolicyEvents { reply } => reply.is_closed(),
    }
}

/// Whether an actor-owned wait admits the bounded operator-read lane
/// (`rbgp neighbor` and other peer snapshots) while it is driven.
/// The dedicated readiness lane is always admitted; the ordinary command
/// receiver never is, so mutations stay strictly behind the owner. Operator
/// reads carry deadlines of 100 ms to 2 s, so any wait that can outlast them
/// must justify fencing them at the site: a fenced wait names what bounds it
/// or what a served read would observe, the same way a lint allowance names
/// its reason.
#[derive(Clone, Copy, Debug)]
enum OperatorReadAdmission {
    /// Serve each operator read as it arrives; the wait resumes after the
    /// read completes.
    Served,
    /// Leave operator reads queued behind the wait.
    Fenced {
        #[expect(
            dead_code,
            reason = "the reason documents the fence at its call site; it is not runtime state"
        )]
        reason: &'static str,
    },
}

impl OperatorReadAdmission {
    const fn admits(self) -> bool {
        matches!(self, Self::Served)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransactionConfigScope {
    Full,
    /// Forward static additions with their private groups or policies.
    NewNeighborCatalog,
    /// Reinstall the pre-confirm snapshot on abort, cancellation or timeout.
    FullRestore,
    FibTablesOnly,
}

/// Opaque proof of the exact live config displaced by a transaction stage.
#[derive(Debug)]
pub(crate) struct TransactionConfigRollbackToken {
    previous: Arc<Config>,
    live_restore_failed: bool,
    /// The stage changed the installed conditional advertisements, so its
    /// restore is a compensation peers can see.
    gates_moved: bool,
}

impl TransactionConfigRollbackToken {
    #[cfg(test)]
    pub(crate) fn capture(previous: Box<Config>) -> Self {
        Self {
            previous: previous.into(),
            live_restore_failed: false,
            gates_moved: false,
        }
    }

    pub(crate) fn after_live_restore(mut self, restored: bool) -> Self {
        self.live_restore_failed = !restored;
        self
    }

    #[cfg(test)]
    pub(crate) fn live_restore_failed(&self) -> bool {
        self.live_restore_failed
    }

    pub(crate) fn previous(&self) -> &Config {
        &self.previous
    }

    pub(crate) fn gates_moved(&self) -> bool {
        self.gates_moved
    }
}

#[derive(Debug)]
pub(crate) struct PlannedTransactionConfig {
    pub(crate) plan: rustbgpd_api::peer_types::RuntimeConfigTransactionPlan,
    pub(crate) candidate: Box<Config>,
}

pub(crate) use generation::{ReloadGenerationOutcome, dynamic_group_changed};

/// A debug-build-only, one-shot failure for a controlled SIGHUP regression:
/// `ADDRESS`, or `ADDRESS,N` to let `N` rebuilds of the neighbor pass first.
#[cfg(all(debug_assertions, not(test)))]
fn debug_reconfigure_failures() -> std::collections::BTreeMap<PeerKey, u32> {
    const VARIABLE: &str = "RUSTBGPD_TEST_SIGHUP_RECONFIGURE_FAILURE_PEER";
    let value = match std::env::var(VARIABLE) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return std::collections::BTreeMap::new(),
        Err(error) => {
            tracing::warn!(variable = VARIABLE, %error, "invalid debug-only reconfigure failure setting; injection disabled");
            return std::collections::BTreeMap::new();
        }
    };
    let (address, passes) = value.split_once(',').unwrap_or((value.as_str(), "0"));
    match address.parse::<IpAddr>() {
        Ok(peer) => std::collections::BTreeMap::from([(
            PeerKey::new(peer, None, None),
            passes.parse().unwrap_or(0),
        )]),
        Err(error) => {
            tracing::warn!(variable = VARIABLE, %error, "invalid debug-only reconfigure failure peer; injection disabled");
            std::collections::BTreeMap::new()
        }
    }
}

/// The outcome of [`InternalCommand::OpenDynamicBfdSockets`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DynamicBfdSocketOutcome {
    /// Every family is open; nothing else changed.
    Ready,
    /// A family could not open, with no effect.
    Rejected(String),
    /// The actor did not acknowledge the prepared sockets.
    Ambiguous(String),
}

/// Candidate loads in flight before diff/plan requests are refused.
/// Each load is bounded by its source budgets; this bounds their sum.
const MAX_CANDIDATE_LOADS: usize = 4;

/// The request a candidate load resumes on the actor.
enum PendingCandidate {
    Diff {
        reply: oneshot::Sender<Result<RuntimeConfigDiff, RuntimeConfigDiffError>>,
    },
    Plan {
        expected_runtime_snapshot_token: Option<String>,
        reply: oneshot::Sender<
            Result<
                rustbgpd_api::peer_types::RuntimeConfigTransactionPlan,
                RuntimeConfigTransactionPlanError,
            >,
        >,
    },
}

struct LoadedCandidate {
    candidate: Result<Config, crate::config::CandidateLoadError>,
    pending: PendingCandidate,
}

pub(crate) enum SequentialDeleteInput {
    Group(String),
    Policies {
        rows: rustbgpd_api::peer_types::HonorPolicyRows,
        removed_groups: Arc<BTreeSet<String>>,
        removed_policy: Option<String>,
    },
}

pub(crate) enum InternalCommand {
    /// Evaluate this delete against acknowledged peer records and earlier
    /// successful deletions. Only the outer SIGHUP finalizer publishes them.
    SequentialCatalogDelete {
        input: SequentialDeleteInput,
        reply: oneshot::Sender<(OwnedCatalogMutationOutcome, usize)>,
    },
    /// A VRF's device was created again: its sessions still use the old one.
    /// Reset every enabled neighbor of the VRF.
    ResetVrf { vrf: Arc<str> },
    /// A reload was refused after its preflight: close the VRFs it opened.
    ParkVrfs,
    /// The disabled neighbors whose session has not taken the stop yet, for
    /// the receipt of a sequential SIGHUP.
    PendingStops {
        reply: oneshot::Sender<Vec<PeerKey>>,
    },
    /// ADR-0142 preflight of a SIGHUP candidate, before the reload route's
    /// first effect outside the peer manager. Acceptance holds the
    /// candidate's static link-local addresses closed to learned endpoints
    /// until its `ApplyReloadGeneration` or until `route` is dropped.
    PreflightReloadGeneration {
        candidate: Box<Config>,
        route: std::sync::Weak<()>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Apply one complete SIGHUP candidate as an owned runtime generation.
    ApplyReloadGeneration {
        operation_id: Option<u64>,
        candidate: Box<Config>,
        actions: Vec<crate::config::ReloadPeerAction>,
        datasets: crate::config::PreparedDatasetGeneration,
        reply: oneshot::Sender<ReloadGenerationOutcome>,
    },
    /// Apply a config transaction, or undo one, as an owned runtime
    /// generation. It waits for its config file inside `transaction`.
    ApplyTransactionGeneration {
        candidate: Box<Config>,
        transaction: generation::GenerationTransaction,
        reply: oneshot::Sender<ReloadGenerationOutcome>,
    },
    /// Open the BFD socket families of the ranges a sequential SIGHUP
    /// candidate adds, before the reload's first effect.
    OpenDynamicBfdSockets {
        candidate: Box<Config>,
        reply: oneshot::Sender<DynamicBfdSocketOutcome>,
    },
    ReplaceConfigSnapshot {
        config: Box<Config>,
        deletions: Vec<crate::policy_admin::CatalogDeletion>,
        /// Sent after snapshot adoption and settlement of retained imports.
        /// The SIGHUP reload path awaits this before releasing the FIB
        /// coordinator lock so a following gRPC FIB-table CRUD can't have its
        /// snapshot overtaken by this (stale) one on the separate channel.
        ack: Option<oneshot::Sender<Result<(), String>>>,
    },
    /// Plan a retained accepted snapshot for an apply and return the exact
    /// typed object that was planned.
    PlanAcceptedTransactionConfig {
        snapshot: std::sync::Arc<crate::config::AcceptedConfigSnapshot>,
        expected_runtime_snapshot_token: Option<String>,
        /// Preview reads must reject an unsettled baseline at actor entry.
        /// Owned mutation callers already retain this coordinator themselves.
        read_coordinator: Option<rustbgpd_api::server::RuntimeConfigCoordinator>,
        /// A commit-confirm rollback restores a prior snapshot: it is not a
        /// forward edit, so the derived RR-mode guard and its restart entry
        /// do not apply.
        restore: bool,
        reply: oneshot::Sender<Result<PlannedTransactionConfig, RuntimeConfigTransactionPlanError>>,
    },
    /// Plan an already loaded candidate and return that exact typed object.
    PlanTransactionConfig {
        candidate: Box<Config>,
        expected_runtime_snapshot_token: Option<String>,
        reply: oneshot::Sender<Result<PlannedTransactionConfig, RuntimeConfigTransactionPlanError>>,
    },
    /// Stage an already planned typed candidate without reopening any source.
    StageTransactionConfig {
        candidate: Box<Config>,
        scope: TransactionConfigScope,
        reply: oneshot::Sender<Result<TransactionConfigRollbackToken, ConfigTransactionApplyError>>,
    },
    /// Restore the exact source-attached snapshot returned by
    /// [`InternalCommand::StageTransactionConfig`].
    RestoreTransactionConfig {
        rollback: TransactionConfigRollbackToken,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Only the coordinator that settled the original publication can
    /// release its trial stops. A permanent commit simply forgets them.
    FinishTransactionLimits {
        trial: rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt,
        restore: bool,
        reply: oneshot::Sender<String>,
    },
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "peer lifecycle capabilities are independent negotiated and runtime states"
)]
/// The manager's state for one managed peer, apart from its current session
/// (see [`ManagedPeer`], which only the peer table can change).
struct ManagedPeerState {
    remote_asn: u32,
    description: String,
    peer_group: Option<String>,
    /// Explicitly configured or peer-group-inherited per-neighbor `local_address`.
    configured_local_address: Option<IpAddr>,
    /// Explicitly configured or peer-group-inherited per-neighbor `local_asn`.
    configured_local_asn: Option<u32>,
    /// Effective `local_asn_mode` when `configured_local_asn` is set.
    configured_local_asn_mode: Option<rustbgpd_fsm::LocalAsnMode>,
    enabled: bool,
    /// An explicit disable is in force, whatever latch the peer has as well.
    operator_disabled: bool,
    /// Config-owned administrative-down state the peer was added or last
    /// reloaded with. Reload compares it with the candidate: only a change
    /// overrides the runtime `enabled` toggle.
    admin_down: Option<String>,
    hold_time: Option<u16>,
    max_prefixes: Option<u32>,
    /// Manager-owned max-prefix restart policy. Session tasks only report the
    /// breach and never observe or schedule this hold-down.
    max_prefix_restart_seconds: Option<u32>,
    transport_config: TransportConfig,
    import_policy: Option<PolicyChain>,
    export_policy: Option<PolicyChain>,
    /// Live inbound session waiting for collision resolution.
    pending_inbound: Option<PendingInbound>,
    /// True for peers auto-created from a `[[dynamic_neighbors]]` range.
    /// Dynamic peers are ephemeral: removed when session falls to Idle.
    is_dynamic: bool,
    /// ADR-0112 RFC 8212 external classification, pinned at the resolution
    /// that created this peer and never recomputed.
    ///
    /// It is the one piece of policy provenance the running config cannot
    /// reproduce later: an accept-any (`remote_asn = 0`) range's child has its
    /// sentinel overwritten by the ASN learned from OPEN, so a re-resolution
    /// keyed on `remote_asn` alone could reclassify a live external session as
    /// iBGP and silently drop its reserved deny or its implicit
    /// `honor_graceful_shutdown` / `honor_blackhole` rules. Every later chain
    /// re-resolution for this peer feeds it back in as `external_pinned`, and
    /// an honor change visits the peers it marks. What the session does on the
    /// wire follows the negotiated ASN instead.
    rfc8212_external: bool,
    /// Durable, non-secret TCP-AO protection identity used when the bounded
    /// session-state query times out or the task has exited.
    tcp_ao_protected: bool,
    /// Desired/applied global TCP-AO inventory generation as observed by this
    /// peer's session command. Kept outside the session query so a wedged task
    /// cannot make a failed rotation look applied.
    tcp_ao_rotation: rustbgpd_transport::TcpAoRotationStatus,
    /// Canonical `[[dynamic_neighbors]]` range that accepted this peer.
    ///
    /// Static peers are `None`. Dynamic peers keep the accepted range even if
    /// the live matcher changes later, giving transaction planning a stable
    /// target key for established dynamic sessions.
    accepted_dynamic_range: Option<AcceptedDynamicRange>,
    /// The range that accepts this dynamic member again after a queued reset.
    next_dynamic_range: Option<AcceptedDynamicRange>,
    /// Tracks unfired Route Refresh intent across calls. Set in any
    /// of three places that can leave a refresh undelivered:
    /// (1) `soft_reset_in` returned Err (session not reachable for
    /// `send_route_refresh` despite Established state); (2) the
    /// function bailed before reaching `soft_reset_in` because some
    /// downstream step failed (session-side hot-apply, RIB update),
    /// and `needs_refresh` was true at bail time — covers the
    /// cross-side carry case where import succeeded (advancing
    /// bookkeeping) but export bailed; (3) the peer wasn't
    /// Established at the time of an inherited
    /// `had_pending_refresh`, so no refresh was sendable. Drained
    /// at the start of every `update_runtime_policies` call and
    /// folded into `needs_refresh` alongside `import_changed`.
    /// Without this, a transient failure would leave the new policy
    /// applied to *future* UPDATEs while routes already in
    /// `AdjRibIn` — accepted under the prior policy — keep flowing
    /// until the operator reissues a `SetPolicy`.
    ///
    /// It does not say which connection owes the refresh. The session decides
    /// that when it gets the request (`only_if_owed`).
    pending_refresh: bool,
    /// An export policy command this peer still owes: its session or the RIB
    /// did not confirm the peer's export policy, so the peer may still
    /// announce under the prior one. The next policy update sends the
    /// command again even if the policy is unchanged, and so does a reload
    /// that changes a dataset the peer exports by, before anything else. A
    /// dataset re-evaluation sets it only until the RIB answers.
    pending_export_apply: bool,
    /// The session's installed import (export) chain is unknown: a policy
    /// update to it failed without an acknowledgement, and the session may
    /// still have installed it. `import_policy` (`export_policy`) keeps the
    /// prior chain, so a later edit back to that chain compares equal. The
    /// next apply resends the chain and refreshes regardless of equality; a
    /// later acknowledged update clears the flag.
    import_install_unknown: bool,
    export_install_unknown: bool,
    /// A positively known-down peer classified during the authoritative
    /// per-peer apply pass (Idle/Connect/Active). Its pending flags after that
    /// apply represent deferred `PeerUp` adoption intent rather than
    /// convergence debt, so it owes no Route Refresh to the transaction that
    /// armed them. The classification is written by the per-peer apply state
    /// query and retained across cohort captures so rollback compensation
    /// does not treat a positively down member as convergence debt. A
    /// reconnect keeps this value; every reader must run after the apply's
    /// own state query has written it.
    policy_known_down: bool,
    /// RFC 8326 graceful-shutdown initiator toggle — operator-driven
    /// desired state. When true, every outbound update gets
    /// `COMMUNITY_GRACEFUL_SHUTDOWN` (`0xFFFF_0000`) attached.
    ///
    /// `PeerManager` is the authority; the per-session bool in
    /// `PeerSession` mirrors this value and gets re-seeded on every
    /// session spawn (collision-replace, dynamic peer re-establish,
    /// flap-and-reconnect). Without this lift, an operator who
    /// runs `rbgp gshut --neighbor X` and then experiences a peer
    /// flap would have the toggle silently lost — the new session
    /// would come up advertising untagged routes during the very
    /// maintenance window the toggle was supposed to cover.
    advertise_graceful_shutdown: bool,
}

impl ManagedPeerState {
    /// The range this dynamic member belongs to once its session ends: its
    /// retained routes, drain and admin state carry over to that range.
    fn carry_over_range(&self) -> Option<&AcceptedDynamicRange> {
        (self.next_dynamic_range.as_ref()).or(self.accepted_dynamic_range.as_ref())
    }

    /// Whether this peer already runs `import`/`export` with no follow-up
    /// owed. A reload generation and an honor-knob re-drive retarget exactly
    /// the peers for which this is false.
    fn policy_settled(&self, import: Option<&PolicyChain>, export: Option<&PolicyChain>) -> bool {
        self.import_policy.as_ref() == import
            && self.export_policy.as_ref() == export
            && !self.pending_refresh
            && !self.pending_export_apply
            && !self.import_install_unknown
            && !self.export_install_unknown
    }
}

use rustbgpd_api::peer_types::MaxPrefixLatch;

/// Exact global inventory bound to an in-progress or failed TCP-AO
/// generation. Retained until commit so a same-generation retry cannot change
/// key material after any listener/session may already have installed a
/// prefix of the original candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TcpAoDesiredInventory {
    generation: rustbgpd_transport::TcpAoRotationGeneration,
    operation: rustbgpd_transport::TcpAoRotationOperation,
    listener_keys: Vec<rustbgpd_transport::TcpAoListenerKey>,
    static_keyrings: Vec<(
        rustbgpd_api::peer_types::PeerKey,
        rustbgpd_transport::TcpAoKeyring,
    )>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PeerShutdownOutcome {
    Joined,
    TimedOut,
}

impl PeerShutdownOutcome {
    #[must_use]
    pub(super) fn joined(self) -> bool {
        matches!(self, Self::Joined)
    }
}

struct PendingInbound {
    handle: PeerHandle,
    session_id: u64,
    recovery_reset: Option<recovery::SessionRecoveryReset>,
    /// Accepted while the primary was an Established Graceful Restart
    /// session: RFC 4724 §4.2 lets this connection's OPEN end that session.
    restart_reconnect: bool,
}

#[cfg(test)]
type CommandHook = Arc<dyn Fn(&mut PeerManager, &PeerManagerCommand) + Send + Sync>;

/// Manages the lifecycle of all peer sessions.
///
/// Runs as a single tokio task, receiving commands via an mpsc channel.
/// Same single-task ownership pattern as `RibManager`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent run-loop flags owned by different subsystems, not one state machine"
)]
pub struct PeerManager {
    /// Managed peers and the import roster published from them (ADR-0136).
    peers: PeerTable,
    /// Max-prefix shutdowns owned by the manager rather than a disposable
    /// session task. Presence fences passive accepts, collision handling, and
    /// config reconciliation until explicit enable or one configured restart
    /// attempt reaches its deadline; a failed attempt remains latched down.
    max_prefix_latches: HashMap<PeerKey, MaxPrefixLatch>,
    /// Tightened shutdown limits, only for the duration of a hot cohort.
    limit_rollback: BTreeMap<PeerKey, lifecycle::LimitRollback>,
    limit_trial: Option<Box<lifecycle::LimitTrial>>,
    /// Session-task crashes per neighbor, owned by the manager for the same
    /// reason: they outlive each session, and a latched entry keeps the
    /// neighbor disabled until explicit enable.
    session_crashes: HashMap<PeerKey, notifications::SessionCrashes>,
    /// Neighbors admitted at an address another neighbor holds while every
    /// BMP collector is set to `on_identity_conflict = "exclude"`: their
    /// sessions report nothing to BMP. Kept until the neighbor's peer goes.
    pub(super) bmp_excluded: BTreeSet<PeerKey>,
    /// Cached earliest deadline, recomputed only when latch state mutates so
    /// ordinary actor traffic does not scan every disabled peer.
    next_max_prefix_restart_deadline: Option<tokio::time::Instant>,
    next_max_prefix_latch_generation: u64,
    /// Session generations being joined before an ownership transfer or
    /// deletion completes. A terminal max-prefix signal emitted during that
    /// barrier still belongs to the peer; entries are removed only after the
    /// actor is gone and the lossless notification lane has been drained.
    retiring_sessions: HashMap<u64, PeerKey>,
    /// Reverse lookup from transport session id to configured peer identity.
    /// Session lifecycle notifications are keyed by session id, and scoped
    /// link-local peers can share the same address on different interfaces.
    session_index: HashMap<u64, PeerKey>,
    evpn_recovery_retry_at: Option<tokio::time::Instant>,
    evpn_recovery_retry_cursor: u64,
    rx: mpsc::Receiver<PeerManagerCommand>,
    /// Dedicated read-only lane drained only at safe actor seams. Mutation
    /// commands remain on `rx` and therefore stay ordered behind a policy
    /// transaction until it either commits or rolls back.
    readiness_rx: Option<mpsc::Receiver<PeerManagerReadinessQuery>>,
    /// Operator snapshots use the normal loop and explicitly served transaction
    /// wait sites. Mutations remain ordered on the separate command lane.
    operator_rx: Option<mpsc::Receiver<EnqueuedOperatorQuery>>,
    /// Neighbor snapshots deferred while another normal snapshot services
    /// lightweight reads. Bounded by the operator channel's capacity.
    deferred_operator_queries: VecDeque<EnqueuedOperatorQuery>,
    /// Neighbor snapshots admitted at a transaction wait whose session
    /// replies are still being joined (ADR-0132, 2026-10-10 amendment).
    /// At most the operator lane's capacity; dropping the manager aborts
    /// them, and their callers observe a dropped reply.
    detached_list_peers: JoinSet<()>,
    /// `DiffRuntimeConfig` / `PlanConfigTransaction` candidates loading on
    /// the blocking pool. Loading reads the candidate's external policy
    /// sources, so it never runs on this actor; the diff or plan resumes
    /// here when the load completes. Keep the admission slot through diff
    /// rendering and candidate destruction; those workers return `None`.
    candidate_loads: JoinSet<Option<LoadedCandidate>>,
    /// The outbound refresher, which replays graceful-shutdown toggles'
    /// outbound inventories one peer per RIB turn, off this actor. Started
    /// on first use.
    outbound_refresher: Option<lifecycle::OutboundRefresher>,
    /// Current command's policy phase. Reset before each command; ordinary
    /// commands must not erase the last completed policy phase below.
    operator_read_seam: OperatorReadSeam,
    /// Last policy marker and enclosing command's completion instant. The
    /// marker includes trailing command work, not a causal split of the wait.
    completed_operator_seam: Option<(OperatorReadSeam, tokio::time::Instant)>,
    internal_rx: Option<mpsc::Receiver<InternalCommand>>,
    local_asn: u32,
    router_id: Ipv4Addr,
    /// Local cluster ID for route reflection (RFC 4456). `None` when not an RR.
    cluster_id: Option<Ipv4Addr>,
    /// Process-wide local restarting-speaker GR deadline. Static peers
    /// restored during this window advertise `restart_state = true`.
    local_gr_restart_until: Option<Instant>,
    /// Interface-only neighbors of the planned restart (the startup roster):
    /// only their bindings advertise `restart_state = true` in the window,
    /// as only startup static peers do.
    planned_restart_interfaces: HashSet<String>,
    /// Static neighbors of the planned restart (the startup roster): they
    /// advertise `restart_state = true` in the window however often they are
    /// rebuilt, until a deletion ends their RIB waiter.
    planned_restart_peers: HashSet<PeerKey>,
    reload_policy_batches: Option<policy::ReloadPolicyBatches>,
    metrics: BgpMetrics,
    rib_tx: mpsc::Sender<RibUpdate>,
    /// The daemon-wide bound on bulk route input queued for the RIB, handed
    /// to every session it spawns beside `rib_tx`.
    fleet_ingest: rustbgpd_rib::ingest_budget::FleetIngest,
    bmp_queries: Option<mpsc::Sender<RibUpdate>>,
    bmp_runtime: Option<Box<bmp::Runtime>>,
    /// Shared collector status snapshot for the gRPC/CLI surface.
    bmp_status: rustbgpd_bmp::BmpCollectorStatusHandle,
    /// Optional BMP event sender (None when BMP not configured).
    bmp_tx: Option<mpsc::Sender<BmpEvent>>,
    /// RPKI/ASPA validation snapshot receiver, cloned to each peer session.
    validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
    session_notify_tx: SessionNotificationSender,
    session_notify_rx: SessionNotificationReceiver,
    /// Nesting depth of [`Self::handle_session_notification`]. Handling one
    /// notification can drain the queue again (collision promotion and
    /// session retirement both do).
    ///
    /// Invariant: no future that can reach `handle_session_notification` is
    /// dropped before it completes, so the increment and decrement always pair.
    /// Reaching it needs `&mut PeerManager`, which rules out `&self` futures,
    /// spawned tasks and the inner future of `await_with_readiness{,_budget}`.
    /// The only `&mut self` futures raced in a `select!` or wrapped in a
    /// `timeout` are `plan_config_transaction`, `await_with_readiness` (whose
    /// arms serve only readiness, operator reads and link changes and send
    /// deferred RIB updates) and
    /// `query_warm_checkpoint_capture`, and none of them drains session
    /// notifications. Keep it that way, or reset the depth where a drop can
    /// happen; the run loop `debug_assert!`s the depth is zero between steps.
    session_notification_depth: usize,
    /// `Some` while a resolved policy snapshot's walk owns the actor (set and
    /// cleared by `apply_resolved_policy_snapshot_with_prestage_reads`), or a
    /// transaction waits for its config file (`await_config_publication`).
    /// While it is, the walk serves BFD, link and session events at its
    /// seams ([`Self::serve_owned_walk_events`]); a notification that would
    /// retire a dynamic peer is held. Link changes are served by every
    /// readiness wait, walk or not.
    owned_walk: Option<OwnedWalkEvents>,
    /// Notifications a nested drain left for the outermost handler because
    /// they belong to a different peer, with the peer their session resolved
    /// to. Empty whenever the depth is zero.
    deferred_session_notifications: VecDeque<(Option<PeerKey>, SessionNotification)>,
    /// Per-peer count of `deferred_session_notifications`, so a fence scans
    /// the queue only when its own peer has an entry there.
    deferred_session_notification_counts: HashMap<PeerKey, usize>,
    /// Crossings of each deferred max-prefix warning by its scope (session,
    /// family, stage), so a later warning for that scope merges without a
    /// queue scan. The warning carries the total when it is released.
    deferred_warning_crossings: HashMap<(u64, &'static str, &'static str), u64>,
    #[cfg(test)]
    pub(super) deferred_notification_scan_visits: usize,
    session_lifecycle_tx: mpsc::Sender<SessionLifecycleNotification>,
    session_lifecycle_rx: mpsc::Receiver<SessionLifecycleNotification>,
    session_notification_event_tx: mpsc::Sender<TransportNotificationEvent>,
    session_notification_event_rx: mpsc::Receiver<TransportNotificationEvent>,
    session_events_tx: broadcast::Sender<Arc<SessionEvent>>,
    session_event_history: VecDeque<SessionLifecycleEvent>,
    session_event_evicted_total: u64,
    policy_events_tx: broadcast::Sender<Arc<PolicyEvent>>,
    policy_event_history: VecDeque<Arc<PolicyEvent>>,
    current_config: Config,
    peer_log_levels: Option<rustbgpd_telemetry::PeerLevelHandle>,
    diagnostics: watch::Sender<rustbgpd_transport::config::DiagnosticSettings>,
    configured_owners: configured_owners::ConfiguredOwners,
    /// Ordered RIB updates a deletion queued while the RIB mailbox was full.
    deferred_rib: DeferredRibUpdates,
    /// The RIBs beside the global one. What concerns one neighbor goes to
    /// [`Self::rib_for`].
    vrf_ribs: VrfRibs,
    vrf_opener: Option<(
        crate::vrf_runtime::VrfRuntimes,
        crate::vrf_runtime::VrfOpener,
    )>,
    /// A history-enabled retirement failed its primary-RIB barrier. The next
    /// actor turn terminates through existing daemon component supervision.
    dampening_control_failed: bool,
    /// ADR-0137: the conditional-advertisement set the RIB last
    /// acknowledged. The RIB install is the only copy the gate reads; this
    /// is the comparison basis for deciding when to install again.
    conditional_advertisements: rustbgpd_rib::ConditionalAdvertisementSet,
    /// Set by every config replacement; the run loop then reconciles the
    /// RIB install against `current_config`.
    conditional_reconcile_pending: bool,
    /// After a failed reconcile: when the run loop retries it, and the
    /// backoff that produced that deadline.
    conditional_reconcile_retry: Option<(tokio::time::Instant, Duration)>,
    /// A conditional-advertisement install was dispatched without a
    /// conclusive acknowledgement: the RIB may hold it, the cached set may
    /// not, so the next install is sent even if it equals the cache.
    conditional_install_uncertain: bool,
    /// An owned mutation could not establish which chains are live. Neither
    /// a gate retry nor a port rebind may prune the pair before fail-stop.
    /// Unlike a lost *retry* acknowledgement, this is not recoverable here.
    conditional_reconcile_fenced: bool,
    local_forwarding_state: Arc<crate::forwarding_state::ForwardingState>,
    /// The `[[networks]]` the RIB was last told to originate. Startup
    /// sends the first list before any session exists.
    originated_prefixes: Vec<crate::config::NetworkConfig>,
    #[cfg(target_os = "linux")]
    srv6_plan: Option<watch::Sender<Arc<crate::config::ResolvedSrv6>>>,
    /// The daemon starts the FIB reconciler only if its startup config has
    /// `[[fib_tables]]`, and deleting the last table does not stop it. If it
    /// could not start, nothing deletes the tables from `current_config`.
    fib_reconciler_running: bool,
    /// The EVPN actors of the startup config; no other one starts later.
    evpn_actors: crate::config::EvpnActors,
    /// True between typed transaction staging and the controller's
    /// persist/rollback completion signal. Dynamic inbound accepts are refused
    /// in this window so candidate-only ranges cannot create live peers before
    /// the candidate is durable.
    config_snapshot_staged: bool,
    /// The enabled state an operator last asked for, for each neighbor
    /// enabled or disabled while the stage is open. These commands do not
    /// wait for a transaction, so its rollback must restore that state, not
    /// the captured one.
    staged_operator_admin: std::collections::BTreeMap<PeerKey, bool>,
    /// The first displaced snapshot and gate capture survive a superseding
    /// stage. Its candidate was never the live sessions' rollback target.
    staged_snapshot_prior: Option<Arc<Config>>,
    staged_conditional_prior: Option<Box<conditional::ConditionalAdvertisementPrior>>,
    /// Installed policy-route metric reachability before a successful staged
    /// config transaction. Consumed only by commit; restore/replacement clear
    /// it without retiring series.
    staged_policy_routes_prior: Option<policy::InstalledPolicyRoutesReachability>,
    /// Dynamic members whose import chain this uncommitted outer operation
    /// changed, plus static members with a captured purge claim. A retirement
    /// while this set holds its key records rollback exposure; the outer
    /// commit or rollback drains it and ends every retained record's mark.
    /// Inner applies only append; a config-staged transaction keeps the set
    /// past its apply commands for the persistence boundary's commit.
    pending_import_retention: BTreeSet<PeerKey>,
    /// Committed claims whose ordered purge was not confirmed. A retry that
    /// changes nothing collects no new claim, so every later commit also
    /// retries these; the actor drops an entry once its claim is gone or a
    /// newer retention supersedes it.
    outstanding_import_retention: BTreeSet<PeerKey>,
    /// The explicit outer import-retention scope, while one is open. Inner
    /// applies never open one; honor fan-outs consult it so they cannot drain
    /// a transaction they run inside.
    import_retention_scope: Option<policy::ImportRetentionScope>,
    /// Only during an owned edit: limits moving with a chain, not separately
    /// in the later runtime-config step.
    paired_import_limits: BTreeMap<PeerKey, lifecycle::ImportLimitPair>,
    /// How often an edit waited for room in the RIB's queue.
    #[cfg(test)]
    rib_room_checks: usize,
    /// Resolved dynamic neighbor ranges for prefix-based auto-accept.
    dynamic_ranges: Vec<DynamicRange>,
    /// Current number of active dynamic peers (for limit enforcement).
    dynamic_peer_count: usize,
    /// Lifetime counter blocks by neighbor key, shared with every session
    /// spawned for that neighbor. A block lives until the neighbor is
    /// deleted, like its Prometheus series, so a reconfigure that re-adds
    /// the neighbor keeps counting.
    neighbor_counters: BTreeMap<PeerKey, rustbgpd_transport::NeighborCounters>,
    /// RIB identity slots by neighbor key, shared with every session spawned
    /// for that neighbor. Like the counter blocks, a slot lives until the
    /// neighbor is deleted, so a reconfigure keeps the neighbor's `PeerId`;
    /// a deletion releases it, so a re-added neighbor gets a new one.
    rib_peers: BTreeMap<PeerKey, rustbgpd_transport::RibPeerSlot>,
    /// What the last primary session detached from a neighbor that keeps its
    /// `rib_peers` slot (a reconfigure, reload or rollback re-add) leaves for
    /// the re-add: its RIB registration, its session id, and the shared
    /// retained-route cell, final once the actor has joined. The re-added
    /// session inherits them before starting, so its `PeerUp` names the old
    /// session and waits for an aborted session's late end, and a second
    /// rebuild or import change before it reconnects still ends the rows.
    /// Removed once the re-added session is provisioned, or when the slot is
    /// released; a failed add keeps it for the rollback restore.
    detached_registrations: BTreeMap<PeerKey, lifecycle::DetachedRegistration>,
    /// Idle dynamic neighbors kept, with their `rib_peers` slot, while
    /// graceful restart may still hold routes on either side. Each still
    /// counts in `dynamic_peer_count`.
    retained_dynamic: BTreeMap<PeerKey, retained_dynamic::RetainedDynamicPeer>,
    /// The checks that end each retention.
    retention: retained_dynamic::RetentionChecks,
    /// Maximum dynamic peers allowed. Default 100.
    dynamic_neighbor_limit: u32,
    /// ADR-0120 per-source accept-rate limiter. `None` when
    /// `[inbound_admission]` is disabled (the default); built once at
    /// startup — every field is restart-required.
    inbound_admission: Option<admission::InboundAdmission>,
    /// Throttles the log line for inbound connections held by a neighbor's
    /// NOTIFICATION reconnect backoff.
    notification_backoff_log: LogThrottle,
    /// Throttle the log lines of inbound connections dropped from a source
    /// that matches no neighbor or dynamic range, from an unmatched IPv6
    /// link-local source, and at the dynamic neighbor limit: a scan or a
    /// misconfigured remote repeats each at will.
    unknown_peer_log: LogThrottle,
    /// The same for connections from this host's own addresses, so that a
    /// local probe cannot hold back the line about another peer.
    own_host_log: LogThrottle,
    link_local_unmatched_log: LogThrottle,
    dynamic_limit_log: LogThrottle,
    /// The same for unmatched sources while the configuration is staged or
    /// fenced: after a failed undo the fence stays until a restart.
    unmatched_fenced_log: LogThrottle,
    /// Bounds the lines about the connections of one neighbor.
    connection_log: connection_log::ConnectionLog,
    /// Dead-lettered hot-apply / Route Refresh / `GShut` intent from dynamic
    /// peers auto-removed by `BackToIdle`. Restored on the next inbound
    /// from the same address. Bounded at `dynamic_neighbor_limit` so a
    /// pathological churn pattern can't grow it without bound; an over-
    /// cap insert evicts the oldest recorded address with a `warn!`.
    dead_lettered_pending: HashMap<IpAddr, DeadLetteredPending>,
    /// Insertion order for [`Self::dead_lettered_pending`]. Stale addresses
    /// are skipped lazily when the bounded table needs to evict.
    dead_lettered_pending_order: VecDeque<IpAddr>,
    next_session_id: u64,
    /// `next_session_id` at the last snapshot commit, which reopens dynamic
    /// accepts. The transaction resets its dynamic members in a later
    /// command, and leaves alone those accepted in between. An undo also
    /// tells by it which stops of an interface-only neighbor are the trial's.
    sessions_before_commit: u64,
    /// Globally committed TCP-AO inventory generation. Protected accepts from
    /// a newer listener generation are rejected until established-session
    /// rotation convergence commits the same generation here.
    tcp_ao_generation: rustbgpd_transport::TcpAoRotationGeneration,
    /// Global rotation phase gates protected accepts between preflight and
    /// established-session commit so no new session can escape the preflight
    /// inventory.
    tcp_ao_rotation: rustbgpd_transport::TcpAoRotationStatus,
    /// Immutable candidate retained across preflight/apply failure and cleared
    /// only after the peer-manager generation globally commits.
    tcp_ao_desired_inventory: Option<TcpAoDesiredInventory>,
    /// ADR-0067 step 4 — RFC 5882 coupling. `PeerManager` owns the desired BFD
    /// session set; the BFD actor is a pure session-runner that reconciles it.
    /// `None` when no neighbor configures BFD.
    bfd_coupling: Option<bfd::BfdCoupling>,
    /// Fast external failover: the link monitor's snapshot feed and the
    /// sessions whose `CheckLinks` is waiting for mailbox space.
    link_check: link_failover::LinkCheckDelivery,
    /// ADR-0142 interface-only neighbors: Router Advertisement discovery and
    /// the peers created for its bindings. `None` when none is configured.
    unnumbered: Option<Box<Unnumbered>>,
    /// Whether the configured interface-only set needs reconciling, and how
    /// discovery opens when the first one arrives at runtime.
    unnumbered_runtime: UnnumberedRuntime,
    /// Per-process key for the optimistic config-transaction snapshot token.
    /// Seeded once at construction; never leaves the process. Keeps the token
    /// from acting as an offline oracle for config secrets. See
    /// [`crate::config::RuntimeSnapshotKey`].
    snapshot_key: crate::config::RuntimeSnapshotKey,
    /// Accepted-config authority (ADR-0121) for external-input identity
    /// verification on the config-transaction plan path. `None` (no config
    /// file, tests) keeps every candidate `Unverified`, i.e. the presence
    /// fence.
    accepted_rx: Option<watch::Receiver<Arc<crate::config::AcceptedConfigSnapshot>>>,
    /// Deterministic test/debug failure injection: `reconfigure_peer` against
    /// a mapped key fails up front, before the delete/re-add cycle, once the
    /// key's budget of remaining successful calls reaches zero (a value of 0
    /// fails the next call; a value of 1 lets one call succeed, then fails
    /// the one after — e.g. apply succeeds, rollback fails). Models a
    /// transient runtime failure (e.g. a session task that cannot start) —
    /// the only mid-fanout failure class left, since config-shaped failures
    /// are all caught by validation, resolution, or the reshape preflight
    /// before any peer is touched.
    #[cfg(any(test, debug_assertions))]
    inject_reconfigure_failures: std::collections::BTreeMap<PeerKey, u32>,
    #[cfg(test)]
    dataset_generations_at_peer_construction: Option<Vec<(PeerKey, String, u64)>>,
    #[cfg(test)]
    replacement_probe: Option<(SocketAddr, tokio::sync::oneshot::Receiver<()>)>,
    /// Fail the next new session's start, as a session that exits before it
    /// accepts the command does. A session provisioned without a start
    /// leaves it armed.
    #[cfg(test)]
    fail_next_peer_start: bool,
    #[cfg(test)]
    drain_at_spawn: Option<bool>,
    /// The same deterministic fault injection for the in-place applier
    /// (`hot_update_peer_in_place`), so the peer-group hot path's
    /// mid-cohort failure and rollback contract can be exercised.
    #[cfg(test)]
    inject_hot_update_failures: std::collections::BTreeMap<PeerKey, u32>,
    /// Refuse the next in-place apply for these peers before any effect, as a
    /// session refusing the import install does.
    #[cfg(test)]
    inject_hot_update_refusals: BTreeSet<PeerKey>,
    /// Runs synchronously at the start of every dispatched command.
    #[cfg(test)]
    test_command_hook: Option<CommandHook>,
    /// Hold an inbound replacement before the old task ends.
    #[cfg(test)]
    test_retirement_hold: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

impl PeerManager {
    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "peer construction keeps all explicit lifecycle dependencies visible"
    )]
    pub fn new(
        rx: mpsc::Receiver<PeerManagerCommand>,
        local_asn: u32,
        router_id: Ipv4Addr,
        cluster_id: Option<Ipv4Addr>,
        local_gr_restart_until: Option<Instant>,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
    ) -> Self {
        let (_internal_tx, internal_rx) = mpsc::channel(1);
        Self::new_with_config(
            rx,
            internal_rx,
            local_asn,
            router_id,
            cluster_id,
            local_gr_restart_until,
            metrics,
            rib_tx,
            bmp_tx,
            None, // no RPKI validation in tests
            Config {
                config_epoch: None,
                global: crate::config::Global {
                    asn: local_asn,
                    router_id: router_id.to_string(),
                    listen_port: BGP_PORT,
                    listen_addresses: None,
                    cluster_id: cluster_id.map(|id| id.to_string()),
                    runtime_state_dir: "/tmp/rustbgpd-tests".to_string(),
                    unnumbered: None,
                    next_hop_tracking: crate::config::NextHopTrackingConfig::default(),
                    telemetry: crate::config::TelemetryConfig {
                        prometheus_addr: Some("127.0.0.1:9179".to_string()),
                        dataplane_readiness: false,
                        log_format: crate::config::LogFormatConfig::Json,
                        grpc_tcp: None,
                        grpc_uds: None,
                    },
                    dynamic_neighbor_limit: None,
                    worker_threads: None,
                    honor_graceful_shutdown: false,
                    honor_blackhole: false,
                    multipath_relax: false,
                    link_bandwidth_weighted: false,
                    fast_external_failover: None,
                    install_blackhole_discard: false,
                    allow_blackhole_broad_prefixes: false,
                    blackhole_discard_max_active: None,
                    blackhole_discard_install_rate_per_minute: None,
                    blackhole_discard_install_burst: None,
                    ebgp_requires_policy: None,
                    warm_cache_checkpoint_on_shutdown: false,
                    max_as_path_length: rustbgpd_transport::DEFAULT_MAX_AS_PATH_LENGTH,
                    gr_eor_replay_owners: Vec::new(),
                },
                // PeerManager::new constructs an in-memory baseline
                // Config before the operator's TOML is applied. The
                // tier default with no listeners and no roles is valid
                // since the implicit local-operator amendment (the
                // implicit owner-only UDS listener needs no
                // [security.grpc.roles]), so the baseline can carry
                // the plain schema default; the real config arrives
                // via reload / config-bridge with its own
                // [security.grpc] block.
                security: crate::config::SecurityConfig::default(),
                neighbors: Vec::new().into(),
                peer_groups: HashMap::new(),
                policy: crate::config::PolicyConfig::default(),
                flowspec: crate::config::FlowSpecConfig::default(),
                rpki: None,
                bmp: None,
                gnmi_dialout: None,
                mrt: None,
                file_path: None,
                source_file_target: None,
                dynamic_neighbors: Vec::new(),
                evpn_instances: Vec::new(),
                ethernet_segments: Vec::new(),
                evpn_core_isolation: None,
                evpn_ip_vrfs: Vec::new(),
                managed_netdevs: crate::config::ManagedNetdevsConfig::default(),
                fib_tables: Vec::new(),
                vrfs: Vec::new(),
                srv6: None,
                srv6_locators: Vec::new(),
                networks: Vec::new(),
                bfd_profiles: Vec::new(),
                apply_bum_enforcement: false,
                inbound_admission: crate::config::InboundAdmissionConfig::default(),
            },
        )
    }

    /// Pace every spawned session's bulk route input by `fleet`, the bound
    /// created beside the RIB channel.
    pub(crate) fn with_fleet_ingest(
        mut self,
        fleet: rustbgpd_rib::ingest_budget::FleetIngest,
    ) -> Self {
        self.fleet_ingest = fleet;
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_srv6_plan(
        mut self,
        plan: watch::Sender<Arc<crate::config::ResolvedSrv6>>,
    ) -> Self {
        self.srv6_plan = Some(plan);
        self
    }

    /// Originate what the committed configuration lists. A reload, a
    /// transaction commit and a transaction that runs as a generation all end
    /// here, and an undo is a commit of the earlier configuration.
    fn publish_networks(&mut self) {
        if self.originated_prefixes == self.current_config.networks {
            return;
        }
        let updates = crate::config::network_rib_updates(
            &self.originated_prefixes,
            &self.current_config.networks,
        );
        self.originated_prefixes
            .clone_from(&self.current_config.networks);
        if !updates.is_empty() {
            info!(messages = updates.len(), "own prefixes changed");
        }
        for update in updates {
            if self.defer_rib_update(None, update).is_err() {
                warn!("RIB manager exited before the own prefixes were updated");
                return;
            }
        }
    }

    // Only the committed runtime snapshot drives forwarding. The accepted
    // file may contain pending restart settings, and a staged transaction
    // can still be discarded before persistence.
    #[cfg(target_os = "linux")]
    fn publish_srv6_plan(&self) {
        if let Some(tx) = &self.srv6_plan {
            if self.current_config.vrfs.is_empty() && tx.borrow().vrfs.is_empty() {
                return;
            }
            let next = self
                .current_config
                .resolve_srv6()
                .expect("validated runtime SRv6 configuration");
            tx.send_if_modified(|current| {
                if !next.vrfs.is_empty() {
                    self.local_forwarding_state.set_srv6(true);
                }
                if **current == next {
                    return false;
                }
                // Reload, transaction, abort and timer rollback all pass here.
                for line in crate::config::srv6_traffic_loss_lines(current, &next) {
                    warn!("{line}");
                }
                *current = Arc::new(next);
                true
            });
        }
    }

    pub(crate) fn with_local_forwarding_state(
        mut self,
        state: Arc<crate::forwarding_state::ForwardingState>,
    ) -> Self {
        self.local_forwarding_state = state;
        self
    }

    /// The VRFs that run beside the global table.
    #[must_use]
    pub(crate) fn with_vrf_tables(
        mut self,
        tables: Vec<(Arc<str>, crate::vrf_runtime::VrfTable)>,
    ) -> Self {
        self.vrf_ribs = VrfRibs(
            (tables.into_iter())
                .map(|(vrf, table)| (vrf, VrfRib::new(table)))
                .collect(),
        );
        self
    }

    /// How a new configuration's VRFs are opened, and who runs them.
    #[must_use]
    pub(crate) fn with_vrf_opener(
        mut self,
        runtimes: crate::vrf_runtime::VrfRuntimes,
        opener: crate::vrf_runtime::VrfOpener,
    ) -> Self {
        self.vrf_opener = Some((runtimes, opener));
        self
    }

    /// Open the VRFs of `candidate` that do not run yet, before its neighbors
    /// need them. [`Self::park_vrfs`] takes back one that stays unused.
    fn open_vrfs(&mut self, candidate: &Config) -> Result<(), String> {
        self.park_vrfs();
        let opened = self.open_new_vrfs(candidate);
        if opened.is_err() {
            self.park_vrfs();
        }
        opened
    }

    fn open_new_vrfs(&mut self, candidate: &Config) -> Result<(), String> {
        for vrf in candidate.plain_vrfs() {
            let known = self.vrf_ribs.0.get_mut(vrf.name.as_str());
            if known.as_ref().is_some_and(|rib| !rib.parked) {
                continue;
            }
            let Some((_, open)) = &self.vrf_opener else {
                return Err(format!("VRF {:?} cannot be opened", vrf.name));
            };
            let table = open(candidate, vrf)
                .map_err(|reason| format!("VRF {:?} cannot be opened: {reason}", vrf.name))?;
            if let Some(rib) = known {
                rib.parked = false;
            } else {
                (self.vrf_ribs.0).insert(vrf.name.as_str().into(), VrfRib::new(table));
            }
            info!(vrf = vrf.name, "VRF opened");
        }
        Ok(())
    }

    /// Park the VRFs without neighbors that the adopted configuration does not
    /// have. Updates still deferred for one reach its RIB as before.
    fn park_vrfs(&mut self) {
        let Some((runtimes, _)) = &self.vrf_opener else {
            return;
        };
        for (vrf, rib) in &mut self.vrf_ribs.0 {
            if !rib.parked
                && self.current_config.plain_vrf(vrf).is_none()
                && !self.peers.keys().any(|peer| peer.vrf.as_ref() == Some(vrf))
            {
                rib.parked = true;
                runtimes.park(vrf);
            }
        }
    }

    /// Before the last neighbors of a VRF are deleted, and its kernel routes
    /// with them: record the loss of these routes. A neighbor that returns to
    /// the VRF after a restart must not hear that forwarding went on.
    async fn record_vrf_losses(&self, removed: &[PeerKey], added: &[PeerManagerNeighborConfig]) {
        let mut emptied: HashSet<Arc<str>> = (removed.iter())
            .filter(|peer| self.peers.contains_key(peer))
            .filter_map(|peer| peer.vrf.clone())
            .collect();
        if emptied.is_empty() {
            return;
        }
        let removed: HashSet<_> = removed.iter().collect();
        let kept = self.peers.keys().filter(|peer| !removed.contains(peer));
        let vrfs = (kept.map(|peer| peer.vrf.as_deref()))
            .chain(added.iter().map(|next| next.vrf.as_deref()));
        for vrf in vrfs.flatten() {
            emptied.remove(vrf);
        }
        let writes = emptied.iter().map(|vrf| {
            let state = self.forwarding_state_of(Some(vrf));
            async move { state.record_removal([true, true, false, false]).await }
        });
        futures::future::join_all(writes).await;
    }

    /// What a planned restart leaves forwarding for the neighbors of `vrf`.
    fn forwarding_state_of(
        &self,
        vrf: Option<&str>,
    ) -> Arc<crate::forwarding_state::ForwardingState> {
        vrf.and_then(|vrf| self.vrf_ribs.0.get(vrf))
            .map_or(&self.local_forwarding_state, |rib| &rib.forwarding_state)
            .clone()
    }

    /// Install the accepted-config authority used to verify a transaction
    /// candidate's captured external-input identity (ADR-0130).
    #[must_use]
    pub fn with_accepted_identity(
        mut self,
        accepted_rx: watch::Receiver<Arc<crate::config::AcceptedConfigSnapshot>>,
    ) -> Self {
        self.accepted_rx = Some(accepted_rx);
        self
    }

    /// Install the dedicated read-only readiness-query receiver.
    #[must_use]
    pub fn with_readiness_queries(
        mut self,
        readiness_rx: mpsc::Receiver<PeerManagerReadinessQuery>,
    ) -> Self {
        self.readiness_rx = Some(readiness_rx);
        self
    }

    /// A reading end of the import roster this manager publishes (ADR-0136).
    #[must_use]
    pub fn import_roster(&self) -> rustbgpd_api::import_roster::ImportRosterReader {
        self.peers.roster()
    }

    /// Test builds: the published import roster equals the projection of the
    /// peer table and the live config's dataset bindings.
    #[cfg(test)]
    pub(crate) fn assert_import_roster_projection(&self) {
        self.peers.assert_published();
        assert!(
            peer_table::same_datasets(
                self.peers.roster().load().datasets(),
                &peer_table::dataset_projection(&self.current_config),
            ),
            "published datasets are the live config's bindings"
        );
    }

    /// Replace the live configuration, republishing its dataset bindings in
    /// the import roster. Every wholesale replacement goes through here.
    fn replace_current_config(&mut self, config: Config) -> Config {
        self.replace_current_config_with_datasets(config, &[])
    }

    fn replace_current_config_with_datasets(
        &mut self,
        config: Config,
        changed_datasets: &[String],
    ) -> Config {
        let (previous, bfd) = self.install_current_config(config);
        if self.import_retention_scope.is_some() {
            self.claim_retained_dynamic_imports(
                &previous,
                retained_dynamic::ImportEdit::Policy { changed_datasets },
            );
        }
        if let Err(error) = bfd {
            warn!(%error, "BFD membership not updated for the configuration change");
        }
        previous
    }

    fn diagnostic_settings(config: &Config) -> rustbgpd_transport::config::DiagnosticSettings {
        let policy = &config.policy;
        rustbgpd_transport::config::DiagnosticSettings {
            explain_enabled: policy.explain.enabled,
            explain_cache_size: policy.explain.cache_size,
            reject_retention_enabled: policy.reject_retention.enabled,
            reject_retention_capacity: policy.reject_retention.capacity,
        }
    }

    /// A neighbor that a failed change puts back can come up before the prior
    /// config is back, so it takes the committed settings.
    fn session_diagnostics(
        &self,
        config: &PeerManagerNeighborConfig,
    ) -> rustbgpd_transport::config::DiagnosticSettings {
        if config.restore_admin_enabled.is_some() && self.undoing_trial().is_none() {
            *self.diagnostics.borrow()
        } else {
            Self::diagnostic_settings(&self.current_config)
        }
    }

    // Do not publish from install_current_config: a generation can still
    // compensate while another session independently redials.
    fn publish_diagnostics(&self) {
        let next = Self::diagnostic_settings(&self.current_config);
        let prior = *self.diagnostics.borrow();
        if prior != next {
            self.diagnostics.send_replace(next);
            let sections = crate::reload::policy_snapshot_sync_target(
                prior.explain_enabled != next.explain_enabled
                    || prior.explain_cache_size != next.explain_cache_size,
                prior.reject_retention_enabled != next.reject_retention_enabled
                    || prior.reject_retention_capacity != next.reject_retention_capacity,
            );
            warn!(
                "{sections} changed; established sessions keep their settings until the next \
                 BGP establishment, after a neighbor reset or reconnect"
            );
        }
    }

    fn adopt_sighup_catalog(
        &mut self,
        config: Config,
        deletions: Vec<crate::policy_admin::CatalogDeletion>,
    ) {
        let previous = self.replace_current_config(config);
        self.publish_diagnostics();
        // A range-only edit has no Apply step. Include primaries whose
        // end is published but whose idle notice is still queued.
        self.claim_retained_dynamic_imports(&previous, retained_dynamic::ImportEdit::Snapshot);
        for deletion in deletions {
            self.publish_policy_config_event(
                &deletion.kind.delete_event(deletion.name),
                deletion.affected,
            );
        }
        self.release_generation_hold();
    }

    /// [`Self::replace_current_config`], also returning whether the BFD
    /// membership followed the new configuration.
    fn install_current_config(&mut self, mut config: Config) -> (Config, Result<(), String>) {
        // A config built from an API candidate has no file of its own. The
        // daemon's config file stays the one later candidates may not read.
        if config.file_path.is_none() {
            config.file_path.clone_from(&self.current_config.file_path);
            config
                .source_file_target
                .clone_from(&self.current_config.source_file_target);
        }
        let previous = std::mem::replace(&mut self.current_config, config);
        self.peers.set_datasets(&self.current_config);
        self.conditional_reconcile_pending = true;
        self.unnumbered_runtime.config_due = true;
        let bfd = self.follow_bfd_membership(&previous);
        (previous, bfd)
    }

    /// Install the bounded operator snapshot lane.
    #[must_use]
    pub fn with_operator_queries(
        mut self,
        operator_rx: mpsc::Receiver<EnqueuedOperatorQuery>,
    ) -> Self {
        self.operator_rx = Some(operator_rx);
        self
    }

    /// Latest completed marked command overlapping the read's queue wait.
    fn seam_that_held(&self, enqueued: tokio::time::Instant) -> OperatorReadSeam {
        match self.completed_operator_seam {
            Some((seam, released)) if enqueued < released => seam,
            _ => OperatorReadSeam::Unfenced,
        }
    }

    fn finish_operator_seam(&mut self) {
        if self.operator_read_seam != OperatorReadSeam::Unfenced {
            self.completed_operator_seam =
                Some((self.operator_read_seam, tokio::time::Instant::now()));
        }
    }

    /// Record one operator read's send-to-service wait under `seam`.
    /// Observed at service, so a read whose caller already gave up still
    /// reports its queue wait. Service execution and reply delivery follow it.
    fn observe_operator_query_wait(&self, enqueued: tokio::time::Instant, seam: OperatorReadSeam) {
        self.metrics
            .observe_peer_manager_operator_query_wait(seam.label(), enqueued.elapsed());
    }

    /// Seam for a read admitted inside a transaction. A marked transaction
    /// wait owns the attribution; an unmarked admitting wait retains a
    /// completed policy seam that held this read.
    fn admitted_operator_seam(&self, enqueued: tokio::time::Instant) -> OperatorReadSeam {
        if self.operator_read_seam == OperatorReadSeam::Unfenced {
            self.seam_that_held(enqueued)
        } else {
            self.operator_read_seam
        }
    }

    async fn handle_operator_query(&mut self, query: EnqueuedOperatorQuery, during_prestage: bool) {
        let EnqueuedOperatorQuery { enqueued, query } = query;
        if during_prestage {
            self.observe_operator_query_wait(enqueued, self.admitted_operator_seam(enqueued));
            // Finish the admitted snapshot before a prestage ACK can let
            // the reload advance any session's installed policy.
            self.answer_operator_query(query).await;
        } else {
            self.observe_operator_query_wait(enqueued, self.seam_that_held(enqueued));
            self.answer_normal_operator_query(query).await;
        }
    }

    /// A read admitted by an owner's wait helper. `ListPeers` is detached
    /// when possible so the owner can resume as soon as its own future is
    /// ready; every other read, and a snapshot that cannot be detached, is
    /// answered in place.
    async fn handle_waiting_operator_query(&mut self, query: EnqueuedOperatorQuery) {
        let EnqueuedOperatorQuery { enqueued, query } = query;
        self.observe_operator_query_wait(enqueued, self.admitted_operator_seam(enqueued));
        let query = match query {
            PeerManagerOperatorQuery::ListPeers { reply } => match self.detach_list_peers(reply) {
                Ok(()) => return,
                Err(reply) => PeerManagerOperatorQuery::ListPeers { reply },
            },
            query => query,
        };
        self.answer_operator_query(query).await;
    }

    async fn answer_operator_query(&self, query: PeerManagerOperatorQuery) {
        match query {
            PeerManagerOperatorQuery::ListPeers { reply } => self.answer_list_peers(reply).await,
            PeerManagerOperatorQuery::GetPeerState { peer, mut reply } => {
                let info = tokio::select! {
                    biased;
                    () = reply.closed() => return,
                    info = self.get_peer_info(&peer) => info,
                };
                let _ = reply.send(info);
            }
            PeerManagerOperatorQuery::HasPeerAddress { address, reply } => {
                let _ = reply.send(self.has_peer_address(address));
            }
            PeerManagerOperatorQuery::SubscribeSessionEvents { reply } => {
                let _ = reply.send(self.session_events_tx.subscribe());
            }
            PeerManagerOperatorQuery::SubscribePolicyEvents { reply } => {
                let _ = reply.send(self.policy_events_tx.subscribe());
            }
        }
    }

    /// A normal neighbor snapshot keeps mutations fenced while allowing a
    /// bounded number of lightweight operator reads to use their own deadlines.
    /// Further neighbor snapshots wait without starting another session fan-out.
    async fn answer_normal_operator_query(&mut self, query: PeerManagerOperatorQuery) {
        let Some(mut operator_rx) = self.operator_rx.take() else {
            self.answer_operator_query(query).await;
            return;
        };
        let capacity = operator_rx.max_capacity();
        let mut remaining = capacity;
        let mut deferred = std::mem::take(&mut self.deferred_operator_queries);
        let mut disconnected = false;
        {
            // The receiver is local so the snapshot can keep borrowing all
            // manager metadata until its complete reply or cancellation.
            let snapshot = self.answer_operator_query(query);
            tokio::pin!(snapshot);
            loop {
                tokio::select! {
                    biased;
                    // Completion/cancellation wins over a ready read flood.
                    () = &mut snapshot => break,
                    query = operator_rx.recv(),
                        if !disconnected && remaining > 0 && deferred.len() < capacity => {
                        match query {
                            Some(query) => {
                                remaining -= 1;
                                if matches!(
                                    query.query,
                                    PeerManagerOperatorQuery::ListPeers { .. }
                                        | PeerManagerOperatorQuery::GetPeerState { .. }
                                ) {
                                    deferred.push_back(query);
                                } else {
                                    let EnqueuedOperatorQuery { enqueued, query } = query;
                                    self.observe_operator_query_wait(
                                        enqueued,
                                        self.seam_that_held(enqueued),
                                    );
                                    self.answer_operator_query(query).await;
                                }
                            }
                            None => disconnected = true,
                        }
                    }
                }
            }
        }
        self.operator_rx = (!disconnected).then_some(operator_rx);
        self.deferred_operator_queries = deferred;
        // Return to the normal select before starting another snapshot, so
        // queued mutations remain eligible even when reads keep arriving.
    }

    async fn receive_operator_query(
        operator_rx: &mut Option<mpsc::Receiver<EnqueuedOperatorQuery>>,
        deferred: &mut VecDeque<EnqueuedOperatorQuery>,
    ) -> Option<EnqueuedOperatorQuery> {
        if let Some(query) = deferred.pop_front() {
            return Some(query);
        }
        match operator_rx {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        }
    }

    /// Service a bounded number of live readiness snapshots at a transaction
    /// seam. `try_recv` is deliberate: when no probe is waiting this does not
    /// introduce an async suspension point or let ordinary commands bypass the
    /// transaction.
    async fn drain_readiness_queries(&mut self) {
        for _ in 0..READINESS_QUERY_BUDGET_PER_POLICY_STEP {
            let query = match self.readiness_rx.as_mut() {
                Some(rx) => match rx.try_recv() {
                    Ok(query) => query,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.readiness_rx = None;
                        break;
                    }
                },
                None => break,
            };
            self.handle_readiness_query(query).await;
        }
    }

    /// Service queued reads when session policies and manager bookkeeping
    /// agree. Bound each seam so a read flood cannot
    /// prevent the owning transaction from advancing to its next step.
    ///
    /// A read whose caller gave up is discarded without spending that bound:
    /// otherwise, once reads arrive faster than seams do, every seam answers
    /// only a read that has already timed out. A seam looks only at the reads
    /// waiting when it starts, at most the deferred queue and the lane, so
    /// callers that keep adding and dropping reads cannot hold it.
    async fn drain_operator_queries(&mut self, admission: OperatorReadAdmission) {
        if !admission.admits() {
            return;
        }
        let waiting = self.deferred_operator_queries.len()
            + self.operator_rx.as_ref().map_or(0, mpsc::Receiver::len);
        let mut answered = 0;
        for _ in 0..waiting {
            let query = self
                .deferred_operator_queries
                .pop_front()
                .or_else(|| self.operator_rx.as_mut().and_then(|rx| rx.try_recv().ok()));
            let Some(query) = query else { break };
            if operator_query_abandoned(&query.query) {
                self.observe_operator_query_wait(
                    query.enqueued,
                    self.admitted_operator_seam(query.enqueued),
                );
                continue;
            }
            Box::pin(self.handle_operator_query(query, true)).await;
            answered += 1;
            if answered == READINESS_QUERY_BUDGET_PER_POLICY_STEP {
                break;
            }
        }
    }

    /// Answer a readiness query, then yield. The reply wakes the probe's task
    /// into this worker's LIFO slot, which other workers cannot steal; without
    /// the yield it waits until the actor next returns `Pending`, which a
    /// queue of ready commands can defer for Tokio's whole cooperative budget.
    ///
    /// `ActivePeers` (the `GetHealth` count) reads each session's published
    /// state and never waits on a session, so no readiness query fans out.
    async fn handle_readiness_query(&mut self, query: PeerManagerReadinessQuery) {
        match query {
            PeerManagerReadinessQuery::Ping { reply } => {
                let _ = reply.send(());
            }
            PeerManagerReadinessQuery::ActivePeers { reply } => {
                let _ = reply.send(self.active_peer_count());
            }
        }
        tokio::task::yield_now().await;
    }

    /// Drive one owned step while servicing at most one read-only readiness
    /// query at a time and, when `admission` is [`OperatorReadAdmission::Served`],
    /// the bounded operator-read lane as well. The step future is biased
    /// first, so a probe flood cannot delay a completed apply/rollback step.
    /// An admitted operator `ListPeers` is detached (its session replies are
    /// joined by a separate task, with every query enqueued before this wait
    /// resumes); every other admitted read completes before this wait resumes. The
    /// ordinary command receiver is never polled here, so mutations remain
    /// strictly behind the owner.
    ///
    /// A forward policy apply serves reads while it awaits the cohort's RIB
    /// transition and while the same transaction's rollback awaits its
    /// registered RIB aggregate. During the transition every cohort session
    /// already runs its new chains, so a read observes the same mixed
    /// per-session generation the destination prestage admits; during the
    /// rollback reads report live session state after restoration has been
    /// attempted, including failed restores. Neither wait pins a common
    /// generation across sessions or the RIB, whose authoritative restore
    /// still fences its general-query lane.
    async fn await_with_readiness<F>(
        &mut self,
        future: F,
        admission: OperatorReadAdmission,
    ) -> F::Output
    where
        F: Future,
    {
        tokio::pin!(future);
        // An owned step's waits can be long (a policy walk's RIB unit or
        // clean transition, a dataset reload's export re-evaluation, a full
        // RIB queue): fast external failover does not wait behind them. Both
        // link arms are non-blocking and change no peer, as in the budget
        // variant.
        loop {
            tokio::select! {
                biased;
                result = &mut future => return result,
                // A deferred update's reservation can take the next free
                // slot; sending it frees the lane for the step's own send.
                // Polled before the read lanes, so a probe flood cannot keep
                // a granted slot unused.
                sent = self.deferred_rib.send_oldest(), if self.deferred_rib.ready() => {
                    if !sent {
                        debug!("RIB exited: discarding deferred RIB updates");
                    }
                }
                sent = self.vrf_ribs.send_oldest(), if self.vrf_ribs.ready() => {
                    if !sent {
                        debug!("VRF RIB exited: discarding deferred RIB updates");
                    }
                }
                query = Self::receive_readiness_query(&mut self.readiness_rx) => {
                    match query {
                        Some(query) => self.handle_readiness_query(query).await,
                        None => self.readiness_rx = None,
                    }
                }
                query = Self::receive_operator_query(&mut self.operator_rx, &mut self.deferred_operator_queries), if admission.admits() => {
                    match query {
                        // Boxed so the read's handler is not part of every
                        // fenced wait's state machine; it allocates only
                        // when a read is actually admitted.
                        Some(query) => Box::pin(self.handle_waiting_operator_query(query)).await,
                        None => self.operator_rx = None,
                    }
                }
                changed = Self::receive_link_change(&mut self.link_check.changes) => {
                    if changed {
                        self.handle_links_changed();
                    }
                }
                () = async {
                    match self.link_check.retry_at {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => self.retry_link_checks(),
            }
        }
    }

    /// A policy walk takes ownership of the actor. `false` when a walk
    /// already owns it or a notification handler is running, in which case
    /// the caller serves and holds nothing.
    pub(super) fn begin_owned_walk(&mut self) -> bool {
        if self.owned_walk.is_some() || self.session_notification_depth > 0 {
            return false;
        }
        self.owned_walk = Some(OwnedWalkEvents {
            held: Vec::new(),
            changed_imports: BTreeSet::new(),
            restored_primaries: BTreeMap::new(),
            served_at: tokio::time::Instant::now(),
            gap_max: Duration::ZERO,
            events_served: 0,
            service: Duration::ZERO,
        });
        true
    }

    /// The walk [`Self::begin_owned_walk`] started has ended: every held
    /// notification goes back on the notification channel, where the run
    /// loop (or a later walk's seam, which holds it again) receives it. Its
    /// handler ignores a notification whose session is no longer current.
    pub(super) fn end_owned_walk(&mut self) -> OwnedWalkService {
        let Some(walk) = self.owned_walk.take() else {
            return OwnedWalkService::default();
        };
        for notification in walk.held {
            let _ = self.session_notify_tx.send(notification);
        }
        let micros = |duration: Duration| u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        OwnedWalkService {
            gap_max_us: micros(walk.gap_max.max(walk.served_at.elapsed())),
            events_served: walk.events_served,
            service_us: micros(walk.service),
        }
    }

    /// Hold `notification` for the end of the walk that owns the actor.
    /// Gives it back when no walk does. Every caller runs inside
    /// `handle_one_session_notification`, after its entry count, so a held
    /// notification is uncounted: it is counted when it is handled.
    pub(super) fn hold_for_owned_walk(
        &mut self,
        notification: SessionNotification,
    ) -> Option<SessionNotification> {
        match self.owned_walk.as_mut() {
            Some(walk) => {
                walk.held.push(notification);
                walk.events_served = walk.events_served.saturating_sub(1);
                None
            }
            None => Some(notification),
        }
    }

    /// Whether the walk that owns the actor holds the end of `peer`'s
    /// session task: the peer has no session, and is retired or given a new
    /// one when the walk ends.
    pub(super) fn owned_walk_holds_task_exit(&self, peer: &PeerKey) -> bool {
        let Some(session) = self.peers.get(peer).map(ManagedPeer::session_id) else {
            return false;
        };
        self.owned_walk.as_ref().is_some_and(|walk| {
            walk.held.iter().any(|held| {
                matches!(held, SessionNotification::TaskExited { session_id, .. } if *session_id == session)
            })
        })
    }

    /// Whether the walk that owns the actor is rolling back an import policy
    /// change of `peer`.
    pub(super) fn rolling_back_import_of(&self, peer: &PeerKey) -> bool {
        self.operator_read_seam == OperatorReadSeam::Rollback
            && self
                .owned_walk
                .as_ref()
                .is_some_and(|walk| walk.changed_imports.contains(peer))
    }

    /// Count one session notification or lifecycle event handled while a
    /// policy walk owns the actor.
    pub(super) fn count_owned_walk_event(&mut self) {
        if let Some(walk) = self.owned_walk.as_mut() {
            walk.events_served += 1;
        }
    }

    /// Take back one [`Self::count_owned_walk_event`]: the handler re-enters
    /// with a synthetic notification for the event it already counted.
    pub(super) fn uncount_owned_walk_event(&mut self) {
        if let Some(walk) = self.owned_walk.as_mut() {
            walk.events_served = walk.events_served.saturating_sub(1);
        }
    }

    /// Serve the events a long policy walk would otherwise hold until it
    /// ends, at a seam between two of its units: BFD state changes and due
    /// BFD command retries, link changes and link-check retries, session
    /// lifecycle events, one round of session notifications, and
    /// notification events, in that order. What the seam takes from each
    /// queue but the lifecycle events, which are drained whole before the
    /// notifications as the run loop drains them, is bounded by
    /// [`OWNED_WALK_EVENT_BUDGET`]; a served handler that retires, replaces
    /// or promotes a session still handles every queued notification.
    ///
    /// Everything else stays behind the walk: the command channel (config and
    /// peer mutations, inbound connections, `Shutdown`), internal commands,
    /// max-prefix restart timers, discovery, reconciles and retention.
    ///
    /// Call it only between units: a handler can replace a peer's session or
    /// latch the peer disabled, and a unit holds a session handle across its
    /// awaits. It never removes a peer or moves one to another RIB identity:
    /// a notification that would retire a dynamic peer is held, as is the
    /// OPEN of a retained member with a collision candidate, so a candidate
    /// can reach its verdict timeout and fall to Idle meanwhile, and the
    /// neighbor reconnects. Serving is not walk progress, so the caller
    /// excludes the time from its stall budget and never renews it here.
    /// A no-op when no walk owns the actor.
    pub(super) async fn serve_owned_walk_events(&mut self) {
        if self.owned_walk.is_none() || self.session_notification_depth > 0 {
            return;
        }
        let started = tokio::time::Instant::now();
        // Boxed: the handlers are not part of every walk's state machine.
        let events_served = boxed(|| self.serve_owned_walk_events_now()).await;
        if let Some(walk) = self.owned_walk.as_mut() {
            walk.gap_max = walk
                .gap_max
                .max(started.saturating_duration_since(walk.served_at));
            walk.served_at = tokio::time::Instant::now();
            walk.events_served += events_served;
            walk.service += started.elapsed();
        }
    }

    async fn serve_owned_walk_events_now(&mut self) -> u64 {
        let mut served = self.serve_bfd_events(OWNED_WALK_EVENT_BUDGET).await;
        let links_changed = self.link_check.changes.as_mut().map(|changes| {
            // Only a change this seam handles is marked seen: one sent after
            // an unchanged reading stays pending for the next seam.
            changes.has_changed().inspect(|changed| {
                if *changed {
                    drop(changes.borrow_and_update());
                }
            })
        });
        match links_changed {
            Some(Ok(true)) => {
                self.handle_links_changed();
                served += 1;
            }
            Some(Err(_)) => self.link_check.changes = None,
            Some(Ok(false)) | None => {}
        }
        if self
            .link_check
            .retry_at
            .is_some_and(|at| at <= tokio::time::Instant::now())
        {
            self.retry_link_checks();
        }
        // Lifecycle events and session notifications count themselves
        // (`count_owned_walk_event`), wherever a handler drains them.
        self.drain_ready_session_lifecycle_notifications();
        if let Ok(notification) = self.session_notify_rx.try_recv() {
            let more = self
                .session_notify_rx
                .ready_count()
                .min(OWNED_WALK_EVENT_BUDGET - 1);
            self.handle_session_notification_round(notification, more)
                .await;
        }
        for _ in 0..OWNED_WALK_EVENT_BUDGET {
            let Ok(event) = self.session_notification_event_rx.try_recv() else {
                break;
            };
            self.publish_notification_event(event);
            served += 1;
        }
        served
    }

    /// Await a session command or a whole phase of one transaction.
    /// The caller owns the deadlines and any fan-out. Readiness uses the
    /// sessions' live Established publications, not the planned outcome.
    ///
    /// Operator reads stay queued: until every command settles, the sessions
    /// and this actor's bookkeeping can disagree.
    fn await_session_sweep<T>(
        &mut self,
        sweep: impl Future<Output = T>,
    ) -> impl Future<Output = T> {
        self.await_with_readiness(
            sweep,
            OperatorReadAdmission::Fenced {
                reason: "a lifecycle sweep's session commands are in flight; until each \
                         settles, sessions and manager bookkeeping can disagree",
            },
        )
    }

    /// Like [`Self::await_with_readiness`], but bound the step by a budget
    /// that accrues only while the step itself is being driven. Wall time
    /// spent servicing an interleaved readiness or operator query is not
    /// charged: a `tokio::time::timeout` inside the step would keep counting
    /// during that servicing, so a probe flood (or any long servicing burst)
    /// would be deducted from a healthy session command's deadline — the
    /// mechanism behind the cohort-setup starvation. Returns `None` when the
    /// accrued budget elapses before the future completes.
    fn await_with_readiness_budget<F: Future>(
        &mut self,
        future: F,
        budget: Duration,
        admission: OperatorReadAdmission,
    ) -> impl Future<Output = Option<F::Output>> {
        self.await_with_readiness_budget_and_walk(future, budget, admission, None)
    }

    /// Only Prepare is between session steps: no handle is borrowed across
    /// the wait. Other waits must not dispatch an event that replaces it.
    async fn await_with_readiness_budget_and_walk<F: Future>(
        &mut self,
        future: F,
        budget: Duration,
        admission: OperatorReadAdmission,
        mut prestage: Option<&mut policy::LazyRibBudget>,
    ) -> Option<F::Output> {
        tokio::pin!(future);
        let mut remaining = budget;
        loop {
            let attended = tokio::time::Instant::now();
            let mut deadline = attended + remaining;
            if prestage.is_some()
                && self.session_notification_depth == 0
                && let Some(walk) = &self.owned_walk
            {
                // Interleaved reads must not restart the service interval.
                deadline = deadline.min(walk.served_at + OWNED_EVENT_SLICE);
            }
            tokio::select! {
                biased;
                // Timeout polls the pinned operation first, even at the seam.
                result = tokio::time::timeout_at(deadline, &mut future) => {
                    if let Ok(value) = result {
                        return Some(value);
                    }
                    remaining = remaining.saturating_sub(attended.elapsed());
                    if remaining.is_zero() {
                        return None;
                    }
                    if let Some(forward) = prestage.as_deref_mut() {
                        boxed(|| self.serve_walk_events(forward)).await;
                    }
                }
                // As in `await_with_readiness`: ahead of the read and event
                // lanes. Sending is not the step, so it is not charged.
                sent = self.deferred_rib.send_oldest(), if self.deferred_rib.ready() => {
                    remaining = remaining.saturating_sub(attended.elapsed());
                    if !sent {
                        debug!("RIB exited: discarding deferred RIB updates");
                    }
                    if remaining.is_zero() {
                        return None;
                    }
                }
                sent = self.vrf_ribs.send_oldest(), if self.vrf_ribs.ready() => {
                    remaining = remaining.saturating_sub(attended.elapsed());
                    if !sent {
                        debug!("VRF RIB exited: discarding deferred RIB updates");
                    }
                    if remaining.is_zero() {
                        return None;
                    }
                }
                query = Self::receive_readiness_query(&mut self.readiness_rx) => {
                    // Time until the query arrived was genuine waiting on the
                    // step; the servicing below is not, so stop the clock.
                    remaining = remaining.saturating_sub(attended.elapsed());
                    match query {
                        Some(query) => self.handle_readiness_query(query).await,
                        None => self.readiness_rx = None,
                    }
                    if remaining.is_zero() {
                        return None;
                    }
                }
                query = Self::receive_operator_query(&mut self.operator_rx, &mut self.deferred_operator_queries), if admission.admits() => {
                    remaining = remaining.saturating_sub(attended.elapsed());
                    match query {
                        Some(query) => Box::pin(self.handle_waiting_operator_query(query)).await,
                        None => self.operator_rx = None,
                    }
                    if remaining.is_zero() {
                        return None;
                    }
                }
                // Fast external failover never waits behind this step: link
                // changes dispatch their checks and full-mailbox retries keep
                // being delivered. Both are non-blocking.
                changed = Self::receive_link_change(&mut self.link_check.changes) => {
                    remaining = remaining.saturating_sub(attended.elapsed());
                    if changed {
                        self.handle_links_changed();
                    }
                    if remaining.is_zero() {
                        return None;
                    }
                }
                () = async {
                    match self.link_check.retry_at {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    remaining = remaining.saturating_sub(attended.elapsed());
                    self.retry_link_checks();
                    if remaining.is_zero() {
                        return None;
                    }
                }
            }
        }
    }

    /// Readiness-aware mailbox admission: queue one RIB update on the primary
    /// lane, behind every deferred one, serving readiness while that lane is
    /// full. This covers only the admission wait; a caller whose update
    /// carries a reply awaits it separately. The update keeps the RIB's peer
    /// or export state in step with this actor, so it is never dropped for
    /// time: the send waits for capacity for as long as the RIB runs, and
    /// fails only once the RIB has exited.
    async fn send_rib_update(
        &mut self,
        update: RibUpdate,
        admission: OperatorReadAdmission,
    ) -> Result<(), ()> {
        self.send_rib_update_in(None, update, admission).await
    }

    /// [`Self::send_rib_update`] to the RIB of `vrf`, `None` for the global one.
    async fn send_rib_update_in(
        &mut self,
        vrf: Option<&str>,
        update: RibUpdate,
        admission: OperatorReadAdmission,
    ) -> Result<(), ()> {
        self.defer_rib_update_in(vrf, None, update)?;
        self.flush_deferred_rib_updates_in(vrf, admission).await
    }

    /// The RIB that holds the routes of `peer`. For a VRF without one, a
    /// closed channel: the neighbor's routes never reach another table.
    fn rib_for(&self, peer: &PeerKey) -> mpsc::Sender<RibUpdate> {
        self.rib_in(peer.vrf.as_deref())
            .map_or_else(|| mpsc::channel(1).0, |(tx, _)| tx.clone())
    }

    /// The RIB of `vrf` (`None`: the global one) and the updates deferred for
    /// it. `None` when the VRF has no RIB.
    fn rib_in(&self, vrf: Option<&str>) -> Option<(&mpsc::Sender<RibUpdate>, &DeferredRibUpdates)> {
        match vrf {
            None => Some((&self.rib_tx, &self.deferred_rib)),
            Some(vrf) => self.vrf_ribs.0.get(vrf).map(|rib| (&rib.tx, &rib.deferred)),
        }
    }

    /// The RIB that holds the routes of `peer`, as [`Self::rib_for`].
    fn rib_of(&self, peer: PeerId) -> mpsc::Sender<RibUpdate> {
        self.rib_in(vrf_of(peer).as_deref())
            .map_or_else(|| mpsc::channel(1).0, |(tx, _)| tx.clone())
    }

    /// Every table with a RIB, the global one (`None`) first.
    fn rib_tables(&self) -> Vec<Option<Arc<str>>> {
        std::iter::once(None)
            .chain(self.vrf_ribs.0.keys().cloned().map(Some))
            .collect()
    }

    fn rib_in_mut(
        &mut self,
        vrf: Option<&str>,
    ) -> Option<(&mpsc::Sender<RibUpdate>, &mut DeferredRibUpdates)> {
        match vrf {
            None => Some((&self.rib_tx, &mut self.deferred_rib)),
            Some(vrf) => (self.vrf_ribs.0.get_mut(vrf)).map(|rib| (&rib.tx, &mut rib.deferred)),
        }
    }

    /// Queue `update` on the primary lane without waiting for room: sent now
    /// when nothing is deferred and the mailbox has room, else after every
    /// update deferred before it, by the run loop or the next flush. `label`
    /// is the `peer` metric label a deletion reaps, which no new session may
    /// emit before the RIB has handled it. Fails only once the RIB has
    /// exited.
    fn defer_rib_update(&mut self, label: Option<String>, update: RibUpdate) -> Result<(), ()> {
        self.defer_rib_update_in(None, label, update)
    }

    /// [`Self::defer_rib_update`] to the RIB of `vrf`, `None` for the global one.
    fn defer_rib_update_in(
        &mut self,
        vrf: Option<&str>,
        label: Option<String>,
        update: RibUpdate,
    ) -> Result<(), ()> {
        let (rib_tx, deferred) = self.rib_in_mut(vrf).ok_or(())?;
        if deferred.queue.is_empty() {
            match rib_tx.try_send(update) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => return Err(()),
                Err(mpsc::error::TrySendError::Full(update)) => {
                    debug!("RIB mailbox full: deferring an ordered RIB update");
                    deferred.sender = Some(tokio_util::sync::PollSender::new(rib_tx.clone()));
                    deferred.queue.push_back((label, update));
                }
            }
        } else {
            deferred.queue.push_back((label, update));
        }
        Ok(())
    }

    /// The removal of the outbound maximum of a neighbor or peer group that
    /// the API is about to delete, `None` when it has none. Only a reload and
    /// a config transaction bring a maximum, and they install the whole table,
    /// so deletes and adds over the API cannot repeat one. Queued under a
    /// neighbor's label, it keeps the same neighbor added again behind it; a
    /// peer group has no label, and every new session stays behind it.
    fn outbound_prefix_limit_removal(&self, owner: OutboundPrefixLimitOwner) -> Option<RibUpdate> {
        self.current_config
            .outbound_prefix_limits()
            .remove(&owner)
            .then(|| RibUpdate::ForgetOutboundPrefixLimit {
                txn: crate::reload::next_outbound_prefix_limit_txn(),
                owner,
            })
    }

    /// Send every deferred update, oldest first, serving readiness while the
    /// mailbox is full. Fails once the RIB has exited, which discards them.
    async fn flush_deferred_rib_updates(
        &mut self,
        admission: OperatorReadAdmission,
    ) -> Result<(), ()> {
        self.flush_deferred_rib_updates_in(None, admission).await
    }

    /// [`Self::flush_deferred_rib_updates`] of one RIB.
    async fn flush_deferred_rib_updates_in(
        &mut self,
        vrf: Option<&str>,
        admission: OperatorReadAdmission,
    ) -> Result<(), ()> {
        loop {
            let (tx, deferred) = self.rib_in_mut(vrf).ok_or(())?;
            if deferred.queue.is_empty() {
                return Ok(());
            }
            // Only the sender moves into the wait, so the wait's own drain
            // arm stays idle and the queue stays with the actor.
            let mut port = deferred
                .sender
                .take()
                .unwrap_or_else(|| tokio_util::sync::PollSender::new(tx.clone()));
            let (port, reserved) = self
                .await_with_readiness(
                    async move {
                        let reserved = std::future::poll_fn(|cx| port.poll_reserve(cx))
                            .await
                            .is_ok();
                        (port, reserved)
                    },
                    admission,
                )
                .await;
            let (_, deferred) = self.rib_in_mut(vrf).ok_or(())?;
            if !deferred.send_reserved(port, reserved) {
                return Err(());
            }
        }
    }

    /// Whether an update that must come before a session of `peer` waits for
    /// room in the mailbox of the neighbor's RIB.
    fn deferred_cleanup_of(&self, peer: &PeerKey) -> bool {
        self.rib_in(peer.vrf.as_deref())
            .is_some_and(|(_, deferred)| deferred.reaps(&self.peer_metric_label(peer)))
    }

    /// Start no session at `peer` while a deferred deletion under its metric
    /// label has not reached the RIB: handling that deletion reaps the label,
    /// and with it the new session's series. This waits for mailbox room.
    /// Its callers are static adds (operator and reconcile adds run as owned
    /// mutations under the settlement watchdog) and the replacement of a
    /// session whose peer is still in the table, except a crashed one's,
    /// which a notification handler serves. An interface-only bind never
    /// reaches this wait: it retries or refuses first (`bind_would_wait`).
    /// Inbound accepts refuse instead
    /// (`refuse_inbound_behind_deferred_cleanup`).
    pub(super) async fn admit_deferred_rib_updates_for(&mut self, peer: &PeerKey) {
        if self.deferred_cleanup_of(peer) {
            let admission = OperatorReadAdmission::Fenced {
                reason: "a new session waits for a deleted neighbor's RIB cleanup",
            };
            let _ = self
                .flush_deferred_rib_updates_in(peer.vrf.as_deref(), admission)
                .await;
        }
    }

    /// Refuse an inbound connection rather than wait for mailbox room while a
    /// deleted neighbor's RIB cleanup is deferred: under `peer`'s label, or,
    /// for a connection that would admit a new dynamic neighbor
    /// (`new_identity`), under any label, so no new identity joins the queue
    /// until it drains. The neighbor reconnects on its own timer.
    pub(super) fn refuse_inbound_behind_deferred_cleanup(
        &self,
        peer: &PeerKey,
        new_identity: bool,
    ) -> bool {
        let refused = if new_identity {
            !self.deferred_rib.queue.is_empty()
        } else {
            self.deferred_cleanup_of(peer)
        };
        if refused {
            self.metrics.record_inbound_connection_drop(
                rustbgpd_telemetry::reason_labels::InboundConnectionDropReason::RibCleanupPending,
            );
            debug!(peer = %peer, deferred = self.deferred_rib.queue.len(), "dropping inbound connection while a deleted neighbor's RIB cleanup waits for mailbox room");
        }
        refused
    }

    async fn receive_readiness_query(
        readiness_rx: &mut Option<mpsc::Receiver<PeerManagerReadinessQuery>>,
    ) -> Option<PeerManagerReadinessQuery> {
        match readiness_rx {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        }
    }

    async fn receive_internal_command(
        internal_rx: &mut Option<mpsc::Receiver<InternalCommand>>,
    ) -> Option<InternalCommand> {
        let command = match internal_rx.as_mut() {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        };
        if command.is_none() {
            *internal_rx = None;
            debug!("peer manager internal command channel closed");
        }
        command
    }

    /// The daemon always has an accepted snapshot, whose limits were resolved
    /// when it was accepted; only a manager built without one (tests) builds
    /// them from the live config here.
    fn candidate_source_limits(&self) -> crate::config::CandidateSourceLimits {
        self.accepted_rx.as_ref().map_or_else(
            || self.current_config.candidate_source_limits(),
            |source| source.borrow().candidate_source_limits(),
        )
    }

    /// Load a diff or plan candidate on the blocking pool; the request
    /// resumes in [`Self::finish_candidate_load`]. Beyond
    /// [`MAX_CANDIDATE_LOADS`] in flight the request is refused. Unless
    /// the caller is an operator, the candidate's external sources are
    /// confined to the current config's policy directories.
    fn spawn_candidate_load(
        &mut self,
        candidate_toml: String,
        capture_external_inputs: bool,
        operator_sources: bool,
        pending: PendingCandidate,
    ) {
        // Operators are not counted against the cap: their applies plan
        // through here, and observer diffs must not be able to refuse them.
        if !operator_sources && self.candidate_loads.len() >= MAX_CANDIDATE_LOADS {
            let busy =
                format!("{MAX_CANDIDATE_LOADS} config candidates are already loading; retry");
            match pending {
                PendingCandidate::Diff { reply } => {
                    let _ = reply.send(Err(RuntimeConfigDiffError::Unavailable(busy)));
                }
                PendingCandidate::Plan { reply, .. } => {
                    let _ = reply.send(Err(RuntimeConfigTransactionPlanError::Unavailable(busy)));
                }
            }
            return;
        }
        let limits = (!operator_sources).then(|| self.candidate_source_limits());
        self.candidate_loads.spawn_blocking(move || {
            Some(LoadedCandidate {
                candidate: reconcile::load_runtime_candidate(
                    &candidate_toml,
                    capture_external_inputs,
                    limits.as_ref(),
                ),
                pending,
            })
        });
    }

    async fn finish_candidate_load(&mut self, loaded: LoadedCandidate) {
        let LoadedCandidate {
            mut candidate,
            pending,
        } = loaded;
        match pending {
            PendingCandidate::Diff { reply } => {
                if !reply.is_closed() {
                    let work = candidate.map(|config| self.prepare_runtime_diff(config));
                    self.candidate_loads.spawn_blocking(move || {
                        if !reply.is_closed() {
                            let result = work.map_err(Into::into).and_then(|render| render());
                            let _ = reply.send(result);
                        }
                        None
                    });
                    return;
                }
            }
            PendingCandidate::Plan {
                expected_runtime_snapshot_token,
                mut reply,
            } => {
                if !reply.is_closed() {
                    let planning = self.plan_loaded_config_transaction(
                        &mut candidate,
                        expected_runtime_snapshot_token.as_deref(),
                    );
                    tokio::pin!(planning);
                    let result = tokio::select! {
                        biased;
                        () = reply.closed() => None,
                        result = &mut planning => Some(result),
                    };
                    if let Some(result) = result {
                        let _ = reply.send(result);
                    }
                }
            }
        }
        // A loaded candidate can carry large compiled policy; free it on the
        // blocking pool rather than on this actor.
        drop(tokio::task::spawn_blocking(move || drop(candidate)));
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "configured peer construction keeps all explicit lifecycle dependencies and \
                  every actor field's initial state visible"
    )]
    pub fn new_with_config(
        rx: mpsc::Receiver<PeerManagerCommand>,
        internal_rx: mpsc::Receiver<InternalCommand>,
        local_asn: u32,
        router_id: Ipv4Addr,
        cluster_id: Option<Ipv4Addr>,
        local_gr_restart_until: Option<Instant>,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        current_config: Config,
    ) -> Self {
        let bmp_status = rustbgpd_bmp::BmpCollectorStatusHandle::new(metrics.clone());
        let (session_notify_tx, session_notify_rx) = session_notification_channel(metrics.clone());
        let (session_lifecycle_tx, session_lifecycle_rx) = mpsc::channel(4096);
        let (session_notification_event_tx, session_notification_event_rx) = mpsc::channel(4096);
        let (session_events_tx, _) = broadcast::channel(4096);
        let (policy_events_tx, _) = broadcast::channel(4096);
        // ADR-0110 freshness: constructing the manager is the initial
        // policy apply — stamp the generation and every bound dataset.
        metrics.record_policy_generation_loaded();
        for handle in current_config.policy.dataset_bindings.handles() {
            metrics.record_policy_dataset_loaded(handle.name());
        }
        metrics.set_dynamic_neighbor_capacity(
            0,
            Config::effective_dynamic_neighbor_limit(&current_config),
        );
        // The startup configuration is the planned restart's roster; the
        // daemon has already refused to start on an unresolvable one.
        let planned_restart_interfaces = if local_gr_restart_until.is_some() {
            current_config
                .interface_only_resolved_for_comparison()
                .map(|neighbors| {
                    crate::planned_restart_neighbors(&neighbors)
                        .filter_map(|transport| transport.peer_interface.clone())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        Self {
            fib_reconciler_running: !current_config.global_fib_tables().is_empty(),
            evpn_actors: crate::config::EvpnActors::of(&current_config),
            peer_log_levels: rustbgpd_telemetry::PeerLevelHandle::installed(),
            peers: PeerTable::new(&current_config),
            configured_owners: configured_owners::ConfiguredOwners::new(&current_config),
            deferred_rib: DeferredRibUpdates::default(),
            vrf_ribs: VrfRibs::default(),
            vrf_opener: None,
            dampening_control_failed: false,
            max_prefix_latches: HashMap::new(),
            limit_rollback: BTreeMap::new(),
            limit_trial: None,
            session_crashes: HashMap::new(),
            bmp_excluded: BTreeSet::new(),
            next_max_prefix_restart_deadline: None,
            next_max_prefix_latch_generation: 1,
            retiring_sessions: HashMap::new(),
            session_index: HashMap::new(),
            evpn_recovery_retry_at: None,
            evpn_recovery_retry_cursor: 0,
            rx,
            readiness_rx: None,
            operator_rx: None,
            deferred_operator_queries: VecDeque::new(),
            detached_list_peers: JoinSet::new(),
            candidate_loads: JoinSet::new(),
            outbound_refresher: None,
            operator_read_seam: OperatorReadSeam::Unfenced,
            completed_operator_seam: None,
            internal_rx: Some(internal_rx),
            local_asn,
            router_id,
            cluster_id,
            local_gr_restart_until,
            planned_restart_interfaces,
            planned_restart_peers: HashSet::new(),
            reload_policy_batches: None,
            metrics,
            rib_tx,
            fleet_ingest: rustbgpd_rib::ingest_budget::FleetIngest::disabled(),
            bmp_tx,
            bmp_queries: None,
            bmp_runtime: None,
            bmp_status,
            validation_rx,
            session_notify_tx,
            session_notify_rx,
            session_notification_depth: 0,
            owned_walk: None,
            deferred_session_notifications: VecDeque::new(),
            deferred_session_notification_counts: HashMap::new(),
            deferred_warning_crossings: HashMap::new(),
            #[cfg(test)]
            deferred_notification_scan_visits: 0,
            session_lifecycle_tx,
            session_lifecycle_rx,
            session_notification_event_tx,
            session_notification_event_rx,
            session_events_tx,
            session_event_history: VecDeque::new(),
            session_event_evicted_total: 0,
            policy_events_tx,
            policy_event_history: VecDeque::new(),
            config_snapshot_staged: false,
            staged_operator_admin: std::collections::BTreeMap::new(),
            staged_snapshot_prior: None,
            staged_conditional_prior: None,
            staged_policy_routes_prior: None,
            pending_import_retention: BTreeSet::new(),
            outstanding_import_retention: BTreeSet::new(),
            import_retention_scope: None,
            paired_import_limits: BTreeMap::new(),
            #[cfg(test)]
            rib_room_checks: 0,
            dynamic_ranges: Self::parse_dynamic_ranges(&current_config),
            dynamic_peer_count: 0,
            neighbor_counters: BTreeMap::new(),
            rib_peers: BTreeMap::new(),
            detached_registrations: BTreeMap::new(),
            retained_dynamic: BTreeMap::new(),
            retention: retained_dynamic::RetentionChecks::default(),
            dynamic_neighbor_limit: current_config.effective_dynamic_neighbor_limit(),
            inbound_admission: admission::InboundAdmission::from_config(
                &current_config.inbound_admission,
            ),
            notification_backoff_log: LogThrottle::default(),
            unknown_peer_log: LogThrottle::default(),
            own_host_log: LogThrottle::default(),
            link_local_unmatched_log: LogThrottle::default(),
            dynamic_limit_log: LogThrottle::default(),
            unmatched_fenced_log: LogThrottle::default(),
            connection_log: connection_log::ConnectionLog::default(),
            dead_lettered_pending: HashMap::new(),
            dead_lettered_pending_order: VecDeque::new(),
            next_session_id: 1,
            sessions_before_commit: u64::MAX,
            tcp_ao_generation: rustbgpd_transport::TcpAoRotationGeneration::STARTUP,
            tcp_ao_rotation: rustbgpd_transport::TcpAoRotationStatus::default(),
            tcp_ao_desired_inventory: None,
            originated_prefixes: current_config.networks.clone(),
            #[cfg(target_os = "linux")]
            srv6_plan: None,
            local_forwarding_state: Arc::new(crate::forwarding_state::ForwardingState::new(
                &current_config,
            )),
            // main seeds the RIB from the same config before the actor
            // starts; a resolution failure there exits the daemon.
            conditional_advertisements: current_config
                .conditional_advertisement_set()
                .unwrap_or_default(),
            conditional_reconcile_pending: false,
            conditional_reconcile_retry: None,
            conditional_install_uncertain: false,
            conditional_reconcile_fenced: false,
            diagnostics: watch::Sender::new(Self::diagnostic_settings(&current_config)),
            current_config,
            bfd_coupling: None,
            link_check: link_failover::LinkCheckDelivery::default(),
            unnumbered: None,
            unnumbered_runtime: UnnumberedRuntime::default(),
            snapshot_key: crate::config::RuntimeSnapshotKey::random(),
            accepted_rx: None,
            #[cfg(test)]
            inject_reconfigure_failures: std::collections::BTreeMap::new(),
            #[cfg(all(debug_assertions, not(test)))]
            inject_reconfigure_failures: debug_reconfigure_failures(),
            #[cfg(test)]
            dataset_generations_at_peer_construction: None,
            #[cfg(test)]
            replacement_probe: None,
            #[cfg(test)]
            fail_next_peer_start: false,
            #[cfg(test)]
            drain_at_spawn: None,
            #[cfg(test)]
            inject_hot_update_failures: std::collections::BTreeMap::new(),
            #[cfg(test)]
            inject_hot_update_refusals: BTreeSet::new(),
            #[cfg(test)]
            test_command_hook: None,
            #[cfg(test)]
            test_retirement_hold: None,
        }
    }

    fn allocate_session_id(&mut self) -> u64 {
        let id = self.next_session_id;
        // Session IDs are a stale-notification discriminator, not a durable
        // protocol identifier. Wrapping would require 2^64 session spawns in
        // one process lifetime; skip zero so `SessionIdentity::default()`
        // remains visibly outside the peer-manager allocated range.
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        id
    }

    pub(super) fn refresh_dynamic_neighbor_capacity_metrics(&self) {
        self.metrics
            .set_dynamic_neighbor_capacity(self.dynamic_peer_count, self.dynamic_neighbor_limit);
    }

    pub(super) fn register_session(&mut self, session_id: u64, peer: &PeerKey) {
        self.session_index.insert(session_id, peer.clone());
    }

    /// Forget an ended session, once the transitions it reported are published.
    pub(super) fn unregister_session(&mut self, session_id: u64) {
        self.drain_ready_session_lifecycle_notifications();
        if let Some(key) = self.session_index.remove(&session_id)
            && let Some((_, slot)) = self.peers.recovery_session_mut(&key, session_id)
        {
            *slot = None;
        }
    }

    /// `[rpki] local_revalidation`: RFC 9324 local re-evaluation instead of
    /// inbound Route Refresh on a validation-cache change.
    fn local_revalidation(&self) -> bool {
        self.current_config
            .rpki
            .as_ref()
            .is_some_and(|rpki| rpki.local_revalidation)
    }

    /// The planned restart's deadline while it is open, for a Graceful
    /// Restart neighbor of its roster: a static one from the startup roster
    /// on every rebuild, an interface-only binding by its flag.
    fn gr_restart_until(&self, config: &PeerManagerNeighborConfig) -> Option<Instant> {
        let roster =
            config.gr_restart_eligible || self.planned_restart_peers.contains(&config.key());
        self.local_gr_restart_until
            .filter(|deadline| roster && config.graceful_restart && *deadline > Instant::now())
    }

    /// RFC 4456: the RIB's reflection mode is fixed at startup. Refuse an edit
    /// that would enable a derived RR mode from a non-reflecting start. A
    /// snapshot that already derives the mode (an unmet SIGHUP, reported on
    /// every reload), or a running RR mode (a re-add after a delete), is not
    /// refused: only a candidate that newly enables it.
    pub(super) fn refuse_derived_rr_enable(&self, candidate: &Config) -> Option<String> {
        if self.cluster_id.is_none()
            && self.current_config.cluster_id().is_none()
            && candidate.global.cluster_id.is_none()
            && candidate.cluster_id().is_some()
        {
            return Some(
                "this edit would enable RFC 4456 route reflection; restart rustbgpd to enable \
                 it, or set [global].cluster_id explicitly and restart"
                    .to_string(),
            );
        }
        None
    }

    #[expect(
        clippy::too_many_lines,
        reason = "maps every per-peer config field into TransportConfig in one audited place"
    )]
    fn build_transport_config(&self, config: &PeerManagerNeighborConfig) -> TransportConfig {
        let families = if config.families.is_empty() {
            vec![(Afi::Ipv4, Safi::Unicast)]
        } else {
            config.families.clone()
        };
        let effective_local_asn = config.local_asn.unwrap_or(self.local_asn);
        let mut peer = PeerConfig::new(effective_local_asn, config.remote_asn, self.router_id);
        peer.global_asn = self.local_asn;
        peer.local_asn_mode = config.local_asn_mode.unwrap_or_default();
        peer.remote_asn_external = config.remote_asn_external;
        peer.hold_time = config.hold_time.unwrap_or(DEFAULT_HOLD_TIME);
        peer.min_hold_time = config.min_hold_time;
        // RFC 9687 §6 default: greater of 8 minutes or 2× hold time.
        peer.send_hold_time = config
            .send_hold_time
            .unwrap_or_else(|| rustbgpd_fsm::default_send_hold_time(peer.hold_time));
        peer.connect_retry_secs = (config.session_options.connect_retry_time)
            .unwrap_or(DEFAULT_CONNECT_RETRY_TIME)
            .into();
        peer.families = families;
        peer.required_families.clone_from(&config.required_families);
        peer.graceful_restart = config.graceful_restart;
        peer.gr_restart_time = config.gr_restart_time;
        peer.llgr_stale_time = config.llgr_stale_time;
        peer.add_path_receive = config.add_path_receive;
        peer.add_path_send = config.add_path_send;
        peer.add_path_send_max = config.add_path_send_max;
        peer.paths_limit_receive_max = config.paths_limit_receive_max;
        peer.local_role = config.local_role;
        peer.strict_role = config.strict_role;
        peer.prefix_orf_receive = config.prefix_orf_receive;
        peer.disable_ipv4_unicast = config.disable_ipv4_unicast;
        peer.link_local_next_hop = config.link_local_next_hop;
        let scope_id = config.scope_id.or_else(|| {
            config
                .interface
                .as_ref()
                .and_then(|interface| nix::net::if_::if_nametoindex(interface.as_str()).ok())
        });
        peer.passive = config.session_options.passive == Some(true);
        let port = config.session_options.remote_port.unwrap_or(DIAL_PORT);
        let remote_addr = match (config.address, scope_id) {
            (IpAddr::V6(v6), Some(scope_id)) => {
                SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, scope_id))
            }
            _ => SocketAddr::new(config.address, port),
        };
        let mut transport = TransportConfig::new(peer, remote_addr);
        transport.local_forwarding_state =
            Some(rustbgpd_transport::ForwardingStateSource::Configured(
                self.current_config
                    .kernel_families_of(config.vrf.as_deref()),
            ));
        transport.local_address = config.local_address.or_else(|| {
            self.current_config
                .active_source_in(config.vrf.as_deref(), config.address)
        });
        transport.session_options = config.session_options;
        transport.peer_interface.clone_from(&config.interface);
        transport.vrf.clone_from(&config.vrf);
        transport.vrf_device = self.current_config.vrf_device(config.vrf.as_deref());
        transport.peer_scope_id = scope_id;
        transport.max_prefixes = config.max_prefixes;
        transport.max_prefixes_ipv4 = config.max_prefixes_ipv4;
        transport.max_prefixes_ipv6 = config.max_prefixes_ipv6;
        transport.max_prefixes_received_ipv4 = config.max_prefixes_received_ipv4;
        transport.max_prefixes_received_ipv6 = config.max_prefixes_received_ipv6;
        transport.max_prefixes_family = config.max_prefixes_family;
        transport.max_prefix_action = config.max_prefix_action;
        transport.max_prefix_warning_percent = config.max_prefix_warning_percent;
        transport.peer_group.clone_from(&config.peer_group);
        transport.md5_password.clone_from(&config.md5_password);
        transport.tcp_ao.clone_from(&config.tcp_ao);
        transport.tcp_mss = config.tcp_mss;
        transport.ttl_security_hops = config.ttl_security_hops;
        transport.local_ipv6_nexthop = config.local_ipv6_nexthop;
        transport.gr_stale_routes_time = config.gr_stale_routes_time;
        transport.gr_peer_restart_time_max = config.gr_peer_restart_time_max;
        transport.llgr_stale_time = config.llgr_stale_time;
        transport.gr_restart_until = self.gr_restart_until(config);
        transport.route_reflector_client = config.route_reflector_client;
        transport.orr_vantage = config.orr_vantage;
        transport.route_server_client = config.route_server_client;
        transport.send_non_transitive_extended_communities =
            config.send_non_transitive_extended_communities;
        // RFC 7947 §2.3.2 / ADR-0101: without this line the knob
        // parses, validates, and reloads — and every session still
        // registers single-best (caught by M83; the RIB/CLI unit
        // layers are wired above this seam and never saw it).
        transport.per_client_best = config.per_client_best;
        // ADR-0107: same threading class as per_client_best — without
        // this line the knob parses, validates, and reloads while every
        // session imports unguarded (pinned by the field-threading test).
        transport.next_hop_ownership_strict_peer = config.next_hop_ownership_strict_peer;
        // Slow-peer knobs are resolved values; both transport-construction
        // paths must thread them (ADR-0073 note in config/mod.rs).
        transport.slow_peer_threshold_pct = config.slow_peer_threshold_pct;
        transport.slow_peer_duration = config.slow_peer_duration;
        transport.slow_peer_isolation = config.slow_peer_isolation;
        transport.fast_external_failover = config.fast_external_failover;
        transport.link_state = self.link_state_feed(config.fast_external_failover);
        // RFC 1997: resolved in config (default !route_server_client);
        // pinned by the build_transport_config field-threading test.
        transport.interpret_rfc1997 = config.interpret_rfc1997;
        transport.accept_origin_validation_state = config.accept_origin_validation_state;
        transport.retain_pre_policy = config.retain_pre_policy;
        // RFC 7947 §2.3.2: resolved in config (default
        // route_server_client); same field-threading hazard as the
        // knobs above — without this line control communities are
        // parsed and validated but never enforced.
        transport.rs_control_communities = config.rs_control_communities;
        transport.remove_private_as = config.remove_private_as;
        transport.discard_path_attributes = config.discard_path_attributes.clone();
        transport.cluster_id = self.cluster_id;
        transport.max_as_path_length = self.current_config.global.max_as_path_length;
        transport.diagnostic_updates =
            rustbgpd_transport::config::DiagnosticUpdates::subscribe(&self.diagnostics);
        let diagnostics = self.session_diagnostics(config);
        transport.explain_enabled = diagnostics.explain_enabled;
        transport.explain_cache_size = diagnostics.explain_cache_size;
        // LAN-472: rejected-route retention wiring — same threading
        // hazard as the explain knobs above.
        transport.reject_retention_enabled = diagnostics.reject_retention_enabled;
        transport.reject_retention_capacity = diagnostics.reject_retention_capacity;
        // RFC 9324: `[rpki]` is restart-required, so construction-time reads hold.
        transport.local_revalidation = self.local_revalidation();
        // A staged snapshot can still roll back. Use only published taps.
        let views = self.active_bmp_views();
        transport.bmp_rib_in_pre = views.rib_in_pre;
        transport.bmp_rib_in_post = views.rib_in_post;
        transport.bmp_rib_out = views.rib_out_post;
        transport
    }

    /// Whether `peer_key` is the only neighbor the manager knows right now.
    /// Any configured dynamic range can bring more; configured static
    /// neighbors, live peers and retained dynamic children all count.
    fn sole_neighbor(&self, peer_key: &PeerKey) -> bool {
        let neighbors = &self.current_config.neighbors;
        if !self.current_config.dynamic_neighbors.is_empty()
            || !self.dynamic_ranges.is_empty()
            || neighbors.len() + neighbors.interface_only().len() > 1
            || self.peers.len() > usize::from(self.peers.contains_key(peer_key))
            || self.retained_dynamic.len()
                > usize::from(self.retained_dynamic.contains_key(peer_key))
        {
            return false;
        }
        // A live addition can precede publication of its configuration. Count
        // the session being created even if no entry names it yet.
        neighbors.all().all(|neighbor| {
            peer_key.interface.as_deref() == neighbor.interface.as_deref()
                && peer_key.vrf.as_deref() == neighbor.vrf_name()
                && (neighbor.is_interface_only()
                    || neighbor.address.parse() == Ok(peer_key.address))
        })
    }

    /// The copy of `transport` handed to a new session. The manager's stored
    /// copy keeps the default so reload comparisons never see this one-shot
    /// decision; the next session of the neighbor asks again.
    fn session_transport(
        &self,
        peer_key: &PeerKey,
        mut transport: TransportConfig,
    ) -> TransportConfig {
        transport.sole_neighbor = self.sole_neighbor(peer_key);
        transport
    }

    /// The one neighbor at `address` in the global table. What is known by its
    /// address alone, such as a BFD session, never belongs to a VRF.
    pub(super) fn unique_peer_key_for_address(&self, address: IpAddr) -> Option<PeerKey> {
        let mut matches = self
            .peers
            .keys()
            .filter(|key| key.address == address && key.vrf.is_none());
        let first = matches.next()?.clone();
        matches.next().is_none().then_some(first)
    }

    /// `NOT_FOUND` when a scoped selector names an address whose managed
    /// neighbors all use other interfaces, so a mutation keyed by address
    /// never lands on, and a read never reports, a neighbor the caller did
    /// not select. Checked when the command is served, after any concurrent
    /// reload has settled.
    pub(super) fn stale_neighbor_scope(&self, key: &PeerKey) -> Option<CatalogMutationError> {
        let keys = self.peer_keys_for_address(key.address, key.vrf.as_deref());
        (!keys.is_empty() && !keys.contains(key))
            .then(|| CatalogMutationError::NotFound(format!("neighbor {key} not found")))
    }

    /// The configured BMP collectors' combined choice for a neighbor at an
    /// address another neighbor holds, `None` without collectors. Configured
    /// collectors decide, connected or not, so a collector reconnecting
    /// never changes admission.
    pub(super) fn bmp_identity_conflict(&self) -> Option<crate::config::BmpIdentityConflict> {
        self.current_config.bmp_identity_conflict()
    }

    /// The other managed neighbors at `peer`'s address in its table. Only a link-local
    /// address can be shared, so a numbered peer never searches the table.
    pub(super) fn peers_sharing_address(&self, peer: &PeerKey) -> Vec<PeerKey> {
        if !matches!(peer.address, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
            return Vec::new();
        }
        self.peers
            .keys()
            .filter(|key| key.address == peer.address && key.vrf == peer.vrf && *key != peer)
            .cloned()
            .collect()
    }

    /// Why a neighbor at `peer` cannot share its link-local address with the
    /// neighbors the table holds or `view` configures there: a feature keyed
    /// by the bare address (BFD, TCP MD5, TCP-AO, or, unless every neighbor
    /// there is interface-only, a differing GTSM policy or log level). `None`
    /// when it can, or when no other neighbor is there.
    pub(super) fn shared_address_feature_conflict(
        &self,
        peer: &PeerKey,
        view: &crate::config::Config,
    ) -> Option<String> {
        if !matches!(peer.address, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
            return None;
        }
        let mut keys = self.peers_sharing_address(peer);
        let address = peer.address.to_string();
        for neighbor in &view.neighbors {
            if neighbor.address == address && neighbor.vrf_name() == peer.vrf.as_deref() {
                let key = PeerKey::new(peer.address, neighbor.interface.clone(), neighbor.vrf());
                if key != *peer && !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        if keys.is_empty() {
            return None;
        }
        let records: Vec<_> = keys
            .iter()
            .chain(std::iter::once(peer))
            .filter_map(|key| view.neighbor_record(key))
            .collect();
        if records.len() < 2 {
            return None;
        }
        let records: Vec<&crate::config::Neighbor> =
            records.iter().map(std::borrow::Cow::as_ref).collect();
        view.validate_shared_address_features(&records)
            .err()
            .map(|error| error.to_string())
    }

    /// Refuse a candidate configuration under which the neighbors at one
    /// link-local address, the live endpoints there plus the candidate's
    /// static neighbors, could not share it: a new static neighbor beside a
    /// live one while a BMP collector refuses identity conflicts
    /// (`bmp_identity_conflict`), or a feature keyed by the bare address,
    /// such as a reload enabling BFD on a static neighbor beside a learned
    /// one. Checked before any effect, on every reload and transaction route.
    pub(super) fn validate_live_shared_addresses(
        &self,
        candidate: &crate::config::Config,
    ) -> Result<(), String> {
        let link_local =
            |address: &IpAddr| matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local());
        let mut by_address: BTreeMap<(Option<Arc<str>>, IpAddr), BTreeSet<PeerKey>> =
            BTreeMap::new();
        for key in self.peers.keys().filter(|key| link_local(&key.address)) {
            by_address
                .entry((key.vrf.clone(), key.address))
                .or_default()
                .insert(key.clone());
        }
        for neighbor in &candidate.neighbors {
            if let Ok(address) = neighbor.address.parse::<IpAddr>()
                && link_local(&address)
            {
                let key = PeerKey::new(address, neighbor.interface.clone(), neighbor.vrf());
                by_address
                    .entry((key.vrf.clone(), address))
                    .or_default()
                    .insert(key);
            }
        }
        let refuse =
            candidate.bmp_identity_conflict() == Some(crate::config::BmpIdentityConflict::Refuse);
        // Reloads and transactions delete static neighbors before they add
        // any. An interface-only neighbor ends only after the commit.
        let removed = |key: &PeerKey| {
            self.peers.contains_key(key)
                && self.unnumbered_owner_of(key).is_none()
                && self.current_config.neighbor_record(key).is_some()
                && candidate.neighbor_record(key).is_none()
        };
        for ((vrf, _), keys) in by_address.iter_mut().filter(|(_, keys)| keys.len() > 1) {
            keys.retain(|key| !removed(key));
            if keys.len() < 2 {
                continue;
            }
            // Enabling a refusing collector can expose an already live pair.
            // BMP leaves the neighbors of a VRF out.
            if refuse
                && vrf.is_none()
                && let Some(holder) = keys.iter().find(|key| self.peers.contains_key(key))
                && let Some(new) = keys.iter().find(|key| *key != holder)
            {
                return Err(format!(
                    "bmp_identity_conflict: neighbor {new} uses {}, which {holder} holds, \
                     and BMP collectors cannot tell the two sessions apart",
                    new.address
                ));
            }
            let records: Vec<_> = keys
                .iter()
                .filter_map(|key| candidate.neighbor_record(key))
                .collect();
            if records.len() < 2 {
                continue;
            }
            let records: Vec<&crate::config::Neighbor> =
                records.iter().map(std::borrow::Cow::as_ref).collect();
            candidate
                .validate_shared_address_features(&records)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    /// Of the neighbors `sharing` an address, one that BMP monitors, by
    /// label: a managed peer not itself left out of BMP. Configured
    /// collectors see every such peer, so the two would be
    /// indistinguishable.
    pub(super) fn bmp_identity_holder_of(&self, sharing: &[PeerKey]) -> Option<String> {
        sharing
            .iter()
            .find(|key| !self.left_out_of_bmp(key))
            .map(PeerKey::label)
    }

    pub(super) fn publish_bmp_excluded_metric(&self) {
        self.metrics
            .set_bmp_identity_excluded_neighbors(self.bmp_excluded.len());
    }

    /// Whether BMP says nothing about `peer`: for an identity conflict, or
    /// because it is in a VRF, which the messages do not name.
    pub(super) fn left_out_of_bmp(&self, peer: &PeerKey) -> bool {
        peer.vrf.is_some() || self.bmp_excluded.contains(peer)
    }

    /// The BMP event sender for `peer`'s session, if BMP covers it.
    pub(super) fn session_bmp_tx(&self, peer: &PeerKey) -> Option<mpsc::Sender<BmpEvent>> {
        if self.left_out_of_bmp(peer) {
            None
        } else {
            self.bmp_tx.clone()
        }
    }

    /// The configured members of peer group `name`, each by its own key.
    pub(super) fn peer_group_member_keys(&self, name: &str) -> Vec<PeerKey> {
        self.current_config
            .neighbors
            .iter()
            .filter(|neighbor| neighbor.peer_group.as_deref() == Some(name))
            .filter_map(|neighbor| {
                Some(PeerKey::new(
                    neighbor.address.parse().ok()?,
                    neighbor.interface.clone(),
                    neighbor.vrf(),
                ))
            })
            .collect()
    }

    /// Whether any managed neighbor uses `address`: every neighbor on a
    /// link-local address that several interfaces share counts.
    pub(super) fn has_peer_address(&self, address: IpAddr) -> bool {
        self.peers
            .keys()
            .any(|key| key.address == address && key.vrf.is_none())
    }

    /// The neighbors at `address` in the table of `vrf`.
    pub(super) fn peer_keys_for_address(&self, address: IpAddr, vrf: Option<&str>) -> Vec<PeerKey> {
        self.peers
            .keys()
            .filter(|key| key.address == address && key.vrf.as_deref() == vrf)
            .cloned()
            .collect()
    }

    pub(super) fn peer_key_for_session(&self, session_id: u64) -> Option<PeerKey> {
        self.session_index.get(&session_id).cloned()
    }

    /// Dispatch one accepted command without keeping its handler temporaries in
    /// every run-loop poll (including the independently selected reload path).
    /// This is awaited in place: command ownership and cancellation are unchanged.
    #[expect(
        clippy::too_many_lines,
        reason = "command dispatch preserves one exhaustive match over the public actor protocol"
    )]
    async fn dispatch_command(&mut self, cmd: PeerManagerCommand) -> ControlFlow<()> {
        #[cfg(test)]
        if let Some(hook) = self.test_command_hook.clone() {
            hook(self, &cmd);
        }
        self.operator_read_seam = OperatorReadSeam::Unfenced;
        // Every arm's future is a slot of this one poll frame in an
        // unoptimized build, under whatever the arm that runs goes on to
        // call. The large ones are built on the heap ([`boxed`]).
        match cmd {
            PeerManagerCommand::EnablePeerOwned { peer, reply } => {
                let outcome = boxed(|| self.enable_peer_owned(peer.clone())).await;
                if matches!(
                    outcome,
                    rustbgpd_api::peer_types::OwnedDampeningControlOutcome::Applied
                ) {
                    self.note_operator_admin(peer, true);
                }
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::DisableDampeningCapacity { notice, reply } => {
                let outcome = boxed(|| self.disable_dampening_capacity(notice)).await;
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let outcome = boxed(|| self.configured_owner_publication(operation)).await;
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::Ping { reply } => {
                let _ = reply.send(());
            }
            PeerManagerCommand::ActivePeers { reply } => {
                let _ = reply.send(self.active_peer_count());
            }
            PeerManagerCommand::AddPeer { config, reply } => {
                let peer = config.key();
                let over_member = self.peers.get(&peer).is_some_and(|peer| peer.is_dynamic);
                let result = boxed(|| {
                    let config = self.with_trial_deletion(config);
                    self.add_peer(config)
                })
                .await
                .map_err(|error| {
                    if over_member && !self.peers.contains_key(&peer) {
                        PeerReconfigureError::FullyCompensated(error)
                    } else {
                        PeerReconfigureError::NoEffect(error)
                    }
                });
                let _ = reply.send(result);
            }
            PeerManagerCommand::AddConfiguredPeers { configs, reply } => {
                let result = boxed(|| self.add_configured_peers(configs)).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::DeletePeer { peer, reply } => {
                let result = boxed(|| self.delete_peer_runtime(peer, false)).await;
                if let Ok(prior) = &result {
                    self.note_trial_deletion(prior);
                }
                let _ = reply.send(result);
            }
            PeerManagerCommand::OwnedNeighborMutation { mutation, reply } => {
                // Static delete and both dynamic operations validate
                // before effect; static add reports cleanup explicitly.
                let outcome = match mutation {
                    OwnedNeighborMutation::Add(spec) => {
                        boxed(|| self.owned_runtime_create_peer(spec)).await
                    }
                    OwnedNeighborMutation::Delete(peer) => {
                        let address = peer.address;
                        let scoped = peer.interface.is_some();
                        let vrf = peer.vrf.clone();
                        let level_key = if vrf.is_some() {
                            peer.label()
                        } else {
                            address.to_string()
                        };
                        let limit = self.outbound_prefix_limit_removal(
                            OutboundPrefixLimitOwner::Neighbor(peer.rib_endpoint()),
                        );
                        let label = self.peer_metric_label(&peer);
                        match boxed(|| self.delete_peer_runtime(peer, true)).await {
                            Ok(_) => {
                                // Scoped siblings can share a bare logging key.
                                if let Some(levels) = &self.peer_log_levels
                                    && (!scoped
                                        || !self.current_config.neighbors.iter().any(|n| {
                                            n.vrf_name() == vrf.as_deref()
                                                && n.address.parse() == Ok(address)
                                        }))
                                {
                                    levels.remove(&level_key);
                                }
                                if let Some(limit) = limit {
                                    let _ = self.defer_rib_update(Some(label), limit);
                                }
                                OwnedNeighborMutationOutcome::Success
                            }
                            Err(error) => OwnedNeighborMutationOutcome::RejectedNoEffect(
                                OwnedNeighborMutationError::Peer(error),
                            ),
                        }
                    }
                    OwnedNeighborMutation::DeleteInterfaceOnly(interface) => {
                        let limit = self.outbound_prefix_limit_removal(
                            OutboundPrefixLimitOwner::Interface(interface.clone()),
                        );
                        match self.delete_interface_only_neighbor(&interface) {
                            Ok(()) => {
                                if let Some(limit) = limit {
                                    let label =
                                        rustbgpd_telemetry::interface_peer_label(&interface);
                                    let _ = self.defer_rib_update(Some(label), limit);
                                }
                                OwnedNeighborMutationOutcome::Success
                            }
                            Err(error) => OwnedNeighborMutationOutcome::RejectedNoEffect(
                                OwnedNeighborMutationError::Peer(error),
                            ),
                        }
                    }
                    OwnedNeighborMutation::DynamicAdd {
                        prefix,
                        peer_group,
                        remote_asn,
                        description,
                    } => {
                        match self.add_dynamic_range(prefix, peer_group, remote_asn, description) {
                            Ok(()) => OwnedNeighborMutationOutcome::Success,
                            Err(error) => OwnedNeighborMutationOutcome::RejectedNoEffect(
                                OwnedNeighborMutationError::Dynamic(error),
                            ),
                        }
                    }
                    OwnedNeighborMutation::DynamicDelete { prefix } => {
                        match self.delete_dynamic_range(&prefix) {
                            Ok(_) => OwnedNeighborMutationOutcome::Success,
                            Err(error) => OwnedNeighborMutationOutcome::RejectedNoEffect(
                                OwnedNeighborMutationError::Dynamic(error),
                            ),
                        }
                    }
                };
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::SequentialSetPeerGroup {
                name,
                definition,
                reply,
            } => {
                let policy_routes_prior = self.installed_policy_routes_reachability();
                let event = ConfigEvent::SetPeerGroup {
                    name: name.clone(),
                    definition: (*definition).clone(),
                    ack: None,
                };
                let outcome = if self.peer_group_policy_only_update(&name, &definition) {
                    boxed(|| self.apply_policy_change_owned(event, None)).await
                } else {
                    let affected = self.peer_group_member_keys(&name);
                    // The reload replaced the listener inventory before this
                    // step, so the RPC restart-required guard is skipped.
                    boxed(|| self.apply_peer_group_change_owned_with(event, affected, true)).await
                };
                // Same retirement as the RPC catalog arm: a policy-only group
                // edit can retire policy-route counter series.
                if matches!(&outcome, OwnedCatalogMutationOutcome::Success) {
                    self.reap_retired_policy_routes(&policy_routes_prior);
                }
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::OwnedCatalogMutation { mutation, reply } => {
                if let Some(error) = mutation
                    .neighbor()
                    .and_then(|key| {
                        if self.interface_only_owns(key.interface.as_deref())
                            && (key.address.is_unspecified()
                                || matches!(key.address, IpAddr::V6(address) if address.is_unicast_link_local()))
                        {
                            None
                        } else {
                            self.stale_neighbor_scope(&key)
                        }
                    })
                {
                    let _ = reply.send(OwnedCatalogMutationOutcome::RejectedNoEffect(error));
                    return ControlFlow::Continue(());
                }
                let policy_routes_prior = self.installed_policy_routes_reachability();
                let outcome = match mutation {
                    OwnedCatalogMutation::SetPeerGroup { name, definition } => {
                        let event = ConfigEvent::SetPeerGroup {
                            name: name.clone(),
                            definition: (*definition).clone(),
                            ack: None,
                        };
                        if self.peer_group_policy_only_update(&name, &definition) {
                            boxed(|| self.apply_policy_change_owned(event, None)).await
                        } else {
                            // Static members are reshaped here; interface-only
                            // members rebind on the port reconcile that follows.
                            let affected = self.peer_group_member_keys(&name);
                            boxed(|| self.apply_peer_group_change_owned(event, affected)).await
                        }
                    }
                    OwnedCatalogMutation::SyncRpolPolicies(snapshot) => {
                        boxed(|| self.sync_rpol_policies_owned(snapshot)).await
                    }
                    OwnedCatalogMutation::DeletePeerGroup { name } => {
                        let limit = self.outbound_prefix_limit_removal(
                            OutboundPrefixLimitOwner::Group(name.clone()),
                        );
                        let outcome = boxed(|| {
                            self.apply_peer_group_change_owned(
                                ConfigEvent::DeletePeerGroup { name, ack: None },
                                Vec::new(),
                            )
                        })
                        .await;
                        if matches!(&outcome, OwnedCatalogMutationOutcome::Success)
                            && let Some(limit) = limit
                        {
                            let _ = self.defer_rib_update(None, limit);
                        }
                        outcome
                    }
                    OwnedCatalogMutation::SetNeighborPeerGroup {
                        address,
                        interface,
                        peer_group,
                    } => {
                        let peer = PeerKey::new(address, interface.clone(), None);
                        boxed(|| {
                            self.apply_peer_group_change_owned(
                                ConfigEvent::SetNeighborPeerGroup {
                                    address,
                                    interface,
                                    peer_group,
                                    ack: None,
                                },
                                vec![peer],
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::ClearNeighborPeerGroup { address, interface } => {
                        let peer = PeerKey::new(address, interface.clone(), None);
                        boxed(|| {
                            self.apply_peer_group_change_owned(
                                ConfigEvent::ClearNeighborPeerGroup {
                                    address,
                                    interface,
                                    ack: None,
                                },
                                vec![peer],
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::SetPolicy { name, definition } => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::SetPolicy {
                                    name,
                                    definition: *definition,
                                    ack: None,
                                },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::SetPolicies { definitions } => {
                        boxed(|| self.apply_policy_changes_owned(definitions)).await
                    }
                    OwnedCatalogMutation::DeletePolicy { name } => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::DeletePolicy { name, ack: None },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::SetNeighborSet { name, definition } => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::SetNeighborSet {
                                    name,
                                    definition,
                                    ack: None,
                                },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::DeleteNeighborSet { name } => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::DeleteNeighborSet { name, ack: None },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::SetGlobalImportChain { policy_names } => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::SetGlobalImportChain {
                                    policy_names,
                                    ack: None,
                                },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::SetGlobalExportChain { policy_names } => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::SetGlobalExportChain {
                                    policy_names,
                                    ack: None,
                                },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::ClearGlobalImportChain => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::ClearGlobalImportChain { ack: None },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::ClearGlobalExportChain => {
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::ClearGlobalExportChain { ack: None },
                                None,
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::SetNeighborImportChain {
                        address,
                        interface,
                        policy_names,
                    } => {
                        let peer = PeerKey::new(address, interface.clone(), None);
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::SetNeighborImportChain {
                                    address,
                                    interface,
                                    policy_names,
                                    ack: None,
                                },
                                Some(vec![peer]),
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::SetNeighborExportChain {
                        address,
                        interface,
                        policy_names,
                    } => {
                        let peer = PeerKey::new(address, interface.clone(), None);
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::SetNeighborExportChain {
                                    address,
                                    interface,
                                    policy_names,
                                    ack: None,
                                },
                                Some(vec![peer]),
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::ClearNeighborImportChain { address, interface } => {
                        let peer = PeerKey::new(address, interface.clone(), None);
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::ClearNeighborImportChain {
                                    address,
                                    interface,
                                    ack: None,
                                },
                                Some(vec![peer]),
                            )
                        })
                        .await
                    }
                    OwnedCatalogMutation::ClearNeighborExportChain { address, interface } => {
                        let peer = PeerKey::new(address, interface.clone(), None);
                        boxed(|| {
                            self.apply_policy_change_owned(
                                ConfigEvent::ClearNeighborExportChain {
                                    address,
                                    interface,
                                    ack: None,
                                },
                                Some(vec![peer]),
                            )
                        })
                        .await
                    }
                };
                if matches!(&outcome, OwnedCatalogMutationOutcome::Success) {
                    self.reap_retired_policy_routes(&policy_routes_prior);
                }
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::ReconfigurePeer {
                mut config,
                undo,
                reply,
            } => {
                // The undo of a trial has its own rules for both.
                let peer = config.key();
                if undo
                    && self.undoing_trial().is_none()
                    && let Some(managed) = self.peers.get(&peer)
                {
                    let scope = managed.transport_config.peer_scope_id;
                    config.restore_admin_enabled = Some(managed.enabled);
                    config.scope_id = config.scope_id.or(scope);
                }
                let result = boxed(|| self.reconfigure_peer_runtime(config)).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::ListPeers { reply } => {
                self.answer_normal_operator_query(PeerManagerOperatorQuery::ListPeers { reply })
                    .await;
            }
            PeerManagerCommand::QueryWarmCheckpointCapture { reply } => {
                self.answer_warm_checkpoint_capture(reply).await;
            }
            PeerManagerCommand::SubscribeSessionEvents { reply } => {
                let _ = reply.send(self.session_events_tx.subscribe());
            }
            PeerManagerCommand::SubscribePolicyEvents { reply } => {
                let _ = reply.send(self.policy_events_tx.subscribe());
            }
            PeerManagerCommand::QueryPolicyEventHistory { peer, limit, reply } => {
                self.handle_query_policy_event_history(peer.as_ref(), limit, reply);
            }
            PeerManagerCommand::QuerySessionEventHistory {
                peer,
                event_types,
                limit,
                reply,
            } => {
                self.handle_query_session_event_history(peer.as_ref(), &event_types, limit, reply);
            }
            PeerManagerCommand::DiffRuntimeConfig {
                candidate_toml,
                operator_sources,
                reply,
            } => {
                self.spawn_candidate_load(
                    candidate_toml,
                    false,
                    operator_sources,
                    PendingCandidate::Diff { reply },
                );
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                expected_runtime_snapshot_token,
                verify_external_inputs,
                operator_sources,
                reply,
            } => {
                self.spawn_candidate_load(
                    candidate_toml,
                    verify_external_inputs,
                    operator_sources,
                    PendingCandidate::Plan {
                        expected_runtime_snapshot_token,
                        reply,
                    },
                );
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                self.publish_diagnostics();
                self.local_forwarding_state
                    .publish_fib(&self.current_config.global_fib_tables());
                #[cfg(target_os = "linux")]
                self.publish_srv6_plan();
                self.publish_networks();
                if let Some(prior) = self.staged_policy_routes_prior.take() {
                    self.reap_retired_policy_routes(&prior);
                }
                self.finish_snapshot_stage();
                self.park_vrfs();
                self.sessions_before_commit = self.next_session_id;
                self.reconcile_stale_dynamic_max_prefix_restarts();
                // Members the transaction resets run the old import policy
                // until then. One that ends first must still be claimed.
                let until_reset = self.retention.claim_on_retirement.clone();
                let result = boxed(|| self.commit_import_retention()).await;
                self.retention.claim_on_retirement = until_reset;
                if result.is_ok() {
                    self.metrics.record_policy_generation_loaded();
                }
                if result.is_ok() {
                    self.publish_bmp();
                }
                let _ = reply.send(result.map_err(|failure| failure.code));
            }
            PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                let result = raw_config_document_bounded(&mut self.current_config)
                    .map_err(|error| {
                        format!("failed to serialize runtime config snapshot: {error}")
                    })
                    .map(
                        |toml| rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                            toml,
                            rpol_files: self.current_config.policy.rpol_files.clone(),
                            rpol: self.current_config.policy.rpol.clone(),
                        },
                    );
                let _ = reply.send(result);
            }
            PeerManagerCommand::EffectiveRuntimeConfig { reply } => {
                let _ = reply.send(self.current_config.effective_redacted_toml());
            }
            PeerManagerCommand::RestoreResolvedPolicySnapshot {
                priors,
                dynamic_ranges,
                reply,
            } => {
                // A config transaction rolls back: its publication failed, or
                // a commit-confirmed candidate was aborted, canceled or timed
                // out. Put back the chains it replaced while its snapshot is
                // staged. Reads report each source's current values. The
                // reply names the chains replaced and the sessions reset.
                let result =
                    boxed(|| self.restore_policy_impact_snapshot(priors, dynamic_ranges)).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::ApplyPolicyImpactSnapshot {
                static_targets,
                dynamic_ranges,
                reply,
            } => {
                let result =
                    boxed(|| self.apply_policy_impact_snapshot(static_targets, dynamic_ranges))
                        .await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::ApplyPeerReshapeSnapshot { targets, reply } => {
                let result = self.apply_peer_reshape_snapshot(targets).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::BounceDynamicRangePeers {
                ranges,
                purge_ranges,
                groups,
                reply,
            } => {
                let mut outcome = self
                    .bounce_dynamic_peers_for_ranges(
                        &ranges,
                        &purge_ranges,
                        self.sessions_before_commit,
                    )
                    .await;
                // A member that ended after the commit never got the reset:
                // withdraw what it left behind. Without ranges there is no
                // reset, only the report below.
                if !ranges.is_empty() {
                    self.retention.claim_on_retirement.clear();
                    if let Err(unsettled) = boxed(|| self.settle_snapshot_imports()).await {
                        outcome.not_withdrawn = unsettled;
                    }
                }
                outcome.kept = self.members_left_running(|name| groups.iter().any(|g| g == name));
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::StageFibTables { tables, reply } => {
                let result = self.stage_fib_tables_candidate(&tables);
                let _ = reply.send(result);
            }
            PeerManagerCommand::SetFibTablesSnapshot { tables, reply } => {
                self.set_fib_tables_snapshot(&tables);
                let _ = reply.send(());
            }
            PeerManagerCommand::GetPeerState { peer, reply } => {
                self.answer_normal_operator_query(PeerManagerOperatorQuery::GetPeerState {
                    peer,
                    reply,
                })
                .await;
            }
            PeerManagerCommand::HasPeerAddress { address, reply } => {
                let _ = reply.send(self.has_peer_address(address));
            }
            PeerManagerCommand::EnablePeer { peer, reply } => {
                let result = self.enable_peer(peer.clone()).await;
                if result.is_ok() {
                    self.note_operator_admin(peer, true);
                }
                let _ = reply.send(result);
            }
            PeerManagerCommand::DisablePeer {
                peer,
                reason,
                reply,
            } => {
                let result = boxed(|| self.disable_peer(peer, reason)).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::ResetPeer {
                peer,
                reason,
                reply,
            } => {
                let result = boxed(|| self.reset_peer(peer, reason)).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::ResetEvpnRecoverySession { request, reply } => {
                self.reset_evpn_recovery_session(request, reply);
            }
            PeerManagerCommand::SoftResetIn {
                peer,
                families,
                reply,
            } => {
                let result = self
                    .soft_reset_in_reporting_delivery(peer, families, false)
                    .await
                    .map_err(lifecycle::soft_reset_in_status_error);
                let _ = reply.send(result);
            }
            PeerManagerCommand::RefreshOutbound { peer, reply } => {
                let result = self.refresh_outbound(peer).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::ReplayOutbound { peer, reply } => {
                self.replay_outbound(peer, reply).await;
            }
            PeerManagerCommand::SoftResetImportValidationDependents { delta, reply } => {
                let result = if self.local_revalidation() {
                    self.revalidate_import_validation_dependents(delta).await
                } else {
                    self.soft_reset_import_validation_dependents(delta).await
                };
                let _ = reply.send(result);
            }
            PeerManagerCommand::SetGracefulShutdown {
                peer,
                enabled,
                reply,
            } => {
                let result = self.set_graceful_shutdown(peer, enabled).await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::AcceptInbound {
                stream,
                peer_addr,
                tcp_ao_info,
                tcp_ao_generation,
                vrf,
            } => {
                boxed(|| {
                    self.accept_inbound(stream, peer_addr, tcp_ao_info, tcp_ao_generation, vrf)
                })
                .await;
            }
            PeerManagerCommand::ApplyTcpAoRotation {
                generation,
                operation,
                listener_keys,
                current_listener_keys,
                static_keyrings,
                current_static_keyrings,
                reply,
            } => {
                let result = boxed(|| {
                    self.apply_tcp_ao_rotation(
                        generation,
                        operation,
                        &listener_keys,
                        &current_listener_keys,
                        &static_keyrings,
                        &current_static_keyrings,
                    )
                })
                .await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::PreflightTcpAoRotation {
                generation,
                operation,
                listener_keys,
                current_listener_keys,
                static_keyrings,
                current_static_keyrings,
                reply,
            } => {
                let result = boxed(|| {
                    self.preflight_tcp_ao_rotation(
                        generation,
                        operation,
                        &listener_keys,
                        &current_listener_keys,
                        &static_keyrings,
                        &current_static_keyrings,
                    )
                })
                .await;
                let _ = reply.send(result);
            }
            PeerManagerCommand::MarkTcpAoRotationFailed {
                generation,
                operation,
                error,
                reply,
            } => {
                self.mark_tcp_ao_rotation_failed(generation, operation, &error);
                let _ = reply.send(Ok(()));
            }
            PeerManagerCommand::ReconcilePeers {
                added,
                removed,
                changed,
                reply,
            } => {
                let policy_routes_prior = self.installed_policy_routes_reachability();
                let result = self.reconcile_peers(added, removed, changed).await;
                if result.authority == PeerReconcileAuthority::Known && result.failures.is_empty() {
                    self.reap_retired_policy_routes(&policy_routes_prior);
                }
                let _ = reply.send(result);
            }
            PeerManagerCommand::HotUpdatePeer { config, reply } => {
                let policy_routes_prior = self.installed_policy_routes_reachability();
                let outcome = boxed(|| self.hot_update_peer_owned(config)).await;
                if matches!(&outcome, OwnedHotUpdatePeerOutcome::Success { .. }) {
                    self.reap_retired_policy_routes(&policy_routes_prior);
                }
                let _ = reply.send(outcome);
            }
            PeerManagerCommand::SyncExplainConfig {
                enabled,
                cache_size,
                reject_retention_enabled,
                reject_retention_capacity,
                reply,
            } => {
                // ADR-0073 / LAN-472: make the diagnostic-retention
                // snapshot fresh before any subsequent
                // reconcile/peer-group command on this FIFO channel
                // constructs a session via build_transport_config.
                self.current_config.policy.explain.enabled = enabled;
                self.current_config.policy.explain.cache_size = cache_size;
                self.current_config.policy.reject_retention.enabled = reject_retention_enabled;
                self.current_config.policy.reject_retention.capacity = reject_retention_capacity;
                self.publish_diagnostics();
                let _ = reply.send(());
            }
            PeerManagerCommand::ListPolicies { reply } => {
                let _ = reply.send(named_policies_from_config(&self.current_config));
            }
            PeerManagerCommand::GetValidationPolicyPosture { reply } => {
                let _ = reply.send(self.validation_policy_posture());
            }
            PeerManagerCommand::ExplainImportPolicy {
                peer,
                afi,
                safi,
                prefix,
                path_id,
                reply,
            } => {
                // Resolve the selected neighbor's session, scope included,
                // and forward to its task. A missing/exited task is a
                // genuine no-session result; timeout remains
                // distinct so overload cannot masquerade as
                // absence (LAN-661).
                let result = match self.peers.get(&peer) {
                    _ if self.stale_neighbor_scope(&peer).is_some() => None,
                    Some(managed) => Some(
                        self.await_session_sweep(PeerHandle::explain_import_policy_with(
                            managed.handle().commands_sender(),
                            afi,
                            safi,
                            prefix,
                            path_id,
                            EXPLAIN_QUERY_TIMEOUT,
                        ))
                        .await,
                    ),
                    None => Some(SessionQueryOutcome::SessionGone),
                };
                let _ = reply.send(result);
            }
            PeerManagerCommand::ListRejectedRoutes {
                peer,
                after,
                page_size,
                reply,
            } => {
                // LAN-472: same resolution + bounded-forward
                // shape as ExplainImportPolicy. A missing/exited
                // session maps to NOT_FOUND, while a stalled live
                // task remains an explicit timeout.
                let result = match self.peers.get(&peer) {
                    _ if self.stale_neighbor_scope(&peer).is_some() => None,
                    Some(managed) => Some(
                        self.await_session_sweep(PeerHandle::list_rejected_routes_page_with(
                            managed.handle().commands_sender(),
                            EXPLAIN_QUERY_TIMEOUT,
                            after,
                            page_size,
                        ))
                        .await,
                    ),
                    None => Some(SessionQueryOutcome::SessionGone),
                };
                let _ = reply.send(result);
            }
            PeerManagerCommand::GetPrePolicyReader { peer, reply } => {
                let reader = self
                    .peers
                    .get(&peer)
                    .filter(|_| self.stale_neighbor_scope(&peer).is_none())
                    .map(|managed| managed.handle().pre_policy_reader());
                let _ = reply.send(reader);
            }
            PeerManagerCommand::GetPolicy { name, reply } => {
                let _ = reply.send(named_policy_from_config(&self.current_config, &name));
            }
            PeerManagerCommand::ListNeighborSets { reply } => {
                let _ = reply.send(named_neighbor_sets_from_config(&self.current_config));
            }
            PeerManagerCommand::GetNeighborSet { name, reply } => {
                let _ = reply.send(named_neighbor_set_from_config(&self.current_config, &name));
            }
            PeerManagerCommand::GetGlobalPolicyChains { reply } => {
                let _ = reply.send(global_policy_chains_from_config(&self.current_config));
            }
            PeerManagerCommand::SequentialHonor {
                setting,
                rows,
                reply,
            } => {
                use rustbgpd_api::peer_types::SequentialHonor;
                let prior = self.installed_policy_routes_reachability();
                let result = match setting {
                    SequentialHonor::GracefulShutdown(enabled) => {
                        boxed(|| self.set_honor_graceful_shutdown(enabled, Some(*rows))).await
                    }
                    SequentialHonor::Blackhole(enabled) => {
                        boxed(|| self.set_honor_blackhole(enabled, Some(*rows))).await
                    }
                };
                if result.is_ok() {
                    self.reap_retired_policy_routes(&prior);
                }
                let _ = reply.send(result);
            }
            PeerManagerCommand::SetHonorGracefulShutdown { enabled, reply } => {
                let policy_routes_prior = self.installed_policy_routes_reachability();
                let result = boxed(|| self.set_honor_graceful_shutdown(enabled, None)).await;
                if result.is_ok() {
                    self.reap_retired_policy_routes(&policy_routes_prior);
                }
                let _ = reply.send(result);
            }
            PeerManagerCommand::SetHonorBlackhole { enabled, reply } => {
                let policy_routes_prior = self.installed_policy_routes_reachability();
                let result = boxed(|| self.set_honor_blackhole(enabled, None)).await;
                if result.is_ok() {
                    self.reap_retired_policy_routes(&policy_routes_prior);
                }
                let _ = reply.send(result);
            }
            PeerManagerCommand::GetNeighborPolicyChains { peer, reply } => {
                let _ = reply.send(neighbor_policy_chains_from_config(
                    &self.current_config,
                    &peer,
                ));
            }
            PeerManagerCommand::ListPeerGroups { reply } => {
                let _ = reply.send(named_peer_groups_from_config(&self.current_config));
            }
            PeerManagerCommand::GetPeerGroup { name, reply } => {
                let _ = reply.send(named_peer_group_from_config(&self.current_config, &name));
            }
            PeerManagerCommand::ListDynamicRanges { reply } => {
                let ranges = self
                    .dynamic_ranges
                    .iter()
                    .map(|r| DynamicNeighborInfo {
                        prefix: format!("{}/{}", r.addr, r.prefix_len),
                        peer_group: r.peer_group.clone(),
                        remote_asn: r.remote_asn,
                        description: r.description.clone().unwrap_or_default(),
                    })
                    .collect();
                let _ = reply.send(ranges);
            }
            stop @ (PeerManagerCommand::Shutdown | PeerManagerCommand::ShutdownForRestart) => {
                let for_restart = matches!(stop, PeerManagerCommand::ShutdownForRestart);
                info!("peer manager shutting down {} peers", self.peers.len());
                // Sessions send their final PeerDown while they stop.
                self.deferred_rib.release_reservation();
                for rib in self.vrf_ribs.0.values_mut() {
                    rib.deferred.release_reservation();
                }
                let drained = self.peers.drain();
                let mut shutdowns = JoinSet::new();
                for (addr, managed) in drained {
                    if shutdowns.len() == PEER_SHUTDOWN_CONCURRENCY
                        && let Some(Err(error)) = shutdowns.join_next().await
                    {
                        error!(%error, "peer shutdown worker failed");
                    }
                    shutdowns.spawn(Self::shutdown_managed_peer(addr, managed, for_restart));
                }
                while let Some(result) = shutdowns.join_next().await {
                    if let Err(error) = result {
                        error!(%error, "peer shutdown worker failed");
                    }
                }
                boxed(|| self.shutdown_bmp()).await;
                // Final lifetime-0 Router Advertisements (RFC 4861 §6.2.5).
                self.unnumbered_runtime.clear_gtsm_in_flight();
                if let Some(unnumbered) = self.unnumbered.take() {
                    unnumbered.shutdown().await;
                }
                // Deleted neighbors' cleanup still waiting for mailbox room
                // ends with the daemon: no later session can reuse what it
                // would have released.
                if !self.deferred_rib.queue.is_empty() {
                    info!(
                        updates = self.deferred_rib.queue.len(),
                        "peer manager stopped with deferred RIB updates unsent"
                    );
                }
                return ControlFlow::Break(());
            }
        }
        self.finish_operator_seam();
        ControlFlow::Continue(())
    }

    async fn shutdown_managed_peer(addr: PeerKey, mut managed: ManagedPeer, for_restart: bool) {
        debug!(peer = %addr, "shutting down peer");
        let late_stop = managed.take_late_stop();
        let (primary, _, mut managed) = managed.into_parts();
        if let Some(pending) = managed.pending_inbound.take() {
            let _ = Self::shutdown_handle_bounded_owned(
                addr.address,
                "PeerManager shutdown pending inbound",
                pending.handle,
            )
            .await;
        }
        let deadline_at = tokio::time::Instant::now() + PEER_LIFECYCLE_COMMAND_TIMEOUT;
        let context = "PeerManager shutdown primary";
        let outcome = if for_restart {
            // An operator's own Stop goes first; the session is then down.
            if let Some(late) = late_stop {
                let _ = tokio::time::timeout_at(deadline_at, late).await;
            }
            let outcome = primary.shutdown_for_restart_until(deadline_at).await;
            Self::peer_shutdown_outcome(addr.address, context, outcome)
        } else {
            Self::stop_and_shutdown_handle_until(
                addr.address,
                context,
                primary,
                late_stop,
                None,
                false,
                deadline_at,
            )
            .await
            .0
        };
        if outcome.joined() {
            debug!(peer = %addr, "peer shut down");
        }
    }

    /// The owner loop's reconciles, in dependency order. Retiring an
    /// interface-only endpoint can ask for a conditional-advertisement
    /// reconcile, which then runs in the same step: the loop may otherwise
    /// wait with nothing due to wake it, leaving the retired gate installed.
    async fn run_due_reconciles(&mut self) {
        if self.conditional_reconcile_fenced {
            return;
        }
        if self.unnumbered_reconcile_due() {
            boxed(|| self.reconcile_unnumbered()).await;
        }
        if self.conditional_reconcile_pending && !self.config_snapshot_staged {
            boxed(|| self.reconcile_conditional_advertisements()).await;
        }
    }

    /// Record a committed operator action for rollback and any open stage.
    fn note_operator_admin(&mut self, peer: PeerKey, enabled: bool) {
        self.note_trial_admin(&peer, enabled);
        if self.config_snapshot_staged {
            self.staged_operator_admin.insert(peer, enabled);
        }
    }

    fn finish_snapshot_stage(&mut self) {
        self.config_snapshot_staged = false;
        self.staged_operator_admin.clear();
        self.staged_snapshot_prior = None;
        self.staged_conditional_prior = None;
    }

    async fn stage_transaction_config(
        &mut self,
        staged: Config,
        scope: TransactionConfigScope,
    ) -> Result<TransactionConfigRollbackToken, ConfigTransactionApplyError> {
        use conditional::{ConditionalReplyWait, ConditionalRequestError};
        if scope == TransactionConfigScope::NewNeighborCatalog
            && !self.new_neighbor_addresses_still_free(&staged)
        {
            return Err(ConfigTransactionApplyError::FailedPrecondition(
                "A new neighbor address or peer group is no longer available. Plan again.".into(),
            ));
        }
        self.open_vrfs(&staged)
            .map_err(ConfigTransactionApplyError::Unavailable)?;
        if scope != TransactionConfigScope::FibTablesOnly {
            // A confirmed revert is already owed. Its one-shot timer won't
            // retry a refused install; the settlement owner bounds this wait.
            let wait = if scope == TransactionConfigScope::FullRestore {
                ConditionalReplyWait::UntilAdmitted
            } else {
                ConditionalReplyWait::Owned
            };
            let prior = self.install_conditional_advertisements_for(Some(&staged), wait).await
                .map_err(|error| match error {
                    ConditionalRequestError::NotDispatched(message) =>
                        ConfigTransactionApplyError::Unavailable(message),
                    ConditionalRequestError::Unacknowledged(message) =>
                        ConfigTransactionApplyError::RecoveryRequired {
                            reason: rustbgpd_api::runtime_config_settlement::RuntimeConfigFenceReason::AcknowledgementLost,
                            message,
                        },
                })?;
            if self.staged_conditional_prior.is_none() {
                self.staged_conditional_prior = prior.map(Box::new);
            }
        }
        self.discard_pending_import_retention();
        self.clear_rollback_marks();
        let previous = self.replace_current_config(staged);
        let previous = Arc::clone(
            self.staged_snapshot_prior
                .get_or_insert_with(|| Arc::new(previous)),
        );
        self.claim_retained_dynamic_imports(&previous, retained_dynamic::ImportEdit::Snapshot);
        self.dynamic_ranges = Self::parse_dynamic_ranges(&self.current_config);
        self.retention.admission_dirty = true;
        match scope {
            TransactionConfigScope::Full | TransactionConfigScope::NewNeighborCatalog => {
                self.begin_limit_trial();
            }
            TransactionConfigScope::FullRestore => self.begin_trial_undo(&previous),
            TransactionConfigScope::FibTablesOnly => self.configured_owners.keep_holds(),
        }
        self.config_snapshot_staged = true;
        // A stage whose caller went away is superseded, not finished.
        self.staged_operator_admin.clear();
        Ok(TransactionConfigRollbackToken {
            previous,
            live_restore_failed: false,
            gates_moved: self.staged_conditional_prior.is_some(),
        })
    }

    async fn restore_transaction_config(
        &mut self,
        rollback: TransactionConfigRollbackToken,
    ) -> Result<(), String> {
        let prior = self.staged_conditional_prior.take();
        self.finish_snapshot_stage();
        self.replace_current_config(Arc::unwrap_or_clone(rollback.previous));
        self.park_vrfs();
        // A session rebuilt since the stage took the refused candidate's
        // settings, so publish the old ones again although they are the same.
        self.diagnostics
            .send_replace(Self::diagnostic_settings(&self.current_config));
        self.dynamic_ranges = Self::parse_dynamic_ranges(&self.current_config);
        self.retention.admission_dirty = true;
        self.dynamic_neighbor_limit = self.current_config.effective_dynamic_neighbor_limit();
        self.metrics
            .set_dynamic_neighbor_capacity(self.dynamic_peer_count, self.dynamic_neighbor_limit);
        let mut restored = self.rollback_import_retention().await;
        if !rollback.live_restore_failed
            && restored.is_ok()
            && let Some(prior) = prior
            && let Err(error) = self.restore_conditional_advertisements(*prior).await
        {
            restored = Err(format!("restoring conditional advertisements: {error}"));
        }
        let complete = !rollback.live_restore_failed && restored.is_ok();
        if !complete {
            self.conditional_reconcile_fenced = true;
        }
        self.cancel_trial_undo(complete).await;
        restored
    }

    /// Run the `PeerManager` event loop until shutdown or channel close.
    #[expect(
        clippy::too_many_lines,
        reason = "peer manager run loop centralizes command, notification, and reload orchestration"
    )]
    pub async fn run(mut self) {
        if let Err(error) = boxed(|| self.publish_initial_configured_owners()).await {
            error!(%error, "initial configured-owner publication failed");
            return;
        }
        self.publish_bmp();
        let mut bmp_stats_interval = None;

        // Publish the configured sessions with the startup admin overlay.
        self.republish_bfd_desired();

        loop {
            if self.bmp_tx.is_some() != bmp_stats_interval.is_some() {
                bmp_stats_interval = self.bmp_tx.as_ref().map(|_| {
                    let period = Duration::from_secs(BMP_STATS_INTERVAL_SECS);
                    let mut interval =
                        tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    interval
                });
            }
            if self.dampening_control_failed {
                tracing::error!(
                    "dampening source retirement is unacknowledged; terminating peer manager"
                );
                return;
            }
            // Between run-loop steps no roster batch is open, and in test
            // builds the published import roster is exactly the peer table
            // and live dataset bindings.
            self.peers.settle_abandoned_batches();
            if self.owned_walk.is_some() {
                // No walk is dropped mid-flight; if one ever is, its held
                // notifications are not lost and nothing more is held.
                tracing::error!("policy walk did not end its event service; releasing it");
                self.end_owned_walk();
            }
            #[cfg(test)]
            self.assert_import_roster_projection();
            debug_assert!(
                self.session_notification_depth == 0
                    && self.deferred_session_notifications.is_empty()
                    && self.deferred_session_notification_counts.is_empty()
            );
            let links_handled = self.link_check.handled;
            // Link-local BFD scope moves run after the link checks they
            // follow were dispatched, never ahead of them.
            self.run_due_bfd_scope_refresh().await;
            self.run_due_reconciles().await;
            let bfd_retry_at = self.bfd_retry_deadline();
            let evpn_recovery_retry_at = self.evpn_recovery_retry_at;
            let link_check_retry_at = self.link_check.retry_at;
            let bfd_scope_retry_at = self.bfd_scope_deadline();
            let max_prefix_restart_deadline = self.max_prefix_restart_wake();
            let conditional_retry_at = self
                .conditional_reconcile_retry
                .filter(|_| !self.conditional_reconcile_fenced && !self.config_snapshot_staged)
                .map(|(at, _)| at);
            let unnumbered_retry_at = self.unnumbered_retry_at();
            let connection_report_at = self.connection_log.report_at;
            if self.retention.admission_dirty && !self.config_snapshot_staged {
                if self.limit_trial.is_some() {
                    // An undo needs disabled members' operator state, not
                    // stale routes from a range that no longer admits them.
                    self.release_unadmitted_retained_dynamic();
                } else {
                    self.release_unadmitted_idle_dynamic().await;
                }
            }
            self.reconcile_retained_dynamic_candidates();
            if !self.retention.orphaned.is_empty() {
                self.release_orphaned_retained_handles();
            }
            let retained_dynamic_check_at = self.next_retained_dynamic_check();
            if self.deferred_rib.sender.is_none() && !self.deferred_rib.queue.is_empty() {
                // Only a flush dropped mid-wait leaves its updates without
                // a sender; none is, but nothing queued is ever stranded.
                self.deferred_rib.sender =
                    Some(tokio_util::sync::PollSender::new(self.rib_tx.clone()));
            }
            // A wait in the work above handled a link change: nothing wakes
            // the select for the BFD scope refresh or reconcile it made due.
            // Each repeat needs a new link change, so this cannot spin.
            if self.link_check.handled != links_handled {
                continue;
            }
            tokio::select! {
                query = Self::receive_readiness_query(&mut self.readiness_rx) => {
                    match query {
                        Some(query) => self.handle_readiness_query(query).await,
                        None => self.readiness_rx = None,
                    }
                }
                query = Self::receive_operator_query(&mut self.operator_rx, &mut self.deferred_operator_queries) => {
                    match query {
                        Some(query) => self.handle_operator_query(query, false).await,
                        None => self.operator_rx = None,
                    }
                }
                cmd = self.rx.recv() => {
                    let Some(cmd) = cmd else {
                        debug!("peer manager channel closed");
                        return;
                    };
                    if boxed(|| self.dispatch_command(cmd)).await.is_break() {
                        return;
                    }
                }
                Some(loaded) = self.candidate_loads.join_next(), if !self.candidate_loads.is_empty() => {
                    match loaded {
                        Ok(Some(loaded)) => boxed(|| self.finish_candidate_load(loaded)).await,
                        Ok(None) => {}
                        // A panicking load drops its reply; the caller sees
                        // the dropped-reply error.
                        Err(error) => warn!(%error, "config candidate load task failed"),
                    }
                }
                internal = Self::receive_internal_command(&mut self.internal_rx) => {
                    self.operator_read_seam = OperatorReadSeam::Unfenced;
                    match internal {
                        Some(InternalCommand::PreflightReloadGeneration { candidate, route, reply }) => {
                            let _ = reply.send(self.preflight_reload_generation(&candidate, route));
                        }
                        Some(InternalCommand::ResetVrf { vrf }) => {
                            boxed(|| self.reset_vrf(&vrf)).await;
                        }
                        Some(InternalCommand::ParkVrfs) => self.park_vrfs(),
                        Some(InternalCommand::PendingStops { reply }) => {
                            let mut pending: Vec<_> = self.peers.keys().cloned().collect();
                            pending.retain(|peer| self.peers.late_stop_pending(peer));
                            let _ = reply.send(pending);
                        }
                        Some(InternalCommand::SequentialCatalogDelete { input, reply }) => {
                            let result = boxed(|| self.sequential_catalog_delete(input)).await;
                            let _ = reply.send(result);
                        }
                        Some(InternalCommand::OpenDynamicBfdSockets { candidate, reply }) => {
                            let _ = reply.send(boxed(|| self.open_dynamic_bfd_sockets(&candidate)).await);
                        }
                        Some(InternalCommand::ApplyReloadGeneration { operation_id, candidate, actions, datasets, reply }) => {
                            self.reload_policy_batches = operation_id.map(policy::ReloadPolicyBatches::new);
                            let policy_routes_prior =
                                self.installed_policy_routes_reachability();
                            let outcome =
                                boxed(|| self.apply_reload_generation(*candidate, actions, datasets)).await;
                            if let Some(batches) = self.reload_policy_batches.take()
                                && !matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_))
                            {
                                // A detached ambiguous compensation may still issue another batch.
                                batches.complete();
                            }
                            if matches!(outcome, ReloadGenerationOutcome::Applied(_)) {
                                self.reap_retired_policy_routes(&policy_routes_prior);
                            }
                            let _ = reply.send(outcome);
                        }
                        Some(InternalCommand::ApplyTransactionGeneration { candidate, transaction, reply }) => {
                            let policy_routes_prior = self.installed_policy_routes_reachability();
                            let outcome =
                                boxed(|| self.apply_transaction_generation(*candidate, transaction)).await;
                            if matches!(outcome, ReloadGenerationOutcome::Applied(_)) {
                                self.reap_retired_policy_routes(&policy_routes_prior);
                            }
                            let _ = reply.send(outcome);
                        }
                        Some(InternalCommand::ReplaceConfigSnapshot { config, deletions, ack }) => {
                            // Discard the superseded stage, not the claims of
                            // this publication. A range-only SIGHUP has no
                            // earlier policy command to collect them.
                            self.discard_pending_import_retention();
                            self.clear_rollback_marks();
                            self.finish_snapshot_stage();
                            self.staged_policy_routes_prior = None;
                            self.adopt_sighup_catalog(*config, deletions);
                            self.park_vrfs();
                            self.local_forwarding_state.publish_fib(&self.current_config.global_fib_tables());
                            #[cfg(target_os = "linux")]
                            self.publish_srv6_plan();
                            self.publish_networks();
                        // #338: rebuild the live dynamic-neighbor accept-matcher so
                        // [[dynamic_neighbors]] edits applied via SIGHUP take effect
                        // (previously only `current_config` was swapped). The shared
                        // runtime-config lock guarantees the reloaded config already
                        // reflects any accepted runtime CRUD, so a plain re-parse is
                        // correct — no merge/provenance needed.
                        self.dynamic_ranges = Self::parse_dynamic_ranges(&self.current_config);
                        self.retention.admission_dirty = true;
                        self.reconcile_stale_dynamic_max_prefix_restarts();
                        self.dynamic_neighbor_limit =
                            self.current_config.effective_dynamic_neighbor_limit();
                        self.metrics.set_dynamic_neighbor_capacity(
                            self.dynamic_peer_count,
                            self.dynamic_neighbor_limit,
                        );
                        // ADR-0110 freshness: every successful reload flows
                        // through this snapshot replacement — stamp the
                        // generation even when policy content is unchanged
                        // (the daemon re-accepted the artifacts). A rejected
                        // reload aborts before this command is ever sent.
                        self.metrics.record_policy_generation_loaded();
                            let result = match boxed(|| self.settle_snapshot_imports()).await {
                                Ok(()) => {self.publish_bmp(); Ok(())},
                                Err(failed) => Err(failed.join("; ")),
                            };
                            if let Some(ack) = ack {
                                let _ = ack.send(result);
                            }
                        }
                        Some(InternalCommand::PlanAcceptedTransactionConfig {
                            snapshot,
                            expected_runtime_snapshot_token,
                            read_coordinator,
                            restore,
                            mut reply,
                        }) => {
                            if let Some(coordinator) = read_coordinator {
                                let Some(permit) = coordinator.try_acquire() else {
                                    let _ = reply.send(Err(RuntimeConfigTransactionPlanError::Unavailable(
                                        "runtime config is changing or unavailable; retry the rollback preview".into(),
                                    )));
                                    continue;
                                };
                                // This actor owns current_config until planning returns.
                                // Do not hold mutation admission through RIB waits.
                                drop(permit);
                            }
                            let mut candidate = snapshot.config();
                            // A retained/prior snapshot carries its own
                            // captured external-source manifest; seed the
                            // candidate's identity from it so the ADR-0130
                            // verification compares that capture against the
                            // current accepted authority.
                            candidate.policy.external_sources_digest =
                                crate::config::ExternalSourcesDigest(Some(
                                    snapshot.source_manifest().external_sources_sha256(),
                                ));
                            let result = {
                                let planning = self.plan_preloaded_config_transaction(
                                    &mut candidate,
                                    expected_runtime_snapshot_token.as_deref(),
                                    restore,
                                );
                                tokio::pin!(planning);
                                tokio::select! {
                                    biased;
                                    () = reply.closed() => continue,
                                    result = &mut planning => result,
                                }
                            }
                                .map(|plan| PlannedTransactionConfig {
                                    plan,
                                    candidate: Box::new(candidate),
                                });
                            let _ = reply.send(result);
                        }
                        Some(InternalCommand::PlanTransactionConfig {
                            mut candidate,
                            expected_runtime_snapshot_token,
                            mut reply,
                        }) => {
                            let result = {
                                let planning = self.plan_preloaded_config_transaction(
                                    &mut candidate,
                                    expected_runtime_snapshot_token.as_deref(),
                                    false,
                                );
                                tokio::pin!(planning);
                                tokio::select! {
                                    biased;
                                    () = reply.closed() => continue,
                                    result = &mut planning => result,
                                }
                            }
                                .map(|plan| PlannedTransactionConfig { plan, candidate });
                            let _ = reply.send(result);
                        }
                        Some(InternalCommand::StageTransactionConfig {
                            candidate,
                            scope,
                            reply,
                        }) => {
                            let policy_routes_prior = self.installed_policy_routes_reachability();
                            let validated = match scope {
                                // ADR-0142: discovery may have bound an endpoint since
                                // the plan. Recheck in this owner turn, before the
                                // candidate is installed; once it is staged, binding
                                // waits for the commit or rollback.
                                TransactionConfigScope::Full
                                | TransactionConfigScope::NewNeighborCatalog
                                | TransactionConfigScope::FullRestore => self
                                    .unnumbered_preflight(&candidate)
                                    .and_then(|()| {
                                        self.check_bfd_profiles(&candidate)?;
                                        bfd::dynamic_range_bfd_unchanged(&self.current_config, &candidate)
                                    })
                                    .map(|()| *candidate),
                                TransactionConfigScope::FibTablesOnly => {
                                    let mut staged = self.current_config.clone();
                                    staged.fib_tables.clone_from(&candidate.fib_tables);
                                    staged.config_epoch = candidate.config_epoch;
                                    staged.global.ebgp_requires_policy =
                                        candidate.global.ebgp_requires_policy;
                                    staged
                                        .validate_structure()
                                        .map_err(|error| error.to_string())
                                        .map(|()| staged)
                                }
                            };
                            let result = match validated {
                                Ok(staged) => boxed(|| self.stage_transaction_config(staged, scope)).await,
                                Err(error) => Err(ConfigTransactionApplyError::InvalidArgument(error)),
                            };
                            if result.is_ok() && self.staged_policy_routes_prior.is_none() {
                                self.staged_policy_routes_prior = Some(policy_routes_prior);
                            }
                            if result.is_err() {
                                self.park_vrfs();
                            }
                            if let Err(Ok(rollback)) = reply.send(result) {
                                // No live operation could start without the token.
                                self.staged_policy_routes_prior = None;
                                if let Err(error) = boxed(|| self.restore_transaction_config(rollback)).await {
                                    error!(%error, "failed to unwind an abandoned config stage");
                                }
                                // Undoing a rollback's stage returns to the trial.
                                if matches!(scope, TransactionConfigScope::Full |
                                    TransactionConfigScope::NewNeighborCatalog)
                                {
                                    self.limit_trial = None;
                                }
                            }
                        }
                        Some(InternalCommand::RestoreTransactionConfig {
                            rollback,
                            reply,
                        }) => {
                            self.staged_policy_routes_prior = None;
                            let result = boxed(|| self.restore_transaction_config(rollback)).await;
                            let _ = reply.send(result);
                        }
                        Some(InternalCommand::FinishTransactionLimits { trial, restore, reply }) => {
                            let report = boxed(|| self.finish_limit_trial(trial, restore)).await;
                            let _ = reply.send(report);
                        }
                        None => {}
                    }
                    self.finish_operator_seam();
                }
                sent = self.deferred_rib.send_oldest(), if self.deferred_rib.ready() => {
                    if !sent {
                        debug!("RIB exited: discarding deferred RIB updates");
                    }
                }
                sent = self.vrf_ribs.send_oldest(), if self.vrf_ribs.ready() => {
                    if !sent {
                        debug!("VRF RIB exited: discarding deferred RIB updates");
                    }
                }
                notification = self.session_notify_rx.recv() => {
                    if let Some(notification) = notification {
                        self.drain_ready_session_lifecycle_notifications();
                        boxed(|| self.handle_session_notification(notification)).await;
                    }
                }
                lifecycle = self.session_lifecycle_rx.recv() => {
                    if let Some(notification) = lifecycle {
                        self.handle_session_lifecycle_notification(&notification);
                    }
                }
                event = self.session_notification_event_rx.recv() => {
                    if let Some(event) = event {
                        self.publish_notification_event(event);
                    }
                }
                () = async {
                    if let Some(deadline) = bfd_retry_at {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => self.retry_due_bfd_commands(),
                () = async {
                    if let Some(deadline) = evpn_recovery_retry_at {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => self.retry_evpn_recovery_resets(),
                () = async {
                    if let Some(deadline) = link_check_retry_at {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => self.retry_link_checks(),
                () = async {
                    if let Some(deadline) = bfd_scope_retry_at {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => self.bfd_scope_retry_due(),
                change = Self::receive_bfd_state_change(&mut self.bfd_coupling) => {
                    boxed(|| self.handle_bfd_state_change(change)).await;
                }
                changed = Self::receive_link_change(&mut self.link_check.changes) => {
                    if changed {
                        self.handle_links_changed();
                    }
                }
                event = Self::receive_discovery_event(&mut self.unnumbered) => {
                    if let Some(event) = event {
                        self.handle_discovery_event(event);
                    }
                }
                completion = Self::receive_gtsm_completion(&mut self.unnumbered_runtime) => {
                    self.finish_gtsm_completion(completion);
                }
                () = async {
                    match unnumbered_retry_at {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => self.unnumbered_retry_due(),
                () = async {
                    match retained_dynamic_check_at {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => self.check_due_retained_dynamic(),
                step = bmp::progress(&mut self.bmp_runtime) => self.advance_bmp(step),
                answer = Self::receive_retention_pass(&mut self.retention.pass) => {
                    self.finish_retention_pass(answer);
                }
                () = async {
                    if let Some(interval) = bmp_stats_interval.as_mut() {
                        interval.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    // The BMP sampling waits, each bounded by
                    // PEER_QUERY_TIMEOUT, do not drive deferred admission.
                    self.deferred_rib.send_if_granted();
                    for rib in self.vrf_ribs.0.values_mut() {
                        rib.deferred.send_if_granted();
                    }
                    boxed(|| self.emit_periodic_bmp_stats()).await;
                }
                () = async move {
                    if let Some(deadline) = max_prefix_restart_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    boxed(|| self.handle_due_max_prefix_restarts()).await;
                }
                () = async move {
                    if let Some(deadline) = conditional_retry_at {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => self.conditional_reconcile_pending = true,
                () = async move {
                    if let Some(deadline) = connection_report_at {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => self.connection_log.report_ended(),
            }
        }
    }
}

#[cfg(test)]
mod tests;
