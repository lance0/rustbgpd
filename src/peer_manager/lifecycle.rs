use rustbgpd_rib::PeerId;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::Duration;

use futures::FutureExt as _;
use rustbgpd_api::peer_types::{
    ConfigEvent, DynamicPeerBounceOutcome, DynamicRangeTarget, OutboundRefreshError, PeerKey,
    PeerLifecycleError, PeerManagerNeighborConfig, PeerReconfigureError,
    PresenceAwareNeighborCreate, RestoreDeletedIncidents, RestoreMaxPrefixCountdown,
    SessionLifecycleEventType, SetGshutError,
};
use rustbgpd_rib::{RibCommandError, RibUpdate};
use rustbgpd_transport::handle::{FinalStop, ImportLimits};
use rustbgpd_transport::{LocalForwardingState as _, PeerHandle, SessionIdentity, TcpAoKeyring};
use rustbgpd_transport::{
    MaxPrefixAction, PeerCommand, PeerCommandError, PrefixLimitFamily, RefreshAnswer,
};
use rustbgpd_wire::{Afi, Safi};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::policy_admin::apply_config_event;

mod transaction_limits;
pub(super) use transaction_limits::LimitTrial;

use super::ManagedPeerState;
use super::bfd::BfdHold;
use super::conditional::{
    ConditionalAdvertisementPrior, ConditionalReplyWait, ConditionalRequestError,
};
use super::generation::retain_installed_policy;
use super::{
    ManagedPeer, OperatorReadAdmission, PEER_LIFECYCLE_COMMAND_TIMEOUT, PEER_POLICY_UPDATE_TIMEOUT,
    PeerManager, PeerShutdownOutcome,
};

pub(super) fn import_limits(config: &PeerManagerNeighborConfig) -> ImportLimits {
    ImportLimits {
        max_prefixes: config.max_prefixes,
        max_prefixes_ipv4: config.max_prefixes_ipv4,
        max_prefixes_ipv6: config.max_prefixes_ipv6,
        max_prefixes_received_ipv4: config.max_prefixes_received_ipv4,
        max_prefixes_received_ipv6: config.max_prefixes_received_ipv6,
        max_prefixes_family: config.max_prefixes_family,
        max_prefix_action: config.max_prefix_action,
        max_prefix_warning_percent: config.max_prefix_warning_percent,
    }
}

pub(super) fn copy_import_limits(
    to: &mut PeerManagerNeighborConfig,
    from: &PeerManagerNeighborConfig,
) {
    to.max_prefixes = from.max_prefixes;
    to.max_prefixes_ipv4 = from.max_prefixes_ipv4;
    to.max_prefixes_ipv6 = from.max_prefixes_ipv6;
    to.max_prefixes_received_ipv4 = from.max_prefixes_received_ipv4;
    to.max_prefixes_received_ipv6 = from.max_prefixes_received_ipv6;
    to.max_prefixes_family = from.max_prefixes_family;
    to.max_prefix_action = from.max_prefix_action;
    to.max_prefix_warning_percent = from.max_prefix_warning_percent;
}

pub(super) struct ImportLimitPair {
    change: ImportLimits,
    restore: ImportLimits,
}

impl ImportLimitPair {
    pub(super) fn for_install(
        &self,
        install: rustbgpd_transport::ImportPolicyInstall,
    ) -> ImportLimits {
        match install {
            rustbgpd_transport::ImportPolicyInstall::Change => self.change,
            rustbgpd_transport::ImportPolicyInstall::Restore => self.restore,
        }
    }
}

pub(super) struct LimitRollback {
    session_id: u64,
    limits: ImportLimitPair,
    pub(super) candidate_only: bool,
    pub(super) bfd_failure: bool,
}

struct PrefixRestart {
    peer: PeerKey,
    generation: u64,
    restore_bfd_failure: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnableSource {
    Operator,
    Config,
    Rollback,
}

/// One 2 KB list of stopped and restarted peers for the rejection. Keep each
/// entry (including its recovery command) intact and count the rest.
struct LimitReport<'a> {
    message: &'a mut String,
    start: usize,
    omitted: usize,
}

impl LimitReport<'_> {
    fn entry(&mut self, detail: std::fmt::Arguments<'_>) {
        if self.omitted != 0 {
            self.omitted += 1;
            return;
        }
        let before = self.message.len();
        let _ = write!(self.message, "; {detail}");
        if self.message.len() - self.start > 2048 {
            self.message.truncate(before);
            self.omitted += 1;
        }
    }

    fn stopped(
        &mut self,
        peer: &impl std::fmt::Display,
        latch: &super::MaxPrefixLatch,
        reason: std::fmt::Arguments<'_>,
    ) {
        let timer = if latch.deadline.is_some() {
            "; timed restart still scheduled"
        } else {
            ""
        };
        self.entry(format_args!(
            "{peer} stopped by its prefix limit during this change: {}; remains disabled{reason}{timer}; run 'rbgp neighbor {peer} enable' to retry",
            latch.error
        ));
    }
}

struct TightenedLimit {
    family: Option<(Afi, Safi)>,
    received: bool,
    bound: u32,
    prior: Option<u32>,
}

impl ImportLimitPair {
    fn tightened(&self) -> impl Iterator<Item = TightenedLimit> {
        let new = &self.change;
        let old = &self.restore;
        let v4 = Some((Afi::Ipv4, Safi::Unicast));
        let v6 = Some((Afi::Ipv6, Safi::Unicast));
        [
            (None, false, new.max_prefixes, old.max_prefixes),
            (v4, false, new.max_prefixes_ipv4, old.max_prefixes_ipv4),
            (v6, false, new.max_prefixes_ipv6, old.max_prefixes_ipv6),
            (
                v4,
                true,
                new.max_prefixes_received_ipv4,
                old.max_prefixes_received_ipv4,
            ),
            (
                v6,
                true,
                new.max_prefixes_received_ipv6,
                old.max_prefixes_received_ipv6,
            ),
        ]
        .into_iter()
        .chain(PrefixLimitFamily::ALL.into_iter().map(|family| {
            (
                Some(family.afi_safi()),
                false,
                new.max_prefixes_family.get(family),
                old.max_prefixes_family.get(family),
            )
        }))
        .filter_map(|(family, received, next, prior)| {
            let next = next?;
            let prior = prior.filter(|_| old.max_prefix_action == MaxPrefixAction::Shutdown);
            prior
                .is_none_or(|bound| next < bound)
                .then_some(TightenedLimit {
                    family,
                    received,
                    bound: next,
                    prior,
                })
        })
    }

    fn covers(
        &self,
        family: Option<(Afi, Safi)>,
        received: bool,
        bound: u32,
        count: usize,
    ) -> bool {
        // A breach can already be queued at capture or arrive while earlier
        // peers apply. The old bound cannot match a strictly tighter one.
        self.tightened().any(|limit| {
            (limit.family, limit.received, limit.bound) == (family, received, bound)
                && limit.prior.is_none_or(|max| count <= max as usize)
        })
    }
}

impl LimitRollback {
    pub(super) fn covers(
        &self,
        family: Option<(Afi, Safi)>,
        received: bool,
        bound: u32,
        count: usize,
    ) -> bool {
        self.limits.covers(family, received, bound, count)
    }
}

impl ManagedPeerState {
    pub(super) fn pair_limits(
        &self,
        config: &PeerManagerNeighborConfig,
        target: Option<&rustbgpd_policy::PolicyChain>,
    ) -> Option<ImportLimitPair> {
        if self.import_policy.as_ref() == target && !self.import_install_unknown {
            return None;
        }
        let restore = ImportLimits::from(&self.transport_config);
        let change = import_limits(config);
        (change != restore).then_some(ImportLimitPair { change, restore })
    }

    pub(super) fn adopt_import_limits(&mut self, limits: ImportLimits) {
        self.max_prefixes = limits.max_prefixes;
        limits.apply(&mut self.transport_config);
    }
}

#[derive(Clone, Copy, Debug)]
enum LinkLocalScopeAdmission {
    /// Require the configured interface to resolve now (reload, runtime API).
    Strict,
    /// Allow a missing link-local interface (startup, undo) so the session
    /// defers and follows the interface by name once it appears.
    DeferMissing,
}

pub(super) enum RuntimeCreatePeerFailureEffect {
    NoEffect,
    FullyCompensated,
    /// The BFD actor did not acknowledge the socket family the neighbor
    /// needed; BFD is fenced and its final state is unknown.
    CompensationAmbiguous,
}

pub(super) enum ReconfigurePeerFailureEffect {
    NoEffect,
    FullyCompensated,
    CompensationAmbiguous,
}

pub(super) enum PeerReshapeSnapshotOutcome {
    Success(Vec<PeerManagerNeighborConfig>),
    RejectedNoEffect(PeerLifecycleError),
    FullyCompensated(PeerLifecycleError),
    CompensationAmbiguous(PeerLifecycleError),
}

async fn send_max_prefix_start_before(
    commands: tokio::sync::mpsc::Sender<PeerCommand>,
    deadline: tokio::time::Instant,
) -> Result<(), PeerCommandError> {
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => Err(PeerCommandError::TimedOut {
            operation: "start",
            deadline: PEER_LIFECYCLE_COMMAND_TIMEOUT,
        }),
        result = commands.send(PeerCommand::Start) => {
            result.map_err(|_| PeerCommandError::SessionExited)
        }
    }
}

/// Send one session command within [`PEER_LIFECYCLE_COMMAND_TIMEOUT`] through
/// an owned sender, so a sweep can address many sessions at once.
async fn send_session_command(
    commands: tokio::sync::mpsc::Sender<PeerCommand>,
    command: PeerCommand,
    operation: &'static str,
) -> Result<(), PeerCommandError> {
    match tokio::time::timeout(PEER_LIFECYCLE_COMMAND_TIMEOUT, commands.send(command)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(PeerCommandError::SessionExited),
        Err(_elapsed) => Err(PeerCommandError::TimedOut {
            operation,
            deadline: PEER_LIFECYCLE_COMMAND_TIMEOUT,
        }),
    }
}

/// Peers waiting for a forced outbound refresh, each at most once.
/// A request for a peer whose replay is already running queues another,
/// so a change accepted during a replay is still re-emitted.
#[derive(Default)]
struct OutboundRefreshQueue {
    pending: std::collections::VecDeque<PeerId>,
    waiting: std::collections::HashSet<PeerId>,
}

impl OutboundRefreshQueue {
    fn extend(&mut self, peers: Vec<PeerId>) {
        for peer in peers {
            if self.waiting.insert(peer) {
                self.pending.push_back(peer);
            }
        }
    }

    /// The next peer to refresh. From here on a toggle for it asks for a
    /// replay of its own: the one about to run may read the older state.
    fn pop(&mut self) -> Option<PeerId> {
        let peer = self.pending.pop_front()?;
        self.waiting.remove(&peer);
        Some(peer)
    }
}

fn lock_refresh_queue(
    queue: &std::sync::Mutex<OutboundRefreshQueue>,
) -> std::sync::MutexGuard<'_, OutboundRefreshQueue> {
    queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The peer manager's handle on the outbound refresher, which replays a
/// peer's table after an outbound attribute change its session already
/// accepted: a graceful-shutdown toggle or a hot-applied export knob.
/// Requests merge straight into the refresher's queue, so however many
/// changes arrive while a refresh waits on the RIB, it holds each waiting
/// peer once. Dropping the handle stops the refresher.
pub(super) struct OutboundRefresher {
    queue: std::sync::Arc<std::sync::Mutex<OutboundRefreshQueue>>,
    wake: std::sync::Arc<tokio::sync::Notify>,
    task: JoinHandle<()>,
}

impl OutboundRefresher {
    fn start(rib_tx: tokio::sync::mpsc::Sender<RibUpdate>) -> Self {
        let queue = std::sync::Arc::default();
        let wake = std::sync::Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn(run_outbound_refresher(
            rib_tx,
            std::sync::Arc::clone(&queue),
            std::sync::Arc::clone(&wake),
        ));
        Self { queue, wake, task }
    }

    fn request(&self, peers: Vec<PeerId>) {
        lock_refresh_queue(&self.queue).extend(peers);
        self.wake.notify_one();
    }

    /// Peers waiting for a refresh, not counting requests already sent.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        lock_refresh_queue(&self.queue).pending.len()
    }
}

impl Drop for OutboundRefresher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// Overlap slow writers without starting a whole fleet of paged resends at once.
const OUTBOUND_REFRESH_WINDOW: usize = 8;

/// Wait for acceptance before sending the next request, so the RIB's FIFO
/// carries at most one request ahead of the sessions' route updates. Only
/// the completion waits overlap. Dropping the refresher aborts those waits,
/// not the replays the RIB already accepted.
async fn run_outbound_refresher(
    rib_tx: tokio::sync::mpsc::Sender<RibUpdate>,
    queue: std::sync::Arc<std::sync::Mutex<OutboundRefreshQueue>>,
    wake: std::sync::Arc<tokio::sync::Notify>,
) {
    let mut waits = tokio::task::JoinSet::new();
    let (mut refreshed, mut skipped, mut failed) = (0_usize, 0_usize, 0_usize);
    loop {
        let next = lock_refresh_queue(&queue).pop();
        let Some(peer) = next else {
            if refreshed + skipped + failed > 0 {
                info!(
                    refreshed,
                    skipped, failed, "forced outbound refreshes accepted"
                );
                (refreshed, skipped, failed) = (0, 0, 0);
            }
            wake.notified().await;
            continue;
        };
        let (reply, response) = oneshot::channel();
        let (done, mut completion) = oneshot::channel();
        if rib_tx
            .send(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: Some(done),
            })
            .await
            .is_err()
        {
            return;
        }
        match response.await {
            Ok(Ok(())) => {
                refreshed += 1;
                // A synchronous resend has already released its signal.
                if completion.try_recv() == Err(oneshot::error::TryRecvError::Empty) {
                    let deadline = tokio::time::Instant::now() + super::RIB_REPLY_TIMEOUT;
                    waits.spawn(async move {
                        if tokio::time::timeout_at(deadline, completion).await.is_err() {
                            warn!(%peer, "outbound replay still pending; releasing refresh slot");
                        }
                    });
                    if waits.len() == OUTBOUND_REFRESH_WINDOW {
                        waits.join_next().await;
                    }
                }
            }
            Ok(Err(RibCommandError::NotFound(_))) => skipped += 1,
            Ok(Err(error)) => {
                failed += 1;
                warn!(%peer, %error, "forced outbound refresh failed");
            }
            Err(_) => {
                // The RIB dropped the reply. If it has exited, the next send
                // fails and ends the refresher.
                failed += 1;
                warn!(%peer, "forced outbound refresh reply dropped");
            }
        }
    }
}

/// A peer taken out of the table whose sessions have yet to stop
/// ([`PeerManager::detach_peer_for_delete`]).
pub(super) struct DetachedPeer {
    primary: PeerHandle,
    primary_session_id: u64,
    late_stop: Option<JoinHandle<()>>,
    pending: Option<super::PendingInbound>,
    stop: Option<FinalStop>,
    settlement: DeleteSettlement,
}

/// A detached peer whose producers have joined; only owner bookkeeping remains.
pub(super) struct StoppedPeerDelete {
    settlement: DeleteSettlement,
    pending_session_id: Option<u64>,
    primary_session_id: u64,
    shutdown: PeerShutdownOutcome,
    /// The replacement stop enqueued earlier retention before ending.
    purged: bool,
}

impl DetachedPeer {
    /// The same pending/primary order, charged to one caller-owned deadline.
    pub(super) async fn stop_until(self, deadline_at: tokio::time::Instant) -> StoppedPeerDelete {
        let Self {
            primary,
            primary_session_id,
            late_stop,
            pending,
            stop,
            settlement,
        } = self;
        let address = settlement.peer.address;
        let purge_earlier_retention = settlement.purge_earlier_retention;
        let pending_session_id = pending.as_ref().map(|pending| pending.session_id);
        if let Some(pending) = pending {
            PeerManager::shutdown_handle_until_owned(
                address,
                "delete pending inbound",
                pending.handle,
                deadline_at,
            )
            .await;
        }
        let (shutdown, purged) = PeerManager::stop_and_shutdown_handle_until(
            address,
            "delete primary",
            primary,
            late_stop,
            stop,
            purge_earlier_retention,
            deadline_at,
        )
        .await;
        StoppedPeerDelete {
            settlement,
            pending_session_id,
            primary_session_id,
            shutdown,
            purged,
        }
    }
}

/// A validated delete ([`PeerManager::prepare_delete`]); the peer and its
/// sessions are untouched.
pub(super) struct PreparedDelete {
    peer: PeerKey,
    next_config: Option<crate::config::Config>,
    /// The discard list changes, so the sessions' routes must be purged
    /// first ([`PeerManager::purge_reset_for_delete`]).
    pub(super) purge_reset: bool,
    /// This delete is the first half of a replacement that keeps the peer
    /// and its RIB slot: the stopped actor ends retention an earlier
    /// connection left behind, and its final retained state reaches the
    /// replacement.
    carry_retained: bool,
}

/// What an operator set on a dynamic member that a static neighbor replaces.
/// It is about the neighbor at the address, so the static one takes it over.
struct ReplacedMember {
    disabled: bool,
    drained: bool,
}

impl ReplacedMember {
    /// Apply it to the neighbor about to start as `config`. As on a neighbor
    /// that is up, a disable also ends the countdown that would enable it.
    fn carry_to(&self, config: &mut PeerManagerNeighborConfig) {
        config.restore_graceful_shutdown |= self.drained;
        if self.disabled {
            set_saved_admin(config, false);
        }
    }
}

/// Apply the same incident rules to a saved deletion as to a live neighbor.
fn set_saved_admin(config: &mut PeerManagerNeighborConfig, enabled: bool) {
    config.restore_admin_enabled = Some(enabled);
    if enabled {
        config.restore_deleted_incidents = None;
    } else if let Some(incidents) = &mut config.restore_deleted_incidents
        && let Some(latch) = &mut incidents.max_prefix_latch
    {
        latch.deadline = None;
        latch.restart_owed = false;
    }
}

impl PreparedDelete {
    pub(super) fn peer(&self) -> &PeerKey {
        &self.peer
    }
}

/// The admission result of each purge, and the pending generations of the
/// peers whose primary purge failed, to retire with
/// [`PeerManager::retire_purged_candidates`].
#[must_use]
pub(super) struct PurgeOutcome {
    pub(super) results: Vec<Result<(), PeerLifecycleError>>,
    pub(super) retiring: Vec<PurgedCandidate>,
}

/// A peer whose primary purge was not admitted: its primary stays installed,
/// fenced as retiring until its pending generation has been retired.
pub(super) struct PurgedCandidate {
    peer: PeerKey,
    primary_session_id: u64,
    pending: Option<super::PendingInbound>,
}

/// State a replaced neighbor's last primary leaves for its re-add: the RIB
/// registration publication, that actor's session id, and the retained-route
/// cell shared with the actor. The cell is final once the actor has joined
/// and keeps the original owner session id, which can differ from the
/// replacement's.
pub(super) struct DetachedRegistration {
    pub(super) registration: rustbgpd_transport::handle::RibRegistrationState,
    pub(super) session_id: u64,
    /// A terminal notice may arrive during the join, after removal from `peers`.
    limits: ImportLimits,
    /// The RIB peer the detached actor emitted for. Captured here: the re-add
    /// may have removed the manager's peer entry by the time a fallback ends
    /// the joined final cell.
    pub(super) rib_peer: PeerId,
    pub(super) retained: Option<rustbgpd_transport::handle::RetainedConnectionState>,
}

/// What a delete still does once the peer's sessions have stopped.
struct DeleteSettlement {
    peer: PeerKey,
    next_config: Option<crate::config::Config>,
    removed_config: PeerManagerNeighborConfig,
    reap_metric_series: bool,
    /// The peer is re-added under the same RIB slot: its replacement stop
    /// must end retention an earlier connection left behind.
    purge_earlier_retention: bool,
}

impl PeerManager {
    pub(super) fn publish_peer_admin_enabled_metric(&self, peer: &PeerKey, enabled: bool) {
        self.metrics.set_peer_admin_enabled(
            &self.peer_metric_label(peer),
            peer.interface.as_deref().unwrap_or(""),
            enabled,
        );
    }

    /// Publish `bgp_max_prefix_latched` for an installed peer. A latch change
    /// while the peer is absent (a retiring session during delete or
    /// reconfigure) publishes nothing: the delete-path reap owns that
    /// identity, and a re-added peer is seeded from the latch map.
    pub(super) fn publish_max_prefix_latched_metric(&self, peer: &PeerKey, latched: bool) {
        if self.peers.contains_key(peer) {
            self.metrics.set_max_prefix_latched(
                &self.peer_metric_label(peer),
                peer.interface.as_deref().unwrap_or(""),
                latched,
            );
        }
    }

    /// Publish `bgp_session_crash_latched` from the manager's latch state for
    /// an installed peer. An absent peer publishes nothing; a re-added name is
    /// covered by the seeding path, and the delete reap owns the identity.
    pub(super) fn publish_session_crash_latched_metric(&self, peer: &PeerKey) {
        if self.peers.contains_key(peer) {
            self.metrics.set_session_crash_latched(
                &self.peer_metric_label(peer),
                peer.interface.as_deref().unwrap_or(""),
                self.session_crash_latched(peer),
            );
        }
    }

    /// Publish the `bgp_peer_info` identity join series from the installed
    /// [`ManagedPeer`]. A peer that has gone away is skipped; its series are
    /// dropped by the identity and bare-address reaps on removal.
    pub(super) fn publish_peer_info_metric(&self, peer: &PeerKey) {
        let Some(managed) = self.peers.get(peer) else {
            return;
        };
        self.metrics.set_peer_info(
            &self.peer_metric_label(peer),
            peer.interface.as_deref().unwrap_or(""),
            managed.remote_asn,
            &managed.description,
            managed.peer_group.as_deref().unwrap_or(""),
        );
    }

    pub(super) fn seed_peer_truth_metrics(
        &self,
        peer: &PeerKey,
        enabled: bool,
        limits: &ImportLimits,
    ) {
        let peer_label = self.peer_metric_label(peer);
        let interface = peer.interface.as_deref().unwrap_or("");
        self.metrics
            .set_peer_admin_enabled(&peer_label, interface, enabled);
        self.metrics.set_max_prefix_latched(
            &peer_label,
            interface,
            self.max_prefix_latches.contains_key(peer),
        );
        self.metrics.set_session_crash_latched(
            &peer_label,
            interface,
            self.session_crash_latched(peer),
        );
        // At 0 before the first crash, so `increase()` sees that one too.
        self.metrics
            .seed_session_task_crashes(&peer_label, interface);
        // Same class (an `increase(... > 0)` alert that cannot see the
        // increment that creates a series) for the send-hold and
        // outbound-drop event counters and each configured max-prefix bound:
        // seeded at 0 so every first event pages, not just the second one.
        self.metrics.seed_per_peer_alert_counters(&peer_label);
        self.metrics
            .sync_max_prefix_exceeded_bounds(&peer_label, limits.configured_max_prefix_bounds());
        if self.bmp_tx.is_some() {
            self.metrics.seed_bmp_peer_source_drops(&peer_label);
        }
        self.metrics
            .set_peer_session_established(&peer_label, interface, false);
        self.metrics
            .set_peer_session_state(&peer_label, interface, "idle");
    }

    pub(super) async fn provision_new_peer_session(
        &mut self,
        peer: &PeerKey,
        enabled: bool,
        should_start: bool,
        handle: PeerHandle,
        context: &'static str,
        limits: &ImportLimits,
    ) -> Result<PeerHandle, PeerCommandError> {
        self.seed_peer_truth_metrics(peer, enabled, limits);
        #[cfg(test)]
        let forced_failure = should_start && std::mem::take(&mut self.fail_next_peer_start);
        #[cfg(not(test))]
        let forced_failure = false;
        let started = if !should_start {
            Ok(())
        } else if forced_failure {
            Err(PeerCommandError::SessionExited)
        } else {
            handle.start_timeout(PEER_LIFECYCLE_COMMAND_TIMEOUT).await
        };
        if let Err(error) = started {
            warn!(peer = %peer, %error, %context, "failed to start new peer session");
            let _ = self
                .shutdown_handle_bounded(peer.address, context, handle)
                .await;
            // An interface-only neighbor's identity series belong to the
            // neighbor, not to this endpoint: a failed start keeps them, its
            // down history included, for the retry.
            if !self.interface_only_owns(peer.interface.as_deref()) {
                self.metrics.reap_peer_identity_series(
                    &self.peer_metric_label(peer),
                    peer.interface.as_deref().unwrap_or(""),
                );
            }
            return Err(error);
        }
        Ok(handle)
    }

    pub(super) async fn sync_owned_session_metrics(&self, peer: &PeerKey) {
        let Some(managed) = self.peers.get(peer) else {
            return;
        };
        if let Err(error) = managed
            .handle()
            .activate_max_prefix_metrics_timeout(0, PEER_LIFECYCLE_COMMAND_TIMEOUT)
            .await
        {
            warn!(
                peer = %peer,
                %error,
                "failed to synchronize newly owned session metrics"
            );
        }
    }

    pub(super) fn allocate_max_prefix_latch_generation(&mut self) -> u64 {
        let generation = self.next_max_prefix_latch_generation;
        self.next_max_prefix_latch_generation =
            self.next_max_prefix_latch_generation.wrapping_add(1);
        generation
    }

    pub(super) fn recompute_next_max_prefix_restart_deadline(&mut self) {
        self.next_max_prefix_restart_deadline = self
            .max_prefix_latches
            .values()
            .filter_map(|latch| latch.deadline)
            .min();
    }

    /// A dynamic neighbor's due restart is checked against `current_config`,
    /// which a rollback may replace while a transaction is staged. It waits
    /// for the commit or restore. Without its range it waits until the
    /// transaction can no longer be undone.
    fn max_prefix_restart_waits(&self, peer: &PeerKey) -> bool {
        (self.peers.get(peer)).is_some_and(|managed| {
            managed.is_dynamic
                && (self.config_snapshot_staged
                    || self.limit_trial.is_some()
                        && !self.dynamic_peer_still_allowed_by_current_ranges(managed))
        })
    }

    /// When the run loop next handles due restarts, without the waiting ones.
    pub(super) fn max_prefix_restart_wake(&self) -> Option<tokio::time::Instant> {
        if !self.config_snapshot_staged && self.limit_trial.is_none() {
            return self.next_max_prefix_restart_deadline;
        }
        self.max_prefix_latches
            .iter()
            .filter(|(peer, _)| !self.max_prefix_restart_waits(peer))
            .filter_map(|(_, latch)| latch.deadline)
            .min()
    }

    pub(super) fn install_max_prefix_latch(
        &mut self,
        peer: PeerKey,
        source_session_id: u64,
        error: String,
        restart_seconds: Option<u32>,
    ) -> bool {
        // The first terminal incident owns the hold-down. Duplicate terminal
        // notices from collision/retirement paths must not extend it.
        if self.max_prefix_latches.contains_key(&peer) {
            return false;
        }
        let generation = self.allocate_max_prefix_latch_generation();
        let deadline = restart_seconds.map(|seconds| {
            tokio::time::Instant::now() + std::time::Duration::from_secs(seconds.into())
        });
        // A crash latch or a dampening block needs an explicit enable, so no
        // timed restart can end this stop.
        let restart_owed =
            !self.trial_disabled(&peer) && self.explicit_enable_hold(&peer).is_none();
        self.publish_max_prefix_latched_metric(&peer, true);
        self.max_prefix_latches.insert(
            peer,
            super::MaxPrefixLatch {
                error,
                generation,
                source_session_id,
                deadline,
                restart_owed,
            },
        );
        if deadline.is_some_and(|candidate| {
            self.next_max_prefix_restart_deadline
                .is_none_or(|current| candidate < current)
        }) {
            self.next_max_prefix_restart_deadline = deadline;
        }
        true
    }

    /// `peer`'s stop used its automatic restart, or lost it to an operator
    /// disable or another hold: no rollback arms it again.
    pub(super) fn forfeit_max_prefix_restart(&mut self, peer: &PeerKey) {
        if let Some(latch) = self.max_prefix_latches.get_mut(peer) {
            latch.restart_owed = false;
        }
    }

    pub(super) fn invalidate_max_prefix_restart(&mut self, peer: &PeerKey) {
        if self.invalidate_max_prefix_restart_without_recompute(peer) {
            self.recompute_next_max_prefix_restart_deadline();
        }
    }

    /// Cancel `peer`'s countdown and move its latch to a fresh generation,
    /// armed or not, so a countdown a replacement carried away for a later
    /// restore is never put back over an intervening change. Returns whether
    /// an armed deadline was taken.
    fn invalidate_max_prefix_restart_without_recompute(&mut self, peer: &PeerKey) -> bool {
        let generation = self.allocate_max_prefix_latch_generation();
        self.max_prefix_latches.get_mut(peer).is_some_and(|latch| {
            latch.generation = generation;
            latch.deadline.take().is_some()
        })
    }

    /// Settle a successful replacement's countdown, recording on the replaced
    /// peer's prior (`previous`) what replaying it needs to undo the change.
    /// A replayed rollback prior (`replay`) only puts back the countdown state
    /// it `carried`, and only while the latch still has the generation the
    /// replacement it undoes left: an enable, a disable or a new incident in
    /// between wins. A forward replacement cancels the old incident's
    /// countdown, which the replacement must not inherit. So does a prior that
    /// carried none and restores the peer to disabled: the countdown is from
    /// an incident since then and would start the peer again. `replay` is the
    /// admin state a replay restored. A countdown it leaves running is from an
    /// incident during the change, so it follows the restored interval.
    fn replace_max_prefix_restart(
        &mut self,
        peer: &PeerKey,
        previous: &mut PeerManagerNeighborConfig,
        replay: Option<bool>,
        carried: Option<Box<RestoreMaxPrefixCountdown>>,
    ) {
        if replay == Some(true) || carried.is_some() {
            if let Some(carried) = carried
                && let Some(latch) = self
                    .max_prefix_latches
                    .get_mut(peer)
                    .filter(|latch| latch.generation == carried.replaced_generation)
            {
                previous.restore_max_prefix_countdown = Some(Box::new(RestoreMaxPrefixCountdown {
                    generation: latch.generation,
                    deadline: latch.deadline,
                    replaced_generation: carried.generation,
                }));
                latch.generation = carried.generation;
                latch.deadline = carried.deadline;
                self.recompute_next_max_prefix_restart_deadline();
                return;
            }
            let restored =
                (self.peers.get(peer)).and_then(|managed| managed.max_prefix_restart_seconds);
            if restored != previous.max_prefix_restart_seconds {
                self.rearm_max_prefix_restart(peer, restored);
            }
            return;
        }
        let armed = self
            .max_prefix_latches
            .get(peer)
            .and_then(|latch| latch.deadline.map(|deadline| (latch.generation, deadline)));
        // Abort and expiry rebuild from configuration, not a replayed
        // prior. Keep a running timer live even while the restore waits
        // for its save. Still carry it in case that save fails.
        let keep = armed.is_some()
            && replay.is_none()
            && self.undoing_trial().is_some()
            && self.peers.get(peer).is_some_and(|restored| {
                restored.admin_down.is_none()
                    && restored.max_prefix_restart_seconds == previous.max_prefix_restart_seconds
            });
        if !keep {
            self.invalidate_max_prefix_restart(peer);
        }
        previous.restore_max_prefix_countdown = armed.and_then(|(generation, deadline)| {
            Some(Box::new(RestoreMaxPrefixCountdown {
                generation,
                deadline: Some(deadline),
                replaced_generation: self.max_prefix_latches.get(peer)?.generation,
            }))
        });
    }

    /// Reconcile a peer's hold-down with an edited restart duration.
    ///
    /// An armed countdown is rescheduled to `now + new` under a fresh latch
    /// generation, so the superseded deadline can never fire. Removing the
    /// duration cancels the countdown and leaves the peer latched until an
    /// explicit enable. A latch without a countdown — an indefinite shutdown,
    /// or one whose single automatic attempt was already consumed — never
    /// gains a countdown from a config edit.
    pub(super) fn rearm_max_prefix_restart(
        &mut self,
        peer: &PeerKey,
        restart_seconds: Option<u32>,
    ) {
        let generation = self.allocate_max_prefix_latch_generation();
        let rearmed = self
            .max_prefix_latches
            .get_mut(peer)
            .is_some_and(|latch| latch.reschedule(generation, restart_seconds));
        if rearmed {
            // The rescheduled deadline may be later than the cached minimum it
            // replaces, so a full recompute is required (the cheap min-update
            // in `install_max_prefix_latch` would keep a stale earlier wake).
            self.recompute_next_max_prefix_restart_deadline();
        }
    }

    /// Put back `peer`'s latch as captured before a hot update that a
    /// successful restore has just undone. Re-applying the prior duration
    /// alone cannot: a removed duration left no countdown to reschedule, and
    /// a kept one would restart at now + prior instead of the original
    /// deadline. The update and its restore run in one actor operation, so
    /// no restart wake can have consumed the captured countdown in between.
    /// A latch the update cleared (an enable) is not resurrected. A latch of
    /// a peer the restore `disabled` that was not there before keeps no
    /// countdown, which would start that peer again.
    pub(super) fn restore_max_prefix_latch(
        &mut self,
        peer: &PeerKey,
        captured: Option<super::MaxPrefixLatch>,
        disabled: bool,
    ) {
        if let Some(captured) = captured {
            if let Some(latch) = self.max_prefix_latches.get_mut(peer) {
                *latch = captured;
                self.recompute_next_max_prefix_restart_deadline();
            }
        } else if disabled {
            self.invalidate_max_prefix_restart(peer);
        }
    }

    pub(super) fn remove_max_prefix_latch(
        &mut self,
        peer: &PeerKey,
    ) -> Option<super::MaxPrefixLatch> {
        let removed = self.max_prefix_latches.remove(peer)?;
        self.publish_max_prefix_latched_metric(peer, false);
        self.recompute_next_max_prefix_restart_deadline();
        Some(removed)
    }

    /// Forget the prefix-limit and crash holds of peers that neither run nor
    /// are in the accepted file. A failed replacement leaves its hold, so that
    /// the corrected file does not restart the peer. The running config lacks
    /// that neighbor too, so only the file tells whether it was removed.
    pub(super) fn end_holds_without_neighbor(&mut self) {
        // An unlatched crash record outlives a dynamic peer on purpose.
        let mut ended: Vec<PeerKey> = (self.max_prefix_latches.keys())
            .chain(self.session_crashes.keys())
            .filter(|peer| !self.peers.contains_key(peer))
            .filter(|peer| self.explicit_enable_hold(peer).is_some())
            .cloned()
            .collect();
        let Some(accepted) = self.accepted_rx.as_ref().filter(|_| !ended.is_empty()) else {
            return;
        };
        let accepted = accepted.borrow().clone();
        ended.retain(|peer| {
            !accepted.config_ref().neighbors.iter().any(|neighbor| {
                neighbor.address.parse() == Ok(peer.address)
                    && neighbor.interface == peer.interface
                    && neighbor.vrf_name() == peer.vrf.as_deref()
            })
        });
        for peer in ended {
            self.remove_max_prefix_latch(&peer);
            self.clear_session_crashes(&peer);
        }
    }

    /// Re-install a deleted peer's captured incident records before admission
    /// checks `explicit_enable_hold`; returns `(latch, crashes)` installed so a
    /// failed re-add undoes only its own inserts.
    fn install_deleted_incidents(
        &mut self,
        peer: &PeerKey,
        incidents: Option<Box<RestoreDeletedIncidents>>,
    ) -> (bool, bool) {
        let Some(incidents) = incidents.filter(|_| !self.peers.contains_key(peer)) else {
            return (false, false);
        };
        let mut installed = (false, false);
        if let Some(latch) = incidents.max_prefix_latch
            && !self.max_prefix_latches.contains_key(peer)
        {
            self.max_prefix_latches.insert(peer.clone(), latch);
            self.recompute_next_max_prefix_restart_deadline();
            installed.0 = true;
        }
        if let Some(crashes) = incidents.session_crashes
            && !self.session_crashes.contains_key(peer)
        {
            self.restore_session_crashes(
                peer,
                super::notifications::SessionCrashes::from_restore(crashes),
            );
            installed.1 = true;
        }
        installed
    }

    pub(super) fn dynamic_restart_policy_still_current(&self, managed: &ManagedPeerState) -> bool {
        if !managed.is_dynamic {
            return true;
        }
        let Some(accepted) = managed.accepted_dynamic_range.as_ref() else {
            return false;
        };
        self.current_config
            .peer_groups
            .get(&accepted.peer_group)
            .and_then(|group| group.max_prefix_restart_seconds)
            .map(std::num::NonZeroU32::get)
            == managed.max_prefix_restart_seconds
    }

    pub(super) fn sync_dynamic_max_prefix_restart_for_group(&mut self, name: &str) {
        let restart_seconds = self
            .current_config
            .peer_groups
            .get(name)
            .and_then(|group| group.max_prefix_restart_seconds)
            .map(std::num::NonZeroU32::get);
        let dynamic_members: Vec<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, managed)| {
                managed.is_dynamic
                    && managed
                        .accepted_dynamic_range
                        .as_ref()
                        .is_some_and(|accepted| accepted.peer_group == name)
                    && managed.max_prefix_restart_seconds != restart_seconds
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in dynamic_members {
            self.rearm_max_prefix_restart(&peer, restart_seconds);
            if let Some(managed) = self.peers.get_mut(&peer) {
                managed.max_prefix_restart_seconds = restart_seconds;
            }
        }
    }

    /// A queued breach can belong to any enabled neighbor, even one outside
    /// the hot cohort. Only a tightened limit needs separate restart proof.
    pub(super) fn enabled_before_change(&self) -> Vec<PeerKey> {
        self.peers
            .iter()
            .filter(|(peer, managed)| {
                managed.enabled && !self.max_prefix_latches.contains_key(*peer)
            })
            .map(|(peer, _)| peer.clone())
            .collect()
    }

    pub(super) fn capture_limit_rollback(&mut self, next: &PeerManagerNeighborConfig) -> PeerKey {
        let peer = next.key();
        let Some(managed) = self.peers.get(&peer) else {
            return peer;
        };
        // Settlement restarts only peers from `enabled_before_change`, so a
        // disabled or latched peer needs no check here.
        if next.max_prefix_action != MaxPrefixAction::Shutdown {
            return peer;
        }
        let watch = LimitRollback {
            session_id: managed.session_id(),
            limits: ImportLimitPair {
                change: import_limits(next),
                restore: ImportLimits::from(&managed.transport_config),
            },
            candidate_only: false,
            bfd_failure: false,
        };
        if watch.limits.tightened().next().is_some() {
            self.limit_rollback.insert(peer.clone(), watch);
        }
        peer
    }

    pub(super) async fn finish_limit_rollback(
        &mut self,
        mut enabled: Vec<PeerKey>,
        refusal: Option<&mut String>,
    ) {
        let Some(message) = refusal else {
            self.limit_rollback.clear();
            return;
        };
        // A session queues its breach before it can acknowledge a restore.
        // One finite round catches the notices not served by a policy walk.
        self.drain_ready_session_lifecycle_notifications();
        if let Ok(notice) = self.session_notify_rx.try_recv() {
            Box::pin(self.handle_session_notification(notice)).await;
        }
        let mut report = LimitReport {
            start: message.len(),
            message,
            omitted: 0,
        };
        let watches = std::mem::take(&mut self.limit_rollback);
        enabled.retain(|peer| self.max_prefix_latches.contains_key(peer));
        enabled.sort_unstable();
        let mut due = Vec::new();
        for peer in enabled {
            // The change can have disabled the peer before its breach was
            // handled, which arms no restart. That disable is undone. Only
            // the undone settings can have armed one without an interval.
            let restart_seconds =
                (self.peers.get(&peer)).and_then(|managed| managed.max_prefix_restart_seconds);
            let latch = self
                .max_prefix_latches
                .get_mut(&peer)
                .expect("only latched peers are kept");
            latch.settle_deadline(false, restart_seconds);
            if let Some(watch) = watches.get(&peer).filter(|watch| watch.candidate_only)
                && latch.source_session_id == watch.session_id
                && self.peers.get(&peer).map(ManagedPeer::session_id) == Some(watch.session_id)
            {
                due.push(PrefixRestart {
                    peer,
                    generation: latch.generation,
                    restore_bfd_failure: watch.bfd_failure,
                });
            } else {
                report.stopped(&peer, latch, format_args!(""));
            }
        }
        self.recompute_next_max_prefix_restart_deadline();
        if !due.is_empty() {
            self.restart_max_prefix_peers(due, tokio::time::Instant::now(), Some(&mut report))
                .await;
        }
        if report.omitted > 0 {
            let _ = write!(report.message, "; and {} more", report.omitted);
        }
    }

    pub(super) async fn handle_due_max_prefix_restarts(&mut self) {
        let now = tokio::time::Instant::now();
        let mut due: Vec<PrefixRestart> = self
            .max_prefix_latches
            .iter()
            .filter(|(peer, latch)| {
                latch.deadline.is_some_and(|deadline| deadline <= now)
                    && !self.max_prefix_restart_waits(peer)
            })
            .map(|(peer, latch)| PrefixRestart {
                peer: peer.clone(),
                generation: latch.generation,
                restore_bfd_failure: false,
            })
            .collect();
        due.sort_by(|left, right| left.peer.cmp(&right.peer));
        self.restart_max_prefix_peers(due, now, None).await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the restart fan-out keeps hold-down expiry, BFD withholding, and per-peer outcome bookkeeping together"
    )]
    async fn restart_max_prefix_peers(
        &mut self,
        due: Vec<PrefixRestart>,
        now: tokio::time::Instant,
        mut rollback: Option<&mut LimitReport<'_>>,
    ) {
        let attempt_deadline = now + PEER_LIFECYCLE_COMMAND_TIMEOUT;
        let mut starts = Vec::with_capacity(due.len());
        for PrefixRestart {
            peer,
            generation,
            restore_bfd_failure,
        } in due
        {
            let latch_matches = self.max_prefix_latches.get(&peer).is_some_and(|latch| {
                latch.generation == generation
                    && (rollback.is_some()
                        || latch.deadline.is_some_and(|deadline| deadline <= now))
            });
            // A session-crash latch holds until explicit enable: the
            // hold-down's one automatic restart must not lift it.
            let peer_matches = !self.session_crash_latched(&peer)
                && self.peers.get(&peer).is_some_and(|managed| {
                    !managed.enabled
                        && managed.pending_inbound.is_none()
                        && (rollback.is_some() || managed.max_prefix_restart_seconds.is_some())
                        && (rollback.is_none()
                            || !managed
                                .transport_config
                                .dampening_admission
                                .as_ref()
                                .is_some_and(
                                    rustbgpd_rib::dampening::DampeningAdmission::is_blocked,
                                ))
                        && (!managed.is_dynamic
                            || self.dynamic_peer_still_allowed_by_current_ranges(managed))
                        && self.dynamic_restart_policy_still_current(managed)
                });
            if !latch_matches || !peer_matches {
                self.forfeit_max_prefix_restart(&peer);
                let _ = self.invalidate_max_prefix_restart_without_recompute(&peer);
                if let Some(report) = rollback.as_deref_mut()
                    && let Some(latch) = self.max_prefix_latches.get(&peer)
                {
                    let reason = if self.session_crash_latched(&peer) {
                        "session crash limit reached"
                    } else {
                        "restart blocked"
                    };
                    report.stopped(&peer, latch, format_args!(": {reason}"));
                }
                continue;
            }

            // The Start, or a later BFD release, must not overtake a stop that
            // still waits for room. The timer looks again; it does not wait.
            if self.peers.late_stop_pending(&peer) {
                if let Some(latch) = self.max_prefix_latches.get_mut(&peer) {
                    if let Some(report) = rollback.as_deref_mut() {
                        let reason = "its session has not taken an earlier stop yet";
                        report.stopped(&peer, latch, format_args!(": {reason}"));
                    } else {
                        latch.deadline = Some(attempt_deadline);
                    }
                }
                continue;
            }

            // Only a timer wake consumes the one scheduled attempt. A failed
            // rollback Start leaves the original deadline in force.
            if rollback.is_none() {
                self.forfeit_max_prefix_restart(&peer);
                let _ = self.invalidate_max_prefix_restart_without_recompute(&peer);
            }
            let address = peer.address;
            // A dynamic member's BFD session ends with its socket. Start
            // returns it to Idle for removal, without dialing the neighbor.
            if restore_bfd_failure
                && !self.peers[&peer].is_dynamic
                && let Some(coupling) = self.bfd_coupling.as_mut()
                && coupling.configured.contains_key(&address)
            {
                coupling.held_down.insert(address, BfdHold::Failure);
            }
            if self.bfd_should_withhold(&peer)
                || (rollback.is_some() && self.bfd_withholding(&peer))
            {
                if let Some(managed) = self.peers.get_mut(&peer) {
                    managed.enabled = true;
                }
                self.publish_peer_admin_enabled_metric(&peer, true);
                let _ = self.max_prefix_latches.remove(&peer);
                self.publish_max_prefix_latched_metric(&peer, false);
                self.set_bfd_peer_disabled(&peer, false);
                self.mark_bfd_withheld(&peer);
                let reason = if let Some(report) = rollback.as_deref_mut() {
                    report.entry(format_args!(
                        "{peer} stopped by rolled-back limit, re-enabled pending BFD"
                    ));
                    info!(peer = %peer.log_name(), "max-prefix rollback; BFD still withholds BGP until BFD Up");
                    format!(
                        "peer {} re-enabled after max-prefix rollback; waiting for BFD",
                        peer.log_name()
                    )
                } else {
                    info!(peer = %peer.log_name(), "max-prefix hold-down expired; strict BFD still withholds BGP until BFD Up");
                    format!(
                        "peer {} max-prefix hold-down expired; waiting for BFD",
                        peer.log_name()
                    )
                };
                self.publish_peer_lifecycle_event(
                    &peer,
                    SessionLifecycleEventType::PeerEnabled,
                    reason,
                );
                continue;
            }
            let commands = self
                .peers
                .get(&peer)
                .expect("validated above")
                .handle()
                .commands_sender();
            starts.push((peer, commands));
        }
        self.recompute_next_max_prefix_restart_deadline();

        let attempts = starts
            .iter()
            .map(|(_, commands)| send_max_prefix_start_before(commands.clone(), attempt_deadline));
        let results = self
            .await_with_readiness(
                futures::future::join_all(attempts),
                OperatorReadAdmission::Fenced {
                    reason: "bounded max-prefix restart fan-out after settlement",
                },
            )
            .await;

        for ((peer, _commands), result) in starts.into_iter().zip(results) {
            match result {
                Ok(()) => {
                    if let Some(managed) = self.peers.get_mut(&peer) {
                        managed.enabled = true;
                    }
                    self.publish_peer_admin_enabled_metric(&peer, true);
                    let _ = self.max_prefix_latches.remove(&peer);
                    self.publish_max_prefix_latched_metric(&peer, false);
                    self.set_bfd_peer_disabled(&peer, false);
                    let reason = if let Some(report) = rollback.as_deref_mut() {
                        let action = if self.peers[&peer].is_dynamic {
                            "re-enabled, waiting for it to reconnect"
                        } else {
                            "restart requested"
                        };
                        report.entry(format_args!(
                            "{peer} stopped by rolled-back limit, {action}"
                        ));
                        info!(peer = %peer.log_name(), action, "max-prefix rollback");
                        format!(
                            "peer {} {action} after max-prefix rollback",
                            peer.log_name()
                        )
                    } else {
                        info!(peer = %peer.log_name(), "peer automatically restarted after max-prefix hold-down");
                        format!(
                            "peer {} automatically restarted after max-prefix hold-down",
                            peer.log_name()
                        )
                    };
                    self.publish_peer_lifecycle_event(
                        &peer,
                        SessionLifecycleEventType::PeerEnabled,
                        reason,
                    );
                }
                Err(error) => {
                    if let Some(latch) = self.max_prefix_latches.get_mut(&peer) {
                        if let Some(report) = rollback.as_deref_mut() {
                            report.stopped(&peer, latch, format_args!(": restart failed: {error}"));
                        }
                        latch.error = format!(
                            "automatic max-prefix restart failed: {error}; peer remains disabled; run 'rbgp neighbor {} enable' to retry",
                            peer.label()
                        );
                    }
                    warn!(peer = %peer.log_name(), %error, "automatic max-prefix restart attempt failed; peer remains latched disabled");
                }
            }
        }
        self.recompute_next_max_prefix_restart_deadline();
    }

    #[cfg(test)]
    pub(super) async fn hold_retirement_for_test(&mut self) {
        if let Some((entered, release)) = self.test_retirement_hold.take() {
            let _ = entered.send(());
            let _ = release.await;
        }
    }

    /// Keep a removed generation terminally owned until its actor cannot emit
    /// again, then consume every lossless notice it published before retiring
    /// the session id. This is the common ownership-transfer fence.
    pub(super) async fn quiesce_retiring_session(
        &mut self,
        peer: &PeerKey,
        session_id: u64,
        handle: PeerHandle,
        context: &'static str,
        collision_dump: bool,
    ) -> PeerShutdownOutcome {
        let deadline_at = tokio::time::Instant::now() + PEER_LIFECYCLE_COMMAND_TIMEOUT;
        self.retiring_sessions.insert(session_id, peer.clone());
        let address = peer.address;
        // Collision promotion can re-enter through another queued notice.
        // Keep both retirement waits out of the enclosing promotion frames.
        let outcome = super::boxed(|| {
            self.await_session_sweep(async move {
                if collision_dump {
                    let _ = handle
                        .collision_dump_timeout(
                            deadline_at.saturating_duration_since(tokio::time::Instant::now()),
                        )
                        .await;
                }
                Self::shutdown_handle_until_owned(address, context, handle, deadline_at).await
            })
        })
        .await;
        Box::pin(self.drain_ready_session_notifications(Some(peer))).await;
        self.retiring_sessions.remove(&session_id);
        self.unregister_session(session_id);
        outcome
    }

    /// Stop `handle` within the bounded shutdown. The session sends its final
    /// `PeerDown` while it stops, so the wait drives deferred RIB admission:
    /// a granted reservation is sent rather than holding the slot that
    /// `PeerDown` needs, and the deferred update keeps its place in line.
    pub(super) async fn shutdown_handle_bounded(
        &mut self,
        address: std::net::IpAddr,
        context: &'static str,
        handle: PeerHandle,
    ) -> PeerShutdownOutcome {
        super::boxed(|| {
            self.await_session_sweep(Self::shutdown_handle_bounded_owned(
                address, context, handle,
            ))
        })
        .await
    }

    pub(super) async fn shutdown_handle_bounded_owned(
        address: std::net::IpAddr,
        context: &'static str,
        handle: PeerHandle,
    ) -> PeerShutdownOutcome {
        Self::shutdown_handle_until_owned(
            address,
            context,
            handle,
            tokio::time::Instant::now() + PEER_LIFECYCLE_COMMAND_TIMEOUT,
        )
        .await
    }

    /// End a detached peer's primary under `deadline_at`. A peer re-added
    /// under the same RIB slot gets one replacement command: its actor ends
    /// earlier retention before starting the stop and reports that enqueue,
    /// so a full command queue cannot silently bypass the purge. A
    /// [`FinalStop`] for a replacement is that command's hard-reset stop,
    /// carrying the same shutdown communication. Other deletes keep the
    /// existing best-effort `Stop` then shutdown. Returns whether the required
    /// purge was enqueued; `true` when this delete required none.
    pub(super) async fn stop_and_shutdown_handle_until(
        address: std::net::IpAddr,
        context: &'static str,
        handle: PeerHandle,
        late_stop: Option<JoinHandle<()>>,
        stop: Option<FinalStop>,
        purge_earlier_retention: bool,
        deadline_at: tokio::time::Instant,
    ) -> (PeerShutdownOutcome, bool) {
        // Several slots can open together. The earlier Stop must enqueue
        // its shutdown reason before teardown ends the task.
        if let Some(late) = late_stop {
            let _ = tokio::time::timeout_at(deadline_at, late).await;
        }
        if purge_earlier_retention {
            let (reason, hard_reset) = match stop {
                Some(FinalStop::Disable(reason)) => (reason, true),
                Some(FinalStop::PeerDeconfigured) => unreachable!("a deletion has no replacement"),
                None => (None, false),
            };
            let report = handle
                .shutdown_for_replacement_until(reason, hard_reset, deadline_at)
                .await;
            return (
                Self::peer_shutdown_outcome(address, context, report.outcome),
                report.purged,
            );
        }
        if let Some(reason) = stop
            && deadline_at > tokio::time::Instant::now()
        {
            let commands = handle.commands_sender();
            let _ =
                tokio::time::timeout_at(deadline_at, commands.send(PeerCommand::Stop { reason }))
                    .await;
        }
        (
            Self::shutdown_handle_until_owned(address, context, handle, deadline_at).await,
            true,
        )
    }

    pub(super) async fn shutdown_handle_until_owned(
        address: std::net::IpAddr,
        context: &'static str,
        handle: PeerHandle,
        deadline_at: tokio::time::Instant,
    ) -> PeerShutdownOutcome {
        Self::peer_shutdown_outcome(address, context, handle.shutdown_until(deadline_at).await)
    }

    pub(super) fn peer_shutdown_outcome(
        address: std::net::IpAddr,
        context: &'static str,
        outcome: Result<
            Result<(), rustbgpd_transport::TransportError>,
            rustbgpd_transport::PeerShutdownError,
        >,
    ) -> PeerShutdownOutcome {
        match outcome {
            Ok(Ok(())) => PeerShutdownOutcome::Joined,
            Ok(Err(e)) => {
                warn!(peer = %address, %context, error = %e, "peer shutdown returned transport error");
                PeerShutdownOutcome::Joined
            }
            Err(rustbgpd_transport::PeerShutdownError::Join(e)) => {
                error!(peer = %address, %context, error = %e, "peer task join error during shutdown");
                PeerShutdownOutcome::Joined
            }
            Err(rustbgpd_transport::PeerShutdownError::TimedOut { .. }) => {
                warn!(
                    peer = %address,
                    %context,
                    timeout_ms = %PEER_LIFECYCLE_COMMAND_TIMEOUT.as_millis(),
                    "peer shutdown timed out; aborted session task and continuing without parking PeerManager"
                );
                PeerShutdownOutcome::TimedOut
            }
        }
    }

    pub(super) fn removed_peer_config(
        peer: &PeerKey,
        managed: &ManagedPeerState,
    ) -> PeerManagerNeighborConfig {
        let tc = &managed.transport_config;
        PeerManagerNeighborConfig {
            address: peer.address,
            interface: peer.interface.clone(),
            vrf: peer.vrf.clone(),
            scope_id: tc.peer_scope_id,
            remote_asn: managed.remote_asn,
            remote_asn_external: managed.transport_config.peer.remote_asn_external,
            description: managed.description.clone(),
            peer_group: managed.peer_group.clone(),
            local_address: managed.configured_local_address,
            local_asn: managed.configured_local_asn,
            local_asn_mode: managed.configured_local_asn_mode,
            session_options: tc.session_options,
            admin_down: managed.admin_down.clone(),
            restore_admin_enabled: Some(managed.enabled),
            restore_graceful_shutdown: managed.advertise_graceful_shutdown,
            restore_max_prefix_countdown: None,
            restore_deleted_incidents: None,
            hold_time: managed.hold_time,
            min_hold_time: tc.peer.min_hold_time,
            send_hold_time: Some(tc.peer.send_hold_time),
            max_prefixes: managed.max_prefixes,
            max_prefixes_ipv4: tc.max_prefixes_ipv4,
            max_prefixes_ipv6: tc.max_prefixes_ipv6,
            max_prefixes_received_ipv4: tc.max_prefixes_received_ipv4,
            max_prefixes_received_ipv6: tc.max_prefixes_received_ipv6,
            max_prefixes_family: tc.max_prefixes_family,
            max_prefix_action: tc.max_prefix_action,
            max_prefix_warning_percent: tc.max_prefix_warning_percent,
            max_prefix_restart_seconds: managed.max_prefix_restart_seconds,
            md5_password: tc.md5_password.clone(),
            tcp_ao: tc.tcp_ao.clone(),
            tcp_mss: tc.tcp_mss,
            ttl_security_hops: tc.ttl_security_hops,
            families: tc.peer.families.clone(),
            required_families: tc.peer.required_families.clone(),
            graceful_restart: tc.peer.graceful_restart,
            gr_restart_time: tc.peer.gr_restart_time,
            gr_peer_restart_time_max: tc.gr_peer_restart_time_max,
            gr_stale_routes_time: tc.gr_stale_routes_time,
            llgr_stale_time: tc.llgr_stale_time,
            // Runtime delete rollback re-adds through the still-original
            // config snapshot, so startup-only GR eligibility is re-resolved
            // there rather than reconstructed from the removed live peer.
            gr_restart_eligible: false,
            local_ipv6_nexthop: tc.local_ipv6_nexthop,
            route_reflector_client: tc.route_reflector_client,
            orr_vantage: tc.orr_vantage,
            route_server_client: tc.route_server_client,
            send_non_transitive_extended_communities: tc.send_non_transitive_extended_communities,
            per_client_best: tc.per_client_best,
            next_hop_ownership_strict_peer: tc.next_hop_ownership_strict_peer,
            slow_peer_threshold_pct: tc.slow_peer_threshold_pct,
            slow_peer_duration: tc.slow_peer_duration,
            slow_peer_isolation: tc.slow_peer_isolation,
            fast_external_failover: tc.fast_external_failover,
            interpret_rfc1997: tc.interpret_rfc1997,
            accept_origin_validation_state: tc.accept_origin_validation_state,
            retain_pre_policy: tc.retain_pre_policy,
            rs_control_communities: tc.rs_control_communities,
            remove_private_as: tc.remove_private_as,
            discard_path_attributes: tc.discard_path_attributes.clone(),
            add_path_receive: tc.peer.add_path_receive,
            add_path_send: tc.peer.add_path_send,
            add_path_send_max: tc.peer.add_path_send_max,
            paths_limit_receive_max: tc.peer.paths_limit_receive_max,
            local_role: tc.peer.local_role,
            strict_role: tc.peer.strict_role,
            prefix_orf_receive: tc.peer.prefix_orf_receive,
            disable_ipv4_unicast: tc.peer.disable_ipv4_unicast,
            link_local_next_hop: tc.peer.link_local_next_hop,
            import_policy: managed.import_policy.clone(),
            export_policy: managed.export_policy.clone(),
        }
    }

    /// Startup registration as one operation: one import-roster publication
    /// however many peers it adds (ADR-0136), plus one final BFD resync.
    /// Genuine BFD admin-state changes still publish immediately.
    pub(super) async fn add_configured_peers(
        &mut self,
        configs: Vec<PeerManagerNeighborConfig>,
    ) -> Result<(), (usize, PeerLifecycleError)> {
        let batch = self.peers.begin_batch();
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.registering = true;
        }
        let mut result = Ok(());
        for (index, config) in configs.into_iter().enumerate() {
            let enabled = config
                .restore_admin_enabled
                .unwrap_or(config.admin_down.is_none());
            if let Err(error) = self
                .add_peer_with_scope_admission(
                    config,
                    enabled,
                    true,
                    LinkLocalScopeAdmission::DeferMissing,
                )
                .await
            {
                result = Err((index, error));
                break;
            }
        }
        self.peers.end_batch(batch);
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.registering = false;
        }
        // The command owns this await through success or partial failure.
        // Resync after registration: an initial BFD ack may have arrived
        // before the strict peers existed and could not release their holds.
        self.republish_bfd_desired();
        // A link change handled before these peers existed moved no BFD scope;
        // look once more, or a session waiting for its interface stays off
        // until some later link change.
        self.link_check.bfd_refresh_due = true;
        result
    }

    pub(super) async fn add_peer(
        &mut self,
        config: PeerManagerNeighborConfig,
    ) -> Result<(), PeerLifecycleError> {
        // A new peer's admin state is the config's: `admin_down` adds it
        // disabled, so it never connects or accepts until enabled. A replayed
        // rollback prior restores its captured state instead.
        let enabled = config
            .restore_admin_enabled
            .unwrap_or(config.admin_down.is_none());
        self.add_peer_impl(config, enabled, true).await
    }

    #[cfg(test)]
    pub(super) async fn runtime_create_peer(
        &mut self,
        spec: Box<PresenceAwareNeighborCreate>,
    ) -> Result<(), PeerLifecycleError> {
        self.runtime_create_peer_classified(spec, None).await
    }

    /// The settlement outcome of an owned runtime create.
    pub(super) async fn owned_runtime_create_peer(
        &mut self,
        spec: Box<PresenceAwareNeighborCreate>,
    ) -> rustbgpd_api::peer_types::OwnedNeighborMutationOutcome {
        use rustbgpd_api::peer_types::{OwnedNeighborMutationError, OwnedNeighborMutationOutcome};
        let mut effect = RuntimeCreatePeerFailureEffect::NoEffect;
        let Err(error) = self
            .runtime_create_peer_classified(spec, Some(&mut effect))
            .await
        else {
            return OwnedNeighborMutationOutcome::Success;
        };
        let error = OwnedNeighborMutationError::Peer(error);
        match effect {
            RuntimeCreatePeerFailureEffect::NoEffect => {
                OwnedNeighborMutationOutcome::RejectedNoEffect(error)
            }
            RuntimeCreatePeerFailureEffect::FullyCompensated => {
                OwnedNeighborMutationOutcome::FullyCompensated(error)
            }
            RuntimeCreatePeerFailureEffect::CompensationAmbiguous => {
                OwnedNeighborMutationOutcome::CompensationAmbiguous(error)
            }
        }
    }

    /// A dynamic range whose peer group enforces MD5 or GTSM on the
    /// startup-pinned listener covers `address`; runtime CRUD cannot extend
    /// that listener inventory, so an add there must go through SIGHUP.
    fn covering_listener_auth_range(&self, address: IpAddr) -> Option<&str> {
        let host = (address, if address.is_ipv4() { 32 } else { 128 });
        self.current_config
            .dynamic_neighbors
            .iter()
            .find_map(|range| {
                let (range_addr, range_len) = crate::config::effective_prefix_str(&range.prefix)?;
                if !crate::config::dynamic_prefixes_intersect(host, (range_addr, range_len)) {
                    return None;
                }
                let groups = &self.current_config.peer_groups;
                let md5 =
                    crate::config::md5_listener_key_for_dynamic_range(range, groups).is_some();
                let gtsm =
                    crate::config::ttl_security_listener_policy_for_dynamic_range(range, groups)
                        .is_some_and(|policy| policy.hops.is_some());
                (md5 || gtsm).then_some(range.prefix.as_str())
            })
    }

    /// The interface-only branch of
    /// [`Self::runtime_create_peer_classified`]: refuse a create whose group
    /// would enable a derived RFC 4456 RR mode.
    fn refuse_interface_only_derived_rr_enable(
        &self,
        spec: &PresenceAwareNeighborCreate,
    ) -> Result<(), PeerLifecycleError> {
        let mut next_config = self.current_config.clone();
        apply_config_event(
            &mut next_config,
            &ConfigEvent::PresenceAwareNeighborAdded {
                spec: Box::new(spec.clone()),
                ack: None,
            },
        )
        .map_err(|error| PeerLifecycleError::Invalid(error.to_string()))?;
        match self.refuse_derived_rr_enable(&next_config) {
            Some(message) => Err(PeerLifecycleError::RestartRequired(message)),
            None => Ok(()),
        }
    }

    /// Install `next_config`'s conditional advertisements ahead of the session
    /// of `peer`, which it adds: the RIB may export as soon as that is up
    /// (ADR-0137). A create that fails later restores the returned install.
    pub(super) async fn install_created_peer_gates(
        &mut self,
        peer: &PeerKey,
        next_config: &crate::config::Config,
    ) -> Result<
        Option<ConditionalAdvertisementPrior>,
        (PeerLifecycleError, RuntimeCreatePeerFailureEffect),
    > {
        self.install_conditional_advertisements_for(Some(next_config), ConditionalReplyWait::Owned)
            .await
            .map_err(|error| match error {
                ConditionalRequestError::NotDispatched(error) => (
                    PeerLifecycleError::Unavailable(format!(
                        "peer {peer} was not added and nothing changed: {error}"
                    )),
                    RuntimeCreatePeerFailureEffect::NoEffect,
                ),
                ConditionalRequestError::Unacknowledged(error) => (
                    PeerLifecycleError::Internal(format!("adding peer {peer}: {error}")),
                    RuntimeCreatePeerFailureEffect::CompensationAmbiguous,
                ),
            })
    }

    /// Take back the gates of a create that failed with `failure`, before it
    /// reports: a range may next accept a member at the same address, and the
    /// RIB finds gates by address.
    async fn undo_created_peer_gates(
        &mut self,
        prior: Option<ConditionalAdvertisementPrior>,
        failure: (PeerLifecycleError, RuntimeCreatePeerFailureEffect),
    ) -> (PeerLifecycleError, RuntimeCreatePeerFailureEffect) {
        let Some(prior) = prior else {
            return failure;
        };
        let Err(restore) = self.restore_conditional_advertisements(prior).await else {
            return failure;
        };
        self.conditional_reconcile_fenced = true;
        (
            PeerLifecycleError::Internal(format!(
                "{}; restoring conditional advertisements: {restore}",
                failure.0
            )),
            RuntimeCreatePeerFailureEffect::CompensationAmbiguous,
        )
    }

    pub(super) async fn runtime_create_peer_classified(
        &mut self,
        spec: Box<PresenceAwareNeighborCreate>,
        mut failure_effect: Option<&mut RuntimeCreatePeerFailureEffect>,
    ) -> Result<(), PeerLifecycleError> {
        let Some(address) = spec.address else {
            self.refuse_interface_only_derived_rr_enable(&spec)?;
            return self.add_interface_only_neighbor(spec);
        };
        let peer = PeerKey::new(address, spec.interface.clone(), None);
        if self.peers.contains_key(&peer) {
            return Err(PeerLifecycleError::AlreadyExists(peer));
        }
        // A covering dynamic range's peer group applies MD5 or GTSM as a
        // prefix selector on the same startup-pinned BGP listener. Accepting
        // this create would add a static neighbor the range's kernel key or
        // floor applies to, while the persisted file fails validation at the
        // next SIGHUP (MD5) or silently inherits the range floor (GTSM).
        if peer.vrf.is_none()
            && let Some(range) = self.covering_listener_auth_range(peer.address)
        {
            return Err(PeerLifecycleError::RestartRequired(format!(
                "peer {peer} is covered by dynamic range {range:?}, whose peer group applies \
                 md5_password or ttl_security on the startup-pinned BGP listener; runtime peer \
                 CRUD cannot change inbound listener enforcement — add the neighbor through \
                 the config file and SIGHUP"
            )));
        }

        let mut next_config = self.current_config.clone();
        apply_config_event(
            &mut next_config,
            &ConfigEvent::PresenceAwareNeighborAdded { spec, ack: None },
        )
        .map_err(|error| PeerLifecycleError::Invalid(error.to_string()))?;
        // RFC 4456: the RIB's reflection mode (and CLUSTER_LIST stamping) is
        // fixed at startup. An edit that would enable a derived RR mode cannot
        // start reflecting, so it needs a restart.
        if let Some(message) = self.refuse_derived_rr_enable(&next_config) {
            return Err(PeerLifecycleError::RestartRequired(message));
        }
        let neighbor = next_config
            .neighbors
            .iter()
            .find(|neighbor| neighbor.is_peer(&peer, &peer.address.to_string()))
            .ok_or_else(|| {
                PeerLifecycleError::Internal(format!(
                    "presence-aware neighbor {peer} missing after snapshot update"
                ))
            })?;
        let resolved = next_config
            .resolve_neighbor(neighbor)
            .map_err(|error| PeerLifecycleError::Invalid(error.to_string()))?;
        let config = Self::peer_manager_config_from_resolved(resolved, false);
        // Inbound MD5/GTSM/MSS enforcement lives on the BGP listener. Coordinated
        // SIGHUP can update MD5/GTSM; MSS is startup-only. A runtime-created
        // neighbor resolving to any of them would have an inconsistent inbound half.
        if config.md5_password.is_some()
            || config.ttl_security_hops.is_some()
            || config.tcp_mss.is_some()
        {
            return Err(PeerLifecycleError::RestartRequired(format!(
                "peer {peer} resolves md5_password, ttl_security, or tcp_mss; runtime peer CRUD \
                 cannot change inbound listener enforcement — use the config file and SIGHUP \
                 for md5_password/ttl_security, or restart for tcp_mss"
            )));
        }
        // ADR-0142: a static link-local add is refused before any effect
        // when a learned endpoint holds its address, bound or reserved. This
        // RPC is the admission, so a BMP identity refusal is counted here;
        // the read-only plan and reload preflights never count one.
        self.unnumbered_preflight(&next_config).map_err(|error| {
            if error.starts_with("bmp_identity_conflict:") {
                self.metrics.record_bmp_identity_conflict(false);
            }
            PeerLifecycleError::Precondition(error)
        })?;

        let prior_gates = match self.install_created_peer_gates(&peer, &next_config).await {
            Ok(prior) => prior,
            Err((error, effect)) => {
                if let Some(slot) = &mut failure_effect {
                    **slot = effect;
                }
                return Err(error);
            }
        };
        let (previous_config, bfd) = self.install_current_config(next_config);
        let failure = match bfd {
            // Without its member a strict neighbor would start ungated:
            // refuse a BFD session that cannot be derived, such as one whose
            // interface scope vanished after `resolve_neighbor`.
            Err(error) => Some((
                PeerLifecycleError::Precondition(format!("BFD session for {peer}: {error}")),
                RuntimeCreatePeerFailureEffect::FullyCompensated,
            )),
            // The neighbor's BFD session can be the first in its socket family.
            Ok(()) => match self.open_bfd_member_family(address).await {
                super::DynamicBfdSocketOutcome::Ready => None,
                super::DynamicBfdSocketOutcome::Rejected(error) => Some((
                    PeerLifecycleError::Precondition(error),
                    RuntimeCreatePeerFailureEffect::FullyCompensated,
                )),
                super::DynamicBfdSocketOutcome::Ambiguous(error) => Some((
                    PeerLifecycleError::Internal(format!("BFD socket family for {peer}: {error}")),
                    RuntimeCreatePeerFailureEffect::CompensationAmbiguous,
                )),
            },
        };
        let failure = match failure {
            Some(failure) => Some(failure),
            None => (self.add_peer(config).await.err())
                .map(|error| (error, RuntimeCreatePeerFailureEffect::FullyCompensated)),
        };
        let Some(failure) = failure else {
            return Ok(());
        };
        // Restoring the snapshot removes any member it added, except
        // under a fenced coupling: that outcome stays ambiguous.
        self.replace_current_config(previous_config);
        let (error, effect) = self.undo_created_peer_gates(prior_gates, failure).await;
        if let Some(slot) = &mut failure_effect {
            **slot = effect;
        }
        Err(error)
    }

    pub(super) async fn add_peer_with_admin_state(
        &mut self,
        config: PeerManagerNeighborConfig,
        enabled: bool,
    ) -> Result<(), PeerLifecycleError> {
        self.add_peer_impl(config, enabled, false).await
    }

    pub(super) async fn add_peer_impl(
        &mut self,
        mut config: PeerManagerNeighborConfig,
        mut enabled: bool,
        emit_presence: bool,
    ) -> Result<(), PeerLifecycleError> {
        let peer_key = config.key();
        // Undoing this add could not bring a disabled member back, and its
        // router would connect again. Only an undo itself replaces one.
        if config.restore_admin_enabled.is_none() {
            self.refuse_over_disabled_member(&peer_key)
                .map_err(PeerLifecycleError::Precondition)?;
        }
        // First of all: neither the member's latches nor its presence may
        // stand in for the static neighbor's own below.
        if let Some(member) = Box::pin(self.end_replaced_dynamic_member(&peer_key)).await {
            // The member is gone even if this add fails. A retried abort
            // starts from the saved deletion, not this attempt's config.
            if let Some(prior) = self
                .limit_trial
                .as_mut()
                .and_then(|trial| trial.deleted.get_mut(&peer_key))
            {
                member.carry_to(prior);
            }
            member.carry_to(&mut config);
            enabled &= !member.disabled;
        }
        let (restored_latch, restored_crashes) =
            self.install_deleted_incidents(&peer_key, config.restore_deleted_incidents.take());
        // A replayed rollback prior (`restore_admin_enabled.is_some()`, set
        // only by `removed_peer_config`) was already admitted at startup and
        // may still be awaiting a deferred link-local interface. The undo of a
        // transaction adds from configuration, which a start accepts too.
        // Forward reload/API additions stay strict.
        let admission = if config.restore_admin_enabled.is_some() || self.undoing_trial().is_some()
        {
            LinkLocalScopeAdmission::DeferMissing
        } else {
            LinkLocalScopeAdmission::Strict
        };
        let result = self
            .add_peer_with_scope_admission(config, enabled, emit_presence, admission)
            .await;
        if result.is_err() {
            if restored_latch {
                self.remove_max_prefix_latch(&peer_key);
            }
            if restored_crashes {
                self.clear_session_crashes(&peer_key);
            }
        }
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "peer add wires transport, policy, BFD desired state, persistence, and events"
    )]
    async fn add_peer_with_scope_admission(
        &mut self,
        config: PeerManagerNeighborConfig,
        enabled: bool,
        emit_presence: bool,
        scope_admission: LinkLocalScopeAdmission,
    ) -> Result<(), PeerLifecycleError> {
        let peer_key = config.key();
        // A reconfigure replaces the peer; no latch is lifted by it. The
        // replaced peer is already gone, so a dampening block is checked
        // below on the replacement's own admission. A forward change (not a
        // replayed rollback prior) that asked for the peer enabled warns once
        // the add succeeds.
        let asked = enabled && config.restore_admin_enabled.is_none();
        let latch = self.explicit_enable_hold(&peer_key);
        let enabled = enabled && latch.is_none();
        let is_link_local = matches!(config.address, std::net::IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80);
        match (is_link_local, config.interface.as_ref()) {
            (true, None) => {
                return Err(PeerLifecycleError::Invalid(format!(
                    "peer {peer_key} is IPv6 link-local and requires an interface"
                )));
            }
            (false, Some(_)) => {
                return Err(PeerLifecycleError::Invalid(format!(
                    "peer {peer_key} has an interface but is not IPv6 link-local"
                )));
            }
            _ => {}
        }
        if self.peers.contains_key(&peer_key) {
            return Err(PeerLifecycleError::AlreadyExists(peer_key));
        }
        // ADR-0142 admission: a BMP collector cannot tell two sessions at
        // one address apart. While collectors are configured, a neighbor at
        // an address another monitored neighbor holds is refused, or, when
        // every collector sets `on_identity_conflict = "exclude"`, admitted
        // with its session left out of BMP. The neighbor admitted first
        // keeps its session and its monitoring.
        // Only a link-local address can be shared, so a numbered add never
        // searches the table.
        let sharing = self.peers_sharing_address(&peer_key);
        let bmp_policy = if sharing.is_empty() {
            None
        } else {
            self.bmp_identity_conflict()
        };
        let bmp_excluded = match (
            bmp_policy,
            bmp_policy.and_then(|_| self.bmp_identity_holder_of(&sharing)),
        ) {
            (Some(crate::config::BmpIdentityConflict::Refuse), Some(holder)) => {
                self.metrics.record_bmp_identity_conflict(false);
                return Err(PeerLifecycleError::Invalid(format!(
                    "bmp_identity_conflict: peer {peer_key} uses {}, which {holder} \
                     holds, and BMP collectors cannot tell the two sessions apart",
                    config.address
                )));
            }
            (Some(crate::config::BmpIdentityConflict::Exclude), Some(holder)) => {
                warn!(
                    peer = %peer_key, %holder, reason = "bmp_identity_conflict",
                    "admitting a neighbor at an address another BMP-monitored neighbor holds; its session reports nothing to BMP"
                );
                true
            }
            _ => false,
        };
        if matches!(scope_admission, LinkLocalScopeAdmission::Strict)
            && let Some(interface) = &config.interface
            && config.scope_id.is_none()
            && let Err(error) = nix::net::if_::if_nametoindex(interface.as_str())
        {
            return Err(PeerLifecycleError::Invalid(format!(
                "peer {peer_key} interface {interface:?} cannot be resolved: {error}"
            )));
        }

        if let Some(las) = config.local_asn
            && let Some((policy, term)) = config
                .export_policy
                .as_ref()
                .and_then(rustbgpd_policy::PolicyChain::self_prepend_action)
        {
            return Err(PeerLifecycleError::Invalid(
                crate::config::format_local_asn_self_prepend_error(
                    &format!("peer {peer_key}"),
                    policy,
                    term,
                    las,
                    self.local_asn,
                    "be combined with",
                ),
            ));
        }

        let (mut transport, label, peer_group, import_policy, export_policy) = (
            self.build_transport_config(&config),
            config.description.clone(),
            config.peer_group.clone(),
            config.import_policy.clone(),
            config.export_policy.clone(),
        );

        #[cfg(test)]
        if let Some((remote, _)) = &self.replacement_probe
            && remote.ip() == config.address
        {
            transport.remote_addr = *remote;
        }

        // Whatever BMP does, state keyed by the bare address (BFD, the TCP
        // MD5/TCP-AO listener keys, and beside a static neighbor the GTSM
        // listener policy and a per-neighbor log level) cannot serve two
        // neighbors at one address: refuse a learned or runtime neighbor
        // that would put such a feature on a shared address.
        if let Some(reason) = self.shared_address_feature_conflict(&peer_key, &self.current_config)
        {
            return Err(PeerLifecycleError::Invalid(reason));
        }

        // A static neighbor at a retained dynamic neighbor's address is a new
        // neighbor: none of the retained identity carries over, and the
        // retained neighbor goes once the new session has started.
        let replaces_retained = self.retained_dynamic.contains_key(&peer_key);
        transport.neighbor_counters = if replaces_retained {
            rustbgpd_transport::NeighborCounters::default()
        } else {
            self.neighbor_counters_for(&peer_key)
        };
        transport.interface_only = self.interface_only_owns(peer_key.interface.as_deref());
        transport.dampening_admission = self
            .configured_owner_admission_for_static(peer_key.clone(), config.remote_asn)
            .map_err(|error| PeerLifecycleError::Internal(error.to_string()))?;
        let dampening_blocked = transport
            .dampening_admission
            .as_ref()
            .is_some_and(rustbgpd_rib::dampening::DampeningAdmission::is_blocked);
        let enabled = enabled && !dampening_blocked;
        let held = latch
            .or_else(|| dampening_blocked.then_some("dampening capacity block"))
            .filter(|_| asked);
        let forwarding_state = self.forwarding_state_of(config.vrf.as_deref());
        // Before its first OPEN: the same config change can go on to remove
        // routes that the neighbor gets.
        if transport.peer.graceful_restart {
            let seconds = crate::gr_retention_secs(
                transport.peer.gr_restart_time,
                transport.peer.llgr_stale_time,
            );
            forwarding_state.advertise_retention(Duration::from_secs(seconds));
        }
        transport.local_forwarding_state = Some(rustbgpd_transport::ForwardingStateSource::Live(
            forwarding_state,
        ));
        let admin_down = config.admin_down.clone();
        let remote_asn = config.remote_asn;
        let description = label;
        let hold_time = Some(transport.peer.hold_time);
        let max_prefixes = transport.max_prefixes;

        let (rib_peer, new_rib_peer) =
            self.static_rib_peer_slot(&peer_key, transport.interface_only, replaces_retained);
        transport.rib_peer = rib_peer;

        if replaces_retained {
            // The new session emits under the member's label from its spawn:
            // the member's series go first. The member itself goes only once
            // the session has started; a failed start keeps it, with its RIB
            // series, which the RIB's teardown of the member settles once it
            // is retired.
            let label = self.peer_metric_label(&peer_key);
            self.metrics
                .reap_peer_identity_series(&label, peer_key.interface.as_deref().unwrap_or(""));
            self.metrics.reap_non_rib_peer_series(&label);
        }
        self.admit_deferred_rib_updates_for(&peer_key).await;
        let session_id = self.allocate_session_id();
        // A replayed rollback prior starts with the graceful-shutdown intent
        // it was captured with; a new peer starts without it.
        let advertise_graceful_shutdown = config.restore_graceful_shutdown;
        #[cfg(test)]
        {
            self.drain_at_spawn = Some(advertise_graceful_shutdown);
        }
        #[cfg(test)]
        if let Some(observations) = &mut self.dataset_generations_at_peer_construction {
            let compiled = import_policy
                .iter()
                .map(rustbgpd_policy::PolicyChain::compiled);
            for slot in compiled.flat_map(rustbgpd_policy::ir::CompiledChain::referenced_datasets) {
                observations.push((
                    peer_key.clone(),
                    slot.name.to_string(),
                    slot.handle.pin().generation,
                ));
            }
        }
        let handle = PeerHandle::spawn_at_tcp_ao_generation(
            self.session_transport(&peer_key, transport.clone()),
            self.metrics.clone(),
            self.rib_for(&peer_key),
            import_policy.clone(),
            export_policy.clone(),
            Some(self.session_notify_tx.clone()),
            Some(self.session_notification_event_tx.clone()),
            Some(self.session_lifecycle_tx.clone()),
            if bmp_excluded || peer_key.vrf.is_some() {
                None
            } else {
                self.bmp_tx.clone()
            },
            self.validation_rx.clone(),
            advertise_graceful_shutdown,
            SessionIdentity::primary(session_id),
            self.tcp_ao_generation,
            self.fleet_ingest.clone(),
        );
        // A re-add under the kept RIB slot replaces the detached session,
        // which bounded shutdown may have aborted with RIB messages still
        // being delivered: name it, and follow its end.
        if !new_rib_peer && let Some(detached) = self.detached_registrations.get(&peer_key) {
            handle.inherit_rib_registration(&detached.registration, detached.session_id);
            // Before the session starts, so no reconnect or second rebuild
            // can miss retention the stopped actor published. The cell keeps
            // the original owner session id, which can differ from this
            // session's id.
            if let Some(retained) = &detached.retained {
                handle.inherit_retained_connection(retained);
            }
        }

        // ADR-0067 step 4b — strict BFD: create/store the peer but withhold BGP
        // establishment until BFD is Up. A failure also holds a non-strict
        // replacement while the same BFD session is down.
        // The handle is spawned Idle either way; `start()` is what begins the
        // FSM, so withholding is simply not sending it yet. Strict BFD is
        // level-triggered: always pre-hold on add/enable, then release when the
        // BFD actor confirms the current permitted state through a resync ack
        // or a fresh transition.
        let withhold = enabled
            && (self.bfd_should_withhold(&peer_key)
                || self.bfd_failure_holds_replacement(&peer_key));
        let limits = ImportLimits::from(&transport);
        let handle = match self
            .provision_new_peer_session(
                &peer_key,
                enabled,
                enabled && !withhold,
                handle,
                "static peer start failure",
                &limits,
            )
            .await
        {
            Ok(handle) => {
                self.detached_registrations.remove(&peer_key);
                handle
            }
            Err(error) => {
                if new_rib_peer && let Some(peer) = transport.rib_peer.get() {
                    self.release_unused_rib_peer(peer);
                }
                if replaces_retained {
                    // The member stays; only its reaped retention gauge comes back.
                    self.publish_retained_dynamic(&peer_key);
                }
                return Err(PeerLifecycleError::Internal(format!(
                    "failed to start peer: {error}"
                )));
            }
        };

        if replaces_retained {
            // The member's deletion is admitted before this add completes.
            // The new session sends the RIB nothing until it is Established,
            // a BGP handshake later, so the deletion reaches the RIB first
            // unless older queued cleanup holds its admission that long.
            self.retire_replaced_retained_dynamic(&peer_key);
            self.admit_deferred_rib_updates_for(&peer_key).await;
        }
        info!(peer = %peer_key.log_name(), %remote_asn, "peer added dynamically");
        if bmp_excluded {
            self.metrics.record_bmp_identity_conflict(true);
            self.bmp_excluded.insert(peer_key.clone());
        } else {
            self.bmp_excluded.remove(&peer_key);
        }
        self.publish_bmp_excluded_metric();
        let tcp_ao_protected = transport.tcp_ao.is_some();
        self.peers.insert(
            peer_key.clone(),
            ManagedPeer::new(
                handle,
                session_id,
                ManagedPeerState {
                    policy_known_down: false,
                    import_install_unknown: false,
                    export_install_unknown: false,
                    remote_asn,
                    description,
                    peer_group,
                    configured_local_address: config.local_address,
                    configured_local_asn: config.local_asn,
                    configured_local_asn_mode: config.local_asn_mode,
                    enabled,
                    operator_disabled: false,
                    admin_down,
                    hold_time,
                    max_prefixes,
                    max_prefix_restart_seconds: config.max_prefix_restart_seconds,
                    transport_config: transport,
                    import_policy,
                    export_policy,
                    pending_inbound: None,
                    is_dynamic: false,
                    // ADR-0112: static neighbors only — this path never accepts a
                    // dynamic range's child, so the configured `remote_asn` is
                    // still the authoritative classification input.
                    rfc8212_external: self.current_config.rfc8212_external_asn(remote_asn),
                    tcp_ao_protected,
                    tcp_ao_rotation: rustbgpd_transport::TcpAoRotationStatus {
                        desired: self.tcp_ao_generation,
                        applied: self.tcp_ao_generation,
                        phase: rustbgpd_transport::TcpAoRotationPhase::Idle,
                        last_error: None,
                    },
                    accepted_dynamic_range: None,
                    next_dynamic_range: None,
                    pending_refresh: false,
                    pending_export_apply: false,
                    advertise_graceful_shutdown,
                },
            ),
        );
        self.end_trial_disable(&peer_key);
        self.retain_neighbor_counters(&peer_key);
        self.register_session(session_id, &peer_key);
        self.sync_owned_session_metrics(&peer_key).await;
        self.publish_peer_info_metric(&peer_key);

        // ADR-0112: the peer is registered with its resolved chains, so the
        // directional gauges have something to read.
        self.refresh_rfc8212_policy_metrics(&peer_key);

        if enabled {
            // Publish the enabled state without restarting an unchanged BFD session.
            // During reload, publication waits for the generation's BFD commit.
            self.set_bfd_peer_disabled(&peer_key, false);
            if withhold {
                self.mark_bfd_withheld(&peer_key);
                info!(peer = %peer_key.log_name(), "BFD — withholding BGP establishment until BFD permits it");
            } else {
                self.bfd_start_admitted(&peer_key);
            }
        } else {
            // A disabled re-add is a live config object only; keep BGP stopped
            // and keep the BFD desired session disabled until EnablePeer.
            self.set_bfd_peer_disabled(&peer_key, true);
        }
        if emit_presence {
            self.publish_peer_added_event(&peer_key);
        }
        let current_enabled = self
            .peers
            .get(&peer_key)
            .expect("newly installed peer must remain registered")
            .enabled;
        let (event_type, admin_state) = if current_enabled {
            (SessionLifecycleEventType::PeerEnabled, "enabled")
        } else {
            (SessionLifecycleEventType::PeerDisabled, "disabled")
        };
        self.publish_peer_lifecycle_event(
            &peer_key,
            event_type,
            format!("peer {peer_key} added administratively {admin_state}"),
        );
        if let Some(hold) = held {
            warn_config_enable_held(&peer_key, hold);
        }
        Ok(())
    }

    /// Runtime (RPC / config-transaction) entry to [`Self::delete_peer`].
    /// The peer's inbound MD5 key and GTSM selector live on the BGP listener,
    /// which only startup and SIGHUP reload can update — a runtime delete
    /// would leave the stale host key installed (fail-closed, but a
    /// delete-then-re-add wedges the re-added peer's inbound half until
    /// SIGHUP). SIGHUP reconcile removals use [`Self::delete_peer`] directly:
    /// the reload coordinator replaces the listener inventory in the same
    /// coordinated apply.
    pub(super) async fn delete_peer_runtime(
        &mut self,
        peer: PeerKey,
        sync_config_snapshot: bool,
    ) -> Result<PeerManagerNeighborConfig, PeerLifecycleError> {
        // ADR-0142: discovery owns an interface-only neighbor's peer; deleting
        // it here would only leave discovery bound to a session that is gone.
        if let Some(interface) = self.unnumbered_owner_of(&peer) {
            return Err(PeerLifecycleError::Precondition(format!(
                "peer {peer} belongs to the interface-only neighbor on {interface}; delete that \
                 neighbor by its interface (empty address, interface \"{interface}\")"
            )));
        }
        if self.peers.get(&peer).is_some_and(|managed| {
            managed.transport_config.md5_password.is_some()
                || managed.transport_config.ttl_security_hops.is_some()
                || managed.transport_config.tcp_mss.is_some()
        }) {
            return Err(PeerLifecycleError::RestartRequired(format!(
                "peer {peer} resolves md5_password, ttl_security, or tcp_mss; runtime peer CRUD \
                 cannot change inbound listener enforcement — use the config file and SIGHUP \
                 for md5_password/ttl_security, or restart for tcp_mss"
            )));
        }
        // A transaction deletes what it added when it fails or is undone. The
        // mark of the neighbor there before then stays, as everything else.
        let undone = self.undoing_trial().is_some()
            || self.staged_snapshot_prior.as_ref().is_some_and(|prior| {
                !prior.neighbors.iter().any(|neighbor| {
                    neighbor.address.parse() == Ok(peer.address)
                        && neighbor.interface == peer.interface
                        && neighbor.vrf_name() == peer.vrf.as_deref()
                })
            });
        self.record_vrf_losses(std::slice::from_ref(&peer), &[])
            .await;
        let deleted = self.delete_peer(peer.clone(), sync_config_snapshot).await?;
        if !undone {
            self.end_dead_lettered_pending(&peer);
        }
        Ok(deleted)
    }

    pub(super) async fn delete_peer(
        &mut self,
        peer: PeerKey,
        sync_config_snapshot: bool,
    ) -> Result<PeerManagerNeighborConfig, PeerLifecycleError> {
        self.delete_peer_checked(peer, sync_config_snapshot, None, true, None, None)
            .await
    }

    /// Runtime (config-transaction) entry to [`Self::reconfigure_peer`].
    /// Unlike SIGHUP reload — which replaces the listener MD5/GTSM inventory
    /// in the same coordinated apply — runtime paths cannot update the BGP
    /// listener, so a change to those fields or startup-owned MSS must fail
    /// loudly instead of leaving the listener enforcing the old inventory.
    pub(super) async fn reconfigure_peer_runtime(
        &mut self,
        config: PeerManagerNeighborConfig,
    ) -> Result<PeerManagerNeighborConfig, PeerReconfigureError> {
        let peer = config.key();
        if let Some(managed) = self.peers.get(&peer)
            && (managed.transport_config.md5_password != config.md5_password
                || managed.transport_config.ttl_security_hops != config.ttl_security_hops
                || managed.transport_config.tcp_mss != config.tcp_mss)
        {
            return Err(PeerReconfigureError::NoEffect(
                PeerLifecycleError::RestartRequired(format!(
                    "peer {peer} changes md5_password, ttl_security, or tcp_mss; runtime peer \
                     reconfigure cannot change inbound listener enforcement — use the config \
                     file and SIGHUP for md5_password/ttl_security, or restart for tcp_mss"
                )),
            ));
        }
        let mut effect = ReconfigurePeerFailureEffect::NoEffect;
        self.reconfigure_peer_classified(config, &mut effect, None, false)
            .await
            .map_err(|error| match effect {
                ReconfigurePeerFailureEffect::NoEffect => PeerReconfigureError::NoEffect(error),
                ReconfigurePeerFailureEffect::FullyCompensated => {
                    PeerReconfigureError::FullyCompensated(error)
                }
                ReconfigurePeerFailureEffect::CompensationAmbiguous => {
                    PeerReconfigureError::CompensationAmbiguous(error)
                }
            })
    }

    pub(super) async fn reconfigure_peer(
        &mut self,
        config: PeerManagerNeighborConfig,
    ) -> Result<PeerManagerNeighborConfig, PeerLifecycleError> {
        let mut effect = ReconfigurePeerFailureEffect::NoEffect;
        self.reconfigure_peer_classified(config, &mut effect, None, false)
            .await
    }

    /// Delete `peer` ahead of its re-add. A purge reset whose primary was not
    /// admitted fails with the peer, its config and its primary session kept;
    /// when that purge took and closed the peer's pending inbound session,
    /// that session's peer saw the teardown, so the failure is compensated.
    async fn delete_peer_for_reconfigure(
        &mut self,
        peer: PeerKey,
        config: &PeerManagerNeighborConfig,
        stop: Option<FinalStop>,
        effect: &mut ReconfigurePeerFailureEffect,
    ) -> Result<PeerManagerNeighborConfig, PeerLifecycleError> {
        let prepared = self
            .prepare_delete(peer, false, config.tcp_ao.as_ref(), Some(config))
            .await?;
        if prepared.purge_reset
            && let Err((error, closed_candidate)) = self.purge_one_for_delete(&prepared.peer).await
        {
            if closed_candidate {
                *effect = ReconfigurePeerFailureEffect::FullyCompensated;
            }
            return Err(error);
        }
        let detached = self.detach_prepared(prepared, false, stop)?;
        Ok(self
            .delete_detached_peers(vec![detached])
            .await
            .pop()
            .expect("one detached peer settles one delete"))
    }

    /// An `undo` that fails does not put the previous neighbor back.
    async fn reconfigure_peer_classified(
        &mut self,
        mut config: PeerManagerNeighborConfig,
        effect: &mut ReconfigurePeerFailureEffect,
        rollback_config: Option<&crate::config::Config>,
        undo: bool,
    ) -> Result<PeerManagerNeighborConfig, PeerLifecycleError> {
        let peer = config.key();
        #[cfg(any(test, debug_assertions))]
        if (cfg!(test) || rollback_config.is_some())
            && let Some(remaining) = self.inject_reconfigure_failures.get_mut(&peer)
        {
            if *remaining == 0 {
                // Unit tests retain their existing counter semantics. The
                // debug daemon consumes its selected failure exactly once.
                #[cfg(not(test))]
                self.inject_reconfigure_failures.remove(&peer);
                return Err(PeerLifecycleError::Internal(format!(
                    "injected reconfigure failure for {peer}"
                )));
            }
            *remaining -= 1;
        }
        // Settle the countdown only once the replacement takes effect.
        // A failure with no effect or a full compensation leaves it alone.
        let carried = config.restore_max_prefix_countdown.take();
        let managed =
            (self.peers.get(&peer)).ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
        let was_enabled = managed.enabled;
        if config.restore_admin_enabled.is_some() {
            if let Some(enabled) = self.staged_operator_admin.get(&peer) {
                config.restore_admin_enabled = Some(*enabled);
            } else if carried.is_some() && was_enabled && self.undoing_trial().is_some() {
                // The timer kept live during a failed abort restarted the
                // neighbor. Its prior captured the stop, not a disable.
                config.restore_admin_enabled = Some(true);
            }
        }
        let replay = config.restore_admin_enabled;
        let graceful_shutdown = managed.advertise_graceful_shutdown;
        let enabled = (self.config_admin_enable(managed, &config)).unwrap_or(was_enabled);
        // No config change drains a neighbor or ends its drain, so the live
        // state wins over the one a replayed prior captured.
        config.restore_graceful_shutdown = graceful_shutdown;

        let mut previous = self
            .delete_peer_for_reconfigure(
                peer.clone(),
                &config,
                replacement_stop(was_enabled, enabled, &config),
                effect,
            )
            .await?;
        let added = match self.add_peer_with_admin_state(config, enabled).await {
            Ok(()) => self
                .apply_reconfigured_peer_state(peer.clone(), graceful_shutdown)
                .await
                .map_err(|error| {
                    format!("failed to restore runtime state for reconfigured peer {peer}: {error}")
                }),
            Err(error) => Err(format!("failed to add reconfigured peer {peer}: {error}")),
        };
        if let Err(error) = added {
            if undo {
                self.set_bfd_peer_disabled(&peer, true);
                *effect = ReconfigurePeerFailureEffect::CompensationAmbiguous;
                self.invalidate_max_prefix_restart(&peer);
                return Err(PeerLifecycleError::Internal(error));
            }
            let restored = self
                .restore_reconfigured_peer(
                    peer.clone(),
                    previous,
                    was_enabled,
                    graceful_shutdown,
                    rollback_config,
                )
                .await;
            return Err(PeerLifecycleError::Internal(match restored {
                Ok(()) => {
                    *effect = ReconfigurePeerFailureEffect::FullyCompensated;
                    format!("{error}; previous peer restored")
                }
                Err(restore_error) => {
                    *effect = ReconfigurePeerFailureEffect::CompensationAmbiguous;
                    self.invalidate_max_prefix_restart(&peer);
                    format!("{error}; restore previous peer failed: {restore_error}")
                }
            }));
        }

        self.replace_max_prefix_restart(&peer, &mut previous, replay, carried);
        Ok(previous)
    }

    /// LAN-341: apply a hot-applicable-only config change to a live static
    /// peer in place — the counterpart to [`Self::reconfigure_peer`] for
    /// edits whose every changed field is reload-matrix `live`
    /// (hot-applied). The session task, its TCP connection, and the FSM
    /// are untouched: per-session runtime knobs swap through
    /// `PeerCommand::UpdateRuntimeConfig`, and policy chains go through
    /// the same live-policy seam as gRPC chain edits (Route Refresh +
    /// Adj-RIB-Out re-emit included).
    ///
    /// The caller (reload's changed-neighbor partition) guarantees only
    /// hot fields differ; this function doesn't re-verify, it just never
    /// touches anything session-bound (identity, OPEN-negotiated, or
    /// socket-scoped fields are copied from `config` into the stored
    /// transport config by the next rebuild path, which resolves from the
    /// config snapshot anyway).
    #[cfg(test)]
    pub(super) async fn hot_update_peer(
        &mut self,
        config: PeerManagerNeighborConfig,
    ) -> Result<(), PeerLifecycleError> {
        use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;

        let peer = config.key();
        if self
            .peers
            .get(&peer)
            .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?
            .is_dynamic
        {
            return Err(PeerLifecycleError::Invalid(format!(
                "hot update target {peer} is a dynamic peer; reload reconciles static neighbors only"
            )));
        }
        match self.hot_update_peer_in_place_owned(config).await {
            OwnedHotUpdatePeerOutcome::Success { .. } => Ok(()),
            OwnedHotUpdatePeerOutcome::RejectedNoEffect(error)
            | OwnedHotUpdatePeerOutcome::KnownDivergence(error) => Err(error),
        }
    }

    pub(super) async fn hot_update_peer_owned(
        &mut self,
        config: PeerManagerNeighborConfig,
    ) -> rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome {
        use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;

        let peer = config.key();
        let Some(managed) = self.peers.get(&peer) else {
            return OwnedHotUpdatePeerOutcome::RejectedNoEffect(PeerLifecycleError::NotFound(peer));
        };
        if managed.is_dynamic {
            return OwnedHotUpdatePeerOutcome::RejectedNoEffect(PeerLifecycleError::Invalid(
                format!(
                    "hot update target {peer} is a dynamic peer; reload reconciles static neighbors only"
                ),
            ));
        }
        self.hot_update_peer_in_place_owned(config).await
    }

    /// Classified in-place application for preflighted static or dynamic peers.
    /// External `HotUpdatePeer` commands retain the static-only guard above.
    /// This is a standalone commit; nested callers use
    /// [`Self::hot_update_peer_in_place_owned_inner`] and their outer scope
    /// settles.
    pub(super) async fn hot_update_peer_in_place_owned(
        &mut self,
        config: PeerManagerNeighborConfig,
    ) -> rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome {
        use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;

        self.begin_import_retention_scope();
        let outcome = self
            .hot_update_peer_in_place_owned_inner(
                config,
                false,
                &mut super::policy::CleanStateQueryWindow::default(),
            )
            .await;
        let committed = matches!(outcome, OwnedHotUpdatePeerOutcome::Success { .. });
        match self.end_import_retention_scope(committed).await {
            Ok(()) => outcome,
            Err(failure) => OwnedHotUpdatePeerOutcome::KnownDivergence(
                PeerLifecycleError::Internal(failure.message),
            ),
        }
    }

    /// [`Self::hot_update_peer_in_place_owned`] without its own scope: a
    /// reload generation collects the claim and settles at its commit point.
    /// `after_policy_step` is that of [`Self::hot_update_peer_in_place`].
    pub(super) async fn hot_update_peer_in_place_owned_inner(
        &mut self,
        config: PeerManagerNeighborConfig,
        after_policy_step: bool,
        window: &mut super::policy::CleanStateQueryWindow,
    ) -> rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome {
        use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;

        let peer = config.key();
        if !self.peers.contains_key(&peer) {
            return OwnedHotUpdatePeerOutcome::RejectedNoEffect(PeerLifecycleError::NotFound(peer));
        }
        // The policy step runs first, so refusing its import change here
        // leaves the whole update without effect.
        if self.import_chain_changes(&peer, config.import_policy.as_ref())
            && let Some(failure) = self
                .qualify_import_changes(
                    std::slice::from_ref(&peer),
                    OperatorReadAdmission::Fenced {
                        reason: "an inline hot update qualifies its import change before any effect",
                    },
                    None,
                )
                .await
                .pop()
        {
            warn!(error = %failure, "hot update refused before any effect");
            return OwnedHotUpdatePeerOutcome::RejectedNoEffect(failure.into_refusal());
        }
        if self.hot_update_needs_rib_room(&config)
            && let Err(failure) = self
                .require_rib_room(OperatorReadAdmission::Fenced {
                    reason: "an inline hot update checks the RIB's queue before any effect",
                })
                .await
        {
            warn!(error = %failure.message, "hot update refused before any effect");
            return OwnedHotUpdatePeerOutcome::RejectedNoEffect(PeerLifecycleError::Unavailable(
                failure.message,
            ));
        }
        match self
            .hot_update_peer_in_place(
                config,
                rustbgpd_transport::ImportPolicyInstall::Change,
                after_policy_step,
                window,
                OperatorReadAdmission::Served,
            )
            .await
        {
            Ok(stop_pending) => OwnedHotUpdatePeerOutcome::Success { stop_pending },
            // Raised only by a refusal of the update's first step, before
            // any effect.
            Err(
                error @ (PeerLifecycleError::Precondition(_) | PeerLifecycleError::Unavailable(_)),
            ) => OwnedHotUpdatePeerOutcome::RejectedNoEffect(error),
            Err(error) => OwnedHotUpdatePeerOutcome::KnownDivergence(error),
        }
    }

    /// Whether applying `config` in place sends the RIB an export-policy
    /// command.
    pub(super) fn hot_update_needs_rib_room(&self, config: &PeerManagerNeighborConfig) -> bool {
        let peer = config.key();
        self.peers
            .get(&peer)
            .is_some_and(|managed| hot_update_changes_policies(managed, config))
            && self.export_step_owed(&peer, config.export_policy.as_ref())
    }

    /// Hold only endpoints whose wire profile and export decisions can both
    /// move. A generation can also change decisions without replacing a chain.
    pub(super) fn hot_export_holds<'a>(
        &self,
        targets: impl Iterator<Item = &'a PeerManagerNeighborConfig>,
        external_change: bool,
    ) -> BTreeSet<rustbgpd_rib::PeerEndpoint> {
        targets
            .filter_map(|next| {
                let key = next.key();
                let running = &self.peers.get(&key)?.transport_config;
                let changes_profile = running.local_ipv6_nexthop != next.local_ipv6_nexthop
                    || running.remove_private_as != next.remove_private_as;
                (changes_profile
                    && (external_change
                        || self.export_step_owed(&key, next.export_policy.as_ref())))
                .then(|| key.rib_endpoint())
            })
            .collect()
    }

    /// The applier half of `Self::hot_update_peer`, without the
    /// static-only guard.
    ///
    /// Everything it touches is per-session runtime state that an accepted
    /// dynamic peer holds exactly like a static one, so the peer-group hot
    /// path reaches dynamic inheritors through here. The guard above stays
    /// on the reload entry point, where a dynamic target means the static
    /// neighbor reconcile and the managed-peer set disagree.
    /// `install` states whether the import chain is a forward change, which a
    /// session without Route Refresh refuses, or the restore of a captured
    /// prior (compensation), which is never refused for missing Route Refresh.
    /// `after_policy_step` states that the same edit already installed a policy
    /// on this session, so its limits can no longer be refused without effect.
    /// `window` is the retry allowance the owning operation shares across its
    /// peers. `operator_reads` governs whether operator reads may be answered
    /// while pacing an IPv6 next-hop unlock against the RIB.
    ///
    /// Returns whether the update disabled the peer and its session has not
    /// taken the stop yet.
    pub(super) async fn hot_update_peer_in_place(
        &mut self,
        config: PeerManagerNeighborConfig,
        install: rustbgpd_transport::ImportPolicyInstall,
        after_policy_step: bool,
        window: &mut super::policy::CleanStateQueryWindow,
        operator_reads: OperatorReadAdmission,
    ) -> Result<bool, PeerLifecycleError> {
        // A generation or group holds its entire cohort through rollback.
        // Never replace that set with a single member's hold.
        let held = if window.cohort_manages_export_holds {
            false
        } else {
            let holds = self.hot_export_holds(std::iter::once(&config), false);
            let held = !holds.is_empty();
            if held {
                self.set_export_reload_holds(holds).await?;
            }
            held
        };
        let result = self
            .apply_hot_update(config, install, after_policy_step, window, operator_reads)
            .await;
        if held
            && matches!(
                result,
                Ok(_)
                    | Err(PeerLifecycleError::Precondition(_) | PeerLifecycleError::Unavailable(_))
            )
        {
            self.set_export_reload_holds(BTreeSet::new())
                .await
                .map_err(|error| {
                    PeerLifecycleError::Internal(format!(
                        "could not release hot update export hold: {error}"
                    ))
                })?;
        }
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one linear pass: change detection, policy seam, knob apply, export refresh, bookkeeping"
    )]
    async fn apply_hot_update(
        &mut self,
        config: PeerManagerNeighborConfig,
        install: rustbgpd_transport::ImportPolicyInstall,
        after_policy_step: bool,
        window: &mut super::policy::CleanStateQueryWindow,
        operator_reads: OperatorReadAdmission,
    ) -> Result<bool, PeerLifecycleError> {
        let peer = config.key();
        #[cfg(test)]
        if self.inject_hot_update_refusals.remove(&peer) {
            return Err(PeerLifecycleError::Precondition(format!(
                "injected hot update refusal for {peer}"
            )));
        }
        #[cfg(test)]
        if let Some(remaining) = self.inject_hot_update_failures.get_mut(&peer) {
            if *remaining == 0 {
                return Err(PeerLifecycleError::Internal(format!(
                    "injected hot update failure for {peer}"
                )));
            }
            *remaining -= 1;
        }
        let limits = import_limits(&config);
        let (
            knobs_changed,
            export_knobs_changed,
            remove_private_as_changed,
            policies_changed,
            restart_policy_changed,
            admin_enable,
            unlocks_ipv6,
        ) = {
            let managed = self
                .peers
                .get(&peer)
                .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
            let admin_enable = self.config_admin_enable(managed, &config);
            let tc = &managed.transport_config;
            // The export-affecting subset: `local_ipv6_nexthop` decides the
            // exact-export preflight's `MissingIpv6NextHop` suppression and
            // `remove_private_as` changes the wire AS_PATH of routes already
            // in Adj-RIB-Out, so a change to either must force an outbound
            // re-probe below.
            let export_knobs_changed = tc.local_ipv6_nexthop != config.local_ipv6_nexthop
                || tc.remove_private_as != config.remove_private_as;
            (
                ((managed.import_policy == config.import_policy
                    && !managed.import_install_unknown)
                    && ImportLimits::from(tc) != limits)
                    || tc.gr_stale_routes_time != config.gr_stale_routes_time
                    || tc.gr_peer_restart_time_max != config.gr_peer_restart_time_max
                    || tc.retain_pre_policy != config.retain_pre_policy
                    || export_knobs_changed,
                export_knobs_changed,
                tc.remove_private_as != config.remove_private_as,
                hot_update_changes_policies(managed, &config),
                managed.max_prefix_restart_seconds != config.max_prefix_restart_seconds,
                admin_enable,
                tc.local_ipv6_nexthop.is_none() && config.local_ipv6_nexthop.is_some(),
            )
        };

        // Before the first effect, so no half-applied neighbor waits.
        let previous_unlock = window.ipv6_unlocked.take_if(|_| unlocks_ipv6);
        if let Some(previous) = previous_unlock {
            self.pace_ipv6_unlock(previous, window, operator_reads)
                .await;
        }

        // Policy first: the live-policy seam compensates its own failures.
        // A later knob or refresh failure can leave session effects applied
        // before bookkeeping. Owned callers must classify that as divergence.
        if policies_changed {
            // An inline update is one member, even in a SetPeerGroup cohort.
            // Its compensation supplies the old config as the target.
            if let Some(mut limits) =
                self.peers[&peer].pair_limits(&config, config.import_policy.as_ref())
            {
                if install == rustbgpd_transport::ImportPolicyInstall::Restore {
                    std::mem::swap(&mut limits.change, &mut limits.restore);
                }
                self.paired_import_limits.insert(peer.clone(), limits);
            }
            let result = self
                .update_runtime_policies_in_place(
                    peer.clone(),
                    config.import_policy.clone(),
                    config.export_policy.clone(),
                    install,
                    window,
                )
                .await;
            self.paired_import_limits.remove(&peer);
            result.map_err(|failure| {
                // A refused install changed nothing, and the policy step is the
                // update's first effect, so the whole update had none.
                if failure.refused_without_effect() {
                    failure.into_refusal()
                } else {
                    PeerLifecycleError::Internal(failure.to_string())
                }
            })?;
        }

        let mut ipv6_unlock_only = false;
        if knobs_changed {
            let managed = self
                .peers
                .get(&peer)
                .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
            ipv6_unlock_only = self
                .await_session_sweep(PeerHandle::update_runtime_config_with(
                    managed.handle().commands_sender(),
                    rustbgpd_transport::PeerRuntimeConfigUpdate {
                        max_prefixes: config.max_prefixes,
                        max_prefixes_ipv4: config.max_prefixes_ipv4,
                        max_prefixes_ipv6: config.max_prefixes_ipv6,
                        max_prefixes_received_ipv4: config.max_prefixes_received_ipv4,
                        max_prefixes_received_ipv6: config.max_prefixes_received_ipv6,
                        max_prefixes_family: config.max_prefixes_family,
                        max_prefix_action: config.max_prefix_action,
                        max_prefix_warning_percent: config.max_prefix_warning_percent,
                        gr_stale_routes_time: config.gr_stale_routes_time,
                        gr_peer_restart_time_max: config.gr_peer_restart_time_max,
                        local_ipv6_nexthop: config.local_ipv6_nexthop,
                        remove_private_as: config.remove_private_as,
                        retain_pre_policy: config.retain_pre_policy,
                    },
                    // A refusal leaves the whole update without effect only
                    // when this is its first step. Once the session took the
                    // policy step, its limits follow whatever it holds. Nor
                    // may routes that became held during a pacing wait fail
                    // an edit the neighbors before this one already took.
                    !policies_changed
                        && !after_policy_step
                        && previous_unlock.is_none()
                        && install == rustbgpd_transport::ImportPolicyInstall::Change,
                    PEER_POLICY_UPDATE_TIMEOUT,
                ))
                .await
                .map_err(|error| {
                    let no_effect = matches!(
                        error,
                        rustbgpd_transport::PeerCommandError::PendingRibAdmission
                            | rustbgpd_transport::PeerCommandError::TimedOut { .. }
                    );
                    let message = format!("failed to hot-apply runtime knobs to {peer}: {error}");
                    // With no policy step before it, a refused or withdrawn
                    // (timed-out) knob change is the update's first step, and
                    // it had no effect.
                    if no_effect && !policies_changed {
                        PeerLifecycleError::Unavailable(message)
                    } else {
                        PeerLifecycleError::Internal(message)
                    }
                })?;
        }

        if ipv6_unlock_only {
            window.ipv6_unlocked = Some(self.rib_peer_of(&peer));
        }

        // Force re-emission after an export-affecting knob swap. This is the
        // same reason the gshut toggle and live-policy apply refresh: routes
        // the exact-export preflight suppressed under the OLD knobs (e.g.
        // `MissingIpv6NextHop`) are only re-probed, and already-advertised
        // AS_PATHs only re-encoded, on an outbound event. Without this the
        // remediation stays off the wire until unrelated churn or a session
        // bounce. The session published its new knobs before acknowledging
        // them and the replay encodes with whatever the session holds when
        // the RIB runs it, so the replay goes to the outbound refresher,
        // like the gshut toggle's: a peer-group edit (and its rollback) then
        // waits for no member's full-table replay, and a slow replay delays
        // only that member's wire update rather than failing the edit.
        //
        // When the session already queued the IPv6 family unlock's
        // full-table resync and no other export knob changed, the unlock
        // itself drives the IPv6 emission once admitted to the RIB, so no
        // separate outbound refresh is queued.
        if export_knobs_changed && (!ipv6_unlock_only || remove_private_as_changed) {
            let rib_peer = self.rib_peer_of(&peer);
            self.request_outbound_refresh(vec![rib_peer]);
        }

        // The actor runs this method serially, so a deadline cannot fire while
        // the awaited updates above are in flight. Reconcile the incident's
        // countdown only after every fallible apply step succeeds: an accepted
        // duration change reschedules an armed countdown to now + new (the
        // superseded deadline is generation-fenced and can never fire),
        // removing the duration cancels it, and a rejected change or an
        // unrelated hot edit keeps the prior recovery timing intact.
        if restart_policy_changed {
            self.rearm_max_prefix_restart(&peer, config.max_prefix_restart_seconds);
        }

        // A changed config `admin_down` reuses the operator disable/enable
        // paths: setting it sends Cease/Administrative Shutdown with the
        // configured RFC 9003 reason, clearing it starts the session.
        // A `Stop` still waiting for room in the session's queue counts as
        // applied, and the caller reports it. Any other failed disable
        // leaves `enabled` false but `admin_down` unrecorded, so the next
        // reload retries it whatever `enabled` says.
        let mut stop_pending = false;
        let (enabled, pending_edge) = self.peers.get(&peer).map_or((false, false), |managed| {
            (
                managed.enabled,
                config.restore_admin_enabled.is_none()
                    && managed.admin_down.is_some() != config.admin_down.is_some(),
            )
        });
        // Only an explicit enable lifts a hold, as on the replacement path
        // (`add_peer_impl`), and a config enable keeps the crash history; the
        // cleared key is still recorded below.
        match admin_enable {
            Some(false) if enabled || pending_edge => {
                stop_pending = self
                    .disable_peer_inner(&peer, admin_down_shutdown_communication(&config), false)
                    .await?;
            }
            // Earlier steps may already have taken effect, so an enable
            // refusal here is not a no-effect `Precondition` or `Unavailable`:
            // those are reserved for a refusal of the first step above.
            Some(true) if !enabled && self.hold_against_config_enable(&peer, &config).is_none() => {
                let source = if config.restore_admin_enabled.is_some() {
                    EnableSource::Rollback
                } else {
                    EnableSource::Config
                };
                self.start_enabled_peer(peer.clone(), source)
                    .await
                    .map_err(|error| match error {
                        PeerLifecycleError::Precondition(message)
                        | PeerLifecycleError::Unavailable(message) => {
                            PeerLifecycleError::Internal(message)
                        }
                        error => error,
                    })?;
            }
            _ => {}
        }

        // Manager-side bookkeeping so `rbgp neighbor list` and any later
        // session rebuild see the new values.
        let managed = self
            .peers
            .get_mut(&peer)
            .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
        managed.description.clone_from(&config.description);
        managed.admin_down.clone_from(&config.admin_down);
        managed.configured_local_address = config.local_address;
        managed.adopt_import_limits(import_limits(&config));
        managed.max_prefix_restart_seconds = config.max_prefix_restart_seconds;
        managed.transport_config.gr_stale_routes_time = config.gr_stale_routes_time;
        managed.transport_config.gr_peer_restart_time_max = config.gr_peer_restart_time_max;
        managed.transport_config.local_ipv6_nexthop = config.local_ipv6_nexthop;
        managed.transport_config.remove_private_as = config.remove_private_as;
        managed.transport_config.retain_pre_policy = config.retain_pre_policy;
        // An opt-in acts at the next link change, but undoing an opt-out must
        // also catch one from the meantime.
        let owes_link_check = config.restore_admin_enabled.is_some()
            && config.fast_external_failover
            && !managed.transport_config.fast_external_failover;
        managed.transport_config.fast_external_failover = config.fast_external_failover;
        managed
            .transport_config
            .link_state
            .set_enabled(config.fast_external_failover);
        if owes_link_check {
            self.owe_link_check(&peer);
        }
        self.publish_peer_info_metric(&peer);
        info!(%peer, stop_pending, "hot-applied neighbor config change in place (no session rebuild)");
        Ok(stop_pending)
    }

    pub(super) async fn apply_peer_reshape_snapshot(
        &mut self,
        targets: Vec<PeerManagerNeighborConfig>,
    ) -> Result<Vec<PeerManagerNeighborConfig>, PeerReconfigureError> {
        match self
            .apply_peer_reshape_snapshot_classified(targets, None, false, false)
            .await
        {
            PeerReshapeSnapshotOutcome::Success(priors) => Ok(priors),
            PeerReshapeSnapshotOutcome::RejectedNoEffect(error) => {
                Err(PeerReconfigureError::NoEffect(error))
            }
            PeerReshapeSnapshotOutcome::FullyCompensated(error) => {
                Err(PeerReconfigureError::FullyCompensated(error))
            }
            PeerReshapeSnapshotOutcome::CompensationAmbiguous(error) => {
                Err(PeerReconfigureError::CompensationAmbiguous(error))
            }
        }
    }

    /// Reshape every target peer as one operation: one import-roster
    /// publication for the whole cohort and its compensation. An `undo` that
    /// fails leaves the neighbors it replaced on the earlier configuration.
    pub(super) async fn apply_peer_reshape_snapshot_classified(
        &mut self,
        targets: Vec<PeerManagerNeighborConfig>,
        rollback_config: Option<&crate::config::Config>,
        listener_converged: bool,
        undo: bool,
    ) -> PeerReshapeSnapshotOutcome {
        let batch = self.peers.begin_batch();
        let result = Box::pin(self.apply_peer_reshape_snapshot_unbatched(
            targets,
            rollback_config,
            listener_converged,
            undo,
        ))
        .await;
        self.peers.end_batch(batch);
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "every refusal before the first rebuild and every failure outcome are in one place"
    )]
    async fn apply_peer_reshape_snapshot_unbatched(
        &mut self,
        targets: Vec<PeerManagerNeighborConfig>,
        rollback_config: Option<&crate::config::Config>,
        listener_converged: bool,
        undo: bool,
    ) -> PeerReshapeSnapshotOutcome {
        let mut seen = BTreeSet::new();
        for target in &targets {
            let peer = target.key();
            if !seen.insert(peer.clone()) {
                return PeerReshapeSnapshotOutcome::RejectedNoEffect(PeerLifecycleError::Invalid(
                    format!("peer reshape target {peer} appears more than once"),
                ));
            }
            let Some(managed) = self.peers.get(&peer) else {
                return PeerReshapeSnapshotOutcome::RejectedNoEffect(PeerLifecycleError::NotFound(
                    peer,
                ));
            };
            if managed.transport_config.tcp_ao != target.tcp_ao {
                return PeerReshapeSnapshotOutcome::RejectedNoEffect(
                    PeerLifecycleError::RestartRequired(format!(
                        "peer reshape target {peer} changes tcp_ao; TCP-AO changes require a daemon restart"
                    )),
                );
            }
            // Inbound MD5 keys and GTSM selectors live on the BGP listener and
            // require coordinated SIGHUP; MSS is startup-only. A runtime reshape
            // that changed them would leave the
            // listener enforcing the old inventory (stale password accepted
            // inbound, new password rejected).
            // A SIGHUP owns the listener replacement that precedes a group
            // key edit, so the inherited MD5/GTSM delta is already enforced
            // when `listener_converged` is set; TCP MSS stays restart-only.
            let listener_auth_changed = managed.transport_config.md5_password
                != target.md5_password
                || managed.transport_config.ttl_security_hops != target.ttl_security_hops;
            if (!listener_converged && listener_auth_changed)
                || managed.transport_config.tcp_mss != target.tcp_mss
            {
                return PeerReshapeSnapshotOutcome::RejectedNoEffect(
                    PeerLifecycleError::RestartRequired(format!(
                        "peer reshape target {peer} changes md5_password, ttl_security, or \
                         tcp_mss; runtime reshape cannot change inbound listener enforcement — \
                         use the config file and SIGHUP for md5_password/ttl_security, or restart \
                         for tcp_mss"
                    )),
                );
            }
            // Defense in depth: the transaction executor already gates dynamic
            // ranges out of reshape targets, but reconfigure's delete/re-add
            // semantics are wrong for an ephemeral dynamic peer (it would change
            // `is_dynamic` lifecycle/persistence), so refuse one here too.
            if managed.is_dynamic {
                return PeerReshapeSnapshotOutcome::RejectedNoEffect(PeerLifecycleError::Invalid(
                    format!(
                        "peer reshape target {peer} is a dynamic peer; reshape transactions reconfigure static neighbors only"
                    ),
                ));
            }
        }

        let mut priors = Vec::with_capacity(targets.len());
        for target in targets {
            let peer = target.key();
            let mut effect = ReconfigurePeerFailureEffect::NoEffect;
            match self
                .reconfigure_peer_classified(target, &mut effect, rollback_config, undo)
                .await
            {
                Ok(previous) => {
                    priors.push(previous);
                    self.drain_operator_queries(OperatorReadAdmission::Served)
                        .await;
                }
                Err(error) => {
                    let had_prior_effects = !priors.is_empty();
                    if undo
                        && (had_prior_effects
                            || !matches!(effect, ReconfigurePeerFailureEffect::NoEffect))
                    {
                        return PeerReshapeSnapshotOutcome::CompensationAmbiguous(
                            PeerLifecycleError::Internal(format!(
                                "failed to reconfigure peer {peer}: {error}"
                            )),
                        );
                    }
                    let undo_reads = if matches!(
                        effect,
                        ReconfigurePeerFailureEffect::CompensationAmbiguous
                    ) {
                        OperatorReadAdmission::Fenced {
                            reason: "failed peer reshape left the triggering neighbor ambiguous",
                        }
                    } else {
                        OperatorReadAdmission::Served
                    };
                    let restore = self
                        .restore_peer_reshape_priors(priors, rollback_config, undo_reads)
                        .await;
                    let restore_failed = restore.is_err();
                    let composed = match restore {
                        Ok(()) => PeerLifecycleError::Internal(format!(
                            "failed to reconfigure peer {peer}: {error}; prior peers restored"
                        )),
                        Err(restore_error) => PeerLifecycleError::Internal(format!(
                            "failed to reconfigure peer {peer}: {error}; {restore_error}"
                        )),
                    };
                    return if restore_failed
                        || matches!(effect, ReconfigurePeerFailureEffect::CompensationAmbiguous)
                    {
                        PeerReshapeSnapshotOutcome::CompensationAmbiguous(composed)
                    } else if had_prior_effects
                        || matches!(effect, ReconfigurePeerFailureEffect::FullyCompensated)
                    {
                        PeerReshapeSnapshotOutcome::FullyCompensated(composed)
                    } else {
                        PeerReshapeSnapshotOutcome::RejectedNoEffect(composed)
                    };
                }
            }
        }
        PeerReshapeSnapshotOutcome::Success(priors)
    }

    /// Restore reshape priors as one operation: one import-roster
    /// publication for the whole sweep.
    pub(super) async fn restore_peer_reshape_priors(
        &mut self,
        priors: Vec<PeerManagerNeighborConfig>,
        rollback_config: Option<&crate::config::Config>,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), PeerLifecycleError> {
        let batch = self.peers.begin_batch();
        let result = Box::pin(self.restore_peer_reshape_priors_unbatched(
            priors,
            rollback_config,
            operator_reads,
        ))
        .await;
        self.peers.end_batch(batch);
        result
    }

    async fn restore_peer_reshape_priors_unbatched(
        &mut self,
        priors: Vec<PeerManagerNeighborConfig>,
        rollback_config: Option<&crate::config::Config>,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), PeerLifecycleError> {
        // Internal cohort compensation must build from the accepted generation,
        // even while the enclosing reload still owns the candidate snapshot.
        let prior_bfd_lookup = self.set_bfd_rollback_lookup(true);
        let candidate =
            rollback_config.map(|prior| Box::new(self.replace_current_config(prior.clone())));
        // Replays the captured prior configs in reverse of the apply order.
        // `reconfigure_peer` re-reads the live graceful-shutdown state and
        // re-applies it, so rollback preserves the peer's current GShut state
        // rather than resurrecting a stale transient toggle. The admin state
        // is the one captured before the reshape, unless an operator enabled
        // or disabled the peer since.
        //
        // Best-effort: a failed restore does not stop the sweep — every prior
        // is still attempted, so one stuck member cannot strand the others in
        // the reshaped state. Per ADR-0081 the aggregated error names exactly
        // which members were left reshaped; members it does not name were
        // restored to their prior config.
        let total = priors.len();
        let mut failures = Vec::new();
        for prior in priors.into_iter().rev() {
            let peer = prior.key();
            if let Err(error) = self.reconfigure_peer(prior).await {
                failures.push(format!("{peer}: {error}"));
            } else if failures.is_empty() {
                self.drain_operator_queries(operator_reads).await;
            }
        }
        if let Some(candidate) = candidate {
            self.replace_current_config(*candidate);
        }
        self.set_bfd_rollback_lookup(prior_bfd_lookup);
        if failures.is_empty() {
            return Ok(());
        }
        Err(PeerLifecycleError::Internal(format!(
            "peer reshape rollback failed for {} of {total} prior peers \
             (unnamed priors were restored; each named member's state is \
             described by its error): {}",
            failures.len(),
            failures.join("; ")
        )))
    }

    /// The live dynamic members of the groups `changed` admits that no
    /// configured range would accept into their group again and that do not
    /// run what the current config gives them, each with what it kept. They
    /// might not come back from a reset, so they stay up, and a warning names
    /// them.
    pub(super) fn members_left_running(
        &self,
        mut changed: impl FnMut(&str) -> bool,
    ) -> Vec<String> {
        let mut groups = std::collections::HashMap::new();
        let mut stores = crate::config::ChunkedSetStore::default();
        let mut members: Vec<_> = (self.peers.iter())
            .filter(|(peer, managed)| {
                managed.is_dynamic
                    && managed.enabled
                    && managed
                        .peer_group
                        .as_deref()
                        .is_some_and(|group| *groups.entry(group).or_insert_with(|| changed(group)))
                    // Ended, with its idle notice still queued.
                    && !managed.handle().session_end_retention().established
                    && self.readmitting_range(peer, managed).is_none()
            })
            .collect();
        members.sort_by_key(|(peer, _)| *peer);
        // Whether the policies differ, decided once for each group, AS and
        // installed policies: the comparison can compile both. Members of many
        // ASes resolve once for each, bounded by the dynamic neighbor limit.
        let mut compared = Vec::new();
        let kept: Vec<String> = members
            .into_iter()
            .filter_map(|(peer, managed)| {
                let config = &self.current_config;
                let session = managed.dynamic_session_change(config, false).is_some();
                let installed = (&managed.import_policy, &managed.export_policy);
                let member = (
                    &managed.peer_group,
                    managed.remote_asn,
                    managed.transport_config.peer.remote_asn_external,
                    managed.rfc8212_external,
                );
                let same = |(seen, ran, _): &&(_, _, bool)| *seen == member && *ran == installed;
                let policy = if let Some((.., differs)) = compared.iter().find(same) {
                    *differs
                } else {
                    let differs = config
                        .effective_policy_for_neighbor_in(
                            &Self::synthetic_policy_neighbor(peer.address, managed),
                            managed.rfc8212_external,
                            stores.next_store(),
                        )
                        .map_or(true, |mut next| {
                            let (import, export) = installed;
                            retain_installed_policy(import.as_ref(), &mut next.import);
                            retain_installed_policy(export.as_ref(), &mut next.export);
                            next.import != *import || next.export != *export
                        });
                    compared.push((member, installed, differs));
                    differs
                };
                let kept = match (policy, session) {
                    (true, true) => "policy and session settings",
                    (true, false) => "policy",
                    (false, true) => "session settings",
                    (false, false) => return None,
                };
                Some(format!("{peer} ({kept})"))
            })
            .collect();
        let outcome = DynamicPeerBounceOutcome {
            kept,
            ..Default::default()
        };
        if !outcome.kept.is_empty() {
            warn!(
                members = outcome.kept.len(),
                peers = %outcome.kept_names(),
                "left dynamic sessions up that no configured range would accept into their group \
                 again; each keeps the old settings named here until its session ends"
            );
        }
        outcome.kept
    }

    /// Gracefully reset the live members of the peer groups of `ranges` so
    /// they re-accept under the current (already staged) runtime config.
    ///
    /// A member is reset when the range that would accept it now (longest
    /// match, whatever range accepted it) is one of
    /// `ranges` and keeps it in its group. A member that no configured range
    /// would accept into its group again might not come back, so it stays up
    /// ([`Self::members_left_running`] names it). A session with an ID
    /// of `sessions_before` or above that already runs the current settings
    /// and policies was accepted under them and is left alone.
    ///
    /// The dynamic counterpart of [`Self::apply_peer_reshape_snapshot`]: an
    /// accepted dynamic peer cannot be delete/re-added — it exists only
    /// because the remote dialed in, and `delete_peer_checked` rejects
    /// dynamic targets so the `dynamic_neighbor_limit` slot accounting stays
    /// owned by the `BackToIdle` reap path. Instead, each matched peer is
    /// sent a graceful stop (Cease NOTIFICATION carrying an RFC 9003
    /// shutdown communication) with its admin state untouched; the session's
    /// `BackToIdle` notification then drives the normal dynamic auto-removal
    /// (slot decrement, dead-letter carry-over, metric reaping), and the
    /// remote's reconnect is re-accepted by `handle_inbound`, which resolves
    /// the session config from `current_config` — the staged candidate.
    ///
    /// Best-effort by contract: this runs only after the owning transaction
    /// persisted, so per-peer signaling failures are reported in the outcome
    /// rather than failing the committed transaction. A peer that could not
    /// be signaled keeps its running session config until it reconnects (the
    /// same documented semantics that SIGHUP and targeted peer-group RPCs
    /// keep for session-shaping dynamic peer-group edits). Admin-disabled
    /// dynamic peers are skipped: they have no running session, and `BackToIdle`
    /// deliberately keeps them un-reaped.
    pub(super) async fn bounce_dynamic_peers_for_ranges(
        &mut self,
        ranges: &[DynamicRangeTarget],
        purge_ranges: &[DynamicRangeTarget],
        sessions_before: u64,
    ) -> DynamicPeerBounceOutcome {
        self.bounce_dynamic_peers_recording(ranges, purge_ranges, sessions_before, |_| {})
            .await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one sweep: member selection, per-member purge-or-stop ordering, and outcome reporting"
    )]
    pub(super) async fn bounce_dynamic_peers_recording(
        &mut self,
        ranges: &[DynamicRangeTarget],
        purge_ranges: &[DynamicRangeTarget],
        sessions_before: u64,
        mut on_reset: impl FnMut(PeerKey),
    ) -> DynamicPeerBounceOutcome {
        let mut outcome = DynamicPeerBounceOutcome::default();
        if ranges.is_empty() {
            return outcome;
        }

        let peer_groups: BTreeSet<_> = ranges
            .iter()
            .map(|range| range.peer_group.as_str())
            .collect();
        let purge_ranges: BTreeSet<_> = purge_ranges
            .iter()
            .map(|range| (range.addr, range.prefix_len, range.peer_group.as_str()))
            .collect();
        for peer_group in &peer_groups {
            self.sync_dynamic_max_prefix_restart_for_group(peer_group);
        }

        let mut matched = Vec::new();
        for (key, managed) in &self.peers {
            let in_group = managed.is_dynamic
                && managed.enabled
                && (managed.accepted_dynamic_range.as_ref())
                    .is_some_and(|accepted| peer_groups.contains(accepted.peer_group.as_str()));
            // The ID alone does not say it: a session that replaced another
            // starts from that one's settings and policies.
            if !in_group
                || (managed.session_id() >= sessions_before && self.dynamic_takeover_admitted(key))
            {
                continue;
            }
            // The change might not affect the member's range.
            if let Some(range) = self.readmitting_range(key, managed)
                && ranges.iter().any(|target| {
                    target.addr == range.addr
                        && target.prefix_len == range.prefix_len
                        && target.peer_group == range.peer_group
                })
            {
                matched.push((key.clone(), range));
            }
        }
        matched.sort_by(|(a, _), (b, _)| a.cmp(b));

        let reason = rustbgpd_wire::notification::encode_shutdown_communication(
            "peer-group configuration change",
        );
        let mut signals = Vec::with_capacity(matched.len());
        // Whether the next import policy differs, decided once for each range
        // and installed policy: the comparison can compile both.
        let mut compared = Vec::new();
        for (peer_key, range) in &matched {
            let managed = &self.peers[peer_key];
            let same = |(seen, installed, _): &&(_, &Option<_>, bool)| {
                *seen == (range.addr, range.prefix_len, managed.rfc8212_external)
                    && **installed == managed.import_policy
            };
            let import_changes = if let Some((.., changes)) = compared.iter().find(same) {
                *changes
            } else {
                let next = self.resolve_next_accept(peer_key, managed);
                let changes = next.is_none_or(|mut next| {
                    let installed = managed.import_policy.as_ref();
                    retain_installed_policy(installed, &mut next.import_policy);
                    next.import_policy != managed.import_policy
                });
                compared.push((
                    (range.addr, range.prefix_len, managed.rfc8212_external),
                    &managed.import_policy,
                    changes,
                ));
                changes
            };
            // Retention would keep routes the next import policy may reject.
            let purge_routes = import_changes
                || purge_ranges.contains(&(
                    range.addr,
                    range.prefix_len,
                    range.peer_group.as_str(),
                ));
            let primary = managed.handle().commands_sender();
            let pending = managed
                .pending_inbound
                .as_ref()
                .filter(|_| purge_routes)
                .map(|pending| pending.handle.commands_sender());
            let reason = reason.clone();
            // Bounded sends, all members at once: a session task that has
            // stopped draining commands costs one window for the whole
            // post-persist sweep, not one per member. The sweep is
            // best-effort by contract: a peer that can't be signaled keeps
            // its running config until it reconnects, same as a send error.
            signals.push(async move {
                if !purge_routes {
                    // The member is expected to dial in again at once, as a
                    // replaced static peer is re-added: a plain Cease keeps
                    // retention possible on both sides.
                    return send_session_command(
                        primary,
                        PeerCommand::StopForReconnect {
                            reason: Some(reason),
                        },
                        "stop",
                    )
                    .await
                    .map_err(|error| error.to_string());
                }
                // Collision generations can both have announced routes. Queue
                // the purge on the pending candidate first and only then the
                // primary. The peer-manager actor cannot process either
                // BackToIdle while this sweep awaits command admission, so
                // successful admission to both channels is the ownership
                // fence; later ordinary Shutdown remains FIFO behind each
                // PurgeReset. If pending admission fails, leave the primary
                // untouched so it cannot retire and ordinary-shutdown the
                // unpurged candidate.
                if let Some(pending) = pending {
                    send_session_command(pending, PeerCommand::PurgeReset, "purge reset")
                        .await
                        .map_err(|error| format!("pending session: {error}"))?;
                }
                send_session_command(primary, PeerCommand::PurgeReset, "purge reset")
                    .await
                    .map_err(|error| format!("primary session: {error}"))
            });
        }
        let signaled = self
            .await_session_sweep(futures::future::join_all(signals))
            .await;

        for ((peer_key, range), signaled) in matched.into_iter().zip(signaled) {
            match signaled {
                Ok(()) => {
                    if let Some(managed) = self.peers.get_mut(&peer_key) {
                        managed.next_dynamic_range = Some(range);
                    }
                    info!(
                        peer = %peer_key,
                        "peer-group reshape: signaled dynamic session to reset; it \
                         re-accepts under the committed config on reconnect"
                    );
                    outcome.signaled += 1;
                    on_reset(peer_key);
                }
                Err(error) => {
                    warn!(
                        peer = %peer_key,
                        %error,
                        "peer-group reshape: failed to signal dynamic session reset; \
                         the session keeps its running config until it reconnects"
                    );
                    outcome.failures.push(format!("{peer_key}: {error}"));
                }
            }
        }
        outcome
    }

    pub(super) async fn restore_reconfigured_peer(
        &mut self,
        peer: PeerKey,
        previous: PeerManagerNeighborConfig,
        was_enabled: bool,
        graceful_shutdown: bool,
        rollback_config: Option<&crate::config::Config>,
    ) -> Result<(), PeerLifecycleError> {
        let prior_bfd_lookup = self.set_bfd_rollback_lookup(true);
        let candidate =
            rollback_config.map(|prior| Box::new(self.replace_current_config(prior.clone())));
        let restored = async {
            if let Some(current_enabled) = self.peers.get(&peer).map(|managed| managed.enabled) {
                self.delete_peer_checked(
                    peer.clone(),
                    false,
                    previous.tcp_ao.as_ref(),
                    false,
                    Some(&previous),
                    replacement_stop(current_enabled, was_enabled, &previous),
                )
                .await?;
            }
            if let Err(error) = self.add_peer_with_admin_state(previous, was_enabled).await {
                // Neither the replacement nor the previous peer came back.
                self.set_bfd_peer_disabled(&peer, true);
                return Err(error);
            }
            self.apply_reconfigured_peer_state(peer, graceful_shutdown)
                .await
        }
        .await;
        if let Some(candidate) = candidate {
            self.replace_current_config(*candidate);
        }
        self.set_bfd_rollback_lookup(prior_bfd_lookup);
        restored
    }

    async fn apply_reconfigured_peer_state(
        &mut self,
        peer: PeerKey,
        graceful_shutdown: bool,
    ) -> Result<(), PeerLifecycleError> {
        // Graceful-shutdown replay is best-effort like normal GSHUT fan-out.
        // The enabled/disabled state itself is applied during add, before a
        // disabled peer can transiently start.
        if graceful_shutdown
            && let Err(error) = self.set_graceful_shutdown(Some(peer.clone()), true).await
        {
            warn!(
                peer = %peer,
                error = %error,
                "failed to replay graceful-shutdown intent after peer reconfigure"
            );
        }
        Ok(())
    }

    /// `reap_metric_series` distinguishes a real peer *deletion* (reap
    /// the peer's per-peer metric series — the peer ceases to exist)
    /// from reconfigure's delete-then-re-add (the peer continues to
    /// exist and keeps its series and counter history).
    pub(super) async fn delete_peer_checked(
        &mut self,
        peer: PeerKey,
        sync_config_snapshot: bool,
        next_tcp_ao: Option<&TcpAoKeyring>,
        reap_metric_series: bool,
        replacement: Option<&PeerManagerNeighborConfig>,
        stop: Option<FinalStop>,
    ) -> Result<PeerManagerNeighborConfig, PeerLifecycleError> {
        let detached = self
            .detach_peer_for_delete(
                peer,
                sync_config_snapshot,
                next_tcp_ao,
                reap_metric_series,
                replacement,
                stop,
            )
            .await?;
        Ok(self
            .delete_detached_peers(vec![detached])
            .await
            .pop()
            .expect("one detached peer settles one delete"))
    }

    /// A delete's first half: validate, settle any purge reset, and take the
    /// peer out of the table, its sessions still running. Finish it with
    /// [`Self::delete_detached_peers`], which stops the sessions of many
    /// detached peers at once. To purge-reset many peers at once, use
    /// [`Self::prepare_delete`], [`Self::purge_reset_for_delete`] and
    /// [`Self::detach_prepared`] instead.
    pub(super) async fn detach_peer_for_delete(
        &mut self,
        peer: PeerKey,
        sync_config_snapshot: bool,
        next_tcp_ao: Option<&TcpAoKeyring>,
        reap_metric_series: bool,
        replacement: Option<&PeerManagerNeighborConfig>,
        stop: Option<FinalStop>,
    ) -> Result<DetachedPeer, PeerLifecycleError> {
        let prepared = self
            .prepare_delete(peer, sync_config_snapshot, next_tcp_ao, replacement)
            .await?;
        if prepared.purge_reset {
            self.purge_one_for_delete(&prepared.peer)
                .await
                .map_err(|(error, _)| error)?;
        }
        self.detach_prepared(prepared, reap_metric_series, stop)
    }

    /// Purge-reset one prepared peer. A failure also says whether the purge
    /// took and closed the peer's pending inbound session.
    async fn purge_one_for_delete(
        &mut self,
        peer: &PeerKey,
    ) -> Result<(), (PeerLifecycleError, bool)> {
        let PurgeOutcome {
            mut results,
            retiring,
        } = self
            .purge_reset_for_delete(std::slice::from_ref(peer))
            .await;
        let closed_candidate = retiring.iter().any(|candidate| candidate.pending.is_some());
        // No other peer was purged, so nothing else is mid-reconfiguration.
        self.retire_purged_candidates(retiring).await;
        results
            .pop()
            .expect("one purge per prepared peer")
            .map_err(|error| (error, closed_candidate))
    }

    /// Validate a delete and build its next snapshot, with no effect on the
    /// peer or its sessions.
    pub(super) async fn prepare_delete(
        &mut self,
        peer: PeerKey,
        sync_config_snapshot: bool,
        next_tcp_ao: Option<&TcpAoKeyring>,
        replacement: Option<&PeerManagerNeighborConfig>,
    ) -> Result<PreparedDelete, PeerLifecycleError> {
        let address = peer.address;
        // Dynamic-range peers are not deletable through the static-neighbor
        // surface: they auto-remove when their session ends (a range delete
        // only stops future accepts). Deleting one here would permanently
        // leak its dynamic_neighbor_limit slot (the BackToIdle decrement
        // never runs for it), and the persist-failure rollback would
        // resurrect it as a persisted static neighbor. Mirrors the reshape
        // executor's dynamic guard.
        if self
            .peers
            .get(&peer)
            .is_some_and(|managed| managed.is_dynamic)
        {
            return Err(PeerLifecycleError::Precondition(format!(
                "peer {address} is a dynamic-range peer; dynamic peers are removed \
                 automatically when their session ends — delete the dynamic-neighbor \
                 range to stop future accepts"
            )));
        }
        let current_tcp_ao = self
            .peers
            .get(&peer)
            .and_then(|managed| managed.transport_config.tcp_ao.as_ref())
            .cloned();
        if current_tcp_ao
            .as_ref()
            .is_some_and(|current| next_tcp_ao != Some(current))
        {
            return Err(PeerLifecycleError::RestartRequired(format!(
                "peer {address} uses TCP-AO; protected-owner removal requires restart (live MKT deletion cannot remove the owner)"
            )));
        }

        // Build and validate the next actor-owned snapshot before the first
        // teardown effect. A discard-list change then has its own explicit
        // settlement boundary below: purge commands may be observable before
        // a later delivery failure, so those failures are reported rather
        // than mislabeled as no-effect.
        let next_config = if sync_config_snapshot {
            let mut next_config = self.current_config.clone();
            apply_config_event(
                &mut next_config,
                &ConfigEvent::NeighborDeleted {
                    peer: peer.clone(),
                    ack: None,
                },
            )
            .map_err(|error| PeerLifecycleError::Invalid(error.to_string()))?;
            Some(next_config)
        } else {
            None
        };

        // Linearize any terminal signal emitted before this operation.
        self.drain_ready_session_notifications(Some(&peer)).await;
        if !self.peers.contains_key(&peer) {
            return Err(PeerLifecycleError::NotFound(peer));
        }
        let purge_reset = replacement.is_some_and(|next| {
            self.peers.get(&peer).is_some_and(|managed| {
                managed.transport_config.discard_path_attributes.as_ref()
                    != next.discard_path_attributes.as_ref()
            })
        });
        Ok(PreparedDelete {
            peer,
            next_config,
            purge_reset,
            carry_retained: replacement.is_some(),
        })
    }

    /// Purge-reset every peer in `peers` before its delete, all at once.
    /// Per peer the pending candidate is purged before the primary.
    ///
    /// Both collision generations are fenced as retiring before a purge is
    /// enqueued, so a fast `BackToIdle` is not handled as a live restart
    /// while reconfiguration still owns the generation. A peer whose pending
    /// purge is not admitted is left untouched; one whose primary purge is
    /// not admitted keeps its old primary and config for an explicit retry,
    /// and its pending generation, which may already have purged, is taken
    /// out for [`Self::retire_purged_candidates`]. Retire those only once
    /// every peer whose purge was admitted has been detached: retiring
    /// handles every ready notification, and an installed peer's
    /// purge-driven `BackToIdle` would be handled as a live failure.
    /// Results come back in input order.
    pub(super) async fn purge_reset_for_delete(&mut self, peers: &[PeerKey]) -> PurgeOutcome {
        let mut purges = Vec::with_capacity(peers.len());
        let mut fences = Vec::with_capacity(peers.len());
        for peer in peers {
            let Some(managed) = self.peers.get(peer) else {
                fences.push(None);
                purges.push(futures::future::Either::Left(std::future::ready(Ok(()))));
                continue;
            };
            let primary_session_id = managed.session_id();
            let pending_session_id = managed
                .pending_inbound
                .as_ref()
                .map(|pending| pending.session_id);
            let primary = managed.handle().commands_sender();
            let pending = managed
                .pending_inbound
                .as_ref()
                .map(|pending| pending.handle.commands_sender());
            self.retiring_sessions
                .insert(primary_session_id, peer.clone());
            if let Some(session_id) = pending_session_id {
                self.retiring_sessions.insert(session_id, peer.clone());
            }
            fences.push(Some((primary_session_id, pending_session_id)));
            // Admission to both channels is the ownership fence: the actor
            // handles no BackToIdle while the sweep waits, and a later
            // Shutdown queues behind each PurgeReset.
            purges.push(futures::future::Either::Right(async move {
                if let Some(pending) = pending {
                    send_session_command(pending, PeerCommand::PurgeReset, "purge reset")
                        .await
                        .map_err(|error| (true, error))?;
                }
                send_session_command(primary, PeerCommand::PurgeReset, "purge reset")
                    .await
                    .map_err(|error| (false, error))
            }));
        }
        let admitted = self
            .await_session_sweep(futures::future::join_all(purges))
            .await;

        let mut results = Vec::with_capacity(peers.len());
        let mut retiring = Vec::new();
        for ((peer, fence), admission) in peers.iter().zip(fences).zip(admitted) {
            let Some((primary_session_id, pending_session_id)) = fence else {
                results.push(Err(PeerLifecycleError::NotFound(peer.clone())));
                continue;
            };
            results.push(match admission {
                Ok(()) => Ok(()),
                Err((true, error)) => {
                    self.retiring_sessions.remove(&primary_session_id);
                    if let Some(session_id) = pending_session_id {
                        self.retiring_sessions.remove(&session_id);
                    }
                    Err(PeerLifecycleError::Internal(format!(
                        "failed to purge-reset pending session for {peer}: {error}"
                    )))
                }
                Err((false, error)) => {
                    // The pending purge may already have executed. Its
                    // generation is retired deliberately, later, while the
                    // old primary and config stay owned for an explicit
                    // retry. Both stay fenced as retiring until then.
                    let pending = self
                        .peers
                        .get_mut(peer)
                        .and_then(|managed| managed.pending_inbound.take());
                    let closed = if pending.is_some() {
                        "; its pending inbound session was closed"
                    } else {
                        ""
                    };
                    retiring.push(PurgedCandidate {
                        peer: peer.clone(),
                        primary_session_id,
                        pending,
                    });
                    Err(PeerLifecycleError::Internal(format!(
                        "failed to purge-reset primary session for {peer}: {error}{closed}"
                    )))
                }
            });
        }
        PurgeOutcome { results, retiring }
    }

    /// Stop the pending generations of peers whose primary purge was not
    /// admitted, all at once while serving readiness, then handle what they
    /// reported and lift their fences. Call it once every peer whose purge
    /// was admitted has left the table.
    pub(super) async fn retire_purged_candidates(&mut self, mut retiring: Vec<PurgedCandidate>) {
        if retiring.is_empty() {
            return;
        }
        let shutdowns: Vec<_> = retiring
            .iter_mut()
            .filter_map(|candidate| {
                let address = candidate.peer.address;
                candidate.pending.take().map(|pending| async move {
                    let _ = Self::shutdown_handle_bounded_owned(
                        address,
                        "purge pending after primary delivery failure",
                        pending.handle,
                    )
                    .await;
                    pending.session_id
                })
            })
            .collect();
        let stopped = self
            .await_session_sweep(super::bounded_fan_out(shutdowns))
            .await;
        for candidate in &retiring {
            Box::pin(self.drain_ready_session_notifications(Some(&candidate.peer))).await;
            self.retiring_sessions.remove(&candidate.primary_session_id);
        }
        for session_id in stopped {
            self.retiring_sessions.remove(&session_id);
            self.unregister_session(session_id);
        }
    }

    /// Take a prepared peer out of the table, its sessions still running.
    pub(super) fn detach_prepared(
        &mut self,
        PreparedDelete {
            peer,
            next_config,
            carry_retained,
            ..
        }: PreparedDelete,
        reap_metric_series: bool,
        stop: Option<FinalStop>,
    ) -> Result<DetachedPeer, PeerLifecycleError> {
        let mut managed = self
            .peers
            .remove(&peer)
            .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
        let late_stop = managed.take_late_stop();
        let (primary, primary_session_id, mut managed) = managed.into_parts();
        if self.bmp_excluded.remove(&peer) {
            self.publish_bmp_excluded_metric();
        }
        let removed_config = Self::removed_peer_config(&peer, &managed);
        if !reap_metric_series {
            // The cell is shared with the actor: it is final once the actor
            // has joined, and the re-add reads it before starting. A
            // replacement keeps the RIB slot.
            self.detached_registrations.insert(
                peer.clone(),
                DetachedRegistration {
                    registration: primary.rib_registration_state(),
                    session_id: primary_session_id,
                    limits: ImportLimits::from(&managed.transport_config),
                    rib_peer: managed.transport_config.rib_peer.current(peer.address),
                    retained: carry_retained.then(|| primary.retained_connection_state()),
                },
            );
        }
        self.retiring_sessions
            .insert(primary_session_id, peer.clone());
        let pending = managed.pending_inbound.take();
        if let Some(pending) = &pending {
            self.retiring_sessions
                .insert(pending.session_id, peer.clone());
        }
        Ok(DetachedPeer {
            primary,
            primary_session_id,
            late_stop,
            pending,
            // A deleted peer is de-configured: its session ends for good.
            stop: stop.or(reap_metric_series.then_some(FinalStop::PeerDeconfigured)),
            settlement: DeleteSettlement {
                peer,
                next_config,
                removed_config,
                reap_metric_series,
                purge_earlier_retention: carry_retained,
            },
        })
    }

    /// A delete's second half for every peer in `detached`: stop all their
    /// sessions at once, then settle each delete in input order. Per peer the
    /// order is unchanged: the pending inbound candidate stops before the
    /// primary, and the primary is sent its [`FinalStop`] first, within the
    /// same window as its shutdown. Up to `PEER_SHUTDOWN_CONCURRENCY` peers'
    /// chains run at once ([`super::bounded_fan_out`]), so sessions that
    /// stopped draining commands cost one delete window per 64 of them, not
    /// one per peer.
    pub(super) async fn delete_detached_peers(
        &mut self,
        detached: Vec<DetachedPeer>,
    ) -> Vec<PeerManagerNeighborConfig> {
        let mut settlements = Vec::with_capacity(detached.len());
        let mut shutdowns = Vec::with_capacity(detached.len());
        for DetachedPeer {
            primary,
            primary_session_id,
            late_stop,
            pending,
            stop,
            settlement,
        } in detached
        {
            let address = settlement.peer.address;
            let purge_earlier_retention = settlement.purge_earlier_retention;
            let pending_session_id = pending.as_ref().map(|pending| pending.session_id);
            shutdowns.push(async move {
                if let Some(pending) = pending {
                    let _ = Self::shutdown_handle_bounded_owned(
                        address,
                        "delete pending inbound",
                        pending.handle,
                    )
                    .await;
                }
                Self::stop_and_shutdown_handle_until(
                    address,
                    "delete primary",
                    primary,
                    late_stop,
                    stop,
                    purge_earlier_retention,
                    tokio::time::Instant::now() + PEER_LIFECYCLE_COMMAND_TIMEOUT,
                )
                .await
            });
            settlements.push((settlement, pending_session_id, primary_session_id));
        }
        let shutdowns = self
            .await_session_sweep(super::bounded_fan_out(shutdowns))
            .await;

        let mut removed = Vec::with_capacity(settlements.len());
        for ((settlement, pending_session_id, primary_session_id), (shutdown, purged)) in
            settlements.into_iter().zip(shutdowns)
        {
            // As in `quiesce_retiring_session`: what the stopped sessions
            // reported is handled while they are still known as retiring.
            Box::pin(self.drain_ready_session_notifications(Some(&settlement.peer))).await;
            for session_id in pending_session_id.into_iter().chain([primary_session_id]) {
                self.retiring_sessions.remove(&session_id);
                self.unregister_session(session_id);
            }
            removed.push(self.settle_peer_delete(settlement, shutdown, purged));
        }
        removed
    }

    /// Refuse a new static neighbor at the address of a dynamic member that an
    /// operator disabled.
    pub(super) fn refuse_over_disabled_member(&self, peer: &PeerKey) -> Result<(), String> {
        if (self.peers.get(peer)).is_some_and(|peer| peer.is_dynamic && peer.operator_disabled) {
            return Err(format!(
                "peer {peer} is a dynamic peer that an operator disabled; enable it first, then \
                 add the static neighbor"
            ));
        }
        Ok(())
    }

    /// End the live dynamic member at `peer`, where a static neighbor is
    /// about to start: a static neighbor owns its address, so a connected
    /// member cannot refuse it, and a rollback in particular. The member goes
    /// as a deleted neighbor does, with its routes, latches and RIB identity,
    /// and gives back its BFD session and its slot under the limit. `None`
    /// when no member is live there.
    async fn end_replaced_dynamic_member(&mut self, peer: &PeerKey) -> Option<ReplacedMember> {
        if !self.peers.get(peer)?.is_dynamic {
            return None;
        }
        // The session may have reported its end already, and the member then
        // leaves by itself.
        self.drain_ready_session_notifications(Some(peer)).await;
        let managed = self.peers.get(peer)?;
        let member = ReplacedMember {
            disabled: managed.operator_disabled,
            drained: managed.advertise_graceful_shutdown,
        };
        let slot = managed.transport_config.rib_peer.clone();
        self.take_dormant_retained_dynamic(peer, slot);
        let prepared = PreparedDelete {
            peer: peer.clone(),
            next_config: None,
            purge_reset: false,
            carry_retained: false,
        };
        let detached = self.detach_prepared(prepared, true, None).ok()?;
        self.delete_detached_peers(vec![detached]).await;
        self.release_dynamic_bfd(peer);
        self.dynamic_peer_count = self.dynamic_peer_count.saturating_sub(1);
        self.refresh_dynamic_neighbor_capacity_metrics();
        info!(%peer, "dynamic peer replaced by a static neighbor");
        Some(member)
    }

    pub(super) async fn finish_stopped_peer_delete(&mut self, stopped: StoppedPeerDelete) {
        Box::pin(self.drain_ready_session_notifications(Some(&stopped.settlement.peer))).await;
        for session_id in stopped
            .pending_session_id
            .into_iter()
            .chain([stopped.primary_session_id])
        {
            self.retiring_sessions.remove(&session_id);
            self.unregister_session(session_id);
        }
        self.settle_peer_delete(stopped.settlement, stopped.shutdown, stopped.purged);
    }

    /// End the earlier retention a replacement stop never reached. The actor
    /// has joined, so the detach-time cell is final: an actor that never
    /// processed the replacement command cannot have created stop retention,
    /// which is behind that same command. The end keeps the RIB's ordering
    /// behind the predecessor's hand-off and ahead of the successor's
    /// `PeerUp`.
    fn end_unreached_replacement_retention(&mut self, peer: &PeerKey) {
        let Some(detached) = self.detached_registrations.get(peer) else {
            return;
        };
        let Some(retained) = detached.retained.as_ref() else {
            return;
        };
        let Some(session_id) = retained.take() else {
            return;
        };
        info!(
            %peer,
            session_id,
            "replacement stop did not reach its actor; ending the joined final retention here"
        );
        detached.registration.enqueue_retained_purge(
            self.rib_for(peer),
            detached.rib_peer,
            session_id,
        );
    }

    fn settle_peer_delete(
        &mut self,
        DeleteSettlement {
            peer,
            next_config,
            mut removed_config,
            reap_metric_series,
            purge_earlier_retention: replacement,
        }: DeleteSettlement,
        shutdown: PeerShutdownOutcome,
        purged: bool,
    ) -> PeerManagerNeighborConfig {
        if replacement && !purged {
            self.end_unreached_replacement_retention(&peer);
        }
        if reap_metric_series {
            // Authoritative deletion: clear both incident maps, carrying them on
            // the returned prior so a rollback re-add restores them.
            let mut max_prefix_latch = self.remove_max_prefix_latch(&peer);
            // Enabled when detached, so this latch came from a notice the
            // stopping session sent after it left `peers`, where the
            // configured duration could not be read.
            if removed_config.restore_admin_enabled == Some(true)
                && let Some(latch) = &mut max_prefix_latch
            {
                latch.deadline = removed_config.max_prefix_restart_seconds.map(|seconds| {
                    tokio::time::Instant::now() + std::time::Duration::from_secs(seconds.into())
                });
            }
            let session_crashes = self
                .take_session_crashes(&peer)
                .map(super::notifications::SessionCrashes::into_restore);
            if max_prefix_latch.is_some() || session_crashes.is_some() {
                removed_config.restore_deleted_incidents =
                    Some(Box::new(RestoreDeletedIncidents {
                        max_prefix_latch,
                        session_crashes,
                    }));
            }
        }
        if shutdown.joined() {
            info!(peer = %peer.log_name(), "peer deleted");
        }
        // ADR-0137: a gate kept for this peer past its neighbor's removal is
        // pruned once the session is gone.
        if self
            .conditional_advertisements
            .attachments
            .contains_key(&peer.rib_endpoint())
        {
            self.conditional_reconcile_pending = true;
        }

        let peer_for_reap = peer.clone();
        if let Some(next_config) = next_config {
            self.replace_current_config(next_config);
        }

        // A BGP replacement is not a BFD disable. The add publishes the
        // resulting admin state; draining here would erase a failure hold
        // and start a fresh BFD session even for a hold-time edit.
        if !replacement {
            self.set_bfd_peer_disabled(&peer, true);
        }

        // Operator rule: reap per-peer runtime/state metrics for
        // *deleted* peers only — never on a session flap (the session
        // task records its final transitions before bounded shutdown
        // joins or aborts-and-awaits it, so this runs after the last
        // transport-side emission).
        if reap_metric_series {
            self.reap_deleted_peer_metric_series_for_key(&peer_for_reap);
        }
        self.recheck_refused_bindings();
        removed_config
    }

    /// The lifetime counter block for `peer`: its retained block, or a new
    /// one that [`Self::retain_neighbor_counters`] keeps once the neighbor
    /// is installed, so a refused accept leaves nothing behind.
    pub(super) fn neighbor_counters_for(
        &self,
        peer: &PeerKey,
    ) -> rustbgpd_transport::NeighborCounters {
        self.neighbor_counters
            .get(peer)
            .cloned()
            .unwrap_or_default()
    }

    /// Keep the installed neighbor's counter block and RIB identity slot
    /// until it is deleted.
    pub(super) fn retain_neighbor_counters(&mut self, peer: &PeerKey) {
        if let Some(managed) = self.peers.get(peer) {
            self.neighbor_counters.insert(
                peer.clone(),
                managed.transport_config.neighbor_counters.clone(),
            );
            self.rib_peers
                .insert(peer.clone(), managed.transport_config.rib_peer.clone());
        }
    }

    /// Seed the RIB identities the daemon allocated for its startup
    /// neighbors, so the RIB's startup waiters and the sessions agree.
    #[must_use]
    pub(crate) fn with_rib_peers(
        mut self,
        peers: impl IntoIterator<Item = (PeerKey, rustbgpd_transport::RibPeerSlot)>,
    ) -> Self {
        self.rib_peers.extend(peers);
        self
    }

    /// Seed the planned restart's static roster: the startup neighbors with
    /// Graceful Restart, the same filter that names the RIB's deferral
    /// waiters.
    #[must_use]
    pub(crate) fn with_planned_restart_peers(
        mut self,
        neighbors: &[crate::config::ResolvedNeighbor],
    ) -> Self {
        self.planned_restart_peers
            .extend(
                crate::planned_restart_neighbors(neighbors).map(|transport| {
                    PeerKey::new(
                        transport.remote_addr.ip(),
                        transport.peer_interface.clone(),
                        transport.vrf.clone(),
                    )
                }),
            );
        self
    }

    /// The RIB identity slot for a static neighbor: its retained (or seeded)
    /// slot, or a newly allocated handle, flagged as new so a refused add can
    /// release it.
    /// An interface-only neighbor's handle labels by its interface.
    fn static_rib_peer_slot(
        &self,
        peer: &PeerKey,
        interface_only: bool,
        replaces_retained: bool,
    ) -> (rustbgpd_transport::RibPeerSlot, bool) {
        if let Some(slot) = self.rib_peers.get(peer).filter(|_| !replaces_retained) {
            return (slot.clone(), false);
        }
        let endpoint = rustbgpd_rib::PeerEndpoint::new(
            peer.address,
            peer.interface.as_deref(),
            peer.vrf.as_deref(),
        );
        let handle = if interface_only {
            PeerId::allocate_interface_only(endpoint)
        } else {
            PeerId::allocate(endpoint)
        };
        (rustbgpd_transport::RibPeerSlot::assigned(handle), true)
    }

    /// Whether `interface` belongs to a configured interface-only neighbor
    /// (ADR-0142), which owns it: no static neighbor may share it, so a peer
    /// scoped to it is that neighbor's learned endpoint.
    pub(super) fn interface_only_owns(&self, interface: Option<&str>) -> bool {
        interface.is_some_and(|interface| {
            self.current_config
                .neighbors
                .interface_only_on(interface)
                .is_some()
        })
    }

    /// The `peer` metric label of `peer`, the value its session emits:
    /// `interface:<name>` for an interface-only neighbor's learned endpoint,
    /// else the key's own label.
    pub(super) fn peer_metric_label(&self, peer: &PeerKey) -> String {
        match peer.interface.as_deref() {
            Some(interface) if self.interface_only_owns(Some(interface)) => {
                rustbgpd_telemetry::interface_peer_label(interface)
            }
            _ => peer.label(),
        }
    }

    /// The handle the neighbor's sessions use in the RIB: its allocated one,
    /// or [`PeerId::UNASSIGNED`] while a dynamic neighbor has none yet (its
    /// OPEN has not validated) or for an unknown neighbor, which names no
    /// RIB state.
    pub(super) fn rib_peer_of(&self, peer: &PeerKey) -> PeerId {
        self.rib_peers
            .get(peer)
            .or_else(|| {
                self.peers
                    .get(peer)
                    .map(|managed| &managed.transport_config.rib_peer)
            })
            .map_or(PeerId::UNASSIGNED, |slot| slot.current(peer.address))
    }

    /// Release a handle the RIB never learned of (a refused add). Queued
    /// behind anything a session might have sent, like a deletion's release,
    /// without waiting for mailbox room.
    pub(super) fn release_unused_rib_peer(&mut self, peer: PeerId) {
        if self
            .defer_rib_update_in(
                super::vrf_of(peer).as_deref(),
                None,
                RibUpdate::ReleasePeer { peer },
            )
            .is_err()
        {
            // The RIB is gone, so nothing can still name the handle.
            let _ = peer.release();
        }
    }

    /// Remove a deleted peer's per-peer metric series.
    ///
    /// Every emission site — transport session, RIB manager, BFD
    /// runtime — labels `peer` with the neighbor's one value (the bare
    /// address, or `addr%if` for a link-local neighbor), so one reap
    /// covers them all. Call only after the peer has been removed from
    /// `self.peers` and its session task joined or was aborted and
    /// awaited by bounded shutdown.
    ///
    /// Never waits for the RIB: a full mailbox defers the deletion's
    /// `PeerDeleted` and `ReleasePeer`, in order, behind every update queued
    /// before them. Every later update this actor sends through the ordered
    /// path goes behind them, and no session starts at the label they reap
    /// before they are admitted. The direct round trips (policy,
    /// conditional-advertisement, owner publication, outbound refresh,
    /// dampening barrier, BMP and retention queries) may be admitted first:
    /// they name live or retained handles or RIB-wide state. Two come close
    /// to a deleted handle. The spawned retention query can ask about a
    /// retained neighbor deleted after it was sent, and
    /// `finish_retention_pass` drops that answer. An interface-only
    /// neighbor's handle, kept across endpoints (`keep_series`), is reused
    /// by a `RebindPeer` sent directly, and only once no cleanup under its
    /// interface's label is queued, so its deletion has been admitted.
    pub(super) fn reap_deleted_peer_metric_series_for_key(&mut self, peer: &PeerKey) {
        // A deleted neighbor's counters end with it; a re-add starts at 0.
        self.neighbor_counters.remove(peer);
        // Its RIB handle, and with it the deferral waiter, ends here: a
        // re-added neighbor is not part of the planned restart.
        self.planned_restart_peers.remove(peer);
        self.detached_registrations.remove(peer);
        // A peer installed without a retained slot (a test harness peer)
        // ran on its standalone slot, which is its address's pinned handle.
        let rib_peer = self.rib_peers.remove(peer).map_or_else(
            || PeerId::from_addr(peer.address),
            |slot| slot.current(peer.address),
        );
        // An interface-only neighbor's endpoint is labelled by its interface.
        // Leaving it for the next endpoint keeps the neighbor's series; only
        // removing its stanza ends them.
        let owner = self.unnumbered_owner_of(peer).map(str::to_owned);
        let retained = owner.as_deref().and_then(|name| {
            self.current_config
                .neighbors
                .interface_only_on(name)
                .map(|neighbor| (name, neighbor))
        });
        let keep_series = retained.is_some();
        if let Some((name, neighbor)) = retained
            && !self.config_snapshot_staged
        {
            self.publish_unbound_metrics(name, neighbor);
        }
        let peer_label = owner
            .as_deref()
            .map_or_else(|| peer.label(), rustbgpd_telemetry::interface_peer_label);
        let removed = match self.unnumbered_presence_reason(peer) {
            Some(reason) => format!("peer {peer} removed: {reason}"),
            None => format!("peer {peer} removed"),
        };
        self.publish_peer_lifecycle_event(peer, SessionLifecycleEventType::PeerRemoved, removed);
        if !keep_series {
            self.metrics
                .reap_peer_identity_series(&peer_label, peer.interface.as_deref().unwrap_or(""));
            self.metrics.reap_peer_series(&peer_label);
        }
        // A neighbor that never reached the RIB (a dynamic one whose OPEN
        // never validated) has no handle and no RIB state.
        if rib_peer != PeerId::UNASSIGNED {
            // The RIB manager emits bare-address series from its own
            // task; this marker is queued behind the session's final
            // `PeerDown`, so the RIB manager reaps its own families again
            // *after* its teardown emissions instead of racing them. It
            // leaves the families reaped above, which a neighbor re-added
            // at the address may emit before the RIB gets here. Send
            // failure means the RIB manager is gone (daemon shutdown).
            let _ = self.defer_rib_update_in(
                peer.vrf.as_deref(),
                Some(peer_label.clone()),
                RibUpdate::PeerDeleted {
                    peer: rib_peer,
                    label: Some(peer_label.as_str().into()),
                    keep_series,
                },
            );
            // An interface-only neighbor keeps its handle across endpoints;
            // any other deletion returns it, after the cleanup above, so a
            // re-added neighbor gets a new one and late messages are dropped.
            if !self.unnumbered_holds(rib_peer) {
                let _ = self.defer_rib_update_in(
                    peer.vrf.as_deref(),
                    Some(peer_label),
                    RibUpdate::ReleasePeer { peer: rib_peer },
                );
            }
        }
    }

    /// What holds `peer` down until an explicit operator enable: a
    /// max-prefix latch, a session-crash latch, or a dampening capacity block.
    /// A config change that asks for the peer enabled leaves it down.
    pub(super) fn explicit_enable_hold(&self, peer: &PeerKey) -> Option<&'static str> {
        if self.max_prefix_latches.contains_key(peer) {
            Some("max-prefix latch")
        } else if self.session_crash_latched(peer) {
            Some("session-crash latch")
        } else if self.peers.get(peer).is_some_and(|managed| {
            managed
                .transport_config
                .dampening_admission
                .as_ref()
                .is_some_and(rustbgpd_rib::dampening::DampeningAdmission::is_blocked)
        }) {
            Some("dampening capacity block")
        } else {
            None
        }
    }

    /// The admin state a reload or reshape must apply to `managed` for `next`,
    /// or `None` to keep the runtime state.
    ///
    /// The config's `admin_down` is the boot truth, but on a live peer only a
    /// change to it acts: setting it disables the peer and clearing it enables
    /// the peer. While it is unchanged, the transient runtime
    /// `enable`/`disable` toggle (ADR-0043) carries over, so an operator enable
    /// of a config-down peer lasts until restart or a reload that changes the
    /// key. An aborted or expired transaction is no request to enable the
    /// peer, so one that an operator disabled stays disabled.
    ///
    /// A replayed rollback prior ([`Self::removed_peer_config`]) carries the
    /// admin state captured before the forward step and restores exactly that
    /// state, so compensation leaves an earlier runtime toggle intact. The peer
    /// manager replaces it when an operator toggled the peer after the capture.
    pub(super) fn config_admin_enable(
        &self,
        managed: &ManagedPeerState,
        next: &PeerManagerNeighborConfig,
    ) -> Option<bool> {
        if let Some(enabled) = next.restore_admin_enabled {
            return Some(enabled);
        }
        let next_down = next.admin_down.is_some();
        (managed.admin_down.is_some() != next_down).then(|| {
            let peer = next.key();
            !next_down && !self.undo_keeps_disabled(&peer)
        })
    }

    /// The hold that keeps `peer` down although `config` asks for it enabled,
    /// on the in-place path. A forward change (not a rollback replay) logs it;
    /// a rebuild logs it from `add_peer_impl`.
    fn hold_against_config_enable(
        &self,
        peer: &PeerKey,
        config: &PeerManagerNeighborConfig,
    ) -> Option<&'static str> {
        let asks = self
            .peers
            .get(peer)
            .and_then(|managed| self.config_admin_enable(managed, config))
            == Some(true);
        let hold = self.explicit_enable_hold(peer).filter(|_| asks)?;
        if config.restore_admin_enabled.is_none() {
            warn_config_enable_held(peer, hold);
        }
        Some(hold)
    }

    /// An explicit operator enable: it also ends a max-prefix latch and
    /// forgets the peer's session-task crashes.
    pub(super) async fn enable_peer(&mut self, peer: PeerKey) -> Result<(), PeerLifecycleError> {
        self.start_enabled_peer(peer, EnableSource::Operator).await
    }

    /// Only an operator enable clears the peer's incident records.
    async fn start_enabled_peer(
        &mut self,
        peer: PeerKey,
        source: EnableSource,
    ) -> Result<(), PeerLifecycleError> {
        if self.peers.get(&peer).is_some_and(|managed| {
            managed
                .transport_config
                .dampening_admission
                .as_ref()
                .is_some_and(rustbgpd_rib::dampening::DampeningAdmission::is_blocked)
        }) {
            return Err(PeerLifecycleError::Precondition(
                "dampening capacity recovery requires an owned explicit enable".into(),
            ));
        }
        // ADR-0086: a dynamic peer exists only while a range admits it. Its
        // release normally follows the range's removal; until then, enable
        // must not restart a peer no configured range covers.
        if self.peers.get(&peer).is_some_and(|managed| {
            managed.is_dynamic && !self.dynamic_peer_still_allowed_by_current_ranges(managed)
        }) {
            return Err(PeerLifecycleError::Precondition(format!(
                "peer {peer} is a dynamic-range peer and no configured dynamic-neighbor range \
                 admits it any more"
            )));
        }
        // ADR-0067 step 4b: re-enabling a strict peer must re-apply the withhold
        // — start BGP only if BFD is already Up, else withhold until it is.
        // (A freshly-restarted BFD session begins Down with no transition, so an
        // unconditional start here would establish BGP with BFD down.)
        let withhold = self.bfd_should_withhold(&peer);
        let stopped = self.unnumbered_stopped(&peer);
        let Some(managed) = self.peers.get(&peer) else {
            return Err(PeerLifecycleError::NotFound(peer));
        };
        let commands = (!withhold).then(|| managed.handle().commands_sender());
        let mut late_stop = self.peers.late_stop_mut(&peer).and_then(Option::take);
        let start = async {
            // Being next in line is not enough: when room for both appears at
            // once, the later sender can enqueue first. No start, BFD's
            // included, may overtake the stop.
            if let Some(stop) = &mut late_stop {
                // Rollback can retract the rejected change's Stop. Tokio's
                // send is cancel-safe: only a cancelled join proves the
                // session never took it. A completed send still needs Start.
                if source == EnableSource::Rollback {
                    stop.abort();
                }
                if let Err(error) = stop.await
                    && source == EnableSource::Rollback
                    && error.is_cancelled()
                {
                    return Ok(true);
                }
            }
            match commands {
                Some(commands) => (commands.send(PeerCommand::Start).await)
                    .map(|()| false)
                    .map_err(|_| PeerCommandError::SessionExited),
                None => Ok(false),
            }
        };
        let started = self
            .await_session_sweep(tokio::time::timeout(PEER_LIFECYCLE_COMMAND_TIMEOUT, start))
            .await
            .unwrap_or(Err(PeerCommandError::TimedOut {
                operation: "start",
                deadline: PEER_LIFECYCLE_COMMAND_TIMEOUT,
            }));
        if let Some(late) = self.peers.late_stop_mut(&peer) {
            *late = late_stop.filter(|stop| !stop.is_finished());
        }
        let retracted = match started {
            Ok(retracted) => retracted,
            // An interface-only neighbor's stopped peer has no task to
            // start: the session that replaces it, at a new binding or
            // from an inbound connection, takes the enabled state.
            Err(PeerCommandError::SessionExited) if stopped => false,
            Err(e) => {
                return Err(PeerLifecycleError::Unavailable(format!(
                    "failed to start peer: {e}; nothing changed, retry"
                )));
            }
        };
        // Enable is the sole recovery operation for a max-prefix shutdown.
        // Clear the manager-owned error only after the session accepted Start,
        // so a failed command cannot accidentally reopen passive acceptance.
        let managed = self.peers.get_mut(&peer).expect("enable owns the peer");
        managed.enabled = true;
        managed.operator_disabled = false;
        self.publish_peer_admin_enabled_metric(&peer, true);
        if source == EnableSource::Operator {
            self.remove_max_prefix_latch(&peer);
            // Enable is also the recovery from a session-crash latch.
            self.clear_session_crashes(&peer);
            self.publish_session_crash_latched_metric(&peer);
        }
        self.publish_peer_lifecycle_event(
            &peer,
            SessionLifecycleEventType::PeerEnabled,
            format!("peer {} enabled", peer.log_name()),
        );
        if retracted {
            // The session never stopped, so a stop from elsewhere is still
            // owed. BFD keeps its own retry (`set_bfd_peer_disabled`).
            self.owe_link_check(&peer);
        }
        // Re-arm this peer's BFD session in the desired set.
        self.set_bfd_peer_disabled(&peer, false);
        if withhold {
            // The session can still be up, with the disable's `Stop` queued.
            self.recheck_bfd_permission(&peer);
            info!(peer = %peer.log_name(), "BFD — withholding BGP until BFD permits it (re-enable)");
        } else if !retracted {
            self.bfd_start_admitted(&peer);
        }
        info!(peer = %peer.log_name(), "peer enabled");
        Ok(())
    }

    /// Disable `peer` and stop its session. The session gets
    /// [`PEER_LIFECYCLE_COMMAND_TIMEOUT`] to make room for the `Stop`. After
    /// that the `Stop` stays in line, a later enable waits for it, and the
    /// caller gets `DeadlineExceeded`: the peer is disabled and its session
    /// has not stopped yet. A later session has a queue of its own, so the
    /// `Stop` can only reach this one.
    pub(super) async fn disable_peer(
        &mut self,
        peer: PeerKey,
        reason: Option<bytes::Bytes>,
    ) -> Result<(), PeerLifecycleError> {
        if self.disable_peer_inner(&peer, reason, true).await? {
            return Err(PeerLifecycleError::DeadlineExceeded(format!(
                "peer {peer} is disabled, but its session has not taken the stop yet"
            )));
        }
        Ok(())
    }

    /// Return whether the primary's Stop is still waiting for queue space.
    /// Only the operator command waits for admission, never a reload sweep.
    async fn disable_peer_inner(
        &mut self,
        peer: &PeerKey,
        reason: Option<bytes::Bytes>,
        operator: bool,
    ) -> Result<bool, PeerLifecycleError> {
        let pending = {
            let managed = self
                .peers
                .get_mut(peer)
                .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
            managed.enabled = false;
            managed.operator_disabled = true;
            managed.pending_inbound.take()
        };
        // Only a live peer took the disable. Commit it before any await:
        // neither a late Stop nor a closed queue undoes the operator's choice.
        self.invalidate_max_prefix_restart(peer);
        if operator {
            self.note_operator_admin(peer.clone(), false);
        }
        self.publish_peer_admin_enabled_metric(peer, false);
        // A staged reload publishes the final overlay at commit or rollback.
        self.set_bfd_peer_disabled(peer, true);
        if let Some(pending) = pending {
            let _ = self
                .quiesce_retiring_session(
                    peer,
                    pending.session_id,
                    pending.handle,
                    "disable pending inbound",
                    false,
                )
                .await;
        }
        let stopped = self.unnumbered_stopped(peer);
        let managed = self
            .peers
            .get(peer)
            .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
        let commands = managed.handle().commands_sender();
        let mut stop = Box::pin(async move { commands.send(PeerCommand::disable(reason)).await });
        let sent = if operator {
            self.await_session_sweep(tokio::time::timeout(
                PEER_LIFECYCLE_COMMAND_TIMEOUT,
                &mut stop,
            ))
            .await
            .ok()
        } else {
            // Poll once to claim a place in line. Exhausting the task's
            // cooperative budget must not make a free queue look full.
            tokio::task::unconstrained(stop.as_mut()).now_or_never()
        };
        let (pending, stop_error) = match sent {
            Some(Ok(())) => (false, None),
            // An interface-only neighbor's stopped peer is already stopped.
            Some(Err(_)) if stopped => (false, None),
            Some(Err(_)) => (
                false,
                Some(PeerLifecycleError::Internal(format!(
                    "peer {peer} is disabled, but its session had already ended"
                ))),
            ),
            None => {
                if !self.peers.late_stop_pending(peer)
                    && let Some(late) = self.peers.late_stop_mut(peer)
                {
                    *late = Some(tokio::spawn(async move { drop(stop.await) }));
                }
                warn!(%peer, "peer disabled, but its session has not taken the stop yet; it stays up until it does");
                (true, None)
            }
        };
        // Admin state and metrics have committed even when the Stop failed or
        // stayed queued; publish the failure reason and release any dynamic
        // member before returning.
        self.publish_peer_lifecycle_event(
            peer,
            SessionLifecycleEventType::PeerDisabled,
            format!("peer {} disabled", peer.log_name()),
        );
        self.mark_unadmitted_disabled_dynamic(peer);
        if let Some(error) = stop_error {
            return Err(error);
        }
        if !pending {
            info!(peer = %peer.log_name(), "peer disabled");
        }
        Ok(pending)
    }

    /// Operator session reset: Cease/Administrative Reset with the optional
    /// shutdown communication. A static active-open peer reconnects on its
    /// normal schedule; an accepted dynamic peer follows the ordinary
    /// `BackToIdle` removal path and must be re-established by the remote.
    /// The peer's enable/disable state is untouched, so a disabled peer is
    /// rejected instead of silently bounced.
    pub(super) async fn reset_peer(
        &mut self,
        peer: PeerKey,
        reason: Option<bytes::Bytes>,
    ) -> Result<(), PeerLifecycleError> {
        let pending = {
            let managed = self
                .peers
                .get_mut(&peer)
                .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
            if !managed.enabled {
                return Err(PeerLifecycleError::RestartRequired(format!(
                    "peer {peer} is administratively disabled; enable it before resetting"
                )));
            }
            managed.pending_inbound.take()
        };
        let effect = if pending.is_some() {
            "its pending inbound connection was closed, its session was not reset"
        } else {
            "nothing changed"
        };
        if let Some(pending) = pending {
            let _ = self
                .quiesce_retiring_session(
                    &peer,
                    pending.session_id,
                    pending.handle,
                    "administrative reset pending inbound",
                    false,
                )
                .await;
        }
        let managed = self
            .peers
            .get(&peer)
            .ok_or_else(|| PeerLifecycleError::NotFound(peer.clone()))?;
        let commands = managed.handle().commands_sender();
        self.await_session_sweep(send_session_command(
            commands,
            PeerCommand::AdministrativeReset { reason },
            "administrative reset",
        ))
        .await
        .map_err(|e| {
            PeerLifecycleError::Unavailable(format!("failed to reset peer: {e}; {effect}; retry"))
        })?;
        info!(peer = %peer.log_name(), "peer reset");
        Ok(())
    }

    /// Reset every enabled neighbor of `vrf`.
    pub(super) async fn reset_vrf(&mut self, vrf: &str) {
        let peers: Vec<_> = (self.peers.iter())
            .filter(|(peer, managed)| peer.vrf.as_deref() == Some(vrf) && managed.enabled)
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in peers {
            if let Err(error) = self.reset_peer(peer.clone(), None).await {
                warn!(%peer, %error, "could not reset a neighbor whose VRF device is new");
            }
        }
    }

    /// RFC 8326 graceful-shutdown initiator: toggle `GRACEFUL_SHUTDOWN`
    /// community attachment for one peer (`Some(addr)`) or every peer
    /// (`None`), including the intent held for neighbors between sessions.
    ///
    /// Three steps, each taken for every target before the next, so the
    /// toggle is observable on the wire AND survives session restart:
    ///
    /// 1. **Update desired state on `ManagedPeer`** — survives session
    ///    restart so a flap mid-maintenance doesn't silently drop the
    ///    toggle.
    /// 2. **Send the live-session command** — flips the per-session
    ///    bool; the next outbound advertise carries (or stops carrying)
    ///    the community. Every session is told at once under one shared
    ///    deadline. A command that times out before the session claims it is
    ///    withdrawn (`CommandTicket`), so the session keeps its old setting
    ///    until a retry or its next session; one the session already claimed
    ///    settles synchronously so it lands in step 3.
    /// 3. **Queue `RibUpdate::RefreshPeerOutbound`** for every peer whose
    ///    session acknowledged — forces re-emission of routes already in
    ///    `AdjRibOut` so the wire form updates without waiting for an
    ///    unrelated RIB event. Because timed-out commands are withdrawn, a
    ///    live session never activates the new setting without entering this
    ///    step. The refresher waits for each acceptance before submitting
    ///    the next request, but can wait for several replays to finish at
    ///    once. The toggle reply does not wait for them: refresh failures
    ///    are logged, not returned.
    ///
    /// `Some(peer)` for a missing peer surfaces as `SetGshutError::PeerNotFound`
    /// so callers can distinguish that from a session failure.
    /// Per-peer session failures aggregate into `Internal`. The
    /// authoritative state is updated even when the live-session
    /// command fails — the toggle takes effect on the next
    /// session spawn regardless.
    pub(super) async fn set_graceful_shutdown(
        &mut self,
        peer: Option<PeerKey>,
        enabled: bool,
    ) -> Result<(), SetGshutError> {
        if peer.is_none() {
            // A neighbor between sessions holds its intent for its next
            // peer: a dynamic neighbor's dead-letter entry and an unbound
            // interface-only neighbor's port, bound before or not. An
            // all-peers toggle reaches them too. Otherwise a clear lets the
            // neighbor reconnect advertising GRACEFUL_SHUTDOWN with no peer
            // left to clear it by name, and a set lets it connect undrained
            // during the maintenance window. A dynamic neighbor with no
            // dead-letter entry has nothing held; its next accept starts
            // without the intent.
            for held in self.dead_lettered_pending.values_mut() {
                held.graceful_shutdown = enabled;
            }
            self.note_trial_graceful_shutdown(enabled);
            if let Some(unnumbered) = self.unnumbered.as_mut() {
                // A staged deletion keeps its port until the commit, so one
                // that is undone still needs the toggle.
                let staged = self.staged_snapshot_prior.as_deref();
                unnumbered.set_held_graceful_shutdown(enabled, |name| {
                    std::iter::once(&self.current_config)
                        .chain(staged)
                        .any(|config| config.neighbors.interface_only_on(name).is_some())
                });
            }
        }
        let targets: Vec<PeerKey> = match peer {
            Some(peer) => {
                if !self.peers.contains_key(&peer) {
                    return Err(SetGshutError::PeerNotFound(peer));
                }
                if let Some(prior) = self
                    .limit_trial
                    .as_mut()
                    .and_then(|trial| trial.deleted.get_mut(&peer))
                {
                    prior.restore_graceful_shutdown = enabled;
                }
                // Only an undo brings back what is saved beside a live member.
                if self.peers[&peer].is_dynamic
                    && let Some(saved) = self.dead_lettered_pending.get_mut(&peer.address)
                {
                    saved.graceful_shutdown = enabled;
                }
                vec![peer]
            }
            None => self.peers.keys().cloned().collect(),
        };

        // (1) Update authoritative state on ManagedPeer and the handle's
        // shared atomic before sending the command, so a reconnect within the
        // same session task (TCP flap or disable/enable) picks it up on
        // Established, while a live Established session changes only if it
        // claims the command below. Storing before sending guarantees
        // Established never overwrites an applied command with an older value.
        let mut toggles = Vec::with_capacity(targets.len());
        for peer in &targets {
            // Targets were read from the table with no await since.
            let handle = self.peers[peer].handle();
            handle.set_desired_graceful_shutdown(enabled);
            let commands = handle.commands_sender();
            if let Some(managed) = self.peers.get_mut(peer) {
                managed.advertise_graceful_shutdown = enabled;
            }
            toggles.push(PeerHandle::update_graceful_shutdown_with(
                commands,
                enabled,
                PEER_POLICY_UPDATE_TIMEOUT,
            ));
        }

        // (2) Tell every live session at once, best-effort. If a session
        // task is wedged or already restarting, the new session will pick
        // up the toggle from ManagedPeer at spawn time.
        let acks = self
            .await_session_sweep(futures::future::join_all(toggles))
            .await;
        let mut failures: Vec<String> = Vec::new();
        let mut acknowledged = Vec::with_capacity(targets.len());
        for (peer, ack) in targets.iter().zip(acks) {
            match ack {
                Ok(()) => acknowledged.push(peer.clone()),
                Err(e) => {
                    warn!(
                        peer = %peer.log_name(),
                        enabled,
                        error = %e,
                        "failed to toggle graceful-shutdown on live peer session — \
                         desired state stored, will apply on next session"
                    );
                    failures.push(format!("{}: session: {e}", peer.address));
                }
            }
        }

        // (3) Force re-emission of already-advertised routes so the toggle
        // is visible on the wire without waiting for an unrelated RIB event,
        // for every peer whose session acknowledged, each after its own
        // toggle. The refresher runs off this actor, so the operator's
        // reply does not wait for it.
        if !acknowledged.is_empty() {
            let peers = acknowledged
                .iter()
                .map(|peer| self.rib_peer_of(peer))
                .collect();
            self.request_outbound_refresh(peers);
        }

        if failures.is_empty() {
            info!(
                count = targets.len(),
                enabled, "RFC 8326 graceful-shutdown toggled on peer set"
            );
            Ok(())
        } else {
            Err(SetGshutError::Unavailable(format!(
                "the graceful-shutdown setting is stored, but {} of {} {} did not take it: {}. \
                 Repeating the call is safe; without a repeat, a session uses the setting from \
                 its next start",
                failures.len(),
                targets.len(),
                if targets.len() == 1 { "peer" } else { "peers" },
                failures.join("; ")
            )))
        }
    }

    /// [`Self::soft_reset_in_reporting_delivery`] without the delivery detail.
    #[cfg(test)]
    pub(super) async fn soft_reset_in(
        &mut self,
        peer: PeerKey,
        families: Vec<(Afi, Safi)>,
    ) -> Result<(), PeerLifecycleError> {
        self.soft_reset_in_reporting_delivery(peer, families, false)
            .await
            .map_err(|failure| failure.error)
    }

    /// Refresh admission and acknowledgement share one `RIB_REPLY_TIMEOUT`
    /// deadline. Finish an already-admitted read before returning, even if
    /// that deadline expires meanwhile. Both halves run under
    /// `await_with_readiness`, so readiness is served while the mailbox is
    /// full or the reply is pending. Keep transport failures separate from
    /// the RIB's result: callers retain their existing partial-effect
    /// semantics.
    async fn refresh_peer_outbound_in_rib(
        &mut self,
        peer: &PeerKey,
    ) -> Result<Result<(), RibCommandError>, String> {
        let bound = super::RIB_REPLY_TIMEOUT;
        let deadline = tokio::time::Instant::now() + bound;
        let rib_peer = self.rib_peer_of(peer);
        let timed_out = || format!("outbound refresh for peer {peer} timed out after {bound:?}");
        let rib_tx = self.rib_for(peer);
        let round_trip = async {
            let permit = rib_tx.reserve().await.map_err(|_| {
                format!("RIB channel closed before outbound refresh for peer {peer}")
            })?;
            // Never admit after the absolute deadline when capacity returns
            // during read servicing.
            if tokio::time::Instant::now() >= deadline {
                return Err(timed_out());
            }
            let (reply, response) = oneshot::channel();
            permit.send(RibUpdate::OperatorRefreshOutbound {
                peer: rib_peer,
                reply,
            });
            response
                .await
                .map_err(|_| format!("RIB dropped reply for outbound refresh of peer {peer}"))
        };
        let bounded = async {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => Err(timed_out()),
                result = round_trip => result,
            }
        };
        self.await_with_readiness(bounded, OperatorReadAdmission::Served)
            .await
    }

    /// Wait until the RIB has handled the IPv6 unlock of `peer`, the last
    /// neighbor this edit gave a first IPv6 next hop. Only then does the next
    /// neighbor queue its own, so other sessions' messages get in between, as
    /// with the outbound refresher. The RIB may send part of a large table
    /// after its unlock; that part is not awaited. The query only marks the
    /// place in the RIB's queue; its answer is not used. This is pacing alone:
    /// a closed RIB, a neighbor without a session and the limit all mean "go
    /// on". It is best effort while the RIB's queue is full: an unlock that
    /// waits behind peer input its session holds can be passed by the query.
    ///
    /// The whole edit shares one [`super::RIB_BATCH_REPLY_TIMEOUT`] of wall
    /// time from its first wait, reads served meanwhile included; past it, the
    /// remaining tables queue at once. Readiness probes stay served throughout;
    /// ordinary operator reads follow `operator_reads`.
    async fn pace_ipv6_unlock(
        &mut self,
        peer: PeerId,
        window: &mut super::policy::CleanStateQueryWindow,
        operator_reads: OperatorReadAdmission,
    ) {
        let now = tokio::time::Instant::now();
        let ends = *window
            .unlock_pacing_ends
            .get_or_insert(now + super::RIB_BATCH_REPLY_TIMEOUT);
        if now >= ends {
            return;
        }
        let rib_tx = self.rib_of(peer);
        let turn = async move {
            let (reply, done) = oneshot::channel();
            let query = RibUpdate::QueryInstalledExportChain { peer, reply };
            if rib_tx.send(query).await.is_ok() {
                let _ = done.await;
            }
        };
        // The limit is polled first, so nothing is sent after a read that
        // outlasted it.
        let bounded = async {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(ends) => false,
                () = turn => true,
            }
        };
        if !self.await_with_readiness(bounded, operator_reads).await {
            warn!(
                "the RIB is slow: the edit's remaining neighbors no longer wait for each other's \
                 IPv6 table"
            );
        }
    }

    /// Queue a forced outbound refresh for `peers` on the outbound refresher,
    /// started on first use.
    fn request_outbound_refresh(&mut self, peers: Vec<PeerId>) {
        let mut tables: BTreeMap<_, Vec<PeerId>> = BTreeMap::new();
        for peer in peers {
            tables.entry(super::vrf_of(peer)).or_default().push(peer);
        }
        for (vrf, peers) in tables {
            let (rib_tx, refresher) = match &vrf {
                None => (&self.rib_tx, &mut self.outbound_refresher),
                Some(vrf) => match self.vrf_ribs.0.get_mut(vrf) {
                    Some(rib) => (&rib.tx, &mut rib.outbound_refresher),
                    None => continue,
                },
            };
            refresher
                .get_or_insert_with(|| OutboundRefresher::start(rib_tx.clone()))
                .request(peers);
        }
    }

    /// Re-emit the current exportable outbound inventory for one managed peer.
    ///
    /// The RIB owns the authoritative outbound registration. A managed peer
    /// that is down or has not completed `PeerUp` is therefore reported
    /// separately from an unknown peer.
    pub(super) async fn refresh_outbound(
        &mut self,
        peer: PeerKey,
    ) -> Result<(), OutboundRefreshError> {
        if !self.peers.contains_key(&peer) {
            return Err(OutboundRefreshError::PeerNotFound(peer));
        }

        match self
            .refresh_peer_outbound_in_rib(&peer)
            .await
            .map_err(OutboundRefreshError::Unavailable)?
        {
            Ok(()) => Ok(()),
            Err(RibCommandError::NotFound(_)) => Err(OutboundRefreshError::PeerUnavailable(peer)),
            Err(
                RibCommandError::Internal(message)
                | RibCommandError::FailedPrecondition(_, message)
                | RibCommandError::PreconditionFailed(message)
                | RibCommandError::ResourceExhausted(_, message),
            ) => Err(OutboundRefreshError::Internal(message)),
        }
    }

    /// Schedule replay on the exact managed session, including scoped identity.
    pub(super) async fn replay_outbound(
        &mut self,
        peer: PeerKey,
        mut reply: oneshot::Sender<Result<(), OutboundRefreshError>>,
    ) {
        if reply.is_closed() {
            return;
        }
        let Some(managed) = self.peers.get(&peer) else {
            let _ = reply.send(Err(OutboundRefreshError::PeerNotFound(peer)));
            return;
        };
        // BMP's peer cache is keyed by IP address. Refuse ambiguity before
        // dispatch, so enrollment cannot reset another scoped peer's view.
        // BMP does not monitor neighbors in a VRF.
        if self
            .peers
            .keys()
            .any(|other| other.address == peer.address && other.vrf == peer.vrf && other != &peer)
        {
            let _ = reply.send(Err(OutboundRefreshError::ReplayUnsupported(
                "outbound replay requires a unique peer IP address among managed peers".into(),
            )));
            return;
        }
        let commands = managed.handle().commands_sender();
        let deadline = tokio::time::Instant::now() + super::RIB_REPLY_TIMEOUT;
        // Cancellation and expiry belong to the step, not the read-admitting
        // helper: a consumed read retains its own reply and deadline. When it
        // finishes, cancellation/expiry wins over newly writable capacity.
        let scheduling = async {
            tokio::select! {
                biased;
                () = reply.closed() => None,
                () = tokio::time::sleep_until(deadline) => Some(Err(PeerCommandError::TimedOut {
                    operation: "replay_outbound",
                    deadline: super::RIB_REPLY_TIMEOUT,
                })),
                result = PeerHandle::replay_outbound_via(commands) => Some(result),
            }
        };
        if let Some(result) = self
            .await_with_readiness(scheduling, OperatorReadAdmission::Served)
            .await
        {
            let result = result.map_err(|error| match error {
                PeerCommandError::NotEstablished | PeerCommandError::SessionExited => {
                    OutboundRefreshError::PeerUnavailable(peer)
                }
                PeerCommandError::ReplayUnsupported(message) => {
                    OutboundRefreshError::ReplayUnsupported(message)
                }
                PeerCommandError::ReplayUnavailable(message) => {
                    OutboundRefreshError::Unavailable(message)
                }
                // This deadline starts before the session's, so it usually wins
                // and cannot tell whether BMP already cleared a view. A repeat
                // is safe: the late replay is canceled, and the next one
                // clears the view and fills it again.
                error @ PeerCommandError::TimedOut { .. } => {
                    OutboundRefreshError::Unavailable(format!(
                        "failed to schedule outbound replay for peer {peer}: {error}; the \
                         collector's view of this neighbor may be empty until a replay \
                         succeeds or a new session starts; repeat the replay"
                    ))
                }
                error => OutboundRefreshError::Internal(format!(
                    "failed to schedule outbound replay for peer {peer}: {error}"
                )),
            });
            let _ = reply.send(result);
        }
    }

    /// Request a Route Refresh of `families`, or of every negotiated family if
    /// empty. A failure reports whether the peer's `AdjRibIn` may already have
    /// started moving.
    ///
    /// Families are requested sequentially, so a failure is not proof that
    /// nothing was asked for. Policy rollback and the `SoftResetIn` status need
    /// to know the difference.
    ///
    /// `replay_retained` is for a change of import policy or its data: a
    /// session that keeps all its input re-evaluates that instead. An
    /// operator's soft reset always asks the peer, because that is also how
    /// incomplete input is made whole.
    pub(super) async fn soft_reset_in_reporting_delivery(
        &mut self,
        peer: PeerKey,
        families: Vec<(Afi, Safi)>,
        replay_retained: bool,
    ) -> Result<(), SoftResetFailure> {
        let mut target = self.soft_reset_target(&peer)?;
        target.replay_retained = replay_retained;
        self.await_session_sweep(target.send(families, None)).await
    }

    /// What an inbound soft reset of `peer` needs, owned, so many peers'
    /// requests can run at once. It may use input the session keeps; see
    /// [`Self::soft_reset_in_reporting_delivery`].
    pub(super) fn soft_reset_target(
        &self,
        peer: &PeerKey,
    ) -> Result<SoftResetTarget, SoftResetFailure> {
        let managed = self.peers.get(peer).ok_or_else(|| SoftResetFailure {
            error: PeerLifecycleError::NotFound(peer.clone()),
            delivery_began: false,
            unanswered: None,
            refused: false,
            session: SoftResetSession::Live,
        })?;
        Ok(SoftResetTarget {
            name: peer.log_name(),
            commands: managed.handle().commands_sender(),
            configured_families: managed.transport_config.peer.families.clone(),
            replay_retained: true,
            only_if_owed: false,
            keeps_input: managed.transport_config.retain_pre_policy,
        })
    }
}

/// One peer's inbound soft reset, detached from the manager
/// ([`PeerManager::soft_reset_target`]).
pub(super) struct SoftResetTarget {
    /// As log lines name the neighbor.
    name: String,
    commands: tokio::sync::mpsc::Sender<PeerCommand>,
    configured_families: Vec<(Afi, Safi)>,
    replay_retained: bool,
    /// For a changed import chain: the session knows which families this
    /// connection still has to replay under it. A change of the data that a
    /// chain reads is not recorded there.
    only_if_owed: bool,
    /// With `retain_pre_policy` each family may be replayed from kept input,
    /// so a peer without Route Refresh can refuse one and accept the next.
    keeps_input: bool,
}

impl SoftResetTarget {
    pub(super) fn only_if_owed(self, only_if_owed: bool) -> Self {
        Self {
            only_if_owed,
            ..self
        }
    }

    /// Ask the peer to resend `families`; empty asks for every family it
    /// can be asked for. After a missed state probe, the caller supplies
    /// one deadline shared by all families instead of a fresh one per family.
    pub(super) async fn send(
        self,
        families: Vec<(Afi, Safi)>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(), SoftResetFailure> {
        let address = self.name;
        // An empty request means "everything this peer can be asked for".
        let refresh_all = families.is_empty();
        let target_families = if refresh_all {
            self.configured_families
        } else {
            families
        };

        let mut refreshed = Vec::with_capacity(target_families.len());
        let mut unsupported: Vec<(Afi, Safi)> = Vec::new();
        for family in target_families {
            let answer = PeerHandle::send_route_refresh_with(
                self.commands.clone(),
                family.0,
                family.1,
                self.replay_retained,
                self.only_if_owed,
                deadline.map_or(PEER_LIFECYCLE_COMMAND_TIMEOUT, |end| {
                    end.saturating_duration_since(tokio::time::Instant::now())
                }),
            )
            .await;
            match answer {
                // A skipped family was not asked and is not delivery.
                Ok(RefreshAnswer::NothingToSend) => {}
                Ok(_) => refreshed.push(family),
                // ADR-0112: "everything" is bounded by the *negotiated* set,
                // not the configured one. A configured family the peer did not
                // negotiate has no `AdjRibIn` to re-evaluate, so refusing to
                // ask for it is right — but failing the whole refresh over it
                // is not, and it made every whole-peer refresh (policy edits,
                // RPKI/ASPA cache updates, dataset swaps) fail on any session
                // that negotiated down. An explicitly requested family still
                // errors: the caller named it, so it deserves the answer.
                Err(PeerCommandError::FamilyNotNegotiated { .. }) if refresh_all => {}
                Err(PeerCommandError::RouteRefreshUnsupported) if self.keeps_input => {
                    unsupported.push(family);
                }
                Err(e) => {
                    warn!(peer = %address, error = %e, "failed to send route refresh");
                    // Conservative by construction: an already-accepted family
                    // is delivery, and so is a dropped reply. A timed-out
                    // request was withdrawn before the session took it, but
                    // counts too: its callers ask again. Only a definite
                    // session-side rejection on the very first family (no
                    // capability, not Established, the writer refused to
                    // queue) proves nothing was asked for.
                    let unanswered = match e {
                        PeerCommandError::TimedOut { .. } => Some(Unanswered::Withdrawn),
                        PeerCommandError::ReplyDropped => Some(Unanswered::ReplyLost),
                        _ => None,
                    };
                    let delivery_began = !refreshed.is_empty() || unanswered.is_some();
                    return Err(SoftResetFailure {
                        error: PeerLifecycleError::Internal(format!(
                            "send failed: route refresh to {address}: {e}"
                        )),
                        delivery_began,
                        unanswered,
                        refused: matches!(
                            e,
                            PeerCommandError::NotEstablished
                                | PeerCommandError::RouteRefreshUnsupported
                                | PeerCommandError::FamilyNotNegotiated { .. }
                        ),
                        session: match e {
                            // The channel closes with the task that held the
                            // request, so that session has ended. On an open
                            // channel a lost reply proves nothing.
                            PeerCommandError::ReplyDropped if self.commands.is_closed() => {
                                SoftResetSession::Ending
                            }
                            PeerCommandError::RouteRefreshUnsupported => {
                                SoftResetSession::Unsupported
                            }
                            PeerCommandError::SessionExited
                            | PeerCommandError::NotEstablished
                            | PeerCommandError::SendFailed(_) => SoftResetSession::Ending,
                            _ => SoftResetSession::Live,
                        },
                    });
                }
            }
        }

        if !unsupported.is_empty() {
            let error = PeerCommandError::RouteRefreshUnsupported;
            warn!(peer = %address, families = ?unsupported, ?refreshed, %error, "failed to send route refresh");
            return Err(SoftResetFailure {
                error: PeerLifecycleError::Internal(format!(
                    "send failed: route refresh to {address} for {unsupported:?}: {error}"
                )),
                delivery_began: !refreshed.is_empty(),
                unanswered: None,
                refused: true,
                session: SoftResetSession::Unsupported,
            });
        }
        if self.only_if_owed {
            info!(peer = %address, families = ?refreshed, "checked for an owed import policy refresh");
        } else {
            info!(peer = %address, families = ?refreshed, "soft reset in requested");
        }
        Ok(())
    }
}

/// A failed whole-peer Route Refresh, plus whether any family may already have
/// been asked for before it failed.
pub(super) struct SoftResetFailure {
    pub(super) error: PeerLifecycleError,
    /// True when at least one family's request was accepted, or when no
    /// answer came: a dropped reply cannot prove the request did not reach the
    /// peer, and a timeout, which withdraws it, is reported the same way.
    pub(super) delivery_began: bool,
    /// No answer came, so a session that is still up can be asked again. Keep
    /// this distinct from a definite rejection after earlier family delivery.
    pub(super) unanswered: Option<Unanswered>,
    /// This family's request was definitely refused: not Established, no
    /// Route Refresh, or the named family not negotiated. It may follow an
    /// earlier family that was accepted; the mapper checks
    /// [`Self::delivery_began`] for that. Distinct from [`Self::session`],
    /// which also classifies a lost reply.
    pub(super) refused: bool,
    /// What the failure says about the session.
    pub(super) session: SoftResetSession,
}

/// Why a Route Refresh request got no answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Unanswered {
    /// It timed out, which withdrew it: the session never acts on it.
    Withdrawn,
    /// The reply was dropped: the session may have acted on it.
    ReplyLost,
}

/// The session a failed Route Refresh was addressed to, as its failure shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SoftResetSession {
    /// It may still be up and holding what it accepted (a timeout, or any
    /// other failure).
    Live,
    /// It did not negotiate Route Refresh, so no retry can succeed.
    Unsupported,
    /// It is ending: its task exited, it is no longer
    /// Established, or its writer closed (the priority queue is unbounded,
    /// so a failed enqueue means a closed writer). Its routes leave the RIB
    /// with its `PeerDown`.
    Ending,
}

/// Whether applying `config` to `managed` in place installs a policy: either
/// chain differs, or an earlier install may have left the other one running.
fn hot_update_changes_policies(
    managed: &ManagedPeerState,
    config: &PeerManagerNeighborConfig,
) -> bool {
    managed.import_policy != config.import_policy
        || managed.export_policy != config.export_policy
        || managed.import_install_unknown
        || managed.export_install_unknown
}

/// A replacement's [`FinalStop`]: when it takes an enabled peer down, with
/// the configured reason, as disable sends.
pub(super) fn replacement_stop(
    enabled: bool,
    next_enabled: bool,
    next: &PeerManagerNeighborConfig,
) -> Option<FinalStop> {
    (enabled && !next_enabled).then(|| FinalStop::Disable(admin_down_shutdown_communication(next)))
}

/// Log that a forward config change asked for `peer` enabled while `hold`
/// keeps it down until an explicit enable.
fn warn_config_enable_held(peer: &PeerKey, hold: &str) {
    warn!(
        %peer,
        hold,
        "config enables the peer, but its {hold} keeps it disabled; run 'rbgp neighbor {} enable' to restart it",
        peer.label()
    );
}

/// The RFC 9003 shutdown communication a config-driven disable sends.
fn admin_down_shutdown_communication(config: &PeerManagerNeighborConfig) -> Option<bytes::Bytes> {
    config
        .admin_down
        .as_deref()
        .filter(|reason| !reason.is_empty())
        .map(rustbgpd_wire::notification::encode_shutdown_communication)
}

/// Map a `SoftResetIn` failure to the status its caller sees. A typed failure
/// (unknown peer, bad input) keeps its own class; only an Internal one is
/// classified further. A lost acknowledgement is not proof that nothing
/// happened, and only a definite refusal before any family was accepted is a
/// failed precondition.
pub(super) fn soft_reset_in_status_error(failure: SoftResetFailure) -> PeerLifecycleError {
    let SoftResetFailure {
        error,
        delivery_began,
        unanswered,
        refused,
        session,
    } = failure;
    match error {
        PeerLifecycleError::Internal(detail) => {
            if unanswered.is_some() {
                PeerLifecycleError::DeadlineExceeded(detail)
            } else if !delivery_began && (refused || session == SoftResetSession::Ending) {
                PeerLifecycleError::Precondition(detail)
            } else {
                PeerLifecycleError::Internal(detail)
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod soft_reset_status_tests {
    use super::*;

    fn failure(
        delivery_began: bool,
        reply_lost: bool,
        refused: bool,
        session: SoftResetSession,
    ) -> SoftResetFailure {
        SoftResetFailure {
            error: PeerLifecycleError::Internal("detail".to_string()),
            delivery_began,
            unanswered: reply_lost.then_some(Unanswered::ReplyLost),
            refused,
            session,
        }
    }

    #[test]
    fn soft_reset_in_status_distinguishes_refusal_from_lost_reply() {
        assert!(matches!(
            soft_reset_in_status_error(failure(false, false, true, SoftResetSession::Unsupported)),
            PeerLifecycleError::Precondition(_)
        ));
        assert!(matches!(
            soft_reset_in_status_error(failure(false, false, false, SoftResetSession::Ending)),
            PeerLifecycleError::Precondition(_)
        ));
        assert!(matches!(
            soft_reset_in_status_error(failure(true, true, false, SoftResetSession::Live)),
            PeerLifecycleError::DeadlineExceeded(_)
        ));
        assert!(matches!(
            soft_reset_in_status_error(failure(true, false, false, SoftResetSession::Live)),
            PeerLifecycleError::Internal(_)
        ));
        // A named family not negotiated is refused before delivery.
        assert!(matches!(
            soft_reset_in_status_error(failure(false, false, true, SoftResetSession::Live)),
            PeerLifecycleError::Precondition(_)
        ));
        // The same refusal after an accepted family is not pre-delivery.
        assert!(matches!(
            soft_reset_in_status_error(failure(true, false, true, SoftResetSession::Live)),
            PeerLifecycleError::Internal(_)
        ));
        // A typed error keeps its class: unknown peers stay NOT_FOUND.
        assert!(matches!(
            soft_reset_in_status_error(SoftResetFailure {
                error: PeerLifecycleError::NotFound(PeerKey::new(
                    "10.0.0.2".parse().unwrap(),
                    None,
                    None
                )),
                delivery_began: false,
                unanswered: None,
                refused: false,
                session: SoftResetSession::Live,
            }),
            PeerLifecycleError::NotFound(_)
        ));
    }
}
