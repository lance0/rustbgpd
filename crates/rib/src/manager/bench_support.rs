//! Bench-only manager hot-path drivers.
//!
//! Exposed solely to workspace microbenchmarks behind the `bench-internals`
//! feature (set via `required-features` on each bench target). The `pub fn
//! bench_*` methods join the crate's public surface only when that feature is
//! enabled; in a normal (default-feature) build the whole module is compiled
//! out and nothing here is reachable.
//!
//! The fanout driver registers synthetic outbound peers, seeds the Loc-RIB, and
//! runs `distribute_changes` directly.

use crate::PeerId;
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rustbgpd_policy::PolicyChain;
use rustbgpd_wire::{Afi, Prefix, Safi};
use tokio::sync::{mpsc, oneshot};

use super::{PeerUpRegistration, RibManager};
use crate::route::Route;
use crate::update::{
    BestRoutesPage, DataplanePageError, ExactExportEncoder, ExactExportErrorCode,
    FibInstallCandidatesPage, OutboundRouteUpdate, PeerExportPolicyReplacement, RibUpdate,
    RoutePage, RouteQueryKey, RouteQueryScope,
};

/// Boundaries of one ordinary distribution pass selected by its changed prefix,
/// and of the dirty period and recovery that follow it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupCaptureBenchEvent {
    /// The selected distribution pass has entered.
    PassStarted {
        /// Recovery-ledger bytes charged before any capture of this pass.
        proof_bytes: usize,
        /// The ledger's limit for one member.
        member_limit_bytes: usize,
        /// The ledger's limit for the daemon.
        daemon_limit_bytes: usize,
    },
    /// Its first fresh full grouped proof is about to begin its shape walk.
    CaptureStarted,
    /// One grouped member's proof sealed in the pre-staging loop.
    ProofSealed {
        /// `indexed` (a bitmap over a shared key pool) or `flat` (the member's own keys).
        strategy: &'static str,
        /// Whether an indexed proof attached to the pool the group already held.
        pool_reused: bool,
        /// Keys the member's projection admitted.
        keys: usize,
        /// Unicast slab slots of the walked table, occupied or vacant.
        slots: usize,
        /// Full-OLD walks this capture completed.
        walks: usize,
        /// Rows those walks projected.
        projections: usize,
        /// Bytes charged to this member, including a shared pool it references.
        member_charge_bytes: usize,
        /// The daemon-wide charge once this proof sealed.
        daemon_bytes: usize,
    },
    /// The ledger refused a capture of the selected pass.
    ProofRefused {
        /// `peer_limit`, `daemon_limit`, `allocation_failure` or `missing_proof`.
        cause: &'static str,
        /// Member bytes the refused step would have charged.
        attempted_member_bytes: usize,
        /// Daemon bytes the refused step would have charged.
        attempted_daemon_bytes: usize,
    },
    /// Pre-staging capture has returned, before the desired group tables advance.
    CaptureCompleted,
    /// The same pass has finished sending and retiring its temporary proofs.
    PassCompleted {
        /// Peers marked dirty when the pass returns, before the next UPDATE can run.
        dirty_peers: usize,
        /// Fresh grouped proofs successfully sealed in the pre-staging loop.
        fresh_captures: usize,
        /// Shape and population walks that reached their end, including walks of empty tables
        /// and walks outside a sealed grouped capture.
        walks: usize,
        /// Occupied unicast and VPN rows those walks projected, including rejected rows.
        projections: usize,
        /// Recovery-ledger bytes charged when the pass returns.
        proof_bytes: usize,
        /// The ledger's high-water mark.
        proof_peak_bytes: usize,
        /// Whether this RIB build contains the test-only checkpoint tally.
        checkpoint_tally_compiled: bool,
    },
    /// After the selected pass, a resync tick is about to run one dirty receiver's slice.
    ResyncSliceStarted {
        /// Whether that receiver's outbound queue has a free slot.
        writable: bool,
    },
    /// After the selected pass: a resync slice has returned, or an update is about to dispatch.
    Progress {
        /// Peers still dirty.
        dirty_peers: usize,
        /// Recovery-ledger bytes charged.
        proof_bytes: usize,
    },
    /// The actor has entered the healthy source's primary UPDATE handler.
    ProbeDispatched,
}

pub(super) type GroupCaptureCallback = Arc<dyn Fn(GroupCaptureBenchEvent) + Send + Sync>;

pub(super) struct GroupCaptureObserver {
    trigger: Option<Prefix>,
    probe: PeerId,
    callback: GroupCaptureCallback,
}

impl RibManager {
    /// Observe the first ordinary pass touching `trigger_prefix`, then every
    /// resync slice and dispatched update, with primary route update dispatches
    /// for `probe_peer` marked.
    pub fn bench_observe_group_capture(
        &mut self,
        trigger_prefix: Prefix,
        probe_peer: PeerId,
        observer: impl Fn(GroupCaptureBenchEvent) + Send + Sync + 'static,
    ) {
        self.group_capture_observer = Some(GroupCaptureObserver {
            trigger: Some(trigger_prefix),
            probe: probe_peer,
            callback: Arc::new(observer),
        });
    }

    pub(super) fn bench_group_capture_resync_slice(&self, peer: PeerId) {
        if let Some(observer) = &self.group_capture_observer
            && observer.trigger.is_none()
        {
            (observer.callback)(GroupCaptureBenchEvent::ResyncSliceStarted {
                writable: !self.outbound_channel_gone(peer) && !self.outbound_channel_full(peer),
            });
        }
    }

    pub(super) fn bench_group_capture_progress(&self, dispatching: Option<&RibUpdate>) {
        let Some(observer) = &self.group_capture_observer else {
            return;
        };
        if observer.trigger.is_some() {
            return;
        }
        (observer.callback)(GroupCaptureBenchEvent::Progress {
            dirty_peers: self.dirty_peers.len(),
            proof_bytes: self.pending_group_admitted.bytes(),
        });
        let peer = match dispatching {
            Some(RibUpdate::RoutesReceived { peer, .. }) => *peer,
            Some(RibUpdate::WireRoutesReceived(batch)) => batch.peer,
            _ => return,
        };
        if peer == observer.probe {
            (observer.callback)(GroupCaptureBenchEvent::ProbeDispatched);
        }
    }
}

impl GroupCaptureObserver {
    pub(super) fn begin(
        &mut self,
        changed: &HashSet<Prefix>,
        affected: &HashSet<Prefix>,
        proof_bytes: usize,
    ) -> Option<GroupCaptureCallback> {
        let trigger = self.trigger?;
        if !changed.contains(&trigger) && !affected.contains(&trigger) {
            return None;
        }
        self.trigger = None;
        (self.callback)(GroupCaptureBenchEvent::PassStarted {
            proof_bytes,
            member_limit_bytes: super::update_groups::admitted_recovery::PEER_LIMIT_BYTES,
            daemon_limit_bytes: super::update_groups::admitted_recovery::DAEMON_LIMIT_BYTES,
        });
        Some(Arc::clone(&self.callback))
    }
}

#[derive(Default)]
struct GroupCaptureWork {
    started: bool,
    fresh_captures: usize,
    walks: usize,
    projections: usize,
}

// The pre-staging loop and both full-OLD walks are synchronous on the actor.
// Scope these counters to that loop, including early exits/panic unwinding.
thread_local! {
    static GROUP_CAPTURE: std::cell::RefCell<Option<(GroupCaptureCallback, GroupCaptureWork)>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) struct GroupCapturePhase;

impl GroupCapturePhase {
    pub(super) fn new(callback: GroupCaptureCallback) -> Self {
        GROUP_CAPTURE.with_borrow_mut(|active| {
            assert!(active.is_none(), "nested grouped capture observation");
            *active = Some((callback, GroupCaptureWork::default()));
        });
        Self
    }

    /// The returned closure takes the dirty peer count and the ledger's
    /// current and peak bytes when the pass returns.
    pub(super) fn finish(self) -> impl FnOnce(usize, usize, usize) {
        let (callback, work) = GROUP_CAPTURE
            .with_borrow_mut(Option::take)
            .expect("active capture");
        drop(self);
        (callback)(GroupCaptureBenchEvent::CaptureCompleted);
        move |dirty_peers, proof_bytes, proof_peak_bytes| {
            (callback)(GroupCaptureBenchEvent::PassCompleted {
                dirty_peers,
                fresh_captures: work.fresh_captures,
                walks: work.walks,
                projections: work.projections,
                proof_bytes,
                proof_peak_bytes,
                checkpoint_tally_compiled: cfg!(test),
            });
        }
    }
}

impl Drop for GroupCapturePhase {
    fn drop(&mut self) {
        GROUP_CAPTURE.with_borrow_mut(Option::take);
    }
}

/// Called at entry to each full-OLD walk; fires the capture handshake once.
pub(super) fn grouped_walk_observed() -> bool {
    GROUP_CAPTURE.with_borrow_mut(|active| {
        let Some((callback, work)) = active else {
            return false;
        };
        if !work.started {
            work.started = true;
            callback(GroupCaptureBenchEvent::CaptureStarted);
        }
        true
    })
}

/// A walk that returned `Ok` projected every occupied row once, so its caller
/// passes the table's row count: nothing is counted per row.
pub(super) fn record_completed_grouped_walk(rows: usize) {
    GROUP_CAPTURE.with_borrow_mut(|active| {
        if let Some((_, work)) = active {
            work.walks += 1;
            work.projections += rows;
        }
    });
}

/// One grouped member's capture between its first walk and its seal.
pub(super) struct GroupCaptureDraft {
    work: (usize, usize),
    hint: Option<super::update_groups::admitted_recovery::SnapshotHandle>,
    slots: usize,
}

impl GroupCaptureDraft {
    pub(super) fn begin(
        hint: Option<super::update_groups::admitted_recovery::SnapshotHandle>,
        slots: usize,
    ) -> Self {
        let work = GROUP_CAPTURE.with_borrow(|active| {
            active
                .as_ref()
                .map_or((0, 0), |(_, work)| (work.walks, work.projections))
        });
        Self { work, hint, slots }
    }

    pub(super) fn sealed(
        self,
        outcome: super::update_groups::admitted_recovery::FullCaptureOutcome,
        member_charge_bytes: usize,
        daemon_bytes: usize,
    ) {
        use super::update_groups::admitted_recovery::FullCaptureStrategy;
        GROUP_CAPTURE.with_borrow_mut(|active| {
            let Some((callback, work)) = active else {
                return;
            };
            work.fresh_captures += 1;
            callback(GroupCaptureBenchEvent::ProofSealed {
                strategy: match outcome.strategy {
                    FullCaptureStrategy::Indexed => "indexed",
                    FullCaptureStrategy::Flat => "flat",
                },
                pool_reused: outcome.handle.is_some() && outcome.handle == self.hint,
                keys: outcome.keys,
                slots: self.slots,
                walks: work.walks - self.work.0,
                projections: work.projections - self.work.1,
                member_charge_bytes,
                daemon_bytes,
            });
        });
    }
}

impl GroupCaptureDraft {
    /// A member served by a cohort capture, indexed on the cohort's pool.
    /// The first shared member's draft spans the cohort's two walks; later
    /// members' drafts begin after them and report none.
    pub(super) fn sealed_shared(
        self,
        keys: usize,
        handle: Option<super::update_groups::admitted_recovery::SnapshotHandle>,
        member_charge_bytes: usize,
        daemon_bytes: usize,
    ) {
        GROUP_CAPTURE.with_borrow_mut(|active| {
            let Some((callback, work)) = active else {
                return;
            };
            work.fresh_captures += 1;
            callback(GroupCaptureBenchEvent::ProofSealed {
                strategy: "indexed",
                pool_reused: handle.is_some() && handle == self.hint,
                keys,
                slots: self.slots,
                walks: work.walks - self.work.0,
                projections: work.projections - self.work.1,
                member_charge_bytes,
                daemon_bytes,
            });
        });
    }
}

pub(super) fn record_group_capture_refusal(
    error: super::update_groups::admitted_recovery::Failure,
) {
    GROUP_CAPTURE.with_borrow(|active| {
        if let Some((callback, _)) = active {
            callback(GroupCaptureBenchEvent::ProofRefused {
                cause: error.cause.as_str(),
                attempted_member_bytes: error.attempted_peer_bytes,
                attempted_daemon_bytes: error.attempted_daemon_bytes,
            });
        }
    });
}

// A retirement receipt runs one actor per process. Keeping its optional capture
// here adds no fields or clocks to the normal manager build.
static RETIREMENT_ACTIVE: AtomicBool = AtomicBool::new(false);
static RETIREMENT_MEASURED: AtomicBool = AtomicBool::new(false);
static RETIREMENT_COUNTS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static RETIREMENT_EPOCH: AtomicU64 = AtomicU64::new(0);
static RETIREMENT_READINESS: [AtomicU64; 33] = [const { AtomicU64::new(0) }; 33];

/// One synchronous owner, with no route inventories or per-query history.
/// These clocks are instrumented-build evidence, never normal-build work.
pub(in crate::manager) struct RetirementReadiness {
    epoch: u64,
    entered: tokio::time::Instant,
    last_callback: tokio::time::Instant,
    max_interval: std::time::Duration,
    labels: u8,
    other_stage: bool,
    callbacks: u64,
    body_callbacks: u64,
    admitted: u64,
    serviced: u64,
    delivered: u64,
    body_replied: u64,
}

/// Whether this checkpoint takes the readiness mutex and clock. Checkpoints
/// fire per item in long loops, so only a retirement capture, which counts
/// every callback, pays that per call. Elsewhere forced checkpoints and service
/// passes bound the logged gap from above. Unit controls assert exact
/// per-checkpoint gap receipts.
#[inline]
pub(in crate::manager) fn measure_checkpoint() -> bool {
    cfg!(test) || RETIREMENT_ACTIVE.load(Ordering::Relaxed)
}

fn retirement_epoch() -> u64 {
    if RETIREMENT_ACTIVE.load(Ordering::Acquire) {
        RETIREMENT_EPOCH.load(Ordering::Relaxed)
    } else {
        0
    }
}

pub(in crate::manager) fn retirement_body_stage(stage: Option<&'static str>) -> bool {
    matches!(
        stage,
        Some(
            "peer_adj_in_retirement"
                | "peer_attribute_gc"
                | "peer_adj_out_retirement"
                | "peer_regroup_retirement"
        )
    )
}

impl RetirementReadiness {
    pub(in crate::manager) fn new(now: tokio::time::Instant) -> Self {
        Self {
            epoch: retirement_epoch(),
            entered: now,
            last_callback: now,
            max_interval: std::time::Duration::ZERO,
            labels: 0,
            other_stage: false,
            callbacks: 0,
            body_callbacks: 0,
            admitted: 0,
            serviced: 0,
            delivered: 0,
            body_replied: 0,
        }
    }

    pub(in crate::manager) fn entered(&self) -> tokio::time::Instant {
        self.entered
    }

    /// The actor held the receiver between pages. Only this page's admissions
    /// and callback intervals belong to the resumed cleanup owner.
    pub(in crate::manager) fn resume(&mut self, now: tokio::time::Instant) {
        self.entered = now;
        self.last_callback = now;
    }

    pub(in crate::manager) fn checkpoint(
        &mut self,
        now: tokio::time::Instant,
        stage: Option<&'static str>,
        force: bool,
    ) {
        if self.epoch == 0 && retirement_epoch() == 0 {
            return;
        }
        self.max_interval = self
            .max_interval
            .max(now.duration_since(self.last_callback));
        self.last_callback = now;
        self.callbacks += 1;
        let label = match stage {
            Some("peer_adj_in_retirement" | "peer_attribute_gc") => 1,
            Some("peer_adj_out_retirement") => 2,
            Some("peer_regroup_retirement") => 4,
            Some("terminal_cleanup") | None => 0,
            Some(_) => {
                self.other_stage = true;
                0
            }
        };
        self.labels |= label;
        if label != 0 && !force {
            self.body_callbacks += 1;
        }
    }

    pub(in crate::manager) fn reply(
        &mut self,
        in_owner: bool,
        delivered: bool,
        cleanup_body: bool,
    ) {
        if self.epoch == 0 && retirement_epoch() == 0 {
            return;
        }
        self.serviced += 1;
        if in_owner {
            self.admitted += 1;
            self.delivered += u64::from(delivered);
            self.body_replied += u64::from(delivered && cleanup_body);
        }
    }

    fn values(
        &self,
        epoch: u64,
        max_gap: std::time::Duration,
        budget: std::time::Duration,
    ) -> [u64; 11] {
        let invalid = self.epoch == 0
            || self.epoch != epoch
            || self.labels.count_ones() != 1
            || self.other_stage;
        [
            1,
            u64::from(invalid),
            self.callbacks,
            self.body_callbacks,
            self.admitted,
            self.serviced,
            self.delivered,
            self.body_replied,
            u64::try_from(self.max_interval.as_nanos()).expect("callback interval fits u64"),
            u64::try_from(max_gap.as_nanos()).expect("opportunity gap fits u64"),
            u64::try_from(budget.as_nanos()).expect("service budget fits u64"),
        ]
    }

    pub(in crate::manager) fn finish(
        &self,
        max_gap: std::time::Duration,
        budget: std::time::Duration,
    ) {
        let epoch = retirement_epoch();
        // Owners wholly outside a capture do not contaminate later receipts.
        if epoch == 0 || self.labels == 0 {
            return;
        }
        let values = self.values(epoch, max_gap, budget);
        for phase in 0..3 {
            if self.labels & (1 << phase) == 0 {
                continue;
            }
            for (field, value) in values.into_iter().enumerate() {
                let counter = &RETIREMENT_READINESS[phase * 11 + field];
                if field >= 8 {
                    counter.fetch_max(value, Ordering::Relaxed);
                } else {
                    counter.fetch_add(value, Ordering::Relaxed);
                }
            }
        }
    }
}

pub(in crate::manager) struct RetirementSample {
    keys: usize,
    groups: usize,
    started: Option<std::time::Instant>,
}

pub(in crate::manager) fn retirement_begin(
    inventory: impl FnOnce() -> (usize, usize),
) -> Option<RetirementSample> {
    if !RETIREMENT_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let (keys, groups) = inventory();
    Some(RetirementSample {
        keys,
        groups,
        started: RETIREMENT_MEASURED
            .load(Ordering::Relaxed)
            .then(std::time::Instant::now),
    })
}

pub(in crate::manager) fn retirement_end(phase: usize, sample: Option<RetirementSample>) {
    retirement_page_end(phase, sample, 0, true);
}

/// Sum the active page durations and disposed keys, counting one retirement when it ends.
pub(in crate::manager) fn retirement_page_end(
    phase: usize,
    sample: Option<RetirementSample>,
    remaining: usize,
    done: bool,
) {
    if let Some(sample) = sample {
        let elapsed = sample.started.map(|started| started.elapsed());
        let offset = phase * 4;
        RETIREMENT_COUNTS[offset].fetch_add(u64::from(done), Ordering::Relaxed);
        RETIREMENT_COUNTS[offset + 1].fetch_add(
            u64::try_from(sample.keys - remaining).expect("retirement inventory fits u64"),
            Ordering::Relaxed,
        );
        RETIREMENT_COUNTS[offset + 2].fetch_add(
            u64::try_from(sample.groups).expect("retirement groups fit u64"),
            Ordering::Relaxed,
        );
        if let Some(elapsed) = elapsed {
            bench_add_duration(&RETIREMENT_COUNTS[offset + 3], elapsed);
        }
    }
}

#[cfg(test)]
mod retirement_readiness_tests {
    use super::RetirementReadiness;
    use crate::PeerId;
    use std::time::Duration;

    fn manager_with_queries(
        age: Duration,
    ) -> (
        super::RibManager,
        tokio::sync::mpsc::Sender<crate::RibReadinessQuery>,
    ) {
        let (_, updates) = tokio::sync::mpsc::channel(1);
        let (_, queries) = tokio::sync::mpsc::channel(1);
        let (tx, readiness) = tokio::sync::mpsc::channel(64);
        let mut manager = super::RibManager::new(
            updates,
            queries,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        )
        .with_readiness_queries(readiness);
        assert!(manager.begin_readiness_owner(age, false));
        manager
            .replacement_readiness
            .as_ref()
            .unwrap()
            .state
            .lock()
            .unwrap()
            .retirement
            .epoch = 7;
        (manager, tx)
    }

    fn enqueue(
        tx: &tokio::sync::mpsc::Sender<crate::RibReadinessQuery>,
    ) -> tokio::sync::oneshot::Receiver<Result<usize, crate::RibReadinessError>> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        tx.try_send(crate::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: tokio::time::Instant::now().into_std(),
        })
        .unwrap();
        answer
    }

    #[tokio::test(start_paused = true)]
    async fn actual_checkpoint_service_excludes_boundary_only_replies() {
        let (manager, tx) = manager_with_queries(Duration::ZERO);
        let entry = enqueue(&tx);
        manager.replacement_checkpoint_at("peer_adj_out_retirement", true);
        assert_eq!(entry.await.unwrap(), Ok(0));
        for _ in 0..200 {
            super::super::replacement_readiness_cleanup_checkpoint(
                &manager.replacement_readiness,
                "peer_adj_out_retirement",
                crate::adj_rib_out::RetirementProgress::Progress,
            );
        }
        let terminal = enqueue(&tx);
        manager.replacement_checkpoint_at("terminal_cleanup", true);
        assert_eq!(terminal.await.unwrap(), Ok(0));
        {
            let state = manager
                .replacement_readiness
                .as_ref()
                .unwrap()
                .state
                .lock()
                .unwrap();
            assert_eq!(
                (
                    state.retirement.body_callbacks,
                    state.retirement.admitted,
                    state.retirement.delivered,
                    state.retirement.body_replied
                ),
                (200, 2, 2, 0)
            );
        }
        let body = enqueue(&tx);
        tokio::time::advance(Duration::from_millis(25)).await;
        super::super::replacement_readiness_cleanup_checkpoint(
            &manager.replacement_readiness,
            "peer_adj_out_retirement",
            crate::adj_rib_out::RetirementProgress::Progress,
        );
        assert_eq!(body.await.unwrap(), Ok(0));
        let state = manager
            .replacement_readiness
            .as_ref()
            .unwrap()
            .state
            .lock()
            .unwrap();
        assert_eq!(
            state.retirement.body_replied, 1,
            "only the real nonforced cleanup service supplies overlap"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn actual_body_service_requires_a_healthy_delivered_reply() {
        for age in [Duration::ZERO, Duration::from_secs(31)] {
            let (manager, tx) = manager_with_queries(age);
            let answer = enqueue(&tx);
            if age.is_zero() {
                drop(answer);
            } else {
                tokio::time::advance(Duration::from_millis(25)).await;
                super::super::replacement_readiness_cleanup_checkpoint(
                    &manager.replacement_readiness,
                    "peer_adj_out_retirement",
                    crate::adj_rib_out::RetirementProgress::Progress,
                );
                assert!(answer.await.unwrap().is_err());
            }
            if age.is_zero() {
                tokio::time::advance(Duration::from_millis(25)).await;
                super::super::replacement_readiness_cleanup_checkpoint(
                    &manager.replacement_readiness,
                    "peer_adj_out_retirement",
                    crate::adj_rib_out::RetirementProgress::Progress,
                );
            }
            let state = manager
                .replacement_readiness
                .as_ref()
                .unwrap()
                .state
                .lock()
                .unwrap();
            assert_eq!(
                (state.retirement.admitted, state.retirement.body_replied),
                (1, 0)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn actual_cleanup_helpers_reject_empty_and_tail_only_replies() {
        use crate::adj_rib_out::{ClassifiedCheckpoint, RetirementProgress};
        // Every helper keeps serving boundary queries, including empty maps and
        // final shells. None may certify productive cleanup from that service.
        let mut body_replies = Vec::new();
        for case in 0..4 {
            let (mut manager, tx) = manager_with_queries(Duration::ZERO);
            manager
                .replacement_readiness
                .as_ref()
                .unwrap()
                .state
                .lock()
                .unwrap()
                .budget = Duration::ZERO;
            let mut answer = None;
            let mut saw_progress = false;
            let cleanup_label = match case {
                0 => "peer_adj_in_retirement",
                1 => "peer_adj_out_retirement",
                2 => "peer_regroup_retirement",
                _ => "peer_attribute_gc",
            };
            let mut checkpoint = ClassifiedCheckpoint(|progress| {
                // Populate real work first; inject only at the subsequent empty
                // family/storage tail, never during the element callbacks.
                if progress == RetirementProgress::Progress {
                    saw_progress = true;
                } else if answer.is_none() && (saw_progress || case == 0) {
                    answer = Some(enqueue(&tx));
                }
                super::super::replacement_readiness_cleanup_checkpoint(
                    &manager.replacement_readiness,
                    cleanup_label,
                    progress,
                );
            });
            let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
            let prefix =
                rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new([10, 0, 0, 0].into(), 24));
            let route = crate::test_support::make_route_with_path_id(prefix, 0);
            match case {
                0 => crate::adj_rib_in::AdjRibIn::new(peer).retire_with(&mut checkpoint),
                1 => {
                    let mut rib = crate::adj_rib_out::AdjRibOut::new(peer);
                    rib.insert(route);
                    rib.retire_with(&mut checkpoint);
                }
                2 => {
                    let mut baseline = super::super::update_groups::RegroupBaseline::default();
                    baseline.unicast.insert((prefix, 0), route);
                    baseline.retire_with(&mut checkpoint);
                }
                _ => {
                    // One real interned element followed by the sweep tail.
                    let mut attrs = crate::attr_set::AttrSet::new(vec![]);
                    manager.attr_intern.intern(&mut attrs);
                    let readiness = manager.replacement_readiness.clone();
                    // Use a separate callback so the existing mutable borrow
                    // of the intern table never aliases the manager.
                    manager
                        .attr_intern
                        .gc_with_checkpoint(&mut ClassifiedCheckpoint(|progress| {
                            if progress == RetirementProgress::Progress {
                                saw_progress = true;
                            } else if saw_progress && answer.is_none() {
                                answer = Some(enqueue(&tx));
                            }
                            super::super::replacement_readiness_cleanup_checkpoint(
                                &readiness,
                                cleanup_label,
                                progress,
                            );
                        }));
                }
            }
            assert!(answer.is_some(), "actual tail must be reached: {case}");
            assert_eq!(answer.unwrap().await.unwrap(), Ok(0));
            let state = manager
                .replacement_readiness
                .as_ref()
                .unwrap()
                .state
                .lock()
                .unwrap();
            body_replies.push(state.retirement.body_replied);
            assert_eq!(state.retirement.delivered, 1);
            if case != 0 {
                assert!(state.retirement.body_callbacks > 0);
            }
        }
        assert_eq!(
            body_replies,
            [0, 0, 0, 0],
            "all real empty/tail callbacks are boundaries"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn actual_nonempty_map_checkpoint_supplies_productive_reply() {
        let (manager, tx) = manager_with_queries(Duration::ZERO);
        let answer = enqueue(&tx);
        let mut map = std::collections::HashMap::from([(1_u8, 2_u8)]);
        let context = manager.replacement_readiness.clone();
        // Zero budget makes the controlled body callback eligible without any
        // wall-clock assertion or synthetic service-origin flag.
        context.as_ref().unwrap().state.lock().unwrap().budget = Duration::ZERO;
        crate::adj_rib_out::retire_hash_map(
            &mut map,
            &mut crate::adj_rib_out::ClassifiedCheckpoint(|progress| {
                super::super::replacement_readiness_cleanup_checkpoint(
                    &context,
                    "peer_adj_out_retirement",
                    progress,
                );
            }),
        );
        assert_eq!(answer.await.unwrap(), Ok(0));
        let state = context.as_ref().unwrap().state.lock().unwrap();
        assert_eq!(state.retirement.body_replied, 1);
        assert_eq!(state.retirement.body_callbacks, 2);
    }

    #[test]
    fn inactive_capture_does_not_collect_checkpoint_or_reply_counters() {
        let now = tokio::time::Instant::now();
        let mut owner = RetirementReadiness::new(now);
        assert_eq!(owner.epoch, 0);
        owner.checkpoint(
            now + Duration::from_secs(1),
            Some("peer_adj_out_retirement"),
            false,
        );
        owner.reply(true, true, true);
        assert_eq!(
            (
                owner.callbacks,
                owner.body_callbacks,
                owner.serviced,
                owner.body_replied
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(owner.last_callback, now);
        assert_eq!(
            owner.values(7, Duration::ZERO, Duration::ZERO)[1],
            1,
            "a later active epoch cannot adopt an old owner"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn callback_intervals_include_entry_body_gc_and_final_tail() {
        let now = tokio::time::Instant::now();
        let mut owner = RetirementReadiness::new(now);
        owner.epoch = 7;
        owner.checkpoint(now, None, true);
        tokio::time::advance(Duration::from_millis(10)).await;
        owner.checkpoint(
            tokio::time::Instant::now(),
            Some("peer_adj_in_retirement"),
            false,
        );
        tokio::time::advance(Duration::from_millis(20)).await;
        owner.checkpoint(
            tokio::time::Instant::now(),
            Some("peer_attribute_gc"),
            false,
        );
        owner.reply(false, true, true); // Already queued before this owner began.
        tokio::time::advance(Duration::from_millis(10)).await;
        owner.reply(true, true, true); // Query service must not reset callback spacing.
        // The last sample must include the final backing-allocation tail.
        tokio::time::advance(Duration::from_millis(21)).await;
        owner.checkpoint(tokio::time::Instant::now(), Some("terminal_cleanup"), true);
        let values = owner.values(7, Duration::from_millis(40), Duration::from_millis(25));
        assert_eq!(&values[..8], &[1, 0, 4, 2, 1, 2, 1, 1]);
        assert_eq!(&values[8..], &[31_000_000, 40_000_000, 25_000_000]);
    }

    #[test]
    fn mixed_and_cross_capture_owners_never_supply_valid_attribution() {
        let now = tokio::time::Instant::now();
        let mut owner = RetirementReadiness::new(now);
        owner.epoch = 7;
        owner.checkpoint(now, Some("peer_adj_out_retirement"), false);
        assert_eq!(owner.values(8, Duration::ZERO, Duration::ZERO)[1], 1);
        owner.checkpoint(now, Some("peer_regroup_retirement"), false);
        assert_eq!(owner.values(7, Duration::ZERO, Duration::ZERO)[1], 1);
        owner.labels = 2;
        owner.checkpoint(now, Some("other_work"), false);
        assert_eq!(owner.values(7, Duration::ZERO, Duration::ZERO)[1], 1);
    }

    #[test]
    fn a_dropped_or_unhealthy_reply_is_not_successful_owner_overlap() {
        let now = tokio::time::Instant::now();
        let mut owner = RetirementReadiness::new(now);
        owner.epoch = 7;
        owner.reply(true, false, true);
        assert_eq!((owner.admitted, owner.serviced, owner.delivered), (1, 1, 0));
    }
}

/// One active outbound peer's current EVPN ownership and ledger readout.
/// Peer peak covers the currently retained ledger generations; it disappears
/// after all records for that peer retire. Consumers must retain active samples.
#[derive(Clone, Debug)]
pub struct EvpnPeerBenchReceipt {
    pub peer: PeerId,
    pub owned_group: Option<usize>,
    pub dirty: bool,
    /// The current recovery handle has not returned to its dormant state.
    pub retained_recovery: bool,
    pub retained_provenance_bytes: usize,
    pub peak_provenance_bytes: usize,
    pub owed_markers: u8,
    pub pending_reset: bool,
}

/// Read-only fixture observation. Counts use existing map lengths and peer
/// metadata, never walk route bodies. No field proves deployment qualification.
#[derive(Clone, Debug)]
pub struct EvpnGroupBenchReceipt {
    pub owned_groups: usize,
    pub owned_members: usize,
    pub owned_routes: usize,
    pub private_routes: usize,
    pub dirty_owned_members: usize,
    pub retained_recovery_members: usize,
    pub retained_provenance_bytes: usize,
    pub peak_provenance_bytes: usize,
    /// Keys held in the ledger's dense slots, each stored once.
    pub live_provenance_slots: usize,
    /// Slot capacity; daemon bytes include it at the per-slot cost.
    pub provenance_slot_capacity: usize,
    pub max_peer_retained_provenance_bytes: usize,
    pub max_peer_peak_provenance_bytes: usize,
    pub peer_budget_bytes: usize,
    pub daemon_budget_bytes: usize,
    pub pending_recovery_resets: usize,
    pub completion_receipts: usize,
    pub owed_marker_members: usize,
    pub peers: Vec<EvpnPeerBenchReceipt>,
}

impl RibManager {
    /// Enable dormant EVPN ownership for eligible benchmark peers.
    /// RTC and per-client-best groups remain private, and ordinary group
    /// eligibility (including Add-Path exclusion) is unchanged. This hook is
    /// compiled out of normal builds and has no configuration/RPC/environment
    /// entry point. It establishes no deployment or resource qualification.
    ///
    /// # Panics
    ///
    /// Panics if active or deferred peer registrations already exist.
    #[must_use]
    pub fn with_bench_evpn_group_ownership(mut self) -> Self {
        assert!(
            self.outbound_peers.is_empty()
                && self.live_sessions.is_empty()
                && self.pending_initial_registrations.is_empty(),
            "enable the fixture before peer registration"
        );
        self.bench_evpn_group_ownership = true;
        self
    }

    /// Let a paced turn run for up to `budget`, so that a loaded host does
    /// not change how many pages it reads.
    #[must_use]
    pub fn with_bench_poll_budget(mut self, budget: std::time::Duration) -> Self {
        self.flush_poll_budget = budget;
        self.service_interval = budget;
        self
    }

    /// Observe actual ownership, simultaneous dirty membership and existing
    /// provenance charge. Settled primary-record metadata may remain charged;
    /// consumers must retain that baseline and sample peer peaks while active.
    /// Pending reset count is current state, not an execution counter; use all
    /// existing cause-labelled executed-reset metrics to establish zero resets.
    #[must_use]
    pub fn bench_evpn_group_receipt(&self) -> EvpnGroupBenchReceipt {
        let mut peers = self
            .outbound_peers
            .keys()
            .map(|&peer| {
                let usage = self.evpn_recovery.peer_usage(peer);
                EvpnPeerBenchReceipt {
                    peer,
                    owned_group: self.evpn_grouped_member_of(peer),
                    dirty: self.dirty_peers.contains(&peer),
                    retained_recovery: self
                        .evpn_recovery_handle(peer)
                        .is_some_and(|handle| !self.evpn_recovery.is_dormant(handle)),
                    retained_provenance_bytes: usage.retained,
                    peak_provenance_bytes: usage.peak,
                    owed_markers: self.bench_evpn_owed_markers(peer),
                    pending_reset: self.evpn_recovery_reset_pending(peer),
                }
            })
            .collect::<Vec<_>>();
        peers.sort_unstable_by_key(|row| row.peer);
        let daemon = self.evpn_recovery.daemon_usage();
        let slots = self.evpn_recovery.slot_usage();
        let (peer_budget_bytes, daemon_budget_bytes) = self.evpn_recovery.limits();
        EvpnGroupBenchReceipt {
            owned_groups: self
                .group_ribs
                .values()
                .filter(|group| group.owns_evpn_routes())
                .count(),
            owned_members: peers.iter().filter(|row| row.owned_group.is_some()).count(),
            owned_routes: self
                .group_ribs
                .values()
                .filter(|group| group.owns_evpn_routes())
                .map(|group| group.table.evpn_len())
                .sum(),
            private_routes: self
                .adj_ribs_out
                .values()
                .map(crate::adj_rib_out::AdjRibOut::evpn_len)
                .sum(),
            dirty_owned_members: peers
                .iter()
                .filter(|row| row.owned_group.is_some() && row.dirty)
                .count(),
            retained_recovery_members: peers.iter().filter(|row| row.retained_recovery).count(),
            retained_provenance_bytes: daemon.retained,
            peak_provenance_bytes: daemon.peak,
            live_provenance_slots: slots.live,
            provenance_slot_capacity: slots.capacity,
            max_peer_retained_provenance_bytes: peers
                .iter()
                .map(|row| row.retained_provenance_bytes)
                .max()
                .unwrap_or(0),
            max_peer_peak_provenance_bytes: peers
                .iter()
                .map(|row| row.peak_provenance_bytes)
                .max()
                .unwrap_or(0),
            peer_budget_bytes,
            daemon_budget_bytes,
            pending_recovery_resets: peers.iter().filter(|row| row.pending_reset).count(),
            completion_receipts: self.evpn_feed_receipt_count,
            owed_marker_members: peers.iter().filter(|row| row.owed_markers != 0).count(),
            peers,
        }
    }

    pub(in crate::manager) fn bench_evpn_ownership_candidate(&self, peer: PeerId) -> bool {
        self.bench_evpn_group_ownership
            && !self.peer_per_client_best.contains(&peer)
            && self
                .peer_sendable_families
                .get(&peer)
                .is_some_and(|families| {
                    families.contains(&(Afi::L2Vpn, Safi::Evpn))
                        && !families.contains(&(Afi::Ipv4, Safi::RtConstrain))
                })
    }

    /// Start one process-local, bench-only capture after fixture convergence.
    /// Correctness mode exposes inventories and counters without durations.
    ///
    /// # Panics
    /// Panics when a prior capture has not finished.
    pub fn bench_start_retirement_capture(measured: bool) {
        assert!(!RETIREMENT_ACTIVE.load(Ordering::Relaxed));
        for counter in &RETIREMENT_COUNTS {
            counter.store(0, Ordering::Relaxed);
        }
        for counter in &RETIREMENT_READINESS {
            counter.store(0, Ordering::Relaxed);
        }
        RETIREMENT_EPOCH.fetch_add(1, Ordering::Relaxed);
        RETIREMENT_MEASURED.store(measured, Ordering::Relaxed);
        RETIREMENT_ACTIVE.store(true, Ordering::Release);
    }

    /// Stop after an actor FIFO barrier. Each four-field phase is calls,
    /// retired keys, groups, and elapsed nanoseconds (zero when unmeasured).
    /// Phase zero covers the VPN stage map; phase one only detached Adj-RIB-In.
    /// Phases two and three cover detached private Adj-RIB-Out and retained
    /// regroup baseline retirement, including their emptied backing allocations.
    ///
    /// # Panics
    /// Panics when no capture is active.
    #[must_use]
    pub fn bench_finish_retirement_capture() -> [u64; 16] {
        assert!(RETIREMENT_ACTIVE.swap(false, Ordering::Acquire));
        std::array::from_fn(|index| RETIREMENT_COUNTS[index].load(Ordering::Relaxed))
    }

    /// Three bounded cleanup-owner aggregates: received rows including GC,
    /// private outbound rows, and regroup baseline. Each eleven-field slot holds
    /// owners, invalid owners, callbacks, productive callbacks, in-owner query
    /// admissions, serviced queries, delivered in-owner replies, successful
    /// replies at nonforced tagged cleanup callbacks, maximum callback
    /// interval, eligible-opportunity gap, and the existing service budget.
    #[must_use]
    pub fn bench_retirement_readiness() -> [u64; 33] {
        std::array::from_fn(|index| RETIREMENT_READINESS[index].load(Ordering::Relaxed))
    }
}

/// Component-only inputs; no live group ownership or route delivery is enabled.
#[derive(Clone, Copy, Debug)]
pub struct RecoveryScanSpec {
    pub family: &'static str,
    pub keys: usize,
    pub records: usize,
    pub sparse: bool,
    pub shared: bool,
    pub shuffled: bool,
}

/// Proof-checked capture result, separate from timing collected by the caller.
#[derive(Clone, Debug, Default)]
pub struct RecoveryScanReceipt {
    pub old_keys: usize,
    pub additions: usize,
    pub shape_callbacks: usize,
    pub comparisons: usize,
    pub mismatches: usize,
    pub selected_strategy: &'static str,
    pub selection_reason: &'static str,
    pub cold_anchor_strategy: &'static str,
    pub source_slots: usize,
    pub proof_keys: usize,
    pub retained_bytes: usize,
    pub peak_bytes: usize,
    pub empty_bytes: usize,
    pub settled_bytes: usize,
    pub shared: bool,
    pub refusal: Option<&'static str>,
}

fn scan_peer(index: usize) -> PeerId {
    PeerId::from_addr(IpAddr::V4(Ipv4Addr::from(
        0xc000_0200_u32 + u32::try_from(index).expect("bounded scan owner index"),
    )))
}

fn scan_old(spec: RecoveryScanSpec) -> impl Iterator<Item = usize> {
    let additions = if spec.sparse {
        spec.records.min(spec.keys)
    } else {
        0
    };
    additions..spec.keys + additions
}

fn scan_common_key(
    spec: RecoveryScanSpec,
    n: usize,
) -> super::update_groups::admitted_recovery::Key {
    use super::update_groups::admitted_recovery::Key;
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, RouteDistinguisher, VpnPrefix, VpnRouteKey};
    let v4 = if spec.keys == 1_230_000 {
        1_000_000
    } else {
        spec.keys * 4 / 5
    };
    let prefix = if n < v4 {
        rustbgpd_wire::Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::from(u32::try_from(n).unwrap()),
            32,
        ))
    } else {
        rustbgpd_wire::Prefix::V6(Ipv6Prefix::new(std::net::Ipv6Addr::from(n as u128), 128))
    };
    if spec.family == "full-uc" {
        Key::Unicast(prefix, 0)
    } else {
        Key::Vpn(
            VpnRouteKey {
                route_distinguisher: RouteDistinguisher::ZERO,
                prefix: match prefix {
                    rustbgpd_wire::Prefix::V4(prefix) => VpnPrefix::V4 {
                        addr: prefix.addr,
                        len: prefix.len,
                    },
                    rustbgpd_wire::Prefix::V6(prefix) => VpnPrefix::V6 {
                        addr: prefix.addr,
                        len: prefix.len,
                    },
                },
            },
            0,
        )
    }
}

fn scan_evpn_key(n: usize) -> rustbgpd_wire::EvpnRouteKey {
    use rustbgpd_wire::{
        EthernetTagId, EvpnIpPrefixValue, EvpnRouteKey, Ipv4Prefix, MacAddress, RouteDistinguisher,
    };
    let n = u32::try_from(n).expect("bounded scan key");
    if n.is_multiple_of(5) {
        EvpnRouteKey::IpPrefix {
            rd: RouteDistinguisher::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::from(n), 32)),
        }
    } else {
        let octets = n.to_be_bytes();
        EvpnRouteKey::MacIp {
            rd: RouteDistinguisher::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac: MacAddress([2, 0, octets[0], octets[1], octets[2], octets[3]]),
            ip: None,
        }
    }
}

enum ScanCommonRoute {
    Unicast(Route),
    Vpn(crate::route::VpnRibRoute),
}

fn scan_common_route(spec: RecoveryScanSpec, n: usize, at: std::time::Instant) -> ScanCommonRoute {
    use super::update_groups::admitted_recovery::Key;
    use crate::route::{ReceivedAt, RouteOrigin, VpnRibRoute};
    let attributes = crate::attr_set::AttrSet::new(vec![]);
    match scan_common_key(spec, n) {
        Key::Unicast(prefix, path_id) => ScanCommonRoute::Unicast(Route {
            prefix,
            path_id,
            next_hop: scan_peer(0).addr(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: scan_peer(0),
            attributes,
            received_at: ReceivedAt::from_instant(at),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::LOCALHOST,
            is_stale: false,
            status: crate::route::PathStatus::default(),
            validation_state: rustbgpd_wire::RpkiValidation::default(),
            aspa_state: rustbgpd_wire::AspaValidation::default(),
            received_as_path: None,
            aspa_context: crate::route::AspaContextId::default(),
        }),
        Key::Vpn(key, path_id) => ScanCommonRoute::Vpn(VpnRibRoute {
            nlri: rustbgpd_wire::VpnNlri {
                labels: vec![],
                route_distinguisher: key.route_distinguisher,
                prefix: key.prefix,
            },
            path_id,
            next_hop: scan_peer(0).addr(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: scan_peer(0),
            attributes,
            received_at: at,
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::LOCALHOST,
            is_stale: false,
            status: crate::route::PathStatus::default(),
        }),
    }
}

fn scan_evpn_route(n: usize, at: std::time::Instant) -> crate::route::EvpnRibRoute {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EvpnIpPrefixRoute, EvpnMacIp, EvpnRoute, EvpnRouteKey, MplsLabel,
    };
    let label = MplsLabel::new(100);
    let route = match scan_evpn_key(n) {
        EvpnRouteKey::MacIp {
            rd,
            ethernet_tag,
            mac,
            ip,
        } => EvpnRoute::MacIp(EvpnMacIp {
            rd,
            ethernet_tag,
            mac,
            ip,
            esi: EthernetSegmentIdentifier::ZERO,
            label1: label,
            label2: None,
        }),
        EvpnRouteKey::IpPrefix {
            rd,
            ethernet_tag,
            prefix,
        } => EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            ethernet_tag,
            prefix,
            esi: EthernetSegmentIdentifier::ZERO,
            gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label,
        }),
        _ => unreachable!("scan fixture uses only Type2/5"),
    };
    crate::route::EvpnRibRoute {
        route,
        next_hop: scan_peer(0).addr(),
        link_local_next_hop: None,
        peer: scan_peer(0),
        attributes: crate::attr_set::AttrSet::new(vec![]),
        received_at: at,
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::LOCALHOST,
        is_stale: false,
        is_llgr_stale: false,
    }
}

fn shuffle_scan<T>(rows: &mut [T]) {
    let mut state = 0x2b41_fe6c_b924_4b17_u64;
    for index in (1..rows.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let target = usize::try_from(state % u64::try_from(index + 1).unwrap()).unwrap();
        rows.swap(index, target);
    }
}

/// Exercise the production count/reserve/populate/seal paths with a live older
/// universe. `phase` brackets only target work: fixture setup and proof checking
/// are outside it. A counted pass is deliberately distinct from a timed pass.
///
/// # Panics
///
/// Panics for unsupported profiles, out-of-range key/record counts, or a proof
/// that differs from the authoritative fixture or fails to release its credit.
pub fn bench_recovery_capture_scan(
    spec: RecoveryScanSpec,
    counted: bool,
    mut phase: impl FnMut(&'static str, bool),
) -> RecoveryScanReceipt {
    assert!(matches!(spec.family, "full-uc" | "full-vpn" | "evpn-soak"));
    assert!((2..=480).contains(&spec.records) && (1..=1_230_000).contains(&spec.keys));
    let mut receipt = RecoveryScanReceipt::default();
    let mut callbacks = 0;
    let mut checkpoint = |force: bool| {
        if !force {
            callbacks += 1;
        }
    };
    let result = if counted {
        run_recovery_scan(spec, &mut receipt, &mut phase, &mut checkpoint)
    } else {
        run_recovery_scan(spec, &mut receipt, &mut phase, &mut |_| {})
    };
    receipt.shape_callbacks = callbacks;
    receipt.refusal = result.err();
    receipt
}

fn run_recovery_scan(
    spec: RecoveryScanSpec,
    receipt: &mut RecoveryScanReceipt,
    phase: &mut impl FnMut(&'static str, bool),
    checkpoint: &mut impl FnMut(bool),
) -> Result<(), &'static str> {
    if spec.family == "evpn-soak" {
        run_evpn_recovery_scan(spec, receipt, phase, checkpoint)
    } else {
        run_common_recovery_scan(spec, receipt, phase, checkpoint)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the component fixture keeps untimed setup, measured capture and proof settlement in one ordered path"
)]
fn run_common_recovery_scan(
    spec: RecoveryScanSpec,
    receipt: &mut RecoveryScanReceipt,
    phase: &mut impl FnMut(&'static str, bool),
    shape_checkpoint: &mut impl FnMut(bool),
) -> Result<(), &'static str> {
    use super::update_groups::admitted_recovery::{
        AdmittedRecovery, FullCaptureFallback, FullCaptureStrategy, Key,
    };
    use crate::adj_rib_out::AdjRibOut;
    let mut ledger = AdmittedRecovery::new();
    receipt.empty_bytes = ledger.bytes();
    for index in 1..spec.records - 1 {
        ledger
            .insert_empty_with_checkpoint(scan_peer(index), &mut |_| {})
            .map_err(|e| e.cause.as_str())?;
    }
    let anchor = scan_peer(0);
    // Like a group table, the fixture logs VPN key changes for pool reuse.
    let mut table = AdjRibOut::with_capacity(anchor, spec.keys).with_vpn_key_log();
    let at = std::time::Instant::now();
    let mut insertion = (0..spec.keys).collect::<Vec<_>>();
    if spec.shuffled {
        shuffle_scan(&mut insertion);
    }
    for n in insertion {
        match scan_common_route(spec, n, at) {
            ScanCommonRoute::Unicast(route) => table.insert(route),
            ScanCommonRoute::Vpn(route) => table.insert_vpn(route),
        }
    }
    let uc_key = |route: &crate::route::Route| Some(Key::Unicast(route.prefix, route.path_id));
    let vpn_key = |route: &crate::route::VpnRibRoute| {
        let key = route.key();
        Some(Key::Vpn(key.nlri_key, key.path_id))
    };
    // Both warm arms retain the same shared cold anchor and actual slot lineage.
    // Production shares unicast through slab slots and VPN through pool buckets.
    let shared_strategy = if spec.family == "full-vpn" {
        "vpn-pool-shared"
    } else {
        "uc-slab-shared"
    };
    receipt.cold_anchor_strategy = shared_strategy;
    phase("cold_anchor_capture", true);
    let cold = (|| {
        ledger.begin_capture_with_checkpoint(anchor, &mut |_| {})?;
        let cold = ledger.capture_full_old_with_checkpoint(
            anchor,
            None,
            &table,
            true,
            uc_key,
            vpn_key,
            &mut |_| {},
        )?;
        ledger.seal_capture_with_checkpoint(anchor, &mut |_| {})?;
        Ok::<_, super::update_groups::admitted_recovery::Failure>(cold)
    })();
    phase("cold_anchor_capture", false);
    let cold = cold.map_err(|e| e.cause.as_str())?;
    if cold.strategy != FullCaptureStrategy::Indexed {
        return Err("anchor_not_shared");
    }
    let anchor_proof = ledger.get(&anchor).expect("sealed cold anchor proof");
    assert_eq!(anchor_proof.len(), spec.keys);
    assert!((0..spec.keys).all(|n| anchor_proof.contains(&scan_common_key(spec, n).into())));
    let hint = cold.handle;
    // Reuse some old slots, append others, and leave holes without rebuilding
    // the table from a different ordering than the immutable anchor index.
    if spec.sparse {
        let replaced = spec.records.min(spec.keys);
        let remove = |table: &mut AdjRibOut, n| match scan_common_key(spec, n) {
            Key::Unicast(prefix, id) => {
                assert!(table.withdraw(&prefix, id));
            }
            Key::Vpn(key, path_id) => {
                assert!(table.remove_vpn(&crate::route::VpnRibRouteKey {
                    nlri_key: key,
                    path_id
                }));
            }
        };
        for n in 0..replaced / 2 {
            remove(&mut table, n);
        }
        for n in spec.keys..spec.keys + replaced {
            match scan_common_route(spec, n, at) {
                ScanCommonRoute::Unicast(route) => table.insert(route),
                ScanCommonRoute::Vpn(route) => table.insert_vpn(route),
            }
        }
        for n in replaced / 2..replaced {
            remove(&mut table, n);
        }
    }
    receipt.source_slots = table.unicast_slot_count();
    let peer = scan_peer(spec.records - 1);
    phase("capture", true);
    let captured = (|| {
        ledger
            .begin_capture_with_checkpoint(peer, &mut |_| {})
            .map_err(|e| e.cause.as_str())?;
        let outcome = ledger
            .capture_full_old_with_checkpoint(
                peer,
                hint,
                &table,
                spec.shared,
                uc_key,
                vpn_key,
                &mut |_| {},
            )
            .map_err(|error| error.cause.as_str())?;
        receipt.old_keys = outcome.keys;
        receipt.shared = outcome.strategy == FullCaptureStrategy::Indexed;
        receipt.selected_strategy = if receipt.shared {
            shared_strategy
        } else {
            "exact-flat"
        };
        receipt.selection_reason = if spec.shared {
            match outcome.fallback {
                None => "eligible",
                Some(FullCaptureFallback::SharingDisabled) => "sharing-disabled",
                Some(FullCaptureFallback::MissingIndex) => "missing-index",
                Some(FullCaptureFallback::SlotChurn) => "slot-churn",
                Some(FullCaptureFallback::Representation) => "representation",
                Some(FullCaptureFallback::ShareRefused) => "share-refused",
            }
        } else {
            "explicit-flat-control"
        };
        receipt.mismatches = outcome.mismatches;
        ledger
            .seal_capture_with_checkpoint(peer, &mut |_| {})
            .map_err(|e| e.cause.as_str())
    })();
    phase("capture", false);
    // Shape is measured in its own invocation, after the complete capture so
    // an unmeasured extra classification cannot prewarm its timed input.
    if captured.is_ok() {
        phase("shape", true);
        let shape = ledger
            .full_old_shape_with_checkpoint(
                hint,
                &table,
                spec.shared,
                uc_key,
                vpn_key,
                shape_checkpoint,
            )
            .map_err(|error| error.cause.as_str())?;
        phase("shape", false);
        receipt.additions = shape.additions;
        receipt.comparisons = shape.comparisons;
        assert_eq!(receipt.old_keys, shape.count);
    }
    receipt.retained_bytes = ledger.bytes();
    receipt.peak_bytes = ledger.peak_bytes();
    if captured.is_ok() {
        let proof = ledger.get(&peer).expect("sealed target proof");
        receipt.proof_keys = proof.len();
        assert_eq!(proof.len(), spec.keys);
        assert!(scan_old(spec).all(|n| proof.contains(&scan_common_key(spec, n).into())));
        if spec.sparse {
            assert!(!proof.contains(&scan_common_key(spec, 0).into()));
        }
    }
    for index in 0..spec.records {
        ledger.remove_with_checkpoint(&scan_peer(index), &mut |_| {});
    }
    receipt.settled_bytes = ledger.bytes();
    assert_eq!(receipt.settled_bytes, receipt.empty_bytes);
    captured
}

/// EVPN has one representation: every capture interns keys into the ledger's
/// dense slots, so the shared and flat arms run the same path. The anchor
/// populates the slots a later capture finds; sparse OLD adds new keys.
fn run_evpn_recovery_scan(
    spec: RecoveryScanSpec,
    receipt: &mut RecoveryScanReceipt,
    phase: &mut impl FnMut(&'static str, bool),
    shape_checkpoint: &mut impl FnMut(bool),
) -> Result<(), &'static str> {
    use super::update_groups::recovery_provenance::{EvpnRecoveryProvenance, PeerSession};
    let mut ledger = EvpnRecoveryProvenance::new();
    receipt.cold_anchor_strategy = "not-measured";
    receipt.selected_strategy = "evpn-dense-slots";
    receipt.selection_reason = "single-representation";
    receipt.shared = true;
    receipt.empty_bytes = ledger.daemon_usage().retained;
    let owner = |index| PeerSession {
        peer: scan_peer(index),
        session_id: 1,
    };
    for index in 0..spec.records {
        ledger
            .register(owner(index))
            .map_err(|e| e.cause.as_str())?;
    }
    let anchor = ledger.primary_handle(owner(0)).unwrap();
    ledger
        .finish_recovery_with_checkpoint(anchor, &mut |_| {})
        .map_err(|e| e.cause.as_str())?;
    ledger.begin_capture(anchor).map_err(|e| e.cause.as_str())?;
    for n in 0..spec.keys {
        ledger
            .capture_key_with_checkpoint(anchor, scan_evpn_key(n), &mut |_| {})
            .map_err(|e| e.cause.as_str())?;
    }
    assert!(
        ledger
            .seal_capture_with_checkpoint(anchor, &mut |_| {})
            .map_err(|e| e.cause.as_str())?
    );
    let anchor_proof = ledger
        .proof(anchor)
        .unwrap()
        .expect("sealed EVPN anchor proof");
    assert_eq!(anchor_proof.len(), spec.keys);
    assert!((0..spec.keys).all(|n| anchor_proof.contains(&scan_evpn_key(n))));
    let target = ledger.primary_handle(owner(spec.records - 1)).unwrap();
    let at = std::time::Instant::now();
    let mut old = scan_old(spec)
        .map(|n| scan_evpn_route(n, at))
        .collect::<Vec<_>>();
    old.sort_unstable_by_key(crate::route::EvpnRibRoute::key);
    if spec.shuffled {
        shuffle_scan(&mut old);
    }
    receipt.old_keys = old.len();
    receipt.additions = scan_old(spec).filter(|n| *n >= spec.keys).count();
    phase("capture", true);
    let captured = (|| {
        ledger
            .finish_recovery_with_checkpoint(target, &mut |_| {})
            .map_err(|e| e.cause.as_str())?;
        ledger.begin_capture(target).map_err(|e| e.cause.as_str())?;
        for route in &old {
            assert!(
                ledger
                    .capture_key_with_checkpoint(target, route.key(), shape_checkpoint)
                    .map_err(|error| error.cause.as_str())?
            );
        }
        assert!(
            ledger
                .seal_capture_with_checkpoint(target, &mut |_| {})
                .map_err(|e| e.cause.as_str())?
        );
        Ok(())
    })();
    phase("capture", false);
    receipt.retained_bytes = ledger.daemon_usage().retained;
    receipt.peak_bytes = ledger.daemon_usage().peak;
    if captured.is_ok() {
        let proof = ledger.proof(target).unwrap().expect("sealed target proof");
        receipt.proof_keys = proof.len();
        assert_eq!(proof.len(), spec.keys);
        assert!(old.iter().all(|route| proof.contains(&route.key())));
        if spec.sparse {
            assert!(!proof.contains(&scan_evpn_key(0)));
        }
    }
    for index in 0..spec.records {
        if let Some(handle) = ledger.primary_handle(owner(index)) {
            assert!(ledger.retire_with_checkpoint(handle, &mut |_| {}));
        }
    }
    receipt.settled_bytes = ledger.daemon_usage().retained;
    assert_eq!(receipt.settled_bytes, receipt.empty_bytes);
    captured
}

/// Structural receipt for the production prefix-to-announcing-peers index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnicastPrefixPeersMemoryReceipt {
    pub entries: usize,
    pub capacity: usize,
    pub announcers_per_prefix: usize,
    pub prefix_size: usize,
    pub peer_address_size: usize,
    pub primary_value_size: usize,
    pub epoch_size: usize,
    pub spill_slots: usize,
}

/// Compact eager/lazy ordered-index receipt for dataplane paging benchmarks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataplanePrefixIndexBenchReceipt {
    pub prefixes: usize,
    pub index_bytes: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SelectionDeferralFamilyInventoryBenchReceipt {
    routes: usize,
    checksum: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SelectionDeferralInventoryBenchReceipt {
    loc_ipv4: SelectionDeferralFamilyInventoryBenchReceipt,
    loc_ipv6: SelectionDeferralFamilyInventoryBenchReceipt,
    adj_ipv4: SelectionDeferralFamilyInventoryBenchReceipt,
    adj_ipv6: SelectionDeferralFamilyInventoryBenchReceipt,
    source_stores: usize,
    nonempty_source_stores: usize,
    min_routes_per_source: usize,
    max_routes_per_source: usize,
}

static POLICY_TRANSITION_RECEIPT_PRINTED: AtomicBool = AtomicBool::new(false);
static PCB_ENUMERATION_PHASES: AtomicUsize = AtomicUsize::new(0);
static PCB_ENUMERATED_PREFIXES: AtomicUsize = AtomicUsize::new(0);
static PCB_STAGING_PHASES: AtomicUsize = AtomicUsize::new(0);
static PCB_STAGING_PREFIXES: AtomicUsize = AtomicUsize::new(0);
static PCB_EXACT_PHASES: AtomicUsize = AtomicUsize::new(0);
static PCB_COMMIT_PHASES: AtomicUsize = AtomicUsize::new(0);
static PCB_ENQUEUE_PHASES: AtomicUsize = AtomicUsize::new(0);
static PCB_TOTAL_ENUMERATION_NANOS: AtomicU64 = AtomicU64::new(0);
static PCB_TOTAL_STAGING_NANOS: AtomicU64 = AtomicU64::new(0);
static PCB_TOTAL_EXACT_NANOS: AtomicU64 = AtomicU64::new(0);
static PCB_TOTAL_COMMIT_NANOS: AtomicU64 = AtomicU64::new(0);
static PCB_TOTAL_ENQUEUE_NANOS: AtomicU64 = AtomicU64::new(0);

/// Bench-only receipt for the production EVPN dataplane generation gate.
#[derive(Debug)]
pub struct EvpnDataplaneQueryBenchReceipt {
    pub routes: Option<Vec<crate::route::EvpnRibRoute>>,
    pub row_visits: usize,
}

/// Time the production collection helper without receipt instrumentation.
#[must_use]
pub fn bench_evpn_dataplane_generation_query(
    rows: &[crate::route::EvpnRibRoute],
    relevant_rows: usize,
    known_generation: Option<u64>,
    current_generation: u64,
) -> Option<Vec<crate::route::EvpnRibRoute>> {
    super::collect_evpn_dataplane_routes(
        rows.iter(),
        known_generation,
        current_generation,
        rows.len(),
        relevant_rows,
    )
}

/// Drive the same generation equality and Type 1/2/3/5 materialization helper
/// used by the production actor query, with a deterministic visit receipt.
#[must_use]
pub fn bench_evpn_dataplane_generation_snapshot(
    rows: &[crate::route::EvpnRibRoute],
    known_generation: Option<u64>,
    current_generation: u64,
) -> EvpnDataplaneQueryBenchReceipt {
    let relevant_rows = rows
        .iter()
        .filter(|route| rustbgpd_wire::is_dataplane_route_type(route.route_type()))
        .count();
    let visits = Cell::new(0usize);
    let routes = super::collect_evpn_dataplane_routes(
        rows.iter()
            .inspect(|_| visits.set(visits.get().saturating_add(1))),
        known_generation,
        current_generation,
        rows.len(),
        relevant_rows,
    );
    EvpnDataplaneQueryBenchReceipt {
        routes,
        row_visits: visits.get(),
    }
}

#[derive(Clone, Copy)]
struct PerClientBestCandidateBenchAggregate {
    capture_active: bool,
    prefix_visits: usize,
    empty_sets: usize,
    singleton_sets: usize,
    multi_sets: usize,
    heap_backed_collections: usize,
}

impl PerClientBestCandidateBenchAggregate {
    const INACTIVE: Self = Self {
        capture_active: false,
        prefix_visits: 0,
        empty_sets: 0,
        singleton_sets: 0,
        multi_sets: 0,
        heap_backed_collections: 0,
    };

    const fn active() -> Self {
        Self {
            capture_active: true,
            ..Self::INACTIVE
        }
    }
}

thread_local! {
    static PCB_CANDIDATE_AGGREGATE: Cell<PerClientBestCandidateBenchAggregate> =
        const { Cell::new(PerClientBestCandidateBenchAggregate::INACTIVE) };
}

/// Bench-only proof that an authoritative per-client-best policy replacement
/// traversed the real full-resync selection arm. Durations are deliberately
/// coarse per-peer totals; no clock is read inside the prefix loop.
#[derive(Clone, Copy, Debug)]
pub struct PerClientBestResyncBenchReceipt {
    pub candidate_prefix_visits: usize,
    pub empty_candidate_sets: usize,
    pub singleton_candidate_sets: usize,
    pub multi_candidate_sets: usize,
    pub heap_backed_candidate_collections: usize,
    pub enumeration_phases: usize,
    pub enumerated_prefixes: usize,
    pub staging_phases: usize,
    pub staging_prefixes: usize,
    pub exact_phases: usize,
    pub commit_phases: usize,
    pub enqueue_phases: usize,
    pub total_enumeration: std::time::Duration,
    pub total_staging: std::time::Duration,
    pub total_exact_build_and_encode: std::time::Duration,
    pub total_private_commit: std::time::Duration,
    pub total_enqueue: std::time::Duration,
    pub pending_regroup_baselines: usize,
    pub pending_extra_withdraw_peers: usize,
    pub pending_exact_export_withdrawals: usize,
    pub exact_export_rejection_peers: usize,
    pub outbound_prefix_limit_peers: usize,
    pub forced_resync_peers: usize,
}

fn bench_duration_nanos(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn bench_add_duration(total: &AtomicU64, elapsed: std::time::Duration) {
    let nanos = bench_duration_nanos(elapsed);
    let _ = total.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(nanos))
    });
}

fn selection_deferral_prefix_checksum(prefix: Prefix) -> u64 {
    let raw = match prefix {
        Prefix::V4(prefix) => {
            u64::from(u32::from(prefix.addr))
                ^ (u64::from(prefix.len) << 32)
                ^ 0x04d5_1ec7_10a7_0001
        }
        Prefix::V6(prefix) => {
            let address = u128::from(prefix.addr);
            u64::try_from(address >> 64).expect("upper IPv6 half fits u64")
                ^ u64::try_from(address & u128::from(u64::MAX)).expect("lower IPv6 half fits u64")
                ^ (u64::from(prefix.len) << 48)
                ^ 0x06d5_1ec7_10a7_0001
        }
    };
    let mut mixed = raw.wrapping_add(0x9e37_79b9_7f4a_7c15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

fn selection_deferral_add_inventory(
    receipt: &mut SelectionDeferralFamilyInventoryBenchReceipt,
    prefix: Prefix,
) {
    receipt.routes = receipt.routes.saturating_add(1);
    receipt.checksum = receipt
        .checksum
        .wrapping_add(selection_deferral_prefix_checksum(prefix));
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Prometheus integer counters are exactly representable at benchmark scale"
)]
fn selection_deferral_counter_total(metrics: &rustbgpd_telemetry::BgpMetrics, name: &str) -> u64 {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .map_or(0, |family| {
            family
                .get_metric()
                .iter()
                .map(|metric| metric.get_counter().get_value() as u64)
                .sum()
        })
}

pub(in crate::manager) fn bench_record_per_client_best_candidates(
    cardinality: usize,
    heap_backed: bool,
) {
    PCB_CANDIDATE_AGGREGATE.with(|aggregate| {
        let mut receipt = aggregate.get();
        if !receipt.capture_active {
            return;
        }
        receipt.prefix_visits = receipt.prefix_visits.saturating_add(1);
        match cardinality {
            0 => receipt.empty_sets = receipt.empty_sets.saturating_add(1),
            1 => receipt.singleton_sets = receipt.singleton_sets.saturating_add(1),
            _ => receipt.multi_sets = receipt.multi_sets.saturating_add(1),
        }
        if heap_backed {
            receipt.heap_backed_collections = receipt.heap_backed_collections.saturating_add(1);
        }
        aggregate.set(receipt);
    });
}

pub(in crate::manager) fn bench_record_per_client_best_enumeration(
    prefixes: usize,
    elapsed: std::time::Duration,
) {
    PCB_ENUMERATION_PHASES.fetch_add(1, Ordering::Relaxed);
    PCB_ENUMERATED_PREFIXES.fetch_add(prefixes, Ordering::Relaxed);
    bench_add_duration(&PCB_TOTAL_ENUMERATION_NANOS, elapsed);
}

pub(in crate::manager) fn bench_record_per_client_best_staging(
    prefixes: usize,
    elapsed: std::time::Duration,
) {
    PCB_STAGING_PHASES.fetch_add(1, Ordering::Relaxed);
    PCB_STAGING_PREFIXES.fetch_add(prefixes, Ordering::Relaxed);
    bench_add_duration(&PCB_TOTAL_STAGING_NANOS, elapsed);
}

pub(in crate::manager) fn bench_record_per_client_best_exact(elapsed: std::time::Duration) {
    PCB_EXACT_PHASES.fetch_add(1, Ordering::Relaxed);
    bench_add_duration(&PCB_TOTAL_EXACT_NANOS, elapsed);
}

pub(in crate::manager) fn bench_record_per_client_best_commit(elapsed: std::time::Duration) {
    PCB_COMMIT_PHASES.fetch_add(1, Ordering::Relaxed);
    bench_add_duration(&PCB_TOTAL_COMMIT_NANOS, elapsed);
}

pub(in crate::manager) fn bench_record_per_client_best_enqueue(elapsed: std::time::Duration) {
    PCB_ENQUEUE_PHASES.fetch_add(1, Ordering::Relaxed);
    bench_add_duration(&PCB_TOTAL_ENQUEUE_NANOS, elapsed);
}

/// Instrumentation from the production clean-transition state machine.
#[derive(Clone, Copy, Debug)]
pub struct PolicyTransitionBenchReceipt {
    pub plan_builds: usize,
    pub full_exact_probes: usize,
    pub route_shell_materializations: usize,
    pub actor_polls: usize,
    pub max_actor_poll: std::time::Duration,
    pub max_prefix_snapshot_poll: std::time::Duration,
    pub max_finalize_poll: std::time::Duration,
    pub max_commit_poll: std::time::Duration,
    pub authoritative_peer_applies: usize,
    pub max_authoritative_peer_apply: std::time::Duration,
    pub max_uninterrupted_work: std::time::Duration,
}

/// Evidence that the fanout benchmark traversed the intended production
/// ingress and authoritative grouped commit paths rather than an
/// equality-suppressed or fallback path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdjRibOutFanoutBenchReceipt {
    pub update_groups: usize,
    pub grouped_peers: usize,
    pub ungrouped_peers: usize,
    pub dirty_peers: usize,
    pub grouped_unicast_routes: usize,
    pub private_unicast_routes: usize,
    pub routes_received_dispatches: usize,
    pub routes_received_withdrawals: usize,
    pub exact_probe_batches: usize,
    pub exact_probe_candidates: usize,
    pub exact_probe_nonzero_encoded_lengths: usize,
    pub exact_probe_cache_reuses: usize,
    pub successful_commits: usize,
    pub successful_enqueues: usize,
    pub family_gauge_writes: usize,
    pub last_family_gauge_write_mask: u8,
    pub pristine_otc_reconcile_candidates: usize,
    pub private_extra_prefix_scans: usize,
    pub first_peer_family_values: [i64; 7],
}

impl RibManager {
    /// Override the selection-deferral ledger identity limit for one bench
    /// fixture, so a small self-test shape can exercise the overflow path.
    pub fn bench_set_selection_deferral_identity_limit(&mut self, identities: usize) {
        self.set_bench_selection_deferral_identity_limit(identities);
    }

    /// Stable checksum contribution shared by the selection-deferral fixture
    /// generator and the actor-owned inventory walk.
    #[must_use]
    pub fn bench_selection_deferral_prefix_checksum(prefix: Prefix) -> u64 {
        selection_deferral_prefix_checksum(prefix)
    }

    /// Register one GR-waiting eBGP route-server session per synthetic peer.
    /// The returned receivers retain release-time payloads and `EoR`s; only any
    /// registration-time envelope is drained.
    ///
    /// # Panics
    ///
    /// Panics for an empty peer/family fixture, a peer index outside the
    /// benchmark address space, or an invalid channel capacity.
    #[must_use]
    pub fn bench_register_selection_deferral_route_server_peers<F>(
        &mut self,
        n_peers: usize,
        gate_families: &[(Afi, Safi)],
        sendable_families: &[(Afi, Safi)],
        channel_capacity: usize,
        mut make_exact_export_encoder: F,
    ) -> Vec<mpsc::Receiver<OutboundRouteUpdate>>
    where
        F: FnMut(u32) -> Arc<dyn ExactExportEncoder>,
    {
        assert!(n_peers > 0, "selection-deferral fixture needs peers");
        assert!(
            !gate_families.is_empty(),
            "selection-deferral fixture needs gate families"
        );
        assert!(
            !sendable_families.is_empty(),
            "selection-deferral fixture needs sendable families"
        );
        // An OPEN exchange cannot give a session a Graceful Restart family that
        // it did not negotiate, so these sessions do not wait in the others. If
        // there are any, one more session negotiates all gates and exports
        // nothing. It registers first: a gate ends when its sessions are done.
        let source = gate_families
            .iter()
            .any(|family| !sendable_families.contains(family))
            .then_some(n_peers);
        let mut receivers = Vec::with_capacity(n_peers + 1);
        for index in source.into_iter().chain(0..n_peers) {
            let (sendable, withheld) = if source == Some(index) {
                (&[][..], gate_families)
            } else {
                (sendable_families, &[][..])
            };
            let peer = Self::bench_peer_address(index);
            let session_id = u64::try_from(index)
                .expect("bench peer index fits u64")
                .saturating_add(1);
            let peer_asn = 4_200_000_000u32
                .saturating_add(u32::try_from(index).expect("bench peer index fits u32"));
            self.handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer,
                session_id,
                peer_restart_state: false,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: gate_families
                    .iter()
                    .filter(|family| sendable.contains(family) || withheld.contains(family))
                    .map(|&(afi, safi)| rustbgpd_wire::GracefulRestartFamily {
                        afi,
                        safi,
                        forwarding_preserved: true,
                    })
                    .collect(),
                peer_enhanced_refresh: true,
                peer_llgr_families: Vec::new(),
                local_llgr_stale_time: 0,
            });
            if !withheld.is_empty() {
                self.handle_update(RibUpdate::SetPeerWithheldFamilies {
                    peer,
                    session_id,
                    families: withheld
                        .iter()
                        .map(|&family| (family, ExactExportErrorCode::Encoding))
                        .collect(),
                });
            }
            let (outbound_tx, mut outbound_rx) = mpsc::channel(channel_capacity);
            self.pending_peer_export_encoders
                .insert((peer, session_id), make_exact_export_encoder(peer_asn));
            self.bench_register_peer(
                peer,
                PeerUpRegistration {
                    supersedes: None,
                    session_id,
                    peer_asn,
                    peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                    outbound_tx,
                    export_policy: None,
                    sendable_families: sendable.to_vec(),
                    is_ebgp: true,
                    route_reflector_client: false,
                    sole_neighbor: false,
                    orr_vantage: None,
                    per_client_best: false,
                    interpret_rfc1997: false,
                    add_path_send_families: Vec::new(),
                    negotiated_orf_recv: Vec::new(),
                    negotiated_llgr_families: Vec::new(),
                },
            );
            while outbound_rx.try_recv().is_ok() {}
            receivers.push(outbound_rx);
        }
        // The sessions under test come first.
        receivers.rotate_left(usize::from(source.is_some()));
        receivers
    }

    /// Return exact commutative checksums and source-store occupancy without
    /// cloning any route shell. The stable array layout is documented by the
    /// sole bench target that consumes this feature-gated seam.
    ///
    /// # Panics
    ///
    /// Panics only on a platform whose `usize` route count exceeds `u64`.
    #[must_use]
    pub fn bench_selection_deferral_inventory(&self) -> [u64; 12] {
        let mut receipt = SelectionDeferralInventoryBenchReceipt {
            source_stores: self.ribs.len(),
            min_routes_per_source: usize::MAX,
            ..SelectionDeferralInventoryBenchReceipt::default()
        };
        for route in self.loc_rib.iter() {
            match route.prefix {
                Prefix::V4(_) => {
                    selection_deferral_add_inventory(&mut receipt.loc_ipv4, route.prefix);
                }
                Prefix::V6(_) => {
                    selection_deferral_add_inventory(&mut receipt.loc_ipv6, route.prefix);
                }
            }
        }
        for rib in self.ribs.values() {
            let rows = rib.len();
            if rows > 0 {
                receipt.nonempty_source_stores = receipt.nonempty_source_stores.saturating_add(1);
            }
            receipt.min_routes_per_source = receipt.min_routes_per_source.min(rows);
            receipt.max_routes_per_source = receipt.max_routes_per_source.max(rows);
            for route in rib.iter() {
                match route.prefix {
                    Prefix::V4(_) => {
                        selection_deferral_add_inventory(&mut receipt.adj_ipv4, route.prefix);
                    }
                    Prefix::V6(_) => {
                        selection_deferral_add_inventory(&mut receipt.adj_ipv6, route.prefix);
                    }
                }
            }
        }
        if self.ribs.is_empty() {
            receipt.min_routes_per_source = 0;
        }
        [
            u64::try_from(receipt.loc_ipv4.routes).expect("route count fits u64"),
            receipt.loc_ipv4.checksum,
            u64::try_from(receipt.loc_ipv6.routes).expect("route count fits u64"),
            receipt.loc_ipv6.checksum,
            u64::try_from(receipt.adj_ipv4.routes).expect("route count fits u64"),
            receipt.adj_ipv4.checksum,
            u64::try_from(receipt.adj_ipv6.routes).expect("route count fits u64"),
            receipt.adj_ipv6.checksum,
            u64::try_from(receipt.source_stores).expect("source-store count fits u64"),
            u64::try_from(receipt.nonempty_source_stores).expect("source-store count fits u64"),
            u64::try_from(receipt.min_routes_per_source).expect("source rows fit u64"),
            u64::try_from(receipt.max_routes_per_source).expect("source rows fit u64"),
        ]
    }

    fn bench_selection_deferral_ledger_cleared(&self) -> bool {
        self.deferred_selection_keys.is_cleared()
    }

    /// Queue a Loc-RIB-count sentinel and drive expiry and release continuations.
    /// The release timer sums actor work; the sentinel also waits for receivers
    /// to read their admitted updates at the seams between turns.
    /// `expire = false` is the same-setup control.
    ///
    /// # Panics
    ///
    /// Panics unless primary updates and general queries are empty before the
    /// sentinel is queued, its depth becomes exactly one, the query replies
    /// synchronously, or the release leaves inconsistent gate/counter state.
    #[must_use]
    pub fn bench_selection_deferral_release_with_sentinel(
        &mut self,
        query_tx: &mpsc::Sender<RibUpdate>,
        families: &[(Afi, Safi)],
        snapshot_peer: PeerId,
        expire: bool,
        mut read_receivers: impl FnMut(),
    ) -> [u64; 14] {
        let primary_depth_before = self.primary_backlog();
        assert_eq!(primary_depth_before, 0, "primary update lane must be empty");
        assert_eq!(
            self.query_rx.len(),
            0,
            "general query lane must start empty"
        );

        let releases_before = selection_deferral_counter_total(
            &self.metrics,
            "bgp_selection_deferral_releases_total",
        );
        let timeouts_before = selection_deferral_counter_total(
            &self.metrics,
            "bgp_selection_deferral_timeouts_total",
        );
        let overflows_before = selection_deferral_counter_total(
            &self.metrics,
            "bgp_selection_deferral_ledger_overflows_total",
        );
        let (reply, mut response) = oneshot::channel();
        let sentinel_started = std::time::Instant::now();
        query_tx
            .try_send(RibUpdate::QueryLocRibCount { reply })
            .expect("general query channel has one reserved sentinel slot");
        let query_depth_before = self.query_rx.len();
        assert_eq!(
            query_depth_before, 1,
            "exactly one sentinel query must be queued"
        );
        let release_duration = if expire {
            let release_started = std::time::Instant::now();
            self.expire_selection_deferral();
            let mut actor_work = release_started.elapsed();
            while self.unicast_release_runnable() {
                read_receivers();
                let step_started = std::time::Instant::now();
                self.advance_unicast_release();
                actor_work += step_started.elapsed();
            }
            actor_work
        } else {
            std::time::Duration::ZERO
        };
        self.drain_queries(1);
        let sentinel_latency = sentinel_started.elapsed();
        let sentinel_loc_rib_count = response
            .try_recv()
            .expect("Loc-RIB-count sentinel replies through the query drain");
        let query_depth_after = self.query_rx.len();

        let rows = self
            .selection_deferral
            .as_ref()
            .map_or_else(Vec::new, |selection| selection.peer_snapshot(snapshot_peer));
        let relevant = rows
            .iter()
            .filter(|row| families.contains(&(row.afi, row.safi)))
            .collect::<Vec<_>>();
        let active_gates_after = relevant.iter().filter(|row| row.active).count();
        let released_gates_after = relevant.iter().filter(|row| !row.active).count();
        let timer_released_gates_after = relevant
            .iter()
            .filter(|row| !row.active && row.release_reason == "timer")
            .count();
        let releases_after = selection_deferral_counter_total(
            &self.metrics,
            "bgp_selection_deferral_releases_total",
        );
        let timeouts_after = selection_deferral_counter_total(
            &self.metrics,
            "bgp_selection_deferral_timeouts_total",
        );

        [
            u64::try_from(release_duration.as_nanos()).unwrap_or(u64::MAX),
            u64::try_from(sentinel_latency.as_nanos()).unwrap_or(u64::MAX),
            u64::try_from(sentinel_loc_rib_count).expect("Loc-RIB count fits u64"),
            u64::try_from(primary_depth_before).expect("channel depth fits u64"),
            u64::try_from(query_depth_before).expect("channel depth fits u64"),
            u64::try_from(query_depth_after).expect("channel depth fits u64"),
            releases_after.saturating_sub(releases_before),
            timeouts_after.saturating_sub(timeouts_before),
            u64::try_from(active_gates_after).expect("gate count fits u64"),
            u64::try_from(released_gates_after).expect("gate count fits u64"),
            u64::try_from(timer_released_gates_after).expect("gate count fits u64"),
            u64::from(self.bench_selection_deferral_ledger_cleared()),
            u64::try_from(relevant.len()).expect("gate count fits u64"),
            overflows_before,
        ]
    }

    /// Populate the manager's actual production prefix-to-announcing-peers
    /// index from prebuilt keys. The caller can therefore place prefix/input
    /// construction before an allocator baseline and isolate index growth.
    ///
    /// # Panics
    ///
    /// Panics unless the index starts empty or `announcers_per_prefix` is one
    /// or two; those constraints keep memory receipts structurally comparable.
    pub fn bench_populate_unicast_prefix_peers(
        &mut self,
        prefixes: &[Prefix],
        announcers_per_prefix: usize,
    ) -> UnicastPrefixPeersMemoryReceipt {
        assert!(self.unicast_prefix_peers.is_empty());
        assert!((1..=2).contains(&announcers_per_prefix));
        let peers = [
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        ];
        for &prefix in prefixes {
            for &peer in &peers[..announcers_per_prefix] {
                self.register_unicast_announcer(peer, prefix);
            }
        }
        UnicastPrefixPeersMemoryReceipt {
            entries: self.unicast_prefix_peers.len(),
            capacity: self.unicast_prefix_peers.capacity(),
            announcers_per_prefix,
            prefix_size: std::mem::size_of::<Prefix>(),
            peer_address_size: std::mem::size_of::<PeerId>(),
            primary_value_size: std::mem::size_of::<super::PrefixAnnouncers>(),
            epoch_size: std::mem::size_of::<super::AdjRibInEpoch>(),
            spill_slots: self.unicast_prefix_peers.spills.len(),
        }
    }

    /// Synthetic peer address used by [`Self::bench_register_peers`].
    ///
    /// Keeping address construction in one helper lets paging benchmarks
    /// query a real grouped member without duplicating the registration
    /// scheme.
    ///
    /// # Panics
    ///
    /// Panics when `index` exceeds `u32::MAX`, far beyond a useful benchmark.
    #[must_use]
    pub fn bench_peer_address(index: usize) -> PeerId {
        let idx = u32::try_from(index).expect("bench peer index fits in u32");
        let [_, b1, b2, b3] = idx.to_be_bytes();
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, b1, b2, b3)))
    }

    /// Register `n_peers` synthetic iBGP outbound peers (`10.a.b.c`), each
    /// cloning `export_policy` and advertising IPv4 unicast. Returns the peer
    /// receivers; the caller MUST hold them so the bounded channels stay open —
    /// a full or closed channel drops the fanout onto the dirty-peer resync path
    /// and stops measuring the steady-state advertise cost. Each registration's
    /// initial-table dump enqueues an End-of-RIB marker (even for an empty
    /// Loc-RIB); that marker is drained here so the channels genuinely start
    /// empty for the measured pass, independent of `channel_capacity`.
    /// `make_exact_export_encoder` must return a fresh authoritative encoder
    /// for each synthetic session so the measured path includes the same exact
    /// wire-size probe and immutable session snapshot as production. The
    /// writer-side owner fence is outside this RIB fanout benchmark.
    ///
    /// # Panics
    /// If `n_peers` exceeds `u32::MAX` — far beyond any realistic bench.
    #[must_use]
    pub fn bench_register_peers<F>(
        &mut self,
        n_peers: usize,
        export_policy: Option<&PolicyChain>,
        is_rr_client: bool,
        channel_capacity: usize,
        mut make_exact_export_encoder: F,
    ) -> Vec<mpsc::Receiver<OutboundRouteUpdate>>
    where
        F: FnMut() -> Arc<dyn ExactExportEncoder>,
    {
        self.bench_register_peers_with_profile(
            n_peers,
            export_policy,
            channel_capacity,
            |_| 64_512,
            false,
            false,
            is_rr_client,
            |_| make_exact_export_encoder(),
        )
    }

    /// Register one synthetic iBGP route-reflector client against the current
    /// Loc-RIB without draining its initial-table envelopes.
    ///
    /// The caller constructs the bounded channel and authoritative encoder
    /// before starting its timer, then inspects the receiver after registration
    /// to prove the timed call sent the expected route inventory and `EoR`. This
    /// keeps Loc-RIB fixture construction, channel allocation, and encoder
    /// construction outside an initial-table join measurement while still
    /// driving the same `PeerUp` registration, first update-group construction,
    /// and `send_initial_table` path as production.
    ///
    /// # Panics
    ///
    /// Panics when `index` exceeds `u32::MAX`, far beyond a useful benchmark.
    pub fn bench_join_route_reflector_peer(
        &mut self,
        index: usize,
        outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
        exact_export_encoder: Arc<dyn ExactExportEncoder>,
    ) {
        self.bench_enqueue_route_reflector_peer(index, outbound_tx, exact_export_encoder);
        self.bench_complete_deferred_registrations();
    }

    fn bench_enqueue_route_reflector_peer(
        &mut self,
        index: usize,
        outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
        exact_export_encoder: Arc<dyn ExactExportEncoder>,
    ) {
        let idx = u32::try_from(index).expect("bench peer index fits u32");
        let peer = Self::bench_peer_address(index);
        let session_id = u64::from(idx) + 1;
        self.pending_peer_export_encoders
            .insert((peer, session_id), exact_export_encoder);
        self.handle_peer_up(
            peer,
            PeerUpRegistration {
                supersedes: None,
                session_id,
                peer_asn: 64_512,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                outbound_tx,
                export_policy: None,
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: Vec::new(),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            },
        );
    }

    /// Register RR clients the way a reconnect burst on a busy actor does:
    /// every `PeerUp` installs its inbound half and defers its outbound
    /// registration and initial table to the run loop's queue. An
    /// unregistered placeholder at the queue head makes the actor look busy
    /// to the first joiner; the queue drain discards it like any entry whose
    /// session is gone.
    pub fn bench_defer_route_reflector_peers(
        &mut self,
        joiners: Vec<(
            usize,
            mpsc::Sender<OutboundRouteUpdate>,
            Arc<dyn ExactExportEncoder>,
        )>,
    ) {
        self.initial_dump_defer_min_routes = 0;
        self.pending_initial_registrations
            .push_back(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                203, 0, 113, 255,
            ))));
        for (index, outbound_tx, encoder) in joiners {
            self.bench_enqueue_route_reflector_peer(index, outbound_tx, encoder);
        }
    }

    fn bench_register_peer(&mut self, peer: PeerId, registration: PeerUpRegistration) {
        self.handle_peer_up(peer, registration);
        self.bench_complete_deferred_registrations();
    }

    /// Finish deferred registrations and first-group builds. Large unicast groups
    /// leave their writer-paced initial replay to [`Self::bench_finish_initial_replays`].
    pub fn bench_complete_deferred_registrations(&mut self) {
        // Registrations waiting for a replay slot resume in
        // [`Self::bench_finish_initial_replays`] as replays end.
        while self.first_group_build.is_some() || self.registration_runnable() {
            if self.optional_destination_retirement_active() {
                self.advance_optional_destination_retirement();
            } else if self.pending_destination_prestage.is_some() {
                self.advance_destination_prestage();
            } else {
                self.advance_pending_initial_registration();
            }
        }
    }

    /// Advance each remaining clean replay through the registration lane. Drain its
    /// writer envelopes between steps so dropping a page returns its operation latch.
    /// The returned duration counts producer work only.
    ///
    /// # Panics
    /// Panics if the caller leaves a writer full or holds an admitted page's latch.
    pub fn bench_finish_initial_replays(&mut self, mut drain: impl FnMut()) -> std::time::Duration {
        let mut elapsed = std::time::Duration::ZERO;
        loop {
            drain();
            if !self.initial_member_replays.runnable()
                && !self.initial_member_replays.parked()
                && !self.registration_runnable()
            {
                return elapsed;
            }
            let started = std::time::Instant::now();
            if !self.initial_member_replays.runnable() && self.initial_member_replays.parked() {
                assert!(
                    self.wake_initial_member_replay(),
                    "initial replay writer must drain"
                );
            }
            self.advance_pending_initial_registration();
            elapsed += started.elapsed();
        }
    }

    /// Register synthetic eBGP route-server clients with the supplied remote
    /// ASNs. All other manager-side grouping inputs remain homogeneous, so the
    /// benchmark isolates exact-export snapshot compatibility at realistic IXP
    /// fanout sizes without changing the established RR fixture above.
    #[must_use]
    pub fn bench_register_route_server_peers<F>(
        &mut self,
        remote_asns: &[u32],
        export_policy: Option<&PolicyChain>,
        channel_capacity: usize,
        make_exact_export_encoder: F,
    ) -> Vec<mpsc::Receiver<OutboundRouteUpdate>>
    where
        F: FnMut(u32) -> Arc<dyn ExactExportEncoder>,
    {
        self.bench_register_peers_with_profile(
            remote_asns.len(),
            export_policy,
            channel_capacity,
            |index| remote_asns[index],
            true,
            false,
            false,
            make_exact_export_encoder,
        )
    }

    /// Register synthetic eBGP route-server clients on the production
    /// per-client-best per-peer fallback. Since the ADR-0126 Phase 3
    /// classifier flip a unicast-only per-client-best peer GROUPS, so the
    /// fallback these fixtures promise requires a non-unicast-only session:
    /// each peer also negotiates `VPNv4` (no VPN routes exist in any fixture,
    /// so the wire stays pure IPv4-unicast). The explicit seam keeps the
    /// grouping disqualifier visible instead of adding a positional flag to
    /// callers.
    #[must_use]
    pub fn bench_register_per_client_best_route_server_peers<F>(
        &mut self,
        remote_asns: &[u32],
        export_policy: Option<&PolicyChain>,
        channel_capacity: usize,
        make_exact_export_encoder: F,
    ) -> Vec<mpsc::Receiver<OutboundRouteUpdate>>
    where
        F: FnMut(u32) -> Arc<dyn ExactExportEncoder>,
    {
        self.bench_register_peers_with_profile(
            remote_asns.len(),
            export_policy,
            channel_capacity,
            |index| remote_asns[index],
            true,
            true,
            false,
            make_exact_export_encoder,
        )
    }

    /// Register one synthetic iBGP RR client with negotiated IPv4-unicast
    /// Add-Path send. The returned receiver retains the initial-table route
    /// envelope and `EoR` so the caller can prove the setup inventory before
    /// measuring a replacement pass.
    ///
    /// # Panics
    ///
    /// Panics if `send_max` is zero.
    #[must_use]
    pub fn bench_register_add_path_peer(
        &mut self,
        export_policy: Option<&PolicyChain>,
        send_max: u32,
        channel_capacity: usize,
        exact_export_encoder: Arc<dyn ExactExportEncoder>,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        assert!(
            send_max > 0,
            "Add-Path benchmark requires a nonzero send_max"
        );
        let peer = Self::bench_peer_address(0);
        let session_id = 1;
        let (tx, rx) = mpsc::channel(channel_capacity);
        self.pending_peer_export_encoders
            .insert((peer, session_id), exact_export_encoder);
        self.bench_register_peer(
            peer,
            PeerUpRegistration {
                supersedes: None,
                session_id,
                peer_asn: 64_512,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                outbound_tx: tx,
                export_policy: export_policy.cloned(),
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![((Afi::Ipv4, Safi::Unicast), send_max)],
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            },
        );
        rx
    }

    /// Register one synthetic iBGP outbound peer for IPv4 unicast. With
    /// `orf`, the peer negotiates receive-side prefix ORF and installs those
    /// entries through the production `PeerOrfUpdate` path with When-to-refresh
    /// IMMEDIATE, which lifts the RFC 5291 §6 gate and floods the filtered
    /// table. Without it the peer is an ordinary non-ORF peer. The initial
    /// envelopes are drained before returning.
    ///
    /// # Panics
    ///
    /// Panics if `index` exceeds `u32::MAX` or the ORF install is refused.
    pub fn bench_register_orf_peer(
        &mut self,
        index: usize,
        channel_capacity: usize,
        orf: Option<Vec<rustbgpd_wire::AddressPrefixOrf>>,
        exact_export_encoder: Arc<dyn ExactExportEncoder>,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        let peer = Self::bench_peer_address(index);
        let session_id = u64::from(u32::try_from(index).expect("bench peer index fits u32")) + 1;
        let family = (Afi::Ipv4, Safi::Unicast);
        let (tx, mut rx) = mpsc::channel(channel_capacity);
        self.pending_peer_export_encoders
            .insert((peer, session_id), exact_export_encoder);
        self.bench_register_peer(
            peer,
            PeerUpRegistration {
                supersedes: None,
                session_id,
                peer_asn: 64_512,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                outbound_tx: tx,
                export_policy: None,
                sendable_families: vec![family],
                is_ebgp: false,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: Vec::new(),
                negotiated_orf_recv: if orf.is_some() {
                    vec![family]
                } else {
                    Vec::new()
                },
                negotiated_llgr_families: Vec::new(),
            },
        );
        if let Some(entries) = orf {
            let (reply, mut response) = oneshot::channel();
            self.handle_update(crate::update::RibUpdate::PeerOrfUpdate {
                peer,
                session_id,
                afi: family.0,
                safi: family.1,
                when: rustbgpd_wire::WhenToRefresh::Immediate,
                groups: vec![entries],
                reply,
            });
            response
                .try_recv()
                .expect("synchronous ORF reply")
                .expect("benchmark ORF entries install");
        }
        self.bench_finish_initial_replays(|| while rx.try_recv().is_ok() {});
        rx
    }

    /// Push one IPv4-unicast ORF message with When-to-refresh DEFER to the
    /// peer registered by [`Self::bench_register_orf_peer`] at `index`,
    /// through the production `PeerOrfUpdate` path.
    ///
    /// # Panics
    ///
    /// Panics if `index` exceeds `u32::MAX` or the ORF update is refused.
    pub fn bench_push_orf_defer(
        &mut self,
        index: usize,
        entries: Vec<rustbgpd_wire::AddressPrefixOrf>,
    ) {
        let peer = Self::bench_peer_address(index);
        let session_id = u64::from(u32::try_from(index).expect("bench peer index fits u32")) + 1;
        let (reply, mut response) = oneshot::channel();
        self.handle_update(crate::update::RibUpdate::PeerOrfUpdate {
            peer,
            session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            when: rustbgpd_wire::WhenToRefresh::Defer,
            groups: vec![entries],
            reply,
        });
        response
            .try_recv()
            .expect("synchronous ORF reply")
            .expect("benchmark ORF update installs");
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the bench seam keeps each production PeerUp grouping dimension explicit"
    )]
    fn bench_register_peers_with_profile<P, F>(
        &mut self,
        n_peers: usize,
        export_policy: Option<&PolicyChain>,
        channel_capacity: usize,
        mut peer_asn: P,
        is_ebgp: bool,
        per_client_best: bool,
        is_rr_client: bool,
        mut make_exact_export_encoder: F,
    ) -> Vec<mpsc::Receiver<OutboundRouteUpdate>>
    where
        P: FnMut(usize) -> u32,
        F: FnMut(u32) -> Arc<dyn ExactExportEncoder>,
    {
        let mut receivers = Vec::with_capacity(n_peers);
        for i in 0..n_peers {
            // Unique peer address `10.b1.b2.b3` from the index; the high byte is
            // dropped (n_peers far below 2^24 for any bench).
            let idx = u32::try_from(i).expect("bench peer count fits in u32");
            let peer = Self::bench_peer_address(i);
            let session_id = u64::from(idx) + 1;
            let peer_asn = peer_asn(i);
            let (tx, mut rx) = mpsc::channel(channel_capacity);
            self.pending_peer_export_encoders
                .insert((peer, session_id), make_exact_export_encoder(peer_asn));
            // ADR-0126 Decision 1: a unicast-only per-client-best session
            // classifies Groupable, so a per-client-best fixture peer must
            // negotiate a non-unicast-only family to stay on the per-peer
            // fallback these fixtures measure. No fixture seeds VPN routes,
            // so the negotiated-but-empty family never reaches an envelope,
            // a receipt counter, or a family gauge.
            let sendable_families = if per_client_best {
                vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)]
            } else {
                vec![(Afi::Ipv4, Safi::Unicast)]
            };
            self.bench_register_peer(
                peer,
                PeerUpRegistration {
                    supersedes: None,
                    session_id,
                    peer_asn,
                    peer_router_id: Ipv4Addr::new(192, 0, 2, 1), // shared bgp-id (irrelevant to fanout cost)
                    outbound_tx: tx,
                    export_policy: export_policy.cloned(),
                    sendable_families,
                    is_ebgp,
                    route_reflector_client: is_rr_client,
                    sole_neighbor: false,
                    orr_vantage: None, // no ORR vantage
                    per_client_best,
                    interpret_rfc1997: true, // interpret RFC 1997 (production default)
                    add_path_send_families: Vec::new(), // no Add-Path send
                    negotiated_orf_recv: Vec::new(), // no negotiated receive-side ORF
                    negotiated_llgr_families: Vec::new(), // no negotiated LLGR families
                },
            );
            // Drain the initial-table dump's End-of-RIB marker so the channel
            // starts empty for the measured fanout pass.
            self.bench_finish_initial_replays(|| while rx.try_recv().is_ok() {});
            receivers.push(rx);
        }
        receivers
    }

    /// Drive one production `RoutesReceived` envelope to completion through
    /// the manager dispatcher, bounded route chunks, recompute, distribution,
    /// and every mutation-version fence implemented by the selected git ref.
    /// This synchronous bench seam does not include manager-channel dequeue or
    /// Tokio actor scheduling.
    fn bench_apply_routes_received(
        &mut self,
        peer: PeerId,
        announced: Vec<Route>,
        withdrawn: Vec<(Prefix, u32)>,
    ) {
        let session_id = self
            .current_session_id(peer)
            .expect("benchmark source must register before delivering routes");
        self.handle_update(RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced,
            withdrawn,
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        while self.process_next_route_chunk() {}
    }

    /// Drain every update already queued on the primary channel in the
    /// production actor order: finish the pending route batch one chunk at a
    /// time, and admit the next queued update only when no chunk remains.
    /// This is the synchronous core of the actor's ready-update drain without
    /// its query seams or Tokio yields.
    pub fn bench_drain_primary_updates(&mut self) {
        loop {
            if self.process_next_route_chunk() || self.advance_validation_walk() {
                continue;
            }
            let Some(update) = self.try_recv_primary() else {
                return;
            };
            self.handle_update(update);
        }
    }

    /// Step the production registration, release and retry lanes between TCP
    /// drains in the transport wire tests. No primary input is admitted here.
    pub fn bench_step_refresh_work(&mut self) -> bool {
        if self.unicast_release_runnable() {
            self.advance_unicast_release();
        } else if self.pending_destination_prestage.is_some() {
            self.advance_destination_prestage();
        } else if self.first_group_build.is_some()
            || self.registration_runnable()
            || self.initial_member_replays.runnable()
            || self.wake_initial_member_replay()
        {
            self.advance_pending_initial_registration();
        } else if self.resync_tick_pending() {
            self.resync_dirty_peers_bounded();
        } else {
            return false;
        }
        true
    }

    /// Exercise the retry tick while the founder still owns the slot.
    pub fn bench_retry_refreshes(&mut self) {
        self.retry_deferred_refreshes(std::time::Instant::now());
    }

    /// The live job at the point a wire test submits a Normal refresh.
    #[must_use]
    pub fn bench_refresh_job(&self, peer: PeerId, afi: Afi) -> Option<&'static str> {
        if self.accepted_reload_build() {
            Some("reload")
        } else if self.first_group_build.is_some() {
            Some("founder")
        } else if self.pending_clean_policy_transition.is_some() {
            Some("clean")
        } else if self.source_departure.is_some() {
            Some("departure")
        } else if self.unicast_release_in_progress(afi) && !self.release_delivery_pending() {
            Some("release")
        } else if self.resync_reconcile_since(peer).is_some() {
            Some("resync")
        } else if self.is_initial_member_replay(peer) {
            Some("replay")
        } else {
            None
        }
    }

    /// Check both the selection hold and the ordinary retry queue.
    #[must_use]
    pub fn bench_refresh_owed(&self, peer: PeerId, afi: Afi) -> bool {
        self.orf_refresh_queued(peer, (afi, Safi::Unicast))
    }

    /// Check for residue once the transport has drained every envelope.
    #[must_use]
    pub fn bench_export_pending(&self, peer: PeerId, afi: Afi) -> bool {
        let family = (afi, Safi::Unicast);
        self.bench_refresh_owed(peer, afi)
            || self.pending_refresh_suppress_eor.contains(&(peer, family))
            || self.owes(peer, family)
            || self.eor.owes(peer, family)
            || self.is_initial_member_replay(peer)
            || self.outbound_operation_live(peer)
            || self.dirty_peers.contains(&peer)
    }

    /// Stop an unfenced Prepare after its first page of changed rows so a
    /// wire fixture can edit both visited and unvisited destination slots.
    ///
    /// # Panics
    /// If the fixture does not stage a full first page.
    pub fn bench_reach_inventory_page(&mut self) {
        let budget = std::mem::replace(&mut self.flush_poll_budget, std::time::Duration::ZERO);
        while self
            .prestaged_inventory
            .as_ref()
            .is_none_or(|inventory| inventory.announce.is_empty())
        {
            assert!(self.pending_destination_prestage.is_some());
            self.advance_destination_prestage();
        }
        self.flush_poll_budget = budget;
        assert_eq!(
            self.prestaged_inventory.as_ref().unwrap().announce.len(),
            super::POLICY_TRANSITION_ROUTE_SLICE
        );
    }

    /// Park at the first sealed clean-transition seam.
    ///
    /// # Panics
    /// If the fixture did not qualify for a paged transition.
    pub fn bench_reach_clean_seam(&mut self) {
        use super::distribution::CleanPolicyTransitionAdvance;
        for _ in 0..256 {
            let pending = self
                .pending_clean_policy_transition
                .take()
                .expect("clean pair");
            let CleanPolicyTransitionAdvance::Continue(next) =
                self.advance_clean_policy_transition(pending)
            else {
                panic!("transition ended before its first sealed seam");
            };
            let sealed = next.sealed_pair().is_some();
            self.pending_clean_policy_transition = Some(next);
            if sealed {
                return;
            }
        }
        panic!("no sealed seam after 256 transition steps");
    }

    /// Run the fenced job and the queued request through the real actor.
    /// Return the owner at EOF so the wire test can check outstanding debt.
    pub fn bench_finish_refresh_fence(mut self) -> impl Future<Output = Self> {
        self.rx.close();
        self.run_actor()
    }

    /// Inventory for production-path attribute-intern churn measurements:
    /// Adj-RIB-In routes, Loc-RIB routes, interned sets, and intern capacity.
    #[must_use]
    pub fn bench_attr_intern_inventory(&self) -> [usize; 4] {
        [
            self.ribs
                .values()
                .map(crate::adj_rib_in::AdjRibIn::len)
                .sum(),
            self.loc_rib.len(),
            self.attr_intern.len(),
            self.attr_intern.capacity(),
        ]
    }

    /// Displaced rows still awaiting the next deferred batch sweep.
    #[must_use]
    pub fn bench_attr_intern_displaced(&self) -> usize {
        self.attr_intern_gc_displaced
    }

    /// Deliver a prepared VPN batch through the production dispatcher.
    ///
    /// # Panics
    ///
    /// Panics if the source has not registered a session.
    pub fn bench_apply_vpn_routes_received(
        &mut self,
        peer: PeerId,
        announced: Vec<crate::route::VpnRibRoute>,
        withdrawn: Vec<crate::route::VpnRibRouteKey>,
    ) {
        let session_id = self
            .current_session_id(peer)
            .expect("benchmark source must register before delivering routes");
        self.handle_update(RibUpdate::VpnRoutesReceived {
            peer,
            session_id,
            announced,
            withdrawn,
        });
    }

    /// Read a VPN fixture's attributes from Adj-RIB-In and Loc-RIB.
    #[must_use]
    pub fn bench_vpn_attributes(
        &self,
        expected: &crate::route::VpnRibRoute,
    ) -> [Option<Arc<crate::attr_set::AttrSet>>; 2] {
        [
            self.ribs
                .get(&expected.peer)
                .and_then(|rib| rib.get_vpn(&expected.key()))
                .map(|route| Arc::clone(&route.attributes)),
            self.loc_rib
                .get_vpn(&expected.nlri.key())
                .map(|route| Arc::clone(&route.attributes)),
        ]
    }

    /// The neighbor whose route is best for `prefix`, if any.
    #[must_use]
    pub fn bench_best_peer(&self, prefix: Prefix) -> Option<PeerId> {
        self.loc_rib.get(&prefix).map(|route| route.peer)
    }

    /// Verify that a benchmark replacement reached both live unicast stores.
    ///
    /// # Panics
    ///
    /// Panics if the route is absent or either store retained old attributes.
    pub fn bench_assert_unicast_attributes(&self, expected: &Route) {
        let adj = self.ribs[&expected.peer]
            .get(&expected.prefix, expected.path_id)
            .expect("benchmark route remains in Adj-RIB-In");
        let best = self
            .loc_rib
            .get(&expected.prefix)
            .expect("benchmark route remains in Loc-RIB");
        assert_eq!(adj.attributes, expected.attributes);
        assert_eq!(best.attributes, expected.attributes);
    }

    /// Register `n_peers` eBGP route-server clients negotiating only the
    /// given unicast families, so plain and per-client-best peers both group.
    /// The initial-table output is drained; the receivers must stay alive.
    ///
    /// # Panics
    ///
    /// Panics when the peer count exceeds `u32::MAX`.
    #[must_use]
    pub fn bench_register_unicast_route_server_peers<F>(
        &mut self,
        n_peers: usize,
        families: &[(Afi, Safi)],
        per_client_best: bool,
        channel_capacity: usize,
        mut make_exact_export_encoder: F,
    ) -> Vec<mpsc::Receiver<OutboundRouteUpdate>>
    where
        F: FnMut(u32) -> Arc<dyn ExactExportEncoder>,
    {
        (0..n_peers)
            .map(|index| {
                let idx = u32::try_from(index).expect("bench peer count fits in u32");
                let peer = Self::bench_peer_address(index);
                let session_id = u64::from(idx) + 1;
                let peer_asn = 65_100 + idx;
                let (tx, mut rx) = mpsc::channel(channel_capacity);
                self.pending_peer_export_encoders
                    .insert((peer, session_id), make_exact_export_encoder(peer_asn));
                self.bench_register_peer(
                    peer,
                    PeerUpRegistration {
                        supersedes: None,
                        session_id,
                        peer_asn,
                        peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                        outbound_tx: tx,
                        export_policy: None,
                        sendable_families: families.to_vec(),
                        is_ebgp: true,
                        route_reflector_client: false,
                        sole_neighbor: false,
                        orr_vantage: None,
                        per_client_best,
                        interpret_rfc1997: true,
                        add_path_send_families: Vec::new(),
                        negotiated_orf_recv: Vec::new(),
                        negotiated_llgr_families: Vec::new(),
                    },
                );
                self.bench_finish_initial_replays(|| while rx.try_recv().is_ok() {});
                rx
            })
            .collect()
    }

    /// Mark the peer that [`Self::bench_join_route_reflector_peer`]
    /// registered at `index` dirty through the production seam, which
    /// captures a grouped member's admitted-key proof. Returns whether the
    /// peer is now dirty.
    pub fn bench_mark_joined_peer_dirty(&mut self, index: usize) -> bool {
        self.mark_outbound_dirty(Self::bench_peer_address(index))
    }

    /// Run production resync-timer ticks until no dirty peer remains
    /// runnable. Returns the dirty peers and recovery-proof entries left.
    pub fn bench_resync_dirty_peers(&mut self) -> (usize, usize) {
        while self.resync_tick_pending() && self.resync_dirty_peers_bounded() {}
        (
            self.dirty_peers.len(),
            self.pending_group_admitted.entries(),
        )
    }

    /// Deliver one IPv4 unicast ROUTE-REFRESH from the peer that
    /// [`Self::bench_join_route_reflector_peer`] registered at `index`,
    /// through the production `RouteRefreshRequest` dispatch.
    ///
    /// # Panics
    ///
    /// Panics when `index` exceeds `u32::MAX`, far beyond a useful benchmark.
    pub fn bench_route_refresh_joined_peer(&mut self, index: usize) {
        let idx = u32::try_from(index).expect("bench peer index fits u32");
        self.handle_update(RibUpdate::RouteRefreshRequest {
            peer: Self::bench_peer_address(index),
            session_id: u64::from(idx) + 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::new(AtomicBool::new(true)),
        });
    }

    /// Enter Graceful Restart for a synthetic source through the production
    /// `PeerGracefulRestart` path: its routes in `families` are retained and
    /// marked stale.
    pub fn bench_gr_restart(&mut self, peer: PeerId, families: &[(Afi, Safi)]) {
        self.handle_update(RibUpdate::PeerGracefulRestart {
            peer,
            session_id: 0,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: families.to_vec(),
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: Vec::new(),
            llgr_stale_time: 0,
        });
        self.bench_finish_source_departure();
    }

    /// Run the pages a retirement or a retention change left behind.
    fn bench_finish_source_departure(&mut self) {
        while self.source_departure.is_some() {
            self.advance_source_departure();
        }
    }

    /// Register a source's session 0 through the production
    /// `PeerUp` path, sending it no families, as transport does when the
    /// session reaches Established. The RIB refuses data and End-of-RIB from
    /// a peer with no registered session. Session 0 matches the stamp
    /// `bench_seed_loc_rib` and `bench_end_of_rib` use.
    pub fn bench_register_restarted_source(&mut self, peer: PeerId) {
        let (outbound_tx, _outbound_rx) = mpsc::channel(1);
        self.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 64_512,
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
        });
        self.bench_complete_deferred_registrations();
    }

    /// Deliver one End-of-RIB through the production `EndOfRib` dispatch, run
    /// the pages it leaves for a large unicast table (the parts below stay
    /// zero for those), and return `[total_ns, unicast_recompute_ns,
    /// unicast_distribute_ns, unicast_affected, unicast_changed,
    /// retained_stale_routes, gr_complete, attr_gc_ns, stale_count_ns,
    /// stale_resolution_ns]`.
    ///
    /// # Panics
    ///
    /// Panics only if a duration or count exceeds `u64`.
    #[must_use]
    pub fn bench_end_of_rib(&mut self, peer: PeerId, afi: Afi, safi: Safi) -> [u64; 10] {
        self.adj_rib_out_commit_stats.eor_unicast_affected = 0;
        self.adj_rib_out_commit_stats.eor_unicast_changed = 0;
        self.adj_rib_out_commit_stats.eor_unicast_recompute_ns = 0;
        self.adj_rib_out_commit_stats.eor_unicast_distribute_ns = 0;
        self.adj_rib_out_commit_stats.eor_attr_gc_ns = 0;
        self.adj_rib_out_commit_stats.eor_stale_count_ns = 0;
        self.adj_rib_out_commit_stats.eor_stale_resolution_ns = 0;
        let started = std::time::Instant::now();
        self.handle_update(RibUpdate::EndOfRib {
            peer,
            session_id: 0,
            afi,
            safi,
        });
        self.bench_finish_source_departure();
        let total = u64::try_from(started.elapsed().as_nanos()).expect("duration fits u64");
        let stats = self.adj_rib_out_commit_stats;
        let stale = self
            .ribs
            .get(&peer)
            .map_or(0, crate::adj_rib_in::AdjRibIn::retained_stale_count);
        [
            total,
            stats.eor_unicast_recompute_ns,
            stats.eor_unicast_distribute_ns,
            u64::try_from(stats.eor_unicast_affected).expect("count fits u64"),
            u64::try_from(stats.eor_unicast_changed).expect("count fits u64"),
            stale,
            u64::from(!self.gr_peers.contains_key(&peer)),
            stats.eor_attr_gc_ns,
            stats.eor_stale_count_ns,
            stats.eor_stale_resolution_ns,
        ]
    }

    /// Seed the Loc-RIB through the production dispatcher/chunk path, grouped
    /// into one envelope per synthetic source peer. Register a new synthetic
    /// source first; existing sessions keep their identity and export context.
    /// Timed ingestion callers register their sources in setup.
    pub fn bench_seed_loc_rib(&mut self, routes: Vec<Route>) {
        let mut by_peer: BTreeMap<PeerId, Vec<Route>> = BTreeMap::new();
        for route in routes {
            by_peer.entry(route.peer).or_default().push(route);
        }
        for (peer, announced) in by_peer {
            if self.current_session_id(peer).is_none() {
                self.bench_register_restarted_source(peer);
            }
            self.bench_apply_routes_received(peer, announced, Vec::new());
        }
    }

    /// Withdraw a prepared unicast inventory through one production
    /// `RoutesReceived` envelope. Callers build the owned withdrawal vector
    /// before starting their timer so the measured interval begins at the
    /// manager dispatcher and ends after its bounded route-chunk, recompute,
    /// and distribution work drains. Manager-channel dequeue and Tokio actor
    /// scheduling are outside this synchronous benchmark.
    pub fn bench_withdraw_loc_rib(&mut self, peer: PeerId, withdrawn: Vec<(Prefix, u32)>) {
        self.bench_apply_routes_received(peer, Vec::new(), withdrawn);
    }

    /// Withdraw and re-announce an existing unicast subset through production
    /// `RoutesReceived` envelopes. The final table is identical to the input
    /// fixture, so traversal remains a checksum oracle while the timed control
    /// includes each ref's actual chunking and invalidation behavior.
    ///
    /// # Panics
    ///
    /// Panics if a requested fixture route was not present in its source
    /// Adj-RIB-In; that would make the churn control incomparable.
    pub fn bench_churn_loc_rib(&mut self, routes: Vec<Route>) {
        let mut by_peer: BTreeMap<PeerId, Vec<Route>> = BTreeMap::new();
        for route in routes {
            by_peer.entry(route.peer).or_default().push(route);
        }
        for (&peer, peer_routes) in &by_peer {
            let withdrawn = peer_routes
                .iter()
                .map(|route| (route.prefix, route.path_id))
                .collect();
            self.bench_apply_routes_received(peer, Vec::new(), withdrawn);
        }
        for (peer, announced) in by_peer {
            self.bench_apply_routes_received(peer, announced, Vec::new());
        }
    }

    /// Fan `changed` out to every registered peer — the measured hot path. Both
    /// `distribute_changes` arguments are `changed`: for the bench's single-best,
    /// no-Add-Path peers, best-changed and affected are the same set.
    pub fn bench_distribute(&mut self, changed: &HashSet<Prefix>) {
        self.distribute_changes(changed, changed);
    }

    /// Replace existing unicast routes in their source Adj-RIB-In and
    /// recompute Loc-RIB without distributing the change. This fixture-only
    /// seam puts a real wire-visible change immediately in front of the timed
    /// production distribution path; setup, interning, and recompute remain
    /// outside the accumulated duration.
    ///
    /// # Panics
    ///
    /// Panics if a source Adj-RIB-In is absent or the replacement does not
    /// change every requested Loc-RIB best.
    #[must_use]
    pub fn bench_prepare_unicast_replacement(&mut self, routes: Vec<Route>) -> HashSet<Prefix> {
        let expected = routes.len();
        let mut by_peer: BTreeMap<PeerId, Vec<Route>> = BTreeMap::new();
        for route in routes {
            by_peer.entry(route.peer).or_default().push(route);
        }

        let mut changed = HashSet::new();
        for (peer, mut routes) in by_peer {
            let mut affected = HashSet::with_capacity(routes.len());
            for route in &mut routes {
                self.attr_intern.intern(&mut route.attributes);
                affected.insert(route.prefix);
            }
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("benchmark source Adj-RIB-In remains registered");
            for route in routes {
                rib.insert(route);
            }
            for prefix in &affected {
                self.register_unicast_announcer(peer, *prefix);
            }
            changed.extend(self.recompute_best_after_announce(peer, &affected));
        }
        assert_eq!(
            changed.len(),
            expected,
            "every benchmark replacement must change its Loc-RIB best"
        );
        changed
    }

    /// Replace a multi-path prefix's complete candidate inventory without
    /// distributing it. Unlike the single-best replacement helper, every
    /// candidate may change while the selected best remains stable.
    ///
    /// # Panics
    ///
    /// Panics if any replacement's source `AdjRibIn` is absent.
    #[must_use]
    pub fn bench_prepare_multipath_replacement(&mut self, routes: Vec<Route>) -> HashSet<Prefix> {
        let mut by_peer: BTreeMap<PeerId, Vec<Route>> = BTreeMap::new();
        let mut affected = HashSet::new();
        for route in routes {
            affected.insert(route.prefix);
            by_peer.entry(route.peer).or_default().push(route);
        }
        for (peer, mut routes) in by_peer {
            let mut peer_affected = HashSet::with_capacity(routes.len());
            for route in &mut routes {
                self.attr_intern.intern(&mut route.attributes);
                peer_affected.insert(route.prefix);
            }
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("benchmark source Adj-RIB-In remains registered");
            for route in routes {
                rib.insert(route);
            }
            for prefix in &peer_affected {
                self.register_unicast_announcer(peer, *prefix);
            }
            let _ = self.recompute_best_after_announce(peer, &peer_affected);
        }
        affected
    }

    /// Count the production Adj-RIB-In candidates for `prefix` through the
    /// same reverse-index collector used by Add-Path selection.
    #[must_use]
    pub fn bench_unicast_candidate_count(&self, prefix: Prefix) -> usize {
        Self::unicast_candidates(&self.ribs, &self.unicast_prefix_peers, &prefix, false).count()
    }

    /// Reset the production-path counters immediately before one measured
    /// fanout pass.
    pub fn bench_reset_adj_rib_out_fanout_receipt(&mut self) {
        self.adj_rib_out_commit_stats = super::AdjRibOutCommitStats::default();
    }

    /// Reset the feature-gated per-client-best full-resync instrumentation.
    pub fn bench_reset_per_client_best_resync_receipt(&mut self) {
        PCB_CANDIDATE_AGGREGATE.set(PerClientBestCandidateBenchAggregate::active());
        for counter in [
            &PCB_ENUMERATION_PHASES,
            &PCB_ENUMERATED_PREFIXES,
            &PCB_STAGING_PHASES,
            &PCB_STAGING_PREFIXES,
            &PCB_EXACT_PHASES,
            &PCB_COMMIT_PHASES,
            &PCB_ENQUEUE_PHASES,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        for total in [
            &PCB_TOTAL_ENUMERATION_NANOS,
            &PCB_TOTAL_STAGING_NANOS,
            &PCB_TOTAL_EXACT_NANOS,
            &PCB_TOTAL_COMMIT_NANOS,
            &PCB_TOTAL_ENQUEUE_NANOS,
        ] {
            total.store(0, Ordering::Relaxed);
        }
    }

    /// Capture the most recent per-client-best full-resync phase and residue
    /// proof. The returned non-`Eq` receipt deliberately carries durations.
    #[must_use]
    pub fn bench_per_client_best_resync_receipt(&self) -> PerClientBestResyncBenchReceipt {
        let candidates = PCB_CANDIDATE_AGGREGATE.get();
        PCB_CANDIDATE_AGGREGATE.set(PerClientBestCandidateBenchAggregate {
            capture_active: false,
            ..candidates
        });
        let load = |counter: &AtomicUsize| counter.load(Ordering::Relaxed);
        let duration =
            |total: &AtomicU64| std::time::Duration::from_nanos(total.load(Ordering::Relaxed));
        PerClientBestResyncBenchReceipt {
            candidate_prefix_visits: candidates.prefix_visits,
            empty_candidate_sets: candidates.empty_sets,
            singleton_candidate_sets: candidates.singleton_sets,
            multi_candidate_sets: candidates.multi_sets,
            heap_backed_candidate_collections: candidates.heap_backed_collections,
            enumeration_phases: load(&PCB_ENUMERATION_PHASES),
            enumerated_prefixes: load(&PCB_ENUMERATED_PREFIXES),
            staging_phases: load(&PCB_STAGING_PHASES),
            staging_prefixes: load(&PCB_STAGING_PREFIXES),
            exact_phases: load(&PCB_EXACT_PHASES),
            commit_phases: load(&PCB_COMMIT_PHASES),
            enqueue_phases: load(&PCB_ENQUEUE_PHASES),
            total_enumeration: duration(&PCB_TOTAL_ENUMERATION_NANOS),
            total_staging: duration(&PCB_TOTAL_STAGING_NANOS),
            total_exact_build_and_encode: duration(&PCB_TOTAL_EXACT_NANOS),
            total_private_commit: duration(&PCB_TOTAL_COMMIT_NANOS),
            total_enqueue: duration(&PCB_TOTAL_ENQUEUE_NANOS),
            pending_regroup_baselines: self.pending_regroup_baseline.len(),
            pending_extra_withdraw_peers: self.pending_extra_withdraws.len(),
            pending_exact_export_withdrawals: self.pending_exact_export_withdrawals.len(),
            exact_export_rejection_peers: self.peer_unexportable.len(),
            outbound_prefix_limit_peers: self.outbound_prefix_limits.len(),
            forced_resync_peers: self.force_outbound_peers.len(),
        }
    }

    /// Prove that the named ingress sources form one empty export group.
    /// Total fanout receipts still include this group and all its members.
    ///
    /// # Panics
    ///
    /// Panics if the sources are missing, duplicated, export-capable, retain
    /// advertised routes, or share their group with another peer.
    pub fn bench_assert_empty_source_group(&self, sources: &[PeerId]) {
        let expected: HashSet<_> = sources.iter().copied().collect();
        assert!(!expected.is_empty());
        assert_eq!(expected.len(), sources.len());
        let group_id = self
            .grouped_member_of(sources[0])
            .expect("source is grouped");
        let group = &self.group_ribs[&group_id];
        assert_eq!(group.members, expected);
        assert!(group.table.is_empty_all_families());
        for &source in sources {
            assert!(self.current_session_id(source).is_some());
            assert_eq!(self.grouped_member_of(source), Some(group_id));
            assert_eq!(self.peer_sendable_families[&source], []);
            assert!(self.adj_ribs_out[&source].is_empty_all_families());
        }
    }

    /// Capture production-path and current metric evidence after one measured
    /// fanout pass.
    #[must_use]
    pub fn bench_adj_rib_out_fanout_receipt(&self) -> AdjRibOutFanoutBenchReceipt {
        use super::update_groups::GroupMembership;

        let group_ids = self
            .update_groups
            .members
            .values()
            .filter_map(|membership| match membership {
                GroupMembership::Grouped(group_id) => Some(*group_id),
                _ => None,
            })
            .collect::<HashSet<_>>();
        let grouped_peers = self
            .update_groups
            .members
            .values()
            .filter(|membership| matches!(membership, GroupMembership::Grouped(_)))
            .count();
        let stats = self.adj_rib_out_commit_stats;
        AdjRibOutFanoutBenchReceipt {
            update_groups: group_ids.len(),
            grouped_peers,
            ungrouped_peers: self
                .update_groups
                .members
                .len()
                .saturating_sub(grouped_peers),
            dirty_peers: self.dirty_peers.len(),
            grouped_unicast_routes: self
                .group_ribs
                .values()
                .map(|group| group.table.len())
                .sum(),
            private_unicast_routes: self
                .adj_ribs_out
                .values()
                .map(super::super::adj_rib_out::AdjRibOut::len)
                .sum(),
            routes_received_dispatches: stats.routes_received_dispatches,
            routes_received_withdrawals: stats.routes_received_withdrawals,
            exact_probe_batches: stats.exact_probe_batches,
            exact_probe_candidates: stats.exact_probe_candidates,
            exact_probe_nonzero_encoded_lengths: stats.exact_probe_nonzero_encoded_lengths,
            exact_probe_cache_reuses: stats.exact_probe_cache_reuses,
            successful_commits: stats.successful_commits,
            successful_enqueues: stats.successful_enqueues,
            family_gauge_writes: stats.family_gauge_writes,
            last_family_gauge_write_mask: stats.last_family_gauge_write_mask,
            pristine_otc_reconcile_candidates: stats.pristine_otc_reconcile_candidates,
            private_extra_prefix_scans: stats.private_extra_prefix_scans,
            first_peer_family_values: self
                .bench_adj_rib_out_family_values(Self::bench_peer_address(0)),
        }
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "benchmark fixture gauge counts are exact small nonnegative integers"
    )]
    fn bench_adj_rib_out_family_values(&self, peer: PeerId) -> [i64; 7] {
        // One slot per table, summing its canonical families.
        const FAMILIES: [&[&str]; 7] = [
            &crate::manager::helpers::UNICAST_FAMILIES,
            &crate::manager::helpers::FLOWSPEC_FAMILIES,
            &["l2vpn_evpn"],
            &crate::manager::helpers::LINKSTATE_FAMILIES,
            &crate::manager::helpers::L3VPN_FAMILIES,
            &crate::manager::helpers::LABELED_FAMILIES,
            &["rtc"],
        ];
        let peer_label = peer.label();
        let gathered = self.metrics.registry().gather();
        let Some(gauge) = gathered
            .iter()
            .find(|family| family.name() == "bgp_rib_adj_out_prefixes")
        else {
            return [0; 7];
        };
        std::array::from_fn(|index| {
            gauge
                .get_metric()
                .iter()
                .filter(|metric| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == "peer" && label.value() == peer_label)
                        && metric.get_label().iter().any(|label| {
                            label.name() == "family" && FAMILIES[index].contains(&label.value())
                        })
                })
                .map(|metric| metric.get_gauge().get_value() as i64)
                .sum()
        })
    }

    /// Apply one export-policy replacement to every synthetic peer through
    /// the shared clean-transition seam. Returns whether the fast path was
    /// selected.
    ///
    /// # Panics
    ///
    /// Panics if the fast path falls back and any of the first `n_peers`
    /// synthetic peers was not registered by the benchmark fixture.
    pub fn bench_replace_export_policy_cohort(
        &mut self,
        n_peers: usize,
        export_policy: &PolicyChain,
    ) -> bool {
        self.policy_transition_stats = super::PolicyTransitionStats::default();
        let replacements = (0..n_peers)
            .map(|index| PeerExportPolicyReplacement {
                original_registration: None,
                peer: Self::bench_peer_address(index),
                export_policy: Some(export_policy.clone()),
            })
            .collect::<Vec<_>>();
        let fast = self.try_clean_group_policy_transition(&replacements);
        if !fast {
            for replacement in replacements {
                self.bench_apply_authoritative_export_policy(
                    replacement.peer,
                    replacement.export_policy,
                );
            }
        }
        self.bench_maybe_print_policy_transition_receipt(n_peers, fast);
        fast
    }

    fn bench_apply_authoritative_export_policy(
        &mut self,
        peer: PeerId,
        export_policy: Option<PolicyChain>,
    ) {
        let started = std::time::Instant::now();
        self.replace_peer_export_policy_synchronously(peer, export_policy)
            .expect("synthetic peer remains registered");
        let elapsed = started.elapsed();
        self.policy_transition_stats.authoritative_peer_applies = self
            .policy_transition_stats
            .authoritative_peer_applies
            .saturating_add(1);
        self.policy_transition_stats.max_authoritative_peer_apply = self
            .policy_transition_stats
            .max_authoritative_peer_apply
            .max(elapsed);
    }

    fn bench_maybe_print_policy_transition_receipt(&self, n_peers: usize, fast: bool) {
        if std::env::var_os("RUSTBGPD_POLICY_TRANSITION_RECEIPT").is_some()
            && !POLICY_TRANSITION_RECEIPT_PRINTED.swap(true, Ordering::Relaxed)
        {
            let receipt = self.bench_policy_transition_receipt();
            eprintln!(
                "policy_transition_receipt peers={n_peers} fast={fast} plans={} \
                 full_exact_probes={} route_shell_materializations={} actor_polls={} \
                 max_actor_poll_ns={} max_prefix_snapshot_poll_ns={} max_finalize_poll_ns={} \
                 max_commit_poll_ns={} \
                 authoritative_peer_applies={} max_authoritative_peer_apply_ns={} \
                 max_uninterrupted_work_ns={}",
                receipt.plan_builds,
                receipt.full_exact_probes,
                receipt.route_shell_materializations,
                receipt.actor_polls,
                receipt.max_actor_poll.as_nanos(),
                receipt.max_prefix_snapshot_poll.as_nanos(),
                receipt.max_finalize_poll.as_nanos(),
                receipt.max_commit_poll.as_nanos(),
                receipt.authoritative_peer_applies,
                receipt.max_authoritative_peer_apply.as_nanos(),
                receipt.max_uninterrupted_work.as_nanos(),
            );
        }
    }

    /// Authoritative old path for A/B policy-regroup measurements.
    ///
    /// # Panics
    ///
    /// Panics if any of the first `n_peers` synthetic peers was not registered
    /// by the benchmark fixture.
    pub fn bench_replace_export_policy_per_peer(
        &mut self,
        n_peers: usize,
        export_policy: &PolicyChain,
    ) {
        self.policy_transition_stats = super::PolicyTransitionStats::default();
        for index in 0..n_peers {
            self.bench_apply_authoritative_export_policy(
                Self::bench_peer_address(index),
                Some(export_policy.clone()),
            );
        }
        self.bench_maybe_print_policy_transition_receipt(n_peers, false);
    }

    /// Production state-machine instrumentation from the most recent shared
    /// transition.
    #[must_use]
    pub fn bench_policy_transition_receipt(&self) -> PolicyTransitionBenchReceipt {
        let stats = self.policy_transition_stats;
        PolicyTransitionBenchReceipt {
            plan_builds: stats.plan_builds,
            full_exact_probes: stats.full_exact_probes,
            route_shell_materializations: stats.route_shell_materializations,
            actor_polls: stats.actor_polls,
            max_actor_poll: stats.max_actor_slice,
            max_prefix_snapshot_poll: stats.max_prefix_snapshot_poll,
            max_finalize_poll: stats.max_finalize_poll,
            max_commit_poll: stats.max_commit_poll,
            authoritative_peer_applies: stats.authoritative_peer_applies,
            max_authoritative_peer_apply: stats.max_authoritative_peer_apply,
            max_uninterrupted_work: stats
                .max_actor_slice
                .max(stats.max_authoritative_peer_apply),
        }
    }

    /// Drive the production paged-query handler synchronously and return its
    /// reply. The benchmark deliberately includes the oneshot boundary while
    /// excluding async task scheduling noise.
    ///
    /// # Panics
    ///
    /// Panics if the production handler stops replying synchronously; that
    /// would invalidate this benchmark's synchronous handler-boundary model.
    #[must_use]
    pub fn bench_query_route_page(
        &mut self,
        scope: RouteQueryScope,
        after: Option<RouteQueryKey>,
        page_size: usize,
    ) -> RoutePage {
        let (reply, mut response) = oneshot::channel();
        self.handle_query_routes_page(scope, None, after, page_size, reply);
        response
            .try_recv()
            .expect("route page handler replies synchronously")
    }

    /// Return the populated ordered-prefix index's entry and allocator size.
    #[must_use]
    pub fn bench_dataplane_prefix_index_receipt(&self) -> DataplanePrefixIndexBenchReceipt {
        let (prefixes, index_bytes) = self.loc_rib.bench_ordered_index_receipt();
        DataplanePrefixIndexBenchReceipt {
            prefixes,
            index_bytes,
        }
    }

    /// Drive the internal best-route dataplane page handler synchronously.
    ///
    /// # Errors
    ///
    /// Returns the production handler's index/generation error.
    ///
    /// # Panics
    ///
    /// Panics if the production handler stops replying synchronously.
    pub fn bench_query_best_routes_page(
        &mut self,
        after: Option<Prefix>,
    ) -> Result<BestRoutesPage, DataplanePageError> {
        let (reply, mut response) = oneshot::channel();
        self.handle_query_best_routes_page(
            after,
            tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            reply,
        );
        response
            .try_recv()
            .expect("best dataplane page handler replies synchronously")
    }

    /// Drive the internal FIB-candidate dataplane page handler synchronously.
    ///
    /// # Errors
    ///
    /// Returns the production handler's index/generation error.
    ///
    /// # Panics
    ///
    /// Panics if the production handler stops replying synchronously.
    pub fn bench_query_fib_install_candidates_page(
        &mut self,
        after: Option<Prefix>,
        max_paths: u32,
    ) -> Result<FibInstallCandidatesPage, DataplanePageError> {
        let (reply, mut response) = oneshot::channel();
        self.handle_query_fib_install_candidates_page(
            after,
            max_paths,
            false,
            false,
            tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            reply,
        );
        response
            .try_recv()
            .expect("FIB dataplane page handler replies synchronously")
    }

    /// Apply one message through the production dispatcher and drain the
    /// route chunks it queued, as the actor does before it admits the next
    /// primary update. Returns the elapsed RIB actor time in nanoseconds.
    ///
    /// # Panics
    ///
    /// Panics only if the duration exceeds `u64` nanoseconds.
    pub fn bench_timed_update(&mut self, update: RibUpdate) -> u64 {
        let started = std::time::Instant::now();
        self.handle_update(update);
        while self.process_next_route_chunk() {}
        self.bench_finish_source_departure();
        u64::try_from(started.elapsed().as_nanos()).expect("duration fits u64")
    }

    /// Expire `peer`'s Graceful Restart timer through the production sweep,
    /// which promotes its stale routes to the LLGR phase when LLGR applies.
    pub fn bench_expire_gr_timer(&mut self, peer: PeerId) {
        self.sweep_gr_stale(peer);
        self.bench_finish_source_departure();
    }

    /// `[unicast, labeled, VPN]` paths stored in `peer`'s Adj-RIB-In.
    #[must_use]
    pub fn bench_stored_paths(&self, peer: PeerId) -> [usize; 3] {
        self.ribs
            .get(&peer)
            .map_or([0; 3], |rib| [rib.len(), rib.labeled_len(), rib.vpn_len()])
    }

    /// Add-Path ID of the selected unicast best for `prefix`.
    #[must_use]
    pub fn bench_best_unicast_path_id(&self, prefix: Prefix) -> Option<u32> {
        self.loc_rib.get(&prefix).map(|route| route.path_id)
    }

    /// Add-Path ID of the selected labeled-unicast best for `prefix`.
    #[must_use]
    pub fn bench_best_labeled_path_id(&self, prefix: Prefix) -> Option<u32> {
        self.loc_rib.get_labeled(&prefix).map(|route| route.path_id)
    }

    /// Add-Path ID of the selected VPN best for `key`.
    #[must_use]
    pub fn bench_best_vpn_path_id(&self, key: &rustbgpd_wire::VpnRouteKey) -> Option<u32> {
        self.loc_rib.get_vpn(key).map(|route| route.path_id)
    }

    #[cfg(feature = "history-pages")]
    /// Force small first-table jobs and hand the caller a resume token
    /// between turns of the first unfinished group build.
    #[must_use]
    pub fn with_bench_history_pages(
        mut self,
        ready: tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        self.initial_member_replays.min_routes = Some(1);
        self.first_group_build_min_routes = 1;
        self.initial_dump_defer_min_routes = 1;
        self.retention_page_rows = 1;
        self.history_page = Some(ready);
        self
    }

    #[cfg(feature = "history-pages")]
    /// Override the scan size for one history on a current-thread runtime.
    ///
    /// # Panics
    /// A zero-row scan cannot progress.
    pub async fn bench_history_rows<F: Future>(rows: usize, work: F) -> F::Output {
        struct Reset(usize);
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::loc_rib::TEST_PAGE_ROWS.set(self.0);
            }
        }
        assert!(rows > 0);
        let _reset = Reset(crate::loc_rib::TEST_PAGE_ROWS.replace(rows));
        work.await
    }
}

#[cfg(test)]
mod recovery_scan_tests {
    use super::*;
    use crate::adj_rib_out::AdjRibOut;
    use crate::manager::update_groups::admitted_recovery::{
        AdmittedRecovery, FullCaptureFallback, FullCaptureStrategy, Key,
    };

    #[test]
    fn recovery_scan_vpn_negotiation_selects_flat_with_only_unicast_rows() {
        let peer = scan_peer(1);
        let spec = RecoveryScanSpec {
            family: "full-uc",
            keys: 64,
            records: 2,
            sparse: false,
            shared: true,
            shuffled: false,
        };
        let mut table = AdjRibOut::with_capacity(peer, spec.keys);
        let at = std::time::Instant::now();
        for n in 0..spec.keys {
            let ScanCommonRoute::Unicast(route) = scan_common_route(spec, n, at) else {
                unreachable!()
            };
            table.insert(route);
        }
        let mut ledger = AdmittedRecovery::new();
        ledger
            .begin_capture_with_checkpoint(peer, &mut |_| {})
            .unwrap();
        let outcome = ledger
            .capture_full_old_with_checkpoint(
                peer,
                None,
                &table,
                false,
                |route| Some(Key::Unicast(route.prefix, route.path_id)),
                |_| None,
                &mut |_| {},
            )
            .unwrap();
        ledger
            .seal_capture_with_checkpoint(peer, &mut |_| {})
            .unwrap();
        assert_eq!(outcome.strategy, FullCaptureStrategy::Flat);
        assert_eq!(outcome.fallback, Some(FullCaptureFallback::SharingDisabled));
        assert!(outcome.handle.is_none());
        let proof = ledger.get(&peer).unwrap();
        assert_eq!(proof.len(), spec.keys);
        for n in 0..spec.keys {
            assert!(proof.contains(&scan_common_key(spec, n).into()));
        }
    }
}
