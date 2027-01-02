//! EVPN runtime mutation converger (ADR-0063 / `EvpnService.ApplyEvpnRuntime`).
//!
//! Owns the command-driven convergence of the live daemon to a validated
//! candidate EVPN runtime model: the per-shape `converge_*` functions, the
//! shape detectors and validators, the rollback ladder, and the gRPC apply
//! entry point. Extracted from `src/main.rs`; see ADR-0063.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio::task::JoinError;

use rustbgpd_api::evpn_service::{
    EvpnRuntimeApplyError as GrpcEvpnRuntimeApplyError, runtime_apply_outcome_to_proto,
    runtime_plan_to_proto, runtime_snapshot_to_proto,
};
use rustbgpd_api::proto;
use rustbgpd_evpn::runtime_plan_shape::{
    L2VniMixedChanges, SupportedPlanRoute, SupportedPlanShapeError, route_supported_plan_shape,
    validate_supported_plan_shape,
};
use rustbgpd_rib::RibUpdate;
use rustbgpd_telemetry::BgpMetrics;

use crate::config::{AutoLacpEsis, Config, copy_evpn_runtime_fields};
use crate::{
    evpn_dataplane, evpn_imet, evpn_l3_originator, evpn_originator, evpn_segment, evpn_svi,
};

pub(crate) fn evpn_vni_to_esi_map(
    ethernet_segments: &[rustbgpd_evpn::EthernetSegment],
) -> Arc<BTreeMap<rustbgpd_evpn::EvpnInstanceId, rustbgpd_wire::EthernetSegmentIdentifier>> {
    let mut map = BTreeMap::new();
    for seg in ethernet_segments {
        for &vni in &seg.member_vnis {
            // `Config::resolve_ethernet_segments` rejects duplicate
            // member-VNI across segments, so this is a logic bug if it
            // ever trips on a resolved model.
            debug_assert!(!map.contains_key(&vni));
            map.insert(vni, seg.esi);
        }
    }
    Arc::new(map)
}

/// Why a routed converge failed, classified by what it left behind.
/// Only the no-effect classes may surface as `FAILED_PRECONDITION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DaemonEvpnRuntimeConvergeError {
    /// Rejected before any side effect, as a pure plan.
    Unsupported(String),
    /// The failing step had no effect and every earlier step was rolled
    /// back to the committed model: no remaining divergence. Earlier
    /// publishes may have been observable before the rollback undid them
    /// (an acknowledged IMET originate followed by its compensating
    /// withdraw, for example), so a retry can repeat those transient changes.
    Failed(rustbgpd_evpn::EvpnRuntimeConvergeError),
    /// An effect of this converge was not restored: a rollback step
    /// failed, or the failing step may have taken effect without an
    /// acknowledgement. The live runtime diverges from the committed
    /// generation (the settlement contract's known divergence) and is
    /// surfaced as `INTERNAL`.
    KnownDivergence(rustbgpd_evpn::EvpnRuntimeConvergeError),
    /// Coordinated shutdown closed the segment actor slot after the
    /// converge published to its actors. Those publishes are not
    /// restored: shutdown drains the same actors next, so a republish
    /// would race the drain. Surfaced as `UNAVAILABLE`, never as the
    /// no-effect `FAILED_PRECONDITION`.
    InterruptedByShutdown(rustbgpd_evpn::EvpnRuntimeConvergeError),
}

impl DaemonEvpnRuntimeConvergeError {
    fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }

    fn failed(message: impl Into<String>) -> Self {
        Self::Failed(rustbgpd_evpn::EvpnRuntimeConvergeError::new(message))
    }

    /// A step that failed after earlier side effects: `Failed` when the
    /// rollback restored the committed model, otherwise `KnownDivergence`
    /// with `escalation` appended to the step's message.
    fn step_failure(restored: bool, step_message: &str, escalation: &str) -> Self {
        if restored {
            Self::failed(step_message)
        } else {
            Self::KnownDivergence(rustbgpd_evpn::EvpnRuntimeConvergeError::new(format!(
                "{step_message}; {escalation}"
            )))
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Unsupported(message) => message,
            Self::Failed(source)
            | Self::KnownDivergence(source)
            | Self::InterruptedByShutdown(source) => source.message(),
        }
    }

    /// Pin only effects whose restoration was not acknowledged. A fully
    /// compensated failure leaves the committed coordinator authoritative.
    fn side_effect_source(&self) -> Option<rustbgpd_evpn::EvpnRuntimeConvergeError> {
        match self {
            Self::Unsupported(_) | Self::Failed(_) => None,
            Self::KnownDivergence(source) | Self::InterruptedByShutdown(source) => {
                Some(source.clone())
            }
        }
    }

    /// The apply error for this converge failure. Only the no-effect and
    /// fully compensated classes may use `FAILED_PRECONDITION`.
    fn apply_error(&self, message: String) -> GrpcEvpnRuntimeApplyError {
        match self {
            Self::KnownDivergence(_) => GrpcEvpnRuntimeApplyError::Internal(message),
            Self::InterruptedByShutdown(_) => GrpcEvpnRuntimeApplyError::Unavailable(message),
            Self::Unsupported(_) | Self::Failed(_) => {
                GrpcEvpnRuntimeApplyError::FailedPrecondition(message)
            }
        }
    }
}

/// Republish `value` as a rollback step. The verdict is taken after the
/// publish: a receiver still attached then observes `value`. Once none is,
/// whether it closed before or during the publish, the rollback reached
/// nobody and holds only when the replaced value already equalled `value`,
/// i.e. this converge never published anything else to it.
#[must_use]
pub(crate) fn restore_watch<T: PartialEq>(
    tx: &tokio::sync::watch::Sender<Arc<T>>,
    value: Arc<T>,
) -> bool {
    restore_watch_with(tx, value, || {})
}

/// [`restore_watch`] with `after_publish` run between the publish and the
/// verdict, so a test can close the channel inside that window.
fn restore_watch_with<T: PartialEq>(
    tx: &tokio::sync::watch::Sender<Arc<T>>,
    value: Arc<T>,
    after_publish: impl FnOnce(),
) -> bool {
    let committed = Arc::clone(&value);
    let replaced = tx.send_replace(value);
    after_publish();
    !tx.is_closed() || *replaced == *committed
}

impl From<SupportedPlanShapeError> for DaemonEvpnRuntimeConvergeError {
    fn from(error: SupportedPlanShapeError) -> Self {
        Self::Unsupported(error.message().to_string())
    }
}

pub(crate) type DaemonEvpnRuntimeConvergeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), DaemonEvpnRuntimeConvergeError>> + Send + 'a>>;

pub(crate) trait DaemonEvpnRuntimeConverger: Send + Sync {
    fn converge<'a>(
        &'a self,
        current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a>;

    /// The availability preconditions [`Self::converge`] would enforce for
    /// this plan's route — actor presence and openness — with no side
    /// effects. The `validate_only` dry-run runs this after the shape gate
    /// so a "validated" verdict is not contradicted by a commit of the
    /// identical candidate failing its actor precondition (LAN-897, e.g.
    /// an L2VNI add on an RR-only daemon that spawned no dataplane
    /// actors). The default has no preconditions: test convergers
    /// converge unconditionally.
    ///
    /// # Errors
    /// The routed converge method's precondition error.
    fn validate_availability(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &rustbgpd_evpn::EvpnRuntimePlan,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let _ = (current, candidate, plan);
        Ok(())
    }

    /// Whether coordinated shutdown closed the segment actor slot. An
    /// apply whose config names an Ethernet Segment is then refused even
    /// when its runtime plan is a no-op (an unready `auto-lacp` segment).
    fn segment_closed_for_shutdown(&self) -> bool {
        false
    }

    /// ADR-0085 fail-closed seed: hold the `Link` drain reason for newly
    /// added interface-bound segments before the converge publishes them,
    /// so no actor originates for them until the link coordinator's
    /// first carrier probe, which runs only after the commit publishes
    /// the bindings. Returns the prior reason map for
    /// [`Self::restore_link_drain`], or `None` when nothing changed.
    fn seed_link_drain(
        &self,
        esis: &BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>,
    ) -> Option<Arc<crate::evpn_es_drain::EsDrainReasonMap>> {
        let _ = esis;
        None
    }

    /// Undo [`Self::seed_link_drain`] after an apply that did not commit.
    fn restore_link_drain(&self, prior: Arc<crate::evpn_es_drain::EsDrainReasonMap>) {
        let _ = prior;
    }

    /// ADR-0084 drain GC against the committed `segments`, outside a
    /// converge (see `EvpnRuntimeReloadApply::gc_drains_against_committed`).
    fn retain_drained_esis(&self, segments: &[rustbgpd_evpn::EthernetSegment]) {
        let _ = segments;
    }
}

fn apply_task_join_error(context: &str, error: &JoinError) -> GrpcEvpnRuntimeApplyError {
    let reason = if error.is_panic() {
        "panicked"
    } else if error.is_cancelled() {
        "was cancelled"
    } else {
        "failed"
    };
    GrpcEvpnRuntimeApplyError::Internal(format!("EVPN runtime {context} task {reason}: {error}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvpnRuntimeReloadOutcome {
    Noop,
    Committed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvpnRuntimeReloadApplyResult {
    pub(crate) outcome: EvpnRuntimeReloadOutcome,
    pub(crate) message: String,
}

pub(crate) struct EvpnRuntimeReloadAttempt {
    pub(crate) baseline: Config,
    pub(crate) terminal: EvpnRuntimeReloadTerminal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EvpnRuntimeReloadTerminal {
    Unchanged,
    Applied(EvpnRuntimeReloadApplyResult),
    RejectedNoEffect(GrpcEvpnRuntimeApplyError),
    KnownPartial(GrpcEvpnRuntimeApplyError),
    KnownDivergence(GrpcEvpnRuntimeApplyError),
    PublicationAmbiguous(GrpcEvpnRuntimeApplyError),
}

/// One warning for a pending repair a reload cannot fix: the failed step
/// was not restored or acknowledged, so only a restart returns the daemon
/// to a known EVPN model. Shared by both reload routes.
pub(crate) const EVPN_REPAIR_NEEDS_RESTART: &str = "EVPN runtime holds a change that was not restored or acknowledged; the live EVPN state may \
     not match the committed model. Restart rustbgpd to return to a known model.";

/// What a reload can do about a running model that moved past the last
/// full commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvpnRuntimeRepairNeed {
    /// The running model and the committed config agree.
    None,
    /// The failed change was fully compensated: the running model is known
    /// and a reload of the file can converge it back.
    Repair,
    /// The failed step was not restored or acknowledged: only a restart
    /// returns the daemon to a known model.
    Restart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EvpnRuntimeReloadState {
    generation: rustbgpd_evpn::EvpnRuntimeGeneration,
    lifecycle: rustbgpd_evpn::EvpnRuntimeLifecycle,
    mutation_state: rustbgpd_evpn::EvpnRuntimeMutationState,
}

/// One published `auto-lacp` probe round.
#[derive(Debug)]
pub(crate) struct AutoLacpRoundOutcome {
    /// Only bonds present without interruption since the read began.
    pub(crate) configured: BTreeSet<String>,
    /// Bonds whose derived ESI collides with another segment's, so the
    /// segment stays not ready.
    pub(crate) collided: BTreeSet<String>,
    /// The re-converge: `Ok(None)` when nothing needed re-converging.
    pub(crate) result: Result<Option<proto::ApplyEvpnRuntimeResponse>, GrpcEvpnRuntimeApplyError>,
}

#[derive(Clone)]
pub(crate) struct EvpnRuntimeReloadApply {
    coordinator: Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
    apply_lock: Arc<tokio::sync::Mutex<()>>,
    converger: Arc<dyn DaemonEvpnRuntimeConverger>,
    committed_config: Arc<Mutex<Config>>,
    /// The EVPN actors the daemon started with; none starts later.
    evpn_actors: crate::config::EvpnActors,
    /// Coordinator generation at which the running model and
    /// [`Self::committed_config`] last matched. A partly applied change (a
    /// decomposed step, API call, or reload that failed mid-way) leaves it
    /// behind the live generation, so a later reload knows the model needs
    /// repair even when its table text matches the file again.
    last_complete_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Standalone/test fallback without the accepted-config watch. API
    /// candidates never become source authority.
    source_limits: Arc<Mutex<crate::config::CandidateSourceLimits>>,
    /// Production source authority advances only when the config bridge
    /// publishes its accepted snapshot, including generation reloads.
    accepted_source:
        Option<tokio::sync::watch::Receiver<Arc<crate::config::AcceptedConfigSnapshot>>>,
    /// Admission for candidate loads, which read files on the blocking
    /// pool before the apply lock: at most [`MAX_EVPN_CANDIDATE_LOADS`].
    candidate_loads: Arc<tokio::sync::Semaphore>,
    forwarding_state: Option<Arc<crate::forwarding_state::ForwardingState>>,
    /// ADR-0085: where the resolved `[[ethernet_segments]]` interface
    /// bindings are republished whenever the committed config
    /// advances (SIGHUP and `ApplyEvpnRuntime` both commit through
    /// `set_committed_config`, so this is the single chokepoint). The
    /// link-drain coordinator consumes the receiver.
    es_link_bindings_tx:
        Option<Arc<tokio::sync::watch::Sender<crate::evpn_es_link_drain::EsLinkBindings>>>,
    /// The segment actor's bindings: the committed ones, and while an apply
    /// converges also those of the segments it adds.
    segment_link_bindings_tx:
        Option<tokio::sync::watch::Sender<crate::evpn_es_link_drain::EsLinkBindings>>,
    /// ADR-0140: the core-isolation controller's config, republished at
    /// the same chokepoint as the ADR-0085 bindings.
    core_isolation_tx:
        Option<Arc<tokio::sync::watch::Sender<Arc<crate::config::CoreIsolationSnapshot>>>>,
    /// Bond → derived ESI table for `auto-lacp` segments, published by
    /// [`Self::publish_auto_lacp_round`] under the apply lock. Every
    /// apply and binding publish resolves through it.
    auto_lacp_esis: AutoLacpEsis,
    /// Starts the readiness probe the first time a committed config
    /// names an `auto-lacp` bond.
    auto_esi_probe: Option<crate::evpn_auto_esi::AutoEsiProbeStarter>,
    /// Last incarnation given to a published ADR-0085 binding.
    link_binding_incarnation: Arc<std::sync::atomic::AtomicU64>,
    /// Test handshake: notified just before the probe round takes the
    /// apply lock.
    #[cfg(test)]
    auto_lacp_before_lock: Option<Arc<tokio::sync::Notify>>,
    /// Daemon metrics handle, so a #268 decomposed-apply fail-stop can
    /// bump `evpn_runtime_decomposed_fail_stops_total`. Defaults to a
    /// throwaway registry (`with_metrics` wires the real one in `main`).
    metrics: BgpMetrics,
}

/// `ApplyEvpnRuntime` candidate loads in flight at once; more are refused
/// as unavailable.
const MAX_EVPN_CANDIDATE_LOADS: usize = 4;

impl EvpnRuntimeReloadApply {
    pub(crate) fn new(
        coordinator: Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
        apply_lock: Arc<tokio::sync::Mutex<()>>,
        converger: Arc<dyn DaemonEvpnRuntimeConverger>,
        committed_config: Config,
    ) -> Self {
        let evpn_actors = crate::config::EvpnActors::of(&committed_config);
        // The coordinator holds the model this committed config was built
        // from, including any derived `auto-lacp` ESIs startup resolved
        // before construction, so its generation is the one both sides
        // started at.
        let last_complete_generation = Arc::new(std::sync::atomic::AtomicU64::new(
            coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .model()
                .generation()
                .as_u64(),
        ));
        Self {
            coordinator,
            apply_lock,
            converger,
            evpn_actors,
            source_limits: Arc::new(Mutex::new(committed_config.candidate_source_limits())),
            accepted_source: None,
            candidate_loads: Arc::new(tokio::sync::Semaphore::new(MAX_EVPN_CANDIDATE_LOADS)),
            committed_config: Arc::new(Mutex::new(committed_config)),
            last_complete_generation,
            forwarding_state: None,
            es_link_bindings_tx: None,
            segment_link_bindings_tx: None,
            core_isolation_tx: None,
            auto_lacp_esis: AutoLacpEsis::default(),
            auto_esi_probe: None,
            link_binding_incarnation: Arc::default(),
            #[cfg(test)]
            auto_lacp_before_lock: None,
            metrics: BgpMetrics::new(),
        }
    }

    pub(crate) fn with_accepted_source(
        mut self,
        accepted: Option<tokio::sync::watch::Receiver<Arc<crate::config::AcceptedConfigSnapshot>>>,
    ) -> Self {
        self.accepted_source = accepted;
        self
    }

    /// Resolve `auto-lacp` segments through the probe's table.
    pub(crate) fn with_auto_lacp_esis(mut self, esis: AutoLacpEsis) -> Self {
        // Number startup bonds, including those the initial probe could not read.
        esis.retain_bonds(&self.committed_auto_lacp_interfaces());
        self.auto_lacp_esis = esis;
        self
    }

    /// Attach the readiness probe, started by
    /// [`Self::start_auto_esi_probe_if_needed`].
    pub(crate) fn with_auto_esi_probe(
        mut self,
        probe: crate::evpn_auto_esi::AutoEsiProbeStarter,
    ) -> Self {
        self.auto_esi_probe = Some(probe);
        self
    }

    /// Start the readiness probe once `config` names an `auto-lacp`
    /// bond: at startup, or when an apply or SIGHUP commits the first
    /// one. Later calls are no-ops.
    pub(crate) fn start_auto_esi_probe_if_needed(&self, config: &Config) {
        if let Some(probe) = &self.auto_esi_probe
            && !config.auto_lacp_interfaces().is_empty()
        {
            probe.start(self);
        }
    }

    pub(crate) fn with_forwarding_state(
        mut self,
        state: Arc<crate::forwarding_state::ForwardingState>,
    ) -> Self {
        self.forwarding_state = Some(state);
        self
    }

    /// Wire the daemon metrics handle so a #268 decomposed-apply
    /// fail-stop increments `evpn_runtime_decomposed_fail_stops_total`.
    pub(crate) fn with_metrics(mut self, metrics: BgpMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Attach the ADR-0085 binding publisher. Every committed config
    /// advance re-resolves and republishes the binding map (publish
    /// is `send_if_modified`, so unchanged bindings stay silent).
    pub(crate) fn with_es_link_bindings_publisher(
        mut self,
        tx: Arc<tokio::sync::watch::Sender<crate::evpn_es_link_drain::EsLinkBindings>>,
    ) -> Self {
        self.es_link_bindings_tx = Some(tx);
        self
    }

    /// Attach the segment actor's own view of the bindings. It carries the
    /// committed bindings and those of segments that a converge is adding, so
    /// the actor never sees a new segment without its `interface`.
    pub(crate) fn with_segment_link_bindings_publisher(
        mut self,
        tx: tokio::sync::watch::Sender<crate::evpn_es_link_drain::EsLinkBindings>,
    ) -> Self {
        self.segment_link_bindings_tx = Some(tx);
        self
    }

    /// Attach the ADR-0140 core-isolation publisher, fed with every
    /// binding publish.
    pub(crate) fn with_core_isolation_publisher(
        mut self,
        tx: Arc<tokio::sync::watch::Sender<Arc<crate::config::CoreIsolationSnapshot>>>,
    ) -> Self {
        self.core_isolation_tx = Some(tx);
        self
    }

    /// The EVPN actors the daemon started with.
    pub(crate) fn evpn_actors(&self) -> crate::config::EvpnActors {
        self.evpn_actors
    }

    /// Generation reloads bypass the EVPN executor. Carry the committed
    /// model, not a potentially older peer-manager snapshot, through a pin.
    pub(crate) fn copy_committed_evpn_fields_to(&self, target: &mut Config) {
        let committed = self
            .committed_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        copy_evpn_runtime_fields(target, &committed);
    }

    /// Whether the running model has moved past the last full commit.
    /// Only a later successful apply (or a repair) clears it.
    #[cfg(test)]
    pub(crate) fn needs_repair(&self) -> bool {
        !matches!(self.repair_need(), EvpnRuntimeRepairNeed::None)
    }

    /// Classify a running model that moved past the last full commit, so
    /// both reload routes agree on whether a reload can repair it.
    pub(crate) fn repair_need(&self) -> EvpnRuntimeRepairNeed {
        let (generation, mutation_state) = {
            let coordinator = self
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let model = coordinator.model();
            (model.generation().as_u64(), model.mutation_state())
        };
        if mutation_state == rustbgpd_evpn::EvpnRuntimeMutationState::Failed {
            // The failed step was not restored or acknowledged: nobody knows
            // what is live. This holds even when the failure came before any
            // step committed and the generations still match, so check the
            // state first; converging the model would clear `Failed` without
            // fixing the running state.
            EvpnRuntimeRepairNeed::Restart
        } else if generation
            == self
                .last_complete_generation
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            EvpnRuntimeRepairNeed::None
        } else {
            EvpnRuntimeRepairNeed::Repair
        }
    }

    /// Record that the running model and the committed config now agree.
    /// Called only where the committed config is stored.
    fn record_complete_generation(&self) {
        let generation = self
            .coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .model()
            .generation()
            .as_u64();
        self.last_complete_generation
            .store(generation, std::sync::atomic::Ordering::SeqCst);
    }

    fn committed_config_locked(&self) -> Config {
        match self.committed_config.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Take later `ApplyEvpnRuntime` source limits from `config`, a reload's
    /// on-disk config: the source authority, unlike an applied API candidate.
    fn set_source_limits(&self, config: &Config) {
        if self.accepted_source.is_some() {
            return;
        }
        *self
            .source_limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = config.candidate_source_limits();
    }

    fn set_committed_config(&self, config: &Config) {
        {
            // An API candidate describes EVPN, not the startup device inventory.
            // Keep the latter even across a successful commit that omits it.
            let mut committed = self
                .committed_config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut next = config.clone();
            std::mem::swap(&mut next.managed_netdevs, &mut committed.managed_netdevs);
            std::mem::swap(&mut next.vrfs, &mut committed.vrfs);
            std::mem::swap(&mut next.srv6, &mut committed.srv6);
            std::mem::swap(&mut next.srv6_locators, &mut committed.srv6_locators);
            *committed = next;
        }
        // A bond the config no longer names leaves the readiness table,
        // which ends the drain retention of its ESI.
        self.auto_lacp_esis
            .retain_bonds(&config.auto_lacp_interfaces());
        self.gc_drains_against_committed();
        self.publish_es_link_bindings(config);
        self.start_auto_esi_probe_if_needed(config);
    }

    /// ADR-0084 drain GC against the committed segments, after every
    /// successful config commit and readiness re-converge, and after a
    /// failed apply (see [`Self::settle_failed_apply`]). The converge
    /// GCs cover only the ES add/delete/redefine and teardown routes, and
    /// keep every ESI the readiness table names; this pass also covers
    /// no-op plans (removing a not-ready `auto-lacp` segment, or a derived
    /// ESI suppressed by a collision) and multi-row additive build-ups.
    fn gc_drains_against_committed(&self) {
        let segments = self
            .coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .model()
            .ethernet_segments()
            .to_vec();
        self.converger.retain_drained_esis(&segments);
    }

    /// Bring the drain reasons and both binding channels back to the
    /// committed segments after a failed apply. A decomposed apply can fail
    /// after an earlier step committed a deletion: anything still held for
    /// the deleted segment would carry over to a later segment with its ESI.
    ///
    /// `no_effect` says that the failed step left nothing behind. After a
    /// step that did, in this apply or an earlier one, uncommitted segments
    /// may still run. They keep their `Link` reasons, and the segment actor
    /// keeps their bindings.
    fn settle_failed_apply(&self, no_effect: bool) {
        let (live, diverged) = {
            let coordinator = self
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let model = coordinator.model();
            let live: BTreeSet<_> = model
                .ethernet_segments()
                .iter()
                .map(|segment| segment.esi)
                .collect();
            let diverged =
                model.mutation_state() == rustbgpd_evpn::EvpnRuntimeMutationState::Failed;
            (live, diverged)
        };
        // Re-adding a deleted segment then gets a new incarnation, and the
        // link coordinator can undrain it.
        if let Some(tx) = self.es_link_bindings_tx.as_ref() {
            tx.send_if_modified(|current| {
                let before = current.len();
                Arc::make_mut(current).retain(|esi, _| live.contains(esi));
                current.len() != before
            });
        }
        if no_effect && !diverged {
            self.gc_drains_against_committed();
            self.mirror_link_bindings_to_segment_actor();
        }
    }

    /// Give the segment actor exactly the committed bindings.
    fn mirror_link_bindings_to_segment_actor(&self) {
        if let (Some(tx), Some(segment_tx)) =
            (&self.es_link_bindings_tx, &self.segment_link_bindings_tx)
        {
            let committed = tx.borrow().clone();
            segment_tx.send_if_modified(|current| {
                let changed = *current != committed;
                *current = committed;
                changed
            });
        }
    }

    /// Re-resolve and republish the ADR-0085 interface bindings for a
    /// newly committed config. A binding-only edit plans as an EVPN
    /// runtime no-op (the bindings deliberately live outside the
    /// domain type the planner diffs), but still commits the config —
    /// and lands here, where the link-drain coordinator picks it up
    /// and re-evaluates immediately.
    fn publish_es_link_bindings(&self, config: &Config) {
        if let Some(tx) = self.core_isolation_tx.as_ref() {
            let snapshot = config.core_isolation_snapshot(&self.auto_lacp_esis);
            tx.send_if_modified(|current| {
                if **current == snapshot {
                    return false;
                }
                *current = Arc::new(snapshot);
                true
            });
        }
        let Some(tx) = self.es_link_bindings_tx.as_ref() else {
            return;
        };
        match config.resolve_es_link_bindings(&self.auto_lacp_esis) {
            Ok(mut bindings) => {
                tx.send_if_modified(|current| {
                    // A binding still published keeps its incarnation; one
                    // that appears, or reappears after its segment left the
                    // runtime, gets a new one.
                    for (esi, binding) in &mut bindings {
                        binding.incarnation = current.get(esi).map_or_else(
                            || {
                                self.link_binding_incarnation
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                    + 1
                            },
                            |published| published.incarnation,
                        );
                    }
                    if **current == bindings {
                        return false;
                    }
                    *current = Arc::new(bindings);
                    true
                });
                self.mirror_link_bindings_to_segment_actor();
            }
            // Unreachable for a config that passed validation; warn
            // rather than poison the commit.
            Err(error) => tracing::warn!(
                %error,
                "failed to resolve Ethernet Segment interface bindings from committed config"
            ),
        }
    }

    pub(crate) async fn apply_request(
        &self,
        request: &proto::ApplyEvpnRuntimeRequest,
        caller_tier: Option<rustbgpd_api::authz::CallerTier>,
    ) -> Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError> {
        // Below operator_only, sources stay under the on-disk config's policy
        // directories, and reading them stays off the async workers. The
        // blocking task owns the permit, so a dropped caller frees it only
        // once the read is done.
        let permit = self
            .candidate_loads
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                GrpcEvpnRuntimeApplyError::Unavailable(format!(
                    "{MAX_EVPN_CANDIDATE_LOADS} EVPN runtime candidates are already loading; retry"
                ))
            })?;
        // Pin one accepted generation before the blocking read; release the
        // watch borrow before awaiting or deriving filesystem protection.
        let accepted = self
            .accepted_source
            .as_ref()
            .map(|source| Arc::clone(&source.borrow()));
        let fallback = Arc::clone(&self.source_limits);
        let candidate_toml = request.candidate_toml.clone();
        let candidate = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            // Operators bypass source authority before any limits are built.
            let limits = caller_tier
                .is_none_or(|tier| tier.0 != rustbgpd_api::authz::AuthTier::OperatorOnly)
                .then(|| {
                    accepted.map_or_else(
                        || {
                            fallback
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone()
                        },
                        |accepted| accepted.candidate_source_limits(),
                    )
                });
            Config::load_rpc_candidate(
                &candidate_toml,
                "candidate EVPN runtime config",
                false,
                limits.as_ref(),
            )
        })
        .await
        .map_err(|error| {
            GrpcEvpnRuntimeApplyError::Internal(format!("EVPN candidate load failed: {error}"))
        })?
        .map_err(GrpcEvpnRuntimeApplyError::from)?;
        self.apply_candidate_config(&candidate, request.validate_only)
            .await
    }

    // ADR-0080: the converge + commit critical section runs on a detached
    // task so a dropped caller — a disconnected gRPC client or an aborted
    // SIGHUP reload — cannot cancel the apply between its actor/RIB side
    // effects and the rollback/baseline bookkeeping. The caller only awaits
    // the result; losing the caller loses the response, never the
    // mutation's atomicity. Coordinated shutdown serializes with these
    // detached tasks by taking the same apply lock before EVPN teardown.
    async fn apply_candidate_config(
        &self,
        config: &Config,
        validate_only: bool,
    ) -> Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError> {
        let this = self.clone();
        let config = config.clone();
        let join = tokio::spawn(async move {
            let _apply_guard = this.apply_lock.lock().await;
            let response = this
                .apply_candidate_config_locked(&config, validate_only, || {})
                .await?;
            if !validate_only && apply_commits(&response) {
                this.set_committed_config(&config);
                this.record_complete_generation();
            }
            Ok(response)
        });
        join.await
            .map_err(|error| apply_task_join_error("apply", &error))?
    }

    /// Bonds named by `auto-lacp` segments in the committed config.
    pub(crate) fn committed_auto_lacp_interfaces(&self) -> BTreeSet<String> {
        self.committed_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .auto_lacp_interfaces()
    }

    /// Capture the last join number and the names to probe together.
    pub(crate) fn auto_lacp_read_start(&self) -> (u64, BTreeSet<String>) {
        self.auto_lacp_esis.read_start()
    }

    /// Publish one probe round and re-converge, as one operation under
    /// the apply lock, so a concurrent SIGHUP or `ApplyEvpnRuntime`
    /// resolves either the previous complete round or this one.
    ///
    /// `ready` maps bond → derived ESI from reads made outside the lock;
    /// it is filtered to the committed config's `auto-lacp` bonds as
    /// they stand under the lock, so a bond removed meanwhile is dropped
    /// and one added meanwhile stays not ready until the next round.
    /// A bond that rejoined after `cutoff` counts as newly added too.
    /// Re-converges when the table changed or `retry` is set (a previous
    /// round's re-converge failed). The config text is unchanged; only
    /// derived ESIs move, so the plan is an Ethernet Segment add, delete,
    /// or delete + add (new partner).
    ///
    /// Reports the configured bonds it settled, collided bonds, and the
    /// re-converge result.
    pub(crate) async fn publish_auto_lacp_round(
        &self,
        ready: BTreeMap<String, rustbgpd_wire::EthernetSegmentIdentifier>,
        retry: bool,
        cutoff: u64,
    ) -> AutoLacpRoundOutcome {
        let this = self.clone();
        // Same ADR-0080 shield as `apply_candidate_config`.
        let join = tokio::spawn(async move {
            let esis = &this.auto_lacp_esis;
            #[cfg(test)]
            if let Some(hook) = &this.auto_lacp_before_lock {
                hook.notify_one();
            }
            let _apply_guard = this.apply_lock.lock().await;
            let config = this.committed_config_locked();
            let configured = esis.continuous_bonds(cutoff);
            let snapshot = ready
                .into_iter()
                .filter(|(bond, _)| configured.contains(bond))
                .collect();
            let changed = esis.replace(snapshot);
            let collided = config.auto_lacp_collisions(esis);
            if !changed && !retry {
                return AutoLacpRoundOutcome {
                    configured,
                    collided,
                    result: Ok(None),
                };
            }
            let result = this
                .apply_candidate_config_locked(&config, false, || {})
                .await;
            // Bindings are keyed by ESI, so they move with it — but only
            // once the runtime has moved. After a failed re-converge the
            // old ESI's routes may still be live, so its binding (and the
            // link drain it drives) stays until a retry succeeds.
            if result.is_ok() {
                this.gc_drains_against_committed();
                this.publish_es_link_bindings(&config);
                this.record_complete_generation();
            }
            AutoLacpRoundOutcome {
                configured,
                collided,
                result: result.map(Some),
            }
        });
        join.await.unwrap_or_else(|error| AutoLacpRoundOutcome {
            configured: self.auto_lacp_esis.continuous_bonds(cutoff),
            collided: BTreeSet::new(),
            result: Err(apply_task_join_error("auto-ESI reconverge", &error)),
        })
    }

    /// Converge `config` when it changes the EVPN tables or when a partial
    /// change still needs repair. `svd_pinned` keeps today's behavior for a
    /// reload whose SVD binding change requires a restart: the EVPN model is
    /// pinned to the committed config and is not repaired here.
    pub(crate) async fn apply_config_if_changed<F, M>(
        &self,
        config: &Config,
        changed: F,
        svd_pinned: bool,
        begin_mutation: M,
    ) -> EvpnRuntimeReloadAttempt
    where
        F: FnOnce(&Config, &Config) -> bool + Send + 'static,
        M: FnOnce() + Send + 'static,
    {
        let this = self.clone();
        let config = config.clone();
        // Same ADR-0080 shield as `apply_candidate_config`: losing an outer
        // reload waiter must not cancel a converge mid-flight.
        let join = tokio::spawn(async move {
            let _apply_guard = this.apply_lock.lock().await;
            let baseline = this.committed_config_locked();
            let changed_now = changed(&config, &baseline);
            let repair = this.repair_need();
            if repair == EvpnRuntimeRepairNeed::Restart {
                // The live EVPN state may not match the model. Warn even
                // when this reload changes the EVPN tables: applying the
                // file clears the visible failed state, but effects of the
                // failed step may still be there. Says restart, never a
                // reload that would not repair it.
                tracing::warn!("{EVPN_REPAIR_NEEDS_RESTART}");
            }
            if !changed_now {
                match repair {
                    EvpnRuntimeRepairNeed::None => {
                        // The EVPN model holds, but the on-disk config may
                        // still have moved its policy directories or
                        // credential files.
                        this.set_source_limits(&config);
                        return EvpnRuntimeReloadAttempt {
                            baseline,
                            terminal: EvpnRuntimeReloadTerminal::Unchanged,
                        };
                    }
                    EvpnRuntimeRepairNeed::Restart => {
                        this.set_source_limits(&config);
                        return EvpnRuntimeReloadAttempt {
                            baseline,
                            terminal: EvpnRuntimeReloadTerminal::Unchanged,
                        };
                    }
                    EvpnRuntimeRepairNeed::Repair if svd_pinned => {
                        // The SVD binding edit needs a restart; keep today's
                        // behavior and leave the repair pending.
                        this.set_source_limits(&config);
                        return EvpnRuntimeReloadAttempt {
                            baseline,
                            terminal: EvpnRuntimeReloadTerminal::Unchanged,
                        };
                    }
                    EvpnRuntimeRepairNeed::Repair => {
                        // The file matches the committed config, but the
                        // running model still holds the committed part of
                        // an earlier failed change. Converge the file anyway
                        // so the model goes back to what it describes.
                        tracing::info!(
                            "reload: EVPN runtime tables are unchanged, but the running model \
                             still holds part of an earlier failed change; converging it back \
                             to the file"
                        );
                    }
                }
            }

            let before = match this.reload_state() {
                Ok(state) => state,
                Err(error) => {
                    return EvpnRuntimeReloadAttempt {
                        baseline,
                        terminal: EvpnRuntimeReloadTerminal::PublicationAmbiguous(error),
                    };
                }
            };
            let result = this
                .apply_candidate_config_locked(&config, false, begin_mutation)
                .await;
            let terminal = match this.reload_state() {
                Ok(after) => classify_reload_terminal(before, after, result),
                Err(error) => EvpnRuntimeReloadTerminal::PublicationAmbiguous(error),
            };
            if matches!(terminal, EvpnRuntimeReloadTerminal::Applied(_)) {
                this.set_committed_config(&config);
                this.set_source_limits(&config);
                this.record_complete_generation();
            }

            EvpnRuntimeReloadAttempt { baseline, terminal }
        });
        match join.await {
            Ok(attempt) => attempt,
            Err(error) => EvpnRuntimeReloadAttempt {
                baseline: self.committed_config_locked(),
                terminal: EvpnRuntimeReloadTerminal::PublicationAmbiguous(apply_task_join_error(
                    "reload apply",
                    &error,
                )),
            },
        }
    }

    fn reload_state(&self) -> Result<EvpnRuntimeReloadState, GrpcEvpnRuntimeApplyError> {
        let coordinator = self.coordinator.lock().map_err(|_| {
            GrpcEvpnRuntimeApplyError::Internal(
                "EVPN runtime coordinator lock poisoned while classifying reload settlement"
                    .to_string(),
            )
        })?;
        let model = coordinator.model();
        Ok(EvpnRuntimeReloadState {
            generation: model.generation(),
            lifecycle: model.lifecycle(),
            mutation_state: model.mutation_state(),
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "shutdown, SVD, binding-seed, converge and rollback order is one critical section"
    )]
    async fn apply_candidate_config_locked<M>(
        &self,
        config: &Config,
        validate_only: bool,
        begin_mutation: M,
    ) -> Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError>
    where
        M: FnOnce(),
    {
        // Shutdown closed the segment slot: refuse before planning, so an
        // unready `auto-lacp` segment (a no-op runtime plan) cannot commit
        // its config or start the cancelled probe after teardown began.
        // The committed side counts too: removing the final segment has an
        // empty candidate list but must not commit during teardown either.
        if self.converger.segment_closed_for_shutdown()
            && (!config.ethernet_segments.is_empty()
                || !self
                    .committed_config
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .ethernet_segments
                    .is_empty())
        {
            return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(
                "EVPN segment actor is closed for shutdown; Ethernet Segment changes are refused"
                    .to_string(),
            ));
        }
        let changes = {
            let committed = self
                .committed_config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for vrf in &committed.vrfs {
                if config
                    .evpn_ip_vrfs
                    .iter()
                    .any(|evpn| evpn.table_id == vrf.table_id)
                {
                    return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                        "EVPN IP-VRF table {} is reserved by startup VRF {}",
                        vrf.table_id, vrf.name
                    )));
                }
            }
            crate::config::managed_svd_binding_changes(&committed, config)
        };
        if !changes.is_empty() {
            return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                "EVPN instance changes require restart: {}",
                changes.join("; ")
            )));
        }
        let candidate = evpn_runtime_candidate_from_config(config, &self.auto_lacp_esis)?;
        // ADR-0085 fail-closed: the link coordinator first probes a new
        // binding only after the commit publishes it, so a newly added
        // bound segment starts link-drained and originates nothing until
        // that probe finds its link up. The set is also handed to the
        // decomposed-step executor, which re-seeds it before every step: a
        // step that touches segments GCs marks for segments its intermediate
        // model does not contain, including one a later step adds.
        let added_bindings: BTreeMap<_, _> = if validate_only || self.es_link_bindings_tx.is_none()
        {
            BTreeMap::new()
        } else {
            let committed: BTreeSet<_> = self
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .model()
                .ethernet_segments()
                .iter()
                .map(|segment| segment.esi)
                .collect();
            config
                .resolve_es_link_bindings(&self.auto_lacp_esis)
                .map_err(|err| GrpcEvpnRuntimeApplyError::InvalidArgument(err.to_string()))?
                .into_iter()
                .filter(|(esi, _)| !committed.contains(esi))
                .collect()
        };
        let link_drain_added: BTreeSet<_> = added_bindings.keys().copied().collect();
        let seeded = if link_drain_added.is_empty() {
            None
        } else {
            self.converger.seed_link_drain(&link_drain_added)
        };
        // The segment actor alone learns the interfaces before the commit. An
        // added segment without one would suppress BUM frames on every port of
        // its bridge. The link coordinator must not act on them yet.
        let prior_segment_bindings = self
            .segment_link_bindings_tx
            .as_ref()
            .filter(|_| !added_bindings.is_empty())
            .map(|tx| {
                let mut bindings = tx.borrow().as_ref().clone();
                bindings.extend(added_bindings);
                (tx, tx.send_replace(Arc::new(bindings)))
            });
        let bindings_changed = {
            let committed = self
                .committed_config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let bindings_differ = match (
                committed.resolve_es_link_bindings(&self.auto_lacp_esis),
                config.resolve_es_link_bindings(&self.auto_lacp_esis),
            ) {
                (Ok(old), Ok(new)) => old != new,
                _ => true,
            };
            let delays_differ =
                committed.es_link_recovery_delays() != config.es_link_recovery_delays();
            let core_differs = committed.core_isolation_snapshot(&self.auto_lacp_esis)
                != config.core_isolation_snapshot(&self.auto_lacp_esis);
            bindings_differ || delays_differ || core_differs
        };
        let result = apply_evpn_runtime_candidate_locked(
            candidate,
            validate_only,
            &self.coordinator,
            self.converger.as_ref(),
            &link_drain_added,
            &self.metrics,
            begin_mutation,
            self.forwarding_state.as_ref(),
        )
        .await
        .map(|mut response| {
            if let Some(plan) = response.plan.as_mut() {
                plan.bindings_changed = bindings_changed;
            }
            if bindings_changed {
                let noop =
                    response.outcome == proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyNoop as i32;
                let plan_otherwise_empty = response
                    .plan
                    .as_ref()
                    .is_none_or(plan_summary_has_no_row_changes);
                let binding_sentence = if validate_only {
                    "Ethernet Segment bindings and core-isolation settings would be updated"
                } else {
                    "Ethernet Segment bindings and core-isolation settings updated"
                };
                if validate_only {
                    response.message = if plan_otherwise_empty {
                        format!(
                            "candidate EVPN runtime model validated: {binding_sentence}; \
                             generation not advanced"
                        )
                    } else {
                        format!("{}; {binding_sentence}", response.message)
                    };
                } else if noop || plan_otherwise_empty {
                    response.outcome =
                        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32;
                    response.message = binding_sentence.to_string();
                } else {
                    response.message = format!("{}; {binding_sentence}", response.message);
                }
            }
            response
        });
        // Undo the seed and the actor's added bindings only when the apply
        // provably left the committed model in place (a no-effect status). A
        // converge that left candidate segments published (known divergence,
        // or cut off once shutdown closed the segment slot) keeps both:
        // undraining them would let a live actor originate an uncommitted
        // segment.
        let no_effect = matches!(
            result,
            Err(GrpcEvpnRuntimeApplyError::InvalidArgument(_)
                | GrpcEvpnRuntimeApplyError::FailedPrecondition(_))
        ) && !self.converger.segment_closed_for_shutdown();
        if no_effect {
            if let Some(prior) = seeded {
                self.converger.restore_link_drain(prior);
            }
            if let Some((tx, prior)) = prior_segment_bindings {
                tx.send_replace(prior);
            }
        }
        if result.is_err() && !validate_only {
            self.settle_failed_apply(no_effect);
        }
        result
    }
}

/// Whether a plan summary's row changesets and relink flag are all empty.
fn plan_summary_has_no_row_changes(plan: &proto::EvpnRuntimePlanSummary) -> bool {
    let empty = |summary: &Option<proto::EvpnRuntimeChangeSummary>| {
        summary.as_ref().is_none_or(|summary| {
            summary.added.is_empty() && summary.deleted.is_empty() && summary.redefined.is_empty()
        })
    };
    empty(&plan.evpn_instances)
        && empty(&plan.evpn_ip_vrfs)
        && empty(&plan.ethernet_segments)
        && !plan.ip_vrf_references_changed
}

fn classify_reload_terminal(
    before: EvpnRuntimeReloadState,
    after: EvpnRuntimeReloadState,
    result: Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError>,
) -> EvpnRuntimeReloadTerminal {
    match result {
        Ok(_)
            if after.mutation_state == rustbgpd_evpn::EvpnRuntimeMutationState::Failed
                || after.lifecycle == rustbgpd_evpn::EvpnRuntimeLifecycle::Degraded
                || (before.mutation_state != rustbgpd_evpn::EvpnRuntimeMutationState::Idle
                    && after.mutation_state != rustbgpd_evpn::EvpnRuntimeMutationState::Idle) =>
        {
            EvpnRuntimeReloadTerminal::KnownDivergence(GrpcEvpnRuntimeApplyError::Internal(
                "EVPN runtime returned success while coordinator authority remained degraded"
                    .to_string(),
            ))
        }
        Ok(response) => match response_to_reload_outcome(response.outcome) {
            Ok(outcome) => EvpnRuntimeReloadTerminal::Applied(EvpnRuntimeReloadApplyResult {
                outcome,
                message: response.message,
            }),
            Err(error) => EvpnRuntimeReloadTerminal::PublicationAmbiguous(error),
        },
        Err(error) if after.generation != before.generation => {
            EvpnRuntimeReloadTerminal::KnownPartial(error)
        }
        Err(error)
            if after.mutation_state == rustbgpd_evpn::EvpnRuntimeMutationState::Failed
                || after.lifecycle == rustbgpd_evpn::EvpnRuntimeLifecycle::Degraded
                || (before.mutation_state != rustbgpd_evpn::EvpnRuntimeMutationState::Idle
                    && after.mutation_state != rustbgpd_evpn::EvpnRuntimeMutationState::Idle) =>
        {
            EvpnRuntimeReloadTerminal::KnownDivergence(error)
        }
        Err(error)
            if after.generation == before.generation
                && after.mutation_state == rustbgpd_evpn::EvpnRuntimeMutationState::Idle
                && matches!(
                    error,
                    GrpcEvpnRuntimeApplyError::InvalidArgument(_)
                        | GrpcEvpnRuntimeApplyError::FailedPrecondition(_)
                ) =>
        {
            EvpnRuntimeReloadTerminal::RejectedNoEffect(error)
        }
        Err(
            error @ (GrpcEvpnRuntimeApplyError::Internal(_)
            | GrpcEvpnRuntimeApplyError::Unavailable(_)),
        ) => EvpnRuntimeReloadTerminal::PublicationAmbiguous(error),
        Err(error) => EvpnRuntimeReloadTerminal::KnownDivergence(error),
    }
}

/// Whether an apply response advances the committed config.
fn apply_commits(response: &proto::ApplyEvpnRuntimeResponse) -> bool {
    response.outcome == proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyNoop as i32
        || response.outcome == proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
}

fn response_to_reload_outcome(
    outcome: i32,
) -> Result<EvpnRuntimeReloadOutcome, GrpcEvpnRuntimeApplyError> {
    match outcome {
        value if value == proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyNoop as i32 => {
            Ok(EvpnRuntimeReloadOutcome::Noop)
        }
        value if value == proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32 => {
            Ok(EvpnRuntimeReloadOutcome::Committed)
        }
        value => Err(GrpcEvpnRuntimeApplyError::Internal(format!(
            "EVPN runtime reload returned unexpected outcome value {value}"
        ))),
    }
}

#[derive(Clone)]
pub(crate) struct EvpnRuntimeActorConverger {
    rib_tx: mpsc::Sender<RibUpdate>,
    imet_controller: Arc<tokio::sync::Mutex<evpn_imet::EvpnImetController>>,
    dataplane: Option<evpn_dataplane::EvpnDataplaneRuntimeControl>,
    originator: Option<evpn_originator::EvpnOriginatorRuntimeControl>,
    svi: Option<evpn_svi::EvpnSviRuntimeControl>,
    l3_originator: Option<evpn_l3_originator::EvpnL3OriginatorRuntimeControl>,
    segment: Option<evpn_segment::EvpnSegmentRuntimeControl>,
    /// ADR-0084 operator drained-ESI set. Every originator runtime-model
    /// publish carries the current snapshot; a converge whose segment-set
    /// publish succeeded GCs drain entries for ESIs that left the config
    /// (after the last fallible publish — see `gc_drained_esis`).
    es_drain: crate::evpn_es_drain::EvpnEsDrainState,
}

/// The actor controls an L2VNI-family converge route (add, delete,
/// redefine, mixed update, tenant teardown) publishes to, acquired
/// (present + open) up front so a missing/closed actor fails before any
/// side effect. The LAN-897 dry-run availability gate acquires the same
/// set and drops it, so validate and commit agree on preconditions.
struct L2vniFamilyActors<'a> {
    dataplane: &'a evpn_dataplane::EvpnDataplaneRuntimeControl,
    originator: &'a evpn_originator::EvpnOriginatorRuntimeControl,
    svi: Option<&'a evpn_svi::EvpnSviRuntimeControl>,
    segment: Option<&'a evpn_segment::EvpnSegmentRuntimeControl>,
}

/// Same contract as [`L2vniFamilyActors`] for the additive build-up
/// route, where every actor is conditional on which domains the
/// candidate adds rows in.
struct AdditiveBuildUpActors<'a> {
    dataplane: Option<&'a evpn_dataplane::EvpnDataplaneRuntimeControl>,
    originator: Option<&'a evpn_originator::EvpnOriginatorRuntimeControl>,
    svi: Option<&'a evpn_svi::EvpnSviRuntimeControl>,
    segment: Option<&'a evpn_segment::EvpnSegmentRuntimeControl>,
    l3_originator: Option<&'a evpn_l3_originator::EvpnL3OriginatorRuntimeControl>,
}

impl EvpnRuntimeActorConverger {
    #[expect(
        clippy::too_many_arguments,
        reason = "one optional control per EVPN actor plus shared drain state is explicit wiring"
    )]
    pub(crate) fn new(
        rib_tx: mpsc::Sender<RibUpdate>,
        imet_controller: Arc<tokio::sync::Mutex<evpn_imet::EvpnImetController>>,
        dataplane: Option<evpn_dataplane::EvpnDataplaneRuntimeControl>,
        originator: Option<evpn_originator::EvpnOriginatorRuntimeControl>,
        svi: Option<evpn_svi::EvpnSviRuntimeControl>,
        l3_originator: Option<evpn_l3_originator::EvpnL3OriginatorRuntimeControl>,
        segment: Option<evpn_segment::EvpnSegmentRuntimeControl>,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState,
    ) -> Self {
        Self {
            rib_tx,
            imet_controller,
            dataplane,
            originator,
            svi,
            l3_originator,
            segment,
            es_drain,
        }
    }

    /// GC the ADR-0084 drained-ESI set against a segment snapshot the
    /// converge just published (drop entries for ESIs that left the
    /// config) and return the new set when it changed so the caller can
    /// republish it to the segment actor. Must run only AFTER every
    /// fallible actor publish of the converge succeeded: GC'ing before a
    /// publish that then fails would split the drain state — the
    /// coordinator (gauge, RPC drain reasons) would report the ES
    /// undrained while the segment actor's drained-set mirror keeps it
    /// withdrawn, and a bare operator undrain would be an idempotent
    /// no-op that fans nothing out (the cross-actor seam audit's
    /// split-state finding). With this ordering a failed converge leaves
    /// the entry in place on BOTH sides, so the rollback has nothing to
    /// restore (preserving ADR-0084's no-restore stance) and a
    /// subsequent undrain is a real transition.
    fn gc_drained_esis(
        &self,
        segments: &[rustbgpd_evpn::EthernetSegment],
    ) -> Option<Arc<std::collections::BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>>> {
        self.es_drain.retain_configured(segments)
    }

    async fn converge_l2vni_add(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        added_vni: rustbgpd_evpn::EvpnInstanceId,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let Some(instance) = candidate.instances().get(added_vni).cloned() else {
            return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "candidate did not contain added L2VNI {added_vni}"
            )));
        };
        let candidate_instances = Arc::new(candidate.instances().clone());
        let candidate_vni_to_esi = evpn_vni_to_esi_map(candidate.ethernet_segments());
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
        let ip_vrf_metadata_changed = current.ip_vrfs() != candidate.ip_vrfs();

        let L2vniFamilyActors {
            dataplane,
            originator,
            svi,
            segment,
        } = self.l2vni_add_actors(&instance)?;

        let imet_outcome = self
            .imet_controller
            .lock()
            .await
            .originate_instance(instance, &self.rib_tx)
            .await;
        if !imet_originate_acknowledged(&imet_outcome) {
            // An unacknowledged inject (dropped reply or ack timeout) leaves
            // the key tracked and the route possibly installed; withdraw it.
            let restored = self.rollback_imet(added_vni).await;
            return Err(runtime_step_failure(
                restored && imet_originate_had_no_effect(&imet_outcome),
                &format!("EVPN IMET origination failed for L2VNI {added_vni}: {imet_outcome:?}"),
            ));
        }

        if ip_vrf_metadata_changed && !dataplane.replace_ip_vrfs(candidate_ip_vrfs) {
            let restored = self.rollback_imet(added_vni).await;
            return Err(runtime_step_failure(
                restored,
                "EVPN dataplane IP-VRF runtime model publish failed",
            ));
        }
        if !dataplane.replace_evpn_instances(candidate_instances.clone()) {
            let mut restored =
                Self::rollback_l2vni_dataplane(dataplane, current, ip_vrf_metadata_changed);
            restored &= self.rollback_imet(added_vni).await;
            return Err(runtime_step_failure(
                restored,
                "EVPN dataplane runtime model publish failed",
            ));
        }
        if !originator.replace_runtime_model(
            candidate_instances.clone(),
            candidate_vni_to_esi,
            self.es_drain.snapshot(),
        ) {
            let mut restored =
                Self::rollback_l2vni_dataplane(dataplane, current, ip_vrf_metadata_changed);
            restored &= self.rollback_imet(added_vni).await;
            return Err(runtime_step_failure(
                restored,
                "EVPN Type 2 originator runtime model publish failed",
            ));
        }
        if let Some(svi) = svi
            && !svi.replace_evpn_instances(candidate_instances.clone())
        {
            let mut restored = self.rollback_l2vni_runtime_models(
                dataplane,
                Some(originator),
                None,
                None,
                current,
                ip_vrf_metadata_changed,
            );
            restored &= self.rollback_imet(added_vni).await;
            return Err(runtime_step_failure(
                restored,
                "EVPN SVI runtime model publish failed",
            ));
        }
        if let Err(err) = Self::publish_segment_instances(segment, candidate_instances) {
            let mut restored = self.rollback_l2vni_runtime_models(
                dataplane,
                Some(originator),
                svi,
                segment,
                current,
                ip_vrf_metadata_changed,
            );
            restored &= self.rollback_imet(added_vni).await;
            return Err(runtime_step_failure(restored, err.message()));
        }

        Ok(())
    }

    /// Restore the dataplane's committed snapshots. Returns whether both
    /// hold the committed model.
    #[must_use]
    fn rollback_l2vni_dataplane(
        dataplane: &evpn_dataplane::EvpnDataplaneRuntimeControl,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        rollback_ip_vrf_metadata: bool,
    ) -> bool {
        let mut restored = dataplane.restore_evpn_instances(Arc::new(current.instances().clone()));
        if rollback_ip_vrf_metadata {
            restored &= dataplane.restore_ip_vrfs(Arc::new(current.ip_vrfs().clone()));
        }
        restored
    }

    fn require_l2vni_dataplane(
        &self,
        operation: &str,
    ) -> Result<&evpn_dataplane::EvpnDataplaneRuntimeControl, DaemonEvpnRuntimeConvergeError> {
        let dataplane = self.dataplane.as_ref().ok_or_else(|| {
            DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "L2VNI runtime {operation} requires an active EVPN dataplane actor; \
                 empty/RR-only startup actor-spawn is not supported yet"
            ))
        })?;
        if !dataplane.is_open() {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN dataplane runtime control is closed",
            ));
        }
        Ok(dataplane)
    }

    fn require_l2vni_originator(
        &self,
        operation: &str,
    ) -> Result<&evpn_originator::EvpnOriginatorRuntimeControl, DaemonEvpnRuntimeConvergeError>
    {
        let originator = self.originator.as_ref().ok_or_else(|| {
            DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "L2VNI runtime {operation} requires an active EVPN Type 2 originator; \
                 empty/RR-only startup actor-spawn is not supported yet"
            ))
        })?;
        if !originator.is_open() {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN Type 2 originator runtime control is closed",
            ));
        }
        Ok(originator)
    }

    /// Availability preconditions shared by every L2VNI-family converge
    /// route: required dataplane + Type 2 originator, an SVI actor when
    /// the touched instances demand one (open when merely present), and
    /// an open segment control when one exists. `svi_requirement` names
    /// the operation in the missing-SVI-actor rejection.
    fn require_l2vni_family_actors(
        &self,
        operation: &str,
        svi_required: bool,
        svi_requirement: &str,
    ) -> Result<L2vniFamilyActors<'_>, DaemonEvpnRuntimeConvergeError> {
        let dataplane = self.require_l2vni_dataplane(operation)?;
        let originator = self.require_l2vni_originator(operation)?;
        let svi = self.svi.as_ref();
        if svi_required && svi.is_none() {
            return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "{svi_requirement} requires an active SVI actor; \
                 live SVI actor-spawn is not supported yet"
            )));
        }
        if let Some(svi) = svi
            && !svi.is_open()
        {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN SVI runtime control is closed",
            ));
        }
        let segment = self.open_segment_runtime_control()?;
        Ok(L2vniFamilyActors {
            dataplane,
            originator,
            svi,
            segment,
        })
    }

    fn l2vni_add_actors(
        &self,
        added: &rustbgpd_evpn::EvpnInstance,
    ) -> Result<L2vniFamilyActors<'_>, DaemonEvpnRuntimeConvergeError> {
        self.require_l2vni_family_actors(
            "add",
            added.advertise_svi_mac,
            "L2VNI runtime add with advertise_svi_mac=true",
        )
    }

    fn l2vni_delete_actors(
        &self,
        deleted: &rustbgpd_evpn::EvpnInstance,
    ) -> Result<L2vniFamilyActors<'_>, DaemonEvpnRuntimeConvergeError> {
        self.require_l2vni_family_actors(
            "delete",
            deleted.advertise_svi_mac,
            "L2VNI runtime delete with advertise_svi_mac=true",
        )
    }

    fn l2vni_redefine_actors(
        &self,
        old: &rustbgpd_evpn::EvpnInstance,
        new: &rustbgpd_evpn::EvpnInstance,
    ) -> Result<L2vniFamilyActors<'_>, DaemonEvpnRuntimeConvergeError> {
        // Either the committed or candidate side may carry advertise_svi_mac,
        // so the SVI actor is required if either does (turning it off still
        // needs the actor to withdraw the stale SVI MAC).
        self.require_l2vni_family_actors(
            "redefine",
            new.advertise_svi_mac || old.advertise_svi_mac,
            "L2VNI runtime redefine with advertise_svi_mac=true",
        )
    }

    fn l2vni_swap_actors(
        &self,
        changes: &L2VniMixedChanges,
    ) -> Result<L2vniFamilyActors<'_>, DaemonEvpnRuntimeConvergeError> {
        let svi_required = changes
            .added
            .iter()
            .chain(changes.deleted.iter())
            .chain(changes.redefined.iter().flat_map(|(old, new)| [old, new]))
            .any(|instance| instance.advertise_svi_mac);
        self.require_l2vni_family_actors(
            "mixed L2VNI update",
            svi_required,
            "mixed L2VNI runtime update with advertise_svi_mac=true",
        )
    }

    fn tenant_teardown_actors(
        &self,
        deleted: &[rustbgpd_evpn::EvpnInstance],
        ip_vrf_changed: bool,
    ) -> Result<
        (
            L2vniFamilyActors<'_>,
            Option<&evpn_l3_originator::EvpnL3OriginatorRuntimeControl>,
        ),
        DaemonEvpnRuntimeConvergeError,
    > {
        let actors = self.require_l2vni_family_actors(
            "tenant teardown",
            deleted.iter().any(|inst| inst.advertise_svi_mac),
            "tenant teardown of an advertise_svi_mac L2VNI",
        )?;
        let l3_originator = if ip_vrf_changed {
            let l3 = self.l3_originator.as_ref().ok_or_else(|| {
                DaemonEvpnRuntimeConvergeError::unsupported(
                    "tenant teardown with IP-VRF changes requires an active EVPN Type 5 \
                     originator; live Type 5 actor-spawn is not supported yet",
                )
            })?;
            if !l3.is_open() {
                return Err(DaemonEvpnRuntimeConvergeError::failed(
                    "EVPN Type 5 originator runtime control is closed",
                ));
            }
            Some(l3)
        } else {
            None
        };
        Ok((actors, l3_originator))
    }

    /// Availability preconditions shared by the single IP-VRF converge
    /// routes (add, delete, redefine): required dataplane + open, and
    /// required Type 5 originator + open.
    fn require_ip_vrf_actors(
        &self,
        operation: &str,
    ) -> Result<
        (
            &evpn_dataplane::EvpnDataplaneRuntimeControl,
            &evpn_l3_originator::EvpnL3OriginatorRuntimeControl,
        ),
        DaemonEvpnRuntimeConvergeError,
    > {
        let dataplane = self.dataplane.as_ref().ok_or_else(|| {
            DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "IP-VRF runtime {operation} requires an active EVPN dataplane actor; \
                 no-EVPN startup actor-spawn is not supported yet"
            ))
        })?;
        let l3_originator = self.l3_originator.as_ref().ok_or_else(|| {
            DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "IP-VRF runtime {operation} requires an active EVPN Type 5 originator; \
                 live Type 5 actor-spawn is not supported yet"
            ))
        })?;
        if !dataplane.is_open() {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN dataplane runtime control is closed",
            ));
        }
        if !l3_originator.is_open() {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN Type 5 originator runtime control is closed",
            ));
        }
        Ok((dataplane, l3_originator))
    }

    /// Availability preconditions shared by the single Ethernet Segment
    /// converge routes: required segment actor + open, plus an open
    /// Type 2 originator when one exists (RR / no-local-MAC deployments
    /// have none and are left untouched).
    fn require_ethernet_segment_actors(
        &self,
        operation: &str,
    ) -> Result<
        (
            &evpn_segment::EvpnSegmentRuntimeControl,
            Option<&evpn_originator::EvpnOriginatorRuntimeControl>,
        ),
        DaemonEvpnRuntimeConvergeError,
    > {
        let segment = self.require_segment_runtime_control(operation)?;
        let originator = self.originator.as_ref();
        if let Some(originator) = originator
            && !originator.is_open()
        {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN Type 2 originator runtime control is closed",
            ));
        }
        Ok((segment, originator))
    }

    /// Availability preconditions of the additive build-up route: each
    /// actor is required only for the domains the candidate adds rows
    /// in, mirroring the publishes `converge_additive_build_up` makes.
    fn require_additive_build_up_actors(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &rustbgpd_evpn::EvpnRuntimePlan,
        added_instances: &[rustbgpd_evpn::EvpnInstance],
    ) -> Result<AdditiveBuildUpActors<'_>, DaemonEvpnRuntimeConvergeError> {
        let l2_changed = !plan.evpn_instances.added.is_empty();
        let ip_vrf_rows_changed = !plan.ip_vrfs.added.is_empty();
        let ip_vrf_metadata_changed = current.ip_vrfs() != candidate.ip_vrfs();
        let es_changed = !plan.ethernet_segments.added.is_empty()
            || !plan.ethernet_segments.redefined.is_empty();

        let dataplane = if l2_changed || ip_vrf_metadata_changed || ip_vrf_rows_changed {
            Some(self.require_l2vni_dataplane("additive build-up")?)
        } else {
            None
        };
        let originator = if l2_changed {
            Some(self.require_l2vni_originator("additive build-up")?)
        } else if es_changed {
            if let Some(originator) = self.originator.as_ref()
                && !originator.is_open()
            {
                return Err(DaemonEvpnRuntimeConvergeError::failed(
                    "EVPN Type 2 originator runtime control is closed",
                ));
            }
            self.originator.as_ref()
        } else {
            None
        };
        let svi_required = added_instances.iter().any(|inst| inst.advertise_svi_mac);
        let svi = self.svi.as_ref();
        if svi_required && svi.is_none() {
            return Err(DaemonEvpnRuntimeConvergeError::unsupported(
                "additive L2VNI build-up with advertise_svi_mac=true requires an active SVI actor; \
                 live SVI actor-spawn is not supported yet",
            ));
        }
        if let Some(svi) = svi
            && !svi.is_open()
        {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN SVI runtime control is closed",
            ));
        }
        let segment = if es_changed {
            Some(self.require_segment_runtime_control("additive build-up")?)
        } else if l2_changed {
            self.open_segment_runtime_control()?
        } else {
            None
        };
        let l3_originator = if ip_vrf_rows_changed {
            let l3 = self.l3_originator.as_ref().ok_or_else(|| {
                DaemonEvpnRuntimeConvergeError::unsupported(
                    "additive IP-VRF build-up requires an active EVPN Type 5 originator; \
                     live Type 5 actor-spawn is not supported yet",
                )
            })?;
            if !l3.is_open() {
                return Err(DaemonEvpnRuntimeConvergeError::failed(
                    "EVPN Type 5 originator runtime control is closed",
                ));
            }
            Some(l3)
        } else {
            None
        };
        Ok(AdditiveBuildUpActors {
            dataplane,
            originator,
            svi,
            segment,
            l3_originator,
        })
    }

    #[must_use]
    fn rollback_l2vni_runtime_models(
        &self,
        dataplane: &evpn_dataplane::EvpnDataplaneRuntimeControl,
        originator: Option<&evpn_originator::EvpnOriginatorRuntimeControl>,
        svi: Option<&evpn_svi::EvpnSviRuntimeControl>,
        segment: Option<&evpn_segment::EvpnSegmentRuntimeControl>,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        rollback_ip_vrf_metadata: bool,
    ) -> bool {
        let mut restored =
            Self::rollback_l2vni_dataplane(dataplane, current, rollback_ip_vrf_metadata);
        let current_instances = Arc::new(current.instances().clone());
        if let Some(originator) = originator {
            restored &= originator.restore_runtime_model(
                current_instances.clone(),
                evpn_vni_to_esi_map(current.ethernet_segments()),
                self.es_drain.snapshot(),
            );
        }
        if let Some(svi) = svi {
            restored &= svi.restore_evpn_instances(current_instances.clone());
        }
        if let Some(segment) = segment {
            restored &= segment.restore_instances(current_instances);
        }
        restored
    }

    fn open_segment_runtime_control(
        &self,
    ) -> Result<Option<&evpn_segment::EvpnSegmentRuntimeControl>, DaemonEvpnRuntimeConvergeError>
    {
        let segment = self.segment.as_ref();
        if let Some(segment) = segment
            && !segment.is_open()
        {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN segment runtime control is closed",
            ));
        }
        Ok(segment)
    }

    fn require_segment_runtime_control(
        &self,
        operation: &str,
    ) -> Result<&evpn_segment::EvpnSegmentRuntimeControl, DaemonEvpnRuntimeConvergeError> {
        let segment = self.segment.as_ref().ok_or_else(|| {
            DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "Ethernet Segment runtime {operation} requires the EVPN segment actor \
                 runtime control"
            ))
        })?;
        if !segment.is_open() {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN segment runtime control is closed",
            ));
        }
        Ok(segment)
    }

    fn publish_segment_instances(
        segment: Option<&evpn_segment::EvpnSegmentRuntimeControl>,
        instances: Arc<rustbgpd_evpn::EvpnInstanceTable>,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        if let Some(segment) = segment
            && !segment.replace_instances(instances)
        {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN segment instance runtime model publish failed",
            ));
        }
        Ok(())
    }

    /// Converge a pure additive build-up that spans multiple EVPN runtime
    /// domains or multiple rows. This is the positive mirror of tenant
    /// teardown: publish full candidate snapshots to every level-triggered
    /// actor, originate IMET for newly added L2VNIs, and roll all touched
    /// consumers back to the committed snapshots if any publish fails.
    #[expect(
        clippy::too_many_lines,
        reason = "ordered multi-consumer build-up with rollback is clearer as one sequence"
    )]
    async fn converge_additive_build_up(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &rustbgpd_evpn::EvpnRuntimePlan,
        added_instances: Vec<rustbgpd_evpn::EvpnInstance>,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let candidate_instances = Arc::new(candidate.instances().clone());
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
        let candidate_segments = Arc::new(candidate.ethernet_segments().to_vec());
        let candidate_vni_to_esi = evpn_vni_to_esi_map(candidate.ethernet_segments());

        let l2_changed = !plan.evpn_instances.added.is_empty();
        let ip_vrf_metadata_changed = current.ip_vrfs() != candidate.ip_vrfs();
        let es_changed = !plan.ethernet_segments.added.is_empty()
            || !plan.ethernet_segments.redefined.is_empty();

        let AdditiveBuildUpActors {
            dataplane,
            originator,
            svi,
            segment,
            l3_originator,
        } = self.require_additive_build_up_actors(current, candidate, plan, &added_instances)?;

        let mut originated_instances = Vec::with_capacity(added_instances.len());
        for instance in &added_instances {
            let outcome = self
                .imet_controller
                .lock()
                .await
                .originate_instance(instance.clone(), &self.rib_tx)
                .await;
            // Recorded before the check so the rollback also withdraws an
            // unacknowledged key, which the controller tracks.
            originated_instances.push(instance.clone());
            if !imet_originate_acknowledged(&outcome) {
                let restored = self
                    .rollback_additive_build_up(current, &originated_instances)
                    .await;
                return Err(additive_build_failure(
                    restored && imet_originate_had_no_effect(&outcome),
                    &format!(
                        "EVPN IMET origination failed for L2VNI {}: {outcome:?}",
                        instance.id
                    ),
                ));
            }
        }

        if let Some(dataplane) = dataplane {
            if ip_vrf_metadata_changed && !dataplane.replace_ip_vrfs(candidate_ip_vrfs.clone()) {
                let restored = self
                    .rollback_additive_build_up(current, &originated_instances)
                    .await;
                return Err(additive_build_failure(
                    restored,
                    "EVPN dataplane IP-VRF runtime model publish failed",
                ));
            }
            if l2_changed && !dataplane.replace_evpn_instances(candidate_instances.clone()) {
                let restored = self
                    .rollback_additive_build_up(current, &originated_instances)
                    .await;
                return Err(additive_build_failure(
                    restored,
                    "EVPN dataplane runtime model publish failed",
                ));
            }
        }
        if let Some(originator) = originator
            && !originator.replace_runtime_model(
                candidate_instances.clone(),
                candidate_vni_to_esi,
                self.es_drain.snapshot(),
            )
        {
            let restored = self
                .rollback_additive_build_up(current, &originated_instances)
                .await;
            return Err(additive_build_failure(
                restored,
                "EVPN Type 2 originator runtime model publish failed",
            ));
        }
        if let Some(svi) = svi
            && l2_changed
            && !svi.replace_evpn_instances(candidate_instances.clone())
        {
            let restored = self
                .rollback_additive_build_up(current, &originated_instances)
                .await;
            return Err(additive_build_failure(
                restored,
                "EVPN SVI runtime model publish failed",
            ));
        }
        if let Some(segment) = segment {
            if l2_changed && !segment.replace_instances(candidate_instances.clone()) {
                let restored = self
                    .rollback_additive_build_up(current, &originated_instances)
                    .await;
                return Err(additive_build_failure(
                    restored,
                    "EVPN segment instance runtime model publish failed",
                ));
            }
            if es_changed && !segment.replace_segments(candidate_segments) {
                let restored = self
                    .rollback_additive_build_up(current, &originated_instances)
                    .await;
                return Err(additive_build_failure(
                    restored,
                    "EVPN segment runtime model publish failed",
                ));
            }
        }
        if let Some(l3) = l3_originator
            && !l3.replace_ip_vrfs(candidate_ip_vrfs)
        {
            let restored = self
                .rollback_additive_build_up(current, &originated_instances)
                .await;
            return Err(additive_build_failure(
                restored,
                "EVPN Type 5 originator runtime model publish failed",
            ));
        }

        Ok(())
    }

    /// Best-effort rollback for additive build-up: republish committed
    /// snapshots and withdraw any newly originated IMET routes.
    async fn rollback_additive_build_up(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        added_instances: &[rustbgpd_evpn::EvpnInstance],
    ) -> bool {
        let current_instances = Arc::new(current.instances().clone());
        let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
        let current_segments = Arc::new(current.ethernet_segments().to_vec());
        let current_vni_to_esi = evpn_vni_to_esi_map(current.ethernet_segments());

        let mut restored = true;
        if let Some(dataplane) = self.dataplane.as_ref() {
            restored &= dataplane.restore_ip_vrfs(current_ip_vrfs.clone());
            restored &= dataplane.restore_evpn_instances(current_instances.clone());
        }
        if let Some(originator) = self.originator.as_ref() {
            restored &= originator.restore_runtime_model(
                current_instances.clone(),
                current_vni_to_esi,
                self.es_drain.snapshot(),
            );
        }
        if let Some(svi) = self.svi.as_ref() {
            restored &= svi.restore_evpn_instances(current_instances.clone());
        }
        if let Some(segment) = self.segment.as_ref() {
            restored &= segment.restore_instances(current_instances);
            restored &= segment.restore_segments(current_segments);
        }
        if let Some(l3) = self.l3_originator.as_ref() {
            restored &= l3.restore_ip_vrfs(current_ip_vrfs);
        }
        for instance in added_instances {
            restored &= matches!(
                self.imet_controller
                    .lock()
                    .await
                    .withdraw_instance(instance.id, &self.rib_tx)
                    .await,
                evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                    | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
            );
        }
        restored
    }

    /// Converge a mixed L2VNI-only candidate: one-or-more L2VNI change
    /// classes (add/delete/redefine) in one request. The only cross-domain
    /// metadata this path accepts is the IP-VRF link delta intrinsic to
    /// added/deleted VNIs; broader relinks, IP-VRF row changes, and Ethernet
    /// Segment row changes still fail closed.
    #[expect(
        clippy::too_many_lines,
        reason = "ordered multi-consumer swap with rollback reads clearest as one sequence"
    )]
    async fn converge_l2vni_swap(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        changes: L2VniMixedChanges,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let candidate_instances = Arc::new(candidate.instances().clone());
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
        let ip_vrf_metadata_changed = current.ip_vrfs() != candidate.ip_vrfs();

        let L2vniFamilyActors {
            dataplane,
            originator,
            svi,
            segment,
        } = self.l2vni_swap_actors(&changes)?;

        let mut originated_added = Vec::with_capacity(changes.added.len());
        for instance in &changes.added {
            let outcome = self
                .imet_controller
                .lock()
                .await
                .originate_instance(instance.clone(), &self.rib_tx)
                .await;
            // Recorded before the check so the rollback also withdraws an
            // unacknowledged key, which the controller tracks.
            originated_added.push(instance.clone());
            if !imet_originate_acknowledged(&outcome) {
                let restored = self
                    .rollback_l2vni_mixed(
                        current,
                        &originated_added,
                        &[],
                        &[],
                        ip_vrf_metadata_changed,
                    )
                    .await;
                return Err(l2vni_swap_failure(
                    restored && imet_originate_had_no_effect(&outcome),
                    &format!(
                        "EVPN IMET origination failed for added L2VNI {}: {outcome:?}",
                        instance.id
                    ),
                ));
            }
        }

        let mut redefined_old_instances = Vec::with_capacity(changes.redefined.len());
        for (old_instance, new_instance) in &changes.redefined {
            let redefined_vni = old_instance.id;
            // Re-key the redefined VNI's IMET under one guard (withdraw old,
            // originate new), but never call rollback while the guard is held:
            // rollback_l2vni_mixed re-locks imet_controller, and tokio's Mutex
            // is not reentrant, so an in-guard rollback would deadlock the
            // converge task. Capture the outcome, drop the guard, then handle.
            let rekey = {
                let mut imet = self.imet_controller.lock().await;
                let withdraw_outcome = imet.withdraw_instance(redefined_vni, &self.rib_tx).await;
                if matches!(
                    withdraw_outcome,
                    evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                        | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
                ) {
                    Ok(imet
                        .originate_instance(new_instance.clone(), &self.rib_tx)
                        .await)
                } else {
                    Err(withdraw_outcome)
                }
            };
            // Track the in-flight old instance before any rollback so a partial
            // withdraw (e.g. ReplyDropped) is force-restored rather than left
            // withdrawn while the rollback reports success.
            redefined_old_instances.push(old_instance.clone());
            match rekey {
                Err(withdraw_outcome) => {
                    // A rejected withdraw left the committed route and its key
                    // in place: exclude it from the rollback, which would
                    // otherwise withdraw and re-add it. An unacknowledged one
                    // stays in, so the rollback puts the route back, but that
                    // compensating re-add is still an effect.
                    let no_effect = imet_withdraw_had_no_effect(&withdraw_outcome);
                    if no_effect {
                        redefined_old_instances.pop();
                    }
                    let restored = self
                        .rollback_l2vni_mixed(
                            current,
                            &originated_added,
                            &[],
                            &redefined_old_instances,
                            ip_vrf_metadata_changed,
                        )
                        .await;
                    return Err(l2vni_swap_failure(
                        restored && no_effect,
                        &format!(
                            "EVPN IMET withdrawal failed for redefined L2VNI {redefined_vni}: {withdraw_outcome:?}"
                        ),
                    ));
                }
                Ok(originate_outcome) => {
                    // A dropped-reply new key stays tracked; the rollback's
                    // `rollback_imet_redefine` withdraws it before restoring.
                    if !imet_originate_acknowledged(&originate_outcome) {
                        let restored = self
                            .rollback_l2vni_mixed(
                                current,
                                &originated_added,
                                &[],
                                &redefined_old_instances,
                                ip_vrf_metadata_changed,
                            )
                            .await;
                        return Err(l2vni_swap_failure(
                            restored && imet_originate_had_no_effect(&originate_outcome),
                            &format!(
                                "EVPN IMET origination failed for redefined L2VNI {redefined_vni}: {originate_outcome:?}"
                            ),
                        ));
                    }
                }
            }
        }

        if ip_vrf_metadata_changed && !dataplane.replace_ip_vrfs(candidate_ip_vrfs) {
            let restored = self
                .rollback_l2vni_mixed(
                    current,
                    &originated_added,
                    &[],
                    &redefined_old_instances,
                    ip_vrf_metadata_changed,
                )
                .await;
            return Err(l2vni_swap_failure(
                restored,
                "EVPN dataplane IP-VRF runtime model publish failed",
            ));
        }
        if !dataplane.replace_evpn_instances(candidate_instances.clone()) {
            let restored = self
                .rollback_l2vni_mixed(
                    current,
                    &originated_added,
                    &[],
                    &redefined_old_instances,
                    ip_vrf_metadata_changed,
                )
                .await;
            return Err(l2vni_swap_failure(
                restored,
                "EVPN dataplane runtime model publish failed",
            ));
        }
        if let Some(svi) = svi
            && !svi.replace_evpn_instances(candidate_instances.clone())
        {
            let restored = self
                .rollback_l2vni_mixed(
                    current,
                    &originated_added,
                    &[],
                    &redefined_old_instances,
                    ip_vrf_metadata_changed,
                )
                .await;
            return Err(l2vni_swap_failure(
                restored,
                "EVPN SVI runtime model publish failed",
            ));
        }

        let mut withdrawn_deleted = Vec::with_capacity(changes.deleted.len());
        for instance in &changes.deleted {
            let outcome = self
                .imet_controller
                .lock()
                .await
                .withdraw_instance(instance.id, &self.rib_tx)
                .await;
            if !matches!(
                outcome,
                evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                    | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
            ) {
                let restored = self
                    .rollback_l2vni_mixed(
                        current,
                        &originated_added,
                        &withdrawn_deleted,
                        &redefined_old_instances,
                        ip_vrf_metadata_changed,
                    )
                    .await;
                return Err(l2vni_swap_failure(
                    restored && imet_withdraw_had_no_effect(&outcome),
                    &format!(
                        "EVPN IMET withdrawal failed for deleted L2VNI {}: {outcome:?}",
                        instance.id
                    ),
                ));
            }
            withdrawn_deleted.push(instance.clone());
        }

        if !originator.replace_runtime_model(
            candidate_instances.clone(),
            evpn_vni_to_esi_map(candidate.ethernet_segments()),
            self.es_drain.snapshot(),
        ) {
            let restored = self
                .rollback_l2vni_mixed(
                    current,
                    &originated_added,
                    &withdrawn_deleted,
                    &redefined_old_instances,
                    ip_vrf_metadata_changed,
                )
                .await;
            return Err(l2vni_swap_failure(
                restored,
                "EVPN Type 2 originator runtime model publish failed",
            ));
        }
        if let Err(err) = Self::publish_segment_instances(segment, candidate_instances) {
            let restored = self
                .rollback_l2vni_mixed(
                    current,
                    &originated_added,
                    &withdrawn_deleted,
                    &redefined_old_instances,
                    ip_vrf_metadata_changed,
                )
                .await;
            return Err(l2vni_swap_failure(restored, err.message()));
        }

        Ok(())
    }

    async fn rollback_l2vni_mixed(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        added_instances: &[rustbgpd_evpn::EvpnInstance],
        withdrawn_deleted_instances: &[rustbgpd_evpn::EvpnInstance],
        redefined_old_instances: &[rustbgpd_evpn::EvpnInstance],
        ip_vrf_metadata_changed: bool,
    ) -> bool {
        let current_instances = Arc::new(current.instances().clone());
        let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
        let mut restored = true;
        if let Some(dataplane) = self.dataplane.as_ref() {
            if ip_vrf_metadata_changed {
                restored &= dataplane.restore_ip_vrfs(current_ip_vrfs);
            }
            restored &= dataplane.restore_evpn_instances(current_instances.clone());
        }
        if let Some(originator) = self.originator.as_ref() {
            restored &= originator.restore_runtime_model(
                current_instances.clone(),
                evpn_vni_to_esi_map(current.ethernet_segments()),
                self.es_drain.snapshot(),
            );
        }
        if let Some(svi) = self.svi.as_ref() {
            restored &= svi.restore_evpn_instances(current_instances.clone());
        }
        if let Some(segment) = self.segment.as_ref() {
            restored &= segment.restore_instances(current_instances);
        }
        for instance in added_instances {
            restored &= matches!(
                self.imet_controller
                    .lock()
                    .await
                    .withdraw_instance(instance.id, &self.rib_tx)
                    .await,
                evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                    | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
            );
        }
        for instance in withdrawn_deleted_instances {
            restored &= self.restore_imet(instance.clone()).await;
        }
        for instance in redefined_old_instances {
            restored &= self
                .rollback_imet_redefine(instance.id, instance.clone())
                .await;
        }
        restored
    }

    async fn converge_l2vni_delete(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        deleted_instance: rustbgpd_evpn::EvpnInstance,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let deleted_vni = deleted_instance.id;
        let current_instances = Arc::new(current.instances().clone());
        let candidate_instances = Arc::new(candidate.instances().clone());
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
        let ip_vrf_metadata_changed = current.ip_vrfs() != candidate.ip_vrfs();

        let L2vniFamilyActors {
            dataplane,
            originator,
            svi,
            segment,
        } = self.l2vni_delete_actors(&deleted_instance)?;

        if ip_vrf_metadata_changed && !dataplane.replace_ip_vrfs(candidate_ip_vrfs) {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN dataplane IP-VRF runtime model publish failed",
            ));
        }
        if !dataplane.replace_evpn_instances(candidate_instances.clone()) {
            let restored =
                Self::rollback_l2vni_dataplane(dataplane, current, ip_vrf_metadata_changed);
            return Err(runtime_step_failure(
                restored,
                "EVPN dataplane runtime model publish failed",
            ));
        }
        if let Some(svi) = svi
            && !svi.replace_evpn_instances(candidate_instances.clone())
        {
            let restored =
                Self::rollback_l2vni_dataplane(dataplane, current, ip_vrf_metadata_changed);
            return Err(runtime_step_failure(
                restored,
                "EVPN SVI runtime model publish failed",
            ));
        }

        let imet_outcome = self
            .imet_controller
            .lock()
            .await
            .withdraw_instance(deleted_vni, &self.rib_tx)
            .await;
        if !matches!(
            imet_outcome,
            evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
        ) {
            let mut restored =
                Self::rollback_l2vni_dataplane(dataplane, current, ip_vrf_metadata_changed);
            if let Some(svi) = svi {
                restored &= svi.restore_evpn_instances(current_instances.clone());
            }
            return Err(runtime_step_failure(
                restored && imet_withdraw_had_no_effect(&imet_outcome),
                &format!("EVPN IMET withdrawal failed for L2VNI {deleted_vni}: {imet_outcome:?}"),
            ));
        }

        if !originator.replace_runtime_model(
            candidate_instances.clone(),
            evpn_vni_to_esi_map(candidate.ethernet_segments()),
            self.es_drain.snapshot(),
        ) {
            let mut restored =
                Self::rollback_l2vni_dataplane(dataplane, current, ip_vrf_metadata_changed);
            if let Some(svi) = svi {
                restored &= svi.restore_evpn_instances(current_instances);
            }
            restored &= self.restore_imet(deleted_instance).await;
            return Err(runtime_step_failure(
                restored,
                "EVPN Type 2 originator runtime model publish failed",
            ));
        }
        if let Err(err) = Self::publish_segment_instances(segment, candidate_instances) {
            let mut restored = self.rollback_l2vni_runtime_models(
                dataplane,
                Some(originator),
                svi,
                segment,
                current,
                ip_vrf_metadata_changed,
            );
            restored &= self.restore_imet(deleted_instance).await;
            return Err(runtime_step_failure(restored, err.message()));
        }

        Ok(())
    }

    /// Converge an atomic tenant teardown — a delete-only multi-element /
    /// cross-resource mutation (ES-aware L2VNI delete + linked IP-VRF delete +
    /// ES delete/member-shrink) that the single-shape converters can't route.
    ///
    /// All derived state drains through the level-triggered consumers when the
    /// candidate snapshots are published: the Type 5 originator
    /// (`drain_changed_ip_vrfs`) and dataplane re-projection drop removed
    /// IP-VRFs' Type 5 + L3 FIB; the segment actor drops removed members'
    /// Type 1/4 (it skips segments whose member VNI has no instance); the Type 2
    /// originator and SVI drop removed VNIs' routes. The only explicit consumer
    /// is the per-VNI Type 3 IMET, withdrawn here. On any publish failure the
    /// rollback republishes the committed snapshots and re-originates IMET.
    #[expect(
        clippy::too_many_lines,
        reason = "ordered multi-consumer teardown with a per-step rollback ladder reads clearest as one sequence"
    )]
    async fn converge_tenant_teardown(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        deleted_instances: Vec<rustbgpd_evpn::EvpnInstance>,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let candidate_instances = Arc::new(candidate.instances().clone());
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
        let candidate_segments = Arc::new(candidate.ethernet_segments().to_vec());
        let candidate_vni_to_esi = evpn_vni_to_esi_map(candidate.ethernet_segments());
        let ip_vrf_changed = current.ip_vrfs() != candidate.ip_vrfs();

        let (
            L2vniFamilyActors {
                dataplane,
                originator,
                svi,
                segment,
            },
            l3_originator,
        ) = self.tenant_teardown_actors(&deleted_instances, ip_vrf_changed)?;

        // Each step publishes a candidate snapshot to a level-triggered actor;
        // on failure, `rollback_tenant_teardown` republishes the committed
        // snapshots + re-originates IMET, and `teardown_failure` escalates if
        // that IMET restore itself fails.
        if ip_vrf_changed && !dataplane.replace_ip_vrfs(candidate_ip_vrfs.clone()) {
            let restored = self
                .rollback_tenant_teardown(current, &deleted_instances)
                .await;
            return Err(teardown_failure(
                restored,
                "EVPN dataplane IP-VRF runtime model publish failed",
            ));
        }
        if !dataplane.replace_evpn_instances(candidate_instances.clone()) {
            let restored = self
                .rollback_tenant_teardown(current, &deleted_instances)
                .await;
            return Err(teardown_failure(
                restored,
                "EVPN dataplane runtime model publish failed",
            ));
        }
        if let Some(svi) = svi
            && !svi.replace_evpn_instances(candidate_instances.clone())
        {
            let restored = self
                .rollback_tenant_teardown(current, &deleted_instances)
                .await;
            return Err(teardown_failure(
                restored,
                "EVPN SVI runtime model publish failed",
            ));
        }

        for inst in &deleted_instances {
            let outcome = self
                .imet_controller
                .lock()
                .await
                .withdraw_instance(inst.id, &self.rib_tx)
                .await;
            if !matches!(
                outcome,
                evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                    | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
            ) {
                let vni = inst.id;
                let restored = self
                    .rollback_tenant_teardown(current, &deleted_instances)
                    .await;
                return Err(teardown_failure(
                    restored && imet_withdraw_had_no_effect(&outcome),
                    &format!("EVPN IMET withdrawal failed for L2VNI {vni}: {outcome:?}"),
                ));
            }
        }

        // The drained-set snapshot may still carry a to-be-deleted ESI's
        // entry (the ADR-0084 GC at the end runs only after every publish
        // succeeded); it is inert here — the originator keys drain through
        // the published vni->esi map, which no longer maps it.
        if !originator.replace_runtime_model(
            candidate_instances.clone(),
            candidate_vni_to_esi,
            self.es_drain.snapshot(),
        ) {
            let restored = self
                .rollback_tenant_teardown(current, &deleted_instances)
                .await;
            return Err(teardown_failure(
                restored,
                "EVPN Type 2 originator runtime model publish failed",
            ));
        }
        if let Some(segment) = segment {
            if !segment.replace_instances(candidate_instances.clone()) {
                let restored = self
                    .rollback_tenant_teardown(current, &deleted_instances)
                    .await;
                return Err(teardown_failure(
                    restored,
                    "EVPN segment instance runtime model publish failed",
                ));
            }
            if !segment.replace_segments(candidate_segments) {
                let restored = self
                    .rollback_tenant_teardown(current, &deleted_instances)
                    .await;
                return Err(teardown_failure(
                    restored,
                    "EVPN segment runtime model publish failed",
                ));
            }
        }
        if let Some(l3) = l3_originator
            && !l3.replace_ip_vrfs(candidate_ip_vrfs)
        {
            let restored = self
                .rollback_tenant_teardown(current, &deleted_instances)
                .await;
            return Err(teardown_failure(
                restored,
                "EVPN Type 5 originator runtime model publish failed",
            ));
        }

        // ADR-0084 GC, only now that every fallible publish above
        // succeeded: a teardown can delete a drained ES; drop its drain
        // entry and push the GC'd set so a re-added ESI cannot pick up
        // a stale drain inside the segment actor. GC-after-success keeps
        // the coordinator and the actors agreeing (all still drained)
        // when a publish fails mid-converge — see `gc_drained_esis`.
        // The push is best-effort: a closed control here means daemon
        // teardown.
        if let Some(gc_drained) = self.gc_drained_esis(candidate.ethernet_segments())
            && let Some(segment) = segment
        {
            let _ = segment.replace_drained_esis(gc_drained);
        }

        Ok(())
    }

    /// Converge an `ip_vrf` relink — an L2VNI re-homed to a different IP-VRF (or
    /// its link added/removed). This mutates only the IP-VRF reference metadata,
    /// not any row, and only the dataplane reads the link (for RFC 9135 §9.2
    /// overlay-index recursion gateway resolution). RD is unchanged, so there is
    /// no IMET re-origination; the Type 2 originator / SVI / segment do not read
    /// the link, so there is nothing to republish to them. Dataplane-only.
    fn converge_ip_vrf_relink(
        &self,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let dataplane = self.require_l2vni_dataplane("ip_vrf relink")?;
        if !dataplane.replace_ip_vrfs(Arc::new(candidate.ip_vrfs().clone())) {
            // The control is open (checked above); a failed publish means the
            // actor exited in between and nothing was applied, so there is no
            // partial state to roll back.
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN dataplane IP-VRF reference republish failed during ip_vrf relink",
            ));
        }
        Ok(())
    }

    /// Rollback of a tenant teardown: republish every committed snapshot to
    /// its actor (all idempotent, level-triggered) and re-originate the Type 3
    /// IMET for each deleted L2VNI. Returns whether every actor and IMET route
    /// holds the committed model, so the caller can report known divergence.
    async fn rollback_tenant_teardown(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        deleted_instances: &[rustbgpd_evpn::EvpnInstance],
    ) -> bool {
        let current_instances = Arc::new(current.instances().clone());
        let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
        let current_segments = Arc::new(current.ethernet_segments().to_vec());
        let current_vni_to_esi = evpn_vni_to_esi_map(current.ethernet_segments());

        let mut restored = true;
        if let Some(dataplane) = self.dataplane.as_ref() {
            restored &= dataplane.restore_ip_vrfs(current_ip_vrfs.clone());
            restored &= dataplane.restore_evpn_instances(current_instances.clone());
        }
        if let Some(svi) = self.svi.as_ref() {
            restored &= svi.restore_evpn_instances(current_instances.clone());
        }
        if let Some(originator) = self.originator.as_ref() {
            restored &= originator.restore_runtime_model(
                current_instances.clone(),
                current_vni_to_esi,
                self.es_drain.snapshot(),
            );
        }
        if let Some(segment) = self.segment.as_ref() {
            restored &= segment.restore_instances(current_instances);
            restored &= segment.restore_segments(current_segments);
        }
        if let Some(l3) = self.l3_originator.as_ref() {
            restored &= l3.restore_ip_vrfs(current_ip_vrfs);
        }
        for inst in deleted_instances {
            restored &= self.restore_imet(inst.clone()).await;
        }
        restored
    }

    #[expect(
        clippy::too_many_lines,
        reason = "ordered IMET re-originate + watch-channel republish with a per-step rollback ladder reads clearest as one sequence"
    )]
    async fn converge_l2vni_redefine(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        redefined_vni: rustbgpd_evpn::EvpnInstanceId,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let Some(new_instance) = candidate.instances().get(redefined_vni).cloned() else {
            return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "candidate did not contain redefined L2VNI {redefined_vni}"
            )));
        };
        let Some(old_instance) = current.instances().get(redefined_vni).cloned() else {
            return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "committed model did not contain redefined L2VNI {redefined_vni}"
            )));
        };
        let candidate_instances = Arc::new(candidate.instances().clone());
        let candidate_vni_to_esi = evpn_vni_to_esi_map(candidate.ethernet_segments());

        let L2vniFamilyActors {
            dataplane,
            originator,
            svi,
            segment,
        } = self.l2vni_redefine_actors(&old_instance, &new_instance)?;

        // IMET (Type 3) is the only explicit, non-watch consumer. The
        // controller tracks one key per VNI, so a redefine must withdraw the
        // old-RD route before originating the new one — a bare re-originate
        // would no-op with `AlreadyOriginated` and keep the stale key. Hold the
        // controller lock across both so the re-origination is atomic against
        // concurrent IMET mutators (notably the shutdown-time `withdraw_all`),
        // which must not interleave between the withdraw and the originate.
        let originate_outcome = {
            let mut imet = self.imet_controller.lock().await;
            let withdraw_outcome = imet.withdraw_instance(redefined_vni, &self.rib_tx).await;
            if !matches!(
                withdraw_outcome,
                evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                    | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
            ) {
                // Nothing new is tracked yet. A rejected withdraw leaves the
                // committed route standing; an unacknowledged one may have
                // removed it, so only a rejection is a no-effect failure (the
                // guard drops as we return, releasing the lock).
                return Err(runtime_step_failure(
                    imet_withdraw_had_no_effect(&withdraw_outcome),
                    &format!(
                        "EVPN IMET withdrawal failed for redefined L2VNI {redefined_vni}: {withdraw_outcome:?}"
                    ),
                ));
            }
            imet.originate_instance(new_instance, &self.rib_tx).await
        };
        if !imet_originate_acknowledged(&originate_outcome) {
            // The old key was withdrawn above; a dropped reply left the new
            // key tracked. Withdraw whatever is tracked, then re-originate
            // the old instance. Escalate if that fails — the committed Type 3
            // is then withdrawn with no fallback.
            let restored = self
                .rollback_imet_redefine(redefined_vni, old_instance)
                .await;
            return Err(redefine_imet_failure(
                restored && imet_originate_had_no_effect(&originate_outcome),
                redefined_vni,
                &format!(
                    "EVPN IMET origination failed for redefined L2VNI {redefined_vni}: {originate_outcome:?}"
                ),
            ));
        }

        // The remaining consumers are watch-channel level-triggered: each
        // diffs the full candidate instance table against its last-seen table
        // and drains/re-originates the content-changed VNI itself. IP-VRF link
        // metadata is guaranteed unchanged (validated above), so there is no
        // dataplane IP-VRF republish on the redefine path.
        if !dataplane.replace_evpn_instances(candidate_instances.clone()) {
            let mut restored = Self::rollback_l2vni_dataplane(dataplane, current, false);
            restored &= self
                .rollback_imet_redefine(redefined_vni, old_instance)
                .await;
            return Err(redefine_imet_failure(
                restored,
                redefined_vni,
                "EVPN dataplane runtime model publish failed",
            ));
        }
        if !originator.replace_runtime_model(
            candidate_instances.clone(),
            candidate_vni_to_esi,
            self.es_drain.snapshot(),
        ) {
            let mut restored = Self::rollback_l2vni_dataplane(dataplane, current, false);
            restored &= self
                .rollback_imet_redefine(redefined_vni, old_instance)
                .await;
            return Err(redefine_imet_failure(
                restored,
                redefined_vni,
                "EVPN Type 2 originator runtime model publish failed",
            ));
        }
        if let Some(svi) = svi
            && !svi.replace_evpn_instances(candidate_instances.clone())
        {
            let mut restored = self.rollback_l2vni_runtime_models(
                dataplane,
                Some(originator),
                None,
                None,
                current,
                false,
            );
            restored &= self
                .rollback_imet_redefine(redefined_vni, old_instance)
                .await;
            return Err(redefine_imet_failure(
                restored,
                redefined_vni,
                "EVPN SVI runtime model publish failed",
            ));
        }
        if let Err(err) = Self::publish_segment_instances(segment, candidate_instances) {
            let mut restored = self.rollback_l2vni_runtime_models(
                dataplane,
                Some(originator),
                svi,
                segment,
                current,
                false,
            );
            restored &= self
                .rollback_imet_redefine(redefined_vni, old_instance)
                .await;
            return Err(redefine_imet_failure(
                restored,
                redefined_vni,
                err.message(),
            ));
        }

        Ok(())
    }

    fn converge_ip_vrf_add(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        added_name: &str,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
        if candidate.ip_vrfs().get(added_name).is_none() {
            return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "candidate is missing planned IP-VRF {added_name:?}"
            )));
        }

        let (dataplane, l3_originator) = self.require_ip_vrf_actors("add")?;

        if !dataplane.replace_ip_vrfs(candidate_ip_vrfs.clone()) {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN dataplane IP-VRF runtime model publish failed",
            ));
        }
        if !l3_originator.replace_ip_vrfs(candidate_ip_vrfs) {
            let restored = dataplane.restore_ip_vrfs(Arc::new(current.ip_vrfs().clone()));
            return Err(runtime_step_failure(
                restored,
                "EVPN Type 5 originator runtime model publish failed",
            ));
        }
        Ok(())
    }

    fn converge_ip_vrf_delete(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        _deleted_name: String,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());

        let (dataplane, l3_originator) = self.require_ip_vrf_actors("delete")?;

        if !dataplane.replace_ip_vrfs(candidate_ip_vrfs.clone()) {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN dataplane IP-VRF runtime model publish failed",
            ));
        }
        if !l3_originator.replace_ip_vrfs(candidate_ip_vrfs) {
            let restored = dataplane.restore_ip_vrfs(Arc::new(current.ip_vrfs().clone()));
            return Err(runtime_step_failure(
                restored,
                "EVPN Type 5 originator runtime model publish failed",
            ));
        }
        Ok(())
    }

    fn converge_ip_vrf_redefine(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        redefined_name: &str,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
        if candidate.ip_vrfs().get(redefined_name).is_none() {
            return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                "candidate is missing planned redefined IP-VRF {redefined_name:?}"
            )));
        }

        let (dataplane, l3_originator) = self.require_ip_vrf_actors("redefine")?;

        if !dataplane.replace_ip_vrfs(candidate_ip_vrfs.clone()) {
            return Err(DaemonEvpnRuntimeConvergeError::failed(
                "EVPN dataplane IP-VRF runtime model publish failed",
            ));
        }
        if !l3_originator.replace_ip_vrfs(candidate_ip_vrfs) {
            let restored = dataplane.restore_ip_vrfs(Arc::new(current.ip_vrfs().clone()));
            return Err(runtime_step_failure(
                restored,
                "EVPN Type 5 originator runtime model publish failed",
            ));
        }
        Ok(())
    }

    fn converge_ethernet_segment_add(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        _added_esi: rustbgpd_wire::EthernetSegmentIdentifier,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        self.publish_ethernet_segment_runtime_snapshot(current, candidate, "add")
    }

    fn converge_ethernet_segment_delete(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        _deleted_esi: rustbgpd_wire::EthernetSegmentIdentifier,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        self.publish_ethernet_segment_runtime_snapshot(current, candidate, "delete")
    }

    fn converge_ethernet_segment_redefine(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        _redefined_esi: rustbgpd_wire::EthernetSegmentIdentifier,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        self.publish_ethernet_segment_runtime_snapshot(current, candidate, "redefine")
    }

    fn publish_ethernet_segment_runtime_snapshot(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        operation: &str,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        let (segment, originator) = self.require_ethernet_segment_actors(operation)?;
        // ES add/delete/redefine leaves the instance table unchanged
        // (`plan.evpn_instances.has_changes() == false`), so clone it once
        // and share the Arc across the segment + originator publishes.
        let candidate_instances = Arc::new(candidate.instances().clone());
        Self::publish_segment_instances(Some(segment), candidate_instances.clone())?;

        // ES add/delete/redefine changes member VNI -> ESI bindings, which the
        // Type 2 originator stamps onto local MAC / MAC+IP routes.
        // Republish the originator's runtime model (unchanged instances,
        // new vni->esi map) so it drains stale local routes and
        // re-originates them under the candidate ESI map.
        // RR / no-local-MAC deployments have no originator and are left
        // untouched (the segment publish below still runs).
        // The drained-set snapshot may still carry a to-be-deleted ESI's
        // entry (the ADR-0084 GC below runs only after every publish
        // succeeded); it is inert here — the originator keys drain
        // through the published vni->esi map, which no longer maps it.
        let republished_originator = if let Some(originator) = originator {
            if !originator.replace_runtime_model(
                candidate_instances.clone(),
                evpn_vni_to_esi_map(candidate.ethernet_segments()),
                self.es_drain.snapshot(),
            ) {
                let restored = segment.restore_instances(Arc::new(current.instances().clone()));
                return Err(runtime_step_failure(
                    restored,
                    "EVPN Type 2 originator runtime model publish failed",
                ));
            }
            true
        } else {
            false
        };

        // Publish the complete candidate ES set: the segment actor's
        // change-detection and ESI-label-allocator release logic operate
        // on the full desired snapshot, mirroring the L2VNI/IP-VRF paths.
        let candidate_segments = Arc::new(candidate.ethernet_segments().to_vec());
        if !segment.replace_segments(candidate_segments) {
            let current_instances = Arc::new(current.instances().clone());
            let mut restored = segment.restore_instances(current_instances.clone());
            if republished_originator && let Some(originator) = originator {
                // Roll the originator back to the committed vni->esi map.
                restored &= originator.restore_runtime_model(
                    current_instances,
                    evpn_vni_to_esi_map(current.ethernet_segments()),
                    self.es_drain.snapshot(),
                );
            }
            return Err(runtime_step_failure(
                restored,
                "EVPN segment runtime model publish failed",
            ));
        }
        // ADR-0084 GC, only now that every fallible publish above
        // succeeded: an ES delete drops its drain entry (a redefine keeps
        // the ESI, so its drain survives), and the GC'd set is pushed so
        // a re-added ESI cannot pick up a stale drain inside the segment
        // actor. GC-after-success keeps the coordinator and the actors
        // agreeing (all still drained) when a publish fails mid-converge
        // — see `gc_drained_esis`. The push is best-effort: a closed
        // control here means daemon teardown.
        if let Some(gc_drained) = self.gc_drained_esis(candidate.ethernet_segments()) {
            let _ = segment.replace_drained_esis(gc_drained);
        }
        Ok(())
    }

    /// Withdraw a Type 3 IMET this converge originated. Returns whether
    /// the route is provably gone.
    #[must_use]
    async fn rollback_imet(&self, vni: rustbgpd_evpn::EvpnInstanceId) -> bool {
        matches!(
            self.imet_controller
                .lock()
                .await
                .withdraw_instance(vni, &self.rib_tx)
                .await,
            evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
        )
    }

    /// Re-originate a committed instance's Type 3 IMET after a failed
    /// convergence step withdrew it. Returns `true` only for an acknowledged
    /// origination, so the caller escalates to known divergence when the
    /// committed route is not provably back.
    async fn restore_imet(&self, instance: rustbgpd_evpn::EvpnInstance) -> bool {
        let outcome = self
            .imet_controller
            .lock()
            .await
            .originate_instance(instance, &self.rib_tx)
            .await;
        imet_originate_acknowledged(&outcome)
    }

    /// Roll a redefine's IMET (Type 3) state back to the committed instance
    /// *after the new route has already been originated*. The controller
    /// tracks one key per VNI, so [`Self::restore_imet`] (a bare re-originate)
    /// is insufficient here — it would no-op with `AlreadyOriginated` against
    /// the new key. Withdraw the currently-tracked (new) route first, then
    /// re-originate the old one. Returns `false` if the committed route could
    /// not be restored, so the caller can surface a stronger failure (live
    /// Type 3 state may then require repair/restart).
    #[must_use]
    async fn rollback_imet_redefine(
        &self,
        vni: rustbgpd_evpn::EvpnInstanceId,
        old_instance: rustbgpd_evpn::EvpnInstance,
    ) -> bool {
        let mut imet = self.imet_controller.lock().await;
        // The withdraw outcome is load-bearing: if it fails (Rejected /
        // RibUnavailable / ReplyDropped) the controller keeps tracking the
        // *new* key, so the re-originate below would no-op with
        // `AlreadyOriginated` and leave the wrong route installed. Only
        // proceed once the new key is provably cleared.
        if !matches!(
            imet.withdraw_instance(vni, &self.rib_tx).await,
            evpn_imet::ImetWithdrawOutcome::Withdrawn { .. }
                | evpn_imet::ImetWithdrawOutcome::NotOriginated { .. }
        ) {
            return false;
        }
        // With the new key cleared, only an acknowledged `Originated` proves
        // the committed route is back: a dropped reply is unknown, and
        // `AlreadyOriginated` here would mean the key was never cleared.
        matches!(
            imet.originate_instance(old_instance, &self.rib_tx).await,
            evpn_imet::ImetOriginateOutcome::Originated { .. }
        )
    }
}

/// Build the failure returned from a redefine convergence step that ran after
/// the old IMET route was withdrawn. When the rollback restored the committed
/// model the original step message stands; otherwise the converge reports
/// known divergence because live Type 3 state may need operator repair.
fn redefine_imet_failure(
    restored: bool,
    vni: rustbgpd_evpn::EvpnInstanceId,
    step_message: &str,
) -> DaemonEvpnRuntimeConvergeError {
    DaemonEvpnRuntimeConvergeError::step_failure(
        restored,
        step_message,
        &format!(
            "EVPN L2VNI {vni} redefine was not restored to the committed model — \
             live Type 3 state may require repair/restart"
        ),
    )
}

/// Build the failure returned from an additive build-up step: known
/// divergence when the rollback could not restore committed snapshots or
/// withdraw newly originated Type 3 routes.
fn additive_build_failure(restored: bool, step_message: &str) -> DaemonEvpnRuntimeConvergeError {
    DaemonEvpnRuntimeConvergeError::step_failure(
        restored,
        step_message,
        "EVPN additive build-up was not restored to the committed model — \
         live runtime state may require repair/restart",
    )
}

fn l2vni_swap_failure(restored: bool, step_message: &str) -> DaemonEvpnRuntimeConvergeError {
    DaemonEvpnRuntimeConvergeError::step_failure(
        restored,
        step_message,
        "EVPN L2VNI swap was not restored to the committed model — \
         live runtime state may require repair/restart",
    )
}

/// Build the failure returned from a tenant-teardown step: known divergence
/// when the rollback could not restore the committed snapshots and Type 3
/// routes.
fn teardown_failure(restored: bool, step_message: &str) -> DaemonEvpnRuntimeConvergeError {
    DaemonEvpnRuntimeConvergeError::step_failure(
        restored,
        step_message,
        "EVPN tenant teardown was not restored to the committed model — \
         live runtime state may require repair/restart",
    )
}

/// Build the failure returned from a single-row converge step (L2VNI add or
/// delete, IP-VRF, Ethernet Segment): known divergence when the rollback
/// could not restore the committed model.
fn runtime_step_failure(restored: bool, step_message: &str) -> DaemonEvpnRuntimeConvergeError {
    DaemonEvpnRuntimeConvergeError::step_failure(
        restored,
        step_message,
        "EVPN runtime state was not restored to the committed model — \
         live runtime state may require repair/restart",
    )
}

/// Only an acknowledged originate counts as success or restoration.
/// `ReplyDropped` and `RibUnavailable` carry no acknowledgement: the route may
/// or may not be installed.
fn imet_originate_acknowledged(outcome: &evpn_imet::ImetOriginateOutcome) -> bool {
    matches!(
        outcome,
        evpn_imet::ImetOriginateOutcome::Originated { .. }
            | evpn_imet::ImetOriginateOutcome::AlreadyOriginated { .. }
    )
}

/// The failed IMET step itself had no effect only when the RIB rejected it;
/// after an unacknowledged inject (`RibUnavailable` or `ReplyDropped`) the
/// route may or may not be installed.
fn imet_originate_had_no_effect(outcome: &evpn_imet::ImetOriginateOutcome) -> bool {
    matches!(outcome, evpn_imet::ImetOriginateOutcome::Rejected { .. })
}

fn imet_withdraw_had_no_effect(outcome: &evpn_imet::ImetWithdrawOutcome) -> bool {
    matches!(outcome, evpn_imet::ImetWithdrawOutcome::Rejected { .. })
}

impl DaemonEvpnRuntimeConverger for EvpnRuntimeActorConverger {
    fn converge<'a>(
        &'a self,
        current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async move {
            match route_supported_plan_shape(current, candidate, plan)? {
                SupportedPlanRoute::TenantTeardown(deleted) => {
                    self.converge_tenant_teardown(current, candidate, deleted)
                        .await
                }
                SupportedPlanRoute::IpVrfRelink => self.converge_ip_vrf_relink(candidate),
                SupportedPlanRoute::AdditiveBuildUp(added) => {
                    self.converge_additive_build_up(current, candidate, plan, added)
                        .await
                }
                SupportedPlanRoute::L2vniMixed(changes) => {
                    self.converge_l2vni_swap(current, candidate, changes).await
                }
                SupportedPlanRoute::SingleL2vniDelete(deleted) => {
                    self.converge_l2vni_delete(current, candidate, *deleted)
                        .await
                }
                SupportedPlanRoute::SingleL2vniRedefine(vni) => {
                    self.converge_l2vni_redefine(current, candidate, vni).await
                }
                SupportedPlanRoute::SingleL2vniAdd(vni) => {
                    self.converge_l2vni_add(current, candidate, vni).await
                }
                SupportedPlanRoute::SingleIpVrfDelete(name) => {
                    self.converge_ip_vrf_delete(current, candidate, name)
                }
                SupportedPlanRoute::SingleIpVrfRedefine(name) => {
                    self.converge_ip_vrf_redefine(current, candidate, &name)
                }
                SupportedPlanRoute::SingleIpVrfAdd(name) => {
                    self.converge_ip_vrf_add(current, candidate, &name)
                }
                SupportedPlanRoute::SingleEthernetSegmentDelete(esi) => {
                    self.converge_ethernet_segment_delete(current, candidate, esi)
                }
                SupportedPlanRoute::SingleEthernetSegmentRedefine(esi) => {
                    self.converge_ethernet_segment_redefine(current, candidate, esi)
                }
                SupportedPlanRoute::SingleEthernetSegmentAdd(esi) => {
                    self.converge_ethernet_segment_add(current, candidate, esi)
                }
            }?;
            // The commit point for a segment actor that is not running
            // yet: start it only once the converge that published the
            // first Ethernet Segment succeeded. A refused or rolled-back
            // converge leaves it unstarted.
            //
            // A refusal here means shutdown closed the slot after this
            // converge published. Those publishes stay in place: the
            // shutdown that closed the slot drains the same actors next,
            // so a republish of the committed model would race that drain
            // and could not be confirmed. The error says so instead of
            // reporting a no-effect refusal.
            if let Some(segment) = &self.segment
                && !segment.start_if_configured()
            {
                return Err(DaemonEvpnRuntimeConvergeError::InterruptedByShutdown(
                    rustbgpd_evpn::EvpnRuntimeConvergeError::new(
                        "EVPN segment actor closed for shutdown during the converge; \
                         its published runtime state was not restored and is left to the \
                         shutdown teardown",
                    ),
                ));
            }
            Ok(())
        })
    }

    fn segment_closed_for_shutdown(&self) -> bool {
        self.segment
            .as_ref()
            .is_some_and(evpn_segment::EvpnSegmentRuntimeControl::is_closed_for_shutdown)
    }

    fn seed_link_drain(
        &self,
        esis: &BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>,
    ) -> Option<Arc<crate::evpn_es_drain::EsDrainReasonMap>> {
        let mut prior = None;
        for esi in esis {
            if let Some(transition) =
                self.es_drain
                    .set_reason(*esi, crate::evpn_es_drain::EsDrainReason::Link, true)
            {
                prior.get_or_insert(transition.prior_reasons);
            }
        }
        // A closed control means teardown; the shutdown guard refuses it.
        if prior.is_some()
            && let Some(segment) = &self.segment
        {
            let _ = segment.replace_drained_esis(self.es_drain.snapshot());
        }
        prior
    }

    fn restore_link_drain(&self, prior: Arc<crate::evpn_es_drain::EsDrainReasonMap>) {
        self.es_drain.restore(prior);
        if let Some(segment) = &self.segment {
            let _ = segment.replace_drained_esis(self.es_drain.snapshot());
        }
    }

    fn retain_drained_esis(&self, segments: &[rustbgpd_evpn::EthernetSegment]) {
        // Best-effort push, as after a converge GC: a closed control is
        // daemon teardown.
        if let Some(gc_drained) = self.gc_drained_esis(segments)
            && let Some(segment) = &self.segment
        {
            let _ = segment.replace_drained_esis(gc_drained);
        }
    }

    fn validate_availability(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &rustbgpd_evpn::EvpnRuntimePlan,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        // Route exactly as `converge` would (via the shared classifier),
        // then acquire — and drop — the same actor set the routed
        // `converge_*` method acquires through the same `require_*`
        // helpers. No publish, no IMET mutation: availability only.
        match route_supported_plan_shape(current, candidate, plan)? {
            SupportedPlanRoute::TenantTeardown(deleted) => {
                let ip_vrf_changed = current.ip_vrfs() != candidate.ip_vrfs();
                self.tenant_teardown_actors(&deleted, ip_vrf_changed)
                    .map(drop)
            }
            SupportedPlanRoute::IpVrfRelink => {
                self.require_l2vni_dataplane("ip_vrf relink").map(drop)
            }
            SupportedPlanRoute::AdditiveBuildUp(added) => self
                .require_additive_build_up_actors(current, candidate, plan, &added)
                .map(drop),
            SupportedPlanRoute::L2vniMixed(changes) => self.l2vni_swap_actors(&changes).map(drop),
            SupportedPlanRoute::SingleL2vniDelete(deleted) => {
                self.l2vni_delete_actors(&deleted).map(drop)
            }
            SupportedPlanRoute::SingleL2vniRedefine(vni) => {
                let Some(new_instance) = candidate.instances().get(vni) else {
                    return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                        "candidate did not contain redefined L2VNI {vni}"
                    )));
                };
                let Some(old_instance) = current.instances().get(vni) else {
                    return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                        "committed model did not contain redefined L2VNI {vni}"
                    )));
                };
                self.l2vni_redefine_actors(old_instance, new_instance)
                    .map(drop)
            }
            SupportedPlanRoute::SingleL2vniAdd(vni) => {
                let Some(added) = candidate.instances().get(vni) else {
                    return Err(DaemonEvpnRuntimeConvergeError::unsupported(format!(
                        "candidate did not contain added L2VNI {vni}"
                    )));
                };
                self.l2vni_add_actors(added).map(drop)
            }
            SupportedPlanRoute::SingleIpVrfDelete(_) => {
                self.require_ip_vrf_actors("delete").map(drop)
            }
            SupportedPlanRoute::SingleIpVrfRedefine(_) => {
                self.require_ip_vrf_actors("redefine").map(drop)
            }
            SupportedPlanRoute::SingleIpVrfAdd(_) => self.require_ip_vrf_actors("add").map(drop),
            SupportedPlanRoute::SingleEthernetSegmentDelete(_) => {
                self.require_ethernet_segment_actors("delete").map(drop)
            }
            SupportedPlanRoute::SingleEthernetSegmentRedefine(_) => {
                self.require_ethernet_segment_actors("redefine").map(drop)
            }
            SupportedPlanRoute::SingleEthernetSegmentAdd(_) => {
                self.require_ethernet_segment_actors("add").map(drop)
            }
        }
    }
}

fn evpn_runtime_candidate_from_config(
    candidate: &Config,
    auto_lacp_esis: &AutoLacpEsis,
) -> Result<rustbgpd_evpn::EvpnRuntimeCandidate, GrpcEvpnRuntimeApplyError> {
    let instances = candidate
        .resolve_evpn_instances()
        .map_err(|err| GrpcEvpnRuntimeApplyError::InvalidArgument(err.to_string()))?;
    let ip_vrfs = candidate
        .resolve_evpn_ip_vrfs()
        .map_err(|err| GrpcEvpnRuntimeApplyError::InvalidArgument(err.to_string()))?;
    let ethernet_segments = candidate
        .resolve_ethernet_segments_with(auto_lacp_esis)
        .map_err(|err| GrpcEvpnRuntimeApplyError::InvalidArgument(err.to_string()))?;
    Ok(rustbgpd_evpn::EvpnRuntimeCandidate::new(
        instances,
        ip_vrfs,
        ethernet_segments,
    ))
}

#[expect(
    clippy::too_many_lines,
    reason = "the plan/validate-only/converge/decompose/commit sequence reads clearest as one flow"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the apply threads the coordinator, converger, link-drain seed and forwarding state without a new context struct"
)]
async fn apply_evpn_runtime_candidate_locked<M>(
    candidate: rustbgpd_evpn::EvpnRuntimeCandidate,
    validate_only: bool,
    coordinator: &Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>,
    converger: &dyn DaemonEvpnRuntimeConverger,
    link_drain_added: &BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>,
    metrics: &BgpMetrics,
    begin_mutation: M,
    forwarding_state: Option<&Arc<crate::forwarding_state::ForwardingState>>,
) -> Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError>
where
    M: FnOnce(),
{
    let (current, plan, snapshot) = {
        let coordinator = coordinator.lock().map_err(|_| {
            GrpcEvpnRuntimeApplyError::Internal(
                "EVPN runtime coordinator lock poisoned".to_string(),
            )
        })?;
        // Planning is pure: it previews the next generation without
        // mutating the committed model or the coordinator's
        // lifecycle/mutation state.
        let current = coordinator.model().clone();
        let plan = coordinator.plan_candidate(&candidate);
        let snapshot = coordinator.snapshot();
        (current, plan, snapshot)
    };

    if validate_only {
        // LAN-214 #9: a dry-run must reject exactly what a real apply would
        // reject. Re-run the same shape acceptance the commit path uses —
        // supported primitive shape, or a #268 decomposition into supported
        // steps — WITHOUT committing or touching any actor. (`converge` is
        // skipped on purpose: it has actor side effects; its shape routing
        // mirrors `validate_supported_plan_shape` and its actor
        // preconditions are re-run side-effect-free through
        // `validate_availability` — LAN-897.)
        let message = if plan.is_noop() {
            "candidate EVPN runtime model validated (no-op: matches the committed generation); \
             generation not advanced"
                .to_string()
        } else {
            match validate_supported_plan_shape(&current, &candidate, &plan) {
                Ok(()) => {
                    if let Err(availability_error) =
                        converger.validate_availability(&current, &candidate, &plan)
                    {
                        return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                            "EVPN runtime candidate rejected: {}; generation {} remains committed",
                            availability_error.message(),
                            snapshot.generation.as_u64()
                        )));
                    }
                    "candidate EVPN runtime model validated as a supported primitive shape; \
                     generation not advanced"
                        .to_string()
                }
                Err(shape_error) => {
                    match crate::evpn_plan_decomposer::decompose_evpn_runtime_candidate(
                        &current, &candidate, &plan,
                    ) {
                        Ok(steps) => {
                            // A real apply converges each decomposed step
                            // through the same actor preconditions; simulate
                            // the sequence (as the decomposer does for shape)
                            // and check availability per step.
                            let total = steps.len();
                            let mut model = current.clone();
                            for (index, step) in steps.iter_steps().enumerate() {
                                let step = step.map_err(|err| {
                                    let reason = match err {
                                        crate::evpn_plan_decomposer::EvpnDecomposeError::AlreadyPrimitive => {
                                            shape_error.message().to_string()
                                        }
                                        crate::evpn_plan_decomposer::EvpnDecomposeError::Unsupported(reason) => {
                                            reason
                                        }
                                    };
                                    GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                                        "EVPN runtime candidate rejected: {reason}; generation {} remains committed",
                                        snapshot.generation.as_u64()
                                    ))
                                })?;
                                let step_plan = model.plan_candidate(&step.candidate);
                                if !step_plan.is_noop()
                                    && let Err(availability_error) = converger
                                        .validate_availability(&model, &step.candidate, &step_plan)
                                {
                                    return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(
                                        format!(
                                            "EVPN runtime candidate rejected: decomposed step \
                                             {}/{total} ({}) would fail: {}; generation {} \
                                             remains committed",
                                            index + 1,
                                            step.description,
                                            availability_error.message(),
                                            snapshot.generation.as_u64()
                                        ),
                                    ));
                                }
                                model = rustbgpd_evpn::EvpnRuntimeModel::startup(
                                    step.candidate.instances().clone(),
                                    step.candidate.ip_vrfs().clone(),
                                    step.candidate.ethernet_segments().to_vec(),
                                );
                            }
                            format!(
                                "candidate EVPN runtime model validated; a real apply would \
                                 decompose it into {} supported steps ({}); generation not \
                                 advanced",
                                steps.len(),
                                steps.descriptions().collect::<Vec<_>>().join("; ")
                            )
                        }
                        // Primitive but unsupported: surface the same shape
                        // rejection the commit path would return.
                        Err(crate::evpn_plan_decomposer::EvpnDecomposeError::AlreadyPrimitive) => {
                            return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                                "EVPN runtime candidate rejected: {}; generation {} remains committed",
                                shape_error.message(),
                                snapshot.generation.as_u64()
                            )));
                        }
                        Err(crate::evpn_plan_decomposer::EvpnDecomposeError::Unsupported(
                            reason,
                        )) => {
                            return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                                "EVPN runtime candidate rejected: {reason}; generation {} remains committed",
                                snapshot.generation.as_u64()
                            )));
                        }
                    }
                }
            }
        };
        return Ok(proto::ApplyEvpnRuntimeResponse {
            outcome: proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyValidated as i32,
            runtime: Some(runtime_snapshot_to_proto(&snapshot)),
            plan: Some(runtime_plan_to_proto(&plan)),
            message,
        });
    }

    if plan.is_noop() {
        return Ok(proto::ApplyEvpnRuntimeResponse {
            outcome: runtime_apply_outcome_to_proto(rustbgpd_evpn::EvpnRuntimeApplyOutcome::Noop),
            runtime: Some(runtime_snapshot_to_proto(&snapshot)),
            plan: Some(runtime_plan_to_proto(&plan)),
            message:
                "candidate EVPN runtime model matches the committed generation; no changes applied"
                    .to_string(),
        });
    }

    // Reject unsupported shapes and unavailable actor routes while this is
    // still a pure plan. Once the phase callback fires, the next awaited work
    // is a mutation-capable converge (direct or decomposed).
    match validate_supported_plan_shape(&current, &candidate, &plan) {
        Ok(()) => {
            if let Err(error) = converger.validate_availability(&current, &candidate, &plan) {
                return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                    "EVPN runtime mutation failed: {}; generation {} remains committed",
                    error.message(),
                    snapshot.generation.as_u64()
                )));
            }
        }
        Err(shape_error) => {
            match crate::evpn_plan_decomposer::decompose_evpn_runtime_candidate(
                &current, &candidate, &plan,
            ) {
                Ok(steps) => {
                    let total = steps.len();
                    let mut model = current.clone();
                    for (index, step) in steps.iter_steps().enumerate() {
                        let step = step.map_err(|err| {
                            let reason = match err {
                                crate::evpn_plan_decomposer::EvpnDecomposeError::AlreadyPrimitive => {
                                    shape_error.message().to_string()
                                }
                                crate::evpn_plan_decomposer::EvpnDecomposeError::Unsupported(reason) => {
                                    reason
                                }
                            };
                            GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                                "EVPN runtime mutation failed: {reason}; generation {} remains committed",
                                snapshot.generation.as_u64()
                            ))
                        })?;
                        let step_plan = model.plan_candidate(&step.candidate);
                        if !step_plan.is_noop()
                            && let Err(error) =
                                converger.validate_availability(&model, &step.candidate, &step_plan)
                        {
                            return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                                "EVPN runtime mutation failed: decomposed step {}/{total} ({}) \
                                 would fail: {}; generation {} remains committed",
                                index + 1,
                                step.description,
                                error.message(),
                                snapshot.generation.as_u64()
                            )));
                        }
                        model = rustbgpd_evpn::EvpnRuntimeModel::startup(
                            step.candidate.instances().clone(),
                            step.candidate.ip_vrfs().clone(),
                            step.candidate.ethernet_segments().to_vec(),
                        );
                    }
                    begin_mutation();
                    return apply_decomposed_evpn_runtime_steps(
                        steps,
                        &plan,
                        coordinator,
                        converger,
                        link_drain_added,
                        metrics,
                        forwarding_state,
                    )
                    .await;
                }
                Err(crate::evpn_plan_decomposer::EvpnDecomposeError::AlreadyPrimitive) => {
                    return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                        "EVPN runtime mutation failed: {}; generation {} remains committed",
                        shape_error.message(),
                        snapshot.generation.as_u64()
                    )));
                }
                Err(crate::evpn_plan_decomposer::EvpnDecomposeError::Unsupported(reason)) => {
                    return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                        "EVPN runtime mutation failed: {reason}; generation {} remains committed",
                        snapshot.generation.as_u64()
                    )));
                }
            }
        }
    }

    begin_mutation();
    let installs = !candidate.instances().is_empty() || !candidate.ip_vrfs().is_empty();
    let mut forwarding_attempt = forwarding_state.map(|state| state.begin_evpn_attempt(installs));
    if let Some(state) = forwarding_state {
        state.record_removal([false, false, !installs, false]).await;
    }
    if let Err(error) = converger.converge(&current, &candidate, &plan).await {
        // #268: a candidate the dispatch rejects as an unsupported *mixed*
        // composition may still converge as an ordered sequence of
        // already-supported primitive steps, each committing its own
        // generation. Only `Unsupported` triggers the attempt; a compensated
        // failure must return its error without retrying transient effects.
        if matches!(error, DaemonEvpnRuntimeConvergeError::Unsupported(_)) {
            if let Some(attempt) = forwarding_attempt.take() {
                attempt.reject_no_effect();
            }
            match crate::evpn_plan_decomposer::decompose_evpn_runtime_candidate(
                &current, &candidate, &plan,
            ) {
                Ok(steps) => {
                    return apply_decomposed_evpn_runtime_steps(
                        steps,
                        &plan,
                        coordinator,
                        converger,
                        link_drain_added,
                        metrics,
                        forwarding_state,
                    )
                    .await;
                }
                // The plan is already primitive (e.g. a supported shape that
                // failed on a missing actor): today's error stands verbatim.
                Err(crate::evpn_plan_decomposer::EvpnDecomposeError::AlreadyPrimitive) => {}
                // Fail the whole candidate closed, naming the offending
                // step, before any step commits.
                Err(crate::evpn_plan_decomposer::EvpnDecomposeError::Unsupported(message)) => {
                    return Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                        "EVPN runtime mutation failed: {message}; generation {} remains committed",
                        snapshot.generation.as_u64()
                    )));
                }
            }
        }
        if let Some(source) = error.side_effect_source() {
            // Unrestored or unacknowledged effects require recovery.
            tracing::error!(
                error = %error.message(),
                generation = snapshot.generation.as_u64(),
                "decomposition skipped: prior converge failed; pinning the coordinator \
                 and leaving generation committed"
            );
            let mut coordinator = coordinator.lock().map_err(|_| {
                GrpcEvpnRuntimeApplyError::Internal(
                    "EVPN runtime coordinator lock poisoned".to_string(),
                )
            })?;
            let _ = coordinator.apply_candidate(candidate, Err(source));
        } else if let Some(attempt) = forwarding_attempt.take() {
            attempt.reject_no_effect();
        }
        return Err(error.apply_error(format!(
            "EVPN runtime mutation failed: {}; generation {} remains committed",
            error.message(),
            snapshot.generation.as_u64()
        )));
    }

    if let Some(state) = forwarding_state {
        state.record_removal([false, false, !installs, false]).await;
    }
    let mut coordinator = coordinator.lock().map_err(|_| {
        GrpcEvpnRuntimeApplyError::Internal("EVPN runtime coordinator lock poisoned".to_string())
    })?;
    let report = coordinator
        .apply_candidate(candidate, Ok(()))
        .map_err(|err| GrpcEvpnRuntimeApplyError::FailedPrecondition(err.to_string()))?;
    if let Some(state) = forwarding_state {
        state.publish_evpn(
            !coordinator.model().instances().is_empty()
                || !coordinator.model().ip_vrfs().is_empty(),
        );
    }
    if let Some(attempt) = forwarding_attempt {
        attempt.finish();
    }
    let snapshot = coordinator.snapshot();
    Ok(proto::ApplyEvpnRuntimeResponse {
        outcome: runtime_apply_outcome_to_proto(report.outcome),
        runtime: Some(runtime_snapshot_to_proto(&snapshot)),
        plan: Some(runtime_plan_to_proto(&report.plan)),
        message: format!(
            "candidate EVPN runtime model committed as generation {}",
            report.committed_generation.as_u64()
        ),
    })
}

/// Apply the #268-decomposed primitive steps of a mixed candidate in
/// order, each through the unchanged converge path and each committing
/// its own runtime generation (operators see N generations for one
/// SIGHUP / apply). A mid-sequence failure is **fail-stop**: earlier
/// generations stay committed (no cross-step rollback), an unrestored
/// converge pins the coordinator exactly like the single-shot path, and
/// the error + `ERROR` log name the completed generations, the failed
/// step, and the re-SIGHUP recovery. The caller holds the apply lock.
#[expect(
    clippy::too_many_lines,
    reason = "sequential converge, commit publication, and partial-failure reporting share the step executor"
)]
async fn apply_decomposed_evpn_runtime_steps(
    steps: crate::evpn_plan_decomposer::DecomposedPlan,
    overall_plan: &rustbgpd_evpn::EvpnRuntimePlan,
    coordinator: &Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>,
    converger: &dyn DaemonEvpnRuntimeConverger,
    link_drain_added: &BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>,
    metrics: &BgpMetrics,
    forwarding_state: Option<&Arc<crate::forwarding_state::ForwardingState>>,
) -> Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError> {
    let lock_coordinator = || {
        coordinator.lock().map_err(|_| {
            GrpcEvpnRuntimeApplyError::Internal(
                "EVPN runtime coordinator lock poisoned".to_string(),
            )
        })
    };
    let total = steps.len();
    tracing::info!(
        total_steps = total,
        "mixed EVPN runtime candidate decomposed into {total} primitive steps; \
         each step commits its own runtime generation ({total} generations for one apply/SIGHUP)"
    );
    let mut committed_generations: Vec<u64> = Vec::new();
    for (index, step) in steps.into_steps().enumerate() {
        let step_number = index + 1;
        let step = step.map_err(|err| {
            let reason = match err {
                crate::evpn_plan_decomposer::EvpnDecomposeError::AlreadyPrimitive => {
                    "step is already primitive".to_string()
                }
                crate::evpn_plan_decomposer::EvpnDecomposeError::Unsupported(reason) => reason,
            };
            GrpcEvpnRuntimeApplyError::FailedPrecondition(format!(
                "EVPN runtime mutation failed at decomposed step {step_number}/{total}: {reason}"
            ))
        })?;
        let (step_current, step_plan) = {
            let coordinator = lock_coordinator()?;
            (
                coordinator.model().clone(),
                coordinator.plan_candidate(&step.candidate),
            )
        };
        if step_plan.is_noop() {
            continue;
        }
        // ADR-0085: an earlier step's drain GC drops marks for segments its
        // intermediate model does not contain, including one a later step
        // adds. Re-seed the apply's added set before every step; the seed is
        // an idempotent no-op for a mark that is still present, and the
        // apply-level restore still returns to the state before the first
        // mark when a failure leaves the committed model in place.
        if !link_drain_added.is_empty() {
            let _ = converger.seed_link_drain(link_drain_added);
        }
        let installs =
            !step.candidate.instances().is_empty() || !step.candidate.ip_vrfs().is_empty();
        let mut forwarding_attempt =
            forwarding_state.map(|state| state.begin_evpn_attempt(installs));
        if let Some(state) = forwarding_state {
            state.record_removal([false, false, !installs, false]).await;
        }
        if let Err(error) = converger
            .converge(&step_current, &step.candidate, &step_plan)
            .await
        {
            if let Some(source) = error.side_effect_source() {
                let mut coordinator = lock_coordinator()?;
                let _ = coordinator.apply_candidate(step.candidate.clone(), Err(source));
                // Fail-stop pinned the coordinator (mutation_state=Failed);
                // the ERROR log below carries the human detail.
                metrics.add_evpn_runtime_decomposed_fail_stops(1);
            } else if let Some(attempt) = forwarding_attempt.take() {
                attempt.reject_no_effect();
            }
            let committed_summary = if committed_generations.is_empty() {
                "no earlier step committed".to_string()
            } else {
                format!(
                    "earlier steps committed generations {committed_generations:?}, which remain \
                     committed (fail-stop: no cross-step rollback)"
                )
            };
            // Neither a shutdown-interrupted nor a divergent step says
            // anything about the candidate, so neither implies a config fix.
            let recovery = match error {
                DaemonEvpnRuntimeConvergeError::InterruptedByShutdown(_) => {
                    "the daemon is shutting down, so no further apply is accepted; the \
                     published state was not restored and the candidate config needs no fix"
                }
                DaemonEvpnRuntimeConvergeError::KnownDivergence(_) => {
                    "live EVPN state diverges from the committed model; repair it or restart \
                     the daemon before re-applying"
                }
                DaemonEvpnRuntimeConvergeError::Unsupported(_)
                | DaemonEvpnRuntimeConvergeError::Failed(_) => {
                    "fix the config and re-SIGHUP / re-apply; the next attempt replans from the \
                     committed model and converges only the remainder"
                }
            };
            tracing::error!(
                step = step_number,
                total_steps = total,
                description = %step.description,
                error = %error.message(),
                "decomposed EVPN runtime apply failed mid-sequence; {committed_summary}; {recovery}"
            );
            return Err(error.apply_error(format!(
                "EVPN runtime mutation failed at decomposed step {step_number}/{total} ({}): {}; \
                 {committed_summary}; {recovery}",
                step.description,
                error.message(),
            )));
        }
        if let Some(state) = forwarding_state {
            state.record_removal([false, false, !installs, false]).await;
        }
        let report = {
            let mut coordinator = lock_coordinator()?;
            let report = coordinator
                .apply_candidate(step.candidate, Ok(()))
                .map_err(|err| GrpcEvpnRuntimeApplyError::FailedPrecondition(err.to_string()))?;
            if let Some(state) = forwarding_state {
                state.publish_evpn(
                    !coordinator.model().instances().is_empty()
                        || !coordinator.model().ip_vrfs().is_empty(),
                );
            }
            report
        };
        if let Some(attempt) = forwarding_attempt {
            attempt.finish();
        }
        tracing::info!(
            step = step_number,
            total_steps = total,
            generation = report.committed_generation.as_u64(),
            description = %step.description,
            "decomposed EVPN runtime step committed"
        );
        committed_generations.push(report.committed_generation.as_u64());
    }
    let snapshot = lock_coordinator()?.snapshot();
    // Report what actually committed, not `total` (`steps.len()`): no-op
    // steps `continue` without a generation, so `committed` can be < total.
    let committed = committed_generations.len();
    // #25: no-op steps `continue` without a generation, so committed may be < total.
    let planned_note = if committed == total {
        String::new()
    } else {
        format!(" ({committed} of {total} planned steps committed)")
    };
    let generations_summary = match (committed_generations.first(), committed_generations.last()) {
        (Some(first), Some(last)) => format!(" as generations {first}..={last}"),
        _ => String::new(),
    };
    Ok(proto::ApplyEvpnRuntimeResponse {
        outcome: runtime_apply_outcome_to_proto(rustbgpd_evpn::EvpnRuntimeApplyOutcome::Committed),
        runtime: Some(runtime_snapshot_to_proto(&snapshot)),
        // #23: the response echoes the operator's REQUESTED mixed plan, not
        // the primitive committed steps. Per-step committed detail lives in
        // the INFO logs above and in `generations_summary`.
        plan: Some(runtime_plan_to_proto(overall_plan)),
        message: format!(
            "candidate EVPN runtime model committed via {committed} decomposed steps{planned_note}{generations_summary}"
        ),
    })
}

#[cfg(test)]
mod tests;
