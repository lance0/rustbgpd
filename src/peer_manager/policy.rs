use rustbgpd_api::peer_types::{HonorPolicyRows, RemoteAsnMode};
use rustbgpd_rib::PeerId;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rustbgpd_api::peer_types::{
    CatalogMutationError, ConfigEvent, DynamicRangeTarget, HonorKnobPartial,
    ImportValidationDependency, NamedPolicyDefinition, OwnedCatalogMutationOutcome,
    PeerGroupDefinition, PeerKey, PeerLifecycleError, PeerManagerNeighborConfig,
    PolicySnapshotApplyError, PolicySnapshotRejectionClass, ResolvedPeerPolicy,
    RestoredPolicySnapshot, RpolSnapshot,
};
use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;
use rustbgpd_fsm::SessionState;
use rustbgpd_policy::PolicyChain;
use rustbgpd_rib::update::{CohortPreparation, DestinationPreparation};
use rustbgpd_rib::{
    ExportPolicyCohortOutcome, ExportPolicyRestoreOutcome, PeerExportPolicyReplacement,
    PeerExportPolicyRestoreReceipt, RetainedRows, RibCommandError, RibUpdate,
};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_transport::StateQueryOutcome;
use rustbgpd_transport::handle::ImportLimits;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::config::{
    Config, RFC8212_MISSING_IMPORT_POLICY, is_reserved_rfc8212_deny,
    normalized_discard_path_attributes,
};
use crate::policy_admin::{
    apply_config_event, apply_config_events, apply_peer_group_definition, catalog_config_error,
    precheck_catalog_delete,
};

use super::ManagedPeerState;
use super::conditional::{ConditionalReplyWait, ConditionalRequestError};
use super::generation::retain_installed_policy;
use super::retained_dynamic::{ImportEdit, ImportRetry};
use super::{
    CLEAN_STATE_QUERY_WINDOW, OperatorReadAdmission, PEER_POLICY_UPDATE_TIMEOUT,
    PEER_QUERY_TIMEOUT, PeerManager, RIB_REPLY_TIMEOUT, lifecycle::PeerReshapeSnapshotOutcome,
};

#[cfg(test)]
pub(in crate::peer_manager) mod definition_work {
    use std::cell::Cell;

    thread_local! {
        static WORK: Cell<usize> = const { Cell::new(0) };
    }

    pub(in crate::peer_manager) fn begin() {
        WORK.set(0);
    }

    pub(in crate::peer_manager) fn take() -> usize {
        WORK.with(Cell::take)
    }

    pub(super) fn record(units: usize) {
        WORK.with(|work| work.set(work.get() + units));
    }
}

#[cfg(test)]
fn record_definition_work(units: usize) {
    definition_work::record(units);
}

#[cfg(not(test))]
fn record_definition_work(_: usize) {}

/// The catalog inputs of one effective direction, before implicit tails.
struct PolicySource<'a> {
    names: &'a [String],
    inline: &'a [crate::config::PolicyStatementConfig],
    inherits_group: bool,
    inherits_global: bool,
}

type Assignment<'a> = (&'a [String], &'a [crate::config::PolicyStatementConfig]);

fn policy_sources<'a>(
    neighbor: Option<&'a crate::config::Neighbor>,
    group: Option<&'a crate::config::PeerGroupConfig>,
    config: &'a Config,
) -> [PolicySource<'a>; 2] {
    fn source<'a>(
        neighbor: Option<Assignment<'a>>,
        group: Option<Assignment<'a>>,
        global: &'a [String],
    ) -> PolicySource<'a> {
        let assigned = |(names, inline): &Assignment<'_>| !names.is_empty() || !inline.is_empty();
        let direct = neighbor.filter(assigned);
        let effective = direct.or_else(|| group.filter(assigned));
        let (names, inline) = effective.unwrap_or((global, &[]));
        PolicySource {
            names,
            inline,
            inherits_group: direct.is_none(),
            inherits_global: effective.is_none(),
        }
    }
    [
        source(
            neighbor.map(|n| (n.import_policy_chain.as_slice(), n.import_policy.as_slice())),
            group.map(|g| (g.import_policy_chain.as_slice(), g.import_policy.as_slice())),
            &config.policy.import_chain,
        ),
        source(
            neighbor.map(|n| (n.export_policy_chain.as_slice(), n.export_policy.as_slice())),
            group.map(|g| (g.export_policy_chain.as_slice(), g.export_policy.as_slice())),
            &config.policy.export_chain,
        ),
    ]
}

/// The kind and name a reload event is counted under.
fn event_target(event: &ConfigEvent) -> Option<(&str, &str)> {
    Some(match event {
        ConfigEvent::SetPolicy { name, .. } | ConfigEvent::DeletePolicy { name, .. } => {
            ("policy", name)
        }
        ConfigEvent::SetNeighborSet { name, .. } | ConfigEvent::DeleteNeighborSet { name, .. } => {
            ("neighbor_set", name)
        }
        ConfigEvent::SetPeerGroup { name, .. } => ("peer_group", name),
        ConfigEvent::SetGlobalImportChain { .. } | ConfigEvent::ClearGlobalImportChain { .. } => {
            ("import", "")
        }
        ConfigEvent::SetGlobalExportChain { .. } | ConfigEvent::ClearGlobalExportChain { .. } => {
            ("export", "")
        }
        _ => return None,
    })
}

/// The events whose policy or neighbor set `source` uses.
fn used_events(
    source: &PolicySource<'_>,
    config: &Config,
    targets: &BTreeMap<(&str, &str), usize>,
    sets: bool,
) -> Vec<usize> {
    let mut events = Vec::new();
    for name in source.names {
        record_definition_work(1);
        events.extend(targets.get(&("policy", name.as_str())));
    }
    if sets {
        let named = source
            .names
            .iter()
            .filter_map(|name| config.policy.definitions.get(name));
        for statement in source
            .inline
            .iter()
            .chain(named.flat_map(|p| &p.statements))
        {
            record_definition_work(1);
            if let Some(name) = &statement.match_neighbor_set {
                events.extend(targets.get(&("neighbor_set", name.as_str())));
            }
        }
    }
    events
}

struct PolicyNeighborIndex<'a> {
    addressed: BTreeMap<crate::config::NeighborKey<'a>, &'a crate::config::Neighbor>,
    interface_only: BTreeMap<&'a str, &'a crate::config::Neighbor>,
}

impl<'a> PolicyNeighborIndex<'a> {
    fn new(config: &'a Config) -> Self {
        let mut addressed = BTreeMap::new();
        for neighbor in &config.neighbors {
            record_definition_work(1);
            addressed.insert(crate::config::neighbor_key(neighbor), neighbor);
        }
        let mut interface_only = BTreeMap::new();
        for neighbor in config.neighbors.interface_only() {
            record_definition_work(1);
            if let Some(interface) = neighbor.interface.as_deref() {
                interface_only.insert(interface, neighbor);
            }
        }
        Self {
            addressed,
            interface_only,
        }
    }

    fn record(&self, peer_key: &PeerKey) -> Option<std::borrow::Cow<'_, crate::config::Neighbor>> {
        record_definition_work(1);
        let address = peer_key.address.to_string();
        if let Some(neighbor) = self.addressed.get(&(
            address.as_str(),
            peer_key.interface.as_deref(),
            peer_key.vrf.as_deref(),
        )) {
            return Some(std::borrow::Cow::Borrowed(*neighbor));
        }
        let IpAddr::V6(learned) = peer_key.address else {
            return None;
        };
        if !learned.is_unicast_link_local() {
            return None;
        }
        let neighbor = self.interface_only.get(peer_key.interface.as_deref()?)?;
        let mut bound = (*neighbor).clone();
        bound.address = address;
        Some(std::borrow::Cow::Owned(bound))
    }
}

#[cfg(test)]
#[path = "tests/rollback_target.rs"]
mod rollback_target;

/// The native SIGHUP operation owns all these commands, including a detached rollback.
#[derive(Clone)]
pub(super) struct ReloadPolicyBatches {
    operation_id: u64,
    batches: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl ReloadPolicyBatches {
    pub(super) fn new(operation_id: u64) -> Self {
        Self {
            operation_id,
            batches: std::sync::Arc::default(),
        }
    }

    fn begin(&self, metrics: &BgpMetrics) -> (usize, u64) {
        let ordinal = self
            .batches
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        (ordinal, metrics.rib_policy_batch())
    }

    /// Every executed command advances the RIB serial once, even if all targets
    /// have left. A concurrent batch makes the sample ambiguous (delta > 1).
    /// It never changes either command's scheduling or result.
    fn acknowledged(
        &self,
        metrics: &BgpMetrics,
        (ordinal, before): (usize, u64),
        kind: &'static str,
    ) {
        info!(
            operation_id = self.operation_id,
            ordinal,
            kind,
            before,
            batch_id = metrics.rib_policy_batch(),
            "reload policy batch acknowledged"
        );
    }

    pub(super) fn complete(&self) {
        info!(
            operation_id = self.operation_id,
            batches = self.batches.load(std::sync::atomic::Ordering::Relaxed),
            "reload policy batches complete"
        );
    }
}

/// Peers applied between cohort-setup progress lines. Sized so a
/// route-server-scale fleet (hundreds of members) logs a handful of `info!`
/// lines instead of either silence or one line per peer.
const COHORT_SETUP_PROGRESS_INTERVAL: usize = 64;

/// Bound authoritative remainder and compensation commands. A clean
/// transition can take the whole pair because it commits in slices.
const PAIR_BATCH_MEMBERS: usize = 100;

/// Frozen readers no longer follow publications under the same name.
pub(super) fn changing_dataset(
    slot: &rustbgpd_policy::ir::DatasetSlot,
    changed: &[String],
) -> bool {
    !slot.handle.is_retiring() && changed.iter().any(|name| name == slot.name.as_ref())
}

pub(super) fn reads_changing_dataset(
    chain: &rustbgpd_policy::ir::CompiledChain,
    changed: &[String],
) -> bool {
    chain
        .referenced_datasets()
        .any(|slot| changing_dataset(slot, changed))
}

/// The union is retained even if a candidate chain stops referencing a dataset.
/// Compensation must refresh everyone who could have evaluated either view.
pub(super) struct DatasetDependent {
    pub(super) peer: PeerKey,
    import: bool,
    export: bool,
}

pub(super) enum DatasetRefreshFailure {
    Rejected(String),
    Ambiguous(String),
}

impl std::fmt::Display for DatasetRefreshFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(message) | Self::Ambiguous(message) => formatter.write_str(message),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct InstalledPolicyRoutesReachability {
    scopes: BTreeMap<(String, String), InstalledPolicyRoutesScope>,
}

#[cfg(test)]
impl InstalledPolicyRoutesReachability {
    /// The `peer` values the scopes name.
    pub(super) fn peers(&self) -> std::collections::BTreeSet<String> {
        self.scopes.keys().map(|(peer, _)| peer.clone()).collect()
    }
}

fn reject_peer_group_tcp_mss_change(changed: bool) -> Result<(), CatalogMutationError> {
    if changed {
        return Err(CatalogMutationError::RestartRequired(
            "peer-group tcp_mss changes require a daemon restart".to_string(),
        ));
    }
    Ok(())
}

fn reject_peer_group_bfd_change(changed: bool) -> Result<(), CatalogMutationError> {
    if changed {
        return Err(CatalogMutationError::RestartRequired(
            "peer-group changes affecting BFD membership require the config file and SIGHUP; \
             runtime group mutations cannot settle BFD coupling"
                .to_string(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstalledPolicyRoutesScope {
    reachable: BTreeSet<(String, String)>,
    clean: bool,
}

pub(super) fn policy_routes_reachable_labels(
    chain: Option<&PolicyChain>,
) -> BTreeSet<(String, String)> {
    let Some(chain) = chain.filter(|chain| !chain.policies.is_empty()) else {
        return BTreeSet::from([("inline".to_string(), "permit".to_string())]);
    };

    let mut reachable =
        BTreeSet::from([("chain_default_permit".to_string(), "permit".to_string())]);
    for policy in &chain.policies {
        reachable.insert((
            policy.name.as_deref().unwrap_or("inline").to_string(),
            "deny".to_string(),
        ));
    }
    reachable
}

#[derive(Default)]
struct PolicySnapshotPhaseTimings {
    total_targets: usize,
    cohort_targets: usize,
    remainder_targets: usize,
    preflight_us: u64,
    cohort_selection_us: u64,
    cohort_prestage_us: u64,
    cohort_session_apply_us: u64,
    cohort_rib_transition_us: u64,
    authoritative_remainder_apply_us: u64,
    deferred_refresh_dispatch_us: u64,
    convergence_check_us: u64,
    refresh_count: usize,
    authoritative_fallback: bool,
}

impl PolicySnapshotPhaseTimings {
    fn cohort_us(&self) -> u64 {
        self.cohort_selection_us
            + self.cohort_prestage_us
            + self.cohort_session_apply_us
            + self.cohort_rib_transition_us
            + self.deferred_refresh_dispatch_us
    }
}

fn next_preparation_id() -> Option<std::num::NonZeroU64> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .ok()
        .and_then(std::num::NonZeroU64::new)
}

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// How `update_runtime_policies_for_peer_key` reacts when the Route Refresh
/// send fails after the session already acked the new policy.
///
/// The three variants exist to keep rollback correct on a compound failure.
/// The choice between them turns entirely on whether the peer's `AdjRibIn` may
/// have moved off the prior policy — see
/// `CapturedResolvedPolicy::adj_rib_in_may_have_moved`.
#[derive(Clone, Copy)]
enum RefreshFailureHandling {
    /// Forward apply path: surface the failure to the caller and arm
    /// `pending_refresh` so the next call retries.
    Fatal,
    /// Rollback of a peer whose `AdjRibIn` may already sit on the candidate
    /// policy: the rollback must refresh back to the prior policy, so a failed
    /// rollback refresh re-arms `pending_refresh = true` to retry.
    BestEffortRearm,
    /// Rollback of a peer to which no Route Refresh was sent under the
    /// candidate policy: restore the captured prior `pending_refresh` rather
    /// than arming a spurious retry. A peer whose session took the candidate
    /// import chain still owes a successful refresh; the rollback re-arms a
    /// failed one itself (`restore_resolved_policies`).
    BestEffortRestorePrior { pending_refresh: bool },
}

// A session resolves the one-way slot before publishing its registration.
// Observe the owner first so an OPEN racing that observation can still
// supply its concrete target at the freeze.
fn freeze_rollback_target(
    owner: impl FnOnce() -> Option<u64>,
    slot: &rustbgpd_transport::RibPeerSlot,
    address: IpAddr,
) -> (Option<u64>, PeerId) {
    let owner = owner();
    (owner, slot.current(address))
}

/// A positive session reply before NEW. The flap count comes from the reply,
/// not a later manager-side load that could miss a whole Established period.
pub(super) struct DownImportSample {
    session: u64,
    registration: Option<u64>,
    rib_peer: PeerId,
    counters: rustbgpd_transport::NeighborCounters,
    flaps: u64,
}

impl DownImportSample {
    fn capture(peer: &super::ManagedPeer, key: &PeerKey, flaps: u64) -> Self {
        Self {
            session: peer.session_id(),
            registration: peer.handle().rib_registration_owner(peer.session_id()),
            rib_peer: peer.transport_config.rib_peer.current(key.address),
            counters: peer.transport_config.neighbor_counters.clone(),
            flaps,
        }
    }

    fn still_matches(&self, peer: &super::ManagedPeer, key: &PeerKey) -> bool {
        peer.session_id() == self.session
            && peer.handle().rib_registration_owner(self.session) == self.registration
            && peer.transport_config.rib_peer.current(key.address) == self.rib_peer
            && self
                .counters
                .same_block(&peer.transport_config.neighbor_counters)
            && self.counters.flaps() == self.flaps
    }
}

/// The producer that could judge UPDATEs under NEW. A missing capability
/// still represents exposure: it cannot supply positive teardown evidence.
#[derive(Clone)]
struct ChangedImport {
    session: u64,
    rib_peer: PeerId,
    counters: rustbgpd_transport::NeighborCounters,
    connection: Option<rustbgpd_transport::ImportRollbackTeardown>,
    prior_refresh: bool,
    prior_export: bool,
}

impl ChangedImport {
    fn capture(
        peer: &super::ManagedPeer,
        key: &PeerKey,
        walk: Option<&mut super::OwnedWalkEvents>,
    ) -> Self {
        if let Some(walk) = walk {
            walk.changed_imports.insert(key.clone());
        }
        let session = peer.session_id();
        let rib_peer = peer.transport_config.rib_peer.current(key.address);
        Self {
            session,
            rib_peer,
            counters: peer.transport_config.neighbor_counters.clone(),
            connection: (peer.pending_inbound.is_none()
                && peer.handle().rib_registration_owner(session) == Some(session))
            .then(|| {
                peer.handle()
                    .capture_import_rollback_teardown(rib_peer, session)
            })
            .flatten(),
            prior_refresh: peer.pending_refresh,
            prior_export: peer.pending_export_apply,
        }
    }

    fn still_owns(&self, manager: &PeerManager, key: &PeerKey) -> bool {
        self.connection
            .as_ref()
            .is_some_and(rustbgpd_transport::ImportRollbackTeardown::still_current)
            && manager.peers.get(key).is_some_and(|peer| {
                peer.session_id() == self.session
                    && peer.pending_inbound.is_none()
                    && peer.transport_config.rib_peer.current(key.address) == self.rib_peer
                    && peer.handle().rib_registration_owner(self.session) == Some(self.session)
                    && self
                        .counters
                        .same_block(&peer.transport_config.neighbor_counters)
            })
    }
}

/// Later registration under OLD does not reopen a continuously-down
/// interval. An ended connection, in contrast, must stay unrevoked.
enum SettledImport {
    Down { session: u64, owed_export: bool },
    Ended(ChangedImport),
}

impl SettledImport {
    fn owed_export(&self) -> bool {
        match self {
            Self::Down { owed_export, .. } => *owed_export,
            Self::Ended(import) => import.prior_export,
        }
    }

    fn settle_original_export(&mut self) {
        match self {
            Self::Down { owed_export, .. } => *owed_export = false,
            Self::Ended(import) => import.prior_export = false,
        }
    }

    fn still_owns(&self, manager: &PeerManager, key: &PeerKey) -> bool {
        match self {
            Self::Down { session, .. } => manager
                .peers
                .get(key)
                .is_some_and(|peer| peer.session_id() == *session),
            Self::Ended(import) => import.still_owns(manager, key),
        }
    }
}

/// One direction's prior obligation. Only work acknowledged under the same
/// chain can discharge it before rollback.
#[derive(Clone, Copy)]
struct PriorDirection {
    unchanged: bool,
    pending: bool,
}

/// Evidence is private to this apply and its immediate compensation. A
/// later Restore captures current installations and dataset markers afresh.
struct PriorPolicyWork {
    /// The registration present at capture, not the unknown historical
    /// connection that originally armed the flag. Capture alone proves no work.
    export_owner: Option<rustbgpd_rib::update::ExportRegistration>,
    import: PriorDirection,
    export: PriorDirection,
}

/// A peer's pre-apply policy state, captured during a live-impact apply so a
/// later failure can roll the peer back to exactly where it was.
struct CapturedResolvedPolicy {
    policy: ResolvedPeerPolicy,
    session_id: u64,
    changed_import: Option<ChangedImport>,
    work: PriorPolicyWork,
    /// A changed import leg that completed, or whose refresh may have reached
    /// any family before it failed. Preserve its pending refresh when the
    /// peer is down at rollback. A failed refresh under an unchanged chain
    /// belongs to prior work, not to this candidate.
    ///
    /// Even when false, an UPDATE could have arrived between a candidate
    /// install and a failure before the refresh. Restoring a changed or
    /// uncertain install therefore still requires its own refresh.
    adj_rib_in_may_have_moved: bool,
    /// A positively known-down peer at capture time. Its pending flags after
    /// an apply are the carried `PeerUp` intent, not
    /// convergence debt, and it owes no Route Refresh to this transaction.
    known_down: bool,
}

/// Why a forward policy apply failed, plus the one fact the rollback cannot
/// reconstruct afterwards: whether the failure happened at the Route Refresh
/// step, and therefore whether any family's request may already have reached
/// the peer.
pub(super) struct PolicyApplyFailure {
    code: RuntimeConfigPolicyFailureCode,
    message: String,
    /// True only for a failure raised at the Route Refresh step. Every earlier
    /// bail returns before `soft_reset_in` is called at all, which is what
    /// makes this a provable "no delivery" rather than an assumption.
    refresh_delivery_began: bool,
}

impl PolicyApplyFailure {
    /// Whether the failure was a refusal raised before anything changed: a
    /// qualification, or a session that refused the first install sent to it.
    pub(super) fn refused_without_effect(&self) -> bool {
        matches!(
            self.code,
            RuntimeConfigPolicyFailureCode::PreflightRejected
                | RuntimeConfigPolicyFailureCode::PreflightBusy
        )
    }

    /// This refusal, raised before any effect, as the error of a neighbor
    /// update.
    pub(super) fn into_refusal(self) -> PeerLifecycleError {
        if self.code.is_retryable_refusal() {
            PeerLifecycleError::Unavailable(self.message)
        } else {
            PeerLifecycleError::Precondition(self.message)
        }
    }

    /// The same failure, naming the chain it was about.
    fn at(mut self, chain: &str) -> Self {
        self.message.insert_str(0, &format!("{chain}: "));
        self
    }
}

impl From<String> for PolicyApplyFailure {
    fn from(message: String) -> Self {
        Self {
            code: RuntimeConfigPolicyFailureCode::SessionApplyRejected,
            message,
            refresh_delivery_began: false,
        }
    }
}

impl std::fmt::Display for PolicyApplyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PolicySnapshotFailureKind {
    RejectedNoEffect,
    FullyCompensated,
    CompensationAmbiguous,
}

#[derive(Debug)]
pub(super) struct PolicySnapshotFailure {
    pub(super) kind: PolicySnapshotFailureKind,
    rejection_class: PolicySnapshotRejectionClass,
    pub(super) code: RuntimeConfigPolicyFailureCode,
    pub(super) message: String,
}

impl PolicySnapshotFailure {
    #[cfg(test)]
    pub(super) fn message(&self) -> &str {
        &self.message
    }

    fn rejected(error: &CatalogMutationError) -> Self {
        Self {
            kind: PolicySnapshotFailureKind::RejectedNoEffect,
            rejection_class: PolicySnapshotRejectionClass::from_catalog_error(error),
            code: RuntimeConfigPolicyFailureCode::PreflightRejected,
            message: error.to_string(),
        }
    }

    fn rejected_code(code: RuntimeConfigPolicyFailureCode, message: impl Into<String>) -> Self {
        Self {
            kind: PolicySnapshotFailureKind::RejectedNoEffect,
            rejection_class: if code.is_retryable_refusal() {
                PolicySnapshotRejectionClass::Unavailable
            } else {
                PolicySnapshotRejectionClass::FailedPrecondition
            },
            code,
            message: message.into(),
        }
    }

    fn compensated_code(code: RuntimeConfigPolicyFailureCode, message: impl Into<String>) -> Self {
        Self {
            kind: PolicySnapshotFailureKind::FullyCompensated,
            rejection_class: PolicySnapshotRejectionClass::Internal,
            code,
            message: message.into(),
        }
    }

    fn ambiguous_code(code: RuntimeConfigPolicyFailureCode, message: impl Into<String>) -> Self {
        Self {
            kind: PolicySnapshotFailureKind::CompensationAmbiguous,
            rejection_class: PolicySnapshotRejectionClass::Internal,
            code,
            message: message.into(),
        }
    }

    /// The settlement outcome this failure reports to an owned caller.
    pub(super) fn into_owned_outcome(self) -> OwnedCatalogMutationOutcome {
        // This error is only the closed failure code; the message names the
        // peers and the remedy, so the daemon log keeps it. After a clean
        // rollback, a reload or peer-group edit appends the neighbors its
        // prefix limits stopped (`finish_limit_rollback`).
        warn!(
            error = self.code.as_str(),
            reason = %self.message,
            "live policy mutation failed"
        );
        let error = self.closed_catalog_error();
        match self.kind {
            PolicySnapshotFailureKind::RejectedNoEffect => {
                OwnedCatalogMutationOutcome::RejectedNoEffect(error)
            }
            PolicySnapshotFailureKind::FullyCompensated => {
                OwnedCatalogMutationOutcome::FullyCompensated(error)
            }
            PolicySnapshotFailureKind::CompensationAmbiguous => {
                OwnedCatalogMutationOutcome::CompensationAmbiguous(error)
            }
        }
    }

    fn closed_catalog_error(&self) -> CatalogMutationError {
        match self.kind {
            PolicySnapshotFailureKind::RejectedNoEffect
            | PolicySnapshotFailureKind::FullyCompensated => {
                self.rejection_class.closed_catalog_error(self.code)
            }
            PolicySnapshotFailureKind::CompensationAmbiguous => {
                CatalogMutationError::internal(self.code.as_str())
            }
        }
    }

    /// After a conditional-advertisement install was restored, a clean
    /// rejection is no longer a no-effect refusal: return the compensated
    /// outcome while preserving the original rejection class.
    fn compensated_after_restore(mut self) -> Self {
        if self.kind == PolicySnapshotFailureKind::RejectedNoEffect {
            self.kind = PolicySnapshotFailureKind::FullyCompensated;
        }
        self
    }

    /// The reply a config transaction settles from: an ambiguous restore
    /// keeps its classification across the actor boundary.
    pub(super) fn into_apply_error(self) -> PolicySnapshotApplyError {
        match self.kind {
            PolicySnapshotFailureKind::RejectedNoEffect => PolicySnapshotApplyError::NoEffect {
                message: self.message,
                rejection: self.rejection_class,
            },
            PolicySnapshotFailureKind::FullyCompensated => {
                PolicySnapshotApplyError::FullyCompensated(self.message)
            }
            PolicySnapshotFailureKind::CompensationAmbiguous => {
                PolicySnapshotApplyError::CompensationAmbiguous(self.message)
            }
        }
    }
}

/// The RIB budget of an `O(peers)` policy walk, anchored on first use rather
/// than at construction so session-side work that runs before the first RIB
/// command does not consume it.
///
/// A walk that never calls [`Self::progressed`] is bounded in total RIB wait
/// time: every RIB wait shares one deadline (the honor-knob fan-outs and the
/// RFC 8212 presence proofs), while per-peer session waits are excluded via
/// [`Self::exclude_since`] so slow or silent sessions do not count against it.
/// The export-policy snapshot's forward walk and its rollback call `progressed`
/// after each completed unit, which makes the budget a stall detector: it
/// expires `RIB_BATCH_REPLY_TIMEOUT` after the last completed unit, so a walk
/// that keeps completing units finishes however long it takes, inside the
/// owner's settlement budget, and only a RIB that stops answering ends it.
#[derive(Default)]
pub(super) struct LazyRibBudget(Option<tokio::time::Instant>);

impl LazyRibBudget {
    fn deadline(&mut self) -> tokio::time::Instant {
        *self
            .0
            .get_or_insert_with(|| tokio::time::Instant::now() + super::RIB_BATCH_REPLY_TIMEOUT)
    }

    /// A unit of the walk completed, which proves the RIB is serving it: the
    /// budget now expires `RIB_BATCH_REPLY_TIMEOUT` after that unit, and never
    /// earlier than it already did. A walk that keeps completing units is
    /// slow, not stalled, and is not cut off on elapsed time.
    fn progressed(&mut self) {
        let renewed = tokio::time::Instant::now() + super::RIB_BATCH_REPLY_TIMEOUT;
        self.0 = Some(self.0.map_or(renewed, |deadline| deadline.max(renewed)));
    }

    /// Do not charge this budget for non-RIB work (such as session waits) that
    /// ran since `since`: an anchored deadline moves later by that elapsed
    /// time. An already-expired deadline (`deadline <= since`) remains expired
    /// (`<= now`) after adding `now - since`.
    fn exclude_since(&mut self, since: tokio::time::Instant) {
        if let Some(deadline) = &mut self.0 {
            *deadline += since.elapsed();
        }
    }
}

/// The producer whose FIFO must precede a selective withdrawal.
enum RetainedImportOwner {
    Session(tokio::sync::mpsc::Sender<rustbgpd_transport::PeerCommand>),
    Retired(rustbgpd_transport::handle::RibRegistrationState),
}

/// An open outer import-retention scope, which is one operator edit or one
/// step of a sequential reload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ImportRetentionScope {
    Open,
    /// The edit changes an export policy and found room in the RIB's queue,
    /// so it does not wait for room again.
    RibHadRoom,
}

/// Per-transaction state of one resolved policy snapshot: the RIB budgets its
/// walks share, the clean-convergence retry window, and the operator-read
/// admission its owner decided at entry.
struct PolicySnapshotContext {
    /// Shared by every per-peer RIB command of the authoritative forward walk.
    forward: LazyRibBudget,
    /// The update group each peer was in when the forward walk last asked,
    /// after that group's place in the walk (a rollback can lack its first
    /// peer), or `usize::MAX` once its command failed. The rollback only
    /// batches by them: every peer is restored whatever the label says, so a
    /// missing or outdated one can only mix groups.
    forward_labels: BTreeMap<PeerId, (usize, String)>,
    /// A blocked preparation gets one timeout, not one per remaining pair.
    preparation_timed_out: bool,
    /// Shared by every rollback partition's registered RIB aggregate. Anchored
    /// independently of [`Self::forward`] so a slow forward walk cannot spend
    /// the compensation's budget.
    rollback: LazyRibBudget,
    clean_state_window: CleanStateQueryWindow,
    /// Peers a restore gave their chain back but could not refresh. The
    /// restore goes on to the later peers and then fails with these.
    unrefreshed_restores: Vec<String>,
    down_imports: BTreeMap<PeerKey, DownImportSample>,
    /// Recheck receipt ownership at settlement, including across rollback partitions.
    settled_imports: Vec<(PeerKey, SettledImport)>,
    /// Owners carrying an independently settled export retry until walk release.
    carried_exports: Vec<(PeerKey, u64)>,
    /// Whether this transaction admits the bounded operator-read lane at
    /// read-only probes, RIB waits, and acknowledged policy-step boundaries.
    /// Decided at entry, so rollback inherits its forward apply's admission. Reads
    /// report live state after session restoration was attempted; failed
    /// restores can leave sessions on different policies.
    operator_reads: OperatorReadAdmission,
    /// `Restore` when the snapshot replays chains captured as running
    /// (a generation or API rollback): it skips the forward qualification,
    /// sends every import as a restore, never refused for missing Route
    /// Refresh, and is not itself unwound on failure, since unwinding a restore would reinstall
    /// the candidate it is removing.
    install: rustbgpd_transport::ImportPolicyInstall,
    /// Sessions this transaction reset because a restored import chain could
    /// not be refreshed ([`PeerManager::reset_unrefreshable_restore`]), in
    /// the order they were reset.
    reset_sessions: Vec<PeerKey>,
}

impl PolicySnapshotContext {
    /// Whether this walk restores `address` and only its Route Refresh
    /// failed. The session already runs the restored chain and the refresh
    /// stays armed, so the later peers can still get theirs back; the restore
    /// then fails with every peer recorded here.
    fn restored_without_refresh(&mut self, address: IpAddr, failure: &PolicyApplyFailure) -> bool {
        if self.install != rustbgpd_transport::ImportPolicyInstall::Restore
            || failure.code != RuntimeConfigPolicyFailureCode::RouteRefreshRejected
        {
            return false;
        }
        warn!(
            peer = %address,
            error = %failure,
            "restored the prior import policy, but its Route Refresh failed; restoring the \
             remaining peers"
        );
        self.unrefreshed_restores
            .push(format!("{address}: {failure}"));
        true
    }

    /// Fail a walk that restored every peer it reached but could not refresh
    /// all of them.
    fn fail_unrefreshed_restores<T>(
        &self,
        outcome: Result<T, PolicySnapshotFailure>,
    ) -> Result<T, PolicySnapshotFailure> {
        if self.unrefreshed_restores.is_empty() {
            return outcome;
        }
        let unrefreshed = format!(
            "the Route Refresh under the restored policy failed: {}; the restored chains are left \
             in place",
            self.unrefreshed_restores.join("; ")
        );
        Err(match outcome {
            Ok(_) => PolicySnapshotFailure::ambiguous_code(
                RuntimeConfigPolicyFailureCode::RouteRefreshRejected,
                unrefreshed,
            ),
            Err(mut failure) => {
                failure.message = format!("{}; {unrefreshed}", failure.message);
                failure
            }
        })
    }
}

/// One peer's policy apply, stopped after its session legs and before its RIB
/// step. A rollback plans every peer this way; the forward remainder walk
/// plans every Established peer eligible for a batched RIB step, so that the
/// RIB steps of one export pair run as one batch.
struct PolicyRollbackPeerPlan {
    peer_key: PeerKey,
    session_id: u64,
    export_restore: PlannedExport,
    refresh_failure: Option<RefreshFailureHandling>,
    is_established: bool,
    /// Only populated after the original primary acknowledges OLD and answers down.
    continuously_down: bool,
    changed_import: Option<ChangedImport>,
    /// Import proof retained for the final ownership check, if any.
    settled_import: Option<usize>,
    prior_index: usize,
}

enum PlannedExport {
    /// The forward batch takes its target from the resolved snapshot.
    Forward,
    Unchanged,
    /// The acknowledged dynamic session still had no RIB identity.
    BeforeRegistration,
    Rib(PeerExportPolicyReplacement, ExportAbsence),
}

enum ExportAbsence {
    ObservedState,
    SameStaticPrimary,
    Unproved,
}

// A dynamic reaccept adopts its range/group. A collision candidate, or a
// predecessor still represented by this primary, is not the ACKing owner.
fn sole_static_export_owner(peer: &super::ManagedPeer, session: u64) -> bool {
    !peer.is_dynamic
        && peer.session_id() == session
        && peer.pending_inbound.is_none()
        && peer
            .handle()
            .rib_registration_owner(session)
            .is_none_or(|owner| owner == session)
}

impl PolicyRollbackPeerPlan {
    fn accepts_export_absence(&self, manager: &PeerManager) -> bool {
        match &self.export_restore {
            PlannedExport::Rib(_, ExportAbsence::ObservedState) => true,
            PlannedExport::Rib(target, ExportAbsence::SameStaticPrimary) => {
                manager.peers.get(&self.peer_key).is_some_and(|peer| {
                    sole_static_export_owner(peer, self.session_id)
                        && !peer.export_install_unknown
                        && peer.export_policy == target.export_policy
                        && peer
                            .transport_config
                            .rib_peer
                            .current(self.peer_key.address)
                            == target.peer
                })
            }
            _ => false,
        }
    }
}

impl ExportAbsence {
    fn after_install(positive_state: bool, same_static_target: bool) -> Self {
        if positive_state {
            Self::ObservedState
        } else if same_static_target {
            Self::SameStaticPrimary
        } else {
            Self::Unproved
        }
    }
}

impl PlannedExport {
    fn replacement(&self) -> Option<&PeerExportPolicyReplacement> {
        match self {
            Self::Rib(replacement, _) => Some(replacement),
            Self::Forward | Self::Unchanged | Self::BeforeRegistration => None,
        }
    }
}

struct RegisteredPolicyRollbackRib {
    /// The current wall-clock deadline. A late receipt changes it to `None`
    /// permanently; the worker continues its repair but can no longer settle.
    progress: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    task: tokio::task::JoinHandle<
        Result<Vec<PeerExportPolicyRestoreReceipt>, RuntimeConfigPolicyFailureCode>,
    >,
}

impl RegisteredPolicyRollbackRib {
    fn proof_deadline(&self, own: tokio::time::Instant) -> tokio::time::Instant {
        let finished = self.progress.has_changed().is_err();
        match *self.progress.borrow() {
            Some(_) if finished => own,
            Some(limit) => own.min(limit),
            None => own.min(tokio::time::Instant::now()),
        }
    }
}

struct PolicyRollbackFailure {
    code: RuntimeConfigPolicyFailureCode,
    detail: String,
}

/// Retry time one operation has spent so far against
/// [`CLEAN_STATE_QUERY_WINDOW`], on state checks and on Route Refreshes a
/// session left unanswered. Only the retries themselves are charged: the
/// export, import and RIB legs between state checks are bounded by their own
/// budgets and the owner's settlement budget, and a legitimately long leg
/// must not use up the retries.
#[derive(Default)]
pub(super) struct CleanStateQueryWindow {
    spent: std::time::Duration,
    /// The neighbor this operation last gave its first IPv6 next hop, whose
    /// whole IPv6 table the RIB then sends in one turn.
    pub(super) ipv6_unlocked: Option<PeerId>,
    /// A generation or group owns one export hold set across all members
    /// and their restores. An individual hot update must not replace it.
    pub(super) cohort_manages_export_holds: bool,
    /// When [`PeerManager::pace_ipv6_unlock`] stops waiting, set by the first
    /// wait of the operation.
    pub(super) unlock_pacing_ends: Option<tokio::time::Instant>,
}

impl CleanStateQueryWindow {
    fn remaining_retry_budget(&self) -> Option<std::time::Duration> {
        let remaining = CLEAN_STATE_QUERY_WINDOW.saturating_sub(self.spent);
        (!remaining.is_zero()).then_some(remaining)
    }

    fn charge_retry_since(&mut self, started: tokio::time::Instant) {
        self.spent += started.elapsed();
    }
}

impl std::fmt::Display for PolicyRollbackFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.detail)
    }
}

/// The operator-facing refusal of an import `change` for a session that can
/// take it once the peer's End-of-RIB is in.
fn end_of_rib_refusal(peer_key: &PeerKey, change: &str) -> String {
    format!(
        "{peer_key}: cannot {change} yet: the Established session did not negotiate Route Refresh \
         (RFC 2918), and routes from before the neighbor's graceful restart cannot be re-evaluated; \
         wait for the neighbor's End-of-RIB and try again"
    )
}

/// The operator-facing refusal of an import chain change for an Established
/// session without Route Refresh, naming the neighbor exactly as `rbgp`
/// addresses it (`address%interface` for a scoped link-local neighbor).
fn import_refresh_refusal(peer_key: &PeerKey) -> String {
    format!(
        "{peer_key}: cannot change the import policy of an Established session that did not \
         negotiate Route Refresh (RFC 2918): the routes it already sent cannot be re-evaluated \
         under the new chain; disable the neighbor (rbgp neighbor {peer_key} disable), which \
         withdraws its routes, apply the change, then enable it so the peer resends them under \
         the new chain"
    )
}

fn unsettled_export(peer: &PeerKey) -> String {
    format!("dataset dependent {peer} has unsettled policy refresh work (export)")
}

/// Whether the install of a chain changed nothing, so the session still runs
/// the chain it had: it refused the install, or did not take it in time and the
/// install was withdrawn. A restore is never one of these: there the session
/// keeps the chain that was to be removed.
fn refused_unchanged(
    install: rustbgpd_transport::ImportPolicyInstall,
    result: &Result<(), rustbgpd_transport::PeerCommandError>,
) -> bool {
    use rustbgpd_transport::PeerCommandError;
    install == rustbgpd_transport::ImportPolicyInstall::Change
        && matches!(
            result,
            Err(PeerCommandError::RouteRefreshUnsupported
                | PeerCommandError::AwaitingEndOfRib
                | PeerCommandError::PendingRibAdmission
                | PeerCommandError::TimedOut { .. })
        )
}

/// The failure of an install that [`refused_unchanged`] reports, when nothing
/// else of the neighbor's update has taken effect.
pub(super) fn install_refusal(
    peer_key: &PeerKey,
    error: &rustbgpd_transport::PeerCommandError,
) -> PolicyApplyFailure {
    use rustbgpd_transport::PeerCommandError;
    PolicyApplyFailure {
        code: match error {
            PeerCommandError::RouteRefreshUnsupported => {
                RuntimeConfigPolicyFailureCode::PreflightRejected
            }
            _ => RuntimeConfigPolicyFailureCode::PreflightBusy,
        },
        message: match error {
            PeerCommandError::RouteRefreshUnsupported => import_refresh_refusal(peer_key),
            PeerCommandError::AwaitingEndOfRib => {
                end_of_rib_refusal(peer_key, "change the import policy")
            }
            PeerCommandError::TimedOut { .. } => format!(
                "{peer_key}: {error}: the session was busy and did not take the policy, \
                 so it keeps the policy it had; retry"
            ),
            error => format!("{peer_key}: {error}"),
        },
        refresh_delivery_began: false,
    }
}

/// The RFC 9003 shutdown communication of a session reset because its peer
/// cannot be asked to re-evaluate its routes under a restored import chain.
const RESTORE_RESET_COMMUNICATION: &str = "import policy restored; peer lacks Route Refresh";

/// How a result names the sessions a restore reset.
pub(crate) fn reset_sessions_without_route_refresh(reset_sessions: &[PeerKey]) -> String {
    let peers = reset_sessions
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "reset {} session(s) that did not negotiate Route Refresh, so each resends its routes \
         under the restored import policy: {peers}",
        reset_sessions.len()
    )
}

fn paced_budget_expired() -> String {
    format!(
        "RIB manager did not reply within the {:?} policy-walk stall timeout while applying paced export policies",
        super::RIB_BATCH_REPLY_TIMEOUT
    )
}

fn walk_budget_spent() -> String {
    format!(
        "the {:?} policy-walk stall timeout expired before the RIB admitted the next export-policy command",
        super::RIB_BATCH_REPLY_TIMEOUT
    )
}

/// Admit one RIB command unless the shared deadline has passed: checked
/// before waiting for channel capacity and again once capacity is reserved,
/// so expiry never admits another command. An admitted command stays ahead of
/// its rollback in FIFO order.
pub(super) async fn admit_rib_command_before(
    rib_tx: &tokio::sync::mpsc::Sender<RibUpdate>,
    deadline: tokio::time::Instant,
    update: RibUpdate,
) -> Result<(), String> {
    if tokio::time::Instant::now() >= deadline {
        return Err(walk_budget_spent());
    }
    let permit = rib_tx
        .reserve()
        .await
        .map_err(|_| "RIB manager unavailable".to_string())?;
    if tokio::time::Instant::now() >= deadline {
        return Err(walk_budget_spent());
    }
    permit.send(update);
    Ok(())
}

/// Positions in `sent` of a paced reply's pending members, or `None` unless
/// the reply accounts for every sent member exactly once: applied (all before
/// the first pending), pending in caller order, or skipped because it left
/// the RIB, with at least one applied or skipped. Anything else would lose,
/// loop or reorder the walk.
pub(super) fn paced_remaining(
    sent: &[PeerId],
    outcome: &rustbgpd_rib::PacedApplyOutcome,
) -> Option<Vec<usize>> {
    let position: std::collections::HashMap<_, _> = sent
        .iter()
        .enumerate()
        .map(|(position, peer)| (*peer, position))
        .collect();
    let locate = |peers: &[PeerId]| {
        peers
            .iter()
            .map(|peer| position.get(peer).copied())
            .collect::<Option<Vec<usize>>>()
    };
    let (pending, skipped) = (locate(&outcome.pending)?, locate(&outcome.skipped)?);
    let mut seen = vec![false; sent.len()];
    for &position in pending.iter().chain(&skipped) {
        if std::mem::replace(&mut seen[position], true) {
            return None;
        }
    }
    let applied: Vec<usize> = (0..sent.len())
        .filter(|position| !seen[*position])
        .collect();
    let ordered = pending.windows(2).all(|pair| pair[0] < pair[1]);
    let applied_first = match (applied.last(), pending.first()) {
        (Some(last), Some(first)) => last < first,
        _ => true,
    };
    // Progress: something was applied or skipped, so the walk cannot loop.
    (applied.len() == outcome.applied && pending.len() < sent.len() && ordered && applied_first)
        .then_some(pending)
}

/// Throttles a long walk's progress log line.
struct WalkProgressLog {
    started: Instant,
    logged: Instant,
}

impl WalkProgressLog {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            logged: now,
        }
    }

    /// The walk's elapsed milliseconds when a progress line is due: at most
    /// one per [`RESTORE_PROGRESS_LOG_INTERVAL`], asked as units complete.
    fn due(&mut self) -> Option<u64> {
        (self.logged.elapsed() >= RESTORE_PROGRESS_LOG_INTERVAL).then(|| {
            self.logged = Instant::now();
            elapsed_us(self.started) / 1000
        })
    }
}

/// How often a long policy walk or restore reports its progress.
const RESTORE_PROGRESS_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// The RIB half of one policy rollback partition, run as a detached task so
/// that neither its caller's wait ending nor its caller being dropped
/// abandons it: the task owns every send and every reply to the end.
///
/// `replacements` are the captured priors in forward order; the restore runs
/// newest first. Members returning to the same prior chain go back in
/// batches of at most `PAIR_BATCH_MEMBERS`, even after a whole-pair commit,
/// and one update group at a time by `labels` (also in forward order). Those
/// groups keep the forward walk's order, so one that committed is restored
/// before the refused one, whose restore may be refused too and end the task.
/// A batch of two or more is offered first as `RestorePeerExportPolicies`,
/// the clean transition the forward reload commits in. Its commit is final
/// and is never resent; members it hands back come back `Deferred`. A
/// handoff, which comes before any member moves, is followed, once, by
/// `RestorePeerExportPoliciesAuthoritatively`, which a single member gets
/// directly: it restores shared cohorts in its turn and acknowledges each
/// residual member as `Deferred`. `Deferred` members are then restored by
/// `RestorePacedExportPolicies` commands before the next batch. Every command is sent only after the
/// previous reply, so other RIB work runs between them and no turn grows
/// with restored members x rows. `enqueued` fires once the first command is
/// in the RIB queue; `progress` records each completed command for the
/// caller's stall detector.
///
/// Receipts come back newest first, one per member: `Restored`, or
/// `NotFound` for a member that was not registered when its command ran.
#[expect(
    clippy::too_many_lines,
    reason = "the rollback task keeps the batch, its paced restore walk and the receipt accounting in one owner"
)]
async fn restore_export_policies_in_rib(
    observation: Option<(ReloadPolicyBatches, BgpMetrics)>,
    ribs: Vec<tokio::sync::mpsc::Sender<RibUpdate>>,
    replacements: Vec<PeerExportPolicyReplacement>,
    labels: Vec<(usize, String)>,
    enqueued: oneshot::Sender<()>,
    progress: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
) -> Result<Vec<PeerExportPolicyRestoreReceipt>, RuntimeConfigPolicyFailureCode> {
    use RuntimeConfigPolicyFailureCode as Code;
    let started = tokio::time::Instant::now();
    let execution: Vec<PeerExportPolicyReplacement> = replacements.into_iter().rev().collect();
    let labels: Vec<_> = labels.into_iter().rev().collect();
    // The RIB of each member: one batch goes to one RIB.
    let ribs: Vec<_> = ribs.into_iter().rev().collect();
    let members = execution.len();
    // Members by RIB and the prior chain they return to, in execution order.
    let mut shapes: Vec<Vec<usize>> = Vec::new();
    for (index, replacement) in execution.iter().enumerate() {
        match shapes.iter_mut().find(|shape| {
            execution[shape[0]].export_policy == replacement.export_policy
                && ribs[shape[0]].same_channel(&ribs[index])
        }) {
            Some(shape) => shape.push(index),
            None => shapes.push(vec![index]),
        }
    }
    info!(
        members,
        prior_chains = shapes.len(),
        "policy rollback: restoring export policies in the RIB"
    );
    let mut settled: Vec<_> = execution
        .iter()
        .map(|r| PeerExportPolicyRestoreReceipt::Deferred { peer: r.peer })
        .collect();
    let mut enqueued = Some(enqueued);
    let (mut commands, mut last_logged) = (0_usize, started);
    let mut completed = |settled: &[PeerExportPolicyRestoreReceipt], now: tokio::time::Instant| {
        commands += 1;
        // The manager may be waiting on sessions when a late reply arrives.
        // Record the miss here, before a subsequent command can renew it.
        progress.send_if_modified(|limit| {
            let Some(previous) = *limit else { return false };
            *limit = (now < previous).then(|| previous.max(now + super::RIB_BATCH_REPLY_TIMEOUT));
            true
        });
        if now.duration_since(last_logged) >= RESTORE_PROGRESS_LOG_INTERVAL {
            last_logged = now;
            info!(
                members,
                settled = settled
                    .iter()
                    .filter(|r| !matches!(r, PeerExportPolicyRestoreReceipt::Deferred { .. }))
                    .count(),
                commands,
                elapsed_ms =
                    u64::try_from(now.duration_since(started).as_millis()).unwrap_or(u64::MAX),
                "policy rollback: export-policy restore in progress"
            );
        }
    };
    // The paced walk's estimate and window carry across batches: each command
    // offers at most twice the members the previous one restored.
    let (mut cost, mut window) = (None, 1_usize);
    let mut batches: Vec<Vec<usize>> = Vec::new();
    for shape in &mut shapes {
        shape.reverse();
        let names: Vec<String> = shape.iter().map(|&i| labels[i].1.clone()).collect();
        let mut groups = PeerManager::planned_update_group_batches(shape.len(), Some(&names));
        groups.sort_by_key(|group| {
            let places = group.iter().map(|&member| labels[shape[member]].0);
            (!names[group[0]].starts_with("group:"), places.max())
        });
        for mut group in groups {
            group.reverse();
            let group: Vec<usize> = group.into_iter().map(|member| shape[member]).collect();
            batches.extend(group.chunks(PAIR_BATCH_MEMBERS).map(<[usize]>::to_vec));
        }
    }
    // A group larger than `PAIR_BATCH_MEMBERS` goes back in several
    // batches, newest members first, so no one restore turn grows with the
    // pair: the bound the forward walk keeps for the same reason.
    for shape in &batches {
        let rib_tx = &ribs[shape[0]];
        // The RIB executes a batch in reverse supplied order.
        let batch = shape
            .iter()
            .rev()
            .map(|&index| execution[index].clone())
            .collect();
        let mut clean = None;
        if shape.len() >= 2 {
            let (reply_tx, reply_rx) = oneshot::channel();
            let stamp = observation.as_ref().map(|(b, metrics)| b.begin(metrics));
            rib_tx
                .send(RibUpdate::RestorePeerExportPolicies {
                    replacements: Vec::clone(&batch),
                    reply: reply_tx,
                })
                .await
                .map_err(|_| Code::RollbackBatchUnavailable)?;
            if let Some(enqueued) = enqueued.take() {
                let _ = enqueued.send(());
            }
            // An `Err`, including a failed handoff cleanup, leaves the
            // restore unproven: it fences as ambiguous.
            let outcome = reply_rx
                .await
                .map_err(|_| Code::RollbackBatchReplyLost)?
                .map_err(|_| Code::RollbackBatchRejected)?;
            if let Some(((b, metrics), stamp)) = observation.as_ref().zip(stamp) {
                b.acknowledged(metrics, stamp, "restore");
            }
            match outcome {
                ExportPolicyRestoreOutcome::Committed(receipts) => {
                    clean = Some((receipts, tokio::time::Instant::now()));
                }
                // A handoff precedes the commit, so no member moved: the
                // authoritative batch below is sent once.
                ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore => {
                    completed(&settled, tokio::time::Instant::now());
                }
            }
        }
        let (receipts, received_at) = if let Some(clean) = clean {
            clean
        } else {
            let (reply_tx, reply_rx) = oneshot::channel();
            let stamp = observation.as_ref().map(|(b, metrics)| b.begin(metrics));
            rib_tx
                .send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements: batch,
                    reply: reply_tx,
                })
                .await
                .map_err(|_| Code::RollbackBatchUnavailable)?;
            if let Some(enqueued) = enqueued.take() {
                let _ = enqueued.send(());
            }
            let receipts = reply_rx
                .await
                .map_err(|_| Code::RollbackBatchReplyLost)?
                .map_err(|_| Code::RollbackBatchRejected)?;
            let received_at = tokio::time::Instant::now();
            if let Some(((b, metrics), stamp)) = observation.as_ref().zip(stamp) {
                b.acknowledged(metrics, stamp, "restore");
            }
            (receipts, received_at)
        };
        if receipts.len() != shape.len() {
            return Err(Code::RollbackBatchReplyLost);
        }
        let mut paced: Vec<usize> = Vec::new();
        for (&index, receipt) in shape.iter().zip(receipts) {
            if receipt.peer() != execution[index].peer {
                return Err(Code::RollbackBatchReplyLost);
            }
            if matches!(receipt, PeerExportPolicyRestoreReceipt::Deferred { .. }) {
                paced.push(index);
            }
            settled[index] = receipt;
        }
        completed(&settled, received_at);
        while !paced.is_empty() {
            let take = window.min(paced.len());
            let sent: Vec<PeerExportPolicyReplacement> = paced[..take]
                .iter()
                .map(|&index| execution[index].clone())
                .collect();
            let sent_peers: Vec<PeerId> = sent.iter().map(|replacement| replacement.peer).collect();
            let (reply_tx, reply_rx) = oneshot::channel();
            rib_tx
                .send(RibUpdate::RestorePacedExportPolicies {
                    replacements: sent,
                    cost,
                    reply: reply_tx,
                })
                .await
                .map_err(|_| Code::RollbackBatchUnavailable)?;
            let outcome = reply_rx
                .await
                .map_err(|_| Code::RollbackBatchReplyLost)?
                .map_err(|_| Code::RollbackBatchRejected)?;
            let received_at = tokio::time::Instant::now();
            let remaining =
                paced_remaining(&sent_peers, &outcome).ok_or(Code::RollbackBatchReplyLost)?;
            let mut owners = outcome.restored_sessions.into_iter().peekable();
            for (position, peer) in sent_peers.iter().enumerate() {
                if !remaining.contains(&position) {
                    settled[paced[position]] = if outcome.skipped.contains(peer) {
                        PeerExportPolicyRestoreReceipt::NotFound { peer: *peer }
                    } else {
                        PeerExportPolicyRestoreReceipt::Restored {
                            peer: *peer,
                            original_matched: owners.next_if_eq(peer).is_some(),
                        }
                    };
                }
            }
            if owners.next().is_some() {
                return Err(Code::RollbackBatchReplyLost);
            }
            cost = outcome.cost;
            window = outcome.applied.saturating_mul(2).max(1);
            let rest = paced.split_off(take);
            paced = remaining
                .into_iter()
                .map(|position| paced[position])
                .chain(rest)
                .collect();
            completed(&settled, received_at);
        }
    }
    info!(
        members,
        restored = settled
            .iter()
            .filter(|member| matches!(member, PeerExportPolicyRestoreReceipt::Restored { .. }))
            .count(),
        not_registered = settled
            .iter()
            .filter(|member| matches!(member, PeerExportPolicyRestoreReceipt::NotFound { .. }))
            .count(),
        commands,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "policy rollback: export policies restored in the RIB"
    );
    Ok(settled)
}

fn metric_count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn import_validation_dependency_label(dependency: ImportValidationDependency) -> &'static str {
    match dependency {
        ImportValidationDependency::Rpki => "rpki",
        ImportValidationDependency::Aspa => "aspa",
    }
}

/// One validation-dependent peer's part of a cache-update pass.
enum ValidationPass {
    /// The session did not admit or answer the request in time. It owes the
    /// refresh from then on, so the peer manager has nothing to repeat.
    Unanswered,
    NotEstablished,
    /// Re-evaluated locally (RFC 9324) with nothing left to refresh.
    Local,
    /// A Route Refresh was requested: after a local re-evaluation (`local`),
    /// or as the fallback; `full` when it covered every family.
    Refreshed {
        local: bool,
        full: bool,
        result: Result<(), String>,
    },
}

/// Inbound Route Refresh for one validation-dependent peer (`families`
/// empty = every negotiated family), bounded by the policy-update timeout.
///
/// Nothing repeats this request before the cache changes again, so a session
/// too busy to answer in time gets it through `owed`
/// ([`rustbgpd_transport::PeerHandle::owed_import_refresh`]).
pub(super) async fn refresh_validation_dependent(
    peer_key: &PeerKey,
    target: super::lifecycle::SoftResetTarget,
    owed: &rustbgpd_transport::OwedImportRefresh,
    families: Vec<(rustbgpd_wire::Afi, rustbgpd_wire::Safi)>,
    dependency: ImportValidationDependency,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + PEER_POLICY_UPDATE_TIMEOUT;
    let every_family = families.is_empty();
    let Err(failure) = target.send(families, Some(deadline)).await else {
        return Ok(());
    };
    if failure.unanswered == Some(super::lifecycle::Unanswered::Withdrawn) {
        owed.ask(every_family);
    }
    let error = failure.error;
    warn!(
        peer = %peer_key,
        ?dependency,
        error = %error,
        "failed to refresh validation-dependent import policy after cache update"
    );
    Err(format!("{peer_key}: {error}"))
}

/// Re-evaluate one validation-dependent session from its retained input,
/// falling back to Route Refresh for families it does not keep and for an
/// incomplete store or an unfired import-policy refresh. The session answers
/// before it re-evaluates, so the pass waits for command admission and the
/// answer, not for the work.
async fn run_local_validation_pass(
    peer: PeerKey,
    target: super::lifecycle::SoftResetTarget,
    commands: tokio::sync::mpsc::Sender<rustbgpd_transport::PeerCommand>,
    owed: std::sync::Arc<rustbgpd_transport::OwedImportRefresh>,
    pending_refresh: bool,
    delta: rustbgpd_transport::ValidationDelta,
    dependency: ImportValidationDependency,
) -> ValidationPass {
    let answer = tokio::time::timeout(PEER_POLICY_UPDATE_TIMEOUT, async move {
        let (reply, response) = oneshot::channel();
        commands
            .send(rustbgpd_transport::PeerCommand::RevalidateImport { delta, reply })
            .await
            .ok()?;
        response.await.ok()
    })
    .await;
    let (local, refresh_families) = match answer {
        Err(_elapsed) => {
            // Also when the command got in: it may find the kept input
            // incomplete, with nobody left to ask the peer.
            owed.ask(pending_refresh);
            return ValidationPass::Unanswered;
        }
        Ok(None | Some(rustbgpd_transport::ImportRevalidation::NotEstablished)) => {
            return ValidationPass::NotEstablished;
        }
        Ok(Some(rustbgpd_transport::ImportRevalidation::Local { refresh_families }))
            if !pending_refresh =>
        {
            if refresh_families.is_empty() {
                return ValidationPass::Local;
            }
            (true, refresh_families)
        }
        Ok(Some(
            rustbgpd_transport::ImportRevalidation::Local { .. }
            | rustbgpd_transport::ImportRevalidation::Incomplete,
        )) => {
            warn!(
                peer = %peer,
                ?dependency,
                "retained validation input is incomplete; falling back to inbound Route Refresh"
            );
            (false, Vec::new())
        }
    };
    // An empty list refreshes every negotiated family: like the import-policy
    // path, an acknowledged full refresh discharges an unfired policy refresh,
    // so later deltas answer locally again.
    let full = refresh_families.is_empty();
    ValidationPass::Refreshed {
        local,
        full,
        result: refresh_validation_dependent(&peer, target, &owed, refresh_families, dependency)
            .await,
    }
}

/// The validation cache a delta belongs to.
fn validation_dependency(
    delta: &rustbgpd_transport::ValidationDelta,
) -> ImportValidationDependency {
    match delta {
        rustbgpd_transport::ValidationDelta::Rpki(_) => ImportValidationDependency::Rpki,
        rustbgpd_transport::ValidationDelta::Aspa(_) => ImportValidationDependency::Aspa,
    }
}

fn record_import_validation_refresh_metrics(
    metrics: &BgpMetrics,
    dependency: ImportValidationDependency,
    eligible: usize,
    refreshed: usize,
    skipped_not_established: usize,
    skipped_state_unknown: usize,
    failed: usize,
) {
    let dependency_label = import_validation_dependency_label(dependency);
    metrics.record_validation_import_refresh(dependency_label, "eligible", metric_count(eligible));
    metrics.record_validation_import_refresh(
        dependency_label,
        "refreshed",
        metric_count(refreshed),
    );
    metrics.record_validation_import_refresh(
        dependency_label,
        "skipped_not_established",
        metric_count(skipped_not_established),
    );
    metrics.record_validation_import_refresh(
        dependency_label,
        "skipped_state_unknown",
        metric_count(skipped_state_unknown),
    );
    metrics.record_validation_import_refresh(dependency_label, "failed", metric_count(failed));
}

/// Reasons reported for a peer an honor fan-out left owing follow-up work.
const HONOR_REFRESH_OWED: &str = "route refresh owed";
const HONOR_EXPORT_APPLY_OWED: &str = "export apply owed";

#[cfg(test)]
use super::tests::reload_generation::scoped_honor_work as honor_work;

impl PeerManager {
    pub(super) fn installed_policy_routes_reachability(&self) -> InstalledPolicyRoutesReachability {
        let mut snapshot = InstalledPolicyRoutesReachability::default();
        for (peer, managed) in &self.peers {
            // The neighbor's own value, as the transport and RIB emit it.
            let peer_label = self.peer_metric_label(peer);
            for (direction, chain, clean) in [
                (
                    "import",
                    managed.import_policy.as_ref(),
                    !managed.pending_refresh && !managed.import_install_unknown,
                ),
                (
                    "export",
                    managed.export_policy.as_ref(),
                    !managed.pending_export_apply && !managed.export_install_unknown,
                ),
            ] {
                let scope = snapshot
                    .scopes
                    .entry((peer_label.clone(), direction.to_string()))
                    .or_insert_with(|| InstalledPolicyRoutesScope {
                        reachable: BTreeSet::new(),
                        clean: true,
                    });
                scope
                    .reachable
                    .extend(policy_routes_reachable_labels(chain));
                scope.clean &= clean;
            }
        }
        snapshot
    }

    pub(super) fn reap_retired_policy_routes(
        &self,
        before: &InstalledPolicyRoutesReachability,
    ) -> usize {
        let current = self.installed_policy_routes_reachability();
        let mut selected = rustbgpd_telemetry::metrics::PolicyRoutesReachability::new();
        for (key, prior) in &before.scopes {
            let Some(installed) = current.scopes.get(key) else {
                continue;
            };
            // A scope that turned clean may carry series from a chain the
            // session held while it was unclean (an unacknowledged install).
            if installed.clean && (!prior.clean || prior.reachable != installed.reachable) {
                selected.insert(key.clone(), installed.reachable.clone());
            }
        }
        self.metrics.reap_unreachable_policy_routes(&selected)
    }

    /// ADR-0112: would installing `candidate_import` flip this peer's RFC 8212
    /// import-presence verdict?
    ///
    /// The reserved deny replaces the whole direction, so its presence on the
    /// installed chain *is* the running verdict — the same identity test the
    /// operator status surface uses, for the same reason: a second stored bool
    /// can drift from the chain it describes, and an identity test cannot.
    /// With `[global] ebgp_requires_policy` off the reserved deny is never
    /// installed and never resolved, so this is false on both sides and every
    /// caller below behaves exactly as it did before the knob existed.
    fn rfc8212_import_presence_transition(
        &self,
        peer_key: &PeerKey,
        candidate_import: Option<&PolicyChain>,
    ) -> bool {
        self.peers.get(peer_key).is_some_and(|managed| {
            is_reserved_rfc8212_deny(
                managed.import_policy.as_ref(),
                RFC8212_MISSING_IMPORT_POLICY,
            ) != is_reserved_rfc8212_deny(candidate_import, RFC8212_MISSING_IMPORT_POLICY)
        })
    }

    /// ADR-0112: may this peer take a live RFC 8212 import-presence edit right
    /// now? Read-only — it mutates nothing, so a rejection leaves the peer
    /// exactly where it was.
    ///
    /// An import-presence transition is only convergent through Route Refresh:
    /// removing the last explicit import policy has to re-evaluate the routes
    /// the prior chain already accepted into `AdjRibIn`, and adding one has to
    /// ask for the routes the reserved deny refused to retain. Neither is
    /// something an export re-emit or session bookkeeping can recover, so a
    /// peer that cannot be asked is rejected here rather than half-applied and
    /// reported as converged.
    ///
    /// Three cases, all fail-closed:
    ///
    /// - Established: require the negotiated RFC 2918 capability. Without it
    ///   the operator must clear/reconnect the session, which relearns
    ///   everything under the new chain.
    /// - Not Established: the session actor may have cleared its own route set
    ///   while the RIB still serves what GR or LLGR retained under the prior
    ///   policy. Ask the RIB, not the session, and defer while anything is
    ///   retained so those routes stay paired with the verdict they were
    ///   accepted under.
    /// - No answer: an ambiguous state query cannot prove either, and a
    ///   back-pressured Established session is one of the readings it covers.
    ///
    /// Returns whether the transition owes a Route Refresh. Only the
    /// Established case does; a peer that is down with nothing retained has no
    /// `AdjRibIn` to re-evaluate and converges naturally when it comes up under
    /// the new chain. The caller needs the distinction because an undelivered
    /// refresh is fatal for the first case and vacuous for the second.
    pub(super) async fn qualify_rfc8212_import_transition(
        &mut self,
        peer_key: &PeerKey,
        mut rib_budget: Option<&mut LazyRibBudget>,
        operator_reads: OperatorReadAdmission,
        down_imports: Option<&mut BTreeMap<PeerKey, DownImportSample>>,
    ) -> Result<bool, PolicyApplyFailure> {
        let Some(managed) = self.peers.get(peer_key) else {
            return Ok(false);
        };
        let session_started = tokio::time::Instant::now();
        let commands = managed.handle().commands_sender();
        let state = self
            .await_with_readiness(
                rustbgpd_transport::PeerHandle::query_state_outcome_with(
                    commands,
                    PEER_QUERY_TIMEOUT,
                ),
                operator_reads,
            )
            .await;
        self.drain_readiness_queries().await;
        self.drain_operator_queries(operator_reads).await;
        if let Some(budget) = rib_budget.as_deref_mut() {
            budget.exclude_since(session_started);
        }

        let state = match state {
            StateQueryOutcome::State(state) => state,
            StateQueryOutcome::TimedOut => {
                return Err(PolicyApplyFailure {
                    code: RuntimeConfigPolicyFailureCode::StateRetryExhausted,
                    message: format!(
                        "{peer_key}: session state query timed out after {PEER_QUERY_TIMEOUT:?}"
                    ),
                    refresh_delivery_began: false,
                });
            }
            StateQueryOutcome::SessionGone => {
                let retained = self
                    .query_peer_retained_stale(peer_key, rib_budget, operator_reads)
                    .await?;
                if retained == 0 {
                    return Ok(false);
                }
                return Err(PolicyApplyFailure {
                    code: RuntimeConfigPolicyFailureCode::StateSessionGone,
                    message: format!(
                        "{peer_key}: session is gone while the RIB retains {retained} stale route(s)"
                    ),
                    refresh_delivery_began: false,
                });
            }
        };
        if state.fsm_state == SessionState::Established {
            let negotiated = state.negotiated_session.as_ref();
            if negotiated.is_some_and(|negotiated| negotiated.import_replay_available) {
                return Ok(true);
            }
            if negotiated.is_some_and(|negotiated| negotiated.import_replay_awaits_end_of_rib) {
                return Err(PolicyApplyFailure {
                    code: RuntimeConfigPolicyFailureCode::PreflightBusy,
                    message: end_of_rib_refusal(
                        peer_key,
                        "apply an RFC 8212 import policy-presence change",
                    ),
                    refresh_delivery_began: false,
                });
            }
            return Err(PolicyApplyFailure {
                code: RuntimeConfigPolicyFailureCode::PreflightRejected,
                message: format!(
                    "{peer_key}: cannot apply an RFC 8212 import policy-presence change — the \
                 Established session did not negotiate Route Refresh (RFC 2918), so already \
                 accepted routes cannot be re-evaluated against the new verdict; disable the \
                 neighbor (rbgp neighbor {peer_key} disable), which withdraws its routes, apply \
                 the change, then enable it"
                ),
                refresh_delivery_began: false,
            });
        }

        let retained = self
            .query_peer_retained_stale(peer_key, rib_budget, operator_reads)
            .await?;
        if retained > 0 {
            return Err(PolicyApplyFailure {
                code: RuntimeConfigPolicyFailureCode::StateNonEstablished,
                message: format!(
                    "{peer_key}: cannot apply an RFC 8212 import policy-presence change — the \
                 session is {:?} and the RIB still retains {retained} graceful-restart or \
                 long-lived-graceful-restart stale route(s) accepted under the current \
                 verdict; retry once retention expires, or purge them by clearing the peer",
                    state.fsm_state
                ),
                refresh_delivery_began: false,
            });
        }
        if let Some(samples) = down_imports {
            self.capture_down_import(peer_key, state.flap_count, samples);
        }
        Ok(false)
    }

    /// One read-only RIB round trip for [`Self::qualify_rfc8212_import_transition`],
    /// servicing readiness and the owning transaction's admitted reads throughout.
    ///
    /// This proof rides the RIB manager's primary lane, so it waits behind the
    /// same backlog an export replacement does and is bounded the same way:
    /// `rib_budget` is `Some` for a step of an `O(peers)` walk, whose steps
    /// all share one admission-and-reply budget (excluding session waits), and `None` for the
    /// single inline qualification of an owned hot update
    /// ([`Self::update_runtime_policies_in_place`]), which waits for the RIB: its
    /// settlement owner bounds it, and a miss there fences.
    pub(super) async fn query_peer_retained_stale(
        &mut self,
        peer: &PeerKey,
        rib_budget: Option<&mut LazyRibBudget>,
        operator_reads: OperatorReadAdmission,
    ) -> Result<usize, PolicyApplyFailure> {
        let allowance = super::RIB_BATCH_REPLY_TIMEOUT;
        let deadline = rib_budget.map(LazyRibBudget::deadline);
        let rib_peer = self.rib_peer_of(peer);
        let failed = |detail: &str| PolicyApplyFailure {
            code: RuntimeConfigPolicyFailureCode::StateRibQueryFailed,
            message: format!(
                "{peer}: cannot apply an RFC 8212 import policy-presence change — {detail}"
            ),
            refresh_delivery_began: false,
        };
        let timed_out = || {
            failed(&format!(
                "the RIB manager did not report retained stale routes within {allowance:?}"
            ))
        };
        let expired = || deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
        // An expired walk must not enqueue another command, even if the
        // channel is immediately writable (timeout polls its future first).
        if expired() {
            return Err(timed_out());
        }
        let rib_tx = self.rib_of(rib_peer);
        let round_trip = async {
            let (reply_tx, reply_rx) = oneshot::channel();
            let permit = rib_tx
                .reserve()
                .await
                .map_err(|_| failed("the RIB manager is unavailable, so its retained stale routes cannot be confirmed"))?;
            if expired() {
                return Err(timed_out());
            }
            permit.send(RibUpdate::QueryPeerRetainedStale {
                peer: rib_peer,
                reply: reply_tx,
            });
            reply_rx
                .await
                .map_err(|_| failed("the RIB manager dropped the retained-stale reply"))
        };
        let bounded = async {
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, round_trip)
                    .await
                    .map_err(|_| timed_out())?,
                None => round_trip.await,
            }
        };
        self.await_with_readiness(bounded, operator_reads).await
    }

    /// ADR-0112: may these peers take a live import chain change right now?
    /// Read-only, like [`Self::qualify_rfc8212_import_transition`]; returns one
    /// failure per peer that may not.
    ///
    /// An Established session that did not negotiate Route Refresh cannot be
    /// asked to resend what it already sent, so the change could never be
    /// converged. Hot-applying it anyway and rolling back on the failed
    /// refresh is not a rollback: every UPDATE the session judged under the
    /// candidate chain in between stays accepted. Only that positive answer
    /// rejects. Any other answer keeps the ordinary apply path, whose session
    /// refuses the same change itself ([`ImportPolicyInstall::Change`]) if the
    /// peer comes up without the capability after this probe.
    ///
    /// The probes run concurrently through the shared fan-out bound, so many
    /// stalled sessions cost about one probe deadline per 64 peers rather
    /// than one each.
    ///
    /// [`ImportPolicyInstall::Change`]: rustbgpd_transport::ImportPolicyInstall::Change
    pub(super) async fn qualify_import_changes(
        &mut self,
        peers: &[PeerKey],
        operator_reads: OperatorReadAdmission,
        mut down_imports: Option<&mut BTreeMap<PeerKey, DownImportSample>>,
    ) -> Vec<PolicyApplyFailure> {
        let mut targets = Vec::with_capacity(peers.len());
        let mut probes = Vec::with_capacity(peers.len());
        for peer_key in peers {
            let Some(managed) = self.peers.get(peer_key) else {
                continue;
            };
            let commands = managed.handle().commands_sender();
            targets.push(peer_key);
            probes.push(async move {
                rustbgpd_transport::PeerHandle::query_state_outcome_with(
                    commands,
                    PEER_QUERY_TIMEOUT,
                )
                .await
            });
        }
        let answers = self
            .await_with_readiness(super::bounded_fan_out(probes), operator_reads)
            .await;
        self.drain_readiness_queries().await;
        self.drain_operator_queries(operator_reads).await;
        targets
            .into_iter()
            .zip(answers)
            .filter_map(|(peer_key, state)| {
                // A negotiated projection exists only while Established; the
                // state clause states that rather than relying on it.
                let StateQueryOutcome::State(state) = state else {
                    return None;
                };
                if state.fsm_state != SessionState::Established {
                    if let Some(samples) = down_imports.as_deref_mut() {
                        self.capture_down_import(peer_key, state.flap_count, samples);
                    }
                    return None;
                }
                let negotiated = state.negotiated_session?;
                let refused = if negotiated.import_replay_awaits_end_of_rib {
                    rustbgpd_transport::PeerCommandError::AwaitingEndOfRib
                } else {
                    rustbgpd_transport::PeerCommandError::RouteRefreshUnsupported
                };
                (!negotiated.import_replay_available).then(|| install_refusal(peer_key, &refused))
            })
            .collect()
    }

    fn capture_down_import(
        &self,
        key: &PeerKey,
        flaps: u64,
        samples: &mut BTreeMap<PeerKey, DownImportSample>,
    ) {
        // Qualification serves reads, never a walk event that replaces the
        // probed primary. An unconfirmed incoming chain is not known OLD.
        if let Some(peer) = self.peers.get(key).filter(|p| !p.import_install_unknown) {
            samples.insert(key.clone(), DownImportSample::capture(peer, key, flaps));
        }
    }

    /// Whether `candidate_import` changes the import chain this peer's session
    /// holds, by the same test the per-peer apply uses to decide on a refresh.
    pub(super) fn import_chain_changes(
        &self,
        peer_key: &PeerKey,
        candidate_import: Option<&PolicyChain>,
    ) -> bool {
        self.peers.get(peer_key).is_some_and(|managed| {
            managed.import_install_unknown || managed.import_policy.as_ref() != candidate_import
        })
    }

    /// ADR-0112: qualify every target whose import chain would change, before
    /// the snapshot mutates any peer. An RFC 8212 presence transition takes the
    /// stricter [`Self::qualify_rfc8212_import_transition`]; any other import
    /// change takes [`Self::qualify_import_changes`].
    ///
    /// A multi-peer edit is all-or-nothing on this rule: one unqualified peer
    /// rejects the whole set with zero peers touched, rather than letting the
    /// qualified peers commit and leaving the caller to reason about a partial
    /// fleet. Every unqualified peer is named, so one round trip tells the
    /// operator the full remediation list.
    async fn preflight_import_transitions(
        &mut self,
        targets: &[ResolvedPeerPolicy],
        rib_budget: &mut LazyRibBudget,
        operator_reads: OperatorReadAdmission,
        mut down_imports: Option<&mut BTreeMap<PeerKey, DownImportSample>>,
    ) -> Result<(), PolicyApplyFailure> {
        let mut presence = Vec::new();
        let mut changing = Vec::new();
        for target in targets {
            let peer_key = target.key();
            let import = target.import_policy.as_ref();
            if self.rfc8212_import_presence_transition(&peer_key, import) {
                presence.push(peer_key);
            } else if self.import_chain_changes(&peer_key, import) {
                changing.push(peer_key);
            }
        }
        let transitioning = presence.len() + changing.len();
        if transitioning == 0 {
            return Ok(());
        }

        let mut rejections = Vec::new();
        for peer_key in &presence {
            if let Err(error) = self
                .qualify_rfc8212_import_transition(
                    peer_key,
                    Some(&mut *rib_budget),
                    operator_reads,
                    down_imports.as_deref_mut(),
                )
                .await
            {
                rejections.push(error);
            }
        }
        rejections.extend(
            self.qualify_import_changes(&changing, operator_reads, down_imports)
                .await,
        );
        if rejections.is_empty() {
            info!(
                peers = transitioning,
                "qualified import policy changes for live apply"
            );
            return Ok(());
        }
        let first_code = rejections[0].code;
        let code = if rejections
            .iter()
            .all(|rejection| rejection.code == first_code)
        {
            first_code
        } else if rejections
            .iter()
            .all(|rejection| rejection.code.is_retryable_refusal())
        {
            RuntimeConfigPolicyFailureCode::PreflightBusy
        } else {
            RuntimeConfigPolicyFailureCode::PreflightRejected
        };
        Err(PolicyApplyFailure {
            code,
            message: format!(
                "rejected {} of {} live import policy change(s); no peer was modified: {}",
                rejections.len(),
                transitioning,
                rejections
                    .iter()
                    .map(|rejection| {
                        format!("{}: {}", rejection.code.as_str(), rejection.message)
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            refresh_delivery_began: false,
        })
    }

    pub(super) fn peer_group_policy_only_update(
        &self,
        name: &str,
        definition: &PeerGroupDefinition,
    ) -> bool {
        let Some(existing) = self.current_config.peer_groups.get(name) else {
            return false;
        };
        let next = apply_peer_group_definition(Some(existing), definition.clone());
        let policy_changed = existing.import_policy != next.import_policy
            || existing.export_policy != next.export_policy
            || existing.import_policy_chain != next.import_policy_chain
            || existing.export_policy_chain != next.export_policy_chain;
        if !policy_changed {
            return false;
        }

        let mut existing_non_policy = existing.clone();
        let mut next_non_policy = next;
        existing_non_policy.import_policy.clear();
        existing_non_policy.export_policy.clear();
        existing_non_policy.import_policy_chain.clear();
        existing_non_policy.export_policy_chain.clear();
        next_non_policy.import_policy.clear();
        next_non_policy.export_policy.clear();
        next_non_policy.import_policy_chain.clear();
        next_non_policy.export_policy_chain.clear();
        existing_non_policy == next_non_policy
    }

    #[cfg(test)]
    pub(super) async fn update_runtime_policies(
        &mut self,
        address: IpAddr,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
    ) -> Result<(), String> {
        let Some(peer_key) = self.unique_peer_key_for_address(address) else {
            return Ok(());
        };
        // The test seam is one peer's own commit: there is no later member
        // whose failure could roll it back.
        self.begin_import_retention_scope();
        let result = self
            .update_runtime_policies_in_place(
                peer_key,
                import_policy,
                export_policy,
                rustbgpd_transport::ImportPolicyInstall::Change,
                &mut CleanStateQueryWindow::default(),
            )
            .await;
        match result {
            Ok(()) => self
                .end_import_retention_scope(true)
                .await
                .map_err(|failure| failure.message),
            Err(error) => {
                let _ = self.end_import_retention_scope(false).await;
                Err(error.message)
            }
        }
    }

    /// Forward-apply resolved chains to one live peer with fatal refresh
    /// handling — the seam LAN-341's `hot_update_peer` shares with the
    /// gRPC chain-edit paths (session hot-apply, Route Refresh,
    /// Adj-RIB-Out re-emit, `pending_*` retry carry). It owns no retention
    /// scope: the standalone hot-update entry, cohort, or generation decides
    /// the commit point. `window` is the operation's shared retry allowance.
    pub(super) async fn update_runtime_policies_in_place(
        &mut self,
        peer_key: PeerKey,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        install: rustbgpd_transport::ImportPolicyInstall,
        window: &mut CleanStateQueryWindow,
    ) -> Result<(), PolicyApplyFailure> {
        self.update_runtime_policies_for_peer_key(
            peer_key,
            import_policy,
            export_policy,
            RefreshFailureHandling::Fatal,
            install,
            None,
            false,
            window,
            // A single-peer inline edit, not a walk step. Every production
            // caller is a settlement-owned hot update whose failure fences,
            // so its RIB steps wait for the RIB instead of a fixed deadline.
            None,
            OperatorReadAdmission::Fenced {
                reason: "inline hot updates also restore a rejected generation's session configuration",
            },
            // A restoring hot update's reset is reported by its log line.
            None,
            None,
        )
        .await
    }

    /// Apply resolved import/export chains to a set of live peers, capturing each
    /// peer's prior chains for rollback. On the first per-peer apply failure it
    /// attempts to restore the peers already changed (newest first). A successful
    /// restore leaves nothing mutated; a compound rollback failure is returned
    /// and may leave per-peer retry intent armed. On success it returns the
    /// captured priors — the rollback token a later rollback hands to
    /// [`Self::restore_resolved_policy_snapshot`]. Targets not
    /// currently in `self.peers` (e.g. a dynamic peer that disconnected) are
    /// skipped and absent from the returned priors. Does NOT touch
    /// `current_config`; snapshot staging owns that.
    #[cfg(test)]
    pub(super) async fn apply_resolved_policy_snapshot(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
    ) -> Result<Vec<ResolvedPeerPolicy>, String> {
        self.apply_resolved_policy_snapshot_classified(targets, false)
            .await
            .map_err(|failure| failure.message)
    }

    #[cfg(test)]
    pub(super) async fn apply_resolved_policy_snapshot_classified(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        require_clean_convergence: bool,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        self.apply_resolved_policy_snapshot_with_prestage_reads(
            targets,
            require_clean_convergence,
            OperatorReadAdmission::Fenced {
                reason: "the default snapshot wrapper has no owner admission decision",
            },
        )
        .await
    }

    /// Forward policy and API compensation owners admit reads from preflight on.
    /// Generation compensation decides from earlier restoration results.
    /// Admission travels on the context through probes, acknowledged step
    /// boundaries, and RIB waits, including rollback. Unspecified owners use
    /// the fenced test wrapper above.
    pub(super) async fn apply_resolved_policy_snapshot_with_prestage_reads(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        require_clean_convergence: bool,
        operator_reads: OperatorReadAdmission,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        self.begin_import_retention_scope();
        let outcome = self
            .apply_resolved_policy_snapshot_nested(
                targets,
                require_clean_convergence,
                operator_reads,
            )
            .await;
        match outcome {
            Ok(applied) => {
                self.end_import_retention_scope(true).await?;
                Ok(applied)
            }
            Err(failure) => {
                self.end_import_retention_scope(false).await?;
                Err(failure)
            }
        }
    }

    /// The forward walk without its own retention scope: an outer
    /// transaction (a reload generation, a catalog edit, or a config
    /// transaction) owns the commit point and settles what this records.
    pub(super) async fn apply_resolved_policy_snapshot_nested(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        require_clean_convergence: bool,
        operator_reads: OperatorReadAdmission,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        // A forward walk resets no session it applied; only its
        // compensation can, and that ends the walk in a failure.
        self.apply_resolved_policy_snapshot_as(
            targets,
            require_clean_convergence,
            operator_reads,
            rustbgpd_transport::ImportPolicyInstall::Change,
        )
        .await
        .map(|(captured, _)| captured)
    }

    /// Replay chains captured as running (`priors` of an earlier snapshot)
    /// after a later step of the same transaction failed. Unlike a forward
    /// apply it is not qualified, and never refused for missing Route Refresh:
    /// a peer that reconnected without it while holding the candidate still gets its prior
    /// chain back, and since it cannot be asked to resend its routes under
    /// that chain, its session is reset instead
    /// ([`Self::reset_unrefreshable_restore`]). Returns the chains the
    /// restore replaced and the sessions it reset. A restore that fails
    /// partway is reported as ambiguous, not unwound to the candidate.
    pub(super) async fn restore_resolved_policy_snapshot(
        &mut self,
        priors: Vec<ResolvedPeerPolicy>,
        require_clean_convergence: bool,
        operator_reads: OperatorReadAdmission,
    ) -> Result<RestoredPolicySnapshot, PolicySnapshotFailure> {
        self.apply_resolved_policy_snapshot_as(
            priors,
            require_clean_convergence,
            operator_reads,
            rustbgpd_transport::ImportPolicyInstall::Restore,
        )
        .await
        .map(|(priors, reset_sessions)| RestoredPolicySnapshot {
            priors,
            reset_sessions,
        })
    }

    async fn apply_resolved_policy_snapshot_as(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        require_clean_convergence: bool,
        operator_reads: OperatorReadAdmission,
        install: rustbgpd_transport::ImportPolicyInstall,
    ) -> Result<(Vec<ResolvedPeerPolicy>, Vec<PeerKey>), PolicySnapshotFailure> {
        let snapshot_started = Instant::now();
        let mut phases = PolicySnapshotPhaseTimings {
            total_targets: targets.len(),
            remainder_targets: targets.len(),
            ..PolicySnapshotPhaseTimings::default()
        };
        // From here to the return below the walk owns the actor: its seams
        // serve BFD, link and session events, and a notification that would
        // retire a dynamic peer is held until the walk has ended.
        let owns_actor = self.begin_owned_walk();
        // The forward RIB budget is anchored by the walk itself (see the
        // preflight below); the rollback budget by the first compensation.
        let mut context = PolicySnapshotContext {
            forward: LazyRibBudget::default(),
            forward_labels: BTreeMap::new(),
            preparation_timed_out: false,
            rollback: LazyRibBudget::default(),
            clean_state_window: CleanStateQueryWindow::default(),
            unrefreshed_restores: Vec::new(),
            down_imports: BTreeMap::new(),
            settled_imports: Vec::new(),
            carried_exports: Vec::new(),
            operator_reads,
            install,
            reset_sessions: Vec::new(),
        };
        // Prepare can drain nested collision notices while this snapshot is
        // live. Don't carry its transaction through every enclosing caller.
        let applied = super::boxed(|| {
            self.apply_resolved_policy_snapshot_classified_inner(
                targets,
                require_clean_convergence,
                &mut phases,
                &mut context,
            )
        })
        .await;
        let applied = context.fail_unrefreshed_restores(applied);
        let outcome = self.settle_policy_snapshot(&mut context, applied);
        let service = if owns_actor {
            self.end_owned_walk()
        } else {
            super::OwnedWalkService::default()
        };
        let total_us = elapsed_us(snapshot_started);
        let attributed_us = phases
            .preflight_us
            .saturating_add(phases.cohort_us())
            .saturating_add(phases.authoritative_remainder_apply_us)
            .saturating_add(phases.convergence_check_us);
        info!(
            target = "reload_generation_phase",
            total_targets = phases.total_targets,
            cohort_targets = phases.cohort_targets,
            remainder_targets = phases.remainder_targets,
            refresh_count = phases.refresh_count,
            outcome = if outcome.is_ok() {
                "committed"
            } else {
                "failed"
            },
            authoritative_fallback = phases.authoritative_fallback,
            preflight_us = phases.preflight_us,
            cohort_selection_us = phases.cohort_selection_us,
            cohort_prestage_session_apply_us =
                phases.cohort_prestage_us + phases.cohort_session_apply_us,
            cohort_prestage_us = phases.cohort_prestage_us,
            cohort_session_apply_us = phases.cohort_session_apply_us,
            cohort_rib_transition_us = phases.cohort_rib_transition_us,
            authoritative_remainder_apply_us = phases.authoritative_remainder_apply_us,
            deferred_refresh_dispatch_us = phases.deferred_refresh_dispatch_us,
            convergence_check_us = phases.convergence_check_us,
            total_us,
            unattributed_us = total_us.saturating_sub(attributed_us),
            owned_wait_service_gap_max_us = service.gap_max_us,
            events_served = service.events_served,
            event_service_us = service.service_us,
            "reload generation phase timing"
        );
        let reset_sessions = context.reset_sessions;
        match outcome {
            Ok(applied) => Ok((applied, reset_sessions)),
            // A compensation can reset a session too; the failure names it.
            Err(mut failure) => {
                if !reset_sessions.is_empty() {
                    failure.message = format!(
                        "{}; {}",
                        failure.message,
                        reset_sessions_without_route_refresh(&reset_sessions)
                    );
                }
                Err(failure)
            }
        }
    }

    fn settle_policy_snapshot(
        &mut self,
        context: &mut PolicySnapshotContext,
        mut outcome: Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure>,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        self.retire_settled_exports(&context.carried_exports);
        for (key, import) in &context.settled_imports {
            if !import.still_owns(self, key) {
                if let Some(managed) = self.peers.get_mut(key) {
                    managed.pending_refresh = true;
                    managed.pending_export_apply |= import.owed_export();
                }
                if !matches!(&outcome, Err(failure) if failure.kind == PolicySnapshotFailureKind::CompensationAmbiguous)
                {
                    outcome = Err(PolicySnapshotFailure::ambiguous_code(
                        RuntimeConfigPolicyFailureCode::RollbackPeerGone,
                        format!(
                            "{key}: original import producer no longer owns the neighbor at settlement"
                        ),
                    ));
                }
            }
        }
        // A forward apply only recorded its claims on the manager; the
        // outer operation that owns this walk ends them at its commit point.
        outcome
    }

    /// Mark the start of an explicit outer operation that may collect
    /// retention claims. Inner applies only record; they never open a scope,
    /// so an outer entry is the only thing that settles.
    pub(super) fn begin_import_retention_scope(&mut self) {
        debug_assert!(
            self.import_retention_scope.is_none(),
            "import-retention scopes do not nest; use the inner variant"
        );
        self.import_retention_scope = Some(ImportRetentionScope::Open);
    }

    /// Refuse an edit that changes an export policy while the RIB's queue
    /// stays full for [`PEER_POLICY_UPDATE_TIMEOUT`]. Past this point its
    /// sessions hold the new policy while the RIB command that installs it
    /// waits for room, for up to the owner's whole budget. Called before the
    /// edit's first effect, so a refusal leaves nothing to undo.
    ///
    /// The outer edit waits at most once, however many neighbors or steps it
    /// has: its scope remembers the answer. The queue can fill again
    /// afterwards; the RIB commands themselves then wait as before. An edit
    /// without a scope is not checked here (see
    /// [`Self::set_honor_graceful_shutdown`]), nor is a restore, which must
    /// run whatever the queue holds.
    pub(super) async fn require_rib_room(
        &mut self,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), PolicySnapshotFailure> {
        if self.import_retention_scope != Some(ImportRetentionScope::Open) {
            return Ok(());
        }
        #[cfg(test)]
        {
            self.rib_room_checks += 1;
        }
        let rib_tx = self.rib_tx.clone();
        let failure = match self
            .await_with_readiness_budget(
                async move { rib_tx.reserve().await.is_ok() },
                PEER_POLICY_UPDATE_TIMEOUT,
                operator_reads,
            )
            .await
        {
            Some(true) => {
                self.import_retention_scope = Some(ImportRetentionScope::RibHadRoom);
                return Ok(());
            }
            Some(false) => "RIB manager unavailable".to_string(),
            None => format!(
                "the RIB's queue had no room for {PEER_POLICY_UPDATE_TIMEOUT:?}; retry once it \
                 has drained"
            ),
        };
        Err(PolicySnapshotFailure::rejected_code(
            RuntimeConfigPolicyFailureCode::PreflightBusy,
            format!("export policy change refused before any effect: {failure}"),
        ))
    }

    /// Whether installing `export_policy` on `peer_key` sends the RIB an
    /// export-policy command: the policy differs, or an earlier install or
    /// RIB command is still owed.
    pub(super) fn export_step_owed(
        &self,
        peer_key: &PeerKey,
        export_policy: Option<&PolicyChain>,
    ) -> bool {
        self.peers.get(peer_key).is_some_and(|managed| {
            managed.export_install_unknown
                || managed.pending_export_apply
                || managed.export_policy.as_ref() != export_policy
        })
    }

    /// [`Self::require_rib_room`] for resolved `targets`, which are compared
    /// only while the edit's scope still has to ask.
    pub(super) async fn require_rib_room_for(
        &mut self,
        targets: &[ResolvedPeerPolicy],
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), PolicySnapshotFailure> {
        if self.import_retention_scope == Some(ImportRetentionScope::RibHadRoom) {
            return Ok(());
        }
        if targets
            .iter()
            .any(|target| self.export_step_owed(&target.key(), target.export_policy.as_ref()))
        {
            self.require_rib_room(operator_reads).await?;
        }
        Ok(())
    }

    /// End the outer import-retention scope. A failed operation drops the
    /// tentative claims it collected, since its restores cleared the actors'.
    /// A committed one drains unless a config transaction's persistence
    /// boundary is still ahead.
    pub(super) async fn end_import_retention_scope(
        &mut self,
        committed: bool,
    ) -> Result<(), PolicySnapshotFailure> {
        debug_assert!(self.import_retention_scope.is_some());
        self.import_retention_scope = None;
        if !committed {
            if self.config_snapshot_staged {
                // The transaction owner restores the prior snapshot and
                // settles its exposed retained members after that restore.
                self.discard_pending_import_retention();
                return Ok(());
            }
            return self.rollback_import_retention().await.map_err(|message| {
                PolicySnapshotFailure::ambiguous_code(
                    RuntimeConfigPolicyFailureCode::RollbackPendingDebt,
                    message,
                )
            });
        }
        if self.config_snapshot_staged {
            // The config transaction owns the next persistence boundary; its
            // commit calls `commit_import_retention`.
            return Ok(());
        }
        super::boxed(|| self.commit_import_retention()).await
    }

    /// Settle one neighbor's retained-route purge in an honor fan-out, where
    /// each neighbor is its own commit: nothing after it can restore the prior
    /// chain, so rows that chain accepted must not outlive this step.
    ///
    /// The fan-out owns no import-retention scope, so it must not drain one it
    /// happens to run inside; a config transaction likewise owns the next
    /// boundary.
    async fn settle_honor_import_retention(
        &mut self,
        knob: &'static str,
        peer_key: &PeerKey,
        failures: &mut Vec<(PeerKey, String)>,
    ) {
        if self.import_retention_scope.is_some() || self.config_snapshot_staged {
            return;
        }
        self.pending_import_retention.remove(peer_key);
        if self.collect_retained_import_claim(peer_key) {
            // The selective withdrawal needs the RIB's reply, not just admission
            // to the session FIFO. It shares the fan-out's RIB deadline.
            return;
        }
        let Err(error) = self.settle_import_retention_claim(peer_key).await else {
            return;
        };
        warn!(
            peer = %peer_key.log_name(),
            knob,
            %error,
            "honor knob: policy committed but its retained-route purge was not admitted"
        );
        match failures.iter_mut().find(|(failed, _)| failed == peer_key) {
            Some((_, reason)) => {
                reason.push_str("; purge: ");
                reason.push_str(&error.to_string());
            }
            None => failures.push((peer_key.clone(), format!("purge: {error}"))),
        }
    }

    /// Settle the import changes at this commit and retry earlier unconfirmed
    /// purges. End a retention already bound to the change, or commit its
    /// outstanding replay debt to the live connection. The session orders
    /// the end after its earlier RIB messages in either case.
    ///
    /// Every claim is attempted once. A session that cannot confirm its
    /// ordered end leaves runtime state unknown: the policy edit committed, but
    /// rows it denied may still be advertised. A later in-process commit
    /// retries outstanding claims only if the caller can continue. Owned
    /// generation and durable transaction failures fence for restart.
    pub(super) async fn commit_import_retention(&mut self) -> Result<(), PolicySnapshotFailure> {
        let mut claims = std::mem::take(&mut self.pending_import_retention);
        self.clear_rollback_marks();
        claims.extend(self.outstanding_import_retention.iter().cloned());
        claims.retain(|key| !self.collect_retained_import_claim(key));
        let mut failures = Vec::new();
        self.retry_retained_imports(&mut LazyRibBudget::default(), &mut failures)
            .await;
        let mut unconfirmed: Vec<_> = failures
            .into_iter()
            .map(|(peer, reason)| format!("{peer}: {reason}"))
            .collect();
        for peer_key in claims {
            if let Err(error) = self.settle_import_retention_claim(&peer_key).await {
                unconfirmed.push(format!("{peer_key}: {error}"));
            }
        }
        if unconfirmed.is_empty() {
            return Ok(());
        }
        let message = unconfirmed.join("; ");
        // The typed reply carries only the closed code; keep the peers and
        // the actor's error in the daemon log.
        warn!(
            error = RuntimeConfigPolicyFailureCode::SessionApplyRejected.as_str(),
            detail = %message,
            "policy committed but retained-route purges were not admitted"
        );
        Err(PolicySnapshotFailure::ambiguous_code(
            RuntimeConfigPolicyFailureCode::SessionApplyRejected,
            format!("policy committed but retained-route purges were not admitted: {message}"),
        ))
    }

    /// Decide under the session's replay lock. If commit wins, the session
    /// withholds GR on a later drop. Otherwise the bound supplier may be
    /// this actor (idle notice still queued) or its retired predecessor.
    fn collect_retained_import_claim(&mut self, key: &PeerKey) -> bool {
        let Some(managed) = self.peers.get(key) else {
            return false;
        };
        let through = if managed.is_dynamic {
            managed.handle().commit_import_retention_claim()
        } else {
            // A static takeover can inherit a bound claim or bind the old
            // supplier itself before Established. Only a retired supplier
            // can bypass the session's own ordered purge.
            let Some(through) = managed.handle().take_inherited_import_supplier() else {
                return false;
            };
            Some(through)
        };
        if let Some(through) = through {
            let peer = managed
                .transport_config
                .rib_peer
                .get()
                .expect("a retained connection has a resolved RIB identity");
            self.retention
                .pending_imports
                .insert(key.clone(), (peer, through));
        }
        self.outstanding_import_retention.remove(key);
        true
    }

    /// Snapshot adoption owns only the range edits it just published.
    /// An earlier partial honor step has its own receipt and re-drive;
    /// retrying it here would turn a known partial into a restart.
    pub(super) async fn settle_snapshot_imports(&mut self) -> Result<(), Vec<String>> {
        let mut failures = Vec::new();
        self.settle_retained_imports(&mut LazyRibBudget::default(), &mut failures)
            .await;
        if failures.is_empty() {
            return Ok(());
        }
        Err(failures
            .into_iter()
            .map(|(peer, reason)| format!("{peer}: {reason}"))
            .collect())
    }

    /// Take only this step's claims. Reversing the knob cancels a refusal,
    /// not an unconfirmed withdrawal. A still-live supplier goes through
    /// the normal install again and renews its claim if it refuses again.
    fn take_dynamic_import_retries(&mut self, step: ImportRetry) {
        let due = self
            .retention
            .outstanding_imports
            .extract_if(.., |(_, reason), _| {
                std::mem::discriminant(reason) == std::mem::discriminant(&step)
            });
        for ((key, reason), (peer, through)) in due {
            if reason != step {
                continue;
            }
            if step != ImportRetry::Unconfirmed
                && self.peers.get(&key).is_some_and(|managed| {
                    managed.session_id() == through
                        && !managed.handle().session_end_retention().theirs
                })
            {
                continue;
            }
            // A later edit may already cover more suppliers. Never widen
            // a claim to a reconnect just because it now owns the address.
            let pending = self
                .retention
                .pending_imports
                .entry(key)
                .or_insert((peer, through));
            if pending.0 == peer {
                pending.1 = pending.1.max(through);
            }
        }
    }

    fn record_refused_honor(
        &mut self,
        key: &PeerKey,
        step: ImportRetry,
        error: &PolicyApplyFailure,
    ) {
        if error.refused_without_effect()
            && let Some(managed) = self.peers.get(key).filter(|m| m.is_dynamic)
            && step.applies_to(managed.import_policy.as_ref())
            && let Some(peer) = managed.transport_config.rib_peer.get()
        {
            self.retention
                .outstanding_imports
                .insert((key.clone(), step), (peer, managed.session_id()));
        }
    }

    async fn retry_retained_imports(
        &mut self,
        budget: &mut LazyRibBudget,
        failures: &mut Vec<(PeerKey, String)>,
    ) -> usize {
        self.take_dynamic_import_retries(ImportRetry::Unconfirmed);
        self.settle_retained_imports(budget, failures).await
    }

    /// Also report whether the live external honor fan-out already
    /// counted this address, even if a reconnect now owns it.
    fn retained_import_owner(
        &mut self,
        key: &PeerKey,
        peer: PeerId,
        through: u64,
    ) -> Option<(RetainedImportOwner, bool)> {
        let live = self.peers.get(key);
        let counted = live.is_some_and(|p| p.rfc8212_external);
        let matching = live.filter(|m| m.transport_config.rib_peer.get() == Some(peer));
        if let Some(successor) = matching.filter(|m| !m.is_dynamic) {
            // Static takeovers inherit the stopped supplier's delivery gate.
            // The successor's own FIFO cannot acknowledge its predecessor's ID.
            return Some((
                RetainedImportOwner::Retired(successor.handle().rib_registration_state()),
                counted,
            ));
        }
        if let Some(primary) = matching.filter(|m| m.session_id() == through) {
            // delivered() only covers a tail handed off at task exit.
            // Before then, the actor's own FIFO can still hold the GR.
            return Some((
                RetainedImportOwner::Session(primary.handle().commands_sender()),
                counted,
            ));
        }
        let retained = self
            .retained_dynamic
            .get_mut(key)
            .filter(|r| r.theirs && r.slot.get() == Some(peer))?;
        if retained.check_at.is_some() {
            retained.check_at = Some(tokio::time::Instant::now());
        }
        Some((
            RetainedImportOwner::Retired(retained.retired.0.clone()),
            counted,
        ))
    }

    /// The address may now have a new speaker, and even the same speaker
    /// may have restarted again. Wait for its current teardown tail, but
    /// end only suppliers up to the registration captured by the edit.
    async fn settle_retained_imports(
        &mut self,
        budget: &mut LazyRibBudget,
        failures: &mut Vec<(PeerKey, String)>,
    ) -> usize {
        use rustbgpd_rib::RetainedEnd;

        self.claim_ended_staged_imports();
        let claims = std::mem::take(&mut self.retention.pending_imports);
        if claims.is_empty() {
            return 0;
        }
        let deadline = budget.deadline();
        let mut additional = 0;
        let mut ends = Vec::with_capacity(claims.len());
        for (key, (peer, through)) in claims {
            let Some((owner, counted)) = self.retained_import_owner(&key, peer, through) else {
                continue;
            };
            additional += usize::from(!counted);
            let rib_tx = self.rib_for(&key);
            ends.push(async move {
                let end = async {
                    let (reply, answer) = oneshot::channel();
                    match owner {
                        RetainedImportOwner::Session(commands) => {
                            // timeout_at polls ready work before its timer.
                            // A slot can also free while this batch is suspended.
                            if tokio::time::Instant::now() >= deadline {
                                return Err(walk_budget_spent());
                            }
                            let slot = commands.reserve().await.map_err(|_| {
                                "retention owner exited before withdrawal".to_owned()
                            })?;
                            if tokio::time::Instant::now() >= deadline {
                                return Err(walk_budget_spent());
                            }
                            slot.send(rustbgpd_transport::PeerCommand::EndRetainedThrough {
                                peer,
                                through,
                                reply,
                            });
                        }
                        RetainedImportOwner::Retired(registration) => {
                            registration.delivered().await;
                            admit_rib_command_before(
                                &rib_tx,
                                deadline,
                                RibUpdate::EndRetainedThrough {
                                    peer,
                                    through,
                                    before_redial: None,
                                    reply,
                                },
                            )
                            .await?;
                        }
                    }
                    match answer.await {
                        Ok(RetainedEnd::Ended { .. } | RetainedEnd::Nothing) => Ok(()),
                        Ok(RetainedEnd::Unproven) => {
                            Err("retained route supplier unproven".to_owned())
                        }
                        Err(_) => Err("RIB dropped retained-route end reply".to_owned()),
                    }
                };
                let result = tokio::time::timeout_at(deadline, end)
                    .await
                    .unwrap_or_else(|_| Err(walk_budget_spent()));
                (key, peer, through, result)
            });
        }
        if ends.is_empty() {
            return 0;
        }
        // An earlier answer could postpone rechecking a now-empty slot.
        // Other members of the cancelled batch remain due.
        if let Some(pass) = self.retention.pass.take() {
            pass.answer.abort();
        }
        let results = self
            .await_with_readiness(
                futures::future::join_all(ends),
                OperatorReadAdmission::Served,
            )
            .await;
        // Claims are unique. Only the preceding live fan-out can already
        // have reported a failure for the same peer.
        let live_failures = failures.len();
        for (key, peer, through, result) in results {
            if let Err(reason) = result {
                self.retention
                    .outstanding_imports
                    .insert((key.clone(), ImportRetry::Unconfirmed), (peer, through));
                if let Some((_, detail)) = failures[..live_failures]
                    .iter_mut()
                    .find(|(failed, _)| failed == &key)
                {
                    detail.push_str("; ");
                    detail.push_str(&reason);
                } else {
                    failures.push((key, reason));
                }
            } else {
                self.confirm_retained_end(&key, peer, through);
            }
        }
        additional
    }

    /// Attempt one committed claim. It stays outstanding, for a later commit
    /// to retry, until its end is confirmed.
    async fn settle_import_retention_claim(
        &mut self,
        peer_key: &PeerKey,
    ) -> Result<(), rustbgpd_transport::PeerCommandError> {
        let settled = self.end_import_changed_retention_claim(peer_key).await;
        if settled.is_ok() {
            if let Some(peer) = self.peers.get(peer_key) {
                peer.handle().retained_connection_state().settle_redial();
            }
            self.outstanding_import_retention.remove(peer_key);
        } else {
            self.outstanding_import_retention.insert(peer_key.clone());
        }
        settled
    }

    /// After a transaction rollback restored the prior config, withdraw only
    /// the retained dynamic routes whose session could have accepted the
    /// discarded policy. Members that were already down before the change
    /// drop their forward claim and keep their rows and deadline. Older
    /// committed retries stay outstanding.
    pub(super) async fn rollback_import_retention(&mut self) -> Result<(), String> {
        for key in &self.pending_import_retention {
            if !self.outstanding_import_retention.contains(key)
                && let Some(peer) = self.peers.get(key)
            {
                peer.handle().retained_connection_state().settle_redial();
            }
        }
        self.pending_import_retention.clear();
        self.retention.claim_on_retirement.clear();
        let mut forward = std::mem::take(&mut self.retention.pending_imports);
        let mut exposed = std::collections::BTreeMap::new();
        for (key, retained) in &self.retained_dynamic {
            if !retained.rollback_purge || !retained.theirs {
                continue;
            }
            let claim = retained.slot.get().zip(retained.last_session);
            forward.remove(key);
            let Some(claim) = claim else {
                continue;
            };
            exposed.insert(key.clone(), claim);
        }
        self.clear_rollback_marks();
        self.retention.pending_imports = exposed;
        if self.retention.pending_imports.is_empty() {
            return Ok(());
        }
        let mut failures = Vec::new();
        self.settle_retained_imports(&mut LazyRibBudget::default(), &mut failures)
            .await;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures
                .into_iter()
                .map(|(peer, reason)| format!("{peer}: {reason}"))
                .collect::<Vec<_>>()
                .join("; "))
        }
    }

    /// The transaction never committed. Drop its forward claims here; the
    /// actors settle the restore separately, including any replay still due.
    /// Outstanding claims from earlier committed transactions stay owed.
    pub(super) fn discard_pending_import_retention(&mut self) {
        for key in &self.pending_import_retention {
            if !self.outstanding_import_retention.contains(key)
                && let Some(peer) = self.peers.get(key)
            {
                peer.handle().retained_connection_state().settle_redial();
            }
        }
        self.pending_import_retention.clear();
        self.retention.pending_imports.clear();
        self.retention.claim_on_retirement.clear();
    }

    /// One peer's post-commit purge. A failed delivery is settled only by
    /// positive evidence from the current actor: once its published claim is
    /// gone, the retention it named is ended or superseded. A claim still
    /// published is an unconfirmed apply step.
    async fn end_import_changed_retention_claim(
        &mut self,
        peer_key: &PeerKey,
    ) -> Result<(), rustbgpd_transport::PeerCommandError> {
        let Some(managed) = self.peers.get(peer_key) else {
            return Ok(());
        };
        if managed.handle().commit_import_retention_claim().is_none() {
            return Ok(());
        }
        let commands = managed.handle().commands_sender();
        let (reply_tx, reply_rx) = oneshot::channel();
        let round_trip = async move {
            use rustbgpd_transport::PeerCommandError;
            commands
                .send(rustbgpd_transport::PeerCommand::PurgeImportRetention { reply: reply_tx })
                .await
                .map_err(|_| PeerCommandError::SessionExited)?;
            let lost = |_| PeerCommandError::ReplyDropped;
            if let Some(receipt) = reply_rx.await.map_err(lost)??
                && receipt.await.map_err(lost)? == rustbgpd_rib::RetainedEnd::Unproven
            {
                return Err(PeerCommandError::CommandFailed(
                    "retained route supplier unproven".to_owned(),
                ));
            }
            Ok(())
        };
        let result = match self
            .hot_apply_session_policy(round_trip, None, "purge_import_retention")
            .await
        {
            Ok(()) => Ok(()),
            Err(error) => {
                let settled = self
                    .peers
                    .get(peer_key)
                    .is_none_or(|managed| !managed.handle().capture_import_retention_purge());
                if settled { Ok(()) } else { Err(error) }
            }
        };
        // The caller's edit is past its commit point and a purge changes no
        // session setting, so a read between two purges sees settled state.
        self.drain_operator_queries(OperatorReadAdmission::Served)
            .await;
        result
    }

    /// Record a forward import change's retention claim on the current outer
    /// operation. Nothing is ended here: a later member of the same
    /// transaction can still fail and restore this peer's prior chain, and a
    /// failed transaction drops the claim with its scope instead of purging
    /// rows the restore put back.
    ///
    /// Every changed dynamic member belongs here until the outer commit or
    /// rollback, whether or not its replay has settled: a retirement during
    /// the uncommitted change decides rollback exposure from this membership.
    /// Static members keep recording only a captured claim.
    pub(super) fn record_import_retention(&mut self, claimed: bool, peer_key: &PeerKey) {
        if !claimed {
            return;
        }
        let tracked = self.peers.get(peer_key).is_some_and(|managed| {
            managed.is_dynamic || managed.handle().capture_import_retention_claim()
        });
        if tracked {
            self.pending_import_retention.insert(peer_key.clone());
        }
    }

    /// End rollback exposure for every retained record. The enclosing commit
    /// or rollback, or a superseded stage, owns this boundary.
    pub(super) fn clear_rollback_marks(&mut self) {
        for retained in self.retained_dynamic.values_mut() {
            retained.rollback_purge = false;
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the partitioned policy transaction keeps cohort commit and cross-partition rollback ownership together"
    )]
    async fn apply_resolved_policy_snapshot_classified_inner(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        require_clean_convergence: bool,
        phases: &mut PolicySnapshotPhaseTimings,
        context: &mut PolicySnapshotContext,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        let restore = context.install == rustbgpd_transport::ImportPolicyInstall::Restore;
        // Preparation includes preflight and session setup, even when it
        // rejects before reaching a destination prestage or commit.
        self.operator_read_seam = super::OperatorReadSeam::Prestage;
        // ADR-0112: qualify every import chain change, RFC 8212 presence
        // transitions included, before anything below can touch a peer, so
        // one incapable peer rejects the whole edit rather than being
        // discovered mid-fanout and unwound.
        let preflight_started = Instant::now();
        // The forward RIB budget: the presence proofs below share it as one
        // absolute deadline and it is then reset, so the authoritative walk
        // anchors it at its own first RIB command and renews it after each
        // completed unit. For the walk it bounds a stalled RIB, not the
        // walk's total time.
        if !restore {
            self.validate_targets_local_asn_export(&targets)?;
            let preflight = super::boxed(|| {
                self.preflight_import_transitions(
                    &targets,
                    &mut context.forward,
                    context.operator_reads,
                    require_clean_convergence.then_some(&mut context.down_imports),
                )
            })
            .await;
            phases.preflight_us = elapsed_us(preflight_started);
            preflight
                .map_err(|error| PolicySnapshotFailure::rejected_code(error.code, error.message))?;
            self.require_rib_room_for(&targets, context.operator_reads)
                .await?;
        }
        // The presence proofs share one RIB budget among themselves (excluding
        // session waits).
        // The walks that follow are stall-bounded from their own first RIB
        // command: a budget the preflight anchored would already be spent
        // by the time a long cohort transition hands over to the remainder.
        context.forward = LazyRibBudget::default();
        let total_targets = targets.len();
        let cohort_selection_started = Instant::now();
        let mut imports = BTreeMap::new();
        for target in &targets {
            let key = target.key();
            // A continuously down session has one proof for the entire edit.
            // Restoring C -> B would consume it before B -> A. Export-only
            // steps and repeated installs of the same import chain are safe.
            if let Some(previous) = imports.insert(key, &target.import_policy)
                && !restore
                && previous != &target.import_policy
            {
                let peer = target.key();
                if self.peers.contains_key(&peer) {
                    return Err(PolicySnapshotFailure::rejected_code(
                        RuntimeConfigPolicyFailureCode::PreflightRejected,
                        format!("{peer}: conflicting import chains in one policy change"),
                    ));
                }
            }
        }
        let has_duplicate = imports.len() != total_targets;
        drop(imports);
        if has_duplicate {
            // More than one candidate for a peer: a preflight observation
            // does not identify the incoming chain of each individual step.
            context.down_imports.clear();
            phases.cohort_selection_us = elapsed_us(cohort_selection_started);
            let captured = super::boxed(|| {
                self.apply_resolved_policy_snapshot_authoritatively(
                    targets,
                    context,
                    require_clean_convergence,
                    phases,
                )
            })
            .await?;
            let convergence_started = Instant::now();
            let outcome = super::boxed(|| {
                self.complete_policy_snapshot(captured, context, require_clean_convergence)
            })
            .await;
            phases.convergence_check_us = elapsed_us(convergence_started);
            return outcome;
        }

        let cohort_mask =
            super::boxed(|| self.export_only_policy_cohort_mask(&targets, context.operator_reads))
                .await;
        phases.cohort_selection_us = elapsed_us(cohort_selection_started);
        let cohort_targets = cohort_mask.iter().filter(|&&selected| selected).count();
        phases.cohort_targets = cohort_targets;
        phases.remainder_targets = total_targets - cohort_targets;
        if cohort_targets < 2 {
            // The selected set is too small to execute as a cohort. Report
            // the full authoritative path that actually runs.
            phases.cohort_targets = 0;
            phases.remainder_targets = total_targets;
            let captured = super::boxed(|| {
                self.apply_resolved_policy_snapshot_authoritatively(
                    targets,
                    context,
                    require_clean_convergence,
                    phases,
                )
            })
            .await?;
            let convergence_started = Instant::now();
            let outcome = super::boxed(|| {
                self.complete_policy_snapshot(captured, context, require_clean_convergence)
            })
            .await;
            phases.convergence_check_us = elapsed_us(convergence_started);
            return outcome;
        }

        let cohort = targets
            .iter()
            .zip(&cohort_mask)
            .filter_map(|(target, &selected)| selected.then_some(target))
            .collect::<Vec<_>>();
        let remainder_targets = total_targets - cohort_targets;
        let started = Instant::now();
        info!(
            total_targets,
            cohort_targets, remainder_targets, "partitioned resolved policy snapshot"
        );

        let Some(cohort_result) = super::boxed(|| {
            self.try_apply_export_only_policy_cohort(
                &cohort,
                context,
                require_clean_convergence,
                phases,
                None,
            )
        })
        .await
        else {
            // Defensive invariant fallback: no mutation occurs before this
            // helper returns `None`, so preserve original authoritative order.
            // Report the path that actually executed rather than the cohort
            // mask that selected the attempted fast path.
            phases.cohort_targets = 0;
            phases.remainder_targets = total_targets;
            let captured = super::boxed(|| {
                self.apply_resolved_policy_snapshot_authoritatively(
                    targets,
                    context,
                    require_clean_convergence,
                    phases,
                )
            })
            .await?;
            let convergence_started = Instant::now();
            let outcome = super::boxed(|| {
                self.complete_policy_snapshot(captured, context, require_clean_convergence)
            })
            .await;
            phases.convergence_check_us = elapsed_us(convergence_started);
            return outcome;
        };
        let mut captured = cohort_result?;
        drop(cohort);
        let remainder = targets
            .into_iter()
            .zip(cohort_mask)
            .filter_map(|(target, selected)| (!selected).then_some(target))
            .collect();
        let authoritative_remainder = super::boxed(|| {
            self.apply_resolved_policy_snapshot_authoritatively(
                remainder,
                context,
                require_clean_convergence,
                phases,
            )
        })
        .await;
        match authoritative_remainder {
            Ok(mut remainder_captured) => {
                captured.append(&mut remainder_captured);
                info!(
                    total_targets,
                    cohort_targets,
                    remainder_targets,
                    elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "committed partitioned resolved policy snapshot"
                );
                let convergence_started = Instant::now();
                let outcome = super::boxed(|| {
                    self.complete_policy_snapshot(captured, context, require_clean_convergence)
                })
                .await;
                phases.convergence_check_us = elapsed_us(convergence_started);
                outcome
            }
            Err(remainder_error) => {
                let rollback = super::boxed(|| {
                    self.restore_resolved_policies(captured, context, require_clean_convergence)
                })
                .await;
                let message = match &rollback {
                    Ok(()) => format!(
                        "failed to apply authoritative policy remainder: {}; committed cohort restored",
                        remainder_error.message
                    ),
                    Err(cohort_restore_error) => format!(
                        "failed to apply authoritative policy remainder: {}; restoring committed cohort also failed: {cohort_restore_error}",
                        remainder_error.message
                    ),
                };
                if remainder_error.kind == PolicySnapshotFailureKind::CompensationAmbiguous
                    || rollback.is_err()
                {
                    let code = rollback
                        .as_ref()
                        .err()
                        .map_or(remainder_error.code, |failure| failure.code);
                    Err(PolicySnapshotFailure::ambiguous_code(code, message))
                } else {
                    Err(PolicySnapshotFailure::compensated_code(
                        remainder_error.code,
                        message,
                    ))
                }
            }
        }
    }

    /// A seam between two units of the walk: serve the events it would
    /// otherwise hold ([`Self::serve_owned_walk_events`]). Serving is not
    /// walk progress, so its time is taken out of `budget`, which is never
    /// renewed here.
    pub(super) async fn serve_walk_events(&mut self, budget: &mut LazyRibBudget) {
        let started = tokio::time::Instant::now();
        self.serve_owned_walk_events().await;
        budget.exclude_since(started);
    }

    /// Serve waiting operator reads between finished neighbors without charging
    /// the read service against `budget`.
    async fn drain_operator_queries_excluding(
        &mut self,
        admission: OperatorReadAdmission,
        budget: &mut LazyRibBudget,
    ) {
        let started = tokio::time::Instant::now();
        self.drain_operator_queries(admission).await;
        budget.exclude_since(started);
    }

    async fn complete_policy_snapshot(
        &mut self,
        captured: Vec<CapturedResolvedPolicy>,
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        // A restored peer still owes the refresh its session never accepted.
        // The caller fails the walk with that cause
        // (`PolicySnapshotContext::fail_unrefreshed_restores`).
        let convergence_debt = require_clean_convergence
            && context.unrefreshed_restores.is_empty()
            && captured.iter().any(|captured| {
                let peer_key = captured.policy.key();
                // A positively known-down peer carries the new session chain
                // and owes its install to PeerUp, not to this transaction. Its
                // pending flags are that carried intent, not convergence debt.
                !captured.known_down
                    && self.peers.get(&peer_key).is_some_and(|managed| {
                        // Nor is an earlier refresh this peer can't be asked
                        // for: it is not this walk's work.
                        let inherited =
                            captured.work.import.unchanged && captured.work.import.pending;
                        managed.pending_refresh && !inherited || managed.pending_export_apply
                    })
            });
        if convergence_debt {
            return match self
                .restore_resolved_policies(captured, context, require_clean_convergence)
                .await
            {
                Ok(()) => Err(PolicySnapshotFailure::compensated_code(
                    RuntimeConfigPolicyFailureCode::ConvergenceDebt,
                    "policy mutation retained convergence debt; candidate was fully restored",
                )),
                Err(error) => Err(PolicySnapshotFailure::ambiguous_code(
                    error.code,
                    format!(
                        "policy mutation retained convergence debt and restoration failed: {error}"
                    ),
                )),
            };
        }
        // Only this snapshot can attribute work to its candidate. A later
        // restore receives the prior chains, not an exemption from intervening
        // policy edits or retries (including dataset work).
        Ok(captured
            .into_iter()
            .map(|captured| captured.policy)
            .collect())
    }

    /// Select the largest locally eligible export-only cohort, with a stable
    /// lowest-`PeerKey` tie-break, while preserving caller order inside both
    /// partitions. Only the winning pair is queried for Established state. The
    /// RIB independently revalidates runtime group identity, ownership,
    /// generation, and session state. If fewer than two winning members remain
    /// Established, the caller keeps first-occurrence order rather than
    /// electing a runner-up. A remainder pair can qualify at its own turn.
    pub(super) async fn export_only_policy_cohort_mask(
        &mut self,
        targets: &[ResolvedPeerPolicy],
        operator_reads: OperatorReadAdmission,
    ) -> Vec<bool> {
        let mut selected = vec![false; targets.len()];
        let mut groups: Vec<(usize, usize, PeerKey)> = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            let Some((installed, target_chain)) = self.local_export_only_policy_pair(target) else {
                continue;
            };
            let peer_key = target.key();
            let group = groups.iter().position(|(representative, _, _)| {
                self.local_export_only_policy_pair(&targets[*representative])
                    .is_some_and(|(group_installed, group_target)| {
                        group_installed == installed && group_target == target_chain
                    })
            });
            if let Some(group) = group {
                groups[group].1 = groups[group].1.saturating_add(1);
                if peer_key < groups[group].2 {
                    groups[group].2 = peer_key;
                }
            } else {
                groups.push((index, 1, peer_key));
            }
        }
        let mut winner: Option<(usize, usize, PeerKey)> = None;
        for (representative, count, min_peer_key) in groups {
            if count >= 2
                && winner.as_ref().is_none_or(|(_, best_count, best_key)| {
                    count > *best_count || (count == *best_count && min_peer_key < *best_key)
                })
            {
                winner = Some((representative, count, min_peer_key));
            }
        }
        let Some((representative, _, _)) = winner else {
            return selected;
        };
        let (winning_installed, winning_target) = self
            .local_export_only_policy_pair(&targets[representative])
            .expect("winning cohort representative remains locally eligible");
        let winning_installed = winning_installed.clone();
        let winning_target = winning_target.clone();
        let mut excluded_non_established = 0usize;
        let mut excluded_session_gone = 0usize;
        let mut excluded_state_timeout = 0usize;

        for (index, target) in targets.iter().enumerate() {
            let peer_key = target.key();
            let Some((installed, target_chain)) = self.local_export_only_policy_pair(target) else {
                continue;
            };
            if installed != &winning_installed || target_chain != &winning_target {
                continue;
            }
            let commands = self
                .peers
                .get(&peer_key)
                .expect("locally eligible cohort peer exists")
                .handle()
                .commands_sender();

            let outcome = self
                .await_with_readiness(
                    rustbgpd_transport::PeerHandle::query_state_outcome_with(
                        commands,
                        PEER_QUERY_TIMEOUT,
                    ),
                    operator_reads,
                )
                .await;
            self.drain_readiness_queries().await;
            self.drain_operator_queries(operator_reads).await;
            match outcome {
                StateQueryOutcome::State(state) if state.fsm_state == SessionState::Established => {
                    selected[index] = true;
                }
                StateQueryOutcome::State(_) => {
                    excluded_non_established += 1;
                }
                StateQueryOutcome::SessionGone => {
                    excluded_session_gone += 1;
                }
                StateQueryOutcome::TimedOut => {
                    excluded_state_timeout += 1;
                }
            }
        }

        info!(
            excluded_non_established,
            excluded_session_gone,
            excluded_state_timeout,
            "classified export policy cohort state exclusions"
        );

        selected
    }

    /// Local (no session round-trip) cohort eligibility: the peer exists, its
    /// export chain moves, and no prior retry intent is pending. The import
    /// chain is allowed to move too (LAN-462): cohort setup hot-applies that
    /// delta per member and defers its Route Refresh past the batched RIB
    /// commit, so an import+export reload no longer disqualifies the fleet.
    /// The returned pair stays export-only because only the export move keys
    /// cohort identity — the RIB batch touches nothing else.
    ///
    /// ADR-0112: a member whose RFC 8212 import verdict would move is
    /// disqualified outright. The cohort hot-applies import chains during setup
    /// and defers their Route Refresh past the batched RIB commit, which is a
    /// window a presence transition must not have — its refresh is the whole
    /// convergence, not an optimisation. Sending presence transitions down the
    /// authoritative per-peer path keeps that contract in one place.
    fn local_export_only_policy_pair<'a>(
        &'a self,
        target: &'a ResolvedPeerPolicy,
    ) -> Option<(&'a Option<PolicyChain>, &'a Option<PolicyChain>)> {
        let peer_key = target.key();
        // One batch is one command to one RIB, the global one. A neighbor in
        // a VRF moves by the per-peer command, in the RIB of its VRF.
        if peer_key.vrf.is_some()
            || self.rfc8212_import_presence_transition(&peer_key, target.import_policy.as_ref())
        {
            return None;
        }
        let managed = self.peers.get(&peer_key)?;
        (managed.export_policy != target.export_policy
            && !managed.pending_refresh
            && !managed.pending_export_apply
            && !managed.import_install_unknown
            && !managed.export_install_unknown)
            .then_some((&managed.export_policy, &target.export_policy))
    }

    /// For each target, the index of its `(installed, target)` export pair,
    /// numbered by first occurrence; `None` for a target that is not locally
    /// eligible for a batched RIB step (see
    /// [`Self::local_export_only_policy_pair`]). A peer alone in its pair is
    /// numbered too and goes to the RIB as a batch of one: the batch moves a
    /// unicast member on the shared transition, which costs less than the
    /// per-peer command's full resync. A snapshot naming a peer twice
    /// batches nothing: its replacements are order-dependent.
    fn batched_export_pairs(&self, targets: &[ResolvedPeerPolicy]) -> Vec<Option<usize>> {
        let mut seen = BTreeSet::new();
        if targets.iter().any(|target| !seen.insert(target.key())) {
            return vec![None; targets.len()];
        }
        // The first target of each pair.
        let mut representatives: Vec<usize> = Vec::new();
        targets
            .iter()
            .enumerate()
            .map(|(index, target)| {
                let pair = self.local_export_only_policy_pair(target)?;
                let known = representatives.iter().position(|&representative| {
                    self.local_export_only_policy_pair(&targets[representative]) == Some(pair)
                });
                Some(known.unwrap_or_else(|| {
                    representatives.push(index);
                    representatives.len() - 1
                }))
            })
            .collect()
    }

    /// Unwind a failed authoritative walk: restore every captured prior and
    /// classify the failure by whether that restore was exact.
    async fn fail_authoritative_walk(
        &mut self,
        applied: Vec<CapturedResolvedPolicy>,
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
        address: IpAddr,
        apply_error: &PolicyApplyFailure,
    ) -> PolicySnapshotFailure {
        // A restore is never refused for missing Route Refresh and never
        // unwound, so its failure is ambiguous whatever the failing step. That
        // includes the refusal of a session busy with a full RIB mailbox: it
        // keeps the chain the restore was to remove.
        if context.install == rustbgpd_transport::ImportPolicyInstall::Restore {
            return PolicySnapshotFailure::ambiguous_code(
                apply_error.code,
                format!(
                    "failed to restore the prior policy of {address}: {apply_error}; the \
                     restored chains are left in place"
                ),
            );
        }
        let mut applied = applied;
        // A session that refused its install, or a qualification that refused
        // it first, changed nothing: that target, the last captured, owes no
        // rollback, and with nothing applied before it the walk had no effect.
        if apply_error.refused_without_effect() {
            applied.pop();
            if applied.is_empty() {
                return PolicySnapshotFailure::rejected_code(
                    apply_error.code,
                    format!("failed to apply resolved policy to {address}: {apply_error}"),
                );
            }
        }
        match self
            .restore_resolved_policies(applied, context, require_clean_convergence)
            .await
        {
            Ok(()) => PolicySnapshotFailure::compensated_code(
                apply_error.code,
                format!(
                    "failed to apply resolved policy to {address}: {apply_error}; \
                     already-applied peers restored"
                ),
            ),
            Err(restore_error) => PolicySnapshotFailure::ambiguous_code(
                restore_error.code,
                format!(
                    "failed to apply resolved policy to {address}: {apply_error}; \
                     restoring already-applied peers also failed: {restore_error}"
                ),
            ),
        }
    }

    /// At this pair's turn only, promote its Established members. The
    /// representative's Prepare must succeed before any session switches;
    /// otherwise the ordinary 100-member exposure bound still applies.
    async fn promote_export_pair(
        &mut self,
        members: &mut Vec<ResolvedPeerPolicy>,
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
        applied: &mut Vec<CapturedResolvedPolicy>,
        phases: &mut PolicySnapshotPhaseTimings,
    ) -> Result<Option<std::num::NonZeroU64>, PolicySnapshotFailure> {
        if context.preparation_timed_out
            || members.len() < 2
            || context.install != rustbgpd_transport::ImportPolicyInstall::Change
            || members.iter().any(|target| {
                let key = target.key();
                self.peers.get(&key).is_none_or(|peer| {
                    peer.transport_config.per_client_best
                        || peer.import_policy != target.import_policy
                })
            })
        {
            return Ok(None);
        }
        // The unit groups equal installed and target chains. Never borrow
        // an occupied table on the strength of mutable dataset identity.
        let Some((old, new)) = self.local_export_only_policy_pair(&members[0]) else {
            return Ok(None);
        };
        if old
            .iter()
            .chain(new)
            .any(|chain| chain.compiled().referenced_datasets().next().is_some())
        {
            return Ok(None);
        }
        let selection_started = Instant::now();
        let mask = self
            .export_only_policy_cohort_mask(members, context.operator_reads)
            .await;
        phases.cohort_selection_us += elapsed_us(selection_started);
        let cohort: Vec<_> = members
            .iter()
            .zip(&mask)
            .filter_map(|(target, &selected)| selected.then_some(target))
            .collect();
        let mut release = None;
        let result = Box::pin(self.try_apply_export_only_policy_cohort(
            &cohort,
            context,
            require_clean_convergence,
            phases,
            Some(&mut release),
        ))
        .await;
        self.operator_read_seam = super::OperatorReadSeam::CommitBatches;
        match result {
            None => return Ok(release),
            Some(Ok(priors)) => applied.extend(priors),
            Some(Err(error)) => {
                // The cohort has already unwound itself. Restore only earlier
                // units here; the caller still owns the initial winner.
                if applied.is_empty() {
                    return Err(error);
                }
                let earlier = std::mem::take(applied);
                if let Err(rollback) = self
                    .restore_resolved_policies(earlier, context, require_clean_convergence)
                    .await
                {
                    return Err(PolicySnapshotFailure::ambiguous_code(
                        rollback.code,
                        format!(
                            "{error}; restoring earlier pairs also failed: {rollback}",
                            error = error.message
                        ),
                    ));
                }
                return Err(error);
            }
        }
        let mut selected = mask.into_iter();
        members.retain(|_| !selected.next().expect("one selection per member"));
        context.forward.progressed();
        Ok(None)
    }

    /// Apply targets as units, in the supplied order of each unit's first
    /// target. This is the authoritative transaction used for an
    /// unpartitioned snapshot and for a partition's stable remainder. It
    /// offers each eligible export-only pair one clean transition before
    /// batching any remaining members. No recursive election or retry.
    ///
    /// After promotion, every remaining Established target eligible for a
    /// batched RIB step is planned. The remaining targets of one export
    /// pair run together where the pair's first member stands, in groups of
    /// at most `PAIR_BATCH_MEMBERS`; a peer alone in its pair is a group of
    /// one. A group is one unit: its members' session legs, then their RIB
    /// steps as one batch through the entry point the cohort handoff uses,
    /// so the RIB builds the destination and derives the old-to-new delta
    /// once instead of resyncing a full table per member, then their Route
    /// Refreshes. A member the batch cannot move on that shared transition
    /// comes back and is applied through the paced walk, inside the same
    /// unit. Every other target is a unit of its own, applied whole (session
    /// legs, its `ReplacePeerExportPolicy` RIB step, its Route Refresh): a
    /// target with carried retry intent or an unconfirmed install, an RFC
    /// 8212 presence transition, and every target of a snapshot that names a
    /// peer twice. A session therefore holds the candidate chains ahead of
    /// its RIB step and refresh for one unit, not for the walk, and a
    /// failure has touched only the sessions of the units reached. Every RIB
    /// command of the walk is bounded by the transaction's forward budget,
    /// which the walk renews after each completed step of a unit: the walk
    /// rolls back when a peer fails its step or the RIB completes nothing
    /// for `RIB_BATCH_REPLY_TIMEOUT`, never on elapsed time alone.
    async fn apply_resolved_policy_snapshot_authoritatively(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
        phases: &mut PolicySnapshotPhaseTimings,
    ) -> Result<Vec<CapturedResolvedPolicy>, PolicySnapshotFailure> {
        let started = Instant::now();
        let before = phases.cohort_us();
        let result = self
            .apply_authoritative_units(targets, context, require_clean_convergence, phases)
            .await;
        // Promoted pairs contribute to the original cohort phases, including
        // on failure. Don't also report their time as authoritative work.
        phases.authoritative_remainder_apply_us =
            elapsed_us(started).saturating_sub(phases.cohort_us() - before);
        result
    }

    async fn apply_authoritative_units(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
        phases: &mut PolicySnapshotPhaseTimings,
    ) -> Result<Vec<CapturedResolvedPolicy>, PolicySnapshotFailure> {
        self.operator_read_seam = super::OperatorReadSeam::CommitBatches;
        let pair_of = self.batched_export_pairs(&targets);
        let total_targets = targets.len();
        let mut progress = WalkProgressLog::new();
        if total_targets > 1 {
            info!(targets = total_targets, "authoritative policy walk started");
        }
        // The order rule: units run in the caller's order of each unit's
        // first target. A target that keeps the per-peer command is a unit
        // of its own; the members of an export pair run together, in caller
        // order, where the pair's first member stands.
        let mut units: Vec<(Option<usize>, Vec<ResolvedPeerPolicy>)> = Vec::new();
        for (target, pair) in targets.into_iter().zip(pair_of) {
            match pair.and_then(|pair| units.iter_mut().find(|(unit, _)| *unit == Some(pair))) {
                Some((_, members)) => members.push(target),
                None => units.push((pair, vec![target])),
            }
        }
        // Captured priors, in application order, for peers actually mutated.
        let mut applied: Vec<CapturedResolvedPolicy> = Vec::new();
        for (pair, mut members) in units {
            let release = if pair.is_some() {
                self.promote_export_pair(
                    &mut members,
                    context,
                    require_clean_convergence,
                    &mut applied,
                    phases,
                )
                .await?
            } else {
                None
            };
            if !members.is_empty() {
                let result = self
                    .apply_remaining_policy_unit(
                        (pair, &members),
                        applied,
                        context,
                        require_clean_convergence,
                        &mut phases.refresh_count,
                        (total_targets, &mut progress),
                    )
                    .await;
                // Give the first batch a chance to adopt the staged table.
                // Settle its exact preparation even on failure or a skipped batch.
                if release.is_some() {
                    self.discard_prepared_export_destination(&members[0], release)
                        .await;
                }
                applied = result?;
            }
        }
        Ok(applied)
    }

    /// Grouped batches follow first-member order; ungrouped members go last.
    pub(super) fn planned_update_group_batches(
        planned_len: usize,
        labels: Option<&[String]>,
    ) -> Vec<Vec<usize>> {
        let Some(labels) = labels.filter(|labels| labels.len() == planned_len) else {
            return vec![(0..planned_len).collect()];
        };
        let mut batches: Vec<Vec<usize>> = Vec::new();
        let mut group_labels: Vec<&str> = Vec::new();
        let mut ungrouped: Vec<usize> = Vec::new();
        for (index, label) in labels.iter().enumerate() {
            if label.starts_with("group:") {
                if let Some(position) = group_labels.iter().position(|known| *known == label) {
                    batches[position].push(index);
                } else {
                    group_labels.push(label);
                    batches.push(vec![index]);
                }
            } else {
                ungrouped.push(index);
            }
        }
        if !ungrouped.is_empty() {
            batches.push(ungrouped);
        }
        batches
    }

    /// A singleton or the members not promoted. Each batch completes its
    /// refreshes before the next batch starts, under the same walk budget.
    #[expect(
        clippy::too_many_lines,
        reason = "the walk keeps prior capture, the session legs, the deferred RIB steps and their refreshes in one rollback owner"
    )]
    async fn apply_remaining_policy_unit(
        &mut self,
        (pair, members): (Option<usize>, &[ResolvedPeerPolicy]),
        mut applied: Vec<CapturedResolvedPolicy>,
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
        refresh_count: &mut usize,
        (total_targets, progress): (usize, &mut WalkProgressLog),
    ) -> Result<Vec<CapturedResolvedPolicy>, PolicySnapshotFailure> {
        for group in members.chunks(PAIR_BATCH_MEMBERS) {
            let mut planned: Vec<(&ResolvedPeerPolicy, PolicyRollbackPeerPlan)> = Vec::new();
            for target in group {
                let peer_key = target.key();
                let prior = {
                    let Some(managed) = self.peers.get(&peer_key) else {
                        // Not currently live — skip; absent from returned priors.
                        continue;
                    };
                    CapturedResolvedPolicy {
                        policy: ResolvedPeerPolicy {
                            address: target.address,
                            interface: target.interface.clone(),
                            vrf: target.vrf.clone(),
                            import_policy: managed.import_policy.clone(),
                            export_policy: managed.export_policy.clone(),
                        },
                        session_id: managed.session_id(),
                        work: PriorPolicyWork {
                            export_owner: if managed.pending_export_apply
                                && managed.pending_inbound.is_none()
                            {
                                managed.handle().capture_export_registration(
                                    self.rib_peer_of(&peer_key),
                                    managed.session_id(),
                                )
                            } else {
                                None
                            },
                            import: PriorDirection {
                                unchanged: !managed.import_install_unknown,
                                pending: managed.pending_refresh,
                            },
                            export: PriorDirection {
                                unchanged: !managed.export_install_unknown,
                                pending: managed.pending_export_apply,
                            },
                        },
                        adj_rib_in_may_have_moved: false,
                        changed_import: (require_clean_convergence
                            && context.install == rustbgpd_transport::ImportPolicyInstall::Change
                            && self.import_chain_changes(&peer_key, target.import_policy.as_ref())
                            && !self.owned_walk_holds_task_exit(&peer_key))
                        .then(|| {
                            ChangedImport::capture(managed, &peer_key, self.owned_walk.as_mut())
                        }),
                        known_down: managed.policy_known_down,
                    }
                };
                applied.push(prior);
                let applied_idx = applied.len() - 1;
                let mut plan = None;
                if let Err(apply_error) = self
                    .update_runtime_policies_for_peer_key(
                        peer_key.clone(),
                        target.import_policy.clone(),
                        target.export_policy.clone(),
                        RefreshFailureHandling::Fatal,
                        context.install,
                        pair.map(|_| (applied_idx, &mut plan)),
                        require_clean_convergence,
                        &mut context.clean_state_window,
                        Some(&mut context.forward),
                        context.operator_reads,
                        Some(&mut context.reset_sessions),
                        Some(&mut applied[applied_idx].work),
                    )
                    .await
                    && !context.restored_without_refresh(target.address, &apply_error)
                {
                    // A failure at the Route Refresh step may have left one family
                    // already re-requested under the candidate chain, so this
                    // peer's rollback owes a refresh back even though its forward
                    // apply did not complete.
                    applied[applied_idx].adj_rib_in_may_have_moved =
                        !applied[applied_idx].work.import.unchanged
                            && apply_error.refresh_delivery_began;
                    return Err(self
                        .fail_authoritative_walk(
                            applied,
                            context,
                            require_clean_convergence,
                            target.address,
                            &apply_error,
                        )
                        .await);
                }
                // A planned peer has fired no refresh yet: its flag is set once
                // its deferred refresh step has run.
                applied[applied_idx].adj_rib_in_may_have_moved =
                    !applied[applied_idx].work.import.unchanged && plan.is_none();
                if let Some(plan) = plan {
                    planned.push((target, plan));
                }
                // The apply classified the peer from its state query outcome; its verdict is
                // authoritative for the convergence-debt scan and adds no extra
                // session round trip.
                applied[applied_idx].known_down = self
                    .peers
                    .get(&peer_key)
                    .is_some_and(|managed| managed.policy_known_down);
                // This target completed its session legs, or all of its
                // per-peer apply: the next step is given a full stall
                // timeout of its own.
                context.forward.progressed();
                self.drain_operator_queries(context.operator_reads).await;
                // Between two members' session legs. A member already
                // planned keeps only its key and chains here, no session
                // handle: a handler that replaces its session leaves the
                // batch to skip it and its Route Refresh to probe it again.
                self.serve_walk_events(&mut context.forward).await;
            }
            if !planned.is_empty() {
                let peer_keys: Vec<PeerKey> = planned
                    .iter()
                    .map(|(_, plan)| plan.peer_key.clone())
                    .collect();
                let replacements: Vec<PeerExportPolicyReplacement> = planned
                    .iter()
                    .map(|(target, plan)| PeerExportPolicyReplacement {
                        original_registration: None,
                        peer: self.rib_peer_of(&plan.peer_key),
                        export_policy: target.export_policy.clone(),
                    })
                    .collect();
                if let Err(message) = self
                    .apply_authoritative_batches_by_group(
                        &peer_keys,
                        &replacements,
                        &mut context.forward,
                        context.operator_reads,
                        &mut context.forward_labels,
                    )
                    .await
                {
                    let apply_error = PolicyApplyFailure {
                        code: RuntimeConfigPolicyFailureCode::RibApplyRejected,
                        message,
                        refresh_delivery_began: false,
                    };
                    return Err(self
                        .fail_authoritative_walk(
                            applied,
                            context,
                            require_clean_convergence,
                            peer_keys[0].address,
                            &apply_error,
                        )
                        .await);
                }
                // The group's Route Refreshes follow its own commit, not the
                // pair's or the walk's: until a member's refresh, its `AdjRibIn`
                // holds routes accepted under the old import chain. They are
                // deferred past the RIB step exactly as the cohort defers its
                // members'. A refresh between two groups of one pair is the same
                // event as one between two pairs: the routes it re-admits reach
                // a member still awaiting its batch under the old export chain,
                // and that member's batch then moves it on the delta.
                for (target, plan) in &planned {
                    if plan.refresh_failure.is_some()
                        && !self.adopt_policies_of_held_task_exit(
                            &plan.peer_key,
                            target.import_policy.as_ref(),
                            target.export_policy.as_ref(),
                        )
                        && let Err(apply_error) = self
                            .dispatch_deferred_refresh(
                                &plan.peer_key,
                                context,
                                require_clean_convergence,
                                refresh_count,
                            )
                            .await
                        && !context.restored_without_refresh(plan.peer_key.address, &apply_error)
                    {
                        applied[plan.prior_index].adj_rib_in_may_have_moved =
                            apply_error.refresh_delivery_began;
                        let address = plan.peer_key.address;
                        return Err(self
                            .fail_authoritative_walk(
                                applied,
                                context,
                                require_clean_convergence,
                                address,
                                &apply_error,
                            )
                            .await);
                    }
                    applied[plan.prior_index].adj_rib_in_may_have_moved =
                        plan.refresh_failure.is_some();
                }
                // The refreshes are session round trips, not RIB work: the
                // stall budget must not charge the next unit's RIB step for
                // them, as the per-peer command does not charge its own.
                context.forward.progressed();
            }
            // Every captured target belongs to a completed unit here.
            if let Some(elapsed_ms) = progress.due() {
                info!(
                    targets = total_targets,
                    walked = applied.len(),
                    elapsed_ms,
                    "authoritative policy walk in progress"
                );
            }
            // The unit is complete: nothing of it is in flight.
            self.serve_walk_events(&mut context.forward).await;
        }
        Ok(applied)
    }

    /// Session policy hot-apply bounded by attention time, not wall time. A
    /// restore's session reset is admitted under the same bound
    /// ([`Self::reset_unrefreshable_restore`]).
    ///
    /// The round trip carries no internal timeout;
    /// `await_with_readiness_budget` charges the `PEER_POLICY_UPDATE_TIMEOUT`
    /// budget only while this actor is actually driving the round trip. Wall
    /// time spent servicing interleaved readiness queries is not deducted, so
    /// a probe flood cannot spend a healthy session's deadline for it — the
    /// cohort-setup starvation that halted high-overlap reloads.
    ///
    /// `ticket` is the one the round trip's command carries, if it carries one:
    /// `TimedOut` then proves the session never acts on the command. If the
    /// session claimed it first, its answer follows in that same turn, however
    /// long the turn is, and the manager serves readiness and link changes
    /// until then. A deadline here would leave the installed policy unknown.
    async fn hot_apply_session_policy(
        &mut self,
        round_trip: impl Future<Output = Result<(), rustbgpd_transport::PeerCommandError>>,
        ticket: Option<rustbgpd_transport::CommandTicket>,
        operation: &'static str,
    ) -> Result<(), rustbgpd_transport::PeerCommandError> {
        let mut round_trip = std::pin::pin!(round_trip);
        match self
            .await_with_readiness_budget(
                round_trip.as_mut(),
                PEER_POLICY_UPDATE_TIMEOUT,
                OperatorReadAdmission::Fenced {
                    reason: "500 ms session hot-apply; the per-session step completes before reads resume",
                },
            )
            .await
        {
            Some(result) => result,
            None if ticket.is_some_and(|ticket| !ticket.claim()) => {
                self.await_session_sweep(round_trip).await
            }
            None => Err(rustbgpd_transport::PeerCommandError::TimedOut {
                operation,
                deadline: PEER_POLICY_UPDATE_TIMEOUT,
            }),
        }
    }

    /// Query a post-delivery session state without treating one short actor
    /// miss as session loss. Every peer gets the ordinary 100 ms probe; only a
    /// typed timeout retries, at most once, and every retry shares one
    /// two-second retry allowance for the complete clean-convergence cohort.
    async fn query_clean_session_state(
        &mut self,
        commands: tokio::sync::mpsc::Sender<rustbgpd_transport::PeerCommand>,
        window: &mut CleanStateQueryWindow,
        operator_reads: OperatorReadAdmission,
    ) -> StateQueryOutcome {
        let first = self
            .await_with_readiness(
                rustbgpd_transport::PeerHandle::query_state_outcome_with(
                    commands.clone(),
                    PEER_QUERY_TIMEOUT,
                ),
                operator_reads,
            )
            .await;
        self.drain_readiness_queries().await;
        self.drain_operator_queries(operator_reads).await;
        if !matches!(first, StateQueryOutcome::TimedOut) {
            return first;
        }
        let Some(remaining) = window.remaining_retry_budget() else {
            return StateQueryOutcome::TimedOut;
        };
        let retry_started = tokio::time::Instant::now();
        let retried = self
            .await_with_readiness(
                rustbgpd_transport::PeerHandle::query_state_outcome_with(commands, remaining),
                operator_reads,
            )
            .await;
        window.charge_retry_since(retry_started);
        self.drain_readiness_queries().await;
        self.drain_operator_queries(operator_reads).await;
        retried
    }

    /// Fast path for the dominant reload shape: two or more Established peers
    /// share one export-chain move. Session hot-apply still precedes the RIB
    /// commit, but one batched RIB command lets equivalent clean update-group
    /// members share transition work. A member's import chain may move too
    /// (LAN-462): the changed chain is hot-applied during setup through the
    /// same session command the authoritative per-peer path uses, and its
    /// Route Refresh is deferred until after the batched RIB commit, so an
    /// import+export reload no longer collapses the whole fleet onto the
    /// per-peer authoritative transaction.
    ///
    /// Returning `None` means the whole target set is ineligible and the
    /// caller must use the existing per-peer transaction unchanged. Returning
    /// `Some` means this method owns rollback and has preserved the same prior
    /// token contract as the ordinary path.
    #[expect(
        clippy::too_many_lines,
        reason = "the cohort transaction keeps session apply, RIB commit, and rollback ownership together"
    )]
    async fn try_apply_export_only_policy_cohort(
        &mut self,
        targets: &[&ResolvedPeerPolicy],
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
        phase_timings: &mut PolicySnapshotPhaseTimings,
        release: Option<&mut Option<std::num::NonZeroU64>>,
    ) -> Option<Result<Vec<CapturedResolvedPolicy>, PolicySnapshotFailure>> {
        let remainder = release.is_some();
        if targets.len() < 2 {
            return None;
        }
        let mut peer_keys = Vec::with_capacity(targets.len());
        let mut seen = BTreeSet::new();
        for target in targets {
            let peer_key = target.key();
            if !seen.insert(peer_key.clone()) {
                return None;
            }
            let managed = self.peers.get(&peer_key)?;
            if managed.export_policy == target.export_policy
                || managed.pending_refresh
                || managed.pending_export_apply
                || managed.import_install_unknown
                || managed.export_install_unknown
            {
                return None;
            }
            peer_keys.push(peer_key);
        }

        // Pre-stage the shared destination group in the RIB without the
        // transition fence, so the fenced transition later finds it
        // `Maintained` and skips its full-table staging walk — the dominant
        // share of the reload wall during which queued churn stalls at
        // route-server scale. On refusal the initial cohort can still stage
        // inside the transition. Additional pairs keep the bounded walk
        // instead, before any session has switched.
        //
        // A per-client-best source group is statically excluded from the
        // clean transition and therefore from its prestage (ADR-0126
        // Decision 8): the RIB's `clean_policy_transition_destination`
        // preflight answers `None` for it unconditionally. The registered
        // transport config carries the same classification, so skip the
        // round trip outright instead of parking the reload behind a
        // statically-dead command queued after the RIB's in-flight work.
        // The live round trip is bounded by `RIB_REPLY_TIMEOUT` on the
        // budget clock (readiness servicing is not charged); elapsing
        // degrades to `prestaged = false` on the same best-effort contract.
        let setup_started = Instant::now();
        let prestage_excluded = self
            .peers
            .get(&peer_keys[0])
            .is_some_and(|managed| managed.transport_config.per_client_best);
        let preparation = if prestage_excluded {
            None
        } else {
            next_preparation_id()
        };
        let prestaged = if preparation.is_none() {
            false
        } else {
            let prepared = super::boxed(|| {
                self.prepare_cohort_destination(
                    preparation,
                    self.rib_peer_of(&peer_keys[0]),
                    targets[0].export_policy.clone(),
                    context,
                )
            })
            .await;
            let outcome = match prepared {
                // A timeout can drop an already queued success. The RIB
                // can't see that loss. Settle this batch before any session
                // can refuse the change and skip the cohort altogether.
                None => {
                    self.discard_prepared_export_destination(targets[0], preparation)
                        .await;
                    None
                }
                Some(answer) => answer.ok(),
            };
            // The reply wins a tie with the event seam. Drain once more
            // before capturing the first member's current session.
            self.serve_walk_events(&mut context.forward).await;
            if let Some(release) = release
                && outcome == Some(rustbgpd_rib::update::DestinationPreparation::InventoryRejected)
            {
                use rustbgpd_telemetry::reason_labels::{PacedFallbackCause, PacedJob};
                self.metrics.record_rib_paced_fallback(
                    PacedJob::DestinationPrestage,
                    PacedFallbackCause::InventoryRejected,
                );
                *release = preparation;
                false
            } else {
                outcome.is_some()
            }
        };
        info!(
            cohort_targets = targets.len(),
            prestaged,
            prestage_excluded,
            elapsed_ms = u64::try_from(setup_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "cohort destination prestage round trip"
        );
        phase_timings.cohort_prestage_us += elapsed_us(setup_started);
        if remainder && !prestaged {
            phase_timings.authoritative_fallback = true;
            return None;
        }

        let session_started = Instant::now();
        let mut captured = Vec::with_capacity(targets.len());
        for (target, peer_key) in targets.iter().zip(&peer_keys) {
            // A seam may replace or disable a session, never remove its peer.
            // Even an idle replacement needs the chains for its next Start.
            // The RIB rechecks live registrations before using the staged table.
            let mut prior = {
                let managed = self
                    .peers
                    .get(peer_key)
                    .expect("cohort peer existed after establishment preflight");
                let import_changed = managed.import_policy != target.import_policy;
                CapturedResolvedPolicy {
                    policy: ResolvedPeerPolicy {
                        address: target.address,
                        interface: target.interface.clone(),
                        vrf: target.vrf.clone(),
                        import_policy: managed.import_policy.clone(),
                        export_policy: managed.export_policy.clone(),
                    },
                    session_id: managed.session_id(),
                    work: PriorPolicyWork {
                        export_owner: None,
                        import: PriorDirection {
                            unchanged: !import_changed,
                            pending: false,
                        },
                        export: PriorDirection {
                            unchanged: false,
                            pending: false,
                        },
                    },
                    adj_rib_in_may_have_moved: false,
                    changed_import: (require_clean_convergence
                        && import_changed
                        && context.install == rustbgpd_transport::ImportPolicyInstall::Change
                        && !self.owned_walk_holds_task_exit(peer_key))
                    .then(|| ChangedImport::capture(managed, peer_key, self.owned_walk.as_mut())),
                    // Retain the peer's apply-side classification so rollback
                    // compensation does not treat a positively down member as
                    // convergence debt.
                    known_down: managed.policy_known_down,
                }
            };
            let import_changed = !prior.work.import.unchanged;
            // LAN-462: hot-apply a changed import chain through the same
            // session command the authoritative per-peer path uses
            // (`update_import_policy`), but do NOT fire `soft_reset_in` here —
            // the Route Refresh is deferred until after the cohort RIB commit
            // (see the deferred-refresh phase below for the correctness
            // argument). A member whose task exit the walk holds owes no
            // session step at all.
            let held = self.adopt_policies_of_held_task_exit(
                peer_key,
                target.import_policy.as_ref(),
                target.export_policy.as_ref(),
            );
            let limits = self
                .paired_import_limits
                .get(peer_key)
                .map(|pair| pair.for_install(context.install));
            if held && let Some(limits) = limits {
                self.adopt_held_import_limits(peer_key, limits);
            }
            if import_changed && !held {
                let import_commands = self
                    .peers
                    .get(peer_key)
                    .expect("cohort peer existed before import hot-apply")
                    .handle()
                    .commands_sender();
                let ticket = rustbgpd_transport::CommandTicket::default();
                let import_result = self
                    .hot_apply_session_policy(
                        rustbgpd_transport::PeerHandle::update_import_policy_via(
                            import_commands,
                            target.import_policy.clone(),
                            context.install,
                            limits,
                            ticket.clone(),
                        ),
                        Some(ticket),
                        "update_import_policy",
                    )
                    .await;
                let refused = refused_unchanged(context.install, &import_result);
                if let Err(error) = import_result {
                    if prestaged {
                        self.discard_prepared_export_destination(targets[0], None)
                            .await;
                    }
                    // Nothing was installed: no retry intent is owed, and this
                    // member needs no restore.
                    if refused {
                        captured.push(prior);
                        let refusal = install_refusal(peer_key, &error).at("import");
                        return Some(Err(super::boxed(|| {
                            self.fail_authoritative_walk(
                                captured,
                                context,
                                require_clean_convergence,
                                target.address,
                                &refusal,
                            )
                        })
                        .await));
                    }
                    // Mirror the authoritative forward-import bail: bookkeeping
                    // retains the prior chain so the next call still sees the
                    // delta and retries, and `pending_refresh` carries the
                    // unfired refresh intent across the ambiguous session state
                    // (the command may have installed the new chain before its
                    // reply was lost). The export command was never sent for
                    // this member, so only already-captured peers need
                    // restoring.
                    if let Some(managed) = self.peers.get_mut(peer_key) {
                        managed.pending_refresh = true;
                        managed.import_install_unknown = true;
                    }
                    let prior_restore = super::boxed(|| {
                        self.restore_resolved_policies(captured, context, require_clean_convergence)
                    })
                    .await;
                    return Some(Err(match prior_restore {
                        Ok(()) => PolicySnapshotFailure::ambiguous_code(
                            RuntimeConfigPolicyFailureCode::SessionApplyRejected,
                            format!(
                                "failed to apply resolved policy to {}: import: {error}; already-applied peers restored",
                                target.address
                            ),
                        ),
                        Err(restore_error) => PolicySnapshotFailure::ambiguous_code(
                            restore_error.code,
                            format!(
                                "failed to apply resolved policy to {}: import: {error}; restoring already-applied peers also failed: {restore_error}",
                                target.address
                            ),
                        ),
                    }));
                }
                let managed = self
                    .peers
                    .get_mut(peer_key)
                    .expect("cohort peer existed after import hot-apply");
                managed.import_policy.clone_from(&target.import_policy);
                if let Some(limits) = limits {
                    managed.adopt_import_limits(limits);
                }
                // Refresh follows the cohort RIB step. Record the install
                // now even if its connection has not yet entered retention.
                if context.install == rustbgpd_transport::ImportPolicyInstall::Change {
                    self.record_import_retention(true, peer_key);
                }
                self.drain_operator_queries(context.operator_reads).await;
            }
            let commands = self
                .peers
                .get(peer_key)
                .expect("cohort peer existed before export hot-apply")
                .handle()
                .commands_sender();
            let apply_result = if held {
                Ok(())
            } else {
                let ticket = rustbgpd_transport::CommandTicket::default();
                self.hot_apply_session_policy(
                    rustbgpd_transport::PeerHandle::update_export_policy_via(
                        commands,
                        target.export_policy.clone(),
                        ticket.clone(),
                    ),
                    Some(ticket),
                    "update_export_policy",
                )
                .await
            };
            let refused = refused_unchanged(context.install, &apply_result);
            if let Err(error) = apply_result {
                if prestaged {
                    self.discard_prepared_export_destination(targets[0], None)
                        .await;
                }
                // Only an import chain this member took is left to restore.
                prior.work.export.unchanged = refused;
                if refused && !import_changed {
                    captured.push(prior);
                    let refusal = install_refusal(peer_key, &error).at("export");
                    return Some(Err(super::boxed(|| {
                        self.fail_authoritative_walk(
                            captured,
                            context,
                            require_clean_convergence,
                            target.address,
                            &refusal,
                        )
                    })
                    .await));
                }
                // A missing export acknowledgement can mean NEW reached
                // registration. The shared restore must then cover the RIB as
                // well as both session chains.
                //
                // A restore's prior chains are the candidate it is removing,
                // so a failed restore reasserts neither: the failing member's
                // export install stays unknown and the outcome is ambiguous.
                let restoring = context.install == rustbgpd_transport::ImportPolicyInstall::Restore;
                let include_in_restore = !restoring
                    && matches!(
                        error,
                        rustbgpd_transport::PeerCommandError::TimedOut { .. }
                            | rustbgpd_transport::PeerCommandError::ReplyDropped
                    );
                let failing_restore = if restoring {
                    Err(format!(
                        "{} export restore failed and is not unwound",
                        target.address
                    ))
                } else if include_in_restore {
                    Ok(())
                } else {
                    let restore_commands = self
                        .peers
                        .get(peer_key)
                        .expect("cohort peer existed while restoring failed export hot-apply")
                        .handle()
                        .commands_sender();
                    let ticket = rustbgpd_transport::CommandTicket::default();
                    self.hot_apply_session_policy(
                        rustbgpd_transport::PeerHandle::update_export_policy_via(
                            restore_commands,
                            prior.policy.export_policy.clone(),
                            ticket.clone(),
                        ),
                        Some(ticket),
                        "update_export_policy",
                    )
                    .await
                    .map_err(|restore_error| {
                        format!("{} session restore failed: {restore_error}", target.address)
                    })
                };
                if !refused
                    && (include_in_restore || failing_restore.is_err())
                    && let Some(managed) = self.peers.get_mut(peer_key)
                {
                    managed.export_install_unknown = true;
                }
                // LAN-462: the failing member's import chain was already
                // acknowledged (and bookkeeping advanced) during setup, so
                // reassert its prior import chain too, unwinding in reverse
                // of the import-then-export forward order. The shared restore
                // does both for a member it covers.
                let failing_import_restore = if import_changed && !restoring && !include_in_restore
                {
                    let restore_limits = self.paired_import_limits.get(peer_key).map(|pair| {
                        pair.for_install(rustbgpd_transport::ImportPolicyInstall::Restore)
                    });
                    let import_restore_commands = self
                        .peers
                        .get(peer_key)
                        .expect("cohort peer existed while restoring acked import hot-apply")
                        .handle()
                        .commands_sender();
                    let ticket = rustbgpd_transport::CommandTicket::default();
                    match self
                        .hot_apply_session_policy(
                            rustbgpd_transport::PeerHandle::update_import_policy_via(
                                import_restore_commands,
                                prior.policy.import_policy.clone(),
                                rustbgpd_transport::ImportPolicyInstall::Restore,
                                restore_limits,
                                ticket.clone(),
                            ),
                            Some(ticket),
                            "update_import_policy",
                        )
                        .await
                    {
                        Ok(()) => {
                            let managed = self
                                .peers
                                .get_mut(peer_key)
                                .expect("cohort peer existed after import restore");
                            managed
                                .import_policy
                                .clone_from(&prior.policy.import_policy);
                            if let Some(limits) = restore_limits {
                                managed.adopt_import_limits(limits);
                            }
                            // The session ran the NEW import chain from the
                            // setup hot-apply until this reassert, so routes
                            // accepted in that window sit in Adj-RIB-In/LocRib
                            // evaluated under the wrong chain. Reconcile it the
                            // way the deferred-refresh phase does: fire the
                            // refresh now when Established, otherwise arm
                            // `pending_refresh` for the retry pipeline. A
                            // session that reconnected without Route Refresh
                            // since accepting the new chain is reset instead
                            // ([`Self::reset_unrefreshable_restore`]).
                            let refresh_commands = self
                                .peers
                                .get(peer_key)
                                .expect("cohort peer existed after import restore")
                                .handle()
                                .commands_sender();
                            let established = self
                                .await_with_readiness(
                                    rustbgpd_transport::PeerHandle::query_state_with(
                                        refresh_commands,
                                        PEER_QUERY_TIMEOUT,
                                    ),
                                    OperatorReadAdmission::Fenced {
                                        reason: "100 ms state probe while unwinding a failed cohort export apply",
                                    },
                                )
                                .await
                                .is_some_and(|state| state.fsm_state == SessionState::Established);
                            self.drain_readiness_queries().await;
                            let refreshed = established
                                && {
                                    let refreshed = self
                                        .send_policy_refresh(
                                            peer_key,
                                            true,
                                            None,
                                            OperatorReadAdmission::Fenced {
                                                reason: "the failed member's chains and bookkeeping can disagree until its restore settles",
                                            },
                                        )
                                        .await;
                                    match self
                                        .reset_unrefreshable_restore(
                                            peer_key,
                                            refreshed,
                                            &mut context.reset_sessions,
                                        )
                                        .await
                                    {
                                        Ok(()) => true,
                                        Err(refresh_failure) => {
                                            warn!(
                                                peer = %peer_key,
                                                error = %refresh_failure.error,
                                                "post-reassert route refresh failed after cohort export apply failure; arming pending refresh"
                                            );
                                            false
                                        }
                                    }
                                };
                            if refreshed {
                                Ok(())
                            } else {
                                if let Some(managed) = self.peers.get_mut(peer_key) {
                                    managed.pending_refresh = true;
                                }
                                Err(format!(
                                    "{} import restore left Route Refresh debt",
                                    target.address
                                ))
                            }
                        }
                        Err(restore_error) => {
                            // Cross-side carry (the authoritative bail
                            // discipline): the session may hold either chain,
                            // bookkeeping stays on the new one so a retry sees
                            // the delta, and `pending_refresh` keeps the
                            // unfired refresh intent armed.
                            if let Some(managed) = self.peers.get_mut(peer_key) {
                                managed.pending_refresh = true;
                                managed.import_install_unknown = true;
                            }
                            Err(format!(
                                "{} import restore failed: {restore_error}",
                                target.address
                            ))
                        }
                    }
                } else {
                    Ok(())
                };
                if include_in_restore {
                    captured.push(prior);
                }
                let prior_restore = super::boxed(|| {
                    self.restore_resolved_policies(captured, context, require_clean_convergence)
                })
                .await;
                let prior_restore_code = prior_restore.as_ref().err().map(|error| error.code);
                let prior_restore = prior_restore.map_err(|error| error.to_string());
                let restore_error = [failing_restore, failing_import_restore, prior_restore]
                    .into_iter()
                    .filter_map(Result::err)
                    .reduce(|folded, error| format!("{folded}; {error}"));
                return Some(Err(match restore_error {
                    None => PolicySnapshotFailure::compensated_code(
                        RuntimeConfigPolicyFailureCode::SessionApplyRejected,
                        format!(
                            "failed to apply resolved policy to {}: export: {error}; already-applied peers restored",
                            target.address
                        ),
                    ),
                    Some(restore_error) => PolicySnapshotFailure::ambiguous_code(
                        prior_restore_code
                            .unwrap_or(RuntimeConfigPolicyFailureCode::RollbackSessionRejected),
                        format!(
                            "failed to apply resolved policy to {}: export: {error}; restoring already-applied peers also failed: {restore_error}",
                            target.address
                        ),
                    ),
                }));
            }
            self.peers
                .get_mut(peer_key)
                .expect("cohort peer existed after export hot-apply")
                .export_policy
                .clone_from(&target.export_policy);
            // A move of the import gauge never comes here
            // ([`Self::local_export_only_policy_pair`]).
            self.refresh_rfc8212_policy_metrics(peer_key);
            captured.push(prior);
            if remainder {
                context.forward.progressed();
            }
            self.drain_operator_queries(context.operator_reads).await;
            // Between two members: no handler removes a peer, so the
            // members still to set up stay in the table.
            self.serve_walk_events(&mut context.forward).await;
            if captured.len() % COHORT_SETUP_PROGRESS_INTERVAL == 0
                || captured.len() == targets.len()
            {
                info!(
                    applied = captured.len(),
                    cohort_targets = targets.len(),
                    elapsed_ms =
                        u64::try_from(setup_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "cohort session hot-apply progress"
                );
            }
            self.drain_readiness_queries().await;
        }
        phase_timings.cohort_session_apply_us += elapsed_us(session_started);

        let rib_transition_started = Instant::now();
        let replacements: Vec<_> = targets
            .iter()
            .map(|target| PeerExportPolicyReplacement {
                original_registration: None,
                peer: self.rib_peer_of(&target.key()),
                export_policy: target.export_policy.clone(),
            })
            .collect();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.operator_read_seam = super::OperatorReadSeam::ForwardTransition;
        // Admission to a full RIB lane serves reads on the same terms as the
        // transition's reply wait below.
        let observation = self
            .reload_policy_batches
            .as_ref()
            .map(|b| b.begin(&self.metrics));
        let command = RibUpdate::ReplacePeerExportPolicies {
            preparation: preparation.filter(|_| prestaged).map(|id| {
                if context.install == rustbgpd_transport::ImportPolicyInstall::Restore {
                    CohortPreparation::Restore(id)
                } else {
                    CohortPreparation::Initial(id)
                }
            }),
            replacements: replacements.clone(),
            reply: reply_tx,
        };
        let mut cohort_result = super::boxed(|| {
            self.await_export_policy_cohort_rib_reply(
                command,
                reply_rx,
                context.operator_reads,
                remainder.then(|| context.forward.deadline()),
            )
        })
        .await;
        // Do not release the captured priors or repeat any session work.
        // Even if the RPC went away, this owner awaits the fresh RIB command
        // or restores the entire original cohort, including its sent prefix.
        let mut prepared_id = preparation.filter(|_| prestaged);
        let mut start = 0;
        if let Ok(ExportPolicyCohortOutcome::Yielded { first, exemplar }) = cohort_result {
            start = replacements
                .iter()
                .position(|r| r.peer == first)
                .expect("the RIB returned a member of this cohort");
            prepared_id = next_preparation_id();
            cohort_result = super::boxed(|| {
                self.resume_export_cohort(
                    &replacements[start..],
                    exemplar,
                    prepared_id,
                    context,
                    remainder,
                )
            })
            .await;
        }
        let replacements = &replacements[start..];
        let batch_keys = &peer_keys[start..];
        if cohort_result.is_ok()
            && let Some((b, stamp)) = self.reload_policy_batches.as_ref().zip(observation)
        {
            b.acknowledged(&self.metrics, stamp, "clean");
        }
        let rib_result = match cohort_result {
            Ok(ExportPolicyCohortOutcome::Committed) => Ok(()),
            Ok(ExportPolicyCohortOutcome::Yielded { .. }) => {
                Err("RIB yielded a resumed cohort".into())
            }
            Ok(ExportPolicyCohortOutcome::CommittedExcept {
                peers,
                prepared_batch,
            }) => {
                prepared_id = None;
                self.operator_read_seam = super::OperatorReadSeam::CommitBatches;
                let outcome = self
                    .walk_paced_export_policies(
                        batch_keys,
                        replacements,
                        &peers,
                        &mut LazyRibBudget::default(),
                        context.operator_reads,
                    )
                    .await;
                if let Some(batch) = prepared_batch {
                    self.discard_prepared_export_destination(targets[0], Some(batch))
                        .await;
                }
                outcome
            }
            Ok(ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { prepared_batch }) => {
                phase_timings.authoritative_fallback = true;
                let settle_after = if let Some(batch) = prepared_batch {
                    prepared_id = None;
                    Some(batch)
                } else {
                    // Keep the initial handoff's ordered discard when the RIB
                    // did not hand a prepared destination forward. After a cut
                    // the destination is live: settle only the suffix's proof,
                    // once, even if the authoritative batch then fails.
                    if let Some(id) = prepared_id.take() {
                        self.discard_prepared_export_destination(
                            targets[start],
                            (start != 0).then_some(id),
                        )
                        .await;
                    }
                    None
                };
                // A refused promotion still bounds each synchronous RIB
                // command. The session legs have already run exactly once.
                let width = if remainder {
                    PAIR_BATCH_MEMBERS
                } else {
                    replacements.len()
                };
                let mut budget = LazyRibBudget::default();
                let mut result = Ok(());
                for (keys, batch) in batch_keys.chunks(width).zip(replacements.chunks(width)) {
                    result = super::boxed(|| {
                        self.apply_authoritative_batches_by_group(
                            keys,
                            batch,
                            &mut budget,
                            context.operator_reads,
                            &mut context.forward_labels,
                        )
                    })
                    .await;
                    if result.is_err() {
                        break;
                    }
                }
                if let Some(batch) = settle_after {
                    self.discard_prepared_export_destination(targets[start], Some(batch))
                        .await;
                }
                result
            }
            Err(error) => Err(error),
        };
        phase_timings.cohort_rib_transition_us += elapsed_us(rib_transition_started);
        if let Err(error) = rib_result {
            if let Some(id) = prepared_id {
                self.discard_prepared_export_destination(targets[0], Some(id))
                    .await;
            }
            let rollback = super::boxed(|| {
                self.restore_resolved_policies(captured, context, require_clean_convergence)
            })
            .await;
            return Some(Err(match rollback {
                Ok(()) => PolicySnapshotFailure::compensated_code(
                    RuntimeConfigPolicyFailureCode::RibApplyRejected,
                    format!(
                        "failed to update export policy cohort: {error}; already-applied peers restored"
                    ),
                ),
                Err(restore_error) => PolicySnapshotFailure::ambiguous_code(
                    restore_error.code,
                    format!(
                        "failed to update export policy cohort: {error}; restoring already-applied peers also failed: {restore_error}"
                    ),
                ),
            }));
        }

        // LAN-462: fire the deferred Route Refresh for members whose import
        // chain moved, now that the cohort RIB commit (or its authoritative
        // handoff) succeeded. Correctness: the window where the session runs
        // the new import chain while Adj-RIB-In still holds routes accepted
        // under the old one already exists today in the authoritative
        // per-peer path, between the import hot-apply and the peer's refresh
        // answer; deferring the refresh past the commit only lengthens that
        // window by seconds and converges identically once the peer
        // re-sends. The re-ingest is output-neutral whenever the import
        // change does not alter stored routes (LocRib suppresses
        // interned-attr-equal replacements). Members whose import chain was
        // unchanged get no refresh at all, exactly as today.
        let deferred_refresh_started = Instant::now();
        // Catch any exit since the last seam before probing the first member.
        self.serve_walk_events(&mut context.forward).await;
        for (index, (target, peer_key)) in targets.iter().zip(&peer_keys).enumerate() {
            let import_changed = !captured[index].work.import.unchanged;
            if import_changed
                && !self.adopt_policies_of_held_task_exit(
                    peer_key,
                    target.import_policy.as_ref(),
                    target.export_policy.as_ref(),
                )
                && let Err(failure) = super::boxed(|| {
                    self.dispatch_deferred_refresh(
                        peer_key,
                        context,
                        require_clean_convergence,
                        &mut phase_timings.refresh_count,
                    )
                })
                .await
                && !context.restored_without_refresh(target.address, &failure)
            {
                // This member's own refresh failed at the refresh step, so an
                // earlier family may already have been requested under the
                // candidate chain and its rollback owes a refresh back. Later
                // members keep the flag false: no refresh was ever fired for
                // them. Their sessions have been running the new import chain
                // since the setup hot-apply, so the restore reasserts the
                // prior chain and its Route Refresh must succeed for the
                // rollback to be exact.
                captured[index].adj_rib_in_may_have_moved = failure.refresh_delivery_began;
                let rollback = super::boxed(|| {
                    self.restore_resolved_policies(captured, context, require_clean_convergence)
                })
                .await;
                return Some(Err(match rollback {
                    Ok(()) => PolicySnapshotFailure::compensated_code(
                        failure.code,
                        format!(
                            "failed to apply resolved policy to {}: {failure}; already-applied peers restored",
                            target.address
                        ),
                    ),
                    Err(restore_error) => PolicySnapshotFailure::ambiguous_code(
                        restore_error.code,
                        format!(
                            "failed to apply resolved policy to {}: {failure}; restoring already-applied peers also failed: {restore_error}",
                            target.address
                        ),
                    ),
                }));
            }
            captured[index].adj_rib_in_may_have_moved = import_changed;
            self.serve_walk_events(&mut context.forward).await;
        }
        phase_timings.deferred_refresh_dispatch_us += elapsed_us(deferred_refresh_started);
        Some(Ok(captured))
    }

    /// Fire one peer's Route Refresh after the RIB step it was deferred past
    /// has committed. The session is probed again first, since the RIB step
    /// may have taken a long time.
    ///
    /// A failed refresh arms `pending_refresh` and is fatal, exactly as on
    /// the per-peer path; a restore resets a session that cannot be
    /// refreshed instead ([`Self::reset_unrefreshable_restore`]). A
    /// positively known-down peer owes nothing: its
    /// `AdjRibIn` is empty until `PeerUp` installs the accepted session
    /// chain. Under `require_clean_convergence` an ambiguous observation
    /// (`SessionGone` / `TimedOut`) fails closed, as it cannot prove the
    /// session kept the edit. Otherwise the refresh itself can answer a
    /// missed probe. Only a positive down state skips the request.
    async fn dispatch_deferred_refresh(
        &mut self,
        peer_key: &PeerKey,
        context: &mut PolicySnapshotContext,
        require_clean_convergence: bool,
        refresh_count: &mut usize,
    ) -> Result<(), PolicyApplyFailure> {
        let Some(commands) = self
            .peers
            .get(peer_key)
            .map(|managed| managed.handle().commands_sender())
        else {
            return Ok(());
        };
        let state = if require_clean_convergence {
            self.query_clean_session_state(
                commands,
                &mut context.clean_state_window,
                context.operator_reads,
            )
            .await
        } else {
            self.await_with_readiness(
                rustbgpd_transport::PeerHandle::query_state_outcome_with(
                    commands,
                    PEER_QUERY_TIMEOUT,
                ),
                context.operator_reads,
            )
            .await
        };
        self.drain_readiness_queries().await;
        let arm_pending_refresh = |manager: &mut Self| {
            if let Some(managed) = manager.peers.get_mut(peer_key) {
                managed.pending_refresh = true;
            }
        };
        let missed = match state {
            StateQueryOutcome::State(state) if state.fsm_state == SessionState::Established => {
                false
            }
            StateQueryOutcome::State(_) => {
                if !require_clean_convergence {
                    arm_pending_refresh(self);
                }
                return Ok(());
            }
            StateQueryOutcome::SessionGone | StateQueryOutcome::TimedOut
                if require_clean_convergence =>
            {
                arm_pending_refresh(self);
                return Err(PolicyApplyFailure {
                    code: if matches!(state, StateQueryOutcome::SessionGone) {
                        RuntimeConfigPolicyFailureCode::StateSessionGone
                    } else {
                        RuntimeConfigPolicyFailureCode::StateRetryExhausted
                    },
                    message: "Route Refresh target state was not provably Established".to_string(),
                    refresh_delivery_began: false,
                });
            }
            StateQueryOutcome::SessionGone | StateQueryOutcome::TimedOut => true,
        };
        *refresh_count += 1;
        match self
            .request_policy_refresh(
                peer_key,
                missed,
                // A peer that already owes a refresh never has it deferred
                // (`local_export_only_policy_pair`).
                Some(context.install),
                &mut context.clean_state_window,
                context.operator_reads,
                &mut context.reset_sessions,
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(failure) => {
                arm_pending_refresh(self);
                if missed && failure.session == super::lifecycle::SoftResetSession::Ending {
                    return Ok(());
                }
                Err(PolicyApplyFailure {
                    code: RuntimeConfigPolicyFailureCode::RouteRefreshRejected,
                    message: format!("route refresh: {}", failure.error),
                    refresh_delivery_began: failure.delivery_began,
                })
            }
        }
    }

    /// The session checks Established and negotiation at command handling.
    /// A missed state read is not evidence that its accepted routes are gone.
    /// It does show a slow session, so that request gets the retry from the
    /// operation's shared allowance that a missed strict state check gets.
    ///
    /// `changed` is the install of a changed import chain that the refresh is
    /// for. None: an earlier change left it owed. If the peer can't be asked for
    /// it, it then stays owed and is only reported: a failure would refuse or
    /// undo every later change, also to other neighbors, and a restore would
    /// reset a session it didn't touch.
    async fn request_policy_refresh(
        &mut self,
        peer: &PeerKey,
        missed: bool,
        changed: Option<rustbgpd_transport::ImportPolicyInstall>,
        window: &mut CleanStateQueryWindow,
        operator_reads: OperatorReadAdmission,
        reset_sessions: &mut Vec<PeerKey>,
    ) -> Result<(), super::lifecycle::SoftResetFailure> {
        let refreshed = if missed {
            let deadline = tokio::time::Instant::now() + super::PEER_LIFECYCLE_COMMAND_TIMEOUT;
            self.send_policy_refresh_with_retry(peer, true, Some(deadline), window, operator_reads)
                .await
        } else {
            self.send_policy_refresh(peer, true, None, operator_reads)
                .await
        };
        if changed.is_none()
            && let Err(failure) = &refreshed
            && failure.session == super::lifecycle::SoftResetSession::Unsupported
        {
            warn!(
                %peer,
                error = %failure.error,
                "routes from before an earlier import policy change may still be accepted under \
                 the old policy; reset the session to apply the installed policy to them"
            );
            if let Some(managed) = self.peers.get_mut(peer) {
                managed.pending_refresh = true;
            }
            return Ok(());
        }
        if changed == Some(rustbgpd_transport::ImportPolicyInstall::Restore) {
            self.reset_unrefreshable_restore(peer, refreshed, reset_sessions)
                .await
        } else {
            refreshed
        }
    }

    /// A restored import chain whose Route Refresh the session answered
    /// `Unsupported`: the peer did not negotiate Route Refresh, so it cannot
    /// be asked to resend the routes it sent while the session held the chain
    /// being removed. The session has already acknowledged the restored
    /// chain and keeps it across a reconnect, so an administrative reset
    /// (Cease/Administrative Reset, sent as a Hard Reset when the peer
    /// negotiated it) makes the peer resend every route under that chain.
    /// Every other refresh outcome is returned unchanged.
    ///
    /// The actor waits only for the session's command queue to admit the
    /// reset, under the session hot-apply bound
    /// ([`Self::hot_apply_session_policy`]), never for the NOTIFICATION, the
    /// close or the reconnect. A reset
    /// that is not admitted leaves the session holding what it accepted, so
    /// it is returned as a failure on a session that may still be up.
    async fn reset_unrefreshable_restore(
        &mut self,
        peer_key: &PeerKey,
        refreshed: Result<(), super::lifecycle::SoftResetFailure>,
        reset_sessions: &mut Vec<PeerKey>,
    ) -> Result<(), super::lifecycle::SoftResetFailure> {
        let failure = match refreshed {
            Err(failure) if failure.session == super::lifecycle::SoftResetSession::Unsupported => {
                failure
            }
            other => return other,
        };
        let not_admitted = match self
            .peers
            .get(peer_key)
            .map(|managed| managed.handle().commands_sender())
        {
            None => "the peer is no longer managed".to_string(),
            Some(commands) => {
                let reset = rustbgpd_transport::PeerCommand::AdministrativeReset {
                    reason: Some(rustbgpd_wire::notification::encode_shutdown_communication(
                        RESTORE_RESET_COMMUNICATION,
                    )),
                };
                // Queue admission only, under the session hot-apply bound.
                match self
                    .hot_apply_session_policy(
                        async move {
                            commands
                                .send(reset)
                                .await
                                .map_err(|_| rustbgpd_transport::PeerCommandError::SessionExited)
                        },
                        None,
                        "administrative reset",
                    )
                    .await
                {
                    Ok(()) => {
                        warn!(
                            peer = %peer_key,
                            reason = "route_refresh_unsupported",
                            "restored the prior import policy; reset the session because the peer \
                             did not negotiate Route Refresh, so it resends its routes under the \
                             restored policy"
                        );
                        reset_sessions.push(peer_key.clone());
                        return Ok(());
                    }
                    Err(error) => error.to_string(),
                }
            }
        };
        Err(super::lifecycle::SoftResetFailure {
            error: rustbgpd_api::peer_types::PeerLifecycleError::Internal(format!(
                "{}; the session reset that would make the peer resend its routes under the \
                 restored import policy was not admitted: {not_admitted}",
                failure.error
            )),
            delivery_began: false,
            unanswered: None,
            refused: false,
            session: super::lifecycle::SoftResetSession::Live,
        })
    }

    async fn prepare_cohort_destination(
        &mut self,
        preparation: Option<std::num::NonZeroU64>,
        peer: rustbgpd_rib::PeerId,
        export_policy: Option<PolicyChain>,
        context: &mut PolicySnapshotContext,
    ) -> Option<Result<DestinationPreparation, String>> {
        use rustbgpd_telemetry::reason_labels::{PacedFallbackCause, PacedJob};
        let rib_tx = self.rib_tx.clone();
        let round_trip = async move {
            let (reply, rx) = oneshot::channel();
            rib_tx
                .send(RibUpdate::PrepareExportPolicyDestination {
                    preparation,
                    peer,
                    export_policy,
                    reply,
                })
                .await
                .ok()?;
            rx.await.ok()
        };
        self.operator_read_seam = super::OperatorReadSeam::Prestage;
        let prepared = self
            .await_with_readiness_budget_and_walk(
                round_trip,
                RIB_REPLY_TIMEOUT,
                context.operator_reads,
                Some(&mut context.forward),
            )
            .await;
        // Only the caller sees a lost reply or the entire wait, including admission.
        if prepared.is_none() {
            self.metrics
                .record_rib_paced_fallback(PacedJob::DestinationPrestage, PacedFallbackCause::Lag);
            context.preparation_timed_out = true;
        } else if matches!(prepared, Some(None)) {
            self.metrics.record_rib_paced_fallback(
                PacedJob::DestinationPrestage,
                PacedFallbackCause::InventoryMissing,
            );
        }
        prepared.flatten()
    }

    async fn resume_export_cohort(
        &mut self,
        suffix: &[PeerExportPolicyReplacement],
        exemplar: rustbgpd_rib::PeerId,
        preparation: Option<std::num::NonZeroU64>,
        context: &mut PolicySnapshotContext,
        promoted: bool,
    ) -> Result<ExportPolicyCohortOutcome, String> {
        use rustbgpd_telemetry::reason_labels::{PacedFallbackCause, PacedJob};
        let handoff = Ok(
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None,
            },
        );
        let Some(id) = preparation else {
            self.metrics.record_rib_paced_fallback(
                PacedJob::DestinationPrestage,
                PacedFallbackCause::InventoryMissing,
            );
            return handoff;
        };
        let policy = suffix
            .iter()
            .find(|r| r.peer == exemplar)
            .expect("Prepare exemplar belongs to the unsent suffix")
            .export_policy
            .clone();
        // Prepare never moves a member. Only a lost reply to the actual
        // Resume below makes the suffix's application unknown.
        match self
            .prepare_cohort_destination(Some(id), exemplar, policy, context)
            .await
        {
            Some(Ok(DestinationPreparation::Staged)) => {}
            Some(Ok(DestinationPreparation::InventoryRejected)) => {
                self.metrics.record_rib_paced_fallback(
                    PacedJob::DestinationPrestage,
                    PacedFallbackCause::InventoryRejected,
                );
                return handoff;
            }
            // Explicit refusals are counted in the RIB, timeouts by Prepare.
            Some(Err(_)) | None => return handoff,
        }
        let (reply, rx) = oneshot::channel();
        let command = RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Resume(id)),
            replacements: suffix.to_vec(),
            reply,
        };
        self.operator_read_seam = super::OperatorReadSeam::ForwardTransition;
        self.await_export_policy_cohort_rib_reply(
            command,
            rx,
            context.operator_reads,
            promoted.then(|| context.forward.deadline()),
        )
        .await
    }

    /// An ordinary handoff releases its completed preparation through the
    /// existing deferred RIB queue, even if the primary mailbox is full.
    async fn discard_prepared_export_destination(
        &mut self,
        target: &ResolvedPeerPolicy,
        prepared_batch: Option<std::num::NonZeroU64>,
    ) {
        let update = RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: self.rib_peer_of(&target.key()),
            export_policy: target.export_policy.clone(),
            prepared_batch,
        };
        if prepared_batch.is_some() {
            let _ = self.defer_rib_update(None, update);
        } else {
            let _ = self
                .send_rib_update(
                    update,
                    OperatorReadAdmission::Fenced {
                        reason: "the cohort transition did not commit",
                    },
                )
                .await;
        }
    }

    /// Await the cohort RIB reply while admitting the dedicated read-only
    /// readiness lane and, when the owner selects `Served`, the bounded
    /// operator-read lane: the cohort sessions already run their new chains,
    /// so an operator read here sees the same mixed generation prestage
    /// admits, and the RIB answers its side from the pre-commit state. The
    /// ordinary command receiver stays owned by the run loop and is not
    /// polled, so mutations remain strictly behind the transaction. Dropping
    /// the transaction caller does not cancel a partially applied policy:
    /// this actor still drives commit or rollback to completion before
    /// returning to the normal lane.
    async fn await_export_policy_cohort_rib_reply(
        &mut self,
        command: RibUpdate,
        reply_rx: oneshot::Receiver<Result<ExportPolicyCohortOutcome, String>>,
        operator_reads: OperatorReadAdmission,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ExportPolicyCohortOutcome, String> {
        // Never leave a timed-out command in the manager's deferred queue:
        // it could run after compensation. Use the walk's bounded admission.
        let pending = if let Some(deadline) = deadline {
            Some((self.rib_tx.clone(), deadline, command))
        } else {
            self.send_rib_update(command, operator_reads)
                .await
                .map_err(|()| "RIB manager unavailable".to_string())?;
            None
        };
        let reply = async {
            reply_rx
                .await
                .map_err(|_| "RIB manager dropped cohort reply".to_string())?
        };
        let transition = async {
            let Some((tx, deadline, command)) = pending else {
                return reply.await;
            };
            tokio::time::timeout_at(deadline, async {
                admit_rib_command_before(&tx, deadline, command).await?;
                reply.await
            })
            .await
            .map_err(|_| "policy-walk stall timeout applying a promoted export pair".to_string())?
        };
        self.await_with_readiness(transition, operator_reads).await
    }

    /// The update-group label of each member, in order. `None` when the query
    /// fails: a dropped reply leaves the budget to one unsplit command, but a
    /// query that times out has spent it, and that command then fails the walk.
    async fn peer_policy_update_groups(
        &mut self,
        peer_keys: &[PeerKey],
        budget: &mut LazyRibBudget,
        operator_reads: OperatorReadAdmission,
    ) -> Option<Vec<String>> {
        let deadline = budget.deadline();
        let rib_tx = self.rib_tx.clone();
        let peers: Vec<PeerId> = peer_keys
            .iter()
            .map(|peer_key| self.rib_peer_of(peer_key))
            .collect();
        let request = async move {
            let (reply, response) = oneshot::channel();
            admit_rib_command_before(
                &rib_tx,
                deadline,
                RibUpdate::QueryNeighborRibSnapshots {
                    peers,
                    comparison: None,
                    include_retained: RetainedRows::None,
                    reply,
                },
            )
            .await?;
            match response.await {
                Err(_) => Err("RIB manager dropped the update-group query reply".to_string()),
                Ok(snapshot) => Ok(snapshot
                    .snapshots
                    .into_iter()
                    .map(|row| row.outbound.update_group)
                    .collect()),
            }
        };
        let outcome = self
            .await_with_readiness(tokio::time::timeout_at(deadline, request), operator_reads)
            .await;
        self.drain_readiness_queries().await;
        if let Ok(Ok(labels)) = outcome {
            budget.progressed();
            self.serve_walk_events(budget).await;
            Some(labels)
        } else {
            debug!("update-group query failed; not splitting the batch");
            None
        }
    }

    /// Send one authoritative batch per current update group, so the RIB can
    /// build each destination in pages. A later chunk of the pair joins the
    /// destinations an earlier one built.
    ///
    /// A failure leaves it unknown which members of its batch the RIB moved,
    /// and the groups before it may already be committed. The rollback
    /// restores every captured prior either way, since a member can also
    /// register with the RIB mid-walk and that registration installs the
    /// chain its session already holds.
    async fn apply_authoritative_batches_by_group(
        &mut self,
        peer_keys: &[PeerKey],
        replacements: &[PeerExportPolicyReplacement],
        budget: &mut LazyRibBudget,
        operator_reads: OperatorReadAdmission,
        forward_labels: &mut BTreeMap<PeerId, (usize, String)>,
    ) -> Result<(), String> {
        let labels = if replacements.len() > 1 {
            self.peer_policy_update_groups(peer_keys, budget, operator_reads)
                .await
        } else {
            None
        };
        let start = forward_labels.len();
        let mut places = BTreeMap::new();
        for (index, (replacement, label)) in
            (replacements.iter().zip(labels.iter().flatten())).enumerate()
        {
            let place = *places.entry(label).or_insert(start + index);
            forward_labels.insert(replacement.peer, (place, label.clone()));
        }
        for group in Self::planned_update_group_batches(replacements.len(), labels.as_deref()) {
            let keys: Vec<PeerKey> = group
                .iter()
                .map(|&index| peer_keys[index].clone())
                .collect();
            let batch: Vec<PeerExportPolicyReplacement> = group
                .iter()
                .map(|&index| replacements[index].clone())
                .collect();
            let applied = self
                .apply_export_policy_replacements_authoritatively(
                    &keys,
                    &batch,
                    budget,
                    operator_reads,
                )
                .await;
            if applied.is_err() {
                // Restored last: its restore can fail for the same reason.
                for replacement in &batch {
                    if let Some((place, _)) = forward_labels.get_mut(&replacement.peer) {
                        *place = usize::MAX;
                    }
                }
                return applied;
            }
        }
        Ok(())
    }

    /// Complete a cohort handoff through the batched authoritative RIB seam.
    ///
    /// Session chains were already applied during cohort setup. One RIB
    /// command carries every replacement of this batch, normally the members
    /// of one update group: the RIB recomputes the memberships together, shares the destination-group build and the
    /// old→new wire delta across the cohort, and runs ONE distribution pass
    /// — instead of one full-table resync per member. Peers no longer
    /// registered in the RIB are skipped inside the batch (a reconnect
    /// installs the desired policy), matching the prior per-peer loop.
    ///
    /// Members outside a shared cohort come back unapplied, whatever family
    /// their sessions send: each one's move resyncs its whole table in every
    /// such family, so they are applied here through
    /// paced RIB commands. Each command applies the members that fit the
    /// RIB's turn budget and returns the rest, so other RIB work runs between
    /// commands instead of waiting behind one turn that grows with members ×
    /// rows. The batch and every command of that walk are bounded by the
    /// caller's `budget`, renewed after each completed command, so it expires
    /// only when the RIB completes none for `RIB_BATCH_REPLY_TIMEOUT`: a
    /// cohort handoff passes a budget of its own, anchored when the batch is
    /// sent, and the authoritative remainder passes the transaction's
    /// forward budget. Any failure, including that budget expiring mid-walk,
    /// returns
    /// `Err` and the caller restores every captured prior; a peer that left
    /// the RIB comes back skipped, as its reconnect installs the session's
    /// accepted chain.
    /// The dedicated readiness lane is admitted throughout the send/reply,
    /// plus the operator-read lane on the same terms as the clean transition.
    async fn apply_export_policy_replacements_authoritatively(
        &mut self,
        peer_keys: &[PeerKey],
        replacements: &[PeerExportPolicyReplacement],
        budget: &mut LazyRibBudget,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), String> {
        self.operator_read_seam = super::OperatorReadSeam::CommitBatches;
        let deadline = budget.deadline();
        let rib_tx = self.rib_tx.clone();
        let observation = self
            .reload_policy_batches
            .as_ref()
            .map(|b| b.begin(&self.metrics));
        let batch = async {
            let (reply_tx, reply_rx) = oneshot::channel();
            // A lapsed stall timeout admits no further batch: the walk is
            // about to roll back, and a batch queued now would only cost the
            // RIB a turn to skip.
            admit_rib_command_before(
                &rib_tx,
                deadline,
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: replacements.to_vec(),
                    reply: reply_tx,
                },
            )
            .await?;
            match reply_rx.await {
                Err(_) => Err("RIB manager dropped authoritative batch reply".to_string()),
                Ok(Err(error)) => Err(error.to_string()),
                Ok(Ok(deferred)) => Ok(deferred),
            }
        };
        let outcome = self
            .await_with_readiness(tokio::time::timeout_at(deadline, batch), operator_reads)
            .await;
        self.drain_readiness_queries().await;
        let deferred = outcome.map_err(|_| {
            format!(
                "RIB manager did not reply within the {:?} policy-walk stall timeout while applying the authoritative export-policy batch",
                super::RIB_BATCH_REPLY_TIMEOUT
            )
        })??;
        if let Some((b, stamp)) = self.reload_policy_batches.as_ref().zip(observation) {
            b.acknowledged(&self.metrics, stamp, "authoritative");
        }
        budget.progressed();
        self.serve_walk_events(budget).await;
        self.walk_paced_export_policies(peer_keys, replacements, &deferred, budget, operator_reads)
            .await
    }

    /// The paced walk over the members the authoritative batch handed back:
    /// each `ApplyPacedExportPolicies` command applies as many of the
    /// remaining members as fit the RIB's turn budget and returns the rest,
    /// under the batch's stall budget.
    async fn walk_paced_export_policies(
        &mut self,
        peer_keys: &[PeerKey],
        replacements: &[PeerExportPolicyReplacement],
        deferred: &[PeerId],
        budget: &mut LazyRibBudget,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), String> {
        let index_of: std::collections::HashMap<_, _> = replacements
            .iter()
            .enumerate()
            .map(|(index, replacement)| (replacement.peer, index))
            .collect();
        let mut pending = deferred
            .iter()
            .map(|peer| {
                index_of
                    .get(peer)
                    .copied()
                    .ok_or_else(|| format!("RIB deferred peer {peer} outside the batch"))
            })
            .collect::<Result<Vec<usize>, String>>()?;
        // The paced walk: each command offers a window of the remaining
        // members, at most twice the previous command's applied count, so a
        // member heavier than any measured yet cannot drag a whole remaining
        // list into one turn; the RIB applies the prefix its budget predicts
        // to fit and returns the rest.
        let (mut cost, mut commands, mut widest, mut window) = (None, 0_usize, 0_usize, 1_usize);
        let mut progress = WalkProgressLog::new();
        while !pending.is_empty() {
            let take = window.min(pending.len());
            // A peer that re-registered since the batch gets its current RIB
            // identity, as the per-peer replacement resolves it.
            let sent: Vec<(usize, PeerExportPolicyReplacement)> = pending[..take]
                .iter()
                .map(|&index| {
                    (
                        index,
                        PeerExportPolicyReplacement {
                            original_registration: None,
                            peer: self.rib_peer_of(&peer_keys[index]),
                            export_policy: replacements[index].export_policy.clone(),
                        },
                    )
                })
                .collect();
            let rib_tx = self.rib_tx.clone();
            let deadline = budget.deadline();
            let command = sent
                .iter()
                .map(|(_, replacement)| replacement.clone())
                .collect();
            let step = async {
                let (reply_tx, reply_rx) = oneshot::channel();
                admit_rib_command_before(
                    &rib_tx,
                    deadline,
                    RibUpdate::ApplyPacedExportPolicies {
                        replacements: command,
                        cost,
                        reply: reply_tx,
                    },
                )
                .await?;
                match reply_rx.await {
                    Err(_) => Err("RIB manager dropped paced export-policy reply".to_string()),
                    Ok(Err(error)) => Err(error.to_string()),
                    Ok(Ok(outcome)) => Ok(outcome),
                }
            };
            let outcome = self
                .await_with_readiness(tokio::time::timeout_at(deadline, step), operator_reads)
                .await
                .map_err(|_| paced_budget_expired())??;
            budget.progressed();
            if let Some(elapsed_ms) = progress.due() {
                info!(
                    members = deferred.len(),
                    remaining = pending.len(),
                    commands,
                    elapsed_ms,
                    "paced export-policy walk in progress"
                );
            }
            let sent_peers: Vec<PeerId> = sent.iter().map(|(_, r)| r.peer).collect();
            let positions = paced_remaining(&sent_peers, &outcome).ok_or_else(|| {
                "RIB paced export-policy reply does not account for every sent member in caller order"
                    .to_string()
            })?;
            commands += 1;
            widest = widest.max(outcome.applied);
            cost = outcome.cost;
            window = outcome.applied.saturating_mul(2).max(1);
            let rest = pending.split_off(take);
            pending = positions
                .into_iter()
                .map(|position| sent[position].0)
                .chain(rest)
                .collect();
            self.drain_operator_queries(operator_reads).await;
            self.serve_walk_events(budget).await;
        }
        if commands > 0 {
            info!(
                commands,
                members = deferred.len(),
                widest_command = widest,
                "paced export-policy walk applied"
            );
        }
        Ok(())
    }

    /// Run one ordinary RIB export-policy replacement while servicing the
    /// dedicated readiness lane.
    ///
    /// `rib_budget` is `Some` when this command is one step of an
    /// `O(peers)` policy walk and waits no later than that walk's budget
    /// (see [`LazyRibBudget`] for which walks renew it). `None` is the single-peer
    /// step of an owned hot update ([`Self::update_runtime_policies_in_place`]):
    /// both halves wait for the RIB, bounded by the settlement owner, since
    /// the dequeued replacement cannot be cancelled and a miss there fences.
    /// Both halves run under `await_with_readiness` either way.
    pub(super) async fn replace_peer_export_policy_in_rib(
        &mut self,
        rib_peer: PeerId,
        export_policy: Option<PolicyChain>,
        retry_owner: Option<&rustbgpd_rib::update::ExportRegistration>,
        rib_budget: Option<&mut LazyRibBudget>,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), RibCommandError> {
        let deadline = rib_budget.map(LazyRibBudget::deadline);
        if retry_owner.is_some_and(|owner| owner.peer != rib_peer) {
            return Err(RibCommandError::internal(
                "export retry target no longer owns the captured RIB identity",
            ));
        }
        let timed_out = || {
            RibCommandError::internal(format!(
                "RIB manager did not reply within the {:?} policy-walk budget while updating export policy",
                super::RIB_BATCH_REPLY_TIMEOUT
            ))
        };
        let expired = || deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
        // Do not admit fresh mutations after an earlier walk step spent the
        // budget. An already-admitted command remains ordered before rollback.
        if expired() {
            return Err(timed_out());
        }
        let rib_tx = self.rib_of(rib_peer);
        let round_trip = async {
            let (reply_tx, reply_rx) = oneshot::channel();
            let permit = rib_tx
                .reserve()
                .await
                .map_err(|_| RibCommandError::internal("RIB manager unavailable"))?;
            if expired() {
                return Err(timed_out());
            }
            permit.send(RibUpdate::ReplacePeerExportPolicy {
                peer: rib_peer,
                expected_registration: retry_owner.cloned(),
                export_policy,
                reply: reply_tx,
            });
            let result = reply_rx
                .await
                .map_err(|_| RibCommandError::internal("RIB manager dropped reply"))?;
            // Serving an operator read can delay polling an admitted command.
            // Neither an Ok nor absence observed late proves timely settlement;
            // the RIB still completes the admitted work in order.
            if matches!(result, Ok(()) | Err(RibCommandError::NotFound(_))) && expired() {
                return Err(timed_out());
            }
            result
        };
        let bounded = async {
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, round_trip)
                    .await
                    .map_err(|_| timed_out())?,
                None => round_trip.await,
            }
        };
        self.await_with_readiness(bounded, operator_reads).await
    }

    /// Apply a live-impact transaction that may include static neighbors and
    /// dynamic ranges. Dynamic ranges are expanded inside the peer manager
    /// to the live dynamic peers of their groups
    /// ([`Self::dynamic_policy_deltas`]), then the full concrete target list
    /// is committed by the existing rollback-capable resolved-policy snapshot
    /// path.
    pub(super) async fn apply_policy_impact_snapshot(
        &mut self,
        static_targets: Vec<ResolvedPeerPolicy>,
        dynamic_ranges: Vec<DynamicRangeTarget>,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotApplyError> {
        // Transfer ended primaries even when their idle notice is queued.
        // The walk now owns the remaining sessions and replay evidence.
        self.claim_ended_staged_imports();
        let targets = self.resolve_policy_impact_targets(static_targets, &dynamic_ranges)?;
        self.apply_resolved_policy_snapshot_with_prestage_reads(
            targets,
            false,
            OperatorReadAdmission::Served,
        )
        .await
        .map_err(PolicySnapshotFailure::into_apply_error)
    }

    /// Restore the chains a config transaction rolls back to: the captured
    /// priors of a publication rollback, or the prior config's chains of a
    /// commit-confirmed abort, cancel or auto-revert. Targets resolve as for
    /// [`Self::apply_policy_impact_snapshot`]; the walk then restores
    /// ([`Self::restore_resolved_policy_snapshot`]) instead of applying.
    pub(super) async fn restore_policy_impact_snapshot(
        &mut self,
        priors: Vec<ResolvedPeerPolicy>,
        dynamic_ranges: Vec<DynamicRangeTarget>,
    ) -> Result<RestoredPolicySnapshot, PolicySnapshotApplyError> {
        self.retention.claim_on_retirement.clear();
        let targets = self.resolve_policy_impact_targets(priors, &dynamic_ranges)?;
        self.restore_resolved_policy_snapshot(targets, false, OperatorReadAdmission::Served)
            .await
            .map_err(PolicySnapshotFailure::into_apply_error)
    }

    /// The concrete peers a live-impact transaction targets. Nothing is
    /// touched before this returns, so a failure has no effect.
    fn resolve_policy_impact_targets(
        &self,
        static_targets: Vec<ResolvedPeerPolicy>,
        dynamic_ranges: &[DynamicRangeTarget],
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotApplyError> {
        // ADR-0142: an interface-only neighbor's target names its interface
        // with an unspecified address; it applies to the bound peer, and an
        // unbound neighbor takes the chains when it binds.
        let mut targets: Vec<ResolvedPeerPolicy> = static_targets
            .into_iter()
            .filter_map(|mut target| {
                if !target.address.is_unspecified() {
                    return Some(target);
                }
                let bound = self.unnumbered_bound_peer(target.interface.as_deref()?)?;
                target.address = bound.address;
                Some(target)
            })
            .collect();
        if !dynamic_ranges.is_empty() {
            let groups: BTreeSet<_> = (dynamic_ranges.iter())
                .map(|range| range.peer_group.as_str())
                .collect();
            targets.extend(
                self.dynamic_policy_deltas(&self.current_config, |group| groups.contains(group))
                    .map_err(PolicySnapshotFailure::into_apply_error)?,
            );
        }
        Ok(targets)
    }

    /// The live dynamic members of the groups `in_scope` admits whose chains
    /// are not the ones `config` gives them. A range has no policy of its own
    /// and its members can outlive it, so a member is found by the group it
    /// was accepted into. One whose session settings wait for a reconnect
    /// keeps its chains until then.
    pub(super) fn dynamic_policy_deltas(
        &self,
        config: &Config,
        in_scope: impl Fn(&str) -> bool,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        let mut members: Vec<PeerKey> = (self.peers.iter())
            .filter(|(_, managed)| {
                managed.is_dynamic && managed.peer_group.as_deref().is_some_and(&in_scope)
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        if members.is_empty() {
            return Ok(Vec::new());
        }
        members.sort();
        let mut targets = self.resolve_catalog_targets(config, members, None)?;
        targets.retain(|target| {
            let peer = target.key();
            !self.peers[&peer]
                .policy_settled(target.import_policy.as_ref(), target.export_policy.as_ref())
        });
        Ok(targets)
    }

    async fn register_policy_rollback_rib(
        &mut self,
        plans: &[PolicyRollbackPeerPlan],
        context: &mut PolicySnapshotContext,
    ) -> Result<Option<RegisteredPolicyRollbackRib>, RuntimeConfigPolicyFailureCode> {
        // `plans` is newest-first because session compensation already ran in
        // reverse application order. The RIB command owns the reversal, so
        // supply the original forward order and require unique RIB identities
        // before launching any detached work.
        let mut logical = BTreeSet::new();
        let mut concrete = BTreeSet::new();
        let mut replacements = Vec::new();
        let mut labels = Vec::new();
        let mut ribs = Vec::new();
        for plan in plans.iter().rev() {
            if matches!(plan.export_restore, PlannedExport::Unchanged) {
                continue;
            }
            if !logical.insert(&plan.peer_key) {
                return Err(RuntimeConfigPolicyFailureCode::RollbackBatchDuplicate);
            }
            if let Some(replacement) = plan.export_restore.replacement() {
                if !concrete.insert(replacement.peer) {
                    return Err(RuntimeConfigPolicyFailureCode::RollbackBatchDuplicate);
                }
                replacements.push(replacement.clone());
                ribs.push(self.rib_for(&plan.peer_key));
                labels.push(
                    (context.forward_labels.get(&replacement.peer))
                        .cloned()
                        .unwrap_or_default(),
                );
            }
        }
        if replacements.is_empty() {
            return Ok(None);
        }

        let deadline = context.rollback.deadline();
        let (enqueued_tx, enqueued_rx) = oneshot::channel();
        let (progress_tx, progress) = tokio::sync::watch::channel(Some(deadline));
        let task = tokio::spawn(restore_export_policies_in_rib(
            self.reload_policy_batches
                .clone()
                .map(|b| (b, self.metrics.clone())),
            ribs,
            replacements,
            labels,
            enqueued_tx,
            progress_tx,
        ));

        // Both waits below admit the operator-read lane on the transaction's
        // terms, reporting live state after session restoration was attempted.
        // Some restores may have failed; admission does not imply a common
        // generation or an available RIB query lane. Serving reads does
        // not change the rollback's bound: the enqueue below waits to the
        // transaction's rollback deadline, and the restore that follows is
        // bounded by the stall timeout, renewed by each completed command.
        match tokio::time::timeout_at(
            deadline,
            self.await_with_readiness(enqueued_rx, context.operator_reads),
        )
        .await
        {
            Ok(Ok(())) => Ok(Some(RegisteredPolicyRollbackRib { progress, task })),
            Err(_) => {
                // Dropping a JoinHandle detaches rather than cancels it. The
                // task still owns both the queued send and its late receiver,
                // so exact repair can finish while pending flags stay armed.
                drop(task);
                Err(RuntimeConfigPolicyFailureCode::RollbackBatchTimeout)
            }
            Ok(Err(_)) => match self
                .await_with_readiness(task, context.operator_reads)
                .await
            {
                Ok(Err(code)) => Err(code),
                Ok(Ok(_)) | Err(_) => Err(RuntimeConfigPolicyFailureCode::RollbackBatchReplyLost),
            },
        }
    }

    /// Confirm through the original producer, never through the manager's RIB
    /// sender. Neither an ending writer nor a held exit orders this read.
    async fn finish_ended_import(
        &mut self,
        key: &PeerKey,
        import: &ChangedImport,
        batch: Option<&RegisteredPolicyRollbackRib>,
        context: &mut PolicySnapshotContext,
    ) -> bool {
        let confirmed = if let Some(proof) = import.connection.as_ref()
            && import.still_owns(self, key)
        {
            let deadline = context.rollback.deadline();
            // The manager does not charge its session or event service to the
            // read. An outstanding export still has its own wall-clock limit.
            // A closed progress sender releases that limit only if every
            // receipt was timely. Freeze the bound before dispatch.
            let deadline = batch.map_or(deadline, |b| b.proof_deadline(deadline));
            self.await_with_readiness(proof.confirm(deadline), context.operator_reads)
                .await
                && tokio::time::Instant::now() < deadline
                && import.still_owns(self, key)
        } else {
            false
        };
        if confirmed {
            context.rollback.progressed();
            context
                .settled_imports
                .push((key.clone(), SettledImport::Ended(import.clone())));
        }
        if let Some(managed) = self.peers.get_mut(key) {
            managed.pending_refresh = !confirmed || import.prior_refresh;
        }
        confirmed
    }

    /// A changed clean import must refresh under OLD, reset an incapable
    /// established session, or positively establish that its inputs are gone.
    /// A failed confirmation is a settlement failure even if the incoming
    /// flag was already set.
    async fn finish_policy_rollback_refresh(
        &mut self,
        plan: &PolicyRollbackPeerPlan,
        expected_refresh: &mut bool,
        batch: Option<&RegisteredPolicyRollbackRib>,
        context: &mut PolicySnapshotContext,
    ) -> bool {
        let Some(refresh_failure) = plan.refresh_failure else {
            return false;
        };
        if !self.rollback_session_owns(plan) {
            // Do not refresh or clear a successor's flags on an earlier
            // primary's acknowledgement. Settlement reports the ownership loss.
            return true;
        }
        if plan.continuously_down {
            // The post-OLD sample closed this interval. A later first
            // registration on this primary starts under OLD.
            if let Some(managed) = self.peers.get_mut(&plan.peer_key) {
                managed.pending_refresh = *expected_refresh;
            }
            return false;
        }
        if self.owned_walk_holds_task_exit(&plan.peer_key) {
            // The prior chains were already acknowledged on this primary.
            let managed = &self.peers[&plan.peer_key];
            let (import, export) = (managed.import_policy.clone(), managed.export_policy.clone());
            self.adopt_policies_of_held_task_exit(&plan.peer_key, import.as_ref(), export.as_ref());
            if let Some(import) = &plan.changed_import {
                return !self
                    .finish_ended_import(&plan.peer_key, import, batch, context)
                    .await;
            }
            return false;
        }
        let unrefreshed_pending = match refresh_failure {
            RefreshFailureHandling::Fatal | RefreshFailureHandling::BestEffortRearm => true,
            RefreshFailureHandling::BestEffortRestorePrior { pending_refresh } => pending_refresh,
        };
        // Only a session the probe positively saw down is skipped: its
        // `PeerDown` takes what it accepted. An ambiguous probe (timed out, or
        // the session task gone) is answered by the refresh itself.
        let known_down = self
            .peers
            .get(&plan.peer_key)
            .is_some_and(|managed| managed.policy_known_down);
        let mut failed = false;
        let pending_after = if !plan.is_established && known_down {
            if let Some(import) = &plan.changed_import {
                return !self
                    .finish_ended_import(&plan.peer_key, import, batch, context)
                    .await;
            }
            unrefreshed_pending
        } else {
            let session_started = tokio::time::Instant::now();
            let mut refreshed = self
                .send_policy_refresh_with_retry(
                    &plan.peer_key,
                    true,
                    None,
                    &mut context.clean_state_window,
                    context.operator_reads,
                )
                .await;
            refreshed = self
                .reset_unrefreshable_restore(&plan.peer_key, refreshed, &mut context.reset_sessions)
                .await;
            context.rollback.exclude_since(session_started);
            match refreshed {
                Ok(()) => {
                    *expected_refresh = false;
                    false
                }
                Err(failure) => {
                    warn!(
                        peer = %plan.peer_key.log_name(),
                        error = %failure.error,
                        session = ?failure.session,
                        "route refresh failed during policy rollback; retained safe pending state"
                    );
                    if failure.session == super::lifecycle::SoftResetSession::Ending
                        && let Some(import) = &plan.changed_import
                    {
                        return !self
                            .finish_ended_import(&plan.peer_key, import, batch, context)
                            .await;
                    }
                    failed = failure.session == super::lifecycle::SoftResetSession::Live;
                    unrefreshed_pending
                }
            }
        };
        if let Some(managed) = self.peers.get_mut(&plan.peer_key) {
            managed.pending_refresh = pending_after;
        }
        failed
    }

    /// One whole-peer Route Refresh. Readiness, and the reads the owner
    /// admits, are served while the session is awaited. `deadline` is shared
    /// by every family; without it each family has its own command allowance.
    /// `only_if_owed` is for a changed chain, whose replay the session keeps
    /// track of for its connection ([`rustbgpd_transport::PeerCommand::SendRouteRefresh`]).
    async fn send_policy_refresh(
        &mut self,
        peer_key: &PeerKey,
        only_if_owed: bool,
        deadline: Option<tokio::time::Instant>,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), super::lifecycle::SoftResetFailure> {
        let target = self.soft_reset_target(peer_key)?.only_if_owed(only_if_owed);
        self.await_with_readiness(target.send(Vec::new(), deadline), operator_reads)
            .await
    }

    /// A Route Refresh retried once when the session did not answer: the
    /// same bounded retry, from the same shared allowance, as the operation's
    /// state probes ([`Self::query_clean_session_state`]). A repeated request
    /// is harmless; the session queues at most one per family.
    async fn send_policy_refresh_with_retry(
        &mut self,
        peer_key: &PeerKey,
        only_if_owed: bool,
        deadline: Option<tokio::time::Instant>,
        window: &mut CleanStateQueryWindow,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), super::lifecycle::SoftResetFailure> {
        let failure = match self
            .send_policy_refresh(peer_key, only_if_owed, deadline, operator_reads)
            .await
        {
            Ok(()) => return Ok(()),
            Err(failure) => failure,
        };
        if failure.unanswered.is_none()
            || failure.session != super::lifecycle::SoftResetSession::Live
        {
            return Err(failure);
        }
        let Some(remaining) = window.remaining_retry_budget() else {
            return Err(failure);
        };
        let retry_started = tokio::time::Instant::now();
        let retried = self
            .send_policy_refresh(
                peer_key,
                only_if_owed,
                Some(retry_started + remaining),
                operator_reads,
            )
            .await;
        window.charge_retry_since(retry_started);
        // The first round may have asked for some families before the one that
        // went unanswered.
        retried.map_err(|retry| super::lifecycle::SoftResetFailure {
            delivery_began: true,
            ..retry
        })
    }

    /// Called only after installing a primary constructed with both managed
    /// chains or a collision winner that explicitly acknowledged both.
    pub(super) fn transfer_restored_primary(&mut self, key: &PeerKey, old: u64, new: u64) {
        if let Some(proof) = self
            .owned_walk
            .as_mut()
            .and_then(|walk| walk.restored_primaries.get_mut(key))
            && proof.owner == old
            && let Some(peer) = self.peers.get(key)
            && peer.session_id() == new
            && peer.import_policy == proof.import
            && peer.export_policy == proof.export
        {
            proof.owner = new;
        }
    }

    fn rollback_session_owns(&self, plan: &PolicyRollbackPeerPlan) -> bool {
        let Some(peer) = self.peers.get(&plan.peer_key) else {
            return false;
        };
        let current = peer.session_id();
        current == plan.session_id
            || (plan.changed_import.is_none()
                && self
                    .owned_walk
                    .as_ref()
                    .and_then(|walk| walk.restored_primaries.get(&plan.peer_key))
                    .is_some_and(|proof| {
                        proof.acknowledged == plan.session_id && proof.owner == current
                    })
                && plan.export_restore.replacement().is_none_or(|target| {
                    peer.transport_config
                        .rib_peer
                        .current(plan.peer_key.address)
                        == target.peer
                }))
    }

    fn retire_settled_exports(&mut self, carried: &[(PeerKey, u64)]) {
        for (key, owner) in carried {
            if self.owned_walk_holds_task_exit(key)
                && self
                    .peers
                    .get(key)
                    .is_some_and(|peer| peer.session_id() == *owner)
                && let Some(peer) = self.peers.get_mut(key)
            {
                peer.pending_export_apply = false;
            }
        }
    }

    fn finish_policy_rollback_rib_success(
        &mut self,
        plan: &PolicyRollbackPeerPlan,
        installed: bool,
        carried: &mut Vec<(PeerKey, u64)>,
        expected_export: &mut bool,
        failure_code: &mut Option<RuntimeConfigPolicyFailureCode>,
        errors: &mut Vec<String>,
    ) {
        if !self.rollback_session_owns(plan)
            || plan.export_restore.replacement().is_some_and(|target| {
                !target.peer.is_live() || self.rib_peer_of(&plan.peer_key) != target.peer
            })
        {
            self.retain_policy_rollback_rib_intent(plan);
            failure_code.get_or_insert(RuntimeConfigPolicyFailureCode::RollbackPeerGone);
            errors.push(format!(
                "{}: restored session no longer owns the neighbor",
                plan.peer_key
            ));
            return;
        }
        // The import proof never discharges export work. Retirement affects
        // only the owner whose teardown this walk holds.
        let retiring = self.owned_walk_holds_task_exit(&plan.peer_key);
        let managed = self
            .peers
            .get_mut(&plan.peer_key)
            .expect("the restored session owns the neighbor");
        if installed {
            *expected_export = false;
        }
        if !matches!(plan.export_restore, PlannedExport::Unchanged) {
            // Absence or a successor's restore may settle the candidate.
            // Neither completes the original registration's independent retry.
            managed.pending_export_apply = !retiring && *expected_export;
        } else if retiring && plan.changed_import.is_some() {
            managed.pending_export_apply = false;
        }
        if managed.pending_export_apply && plan.changed_import.is_some() {
            carried.push((plan.peer_key.clone(), plan.session_id));
        }
    }

    fn retain_policy_rollback_rib_intent(&mut self, plan: &PolicyRollbackPeerPlan) {
        if let Some(managed) = self.peers.get_mut(&plan.peer_key) {
            managed.pending_export_apply |=
                !matches!(plan.export_restore, PlannedExport::Unchanged)
                    || plan.changed_import.as_ref().is_some_and(|i| i.prior_export);
            if plan.refresh_failure.is_some() || plan.changed_import.is_some() {
                managed.pending_refresh = true;
            }
        }
    }

    /// A registered batch has at least its first RIB command queued.
    /// The rest of the restore is not: a member's Route Refresh can run
    /// before its own restore command, and until that command the member
    /// receives the refresh's results under the candidate export chain.
    /// Its restore command then re-exports its whole table. Restoring what
    /// the Loc-RIB accepts is not held back for that.
    ///
    /// Returns the peers whose required restore refresh failed on a live session.
    async fn finish_policy_rollback_refreshes(
        &mut self,
        plans: &mut [PolicyRollbackPeerPlan],
        priors: &mut [CapturedResolvedPolicy],
        batch: Option<&RegisteredPolicyRollbackRib>,
        context: &mut PolicySnapshotContext,
    ) -> Vec<PeerKey> {
        let mut failed = Vec::new();
        for plan in plans {
            let next_proof = context.settled_imports.len();
            let refreshable = plan.export_restore.replacement().is_none() || batch.is_some();
            if refreshable
                && self
                    .finish_policy_rollback_refresh(
                        plan,
                        &mut priors[plan.prior_index].work.import.pending,
                        batch,
                        context,
                    )
                    .await
            {
                failed.push(plan.peer_key.clone());
            }
            if context.settled_imports.len() > next_proof {
                plan.settled_import = Some(next_proof);
            }
            self.serve_walk_events(&mut context.rollback).await;
        }
        failed
    }

    /// Re-apply captured prior chains (reverse of application order) to restore
    /// live peers during a transaction rollback. Session/bookkeeping restores
    /// run first. The RIB restore is then registered as one detached task, and
    /// its first command is in the RIB queue before any Route Refresh; the
    /// task sends the rest, newest first, each after the previous reply. The
    /// wait on it is a stall detector across this top-level policy
    /// transaction: it ends `RIB_BATCH_REPLY_TIMEOUT` after the last
    /// completed restore command. Timing out or dropping the caller detaches
    /// the task, which still owns every remaining send and reply, so the
    /// repair continues while conservative pending flags retain retry
    /// intent. While
    /// the aggregate is awaited, the operator-read lane is admitted on the
    /// transaction's terms (`context.operator_reads`); the ordinary command
    /// receiver stays unpolled, so mutations remain behind the rollback.
    #[expect(
        clippy::too_many_lines,
        reason = "exact rollback keeps session, RIB, refresh, bookkeeping, and pending-flag acknowledgements in one owner"
    )]
    async fn restore_resolved_policies(
        &mut self,
        mut priors: Vec<CapturedResolvedPolicy>,
        context: &mut PolicySnapshotContext,
        require_exact_pending: bool,
    ) -> Result<(), PolicyRollbackFailure> {
        // A restore captured the candidate chains it is removing as its
        // priors, so unwinding a failed restore would reinstall them. Leave
        // the restored chains in place: every caller turns this `Err` into an
        // ambiguous outcome, and every restore owner fences on it.
        if context.install == rustbgpd_transport::ImportPolicyInstall::Restore {
            return Err(PolicyRollbackFailure {
                code: RuntimeConfigPolicyFailureCode::RollbackSessionRejected,
                detail: "a failed restore is not unwound; the restored chains are left in place"
                    .to_string(),
            });
        }
        self.operator_read_seam = super::OperatorReadSeam::Rollback;
        let mut errors: Vec<String> = Vec::new();
        let mut failure_code = None;
        let mut plans = Vec::new();
        // The forward step that failed was a wait with no seam: a dynamic
        // peer whose task ended during it is held here, before the first
        // restore step probes its session.
        self.serve_walk_events(&mut context.rollback).await;
        for (prior_index, prior) in priors.iter_mut().enumerate().rev() {
            let address = prior.policy.address;
            let peer_key = PeerKey::new(
                address,
                prior.policy.interface.clone(),
                prior.policy.vrf.clone(),
            );
            let Some(managed) = self.peers.get(&peer_key) else {
                failure_code.get_or_insert(RuntimeConfigPolicyFailureCode::RollbackPeerGone);
                errors.push(format!(
                    "{peer_key}: peer disappeared before policy rollback could acknowledge restoration"
                ));
                continue;
            };
            let refresh_failure = if prior.adj_rib_in_may_have_moved {
                RefreshFailureHandling::BestEffortRearm
            } else {
                RefreshFailureHandling::BestEffortRestorePrior {
                    pending_refresh: prior.work.import.pending,
                }
            };
            if let Some(import) = &mut prior.changed_import {
                // Do not resurrect an export already delivered under OLD when
                // checking the import producer again at final settlement.
                import.prior_export = prior.work.export.pending;
            }
            let restoring_changed_import = managed.import_policy != prior.policy.import_policy;
            let held_before_restore =
                prior.changed_import.is_some() && self.owned_walk_holds_task_exit(&peer_key);
            let mut plan = None;
            let session_started = tokio::time::Instant::now();
            let restored = self
                .update_runtime_policies_for_peer_key(
                    peer_key.clone(),
                    prior.policy.import_policy.take(),
                    prior.policy.export_policy.take(),
                    refresh_failure,
                    rustbgpd_transport::ImportPolicyInstall::Restore,
                    Some((prior_index, &mut plan)),
                    // A rollback never requires a clean state, but one
                    // timed-out probe is not proof the session is down: the
                    // transaction's bounded probe retry applies here too.
                    false,
                    &mut context.clean_state_window,
                    // Rollback planning returns before the RIB step; the
                    // restore task registered below is awaited under the
                    // rollback's stall detector.
                    None,
                    context.operator_reads,
                    // Its refresh is deferred into the plan.
                    None,
                    Some(&mut prior.work),
                )
                .await;
            context.rollback.exclude_since(session_started);
            match restored {
                Err(error) => {
                    if prior.changed_import.is_some()
                        && let Some(managed) = self.peers.get_mut(&peer_key)
                    {
                        managed.pending_refresh = true;
                    }
                    failure_code
                        .get_or_insert(RuntimeConfigPolicyFailureCode::RollbackSessionRejected);
                    errors.push(format!("{address}: {error}"));
                }
                Ok(()) => {
                    if let Some(mut plan) = plan {
                        // An empty slot proves only that this primary has
                        // never registered. It cannot discharge outbound
                        // work the forward walk left on an earlier primary.
                        if (prior.changed_import.is_some()
                            || matches!(plan.export_restore, PlannedExport::BeforeRegistration))
                            && plan.session_id != prior.session_id
                        {
                            plan.changed_import = prior.changed_import.take();
                            self.retain_policy_rollback_rib_intent(&plan);
                            failure_code
                                .get_or_insert(RuntimeConfigPolicyFailureCode::RollbackPeerGone);
                            errors.push(format!(
                                "{address}: restore target belongs to a different primary"
                            ));
                        } else {
                            // UPDATEs enter import processing only in Established.
                            // Both states bracket NEW and the post-OLD counter
                            // load covers both replies: even an intervening
                            // up/down cycle would increment this same block.
                            // GR/LLGR rows from before NEW therefore remain OLD.
                            if restoring_changed_import
                                && prior.session_id == plan.session_id
                                && self.peers[&plan.peer_key].policy_known_down
                                && let Some(sample) = context.down_imports.remove(&plan.peer_key)
                                && sample.still_matches(&self.peers[&plan.peer_key], &plan.peer_key)
                            {
                                plan.continuously_down = true;
                                plan.settled_import = Some(context.settled_imports.len());
                                context.settled_imports.push((
                                    plan.peer_key.clone(),
                                    SettledImport::Down {
                                        session: plan.session_id,
                                        owed_export: prior.work.export.pending,
                                    },
                                ));
                            }
                            plan.changed_import = prior.changed_import.take();
                            plans.push(plan);
                        }
                    } else if let Some(import) = prior.changed_import.take() {
                        // No session command ran. Only an exit already held
                        // before OLD permits the walk's adoption of the prior
                        // chains. A lost OLD acknowledgement took Err above.
                        if !held_before_restore
                            || !self.owned_walk_holds_task_exit(&peer_key)
                            || !self
                                .finish_ended_import(&peer_key, &import, None, context)
                                .await
                        {
                            if let Some(peer) = self.peers.get_mut(&peer_key) {
                                peer.pending_refresh = true;
                            }
                            failure_code
                                .get_or_insert(RuntimeConfigPolicyFailureCode::RollbackPendingDebt);
                            errors.push(format!("{peer_key}: adopted OLD but could not confirm original import teardown"));
                        }
                    }
                }
            }
            self.serve_walk_events(&mut context.rollback).await;
            // Any failed neighbor's retry intent is now recorded; serve one
            // waiting read under the rollback's own admission setting without
            // spending the shared rollback RIB budget.
            self.drain_operator_queries_excluding(context.operator_reads, &mut context.rollback)
                .await;
        }

        let mut duplicate = false;
        let registered = match self.register_policy_rollback_rib(&plans, context).await {
            Ok(registered) => registered,
            Err(code) => {
                duplicate = code == RuntimeConfigPolicyFailureCode::RollbackBatchDuplicate;
                failure_code.get_or_insert(code);
                errors.push(code.as_str().to_string());
                for plan in plans
                    .iter()
                    .filter(|plan| plan.export_restore.replacement().is_some())
                {
                    self.retain_policy_rollback_rib_intent(plan);
                }
                None
            }
        };
        let failed_refreshes = self
            .finish_policy_rollback_refreshes(&mut plans, &mut priors, registered.as_ref(), context)
            .await;

        if let Some(mut registered) = registered {
            // A stall detector, not a total deadline: the wait expires
            // `RIB_BATCH_REPLY_TIMEOUT` after the restore last completed a
            // RIB command, and never before the registered rollback budget.
            // The restore's work list is fixed, so a restore that keeps
            // completing commands ends; fencing it on elapsed time would
            // drop every session for a rollback that was succeeding.
            // Dropping the handle on expiry detaches the task, which still
            // owns every remaining send and reply.
            let mut completed = registered.progress.clone();
            let wait = async move {
                loop {
                    use RuntimeConfigPolicyFailureCode::{
                        RollbackBatchReplyLost, RollbackBatchTimeout,
                    };
                    let Some(expires) = *registered.progress.borrow() else {
                        break Err(RollbackBatchTimeout);
                    };
                    match tokio::time::timeout_at(expires, &mut registered.task).await {
                        Ok(_) if registered.progress.borrow().is_none() => {
                            break Err(RollbackBatchTimeout);
                        }
                        Ok(joined) => break joined.unwrap_or(Err(RollbackBatchReplyLost)),
                        Err(_)
                            if registered
                                .progress
                                .borrow()
                                .is_some_and(|limit| limit > expires) => {}
                        Err(_) => break Err(RollbackBatchTimeout),
                    }
                }
            };
            // The restore task has no seam on this actor, so each command
            // it completes is one: events are served while it runs the
            // next. The task is detached and its stall detector reads its
            // own progress, which serving neither renews nor delays.
            let mut wait = std::pin::pin!(wait);
            let outcome = loop {
                let step = async {
                    tokio::select! {
                        biased;
                        outcome = &mut wait => Some(outcome),
                        Ok(()) = completed.changed() => None,
                    }
                };
                match self
                    .await_with_readiness(step, context.operator_reads)
                    .await
                {
                    Some(outcome) => break outcome,
                    None => self.serve_owned_walk_events().await,
                }
            };
            if outcome.is_ok() {
                // Later partitions of this rollback are measured from here.
                context.rollback.progressed();
            }
            match outcome {
                Err(code) => {
                    for plan in plans
                        .iter()
                        .filter(|plan| plan.export_restore.replacement().is_some())
                    {
                        self.retain_policy_rollback_rib_intent(plan);
                    }
                    failure_code.get_or_insert(code);
                    errors.push(code.as_str().to_string());
                }
                Ok(receipts) => {
                    let export_plans = plans
                        .iter()
                        .filter(|plan| plan.export_restore.replacement().is_some())
                        .collect::<Vec<_>>();
                    if receipts.len() == export_plans.len() {
                        for (plan, receipt) in export_plans.into_iter().zip(receipts) {
                            if plan.export_restore.replacement().map(|r| r.peer)
                                != Some(receipt.peer())
                            {
                                let code = RuntimeConfigPolicyFailureCode::RollbackBatchReplyLost;
                                failure_code.get_or_insert(code);
                                errors.push(code.as_str().to_string());
                                self.retain_policy_rollback_rib_intent(plan);
                                continue;
                            }
                            match receipt {
                                PeerExportPolicyRestoreReceipt::Restored { .. } => {}
                                PeerExportPolicyRestoreReceipt::NotFound { .. }
                                    if plan.accepts_export_absence(self) =>
                                {
                                    info!(
                                        peer = %plan.peer_key.log_name(),
                                        "policy rollback acknowledged absent RIB registration; the restored session policy is authoritative when the peer registers"
                                    );
                                }
                                // The restore task settles every deferred
                                // member; one left over is an unproven restore.
                                PeerExportPolicyRestoreReceipt::NotFound { .. }
                                | PeerExportPolicyRestoreReceipt::Deferred { .. } => {
                                    let code =
                                        RuntimeConfigPolicyFailureCode::RollbackReceiptNotFound;
                                    failure_code.get_or_insert(code);
                                    errors.push(code.as_str().to_string());
                                    self.retain_policy_rollback_rib_intent(plan);
                                    continue;
                                }
                            }
                            let work = &mut priors[plan.prior_index].work;
                            let original_export = matches!(
                                receipt,
                                PeerExportPolicyRestoreReceipt::Restored {
                                    original_matched: true,
                                    ..
                                }
                            ) && work.export_owner.is_some();
                            self.finish_policy_rollback_rib_success(
                                plan,
                                original_export,
                                &mut context.carried_exports,
                                &mut work.export.pending,
                                &mut failure_code,
                                &mut errors,
                            );
                            if original_export
                                && !work.export.pending
                                && let Some(i) = plan.settled_import
                            {
                                context.settled_imports[i].1.settle_original_export();
                            }
                        }
                    } else {
                        let code = RuntimeConfigPolicyFailureCode::RollbackBatchReplyLost;
                        failure_code.get_or_insert(code);
                        errors.push(code.as_str().to_string());
                        for plan in export_plans {
                            self.retain_policy_rollback_rib_intent(plan);
                        }
                    }
                }
            }
        }

        for plan in plans
            .iter()
            .filter(|plan| plan.export_restore.replacement().is_none())
        {
            if duplicate && matches!(plan.export_restore, PlannedExport::BeforeRegistration) {
                self.retain_policy_rollback_rib_intent(plan);
            } else {
                self.finish_policy_rollback_rib_success(
                    plan,
                    false,
                    &mut context.carried_exports,
                    &mut priors[plan.prior_index].work.export.pending,
                    &mut failure_code,
                    &mut errors,
                );
            }
        }

        // A route the candidate import chain accepted stays in the Loc-RIB,
        // and is exported, until a Route Refresh under the restored chain
        // re-evaluates it. A failed one leaves that obligation open: keep it
        // armed, independently of the RIB receipts above, and
        // do not report the rollback exact. A peer that never negotiated
        // Route Refresh cannot be asked: its session was reset instead, which
        // fails here only when the reset was not admitted.
        for peer_key in &failed_refreshes {
            if let Some(managed) = self.peers.get_mut(peer_key) {
                managed.pending_refresh = true;
            }
            failure_code.get_or_insert(RuntimeConfigPolicyFailureCode::RollbackPendingDebt);
            errors.push(format!(
                "{peer_key}: Route Refresh under the restored import policy failed; routes the candidate policy accepted may remain"
            ));
        }

        for prior in priors {
            let peer_key = PeerKey::new(
                prior.policy.address,
                prior.policy.interface,
                prior.policy.vrf,
            );
            let prior_refresh = prior.work.import.pending;
            let prior_export = prior.work.export.pending;
            // A peer whose task exit the walk holds is retired or given a
            // new session when the walk ends: the debt it was captured with
            // goes with the ended one.
            let Some(managed) = self
                .peers
                .get(&peer_key)
                .filter(|_| !self.owned_walk_holds_task_exit(&peer_key))
            else {
                continue;
            };
            if require_exact_pending
                && (managed.pending_refresh != prior_refresh
                    || managed.pending_export_apply != prior_export)
            {
                failure_code.get_or_insert(RuntimeConfigPolicyFailureCode::RollbackPendingDebt);
                errors.push(format!(
                    "{} rollback retained convergence debt (pending_refresh={} expected {}; pending_export_apply={} expected {})",
                    peer_key,
                    managed.pending_refresh,
                    prior_refresh,
                    managed.pending_export_apply,
                    prior_export
                ));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(PolicyRollbackFailure {
                code: failure_code.unwrap_or(RuntimeConfigPolicyFailureCode::RollbackBatchRejected),
                detail: errors.join("; "),
            })
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one linear pass: candidate selection, the concurrent probe-and-refresh fan-out, and bounded metrics"
    )]
    pub(super) async fn soft_reset_import_validation_dependents(
        &mut self,
        delta: rustbgpd_transport::ValidationDelta,
    ) -> Result<(), String> {
        let dependency = validation_dependency(&delta);
        let candidates = self.import_validation_candidates(dependency);

        let mut revalidated_locally = 0usize;
        let mut fallback = 0usize;
        let mut refreshed = 0usize;
        let mut skipped_not_established = 0usize;
        let mut skipped_state_unknown = 0usize;
        let mut failures = Vec::new();

        // Every dependent is handled 64 at a time (`bounded_fan_out`): a
        // session that keeps its pre-policy input re-evaluates it locally,
        // even without `local_revalidation`, while the rest are probed and
        // refreshed once Established. Sessions that stopped draining commands
        // cost one window per 64 of them, not one per dependent.
        let mut peers = Vec::with_capacity(candidates.len());
        let mut passes = Vec::with_capacity(candidates.len());
        for peer_key in &candidates {
            let Ok(target) = self.soft_reset_target(peer_key) else {
                continue;
            };
            let managed = &self.peers[peer_key];
            let commands = managed.handle().commands_sender();
            let owed = managed.handle().owed_import_refresh();
            let pending_refresh = managed.pending_refresh;
            let keeps_input = managed.transport_config.retain_pre_policy;
            let peer = peer_key.clone();
            let local_delta = keeps_input.then(|| delta.clone());
            passes.push(async move {
                if let Some(delta) = local_delta {
                    return run_local_validation_pass(
                        peer,
                        target,
                        commands,
                        owed,
                        pending_refresh,
                        delta,
                        dependency,
                    )
                    .await;
                }
                match rustbgpd_transport::PeerHandle::query_state_outcome_with(
                    commands,
                    PEER_QUERY_TIMEOUT,
                )
                .await
                {
                    StateQueryOutcome::State(state)
                        if state.fsm_state == SessionState::Established =>
                    {
                        ValidationPass::Refreshed {
                            local: false,
                            full: true,
                            result: refresh_validation_dependent(
                                &peer,
                                target,
                                &owed,
                                Vec::new(),
                                dependency,
                            )
                            .await,
                        }
                    }
                    StateQueryOutcome::State(_) | StateQueryOutcome::SessionGone => {
                        ValidationPass::NotEstablished
                    }
                    StateQueryOutcome::TimedOut => {
                        owed.ask(pending_refresh);
                        ValidationPass::Unanswered
                    }
                }
            });
            peers.push((peer_key, keeps_input));
        }
        let passes = self
            .await_with_readiness(
                super::bounded_fan_out(passes),
                OperatorReadAdmission::Fenced { reason: "state probes or local re-evaluation and any following Route Refresh during validation-cache fan-out" },
            )
            .await;
        self.drain_readiness_queries().await;
        for ((peer_key, keeps_input), pass) in peers.into_iter().zip(passes) {
            match pass {
                ValidationPass::NotEstablished => skipped_not_established += 1,
                ValidationPass::Unanswered => {
                    skipped_state_unknown += 1;
                    failures.push(if keeps_input {
                        format!(
                            "{peer_key}: local re-evaluation request timed out after {PEER_POLICY_UPDATE_TIMEOUT:?}"
                        )
                    } else {
                        format!(
                            "{peer_key}: state query timed out after {PEER_QUERY_TIMEOUT:?}"
                        )
                    });
                }
                ValidationPass::Local => revalidated_locally += 1,
                ValidationPass::Refreshed {
                    local,
                    full,
                    result,
                } => {
                    if keeps_input && local {
                        revalidated_locally += 1;
                    } else if keeps_input {
                        fallback += 1;
                    }
                    match result {
                        Ok(()) => {
                            refreshed += 1;
                            if keeps_input
                                && full
                                && let Some(managed) = self.peers.get_mut(peer_key)
                            {
                                managed.pending_refresh = false;
                            }
                        }
                        Err(error) => failures.push(error),
                    }
                }
            }
        }

        record_import_validation_refresh_metrics(
            &self.metrics,
            dependency,
            candidates.len(),
            refreshed,
            skipped_not_established,
            skipped_state_unknown,
            failures.len(),
        );
        let dependency_label = import_validation_dependency_label(dependency);
        if revalidated_locally > 0 {
            self.metrics.record_validation_import_refresh(
                dependency_label,
                "revalidated_locally",
                metric_count(revalidated_locally),
            );
        }
        if fallback > 0 {
            self.metrics.record_validation_import_refresh(
                dependency_label,
                "fallback_refresh",
                metric_count(fallback),
            );
        }

        info!(
            ?dependency,
            eligible = candidates.len(),
            refreshed,
            skipped_not_established,
            skipped_state_unknown,
            failures = failures.len(),
            "processed validation-cache import-policy refresh"
        );

        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "validation-cache import refresh failed for {} of {} eligible peers: {}",
                failures.len(),
                candidates.len(),
                failures.join("; ")
            ))
        }
    }

    /// Established-or-not peers whose import chain matches `dependency` state.
    fn import_validation_candidates(&self, dependency: ImportValidationDependency) -> Vec<PeerKey> {
        self.peers
            .iter()
            .filter_map(|(peer_key, managed)| {
                // Any policy sees ASPA `unknown` for every iBGP route.
                if matches!(dependency, ImportValidationDependency::Aspa)
                    && managed.remote_asn == managed.transport_config.peer.local_asn
                {
                    return None;
                }
                // An unknown installed chain may depend on the cache even when
                // the recorded one does not.
                let depends_on_cache = managed.import_install_unknown
                    || managed
                        .import_policy
                        .as_ref()
                        .is_some_and(|chain| match dependency {
                            ImportValidationDependency::Rpki => chain.requires_rpki_validation(),
                            ImportValidationDependency::Aspa => chain.requires_aspa_validation(),
                        });
                depends_on_cache.then(|| peer_key.clone())
            })
            .collect()
    }

    /// RFC 9324 (`[rpki] local_revalidation`): each dependent session
    /// re-evaluates its retained input locally. Route Refresh is sent only to
    /// a session whose retained input is incomplete (reject bound exceeded,
    /// retention started mid-session, or an import-policy refresh still
    /// pending) and for families the store does not hold. The session answers before it re-evaluates, so this pass waits
    /// for command admission and the answer, not for the work.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear pass: candidate selection, typed session answers, fallback delivery, and bounded metrics"
    )]
    pub(super) async fn revalidate_import_validation_dependents(
        &mut self,
        delta: rustbgpd_transport::ValidationDelta,
    ) -> Result<(), String> {
        let dependency = validation_dependency(&delta);
        let candidates = self.import_validation_candidates(dependency);

        let mut revalidated_locally = 0usize;
        let mut fallback = 0usize;
        let mut refreshed = 0usize;
        let mut skipped_not_established = 0usize;
        let mut skipped_state_unknown = 0usize;
        let mut failures = Vec::new();

        // Every dependent is asked, and refreshed if it needs it, 64 at a
        // time (`bounded_fan_out`): sessions that stopped draining commands
        // cost one window per 64 of them, not one per dependent. Each
        // session still sees this pass's command after the previous pass's,
        // in its own command FIFO.
        let mut peers = Vec::with_capacity(candidates.len());
        let mut passes = Vec::with_capacity(candidates.len());
        for peer_key in &candidates {
            let Ok(target) = self.soft_reset_target(peer_key) else {
                continue;
            };
            let managed = &self.peers[peer_key];
            let commands = managed.handle().commands_sender();
            let owed = managed.handle().owed_import_refresh();
            // An unfired import-policy refresh means routes received before
            // the policy change were never re-evaluated under it, so the
            // retained input is not authoritative: refresh.
            let pending_refresh = managed.pending_refresh;
            passes.push(run_local_validation_pass(
                peer_key.clone(),
                target,
                commands,
                owed,
                pending_refresh,
                delta.clone(),
                dependency,
            ));
            peers.push(peer_key);
        }
        let passes = self
            .await_with_readiness(
                super::bounded_fan_out(passes),
                OperatorReadAdmission::Served,
            )
            .await;
        for (peer_key, pass) in peers.into_iter().zip(passes) {
            match pass {
                ValidationPass::Unanswered => {
                    skipped_state_unknown += 1;
                    failures.push(format!(
                        "{peer_key}: local re-evaluation request timed out after {PEER_POLICY_UPDATE_TIMEOUT:?}"
                    ));
                }
                ValidationPass::NotEstablished => skipped_not_established += 1,
                ValidationPass::Local => revalidated_locally += 1,
                ValidationPass::Refreshed {
                    local,
                    full,
                    result,
                } => {
                    if local {
                        revalidated_locally += 1;
                    } else {
                        fallback += 1;
                    }
                    match result {
                        Ok(()) => {
                            refreshed += 1;
                            if full && let Some(managed) = self.peers.get_mut(peer_key) {
                                managed.pending_refresh = false;
                            }
                        }
                        Err(error) => failures.push(error),
                    }
                }
            }
        }

        record_import_validation_refresh_metrics(
            &self.metrics,
            dependency,
            candidates.len(),
            refreshed,
            skipped_not_established,
            skipped_state_unknown,
            failures.len(),
        );
        let dependency_label = import_validation_dependency_label(dependency);
        self.metrics.record_validation_import_refresh(
            dependency_label,
            "revalidated_locally",
            metric_count(revalidated_locally),
        );
        self.metrics.record_validation_import_refresh(
            dependency_label,
            "fallback_refresh",
            metric_count(fallback),
        );

        info!(
            ?dependency,
            eligible = candidates.len(),
            revalidated_locally,
            fallback,
            refreshed,
            skipped_not_established,
            skipped_state_unknown,
            failures = failures.len(),
            "processed validation-cache import re-evaluation"
        );

        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "validation-cache import re-evaluation failed for {} of {} eligible peers: {}",
                failures.len(),
                candidates.len(),
                failures.join("; ")
            ))
        }
    }

    /// Resolve and qualify all potentially affected peers before publication.
    /// A positively down session owes no import replay only when the RIB
    /// confirms it retains no stale routes. Unknown state cannot prove that.
    pub(super) async fn prepare_dataset_dependents(
        &mut self,
        candidate: &Config,
        changed: &[String],
        targets: &mut Vec<ResolvedPeerPolicy>,
    ) -> Result<Vec<DatasetDependent>, String> {
        if changed.is_empty() {
            return Ok(Vec::new());
        }
        let references = |chain: &Option<PolicyChain>| {
            chain
                .as_ref()
                .is_some_and(|chain| reads_changing_dataset(chain.compiled(), changed))
        };
        // ADR-0137: an attached `advertise_policy`, installed or candidate,
        // is an export dependency.
        let candidate_conditional = self
            .conditional_set(candidate)
            .map_err(|error| format!("conditional advertisements: {error}"))?;
        let mut dependents = Vec::new();
        let mut stores = crate::config::ChunkedSetStore::default();
        for (peer, managed) in &self.peers {
            let mut import = references(&managed.import_policy);
            let mut export = references(&managed.export_policy)
                || self.conditional_advertise_policy_references(peer, changed)
                || candidate_conditional.advertise_policy_references(&peer.rib_endpoint(), changed);
            if managed.is_dynamic {
                // Resolution already chose the actual install for this session:
                // a new chain, a retirement pin, or no change. Re-resolving the
                // group here would count a deferred chain as a live reader.
                if let Ok(index) = targets.binary_search_by(|target| {
                    (target.address, &target.interface, &target.vrf).cmp(&(
                        peer.address,
                        &peer.interface,
                        &peer.vrf,
                    ))
                }) {
                    import |= references(&targets[index].import_policy);
                    export |= references(&targets[index].export_policy);
                }
            } else if let Some(neighbor) = candidate.neighbor_record(peer) {
                let chains = candidate
                    .effective_policy_for_neighbor_in(
                        &neighbor,
                        managed.rfc8212_external,
                        stores.next_store(),
                    )
                    .map_err(|error| format!("dataset dependent {peer}: {error}"))?;
                import |= references(&chains.import);
                export |= references(&chains.export);
            }
            if import || export {
                dependents.push(DatasetDependent {
                    peer: peer.clone(),
                    import,
                    export,
                });
            }
        }
        dependents.sort_by(|left, right| left.peer.cmp(&right.peer));
        self.finish_owed_dependents(&dependents, targets).await?;
        Ok(dependents)
    }

    /// Qualify each dependent, then finish the import and export work it still
    /// owes under its installed policies, before anything new takes effect.
    async fn finish_owed_dependents(
        &mut self,
        dependents: &[DatasetDependent],
        targets: &mut Vec<ResolvedPeerPolicy>,
    ) -> Result<(), String> {
        let mut window = CleanStateQueryWindow::default();
        // Same shape as the policy walk: these proofs queue on the RIB's
        // primary lane one dependent at a time, so bound the fan-out in total.
        let mut rib_budget = LazyRibBudget::default();
        let mut repairs = Vec::new();
        let mut owed_exports = Vec::new();
        let mut needs_room = false;
        for dependent in dependents {
            let key = &dependent.peer;
            let peer = &self.peers[key];
            if !(dependent.export && peer.pending_export_apply) {
                continue;
            }
            // Only a known installed policy of the sole session can be resent.
            if peer.export_install_unknown || peer.pending_inbound.is_some() {
                return Err(unsettled_export(key));
            }
            // A session that went down has no registration and sends nothing.
            needs_room |= peer
                .handle()
                .capture_export_registration(self.rib_peer_of(key), peer.session_id())
                .is_some();
        }
        // Before the RIB proofs below, which wait longer for the same queue.
        if needs_room {
            self.require_rib_room(OperatorReadAdmission::Served)
                .await
                .map_err(|failure| failure.message)?;
        }
        for dependent in dependents {
            let key = &dependent.peer;
            let peer = &self.peers[key];
            let export_owed = dependent.export && peer.pending_export_apply;
            let owner = if dependent.import && peer.pending_refresh {
                // Resolution visits sorted live keys, excluding removals,
                // replacements and unresolved dynamic peers.
                if peer.import_install_unknown
                    || peer.pending_inbound.is_some()
                    || targets
                        .binary_search_by(|target| {
                            (target.address, &target.interface, &target.vrf).cmp(&(
                                key.address,
                                &key.interface,
                                &key.vrf,
                            ))
                        })
                        .is_err()
                {
                    return Err(format!(
                        "dataset dependent {key} has unsettled policy refresh work (import)"
                    ));
                }
                Some(DownImportSample::capture(
                    peer,
                    key,
                    peer.transport_config.neighbor_counters.flaps(),
                ))
            } else {
                None
            };
            let established = self
                .qualify_dataset_dependent(
                    dependent,
                    &mut window,
                    &mut rib_budget,
                    OperatorReadAdmission::Served,
                )
                .await?;
            if let Some(owner) = owner {
                repairs.push((key, owner, established));
            }
            // A down peer exports nothing: its next registration takes the
            // installed policy and the live contents. Its marker stays.
            if export_owed && established {
                owed_exports.push(key);
            }
        }
        // Finish OLD before any candidate effect or rollback snapshot.
        // A sibling's refusal must not undo an acknowledged repair.
        let settled = !repairs.is_empty() || !owed_exports.is_empty();
        for key in owed_exports {
            self.finish_owed_export(key, &mut rib_budget).await?;
        }
        if !repairs.is_empty() {
            let deadline =
                tokio::time::Instant::now() + window.remaining_retry_budget().unwrap_or_default();
            for (key, owner, established) in repairs {
                self.finish_dataset_import(key, &owner, established, deadline)
                    .await?;
            }
        }
        if settled {
            targets.retain(|target| {
                let key = target.key();
                !self.peers[&key]
                    .policy_settled(target.import_policy.as_ref(), target.export_policy.as_ref())
            });
        }
        Ok(())
    }

    /// Resend `key`'s installed export policy and settle its marker on the
    /// RIB's answer, for the registration that owes it and within `budget`.
    async fn finish_owed_export(
        &mut self,
        key: &PeerKey,
        budget: &mut LazyRibBudget,
    ) -> Result<(), String> {
        let refused = |reason: &str| format!("{}: {reason}", unsettled_export(key));
        let peer = &self.peers[key];
        let policy = peer.export_policy.clone();
        let owner = peer
            .handle()
            .capture_export_registration(self.rib_peer_of(key), peer.session_id())
            .ok_or_else(|| refused("the session has no RIB registration"))?;
        self.replace_peer_export_policy_in_rib(
            owner.peer,
            policy,
            Some(&owner),
            Some(budget),
            OperatorReadAdmission::Served,
        )
        .await
        .map_err(|error| refused(&error.to_string()))?;
        if let Some(peer) = self.peers.get_mut(key) {
            peer.pending_export_apply = false;
        }
        Ok(())
    }

    async fn finish_dataset_import(
        &mut self,
        key: &PeerKey,
        owner: &DownImportSample,
        established: bool,
        deadline: tokio::time::Instant,
    ) -> Result<(), String> {
        let refused =
            || format!("dataset dependent {key} has unsettled policy refresh work (import)");
        let current = |peer: &super::ManagedPeer| {
            peer.pending_inbound.is_none() && owner.still_matches(peer, key)
        };
        let peer = self.peers.get(key).ok_or_else(refused)?;
        if !current(peer) || tokio::time::Instant::now() >= deadline {
            return Err(refused());
        }
        let served = OperatorReadAdmission::Served;
        let accepted = if established {
            // This is already the retry. Never start another allowance
            // after a lost acknowledgement, even for an ending session.
            self.send_policy_refresh(key, true, Some(deadline), served)
                .await
                .is_ok()
        } else {
            let commands = peer.handle().commands_sender();
            let read = async {
                let (reply, answer) = oneshot::channel();
                commands
                    .send(rustbgpd_transport::PeerCommand::ConfirmDownImport { reply })
                    .await
                    .ok()?;
                answer.await.ok()
            };
            matches!(self.await_with_readiness(tokio::time::timeout_at(deadline, read), served).await,
                Ok(Some(rustbgpd_rib::ImportRollbackTeardown::Confirmed { peer, session_id }))
                    if peer != PeerId::UNASSIGNED && peer == owner.rib_peer && session_id == owner.session)
        };
        if !accepted
            || tokio::time::Instant::now() >= deadline
            || !self.peers.get(key).is_some_and(current)
        {
            return Err(refused());
        }
        // A connection that starts after confirmation accepts its routes
        // under the installed chain. Publication still has its own refresh.
        self.peers
            .get_mut(key)
            .expect("checked owner")
            .pending_refresh = false;
        Ok(())
    }

    /// Returns whether the current session owes Established refresh work.
    async fn qualify_dataset_dependent(
        &mut self,
        dependent: &DatasetDependent,
        window: &mut CleanStateQueryWindow,
        rib_budget: &mut LazyRibBudget,
        operator_reads: OperatorReadAdmission,
    ) -> Result<bool, String> {
        let peer = &dependent.peer;
        let commands = self
            .peers
            .get(peer)
            .ok_or_else(|| format!("dataset dependent {peer} is no longer managed"))?
            .handle()
            .commands_sender();
        match self
            .query_clean_session_state(commands, window, operator_reads)
            .await
        {
            StateQueryOutcome::State(state) if state.fsm_state == SessionState::Established => {
                if dependent.import
                    && !state
                        .negotiated_session
                        .is_some_and(|negotiated| negotiated.import_data_replay_available)
                {
                    return Err(format!(
                        "dataset dependent {peer} has no Route Refresh capability"
                    ));
                }
                Ok(true)
            }
            StateQueryOutcome::State(_) => {
                // The existing RFC 8212 presence-change preflight uses the
                // same RIB proof: actor-local emptiness alone misses GR/LLGR.
                let retained = self
                    .query_peer_retained_stale(peer, Some(&mut *rib_budget), operator_reads)
                    .await
                    .map_err(|error| error.message)?;
                if retained != 0 {
                    return Err(format!(
                        "dataset dependent {peer} retains {retained} stale routes"
                    ));
                }
                Ok(false)
            }
            StateQueryOutcome::SessionGone => {
                Err(format!("dataset dependent {peer} session is gone"))
            }
            StateQueryOutcome::TimedOut => {
                Err(format!("dataset dependent {peer} state is unknown"))
            }
        }
    }

    /// A down peer or deferred `PeerUp` has no member view to refresh.
    /// The RIB discards affected tables built for waiting first members
    /// before acknowledging the change, even with no registered targets.
    ///
    /// Export batches have a channel admission deadline: nothing has been
    /// dispatched before it, so expiry is a clean rejection. Invalidation
    /// alone waits for room under the generation's settlement budget, like
    /// the conditional re-observation it can precede. Once dispatched, the RIB
    /// runs the whole re-evaluation (OLD capture, group restaging and the
    /// members' dirty resyncs) before replying, and it cannot be cancelled.
    /// At full-table scale that is tens of seconds, so the reply wait has no
    /// deadline of its own, like the export-policy cohort transition: a
    /// timer here could not stop the work, only misreport a healthy
    /// completion as ambiguous. The owning operation's settlement budget
    /// bounds a RIB that never answers, and a dropped reply is ambiguous.
    pub(super) async fn reevaluate_dataset_exports(
        &mut self,
        peers: Vec<PeerKey>,
        operator_reads: OperatorReadAdmission,
        swaps: Option<Vec<rustbgpd_rib::DatasetSwap>>,
    ) -> Result<(), DatasetRefreshFailure> {
        // Every RIB keeps output that read the old contents.
        for vrf in self.rib_tables() {
            let peers = peers.iter().filter(|peer| peer.vrf == vrf);
            let peers = peers.cloned().collect();
            self.reevaluate_dataset_exports_in(
                vrf.as_deref(),
                peers,
                operator_reads,
                swaps.clone(),
            )
            .await
            .map_err(|failure| match failure {
                // The tables before this one have moved already.
                DatasetRefreshFailure::Rejected(message) if vrf.is_some() => {
                    DatasetRefreshFailure::Ambiguous(message)
                }
                failure => failure,
            })?;
        }
        Ok(())
    }

    async fn reevaluate_dataset_exports_in(
        &mut self,
        vrf: Option<&str>,
        peers: Vec<PeerKey>,
        operator_reads: OperatorReadAdmission,
        swaps: Option<Vec<rustbgpd_rib::DatasetSwap>>,
    ) -> Result<(), DatasetRefreshFailure> {
        let Some(rib_tx) = self.rib_in(vrf).map(|(tx, _)| tx.clone()) else {
            return Ok(());
        };
        let rib_peers: Vec<PeerId> = peers
            .into_iter()
            .map(|peer| self.rib_peer_of(&peer))
            .collect();
        let permit = if rib_peers.is_empty() {
            self.await_with_readiness(rib_tx.reserve(), operator_reads)
                .await
        } else {
            let deadline = tokio::time::Instant::now() + RIB_REPLY_TIMEOUT;
            match self
                .await_with_readiness(
                    tokio::time::timeout_at(deadline, rib_tx.reserve()),
                    operator_reads,
                )
                .await
            {
                Ok(result) if tokio::time::Instant::now() < deadline => result,
                _ => {
                    return Err(DatasetRefreshFailure::Rejected(
                        "dataset export RIB capacity deadline before dispatch".to_string(),
                    ));
                }
            }
        }
        .map_err(|_| {
            DatasetRefreshFailure::Rejected(
                "dataset export RIB unavailable before dispatch".to_string(),
            )
        })?;
        let (reply, response) = oneshot::channel();
        permit.send(RibUpdate::ReevaluatePeerExportPolicies {
            peers: rib_peers,
            swaps,
            reply,
        });
        match self.await_with_readiness(response, operator_reads).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error @ RibCommandError::NotFound(_))) => Err(DatasetRefreshFailure::Rejected(
                format!("dataset export re-evaluation: {error}"),
            )),
            Ok(Err(
                error @ (RibCommandError::Internal(_)
                | RibCommandError::FailedPrecondition(..)
                | RibCommandError::PreconditionFailed(_)
                | RibCommandError::ResourceExhausted(..)),
            )) => Err(DatasetRefreshFailure::Ambiguous(format!(
                "dataset export re-evaluation: {error}"
            ))),
            Err(_) => Err(DatasetRefreshFailure::Ambiguous(
                "dataset export RIB dropped acknowledgement".to_string(),
            )),
        }
    }

    /// Settle `dependents`, then put back each export marker's earlier value:
    /// the step settles only its own work. `Ambiguous` leaves markers armed.
    pub(super) async fn refresh_dataset_generation_dependents(
        &mut self,
        dependents: &[DatasetDependent],
        swaps: Option<Vec<rustbgpd_rib::DatasetSwap>>,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), DatasetRefreshFailure> {
        let prior: Vec<bool> = dependents
            .iter()
            .map(|dependent| self.peers.get(&dependent.peer))
            .map(|managed| managed.is_some_and(|managed| managed.pending_export_apply))
            .collect();
        let result = self
            .settle_dataset_dependents(dependents, swaps, operator_reads)
            .await;
        if !matches!(result, Err(DatasetRefreshFailure::Ambiguous(_))) {
            for (dependent, prior) in dependents.iter().zip(prior) {
                if let Some(managed) = self.peers.get_mut(&dependent.peer) {
                    managed.pending_export_apply = prior;
                }
            }
        }
        result
    }

    /// Local command settlement only: import acknowledgements do not prove
    /// remote replay completion, and export acknowledgement is not wire receipt.
    /// Required pending markers remain armed on any uncertain outcome.
    #[expect(
        clippy::too_many_lines,
        reason = "dataset settlement keeps qualification, export replay, import refresh, and cleanup in one ordered operation"
    )]
    async fn settle_dataset_dependents(
        &mut self,
        dependents: &[DatasetDependent],
        swaps: Option<Vec<rustbgpd_rib::DatasetSwap>>,
        operator_reads: OperatorReadAdmission,
    ) -> Result<(), DatasetRefreshFailure> {
        // Publication (or restoration) has already happened. Record the
        // refresh now owed before a state query itself can become ambiguous.
        // The caller saved the export markers first.
        for dependent in dependents {
            let managed = self.peers.get_mut(&dependent.peer).ok_or_else(|| {
                DatasetRefreshFailure::Ambiguous(format!(
                    "dataset dependent {} is no longer managed",
                    dependent.peer
                ))
            })?;
            managed.pending_refresh |= dependent.import;
            managed.pending_export_apply |= dependent.export;
        }
        let mut window = CleanStateQueryWindow::default();
        // One budget for this whole settlement's RIB proofs, for the same
        // reason the policy walk has one: they are serial and per dependent.
        // It covers the proofs only: the export and import legs between them
        // are bounded by the owner's settlement budget, and an export may
        // legitimately take longer than this whole proof budget.
        let mut rib_budget = LazyRibBudget::default();
        let mut established = Vec::with_capacity(dependents.len());
        for dependent in dependents {
            established.push(
                self.qualify_dataset_dependent(
                    dependent,
                    &mut window,
                    &mut rib_budget,
                    operator_reads,
                )
                .await
                .map_err(DatasetRefreshFailure::Ambiguous)?,
            );
        }
        let mut exports = Vec::new();
        for (dependent, is_established) in dependents.iter().zip(&established) {
            if dependent.export {
                if *is_established {
                    exports.push(dependent.peer.clone());
                } else {
                    let export_started = tokio::time::Instant::now();
                    self.reevaluate_dataset_exports(
                        vec![dependent.peer.clone()],
                        operator_reads,
                        None,
                    )
                    .await?;
                    rib_budget.exclude_since(export_started);
                    // A missing outbound registration is safe only while this
                    // exact managed session still positively reports down.
                    if self
                        .qualify_dataset_dependent(
                            dependent,
                            &mut window,
                            &mut rib_budget,
                            operator_reads,
                        )
                        .await
                        .map_err(DatasetRefreshFailure::Ambiguous)?
                    {
                        return Err(DatasetRefreshFailure::Rejected(format!(
                            "dataset dependent {} established during down-peer export settlement",
                            dependent.peer
                        )));
                    }
                }
            }
        }
        let refresh_started = tokio::time::Instant::now();
        // A down export dependent already forced an unbounded invalidation.
        // Otherwise even an empty roster must reach the RIB.
        if !exports.is_empty() || !dependents.iter().any(|dependent| dependent.export) {
            self.reevaluate_dataset_exports(exports, operator_reads, swaps)
                .await?;
        }
        // The retries have an allowance of their own: a miss in the state checks
        // below stops the daemon, so a busy session must not use up theirs.
        let mut refresh_window = CleanStateQueryWindow::default();
        for (dependent, is_established) in dependents.iter().zip(&established) {
            if dependent.import
                && *is_established
                && let Err(failure) = self
                    .send_policy_refresh_with_retry(
                        &dependent.peer,
                        false,
                        None,
                        &mut refresh_window,
                        operator_reads,
                    )
                    .await
            {
                let message = format!(
                    "dataset import refresh {}: {}",
                    dependent.peer, failure.error
                );
                // The session never acts on a withdrawn request, so the unwind
                // can put the old dataset back and ask every dependent again.
                return Err(
                    if failure.unanswered == Some(super::lifecycle::Unanswered::ReplyLost) {
                        DatasetRefreshFailure::Ambiguous(message)
                    } else {
                        DatasetRefreshFailure::Rejected(message)
                    },
                );
            }
        }
        rib_budget.exclude_since(refresh_started);
        for (dependent, was_established) in dependents.iter().zip(&established) {
            let now_established = self
                .qualify_dataset_dependent(dependent, &mut window, &mut rib_budget, operator_reads)
                .await
                .map_err(DatasetRefreshFailure::Ambiguous)?;
            if !was_established && now_established {
                return Err(DatasetRefreshFailure::Rejected(format!(
                    "dataset dependent {} established during refresh settlement",
                    dependent.peer
                )));
            }
            let managed = self
                .peers
                .get_mut(&dependent.peer)
                .expect("generation retains managed peer");
            // Clear import only after both local legs and final state settled.
            if dependent.import {
                managed.pending_refresh = false;
            }
        }
        if !dependents.is_empty() {
            let refreshed = established
                .iter()
                .filter(|established| **established)
                .count();
            info!(
                eligible = dependents.len(),
                refreshed,
                skipped_not_established = dependents.len() - refreshed,
                skipped_state_unknown = 0,
                failures = 0,
                "processed dataset-swap dependency-scoped refresh"
            );
        }
        Ok(())
    }

    /// Apply one peer's resolved chains, then re-read the ADR-0112 gauges off
    /// whatever ended up installed.
    ///
    /// The refresh runs on *every* exit, success and bail alike, because a
    /// bail can legitimately leave one direction advanced and the other still
    /// on its prior chain (the cross-side carry case). Reading the installed
    /// chains afterwards reports that mixed state correctly; deriving the
    /// gauge from the candidate chains the caller passed in would not.
    #[expect(
        clippy::too_many_arguments,
        reason = "one live-apply seam carries both chains, refresh handling, rollback planning, and the caller's shared walk budgets"
    )]
    async fn update_runtime_policies_for_peer_key(
        &mut self,
        peer_key: PeerKey,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        refresh_failure: RefreshFailureHandling,
        install: rustbgpd_transport::ImportPolicyInstall,
        rollback_plan: Option<(usize, &mut Option<PolicyRollbackPeerPlan>)>,
        require_clean_state: bool,
        window: &mut CleanStateQueryWindow,
        rib_budget: Option<&mut LazyRibBudget>,
        operator_reads: OperatorReadAdmission,
        reset_sessions: Option<&mut Vec<PeerKey>>,
        work: Option<&mut PriorPolicyWork>,
    ) -> Result<(), PolicyApplyFailure> {
        let result = self
            .apply_runtime_policies_for_peer_key(
                peer_key.clone(),
                import_policy,
                export_policy,
                refresh_failure,
                install,
                rollback_plan,
                require_clean_state,
                window,
                rib_budget,
                operator_reads,
                reset_sessions,
                work,
            )
            .await;
        self.refresh_rfc8212_policy_metrics(&peer_key);
        result
    }

    /// Whether the walk that owns the actor holds the end of `peer_key`'s
    /// session task. If it does, no session is left to install a chain or
    /// to refresh, and the peer is retired or given a new session when the
    /// walk ends, its RIB state going with its `PeerDown`: the peer takes
    /// `import_policy` and `export_policy` as a known-down peer does and owes
    /// nothing. Every session step of a walk, per-peer or cohort, forward or
    /// rollback, asks this first, and the rollback's exact-pending scan skips
    /// such a peer.
    fn adopt_policies_of_held_task_exit(
        &mut self,
        peer_key: &PeerKey,
        import_policy: Option<&PolicyChain>,
        export_policy: Option<&PolicyChain>,
    ) -> bool {
        if !self.owned_walk_holds_task_exit(peer_key) {
            return false;
        }
        let Some(managed) = self.peers.get_mut(peer_key) else {
            return false;
        };
        managed.import_policy = import_policy.cloned();
        managed.export_policy = export_policy.cloned();
        managed.import_install_unknown = false;
        managed.export_install_unknown = false;
        managed.pending_refresh = false;
        managed.pending_export_apply = false;
        managed.policy_known_down = true;
        true
    }

    /// A held task exit has no live session to reconcile installed bounds.
    fn adopt_held_import_limits(&mut self, peer: &PeerKey, limits: ImportLimits) {
        let label = self.peer_metric_label(peer);
        self.metrics
            .sync_max_prefix_exceeded_bounds(&label, limits.configured_max_prefix_bounds());
        self.peers
            .get_mut(peer)
            .expect("adopted peer")
            .adopt_import_limits(limits);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "runtime policy application keeps ordered import and export transitions together"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "one live-apply seam carries both chains, refresh handling, rollback planning, and the caller's shared walk budgets"
    )]
    async fn apply_runtime_policies_for_peer_key(
        &mut self,
        peer_key: PeerKey,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        refresh_failure: RefreshFailureHandling,
        install: rustbgpd_transport::ImportPolicyInstall,
        rollback_plan: Option<(usize, &mut Option<PolicyRollbackPeerPlan>)>,
        require_clean_state: bool,
        window: &mut CleanStateQueryWindow,
        mut rib_budget: Option<&mut LazyRibBudget>,
        operator_reads: OperatorReadAdmission,
        reset_sessions: Option<&mut Vec<PeerKey>>,
        mut work: Option<&mut PriorPolicyWork>,
    ) -> Result<(), PolicyApplyFailure> {
        use std::fmt::Write as _;
        let address = peer_key.address;

        let limits = self
            .paired_import_limits
            .get(&peer_key)
            .map(|pair| pair.for_install(install));
        if self.adopt_policies_of_held_task_exit(
            &peer_key,
            import_policy.as_ref(),
            export_policy.as_ref(),
        ) {
            if let Some(limits) = limits {
                self.adopt_held_import_limits(&peer_key, limits);
            }
            return Ok(());
        }

        // ADR-0112: the last gate before this peer is touched. Every live chain
        // apply funnels through here — the snapshot transaction, `hot_update_peer`
        // for a neighbor or peer-group field edit, and the honor-knob fan-outs —
        // so qualifying an import-presence transition here covers all of them,
        // and re-running it after the multi-peer preflight is what catches a peer
        // that flapped in between. Rollback applies are exempt: restoring a prior
        // chain is best-effort by contract and must never be blocked by the state
        // that made the forward apply fail.
        let rfc8212_fatal_transition = matches!(refresh_failure, RefreshFailureHandling::Fatal)
            && install == rustbgpd_transport::ImportPolicyInstall::Change
            && self.rfc8212_import_presence_transition(&peer_key, import_policy.as_ref());
        // True only for the Established case: that peer's `AdjRibIn` holds
        // routes the prior verdict accepted, so its refresh is the transition's
        // whole convergence and an undelivered one is fatal. A down peer with
        // nothing retained owes no refresh, so the guard below must not fire
        // for it.
        let rfc8212_refresh_required = rfc8212_fatal_transition
            && self
                .qualify_rfc8212_import_transition(
                    &peer_key,
                    rib_budget.as_deref_mut(),
                    operator_reads,
                    None,
                )
                .await?;

        let Some((handle, managed)) = self.peers.get_mut_with_handle(&peer_key) else {
            return Ok(());
        };

        // Capture the *prior* import policy before clobbering so we
        // can decide at the end whether to issue a Route Refresh.
        // `update_import_policy_with` only swaps the policy
        // reference for *future* inbound UPDATEs — routes already in
        // AdjRibIn were accepted under the old policy and stay there
        // until the peer re-advertises. Without an automatic refresh
        // here, a permit→deny edit silently leaves forbidden routes
        // flowing.
        //
        // An unacknowledged update may have installed after all, so equality
        // with bookkeeping proves nothing until a later update is
        // acknowledged: treat that side as changed and resend it.
        let is_rollback = !matches!(refresh_failure, RefreshFailureHandling::Fatal);
        let import_changed = managed.import_install_unknown
            || managed.import_policy != import_policy
            || (is_rollback && work.as_ref().is_some_and(|w| !w.import.unchanged));
        let different_export =
            !managed.export_install_unknown && managed.export_policy != export_policy;
        let export_changed = managed.export_install_unknown
            || different_export
            || (is_rollback && work.as_ref().is_some_and(|w| !w.export.unchanged));

        // Drain any pending refresh / pending export-apply from a
        // prior call. If a previous round wanted to retry but the
        // session-side update failed (or the peer wasn't Established
        // yet for the import refresh), we re-arm so this call retries
        // in lockstep with whatever new edits the current call brings.
        // Compensation does not own a retry under an unchanged OLD chain.
        // Leave that marker alone; the exact check still detects lost intent.
        let had_pending_refresh =
            (!is_rollback || import_changed) && std::mem::take(&mut managed.pending_refresh);
        let had_pending_export_apply =
            (!is_rollback || export_changed) && std::mem::take(&mut managed.pending_export_apply);
        if is_rollback && !import_changed && !export_changed {
            return Ok(());
        }

        // Keep each install's wall-clock deadline. Serve readiness, but
        // fence operator reads until the corresponding bookkeeping settles.
        //
        // Hot-apply to the session FIRST and defer advancing
        // `managed.import_policy` / `managed.export_policy` until the
        // session acknowledges. If the session-side update fails (task
        // back-pressured past the deadline, task exited, mpsc full),
        // leaving the daemon's bookkeeping at the prior value lets the
        // next call's `import_changed` / `export_changed` comparisons
        // still see a delta and retry. The previous "advance
        // bookkeeping then warn-and-continue on session error" pattern
        // allowed the daemon to believe the new policy was live while
        // the session task still held the old one — and worse, would
        // then fire Route Refresh against the session, which would
        // re-evaluate AdjRibIn against the *old* policy and silently
        // keep forbidden routes flowing.
        //
        // A side whose resolved chain is CONTENT-EQUAL to the installed
        // one (`PolicyChain: PartialEq` — the same equality the
        // update-group registry keys on) is skipped entirely: no
        // session command, so no import-generation bump and no term-hit
        // counter reset on a peer an rpol/catalog edit didn't actually
        // touch. Every reinstall fan-out (SIGHUP rpol overlay, catalog
        // edits, the ADR-0076 txn executor, honor-knob toggles) routes
        // through here, so this is the one place the scoping lives.
        // A forward apply is a change the session refuses for a peer without
        // Route Refresh; a rollback or compensation restores the chain it
        // held before, which the caller states as `install`.
        let session_started = tokio::time::Instant::now();
        let import_apply_result = if import_changed {
            if let Some(w) = work.as_deref_mut() {
                w.import.unchanged = false;
            }
            let commands = handle.commands_sender();
            self.await_session_sweep(rustbgpd_transport::PeerHandle::update_import_policy_with(
                commands,
                import_policy.clone(),
                install,
                limits,
                PEER_POLICY_UPDATE_TIMEOUT,
            ))
            .await
        } else {
            Ok(())
        };
        let managed = self.peers.get_mut(&peer_key).expect("owned policy update");
        if let Err(error) = &import_apply_result
            && refused_unchanged(install, &import_apply_result)
        {
            if let Some(budget) = rib_budget.as_deref_mut() {
                budget.exclude_since(session_started);
            }
            // The session did not take the change, so nothing moved:
            // restore the retry intent taken above and touch nothing else.
            managed.pending_refresh = had_pending_refresh;
            managed.pending_export_apply = had_pending_export_apply;
            return Err(install_refusal(&peer_key, error));
        }
        let import_apply_failed = if let Err(error) = &import_apply_result {
            warn!(
                peer = %peer_key.log_name(),
                error = %error,
                "failed to hot-apply import policy to peer session; retaining prior policy in daemon bookkeeping for retry"
            );
            managed.import_install_unknown = true;
            true
        } else {
            if import_changed {
                managed.import_policy = import_policy;
                if let Some(limits) = limits {
                    managed.adopt_import_limits(limits);
                }
            }
            managed.import_install_unknown = false;
            false
        };

        if !import_apply_failed {
            self.drain_operator_queries(operator_reads).await;
        }
        // Only an acknowledged forward install can introduce a claim.
        let retention_claim = import_changed
            && install == rustbgpd_transport::ImportPolicyInstall::Change
            && !import_apply_failed;
        let managed = &self.peers[&peer_key];
        let session_id = managed.session_id();
        // Freeze the session's target before sending the install. Looking it
        // up by address afterwards cannot identify which neighbor accepted C.
        let installed_peer = managed.transport_config.rib_peer.current(address);
        let commands = managed.handle().commands_sender();

        let export_apply_result = if export_changed {
            self.await_session_sweep(rustbgpd_transport::PeerHandle::update_export_policy_with(
                commands.clone(),
                export_policy.clone(),
                PEER_POLICY_UPDATE_TIMEOUT,
            ))
            .await
        } else {
            Ok(())
        };
        let managed = self.peers.get_mut(&peer_key).expect("owned policy update");
        let export_refused = refused_unchanged(install, &export_apply_result);
        if let Err(error) = &export_apply_result
            && export_refused
            && !import_changed
        {
            if let Some(budget) = rib_budget.as_deref_mut() {
                budget.exclude_since(session_started);
            }
            // As for a refused import. After an accepted import the update is
            // half done, which the bail below reports.
            managed.pending_refresh = had_pending_refresh;
            managed.pending_export_apply = had_pending_export_apply;
            return Err(install_refusal(&peer_key, error));
        }
        if export_changed
            && !export_refused
            && let Some(w) = work.as_deref_mut()
        {
            w.export.unchanged = false;
        }
        let export_apply_failed = if let Err(error) = &export_apply_result {
            warn!(
                peer = %peer_key.log_name(),
                error = %error,
                "failed to hot-apply export policy to peer session; retaining prior policy in daemon bookkeeping for retry"
            );
            managed.export_install_unknown |= !export_refused;
            true
        } else {
            if export_changed {
                managed.export_policy.clone_from(&export_policy);
            }
            managed.export_install_unknown = false;
            false
        };

        let state_reads = if import_apply_failed || export_apply_failed {
            OperatorReadAdmission::Fenced {
                reason: "a failed session apply must retain its retry intent before reads resume",
            }
        } else {
            operator_reads
        };
        self.drain_operator_queries(state_reads).await;
        let session_state = if require_clean_state || is_rollback {
            self.query_clean_session_state(commands, window, state_reads)
                .await
        } else {
            self.await_with_readiness(
                rustbgpd_transport::PeerHandle::query_state_outcome_with(
                    commands,
                    PEER_QUERY_TIMEOUT,
                ),
                state_reads,
            )
            .await
        };
        if let Some(budget) = rib_budget.as_deref_mut() {
            budget.exclude_since(session_started);
        }
        let is_established = matches!(
            session_state,
            StateQueryOutcome::State(ref state)
                if state.fsm_state == SessionState::Established
        );
        let is_known_non_established = matches!(
            session_state,
            StateQueryOutcome::State(ref state)
                if state.fsm_state != SessionState::Established
        );

        // A positively known-down peer holds the accepted session chain
        // for the new import/export policy, so it owes no Route Refresh
        // and no convergence-debt rollback; record the classification
        // so the debt scan skips it.
        if let Some(managed) = self.peers.get_mut(&peer_key) {
            managed.policy_known_down = is_known_non_established;
        }

        let needs_refresh = import_changed || had_pending_refresh;
        let needs_export_apply = export_changed || had_pending_export_apply;

        // Bail before the RIB update and Route Refresh if either side
        // failed under an apply-changing intent. The bail decision is
        // not gated on `is_established` for either side: Route Refresh
        // is gated separately by `soft_reset_in`'s own Established
        // check, but the *failure-surfacing* decision is independent.
        // For non-Established peers the same staleness exists — the
        // session task may eventually drop the queued command (task
        // dies before processing) and reach Established holding the
        // prior policy. Without bailing, `apply_policy_change_owned` would
        // advance `current_config`, leaving no signal that the edit
        // didn't actually land.
        //
        //   - Import bail: session didn't acknowledge the new import
        //     policy under refresh intent. For Established peers this
        //     also prevents firing Route Refresh against a session
        //     that still holds the prior policy, which would
        //     re-evaluate AdjRibIn against the *old* policy.
        //
        //   - Export bail: session didn't acknowledge the new export
        //     policy under export-apply intent. Letting bookkeeping
        //     advance here would (a) leave the peer announcing under
        //     the prior export policy until something else triggered
        //     a re-apply, and (b) drift the RIB's view
        //     (`ReplacePeerExportPolicy`) away from the session's
        //     view if we proceeded to the RIB update step.
        //
        // Set the matching pending flag(s) so the next call retries,
        // then return Err so the caller (gRPC reply, SIGHUP reload
        // halt path) surfaces the failure rather than logging-and-
        // forgetting.
        let import_bail = import_apply_failed && needs_refresh;
        let export_bail = export_apply_failed && needs_export_apply;
        if import_bail || export_bail {
            if let Some(managed) = self.peers.get_mut(&peer_key) {
                // Carry forward *all* unfired apply / refresh intent
                // across the bail, not just the side that triggered
                // the bail. Critical cross-side case: import-apply
                // succeeded (so `managed.import_policy` already
                // advanced) but the export bail stops us before
                // `soft_reset_in`. If we only set the bail-triggering
                // flag, the next retry would see `import_changed =
                // false` (bookkeeping already advanced) and
                // `had_pending_refresh = false`, compute
                // `needs_refresh = false`, and silently skip Route
                // Refresh — leaving AdjRibIn routes accepted under
                // the prior import policy stuck against a session
                // that now has the new policy. Setting both flags
                // whenever the corresponding intent was present
                // makes the retry pipeline pick up *every* unfired
                // step regardless of which side bailed.
                if needs_refresh {
                    managed.pending_refresh = true;
                }
                // A withdrawn export install owes nothing new: the record
                // still differs from the requested chain, so a retry sends it.
                if needs_export_apply && (!export_refused || had_pending_export_apply) {
                    managed.pending_export_apply = true;
                }
            }
            let mut detail = String::new();
            if import_bail {
                let import_err = import_apply_result
                    .as_ref()
                    .err()
                    .map(std::string::ToString::to_string)
                    .unwrap_or_default();
                let _ = write!(detail, "import: {import_err}");
            }
            if export_bail {
                if !detail.is_empty() {
                    detail.push_str("; ");
                }
                let export_err = export_apply_result
                    .as_ref()
                    .err()
                    .map(std::string::ToString::to_string)
                    .unwrap_or_default();
                let _ = write!(detail, "export: {export_err}");
            }
            // Bailed before `soft_reset_in` was ever called: no family was
            // requested, so `AdjRibIn` provably never left the prior policy.
            return Err(format!(
                "policy hot-apply to peer {address} failed; retry deferred to next \
                 update_runtime_policies call: {detail}"
            )
            .into());
        }

        // A positively known-down peer has no AdjRibIn to refresh and no RIB
        // outbound registration: the session actor accepted the new session
        // chain in memory, and the PeerUp transition deliberately leaves intent in
        // charge of installing it and re-registering with the RIB without a
        // retry marker. Ambiguous observations (TimedOut / SessionGone) keep
        // failing closed: they cannot prove the session kept the edit.
        if require_clean_state
            && !is_known_non_established
            && (needs_refresh || needs_export_apply)
            && !is_established
        {
            if let Some(managed) = self.peers.get_mut(&peer_key) {
                if needs_refresh {
                    managed.pending_refresh = true;
                }
                if needs_export_apply {
                    managed.pending_export_apply = true;
                }
            }
            let code = match session_state {
                StateQueryOutcome::State(_) => RuntimeConfigPolicyFailureCode::StateNonEstablished,
                StateQueryOutcome::SessionGone => RuntimeConfigPolicyFailureCode::StateSessionGone,
                StateQueryOutcome::TimedOut => RuntimeConfigPolicyFailureCode::StateRetryExhausted,
            };
            return Err(PolicyApplyFailure {
                code,
                message: code.as_str().to_string(),
                refresh_delivery_began: false,
            });
        }

        let static_registration_inherits = needs_export_apply
            && !is_established
            && !is_known_non_established
            && sole_static_export_owner(&self.peers[&peer_key], session_id);

        if !is_rollback {
            // A forward walk defers only the RIB step of an Established peer,
            // and with it the Route Refresh that must follow that step. An
            // RFC 8212 presence transition keeps both inline (ADR-0112: its
            // refresh follows its RIB step immediately); every other peer
            // has no RIB step to defer and finishes below as before.
            if let Some((prior_index, rollback_plan)) = rollback_plan
                && needs_export_apply
                && is_established
                && !rfc8212_fatal_transition
            {
                self.record_import_retention(retention_claim, &peer_key);
                *rollback_plan = Some(PolicyRollbackPeerPlan {
                    session_id,
                    export_restore: PlannedExport::Forward,
                    peer_key,
                    refresh_failure: needs_refresh.then_some(refresh_failure),
                    is_established,
                    continuously_down: false,
                    changed_import: None,
                    settled_import: None,
                    prior_index,
                });
                return Ok(());
            }
        } else if let Some((prior_index, rollback_plan)) = rollback_plan {
            if let Some(managed) = self.peers.get_mut(&peer_key) {
                if needs_refresh {
                    managed.pending_refresh = true;
                }
                if needs_export_apply {
                    managed.pending_export_apply = true;
                }
            }
            let managed = &self.peers[&peer_key];
            let export_restore = if needs_export_apply {
                let (registration_owner, peer) = freeze_rollback_target(
                    || {
                        if managed.is_dynamic {
                            managed.handle().rib_registration_owner(session_id)
                        } else {
                            None
                        }
                    },
                    &managed.transport_config.rib_peer,
                    address,
                );
                if peer != PeerId::UNASSIGNED {
                    PlannedExport::Rib(
                        PeerExportPolicyReplacement {
                            peer,
                            original_registration: work
                                .as_ref()
                                .and_then(|w| w.export_owner.clone()),
                            export_policy,
                        },
                        ExportAbsence::after_install(
                            is_established || is_known_non_established,
                            static_registration_inherits && peer == installed_peer,
                        ),
                    )
                } else if managed.is_dynamic
                    && managed.session_id() == session_id
                    && is_known_non_established
                    && registration_owner.is_none_or(|owner| {
                        // A retained reconnect represents its retired predecessor
                        // until OPEN. That is not a registration by this primary.
                        owner != session_id
                            && self.retained_dynamic.get(&peer_key).is_some_and(|r| {
                                r.check_at.is_none() && r.last_session == Some(owner)
                            })
                    })
                    && export_changed
                {
                    // The one-way slot was still empty after the state reply.
                    // Its first registration will take this session's OLD chain.
                    PlannedExport::BeforeRegistration
                } else {
                    return Err(format!("{peer_key}: unassigned export restore has no acknowledged pre-registration session").into());
                }
            } else {
                PlannedExport::Unchanged
            };
            if let Some(walk) = self.owned_walk.as_mut() {
                walk.restored_primaries.insert(
                    peer_key.clone(),
                    super::RestoredPrimary {
                        acknowledged: session_id,
                        owner: session_id,
                        import: managed.import_policy.clone(),
                        export: managed.export_policy.clone(),
                    },
                );
            }
            *rollback_plan = Some(PolicyRollbackPeerPlan {
                peer_key,
                session_id,
                export_restore,
                refresh_failure: needs_refresh.then_some(refresh_failure),
                is_established,
                continuously_down: false,
                changed_import: None,
                settled_import: None,
                prior_index,
            });
            return Ok(());
        }
        let prior_retry = work
            .as_ref()
            .is_some_and(|w| w.export.unchanged && w.export.pending);
        let retry_owner = work
            .as_ref()
            .and_then(|w| w.export_owner.as_ref())
            .filter(|_| prior_retry);
        if needs_export_apply
            && (!is_known_non_established || is_rollback)
            && (!prior_retry || retry_owner.is_some())
        {
            // The RIB step sits between session-side hot-apply (already
            // succeeded if we reached here) and Route Refresh. If it
            // fails, we still need to preserve any unfired refresh
            // intent: bookkeeping has already advanced (because session
            // ACKed), so on the next call `import_changed` would be
            // false and `needs_refresh` would compute false without a
            // `pending_refresh` carry — the same silent-skip class as
            // the cross-side bail bug. Use explicit match so the Err
            // arms can re-arm `pending_refresh` before returning.
            //
            // Gated on export-apply intent (content moved, or a prior
            // call's unfired intent): re-sending a content-equal chain
            // would swap the RIB's installed instance out from under a
            // grouped peer's shared staging handle — the group keeps
            // evaluating (and counting term hits) on the old instance
            // while the stats query snapshots the fresh one, freezing
            // the reported counters.
            // A rollback cannot use the Established observation as a proxy for
            // RIB registration. A peer may flap after its forward apply while
            // its old outbound object is still registered, and skipping this
            // step would leave that object evaluating the policy being rolled
            // back. Try the authoritative restore even when the session query
            // positively reports a non-Established state.
            //
            // After a missed probe, ask the RIB, not the FSM. Its single
            // reply belongs to the concrete ID sent on this command. Without
            // an ID shared by the install and the command, don't write at all.
            let target = self.rib_peer_of(&peer_key);
            // OPEN can assign this very session's one-way slot after the
            // install. Keep that existing positive-state path; an inconclusive
            // probe does not qualify an initially unassigned recipient.
            let session_target = if installed_peer == PeerId::UNASSIGNED
                && (is_established || is_known_non_established)
            {
                self.peers[&peer_key]
                    .transport_config
                    .rib_peer
                    .current(address)
            } else {
                installed_peer
            };
            let rib_outcome = if !target.is_live() || target != session_target {
                Err(RibCommandError::internal(
                    "export policy install has no matching concrete RIB target",
                ))
            } else {
                self.replace_peer_export_policy_in_rib(
                    target,
                    export_policy,
                    retry_owner,
                    rib_budget.as_deref_mut(),
                    operator_reads,
                )
                .await
            };
            match rib_outcome {
                Ok(()) => {
                    if let Some(w) = work.as_deref_mut()
                        && prior_retry
                    {
                        w.export.pending = false;
                    }
                }
                Err(error @ RibCommandError::NotFound(_))
                    if target.is_live()
                        && (is_established
                            || is_known_non_established
                            || static_registration_inherits) =>
                {
                    // A positive state confirms the acknowledged NEW chain
                    // superseded a known OLD one on forward success. Absence
                    // never credits the saved OLD work if we later unwind.
                    let superseded = !is_rollback
                        && different_export
                        && (is_established || is_known_non_established);
                    if prior_retry || (had_pending_export_apply && !superseded) {
                        self.peers.get_mut(&peer_key).unwrap().pending_export_apply = true;
                    }
                    info!(
                        peer = %peer_key.log_name(),
                        %error,
                        rollback = is_rollback,
                        "policy apply found no RIB outbound registration; the accepted session policy is authoritative when the peer registers"
                    );
                }
                Err(error) => {
                    if let Some(managed) = self.peers.get_mut(&peer_key) {
                        managed.pending_export_apply = true;
                        if needs_refresh {
                            managed.pending_refresh = true;
                        }
                    }
                    // RIB step, which runs before any refresh.
                    return Err(PolicyApplyFailure {
                        code: RuntimeConfigPolicyFailureCode::RibApplyRejected,
                        message: error.to_string(),
                        refresh_delivery_began: false,
                    });
                }
            }
        } else if had_pending_export_apply || (needs_export_apply && !is_known_non_established) {
            // This ordinary call skipped the RIB. Preserve inherited intent
            // even for a known-down peer, and arm fresh intent when the state
            // query was ambiguous: that may be an Established peer whose RIB
            // still holds the prior chain. Only a positively known-down fresh
            // change can rely solely on PeerUp installing the current session
            // policy without a retry marker.
            if let Some(managed) = self.peers.get_mut(&peer_key) {
                managed.pending_export_apply = true;
            }
        }

        // Issue Route Refresh (RFC 2918) to re-evaluate routes already
        // in this peer's AdjRibIn against the new import policy.
        // Driven from here rather than from the SIGHUP-only reload
        // path so dynamic peers, gRPC mutations, and any other call
        // site that goes through `apply_policy_change_owned` get the same
        // correctness guarantee — the loop above iterates
        // `self.peers`, which includes dynamic peers.
        //
        // Skip only a peer known to be down. For an ambiguous observation
        // the session itself can still answer the refresh, within one command
        // allowance and then the operation's shared retry allowance. Strict
        // state checks have already failed closed above.
        //
        // Failure for an Established peer bubbles up to
        // `apply_policy_change_owned`'s caller — for SIGHUP reloads, that
        // returns acknowledged partial SIGHUP authority so the failure is
        // surfaced rather than logged-and-forgotten. Before bubbling
        // up, set `pending_refresh` so the next operator action
        // retries the refresh — otherwise a single transient send
        // failure (peer task mid-restart, mpsc backpressure) would
        // leave the new policy applied to *future* UPDATEs while
        // routes already in AdjRibIn keep flowing under the prior
        // policy until the operator reissues a SetPolicy.
        //
        // A restore whose peer did not negotiate Route Refresh resets the
        // session instead, which already holds the restored chain
        // (`reset_unrefreshable_restore`).
        if needs_refresh && !is_known_non_established {
            let mut unreported = Vec::new();
            let refresh_started = tokio::time::Instant::now();
            let refreshed = self
                .request_policy_refresh(
                    &peer_key,
                    !is_established,
                    import_changed.then_some(install),
                    window,
                    operator_reads,
                    reset_sessions.unwrap_or(&mut unreported),
                )
                .await;
            if let Some(budget) = rib_budget {
                budget.exclude_since(refresh_started);
            }
            if let Err(failure) = refreshed {
                if !is_established
                    && !rfc8212_refresh_required
                    && failure.session == super::lifecycle::SoftResetSession::Ending
                {
                    if let Some(managed) = self.peers.get_mut(&peer_key) {
                        managed.pending_refresh = true;
                    }
                    self.record_import_retention(retention_claim, &peer_key);
                    return Ok(());
                }
                let error = failure.error;
                match refresh_failure {
                    RefreshFailureHandling::Fatal => {
                        if let Some(managed) = self.peers.get_mut(&peer_key) {
                            managed.pending_refresh = true;
                        }
                        // The only failure raised at the refresh step. Whether
                        // it left convergence debt is not something the
                        // rollback can reconstruct afterwards, so carry the
                        // session's own answer up to it.
                        return Err(PolicyApplyFailure {
                            code: RuntimeConfigPolicyFailureCode::RouteRefreshRejected,
                            message: error.to_string(),
                            refresh_delivery_began: failure.delivery_began,
                        });
                    }
                    RefreshFailureHandling::BestEffortRearm => {
                        if let Some(managed) = self.peers.get_mut(&peer_key) {
                            managed.pending_refresh = true;
                        }
                        warn!(
                            peer = %peer_key.log_name(),
                            error = %error,
                            "route refresh failed during policy rollback; armed pending_refresh"
                        );
                    }
                    RefreshFailureHandling::BestEffortRestorePrior { pending_refresh } => {
                        if let Some(managed) = self.peers.get_mut(&peer_key) {
                            managed.pending_refresh = pending_refresh;
                        }
                        warn!(
                            peer = %peer_key.log_name(),
                            error = %error,
                            "route refresh failed while restoring a failed policy apply; restored prior pending_refresh state"
                        );
                    }
                }
            } else if let Some(w) = work
                && w.import.unchanged
            {
                w.import.pending = self
                    .peers
                    .get(&peer_key)
                    .is_some_and(|managed| managed.pending_refresh);
            }
        } else if needs_refresh {
            // The session answered down. Preserve the existing retry intent
            // without waiting on a command it cannot honor.
            if let Some(managed) = self.peers.get_mut(&peer_key) {
                managed.pending_refresh = match refresh_failure {
                    RefreshFailureHandling::BestEffortRestorePrior { pending_refresh } => {
                        pending_refresh
                    }
                    RefreshFailureHandling::Fatal | RefreshFailureHandling::BestEffortRearm => true,
                };
            }
            // ADR-0112: for an import-presence transition the deferred refresh
            // is not an optimisation that can wait for the next edit — it is
            // the entire convergence. The peer qualified moments ago and has
            // since flapped or stopped answering, so the desired verdict must
            // not commit: fail and let the caller roll the chains back, leaving
            // whatever routes are retained paired with the prior verdict.
            if rfc8212_refresh_required {
                return Err(PolicyApplyFailure::from(format!(
                    "policy hot-apply to peer {address} failed: the RFC 8212 import \
                     policy-presence change could not deliver its Route Refresh because the \
                     session is no longer reportably Established; the prior chain remains \
                     authoritative and the edit must be reapplied once the session settles"
                )));
            }
        }

        self.record_import_retention(retention_claim, &peer_key);
        Ok(())
    }

    pub(super) async fn sequential_catalog_delete(
        &mut self,
        input: super::SequentialDeleteInput,
    ) -> (OwnedCatalogMutationOutcome, usize) {
        self.begin_import_retention_scope();
        let (outcome, applied) = self.sequential_catalog_delete_inner(input).await;
        let outcome = self.finish_catalog_import_retention(outcome).await;
        let count = if matches!(outcome, OwnedCatalogMutationOutcome::Success) {
            applied
        } else {
            0
        };
        (outcome, count)
    }

    async fn sequential_catalog_delete_inner(
        &mut self,
        input: super::SequentialDeleteInput,
    ) -> (OwnedCatalogMutationOutcome, usize) {
        let (mut rows, removed_groups, removed_policy) = match input {
            super::SequentialDeleteInput::Policies {
                rows,
                removed_groups,
                removed_policy,
            } => (rows, removed_groups, removed_policy),
            super::SequentialDeleteInput::Group(name) => {
                // An attachment on the group itself counts even without members.
                if let Some(group) = self.current_config.peer_groups.get(&name)
                    && let Err(error) = reject_peer_group_tcp_mss_change(group.tcp_mss.is_some())
                        .and_then(|()| reject_peer_group_bfd_change(group.bfd.is_some()))
                {
                    return (OwnedCatalogMutationOutcome::RejectedNoEffect(error), 0);
                }
                // A port delta needs a configured interface-only stanza, an active
                // binding and changed effective chains. Neither a member stanza nor
                // a neighbor set may reference this group after the guard. No
                // bound target can change, even if an old runtime port still exists.
                return (OwnedCatalogMutationOutcome::Success, 0);
            }
        };
        // Only build a candidate when this delete retires a TOML policy that
        // shares its name with a synced `.rpol` policy; ordinary deletes take
        // the zero-clone path and stay invisible in `current_config` until
        // adoption.
        let migrated_policy = removed_policy.filter(|name| {
            self.current_config.policy.definitions.contains_key(name)
                && self.current_config.policy.rpol.policies.contains_key(name)
        });
        let candidate = migrated_policy.as_deref().map(|name| {
            let mut next = self.current_config.clone();
            next.policy.definitions.remove(name);
            next
        });
        let resolve_config = candidate.as_ref().unwrap_or(&self.current_config);
        let targets = match self.resolve_catalog_targets(
            resolve_config,
            self.peers.keys().cloned(),
            Some((&mut rows, &removed_groups)),
        ) {
            Ok(targets) => targets,
            Err(failure) => return (failure.into_owned_outcome(), 0),
        };
        let prior = self.installed_policy_routes_reachability();
        match self
            .apply_policy_snapshot_with_conditional_install(candidate.as_ref(), targets)
            .await
        {
            Ok(priors) => {
                if let Some(candidate) = candidate {
                    self.replace_current_config(candidate);
                }
                self.metrics.record_policy_generation_loaded();
                self.reap_retired_policy_routes(&prior);
                // A deletion validates the whole roster. Only a TOML to
                // rpol migration can change a still-referenced definition.
                let count = migrated_policy.as_deref().map_or(0, |name| {
                    priors
                        .iter()
                        .filter(|prior| {
                            [&prior.import_policy, &prior.export_policy]
                                .into_iter()
                                .flatten()
                                .any(|chain| {
                                    chain
                                        .policies
                                        .iter()
                                        .any(|p| p.name.as_deref() == Some(name))
                                })
                        })
                        .count()
                });
                (OwnedCatalogMutationOutcome::Success, count)
            }
            Err(failure) => (failure.into_owned_outcome(), 0),
        }
    }

    /// Group and global assignment events describe committed installs.
    /// Definition and set events also include dependencies that went away.
    /// Each target stores the last peer ordinal counted, so repeated names,
    /// two directions and both generations count one neighbor once.
    pub(super) fn reload_event_counts(
        &self,
        prior: &Config,
        events: &[ConfigEvent],
        installs: &BTreeSet<PeerKey>,
        sessions: &BTreeSet<PeerKey>,
        displaced: &BTreeMap<PeerKey, Option<String>>,
    ) -> Vec<usize> {
        let mut counts = vec![0; events.len()];
        if events.is_empty() {
            return counts;
        }
        let mut targets = BTreeMap::new();
        let mut sets = false;
        for (index, event) in events.iter().enumerate() {
            record_definition_work(1);
            let Some(key) = event_target(event) else {
                continue;
            };
            sets |= key.0 == "neighbor_set";
            targets.insert(key, index);
        }
        let mut last = vec![None; events.len()];
        let next = &self.current_config;
        let records = [prior, next].map(PolicyNeighborIndex::new);
        // A group or global chain is looked up once, not once per member.
        let mut inherited = BTreeMap::new();
        for (ordinal, key) in installs.union(sessions).enumerate() {
            let managed = self.peers.get(key);
            let mut count = |index: usize| {
                if last[index].replace(ordinal) != Some(ordinal) {
                    counts[index] += 1;
                }
            };
            let [old, neighbor] = records.each_ref().map(|index| index.record(key));
            let dynamic_group = managed
                .filter(|m| m.is_dynamic)
                .map(|m| m.peer_group.as_deref());
            let old_group = (old.as_deref().map(|n| n.peer_group.as_deref()))
                .or_else(|| displaced.get(key).map(Option::as_deref))
                .or(dynamic_group);
            // None for a removed neighbor. The session of a deleted interface-only
            // neighbor still runs.
            let new_group = (neighbor.as_deref().map(|n| n.peer_group.as_deref()))
                .filter(|_| managed.is_some())
                .or(dynamic_group);
            let group_event = new_group
                .flatten()
                .and_then(|name| targets.get(&("peer_group", name)));
            if let Some(&index) = group_event
                && sessions.contains(key)
                && neighbor
                    .as_deref()
                    .is_none_or(|n| crate::config::group_changes_session(prior, next, n))
            {
                count(index);
            }
            if !installs.contains(key) {
                continue;
            }
            for (config, record, group) in [
                (prior, old.as_deref(), old_group),
                (next, neighbor.as_deref(), new_group),
            ] {
                let Some(group) = group else { continue };
                let is_next = std::ptr::eq(config, next);
                let settings = group.and_then(|name| config.peer_groups.get(name));
                let sources = policy_sources(record, settings, config);
                if is_next
                    && let (Some(&index), Some(name), Some(new)) = (group_event, group, settings)
                    && prior.peer_groups.get(name).is_none_or(|old| {
                        (sources[0].inherits_group
                            && (old.import_policy_chain != new.import_policy_chain
                                || old.import_policy != new.import_policy))
                            || (sources[1].inherits_group
                                && (old.export_policy_chain != new.export_policy_chain
                                    || old.export_policy != new.export_policy))
                    })
                {
                    count(index);
                }
                for (direction, source) in ["import", "export"].into_iter().zip(sources) {
                    if is_next
                        && source.inherits_global
                        && let Some(&index) = targets.get(&(direction, ""))
                    {
                        count(index);
                    }
                    let direct;
                    let used = if source.inherits_group {
                        let group = group.filter(|_| !source.inherits_global);
                        inherited
                            .entry((is_next, direction, group.map(str::to_owned)))
                            .or_insert_with(|| used_events(&source, config, &targets, sets))
                    } else {
                        direct = used_events(&source, config, &targets, sets);
                        &direct
                    };
                    for &index in used {
                        count(index);
                    }
                }
            }
        }
        counts
    }

    fn policy_definition_dependents(
        &self,
        config: &Config,
        changed: &BTreeSet<String>,
    ) -> BTreeMap<PeerKey, BTreeSet<String>> {
        let neighbors = PolicyNeighborIndex::new(config);
        let mut dependents = BTreeMap::new();
        for (peer_key, managed) in &self.peers {
            let neighbor = neighbors.record(peer_key);
            let group_name = match neighbor.as_deref() {
                Some(neighbor) => neighbor.peer_group.as_deref(),
                None => managed.peer_group.as_deref(),
            };
            let group = group_name.and_then(|name| config.peer_groups.get(name));
            let mut matches = BTreeSet::new();
            for source in policy_sources(neighbor.as_deref(), group, config) {
                for name in source.names {
                    record_definition_work(1);
                    if changed.contains(name) {
                        matches.insert(name.clone());
                    }
                }
            }
            if !matches.is_empty() {
                dependents.insert(peer_key.clone(), matches);
            }
        }
        dependents
    }

    fn affected_policy_definition_peers(
        &self,
        config: &Config,
        changed: &BTreeSet<String>,
    ) -> Vec<PeerKey> {
        self.policy_definition_dependents(config, changed)
            .into_keys()
            .collect()
    }

    pub(super) async fn apply_policy_change_owned(
        &mut self,
        event: ConfigEvent,
        affected_peers: Option<Vec<PeerKey>>,
    ) -> OwnedCatalogMutationOutcome {
        // Policy-only SetPeerGroup edits take the snapshot path, not the
        // hot cohort, but can still shut down a member during refresh.
        let enabled =
            matches!(event, ConfigEvent::SetPeerGroup { .. }).then(|| self.enabled_before_change());
        self.begin_import_retention_scope();
        // Keep the refresh state out of every command-dispatch poll frame.
        let outcome = Box::pin(self.apply_policy_change_owned_inner(event, affected_peers)).await;
        if let Some(enabled) = enabled {
            Box::pin(self.finish_group_change(enabled, outcome)).await
        } else {
            self.finish_catalog_import_retention(outcome).await
        }
    }

    /// Settle a catalog edit's collected claims at its own commit point.
    /// A config-staged edit leaves them for the transaction that owns the
    /// next persistence boundary.
    async fn finish_catalog_import_retention(
        &mut self,
        outcome: OwnedCatalogMutationOutcome,
    ) -> OwnedCatalogMutationOutcome {
        let committed = matches!(outcome, OwnedCatalogMutationOutcome::Success);
        match self.end_import_retention_scope(committed).await {
            Ok(()) => outcome,
            Err(failure) => failure.into_owned_outcome(),
        }
    }

    async fn apply_policy_change_owned_inner(
        &mut self,
        event: ConfigEvent,
        affected_peers: Option<Vec<PeerKey>>,
    ) -> OwnedCatalogMutationOutcome {
        if let Err(error) = precheck_catalog_delete(&self.current_config, &event) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(error);
        }
        if let ConfigEvent::SetPolicy { name, .. } = &event
            && let Some(entry) = self.current_config.policy.rpol.policies.get(name)
        {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(
                CatalogMutationError::FailedPrecondition(format!(
                    "policy {name:?} is defined by rpol file {:?}; rpol and TOML policies share one namespace",
                    entry.path
                )),
            );
        }

        let mut next_config = self.current_config.clone();
        if let Err(error) = apply_config_event(&mut next_config, &event) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(catalog_config_error(error));
        }
        if next_config == self.current_config {
            return OwnedCatalogMutationOutcome::Success;
        }
        let affected_peers = match affected_peers {
            Some(peers) => Some(peers),
            None => match &event {
                ConfigEvent::SetPolicy { name, .. } => {
                    let changed = BTreeSet::from([name.clone()]);
                    Some(self.affected_policy_definition_peers(&next_config, &changed))
                }
                _ => None,
            },
        };
        match self
            .refresh_policies_for_config(next_config, affected_peers)
            .await
        {
            Ok(applied) => {
                // Some edits re-resolve the entire roster. A captured prior
                // alone does not mean that either chain actually changed.
                let count = applied
                    .iter()
                    .filter(|prior| {
                        let key = prior.key();
                        self.peers.get(&key).is_some_and(|peer| {
                            prior.import_policy != peer.import_policy
                                || prior.export_policy != peer.export_policy
                        })
                    })
                    .count();
                self.publish_policy_config_event(&event, count);
                OwnedCatalogMutationOutcome::Success
            }
            Err(failure) => failure.into_owned_outcome(),
        }
    }

    pub(super) async fn apply_policy_changes_owned(
        &mut self,
        definitions: Vec<(String, NamedPolicyDefinition)>,
    ) -> OwnedCatalogMutationOutcome {
        self.begin_import_retention_scope();
        let outcome = Box::pin(self.apply_policy_changes_owned_inner(definitions)).await;
        self.finish_catalog_import_retention(outcome).await
    }

    async fn apply_policy_changes_owned_inner(
        &mut self,
        definitions: Vec<(String, NamedPolicyDefinition)>,
    ) -> OwnedCatalogMutationOutcome {
        if definitions.is_empty() {
            return OwnedCatalogMutationOutcome::Success;
        }
        let mut events = Vec::with_capacity(definitions.len());
        for (name, definition) in definitions {
            let event = ConfigEvent::SetPolicy {
                name,
                definition,
                ack: None,
            };
            if let Err(error) = precheck_catalog_delete(&self.current_config, &event) {
                return OwnedCatalogMutationOutcome::RejectedNoEffect(error);
            }
            if let ConfigEvent::SetPolicy { name, .. } = &event
                && let Some(entry) = self.current_config.policy.rpol.policies.get(name)
            {
                return OwnedCatalogMutationOutcome::RejectedNoEffect(
                    CatalogMutationError::FailedPrecondition(format!(
                        "policy {name:?} is defined by rpol file {:?}; rpol and TOML policies share one namespace",
                        entry.path
                    )),
                );
            }
            events.push(event);
        }
        let mut next_config = self.current_config.clone();
        if let Err(error) = apply_config_events(&mut next_config, &events) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(catalog_config_error(error));
        }
        if next_config == self.current_config {
            return OwnedCatalogMutationOutcome::Success;
        }
        let changed_names: BTreeSet<String> = events
            .iter()
            .filter_map(|event| match event {
                ConfigEvent::SetPolicy { name, .. } => Some(name.clone()),
                _ => None,
            })
            .collect();
        let dependents = self.policy_definition_dependents(&next_config, &changed_names);
        let affected: Vec<PeerKey> = dependents.keys().cloned().collect();
        match self
            .refresh_policies_for_config(next_config, Some(affected))
            .await
        {
            Ok(applied) => {
                // Count only peers the snapshot actually installed, not every
                // candidate whose effective chain named the definition: an
                // unresolvable retained dynamic peer keeps its prior chains.
                let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
                for applied_peer in &applied {
                    let peer_key = applied_peer.key();
                    if let Some(names) = dependents.get(&peer_key) {
                        for name in names {
                            if changed_names.contains(name) {
                                *counts.entry(name.as_str()).or_default() += 1;
                            }
                        }
                    }
                }
                for event in &events {
                    let count = match event {
                        ConfigEvent::SetPolicy { name, .. } => {
                            counts.get(name.as_str()).copied().unwrap_or(0)
                        }
                        _ => 0,
                    };
                    self.publish_policy_config_event(event, count);
                }
                OwnedCatalogMutationOutcome::Success
            }
            Err(failure) => failure.into_owned_outcome(),
        }
    }

    /// ADR-0096: adopt a new compiled `.rpol` registry (SIGHUP reload
    /// of `[policy] rpol_files` or of referenced file content) and
    /// re-resolve every live peer's chains through it, using the same
    /// resolve-first, rollback-capable fan-out as catalog policy edits. Peers
    /// whose import chain materially changed get a Route Refresh inside
    /// `apply_resolved_policy_snapshot`.
    pub(super) async fn sync_rpol_policies_owned(
        &mut self,
        snapshot: RpolSnapshot,
    ) -> OwnedCatalogMutationOutcome {
        self.begin_import_retention_scope();
        let outcome = self.sync_rpol_policies_inner(snapshot).await;
        self.finish_catalog_import_retention(outcome).await
    }

    async fn sync_rpol_policies_inner(
        &mut self,
        snapshot: RpolSnapshot,
    ) -> OwnedCatalogMutationOutcome {
        let mut next_config = self.current_config.clone();
        next_config.policy.adopt_rpol(snapshot);
        // A reload installs its registry before later chain edits. Preserve
        // unresolved-reference tolerance, but never adopt an oversized interim
        // chain, including dynamic ranges with no currently connected peers.
        if let Err(error) = next_config.validate_policy_chain_nodes() {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(
                PolicySnapshotFailure::rejected(&catalog_config_error(error))
                    .closed_catalog_error(),
            );
        }
        match self.refresh_policies_for_config(next_config, None).await {
            Ok(_) => OwnedCatalogMutationOutcome::Success,
            Err(failure) => failure.into_owned_outcome(),
        }
    }

    /// A running session with `local_asn` must never get an export policy that
    /// prepends `self`, whatever the order of the steps in a reload.
    fn validate_targets_local_asn_export(
        &self,
        targets: &[ResolvedPeerPolicy],
    ) -> Result<(), PolicySnapshotFailure> {
        for target in targets {
            let key = target.key();
            if let Some(managed) = self.peers.get(&key)
                && let Some(las) = managed.configured_local_asn
                && let Some((policy, term)) = target
                    .export_policy
                    .as_ref()
                    .and_then(PolicyChain::self_prepend_action)
            {
                return Err(PolicySnapshotFailure::rejected_code(
                    RuntimeConfigPolicyFailureCode::PreflightRejected,
                    crate::config::format_local_asn_self_prepend_error(
                        &key.to_string(),
                        policy,
                        term,
                        las,
                        self.local_asn,
                        "be installed on a session running",
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Shared catalog-change fan-out: resolve every affected peer's
    /// chains against `next_config`, commit them through the rollback-capable
    /// resolved-policy snapshot path, then adopt `next_config` as the
    /// manager's snapshot. Returns the peers whose chains were applied.
    /// ADR-0137: install the candidate's conditional advertisements before
    /// its chains, so a changed `advertise_policy` gates before any
    /// re-evaluated export can reach the wire. A failed snapshot restores the
    /// captured install.
    async fn apply_policy_snapshot_with_conditional_install(
        &mut self,
        next_config: Option<&Config>,
        targets: Vec<ResolvedPeerPolicy>,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        self.validate_targets_local_asn_export(&targets)?;
        // The install is the edit's first effect, so the room its chains need
        // is checked ahead of it.
        self.require_rib_room_for(&targets, OperatorReadAdmission::Served)
            .await?;
        // Nothing precedes the install, so one that never reached the RIB is
        // a clean rejection; an unacknowledged one may have committed.
        let conditional_prior = self
            .install_conditional_advertisements_for(next_config, ConditionalReplyWait::Owned)
            .await
            .map_err(|error| match error {
                ConditionalRequestError::NotDispatched(message) => {
                    PolicySnapshotFailure::rejected_code(
                        RuntimeConfigPolicyFailureCode::RibApplyRejected,
                        message,
                    )
                }
                ConditionalRequestError::Unacknowledged(message) => {
                    PolicySnapshotFailure::ambiguous_code(
                        RuntimeConfigPolicyFailureCode::RibApplyRejected,
                        message,
                    )
                }
            })?;
        match self
            .apply_resolved_policy_snapshot_nested(targets, true, OperatorReadAdmission::Served)
            .await
        {
            Ok(applied) => Ok(applied),
            Err(failure) if failure.kind == PolicySnapshotFailureKind::CompensationAmbiguous => {
                self.conditional_reconcile_fenced = true;
                Err(failure)
            }
            Err(failure) => {
                let Some(prior) = conditional_prior else {
                    return Err(failure);
                };
                if let Err(error) = self.restore_conditional_advertisements(prior).await {
                    self.conditional_reconcile_fenced = true;
                    return Err(PolicySnapshotFailure::ambiguous_code(
                        failure.code,
                        format!(
                            "{}; restoring conditional advertisements also failed: {error}",
                            failure.message
                        ),
                    ));
                }
                Err(failure.compensated_after_restore())
            }
        }
    }

    async fn refresh_policies_for_config(
        &mut self,
        next_config: Config,
        affected_peers: Option<Vec<PeerKey>>,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        let peers: Vec<PeerKey> = affected_peers.map_or_else(
            || self.peers.keys().cloned().collect(),
            |peers| {
                peers
                    .into_iter()
                    .filter_map(|key| {
                        if self.interface_only_owns(key.interface.as_deref())
                            && (key.address.is_unspecified()
                                || matches!(key.address, IpAddr::V6(address) if address.is_unicast_link_local()))
                        {
                            self.unnumbered_bound_peer(key.interface.as_deref()?)
                        } else {
                            self.peers.contains_key(&key).then_some(key)
                        }
                    })
                    .collect()
            },
        );
        let targets = self.resolve_catalog_targets(&next_config, peers, None)?;
        let applied = self
            .apply_policy_snapshot_with_conditional_install(Some(&next_config), targets)
            .await?;
        // ADR-0110 freshness: adopting `next_config` is the accept moment
        // for this policy generation. Sync the per-dataset series against
        // the new binding set: a dataset introduced by this apply gets a
        // loaded timestamp; one removed from config gets its series reaped
        // (a reload generation stamps content changes itself).
        // A rejected apply returns above without stamping anything.
        for handle in next_config.policy.dataset_bindings.handles() {
            if self
                .current_config
                .policy
                .dataset_bindings
                .get(handle.name())
                .is_none()
            {
                self.metrics.record_policy_dataset_loaded(handle.name());
            }
        }
        for handle in self.current_config.policy.dataset_bindings.handles() {
            if next_config
                .policy
                .dataset_bindings
                .get(handle.name())
                .is_none()
            {
                self.metrics.reap_policy_dataset_series(handle.name());
            }
        }
        self.metrics.record_policy_generation_loaded();
        let previous = self.replace_current_config(next_config);
        self.reconcile_stale_dynamic_max_prefix_restarts();
        // A member that waits for a session change does not take a policy.
        self.members_left_running(|name| {
            super::generation::dynamic_group_changed(&previous, &self.current_config, name)
        });
        Ok(applied)
    }

    pub(super) fn resolve_catalog_targets(
        &self,
        next_config: &Config,
        peers: impl IntoIterator<Item = PeerKey>,
        mut applied: Option<(&mut HonorPolicyRows, &BTreeSet<String>)>,
    ) -> Result<Vec<ResolvedPeerPolicy>, PolicySnapshotFailure> {
        // Resolve every affected peer's chains BEFORE mutating anything, then
        // commit the whole set through the rollback-capable resolved-policy
        // snapshot path (the ADR-0076 live-impact executor's capturing mechanism).
        // The two-phase shape rejects a resolution failure with zero peers
        // touched. A mid-fanout apply failure attempts to restore already-updated
        // peers to their captured priors; a compound rollback failure is surfaced
        // and may leave the existing per-peer retry intent armed.
        let resolve_started = Instant::now();
        // Callers may pass the peer table's hash order. Members apply in this
        // order, so sort it: a refused edit then always reaches the same ones.
        let mut peers: Vec<PeerKey> = peers.into_iter().collect();
        peers.sort_unstable();
        let mut targets: Vec<ResolvedPeerPolicy> = Vec::new();
        let mut stores = crate::config::ChunkedSetStore::default();
        for peer_key in peers {
            let Some(managed) = self.peers.get(&peer_key) else {
                continue;
            };
            let is_dynamic = managed.is_dynamic;
            let address = peer_key.address;
            if managed.dynamic_policy_deferred(next_config, false) {
                continue;
            }
            // Static neighbors resolve from their `[[neighbors]]` record.
            // Dynamic peers have no record — resolve their chains through
            // the synthetic peer-group-backed neighbor (the honor-knob
            // pattern) instead of skipping them; otherwise catalog edits
            // never reach live dynamic sessions until they flap, and a
            // route server runs split-brain policy between sessions
            // accepted before and after the edit.
            let neighbor = if let Some((rows, removed)) = &mut applied {
                if is_dynamic
                    && managed
                        .peer_group
                        .as_ref()
                        .is_some_and(|group| removed.contains(group))
                {
                    continue;
                }
                let Some(neighbor) =
                    self.honor_neighbor(next_config, &peer_key, managed, Some(rows))
                else {
                    continue;
                };
                std::borrow::Cow::Owned(neighbor)
            } else {
                match next_config.neighbor_record(&peer_key) {
                    Some(neighbor) => neighbor,
                    None if is_dynamic => {
                        std::borrow::Cow::Owned(Self::synthetic_policy_neighbor(address, managed))
                    }
                    None => continue,
                }
            };
            // ADR-0112: feed this peer's pinned RFC 8212 classification back in
            // so a re-resolution cannot drop enforcement on a wildcard-accepted
            // session whose sentinel ASN was replaced at OPEN.
            let chains = next_config
                .effective_policy_for_neighbor_in(
                    neighbor.as_ref(),
                    managed.rfc8212_external,
                    stores.next_store(),
                )
                .map(|resolved| (resolved.import, resolved.export));
            let (import_policy, export_policy) = match chains {
                Ok(chains) => chains,
                Err(error @ crate::config::ConfigError::PolicyChainTooLarge { .. }) => {
                    return Err(PolicySnapshotFailure::rejected(&catalog_config_error(
                        error,
                    )));
                }
                // An orphaned dynamic peer (accepted range deleted, then its
                // peer group deleted) has no resolvable chains; its session
                // keeps the chains it already runs. Don't fail the whole
                // catalog mutation for it — static-resolution failures stay
                // fatal because they indicate the event itself is broken.
                Err(error) if is_dynamic => {
                    warn!(
                        peer = %peer_key.log_name(),
                        %error,
                        "catalog change: dynamic peer chains unresolvable; \
                         session keeps its prior chains"
                    );
                    continue;
                }
                Err(error) => {
                    return Err(PolicySnapshotFailure::rejected(&catalog_config_error(
                        error,
                    )));
                }
            };
            targets.push(ResolvedPeerPolicy {
                address,
                interface: peer_key.interface.clone(),
                vrf: peer_key.vrf.clone(),
                import_policy,
                export_policy,
            });
        }
        // LAN-888: the resolve loop above is where per-peer chain
        // lowering/monomorphization happens on an rpol registry swap —
        // stamp it separately from the apply fan-out that follows.
        info!(
            peers = targets.len(),
            elapsed_ms = u64::try_from(resolve_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "resolved live peer policy chains"
        );
        Ok(targets)
    }

    pub(super) fn policy_resolution_neighbor(
        config: &Config,
        address: IpAddr,
        managed: &ManagedPeerState,
    ) -> crate::config::Neighbor {
        config
            .neighbor_record(&PeerKey::new(
                address,
                managed.transport_config.peer_interface.clone(),
                managed.transport_config.vrf.clone(),
            ))
            .map_or_else(
                || Self::synthetic_policy_neighbor(address, managed),
                std::borrow::Cow::into_owned,
            )
    }

    pub(super) fn synthetic_policy_neighbor(
        address: IpAddr,
        managed: &ManagedPeerState,
    ) -> crate::config::Neighbor {
        crate::config::Neighbor {
            admin_down: None,
            admin_down_reason: None,
            tcp_mss: None,
            min_hold_time: None,
            address: address.to_string(),
            interface: managed.transport_config.peer_interface.clone(),
            vrf: None,
            remote_asn: if managed.transport_config.peer.remote_asn_external {
                crate::config::RemoteAsn::External
            } else {
                managed.remote_asn.into()
            },
            description: None,
            peer_group: managed.peer_group.clone(),
            hold_time: None,
            send_hold_time: None,
            slow_peer_threshold_pct: None,
            slow_peer_duration: None,
            slow_peer_isolation: None,
            fast_external_failover: None,
            max_prefixes: None,
            max_prefixes_ipv4_unicast: None,
            max_prefixes_ipv6_unicast: None,
            max_prefixes_received_ipv4_unicast: None,
            max_prefixes_received_ipv6_unicast: None,
            max_prefixes_l3vpn_ipv4_unicast: None,
            max_prefixes_l3vpn_ipv6_unicast: None,
            max_prefixes_ipv4_labeled_unicast: None,
            max_prefixes_ipv6_labeled_unicast: None,
            max_prefixes_l2vpn_evpn: None,
            max_prefixes_ipv4_flowspec: None,
            max_prefixes_ipv6_flowspec: None,
            max_prefixes_rtc: None,
            max_prefixes_linkstate: None,
            max_prefixes_linkstate_vpn: None,
            max_prefix_action: None,
            max_prefix_warning_percent: None,
            max_prefixes_out_ipv4_unicast: None,
            max_prefixes_out_ipv6_unicast: None,
            max_prefix_restart_seconds: None,
            md5_password: None,
            tcp_ao: None,
            bfd: None,
            ttl_security: None,
            ttl_security_hops: None,
            families: Vec::new(),
            required_families: Vec::new(),
            graceful_restart: None,
            gr_restart_time: None,
            gr_peer_restart_time_max: None,
            gr_stale_routes_time: None,
            gr_eor_grace_time: None,
            llgr_stale_time: None,
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            allow_own_as: None,
            as_override: None,
            remote_port: None,
            passive: None,
            connect_retry_time: None,
            local_ipv6_nexthop: None,
            route_reflector_client: None,
            orr_vantage: None,
            route_server_client: None,
            send_non_transitive_extended_communities: None,
            per_client_best: None,
            next_hop_ownership: None,
            interpret_rfc1997: None,
            accept_origin_validation_state: None,
            retain_pre_policy: None,
            rs_control_communities: None,
            role: None,
            strict_role: None,
            prefix_orf_receive: None,
            disable_ipv4_unicast: None,
            link_local_next_hop: None,
            remove_private_as: None,
            discard_path_attributes: None,
            add_path: None,
            log_level: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
            import_policy_chain: Vec::new(),
            export_policy_chain: Vec::new(),
            conditional_advertisements: Vec::new(),
            route_flap_dampening: None,
        }
    }

    pub(super) fn honor_neighbor(
        &self,
        config: &Config,
        peer: &PeerKey,
        managed: &ManagedPeerState,
        rows: Option<&mut HonorPolicyRows>,
    ) -> Option<crate::config::Neighbor> {
        let mut neighbor = if rows.is_some() {
            Self::synthetic_policy_neighbor(peer.address, managed)
        } else {
            Self::policy_resolution_neighbor(config, peer.address, managed)
        };
        if let Some(rows) = rows
            && !managed.is_dynamic
        {
            #[cfg(test)]
            let rows = &mut honor_work::TracedRows(rows, peer);
            let row = rows
                .remove(&(Some(peer.address), peer.interface.clone(), peer.vrf.clone()))
                .or_else(|| {
                    let port = peer.interface.as_ref()?;
                    #[cfg(test)]
                    if matches!(peer.address, IpAddr::V6(ip) if ip.is_unicast_link_local()) {
                        honor_work::bound_owner();
                    }
                    (matches!(peer.address, IpAddr::V6(ip) if ip.is_unicast_link_local())
                        && self.unnumbered_bound_peer(port).as_ref() == Some(peer))
                    .then(|| rows.remove(&(None, Some(port.clone()), None)))
                    .flatten()
                })?;
            #[cfg(test)]
            honor_work::consume(&row);
            neighbor.remote_asn = match row.asn_mode {
                RemoteAsnMode::Numeric => row.remote_asn.into(),
                RemoteAsnMode::External => crate::config::RemoteAsn::External,
                RemoteAsnMode::Internal => crate::config::RemoteAsn::Internal,
            };
            neighbor.peer_group = row.peer_group;
            neighbor.import_policy_chain = row.import_names;
            neighbor.export_policy_chain = row.export_names;
            let statements = |rules: Vec<_>| {
                #[cfg(test)]
                let rules = honor_work::TracedStatements(rules);
                rules
                    .into_iter()
                    .map(crate::policy_admin::api_statement_to_config)
                    .collect()
            };
            neighbor.import_policy = statements(row.import);
            neighbor.export_policy = statements(row.export);
        }
        Some(neighbor)
    }

    /// The follow-up an honor fan-out left `peer` owing after its apply
    /// returned: the session state was unconfirmed (a timed-out or lost state
    /// query), so its Route Refresh or its RIB export apply was deferred. A
    /// positively known-down peer owes nothing until it re-establishes under
    /// the new chains (deferred `PeerUp` adoption).
    pub(super) fn honor_follow_up_owed(
        &self,
        peer: &PeerKey,
        sequential: bool,
    ) -> Option<&'static str> {
        let Some(managed) = self.peers.get(peer) else {
            return sequential.then_some("peer disappeared before policy settlement");
        };
        if managed.policy_known_down {
            None
        } else if managed.pending_refresh {
            Some(HONOR_REFRESH_OWED)
        } else if managed.pending_export_apply {
            Some(HONOR_EXPORT_APPLY_OWED)
        } else {
            None
        }
    }

    async fn commit_honor_dynamic_imports(
        &mut self,
        next: Config,
        step: ImportRetry,
        redrive: bool,
        budget: &mut LazyRibBudget,
        failures: &mut Vec<(PeerKey, String)>,
    ) -> usize {
        if !redrive {
            let previous = self.replace_current_config(next);
            if self.import_retention_scope.is_none() {
                self.claim_retained_dynamic_imports(&previous, ImportEdit::Honor(step));
            }
            self.reconcile_stale_dynamic_max_prefix_restarts();
        }
        if self.import_retention_scope.is_some() || self.config_snapshot_staged {
            return 0;
        }
        self.retry_retained_imports(budget, failures).await
    }

    /// This fan-out and [`Self::set_honor_blackhole`] open no
    /// import-retention scope and do not check the RIB's queue for room
    /// first. Each neighbor is its own best-effort edit, every RIB wait
    /// shares the fan-out's one budget, and a neighbor that runs out of it is
    /// reported in the partial result. The next unchanged SIGHUP retries
    /// unconfirmed withdrawals. Losing the manager's own reply still fences.
    #[expect(clippy::too_many_lines, reason = "preserve fan-out order")]
    pub(super) async fn set_honor_graceful_shutdown(
        &mut self,
        enabled: bool,
        mut rows: Option<HonorPolicyRows>,
    ) -> Result<(), HonorKnobPartial> {
        // An unchanged value is a re-drive: retarget only the peers still
        // behind the snapshot, and leave the snapshot itself alone.
        #[cfg(test)]
        if rows.is_some() {
            honor_work::command();
        }
        let redrive = self.current_config.global.honor_graceful_shutdown == enabled;
        let step = ImportRetry::GracefulShutdown(enabled);
        self.take_dynamic_import_retries(step);

        // Best-effort fan-out: precompute every EBGP peer's resolved chains
        // against the *new* snapshot, advance the snapshot unconditionally,
        // then iterate applying. A failure on peer B must not leave peer A
        // running with the new effective policy while `current_config`
        // still shows the old knob value — that drift is what the prior
        // `?`-shortcircuit shape produced and is hard to debug
        // operationally. A failed peer keeps its installed chains (they
        // advance only on session acknowledgement); the reply names it so
        // the reload receipt is known-partial. The SIGHUP lane carries that
        // receipt into the next sequential SIGHUP, which re-sends this
        // command with the unchanged value (the re-drive below); a
        // generation-route reload re-resolves every live peer itself.
        //
        // Resolution failures are also non-fatal at the per-peer scope:
        // if a single neighbor's effective chain can't be resolved
        // (e.g. peer-group reference broken mid-flight), other peers
        // shouldn't be punished for it.
        let mut next_config = self.current_config.clone();
        next_config.global.honor_graceful_shutdown = enabled;

        let targets: Vec<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, managed)| {
                managed.rfc8212_external && !managed.dynamic_policy_deferred(&next_config, false)
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        let targeted = targets.len();

        let mut failures: Vec<(PeerKey, String)> = Vec::new();
        // Purges an earlier commit left unconfirmed. Each is attempted once: at
        // its neighbor's step, or after the walk if that step is not reached.
        let mut open_purges = self.outstanding_import_retention.clone();
        // One shared RIB budget for the whole fan-out: session waits are
        // excluded via `exclude_since`, so only RIB wait time counts against
        // the two-minute limit.
        let mut rib_budget = LazyRibBudget::default();
        // Likewise one retry allowance for the sessions slow to answer.
        let mut window = CleanStateQueryWindow::default();
        let mut stores = crate::config::ChunkedSetStore::default();
        for peer_key in targets {
            let Some(managed) = self.peers.get(&peer_key) else {
                continue;
            };
            let Some(neighbor) =
                self.honor_neighbor(&next_config, &peer_key, managed, rows.as_mut())
            else {
                failures.push((peer_key, "no applied policy record for static peer".into()));
                continue;
            };
            // ADR-0112: feed this peer's pinned RFC 8212 classification back in
            // so a re-resolution cannot drop enforcement on a wildcard-accepted
            // session whose sentinel ASN was replaced at OPEN.
            #[cfg(test)]
            if rows.is_some() {
                honor_work::resolution();
            }
            let chains = next_config
                .effective_policy_for_neighbor_in(
                    &neighbor,
                    managed.rfc8212_external,
                    stores.next_store(),
                )
                .map(|resolved| (resolved.import, resolved.export));
            let (mut import_policy, mut export_policy) = match chains {
                Ok(c) => c,
                Err(e) => {
                    warn!(
                        peer = %peer_key.log_name(),
                        error = %e,
                        "honor_graceful_shutdown: failed to resolve effective chain — skipping peer"
                    );
                    failures.push((peer_key, format!("chain-resolve: {e}")));
                    continue;
                }
            };
            if redrive {
                // Normalize as the generation does, so a chain it retained is
                // settled here too instead of being reinstalled.
                super::generation::retain_installed_policy(
                    managed.import_policy.as_ref(),
                    &mut import_policy,
                );
                super::generation::retain_installed_policy(
                    managed.export_policy.as_ref(),
                    &mut export_policy,
                );
                if managed.policy_settled(import_policy.as_ref(), export_policy.as_ref()) {
                    continue;
                }
            }
            let apply_res = self
                .update_runtime_policies_for_peer_key(
                    peer_key.clone(),
                    import_policy,
                    export_policy,
                    RefreshFailureHandling::Fatal,
                    rustbgpd_transport::ImportPolicyInstall::Change,
                    None,
                    false,
                    &mut window,
                    Some(&mut rib_budget),
                    // Honor-only edits change implicit import tails, not the
                    // transport metadata reported alongside live session state.
                    OperatorReadAdmission::Served,
                    None,
                    None,
                )
                .await;
            let apply_failed = apply_res.is_err();
            if let Err(e) = apply_res {
                self.record_refused_honor(&peer_key, step, &e);
                warn!(
                    peer = %peer_key.log_name(),
                    error = %e,
                    "honor_graceful_shutdown: failed to hot-apply on peer — desired snapshot \
                     advances anyway; the next SIGHUP retargets it"
                );
                failures.push((peer_key.clone(), format!("hot-apply: {e}")));
            } else if let Some(owed) = self.honor_follow_up_owed(&peer_key, rows.is_some()) {
                warn!(
                    peer = %peer_key.log_name(),
                    owed,
                    "honor_graceful_shutdown: peer took the new chain but still owes follow-up work"
                );
                failures.push((peer_key.clone(), owed.to_string()));
            }
            // A failed neighbor settles too: its session may have taken the new
            // import chain before a later step failed, and the next re-drive
            // then sees no import change to record a claim for. Neither the
            // purge nor the reads served here spend the shared RIB budget.
            let settle_started = tokio::time::Instant::now();
            open_purges.remove(&peer_key);
            self.settle_honor_import_retention("honor_graceful_shutdown", &peer_key, &mut failures)
                .await;
            if apply_failed {
                // The failed peer's retry intent is settled; serve queued
                // operator reads before moving to the next neighbor.
                self.drain_operator_queries(OperatorReadAdmission::Served)
                    .await;
            }
            rib_budget.exclude_since(settle_started);
        }

        // Snapshot advances regardless of per-peer outcomes — the
        // authoritative knob value matches the operator's intent. The
        // alternative (shortcircuit on first failure with no rollback)
        // leaves successfully-updated peers running ahead of the
        // snapshot, which is the worse drift.
        let targeted = targeted
            + self
                .commit_honor_dynamic_imports(
                    next_config,
                    step,
                    redrive,
                    &mut rib_budget,
                    &mut failures,
                )
                .await;

        for peer_key in open_purges {
            self.settle_honor_import_retention("honor_graceful_shutdown", &peer_key, &mut failures)
                .await;
        }

        if failures.is_empty() {
            info!(
                enabled,
                "hot-applied [global] honor_graceful_shutdown to EBGP peers"
            );
            Ok(())
        } else {
            Err(HonorKnobPartial {
                targeted,
                failed: failures,
            })
        }
    }

    #[expect(clippy::too_many_lines, reason = "preserve fan-out order")]
    pub(super) async fn set_honor_blackhole(
        &mut self,
        enabled: bool,
        mut rows: Option<HonorPolicyRows>,
    ) -> Result<(), HonorKnobPartial> {
        // An unchanged value is a re-drive: retarget only the peers still
        // behind the snapshot, and leave the snapshot itself alone.
        #[cfg(test)]
        if rows.is_some() {
            honor_work::command();
        }
        let redrive = self.current_config.global.honor_blackhole == enabled;
        let step = ImportRetry::Blackhole(enabled);
        self.take_dynamic_import_retries(step);

        let mut next_config = self.current_config.clone();
        next_config.global.honor_blackhole = enabled;

        let targets: Vec<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, managed)| {
                managed.rfc8212_external && !managed.dynamic_policy_deferred(&next_config, false)
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        let targeted = targets.len();

        let mut failures: Vec<(PeerKey, String)> = Vec::new();
        // Purges an earlier commit left unconfirmed. Each is attempted once: at
        // its neighbor's step, or after the walk if that step is not reached.
        let mut open_purges = self.outstanding_import_retention.clone();
        // One shared RIB budget for the whole fan-out: session waits are
        // excluded via `exclude_since`, so only RIB wait time counts against
        // the two-minute limit.
        let mut rib_budget = LazyRibBudget::default();
        // Likewise one retry allowance for the sessions slow to answer.
        let mut window = CleanStateQueryWindow::default();
        let mut stores = crate::config::ChunkedSetStore::default();
        for peer_key in targets {
            let Some(managed) = self.peers.get(&peer_key) else {
                continue;
            };
            let Some(neighbor) =
                self.honor_neighbor(&next_config, &peer_key, managed, rows.as_mut())
            else {
                failures.push((peer_key, "no applied policy record for static peer".into()));
                continue;
            };
            // ADR-0112: feed this peer's pinned RFC 8212 classification back in
            // so a re-resolution cannot drop enforcement on a wildcard-accepted
            // session whose sentinel ASN was replaced at OPEN.
            #[cfg(test)]
            if rows.is_some() {
                honor_work::resolution();
            }
            let chains = next_config
                .effective_policy_for_neighbor_in(
                    &neighbor,
                    managed.rfc8212_external,
                    stores.next_store(),
                )
                .map(|resolved| (resolved.import, resolved.export));
            let (mut import_policy, mut export_policy) = match chains {
                Ok(c) => c,
                Err(e) => {
                    warn!(
                        peer = %peer_key.log_name(),
                        error = %e,
                        "honor_blackhole: failed to resolve effective chain — skipping peer"
                    );
                    failures.push((peer_key, format!("chain-resolve: {e}")));
                    continue;
                }
            };
            if redrive {
                // Normalize as the generation does, so a chain it retained is
                // settled here too instead of being reinstalled.
                super::generation::retain_installed_policy(
                    managed.import_policy.as_ref(),
                    &mut import_policy,
                );
                super::generation::retain_installed_policy(
                    managed.export_policy.as_ref(),
                    &mut export_policy,
                );
                if managed.policy_settled(import_policy.as_ref(), export_policy.as_ref()) {
                    continue;
                }
            }
            let apply_res = self
                .update_runtime_policies_for_peer_key(
                    peer_key.clone(),
                    import_policy,
                    export_policy,
                    RefreshFailureHandling::Fatal,
                    rustbgpd_transport::ImportPolicyInstall::Change,
                    None,
                    false,
                    &mut window,
                    Some(&mut rib_budget),
                    // Honor-only edits change implicit import tails, not the
                    // transport metadata reported alongside live session state.
                    OperatorReadAdmission::Served,
                    None,
                    None,
                )
                .await;
            let apply_failed = apply_res.is_err();
            if let Err(e) = apply_res {
                self.record_refused_honor(&peer_key, step, &e);
                warn!(
                    peer = %peer_key.log_name(),
                    error = %e,
                    "honor_blackhole: failed to hot-apply on peer — desired snapshot \
                     advances anyway; the next SIGHUP retargets it"
                );
                failures.push((peer_key.clone(), format!("hot-apply: {e}")));
            } else if let Some(owed) = self.honor_follow_up_owed(&peer_key, rows.is_some()) {
                warn!(
                    peer = %peer_key.log_name(),
                    owed,
                    "honor_blackhole: peer took the new chain but still owes follow-up work"
                );
                failures.push((peer_key.clone(), owed.to_string()));
            }
            // A failed neighbor settles too: its session may have taken the new
            // import chain before a later step failed, and the next re-drive
            // then sees no import change to record a claim for. Neither the
            // purge nor the reads served here spend the shared RIB budget.
            let settle_started = tokio::time::Instant::now();
            open_purges.remove(&peer_key);
            self.settle_honor_import_retention("honor_blackhole", &peer_key, &mut failures)
                .await;
            if apply_failed {
                // The failed peer's retry intent is settled; serve queued
                // operator reads before moving to the next neighbor.
                self.drain_operator_queries(OperatorReadAdmission::Served)
                    .await;
            }
            rib_budget.exclude_since(settle_started);
        }

        let targeted = targeted
            + self
                .commit_honor_dynamic_imports(
                    next_config,
                    step,
                    redrive,
                    &mut rib_budget,
                    &mut failures,
                )
                .await;

        for peer_key in open_purges {
            self.settle_honor_import_retention("honor_blackhole", &peer_key, &mut failures)
                .await;
        }

        if failures.is_empty() {
            info!(
                enabled,
                "hot-applied [global] honor_blackhole to EBGP peers"
            );
            Ok(())
        } else {
            Err(HonorKnobPartial {
                targeted,
                failed: failures,
            })
        }
    }

    pub(super) fn peer_manager_config_from_resolved(
        resolved: crate::config::ResolvedNeighbor,
        gr_restart_eligible: bool,
    ) -> PeerManagerNeighborConfig {
        let tc = resolved.transport_config;
        PeerManagerNeighborConfig {
            address: tc.remote_addr.ip(),
            interface: tc.peer_interface.clone(),
            vrf: tc.vrf.clone(),
            scope_id: tc.peer_scope_id,
            remote_asn: tc.peer.remote_asn,
            remote_asn_external: tc.peer.remote_asn_external,
            description: resolved.label,
            peer_group: resolved.peer_group,
            local_address: resolved.local_address,
            local_asn: resolved.local_asn,
            local_asn_mode: resolved.local_asn_mode,
            session_options: tc.session_options,
            admin_down: resolved.admin_down,
            restore_admin_enabled: None,
            restore_graceful_shutdown: false,
            restore_max_prefix_countdown: None,
            restore_deleted_incidents: None,
            hold_time: Some(tc.peer.hold_time),
            min_hold_time: tc.peer.min_hold_time,
            send_hold_time: Some(tc.peer.send_hold_time),
            max_prefixes: tc.max_prefixes,
            max_prefixes_ipv4: tc.max_prefixes_ipv4,
            max_prefixes_ipv6: tc.max_prefixes_ipv6,
            max_prefixes_received_ipv4: tc.max_prefixes_received_ipv4,
            max_prefixes_received_ipv6: tc.max_prefixes_received_ipv6,
            max_prefixes_family: tc.max_prefixes_family,
            max_prefix_action: tc.max_prefix_action,
            max_prefix_warning_percent: tc.max_prefix_warning_percent,
            max_prefix_restart_seconds: resolved.max_prefix_restart_seconds,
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
            gr_restart_eligible,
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
            import_policy: resolved.import_policy,
            export_policy: resolved.export_policy,
        }
    }

    /// Test adapter: a peer-group change through the settlement-owned path,
    /// with its outcome flattened to the error alone.
    #[cfg(test)]
    pub(super) async fn apply_peer_group_change(
        &mut self,
        event: ConfigEvent,
        affected_peers: Vec<PeerKey>,
    ) -> Result<(), CatalogMutationError> {
        match self
            .apply_peer_group_change_owned(event, affected_peers)
            .await
        {
            OwnedCatalogMutationOutcome::Success => Ok(()),
            OwnedCatalogMutationOutcome::RejectedNoEffect(error)
            | OwnedCatalogMutationOutcome::FullyCompensated(error)
            | OwnedCatalogMutationOutcome::CompensationAmbiguous(error) => Err(error),
        }
    }

    /// Apply a peer-group catalog mutation, carrying explicit proof of
    /// whether an error preceded all effects, was completely restored, or
    /// left runtime state uncertain.
    pub(super) async fn apply_peer_group_change_owned(
        &mut self,
        event: ConfigEvent,
        affected_peers: Vec<PeerKey>,
    ) -> OwnedCatalogMutationOutcome {
        self.apply_peer_group_change_owned_with(event, affected_peers, false)
            .await
    }

    /// `listener_converged` skips the RPC restart-required guard for
    /// `md5_password` / `ttl_security`: a SIGHUP reload replaced the listener
    /// inventory before dispatching this step.
    pub(super) async fn apply_peer_group_change_owned_with(
        &mut self,
        event: ConfigEvent,
        affected_peers: Vec<PeerKey>,
        listener_converged: bool,
    ) -> OwnedCatalogMutationOutcome {
        let enabled = self.enabled_before_change();
        self.begin_import_retention_scope();
        // The body clones the running configuration onto its own stack frame;
        // boxing it keeps every caller's future under clippy's size ceiling.
        // One import-roster publication for the whole group change.
        let batch = self.peers.begin_batch();
        let result = Box::pin(self.apply_peer_group_change_owned_inner(
            event,
            affected_peers,
            listener_converged,
        ))
        .await;
        self.peers.end_batch(batch);
        Box::pin(self.finish_group_change(enabled, result)).await
    }

    async fn finish_group_change(
        &mut self,
        enabled: Vec<PeerKey>,
        result: OwnedCatalogMutationOutcome,
    ) -> OwnedCatalogMutationOutcome {
        let mut outcome = self.finish_catalog_import_retention(result).await;
        Box::pin(self.finish_limit_rollback(
            enabled,
            match &mut outcome {
                OwnedCatalogMutationOutcome::FullyCompensated(
                    CatalogMutationError::FailedPrecondition(message)
                    | CatalogMutationError::Internal(message)
                    | CatalogMutationError::Invalid(message)
                    | CatalogMutationError::NotFound(message)
                    | CatalogMutationError::RestartRequired(message)
                    | CatalogMutationError::Unavailable(message),
                ) => Some(message),
                _ => None,
            },
        ))
        .await;
        outcome
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the typed peer-group path keeps validation, apply, and settlement classification in one auditable flow"
    )]
    async fn apply_peer_group_change_owned_inner(
        &mut self,
        event: ConfigEvent,
        affected_peers: Vec<PeerKey>,
        listener_converged: bool,
    ) -> OwnedCatalogMutationOutcome {
        if let Err(error) = precheck_catalog_delete(&self.current_config, &event) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(error);
        }

        let mut next_config = self.current_config.clone();
        if let Err(error) = apply_config_event(&mut next_config, &event) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(catalog_config_error(error));
        }
        if next_config == self.current_config {
            return OwnedCatalogMutationOutcome::Success;
        }
        // RFC 4456: an RPC group edit cannot enable a derived RR mode; a
        // SIGHUP group step (listener_converged) reports it instead.
        if !listener_converged && let Some(message) = self.refuse_derived_rr_enable(&next_config) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(
                CatalogMutationError::FailedPrecondition(message),
            );
        }
        if let Err(error) = reject_peer_group_tcp_mss_change(
            crate::config::tcp_mss_restart_required_changed(&self.current_config, &next_config),
        ) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(error);
        }
        if let Err(error) = reject_peer_group_bfd_change(
            crate::config::bfd_member_attachments_changed(&self.current_config, &next_config),
        ) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(error);
        }
        if let Err(error) = self.validate_live_shared_addresses(&next_config) {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(
                CatalogMutationError::FailedPrecondition(error),
            );
        }
        let purge_dynamic_group = match &event {
            ConfigEvent::SetPeerGroup { name, .. } => {
                let old = self.current_config.peer_groups.get(name).and_then(|group| {
                    normalized_discard_path_attributes(group.discard_path_attributes.as_ref())
                });
                let new = next_config.peer_groups.get(name).and_then(|group| {
                    normalized_discard_path_attributes(group.discard_path_attributes.as_ref())
                });
                (old != new).then(|| name.clone())
            }
            _ => None,
        };

        if !listener_converged
            && let ConfigEvent::SetPeerGroup { name, .. } = &event
            && let Some(old_group) = self.current_config.peer_groups.get(name)
            && let Some(new_group) = next_config.peer_groups.get(name)
            && (old_group.md5_password != new_group.md5_password
                || old_group.ttl_security != new_group.ttl_security
                || old_group.ttl_security_hops != new_group.ttl_security_hops)
        {
            return OwnedCatalogMutationOutcome::RejectedNoEffect(
                CatalogMutationError::RestartRequired(format!(
                    "peer group {name:?} changes md5_password or ttl_security; inbound listener \
                     enforcement is updated only by startup or SIGHUP reload — apply this change \
                     through the config file and SIGHUP"
                )),
            );
        }

        if let ConfigEvent::SetPeerGroup { name, .. } = &event
            && let Some(old_group) = self.current_config.peer_groups.get(name)
            && let Some(new_group) = next_config.peer_groups.get(name)
            && crate::config::peer_group_change_hot_applicable_in(
                &self.current_config,
                old_group,
                new_group,
            )
        {
            let name = name.clone();
            // Ahead of the interface-only members' policies, so refusing the
            // edit here leaves them untouched as well.
            let cohort = match self.peer_group_hot_cohort(&next_config, &name, &affected_peers) {
                Ok(cohort) => cohort,
                Err(error) => return OwnedCatalogMutationOutcome::RejectedNoEffect(error),
            };
            if cohort
                .iter()
                .any(|(next, _)| self.hot_update_needs_rib_room(next))
                && let Err(failure) = self.require_rib_room(OperatorReadAdmission::Served).await
            {
                return failure.into_owned_outcome();
            }
            // The cohort carries the group's dynamic members.
            let policy_priors = match self
                .apply_group_policy_deltas(&next_config, Vec::new())
                .await
            {
                Ok(priors) => priors,
                Err(failure) => return failure.into_owned_outcome(),
            };
            // The hot cohort excludes interface-only bindings; these priors
            // are exactly the bound ports that took a separate policy step.
            // The cohort also has members that set every edited field themselves.
            let mut comparison = crate::config::NeighborComparison::default();
            let (old, new) = (&self.current_config, &next_config);
            let masked = cohort
                .iter()
                .filter_map(|(next, _)| new.neighbor_record(&next.key()))
                .filter(|neighbor| comparison.unchanged(old, neighbor, new, neighbor))
                .count();
            let members = cohort.len() - masked + policy_priors.len();
            let outcome = self
                .apply_peer_group_hot_change(next_config, &name, cohort)
                .await;
            let outcome = self.settle_group_policies(policy_priors, outcome).await;
            if matches!(outcome, OwnedCatalogMutationOutcome::Success) {
                self.publish_policy_config_event(&event, members);
                self.members_left_running(|group| group == name);
            }
            return outcome;
        }

        // Install before the first live policy edit or delete/re-add. A
        // replacement can register before the reshape returns.
        let prior = match self
            .install_conditional_advertisements_for(Some(&next_config), ConditionalReplyWait::Owned)
            .await
        {
            Ok(prior) => prior,
            Err(ConditionalRequestError::NotDispatched(message)) => {
                return PolicySnapshotFailure::rejected_code(
                    RuntimeConfigPolicyFailureCode::RibApplyRejected,
                    message,
                )
                .into_owned_outcome();
            }
            Err(ConditionalRequestError::Unacknowledged(message)) => {
                return OwnedCatalogMutationOutcome::CompensationAmbiguous(
                    CatalogMutationError::internal(message),
                );
            }
        };
        let outcome = Box::pin(self.reshape_group_members(
            event,
            next_config,
            affected_peers,
            listener_converged,
            purge_dynamic_group,
        ))
        .await;
        match outcome {
            OwnedCatalogMutationOutcome::Success => {}
            OwnedCatalogMutationOutcome::CompensationAmbiguous(_) => {
                self.conditional_reconcile_fenced = true;
            }
            OwnedCatalogMutationOutcome::RejectedNoEffect(_)
            | OwnedCatalogMutationOutcome::FullyCompensated(_) => {
                let Some(prior) = prior else {
                    return outcome;
                };
                if let Err(error) = self.restore_conditional_advertisements(prior).await {
                    self.conditional_reconcile_fenced = true;
                    return OwnedCatalogMutationOutcome::CompensationAmbiguous(
                        CatalogMutationError::internal(format!(
                            "{outcome:?}; restoring conditional advertisements: {error}"
                        )),
                    );
                }
                if let OwnedCatalogMutationOutcome::RejectedNoEffect(error) = outcome {
                    return OwnedCatalogMutationOutcome::FullyCompensated(error);
                }
            }
        }
        outcome
    }

    async fn reshape_group_members(
        &mut self,
        event: ConfigEvent,
        next_config: Config,
        affected_peers: Vec<PeerKey>,
        listener_converged: bool,
        purge_dynamic_group: Option<String>,
    ) -> OwnedCatalogMutationOutcome {
        // Interface-only bindings adopt membership through the port owner,
        // preserving their safety state across its rebind.
        let mut comparison = crate::config::NeighborComparison::default();
        let mut seen = BTreeSet::new();
        let mut targets: Vec<PeerManagerNeighborConfig> = Vec::new();
        for peer_key in affected_peers
            .into_iter()
            .filter(|key| self.peers.contains_key(key) && self.unnumbered_owner_of(key).is_none())
        {
            if !seen.insert(peer_key.clone()) {
                continue;
            }
            if self
                .peers
                .get(&peer_key)
                .is_some_and(|managed| managed.is_dynamic)
            {
                continue;
            }
            let Some(neighbor) = next_config.neighbor_record(&peer_key) else {
                return OwnedCatalogMutationOutcome::RejectedNoEffect(
                    CatalogMutationError::internal(format!(
                        "static peer {peer_key} affected by the peer-group change has no neighbor \
                         record in the updated config; refusing to reshape an inconsistent snapshot"
                    )),
                );
            };
            if matches!(event, ConfigEvent::SetPeerGroup { .. })
                && comparison.unchanged(&self.current_config, &neighbor, &next_config, &neighbor)
            {
                continue;
            }
            let resolved = match next_config.resolve_neighbor(&neighbor) {
                Ok(resolved) => resolved,
                Err(error) => {
                    return OwnedCatalogMutationOutcome::RejectedNoEffect(catalog_config_error(
                        error,
                    ));
                }
            };
            let mut target = Self::peer_manager_config_from_resolved(resolved, false);
            // Sequential SIGHUP rotates static keys before the group step,
            // but publishes the full neighbor records after it. A group edit
            // cannot change the static ring. Keep the one already committed.
            if listener_converged && target.tcp_ao.is_some() {
                target
                    .tcp_ao
                    .clone_from(&self.peers[&peer_key].transport_config.tcp_ao);
            }
            targets.push(target);
        }

        // Interface-only members that will not rebind (ADR-0142) and dynamic
        // members with nothing to reconnect for take their new chains live
        // first; a static-member failure puts them back.
        let dynamic_members = match &event {
            ConfigEvent::SetPeerGroup { name, .. } => {
                match self.dynamic_policy_deltas(&next_config, |group| group == name) {
                    Ok(members) => members,
                    Err(failure) => return failure.into_owned_outcome(),
                }
            }
            _ => Vec::new(),
        };
        let policy_priors = match self
            .apply_group_policy_deltas(&next_config, dynamic_members)
            .await
        {
            Ok(priors) => priors,
            Err(failure) => return failure.into_owned_outcome(),
        };
        let reshaped = match self
            .apply_peer_reshape_snapshot_classified(targets, None, listener_converged, false)
            .await
        {
            PeerReshapeSnapshotOutcome::Success(priors) => Ok(priors),
            PeerReshapeSnapshotOutcome::RejectedNoEffect(error) => {
                Err(OwnedCatalogMutationOutcome::RejectedNoEffect(error.into()))
            }
            PeerReshapeSnapshotOutcome::FullyCompensated(error) => {
                Err(OwnedCatalogMutationOutcome::FullyCompensated(error.into()))
            }
            PeerReshapeSnapshotOutcome::CompensationAmbiguous(error) => Err(
                OwnedCatalogMutationOutcome::CompensationAmbiguous(error.into()),
            ),
        };
        let priors = match reshaped {
            Ok(priors) => priors,
            Err(outcome) => {
                return self.settle_group_policies(policy_priors, outcome).await;
            }
        };

        self.replace_current_config(next_config);
        self.finish_group_reshape(event, purge_dynamic_group, policy_priors, priors.len())
            .await
    }

    async fn finish_group_reshape(
        &mut self,
        event: ConfigEvent,
        purge_group: Option<String>,
        policies: Vec<ResolvedPeerPolicy>,
        replacements: usize,
    ) -> OwnedCatalogMutationOutcome {
        // Static replacements never take the separate policy step. A dynamic
        // member already running the new discard list can take that step and
        // still be reset because the catalog's discard list changed.
        let mut members = replacements + policies.len();
        if let Some(group) = purge_group {
            let mut reset = match self.purge_dynamic_group_inheritors(&group).await {
                Ok(reset) => reset,
                Err(error) => {
                    return OwnedCatalogMutationOutcome::CompensationAmbiguous(
                        CatalogMutationError::internal(error),
                    );
                }
            };
            for policy in policies {
                reset.remove(&PeerKey::new(policy.address, policy.interface, policy.vrf));
            }
            members += reset.len();
        }
        if let ConfigEvent::SetPeerGroup { name, .. } = &event {
            self.sync_dynamic_max_prefix_restart_for_group(name);
        }
        if let ConfigEvent::SetPeerGroup { name, .. } | ConfigEvent::DeletePeerGroup { name, .. } =
            &event
        {
            self.members_left_running(|group| group == name);
        }
        self.reconcile_stale_dynamic_max_prefix_restarts();
        self.publish_policy_config_event(&event, members);
        OwnedCatalogMutationOutcome::Success
    }

    /// Every exit of a typed peer-group edit between
    /// [`Self::apply_group_policy_deltas`] and adopting the
    /// candidate goes through here. A
    /// failure gives the members it moved their prior chains back: a
    /// clean rejection becomes compensated, since the deltas had an effect,
    /// and a failed restore or an already ambiguous outcome is ambiguous.
    async fn settle_group_policies(
        &mut self,
        priors: Vec<ResolvedPeerPolicy>,
        outcome: OwnedCatalogMutationOutcome,
    ) -> OwnedCatalogMutationOutcome {
        let error = match outcome {
            OwnedCatalogMutationOutcome::Success => return outcome,
            _ if priors.is_empty() => return outcome,
            OwnedCatalogMutationOutcome::CompensationAmbiguous(error) => {
                let reads = OperatorReadAdmission::Fenced {
                    reason: "an ambiguous peer-group edit can leave a numbered member's session and stored settings disagreeing",
                };
                self.restore_group_policies(priors, reads).await;
                return OwnedCatalogMutationOutcome::CompensationAmbiguous(error);
            }
            OwnedCatalogMutationOutcome::RejectedNoEffect(error)
            | OwnedCatalogMutationOutcome::FullyCompensated(error) => error,
        };
        if self
            .restore_group_policies(priors, OperatorReadAdmission::Served)
            .await
        {
            OwnedCatalogMutationOutcome::FullyCompensated(error)
        } else {
            OwnedCatalogMutationOutcome::CompensationAmbiguous(error)
        }
    }

    /// Purge-reset the live dynamic sessions inheriting `group` after the
    /// group's ingress discard list changed. Any failed signal is surfaced:
    /// leaving a live session on the prior normalization contract is not a
    /// successful catalog replacement. A member that no range would accept
    /// into `group` again is left up and logged, not a failure.
    pub(super) async fn purge_dynamic_group_inheritors(
        &mut self,
        group: &str,
    ) -> Result<BTreeSet<PeerKey>, String> {
        let mut ranges = self
            .current_config
            .dynamic_neighbors
            .iter()
            .filter(|range| range.peer_group == group)
            .filter_map(|range| {
                crate::config::effective_prefix_str(&range.prefix).map(|(addr, prefix_len)| {
                    rustbgpd_api::peer_types::DynamicRangeTarget {
                        addr,
                        prefix_len,
                        peer_group: group.to_string(),
                    }
                })
            })
            .collect::<Vec<_>>();
        ranges.sort_by_key(|range| (range.addr, range.prefix_len));
        let mut reset = BTreeSet::new();
        let outcome = self
            .bounce_dynamic_peers_recording(&ranges, &ranges, u64::MAX, |peer| {
                reset.insert(peer);
            })
            .await;
        if outcome.failures.is_empty() {
            Ok(reset)
        } else {
            Err(format!(
                "failed to purge-reset {} dynamic peer-group inheritor(s): {}",
                outcome.failures.len(),
                outcome.failure_list()
            ))
        }
    }

    /// The all-hot half of [`Self::apply_peer_group_change_owned`]: apply the
    /// group's new effective values to every inheriting member in place,
    /// under the same ADR-0081 contract the reshape path honors.
    ///
    /// The caller ran phase 1 ([`Self::peer_group_hot_cohort`]), which
    /// resolves each member's next config and captures its live prior before
    /// any peer is touched, so a resolution failure rejects with zero peers
    /// touched. Phase 2 applies the cohort one member at a
    /// time; a mid-cohort failure replays the captured priors in reverse
    /// order (best-effort, so one stuck member cannot strand the rest) and
    /// surfaces a compound error naming the members left advanced. A
    /// member's refused policy step had no effect, so with every prior
    /// restored the edit is rejected without effect (first member) or fully
    /// compensated (later member); any other outcome is ambiguous.
    /// `current_config` — and with it the stored group definition —
    /// advances only after the whole cohort succeeded.
    ///
    /// Unlike a reshape, dynamic inheritors are part of the cohort:
    /// ADR-0081 decision 4 defers *reshaping* an accepted dynamic peer
    /// because delete/re-add is wrong for an ephemeral session, but a hot
    /// knob swap is as correct for it as for a static member, so it picks
    /// the new effective values up without waiting for a reconnect.
    async fn apply_peer_group_hot_change(
        &mut self,
        next_config: Config,
        group: &str,
        cohort: Vec<(PeerManagerNeighborConfig, PeerManagerNeighborConfig)>,
    ) -> OwnedCatalogMutationOutcome {
        // One admission round trip for the cohort, not one per member.
        // The same endpoints stay held during reverse-order compensation.
        let holds = self.hot_export_holds(cohort.iter().map(|(next, _)| next), false);
        let held = !holds.is_empty();
        if held && let Err(error) = self.set_export_reload_holds(holds).await {
            return match error {
                PeerLifecycleError::Unavailable(message) => {
                    OwnedCatalogMutationOutcome::RejectedNoEffect(
                        CatalogMutationError::Unavailable(message),
                    )
                }
                error => OwnedCatalogMutationOutcome::CompensationAmbiguous(
                    CatalogMutationError::internal(error.to_string()),
                ),
            };
        }
        let outcome = Box::pin(self.apply_hot_cohort(next_config, group, cohort)).await;
        if held
            && !matches!(
                outcome,
                OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
            )
            && let Err(error) = self.set_export_reload_holds(BTreeSet::new()).await
        {
            return OwnedCatalogMutationOutcome::CompensationAmbiguous(
                CatalogMutationError::internal(format!(
                    "could not release group export holds after {outcome:?}: {error}"
                )),
            );
        }
        outcome
    }

    async fn apply_hot_cohort(
        &mut self,
        next_config: Config,
        group: &str,
        cohort: Vec<(PeerManagerNeighborConfig, PeerManagerNeighborConfig)>,
    ) -> OwnedCatalogMutationOutcome {
        let members = cohort.len();
        let mut applied = Vec::new();
        // One retry allowance for the whole edit, its compensation included.
        let mut window = CleanStateQueryWindow {
            cohort_manages_export_holds: true,
            ..Default::default()
        };
        for (next, prior) in cohort {
            let peer = self.capture_limit_rollback(&next);
            let latch = self.max_prefix_latches.get(&peer).cloned();
            let Err(error) = self
                .hot_update_peer_in_place(
                    next,
                    rustbgpd_transport::ImportPolicyInstall::Change,
                    false,
                    &mut window,
                    OperatorReadAdmission::Served,
                )
                .await
            else {
                // No stop is left pending here: a group definition cannot
                // carry `admin_down`, so this edit never disables a member.
                applied.push((prior, latch));
                self.drain_operator_queries(OperatorReadAdmission::Served)
                    .await;
                continue;
            };
            // As in the single-peer wrapper, only a refusal of the member's
            // first step is proven to have left it untouched; any other error
            // may have applied part of its update.
            let refusal: Option<fn(String) -> CatalogMutationError> = match error {
                PeerLifecycleError::Precondition(_) => {
                    Some(CatalogMutationError::FailedPrecondition)
                }
                PeerLifecycleError::Unavailable(_) => Some(CatalogMutationError::Unavailable),
                _ => None,
            };
            let undo_reads = if refusal.is_some() {
                OperatorReadAdmission::Served
            } else {
                OperatorReadAdmission::Fenced {
                    reason: "failed peer-group member may have applied part of its update",
                }
            };
            let (total, mut failures) = (applied.len(), Vec::new());
            for (prior, latch) in applied.into_iter().rev() {
                let restored = prior.key();
                let disabled = prior.restore_admin_enabled == Some(false);
                let step_reads = if failures.is_empty() {
                    undo_reads
                } else {
                    OperatorReadAdmission::Fenced {
                        reason: "a failed earlier peer-group restore can leave neighbor state inconsistent",
                    }
                };
                match self
                    .hot_update_peer_in_place(
                        prior,
                        rustbgpd_transport::ImportPolicyInstall::Restore,
                        false,
                        &mut window,
                        step_reads,
                    )
                    .await
                {
                    Ok(_) => {
                        self.restore_max_prefix_latch(&restored, latch, disabled);
                        self.drain_operator_queries(step_reads).await;
                    }
                    Err(restore_error) => failures.push(format!("{restored}: {restore_error}")),
                }
            }
            if !failures.is_empty() {
                return OwnedCatalogMutationOutcome::CompensationAmbiguous(
                    CatalogMutationError::internal(format!(
                        "failed to hot-apply the peer-group change to {peer}: {error}; \
                         peer-group hot-apply rollback failed for {} of {total} prior peers \
                         (unnamed priors were restored; each named member's state is described \
                         by its error): {}",
                        failures.len(),
                        failures.join("; ")
                    )),
                );
            }
            let refused = format!("failed to hot-apply the peer-group change to {peer}: {error}");
            let message = format!("{refused}; prior peers restored");
            return match refusal {
                Some(refusal) if total == 0 => {
                    OwnedCatalogMutationOutcome::RejectedNoEffect(refusal(refused))
                }
                Some(refusal) => OwnedCatalogMutationOutcome::FullyCompensated(refusal(message)),
                None => OwnedCatalogMutationOutcome::CompensationAmbiguous(
                    CatalogMutationError::internal(message),
                ),
            };
        }

        self.replace_current_config(next_config);
        self.sync_dynamic_max_prefix_restart_for_group(group);
        self.reconcile_stale_dynamic_max_prefix_restarts();
        info!(
            group,
            members, "hot-applied peer-group change in place (no session reshape)"
        );
        OwnedCatalogMutationOutcome::Success
    }

    /// Phase 1 of [`Self::apply_peer_group_hot_change`]: every inheriting
    /// member's next config paired with its captured live prior, in apply
    /// order. Takes `&self` so it cannot touch a peer — a resolution
    /// failure rejects the whole edit with zero peers mutated.
    pub(super) fn peer_group_hot_cohort(
        &self,
        next_config: &Config,
        group: &str,
        affected_peers: &[PeerKey],
    ) -> Result<Vec<(PeerManagerNeighborConfig, PeerManagerNeighborConfig)>, CatalogMutationError>
    {
        // (next config, captured live prior) per member, in apply order.
        let mut cohort: Vec<(PeerManagerNeighborConfig, PeerManagerNeighborConfig)> = Vec::new();
        let mut seen = BTreeSet::new();

        for peer_key in affected_peers {
            if seen.contains(peer_key) {
                continue;
            }
            let Some(managed) = self.peers.get(peer_key) else {
                continue;
            };
            // Dynamic peers at an affected address are swept below off their
            // accepted range instead — the caller derived this address list
            // from the static `[[neighbors]]` records.
            if managed.is_dynamic {
                continue;
            }
            seen.insert(peer_key.clone());
            let prior = Self::removed_peer_config(peer_key, managed);
            let Some(neighbor) = next_config.neighbor_record(peer_key) else {
                return Err(CatalogMutationError::internal(format!(
                    "static peer {peer_key} affected by the peer-group change has no neighbor \
                     record in the updated config; refusing to hot-apply against an inconsistent \
                     snapshot"
                )));
            };
            let resolved = next_config
                .resolve_neighbor_for_hot_update(&neighbor, &managed.transport_config)
                .map_err(catalog_config_error)?;
            cohort.push((
                Self::peer_manager_config_from_resolved(resolved, false),
                prior,
            ));
        }

        let Some(group_config) = next_config.peer_groups.get(group) else {
            return Err(CatalogMutationError::internal(format!(
                "peer group {group} vanished from the updated config while hot-applying it"
            )));
        };
        let mut dynamic_members: Vec<_> = self
            .peers
            .iter()
            .filter(|(peer_key, managed)| {
                managed.is_dynamic
                    && managed
                        .accepted_dynamic_range
                        .as_ref()
                        .is_some_and(|accepted| accepted.peer_group == group)
                    && !seen.contains(*peer_key)
            })
            .collect();
        dynamic_members.sort_unstable_by_key(|(peer, _)| *peer);
        for (peer_key, managed) in dynamic_members {
            let prior = Self::removed_peer_config(peer_key, managed);
            // ADR-0112: use the pinned classification even when the OPEN
            // replaced an accept-any range's sentinel with a learned ASN.
            let resolve = |config: &Config, settings| {
                config
                    .resolve_dynamic_neighbor(
                        peer_key.address,
                        managed.remote_asn,
                        &managed.description,
                        settings,
                        group,
                        managed.rfc8212_external,
                    )
                    .map_err(catalog_config_error)
            };
            let resolved = resolve(next_config, group_config)?;
            let mut next = Self::peer_manager_config_from_resolved(resolved, false);
            if managed.dynamic_policy_deferred(next_config, true) {
                // Ignore unused RPOL sets against both the running and the
                // last configured chain. Only a coupled limit must wait.
                let running_limits = super::lifecycle::import_limits(&prior);
                retain_installed_policy(prior.import_policy.as_ref(), &mut next.import_policy);
                if super::lifecycle::import_limits(&next) != running_limits
                    && next.import_policy != prior.import_policy
                {
                    let settings = self.current_config.peer_groups.get(group).ok_or_else(|| {
                        CatalogMutationError::internal(format!(
                            "missing prior peer group {group} for dynamic member {peer_key}"
                        ))
                    })?;
                    let previous = resolve(&self.current_config, settings)?;
                    retain_installed_policy(
                        previous.import_policy.as_ref(),
                        &mut next.import_policy,
                    );
                    if previous.import_policy != next.import_policy
                        || ImportLimits::from(&previous.transport_config) != running_limits
                    {
                        super::lifecycle::copy_import_limits(&mut next, &prior);
                    }
                }
                next.local_address = prior.local_address;
                next.local_asn = prior.local_asn;
                next.local_asn_mode = prior.local_asn_mode;
                next.session_options = prior.session_options;
                next.local_ipv6_nexthop = prior.local_ipv6_nexthop;
                next.remove_private_as = prior.remove_private_as;
                next.import_policy = managed.import_policy.as_ref().map(PolicyChain::share);
                next.export_policy = managed.export_policy.as_ref().map(PolicyChain::share);
            }
            // The synthetic dynamic neighbor carries no interface; key the
            // apply on the live peer.
            next.interface.clone_from(&peer_key.interface);
            cohort.push((next, prior));
        }

        Ok(cohort)
    }
}
