//! One owned SIGHUP runtime generation.
//!
//! The reload coordinator resolves a complete candidate once and hands it here
//! with one session action per static neighbor. The manager resolves the
//! final policy chains of every live peer against that same candidate and
//! applies the whole generation as one composed operation: the
//! rollback-capable policy snapshot first, then the config swap, in-place hot
//! updates, session replacements, removals, and additions. Every step captures
//! what restores it, so a determinate failure unwinds from retained in-memory
//! objects and never re-reads a file. A failed or unacknowledged unwind is
//! reported as ambiguous so the owner fences instead of claiming restoration.
//! The terminal outcome ends this manager operation and its recovery path;
//! operation-owned dataset pins are then released, including after ambiguity.
//! Concurrent evaluators keep their independently acquired snapshot pins.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_api::peer_types::{
    ConfigEvent, OwnedHotUpdatePeerOutcome, PeerKey, PeerManagerNeighborConfig, ResolvedPeerPolicy,
};
use rustbgpd_policy::PolicyChain;
use tokio::sync::oneshot;
use tracing::{error, info, warn};

use crate::config::{
    Config, DatasetRollback, PreparedDatasetGeneration, ReloadPeerAction, ReloadPeerActionKind,
    plan_transaction_peer_actions,
};
use crate::policy_admin;

pub(super) use crate::config::policy_equivalence::{equivalent_rpol, retain_installed_policy};

use super::conditional::{ConditionalReplyWait, ConditionalRequestError};
use super::lifecycle::PeerReshapeSnapshotOutcome;
use super::policy::{
    DatasetDependent, DatasetRefreshFailure, PolicySnapshotFailureKind, changing_dataset,
    reads_changing_dataset,
};
use super::{OperatorReadAdmission, PeerManager};

/// Counts of the per-peer actions one generation applied.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ReloadGenerationReceipt {
    pub(crate) policy_updated: usize,
    pub(crate) hot_updated: usize,
    pub(crate) replaced: usize,
    pub(crate) added: usize,
    pub(crate) removed: usize,
    /// Peers this generation disabled whose sessions have not taken the stop
    /// yet.
    pub(crate) stops_pending: Vec<PeerKey>,
    /// Dynamic members left on their old settings or policy, as
    /// [`PeerManager::members_left_running`] names them.
    pub(crate) left_running: Vec<String>,
    /// Sessions that an undo reset because they cannot be asked for their
    /// routes again under the restored import policy.
    pub(crate) reset_sessions: Vec<PeerKey>,
    /// Neighbors an undo rebuilt because their session refused the edit in
    /// place.
    pub(crate) rebuilt: Vec<PeerKey>,
    /// The configuration that a transaction replaced.
    pub(crate) prior: Option<Box<Config>>,
    /// The dataset handles the generation runs, when it bound changed
    /// contents to new ones instead of publishing them in place.
    pub(crate) datasets: Option<rustbgpd_policy::datasets::DatasetBindings>,
}

impl std::fmt::Display for ReloadGenerationReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "policy_updated={} hot_updated={} replaced={} added={} removed={}",
            self.policy_updated, self.hot_updated, self.replaced, self.added, self.removed
        )?;
        if !self.stops_pending.is_empty() {
            write!(formatter, " stops_pending={}", self.stops_pending.len())?;
        }
        if !self.left_running.is_empty() {
            write!(formatter, " left_running={}", self.left_running.len())?;
        }
        Ok(())
    }
}

/// A generation whose applied effects were all undone.
#[derive(Debug)]
pub(crate) struct CompensatedGeneration {
    pub(crate) error: String,
    /// Peers the undo disabled again whose sessions have not taken the stop
    /// yet.
    pub(crate) stops_pending: Vec<PeerKey>,
}

/// Actor-owned settlement proof for one reload generation.
#[derive(Debug)]
pub(crate) enum ReloadGenerationOutcome {
    /// Every action landed; the candidate is the manager's snapshot.
    Applied(ReloadGenerationReceipt),
    /// Rejected before any candidate effect. Preflight may already have
    /// finished work owed under the installed policies: a requested Route
    /// Refresh, or an export policy the RIB had not confirmed.
    RejectedNoEffect(String),
    /// A step failed and every earlier effect was restored from retained priors.
    FullyCompensated(CompensatedGeneration),
    /// A forward or restoring effect left the runtime state unknown.
    CompensationAmbiguous(String),
}

/// How long a transaction's generation waits for its config file. A directory
/// sync can take tens of seconds on a busy disk. One that takes longer leaves
/// the file unknown, and the owner fences.
pub(super) const CONFIG_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(300);

/// Which rules one generation follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GenerationKind {
    /// A SIGHUP reload. Its file is already in place.
    Reload,
    /// A forward config transaction.
    Transaction,
    /// The abort, timeout or rollback of a transaction. It may not be refused
    /// for a reason that a start from the same file accepts.
    Undo,
}

/// A generation that applies a config transaction. Its staged config file is
/// renamed after the last step that can fail and before the last effect that
/// cannot be undone, so a failed rename still unwinds the whole generation.
pub(crate) struct GenerationTransaction {
    undo: bool,
    ready: oneshot::Sender<()>,
    published: oneshot::Receiver<Result<(), String>>,
    /// Exports held for the unwind, while the wait itself runs without them.
    holds: BTreeSet<rustbgpd_rib::PeerEndpoint>,
}

/// The coordinator's side of a [`GenerationTransaction`].
pub(crate) struct GenerationPublication {
    /// Every step has landed: publish the file now, not before. Dropped when
    /// the generation ended without asking for the file.
    pub(crate) ready: oneshot::Receiver<()>,
    /// Whether the file was published. Dropping it says that nobody knows.
    pub(crate) published: oneshot::Sender<Result<(), String>>,
}

impl GenerationTransaction {
    pub(crate) fn new(undo: bool) -> (Self, GenerationPublication) {
        let (ready, asked) = oneshot::channel();
        let (answer, published) = oneshot::channel();
        (
            Self {
                undo,
                ready,
                published,
                holds: BTreeSet::new(),
            },
            GenerationPublication {
                ready: asked,
                published: answer,
            },
        )
    }

    fn kind(transaction: Option<&Self>) -> GenerationKind {
        match transaction {
            None => GenerationKind::Reload,
            Some(Self { undo: false, .. }) => GenerationKind::Transaction,
            Some(Self { undo: true, .. }) => GenerationKind::Undo,
        }
    }
}

/// Why a transaction's generation did not get its config file.
enum PublicationFailure {
    /// The running file is still the old one.
    NotPublished(String),
    /// The file, or the holds around the wait for it, are unknown.
    Unknown(String),
}

/// Everything the generation resolved before touching a peer.
struct ResolvedGeneration {
    policy_targets: Vec<ResolvedPeerPolicy>,
    // A retiring session cannot settle an import debt for its successor.
    // Only merge these pins after qualifying the continuing policy targets.
    retirement_pins: Vec<ResolvedPeerPolicy>,
    /// `(next, prior)` per hot-updated peer. The prior carries the candidate
    /// policies so restoring it touches knobs only; the policy snapshot owns
    /// policy restoration.
    hot: Vec<(PeerManagerNeighborConfig, PeerManagerNeighborConfig)>,
    replace: Vec<PeerManagerNeighborConfig>,
    remove: Vec<PeerKey>,
    add: Vec<PeerManagerNeighborConfig>,
    /// Live sessions that keep their installed chains until they stop.
    retiring: BTreeSet<PeerKey>,
}

impl ResolvedGeneration {
    fn policy_target(&self, peer: &PeerKey) -> Option<&ResolvedPeerPolicy> {
        self.policy_targets
            .binary_search_by(|target| {
                (target.address, &target.interface, &target.vrf).cmp(&(
                    peer.address,
                    &peer.interface,
                    &peer.vrf,
                ))
            })
            .ok()
            .map(|index| &self.policy_targets[index])
    }
}

/// A removed peer with the runtime state a faithful re-add needs.
struct RemovedPeer {
    config: PeerManagerNeighborConfig,
    enabled: bool,
    graceful_shutdown: bool,
}

/// Forward effects applied so far, each with what restores it.
#[derive(Default)]
struct AppliedEffects {
    /// These are the steps of an undo, which is never unwound.
    undo: bool,
    dataset_prior: Option<DatasetRollback>,
    // Some, even when empty, means publication changed content.
    dataset_dependents: Option<Vec<DatasetDependent>>,
    policy_priors: Option<Vec<ResolvedPeerPolicy>>,
    prior_config: Option<Config>,
    conditional_prior: Option<super::conditional::ConditionalAdvertisementPrior>,
    /// Each prior with its peer's max-prefix latch before the update.
    hot_priors: Vec<(PeerManagerNeighborConfig, Option<super::MaxPrefixLatch>)>,
    /// The retry allowance every hot update shares, forward and unwound.
    hot_window: super::policy::CleanStateQueryWindow,
    reshape_priors: Option<Vec<PeerManagerNeighborConfig>>,
    removed: Vec<RemovedPeer>,
    added: Vec<PeerKey>,
    /// Where a neighbor was added, or failed to be: a dynamic member there has
    /// given way to it. The unwind has no session to restore a policy on; the
    /// router connects again.
    ended_members: BTreeSet<PeerKey>,
}

impl AppliedEffects {
    fn any(&self) -> bool {
        self.dataset_prior.is_some()
            || self.policy_priors.is_some()
            || self.prior_config.is_some()
            || self.conditional_prior.is_some()
            || !self.hot_priors.is_empty()
            || self.reshape_priors.is_some()
            || !self.removed.is_empty()
            || !self.added.is_empty()
    }
}

/// Whether the settings or policies that peer group `name` gives its dynamic
/// members differ between `old` and `new`, by the comparison that decides
/// whether a policy is installed. Needs no range: members can outlive every
/// range of their group.
pub(crate) fn dynamic_group_changed(old: &Config, new: &Config, name: &str) -> bool {
    let (Some(old_group), Some(new_group)) = (old.peer_groups.get(name), new.peer_groups.get(name))
    else {
        return old.peer_groups.contains_key(name) != new.peer_groups.contains_key(name);
    };
    let any = crate::config::DynamicNeighborConfig {
        prefix: String::new(),
        peer_group: name.to_owned(),
        remote_asn: 0,
        description: None,
        tcp_ao: None,
        bfd: None,
    };
    [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ]
    .into_iter()
    .any(|addr| {
        let resolve = |config: &Config, group| {
            config
                .resolve_dynamic_range_for_comparison(addr, &any, group)
                .ok()
        };
        match (resolve(old, old_group), resolve(new, new_group)) {
            (Some((mut old, old_vantage)), Some((mut new, new_vantage))) => {
                crate::config::take_next_session_settings(
                    &mut old.transport_config,
                    &new.transport_config,
                );
                retain_installed_policy(old.import_policy.as_ref(), &mut new.import_policy);
                retain_installed_policy(old.export_policy.as_ref(), &mut new.export_policy);
                old.import_policy != new.import_policy
                    || old.export_policy != new.export_policy
                    || old.transport_config != new.transport_config
                    || old_vantage != new_vantage
            }
            (None, None) => false,
            _ => true,
        }
    })
}

impl PeerManager {
    /// Apply one reload generation, then end the hold its preflight took
    /// ([`PeerManager::preflight_reload_generation`]).
    pub(super) async fn apply_reload_generation(
        &mut self,
        candidate: Config,
        actions: Vec<ReloadPeerAction>,
        datasets: PreparedDatasetGeneration,
    ) -> ReloadGenerationOutcome {
        self.apply_generation(candidate, actions, datasets, None)
            .await
    }

    /// Apply a config transaction, or undo one, as a generation. It does not
    /// change datasets or dynamic ranges.
    pub(super) async fn apply_transaction_generation(
        &mut self,
        candidate: Config,
        transaction: GenerationTransaction,
    ) -> ReloadGenerationOutcome {
        if candidate.dynamic_neighbors != self.current_config.dynamic_neighbors {
            return ReloadGenerationOutcome::RejectedNoEffect(
                "[[dynamic_neighbors]] changes are not part of this transaction".into(),
            );
        }
        let undo = transaction.undo;
        let actions = match plan_transaction_peer_actions(&self.current_config, &candidate, undo) {
            Ok(actions) => actions,
            Err(error) => return ReloadGenerationOutcome::RejectedNoEffect(error.to_string()),
        };
        let datasets = PreparedDatasetGeneration::default();
        let outcome = self
            .apply_generation(candidate, actions, datasets, Some(transaction))
            .await;
        if undo && !matches!(outcome, ReloadGenerationOutcome::Applied(_)) {
            // The trial goes on, unless the undo could not be taken back.
            let ambiguous = matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_));
            self.cancel_trial_undo(!ambiguous).await;
        }
        outcome
    }

    async fn apply_generation(
        &mut self,
        candidate: Config,
        actions: Vec<ReloadPeerAction>,
        datasets: PreparedDatasetGeneration,
        transaction: Option<GenerationTransaction>,
    ) -> ReloadGenerationOutcome {
        let enabled = self.enabled_before_change();
        // A transaction's trial settles the prefix limits, both here and when
        // a confirmed transaction is undone later.
        let settles_limits = transaction.is_none();
        let mut outcome =
            Box::pin(self.apply_held_reload_generation(candidate, actions, datasets, transaction))
                .await;
        if settles_limits {
            Box::pin(self.finish_limit_rollback(
                enabled,
                match &mut outcome {
                    ReloadGenerationOutcome::FullyCompensated(undone) => Some(&mut undone.error),
                    _ => None,
                },
            ))
            .await;
        }
        // Sessions can take their stop during every wait above, so check which
        // stops are still in line only now.
        match &mut outcome {
            ReloadGenerationOutcome::Applied(receipt) => {
                (receipt.stops_pending).retain(|peer| self.peers.late_stop_pending(peer));
                let change = if settles_limits {
                    "reload"
                } else {
                    "transaction"
                };
                info!(%receipt, "{change} generation applied");
                self.finish_snapshot_stage();
                self.staged_policy_routes_prior = None;
                self.publish_diagnostics();
                // A transaction ends here. A reload still has its snapshot
                // step to come, which also runs when nothing needed this one.
                if !settles_limits {
                    self.publish_networks();
                }
            }
            ReloadGenerationOutcome::FullyCompensated(undone) => {
                (undone.stops_pending).retain(|peer| self.peers.late_stop_pending(peer));
            }
            _ => {}
        }
        // Applied static neighbors are now in the peer table; a refused
        // generation adds none. Either way the preflight's hold ends here.
        self.release_generation_hold();
        outcome
    }

    /// Stage BFD resources before any generation effect and publish only after settlement.
    async fn apply_held_reload_generation(
        &mut self,
        candidate: Config,
        actions: Vec<ReloadPeerAction>,
        datasets: PreparedDatasetGeneration,
        transaction: Option<GenerationTransaction>,
    ) -> ReloadGenerationOutcome {
        let reload = transaction.is_none();
        // ADR-0142: refused before any effect, naming CAP_NET_RAW or the
        // shared-address conflict. The reload route ran the same check before its
        // own effects; learned admission has stayed closed to the
        // candidate's static addresses since.
        if let Err(error) = self.unnumbered_preflight(&candidate) {
            return ReloadGenerationOutcome::RejectedNoEffect(error);
        }
        let prepared = match self.prepare_bfd_reload(&candidate) {
            Ok(prepared) => prepared,
            Err(error) => return ReloadGenerationOutcome::RejectedNoEffect(error),
        };
        // One roster publication for the whole generation (ADR-0136).
        let batch = self.peers.begin_batch();
        self.begin_import_retention_scope();
        let outcome =
            Box::pin(self.apply_reload_generation_inner(candidate, actions, datasets, transaction))
                .await;
        self.peers.end_batch(batch);
        match outcome {
            ReloadGenerationOutcome::Applied(receipt) => {
                match self.commit_bfd_reload(prepared).await {
                    Ok(()) => {
                        // Members a transaction resets run the old import policy
                        // until then. One that ends first must still be claimed.
                        let until_reset =
                            (!reload).then(|| self.retention.claim_on_retirement.clone());
                        let settled = self.end_import_retention_scope(true).await;
                        if let Some(until_reset) = until_reset {
                            self.retention.claim_on_retirement = until_reset;
                        }
                        match settled {
                            Ok(()) => ReloadGenerationOutcome::Applied(receipt),
                            // The generation committed; only the ordered retention
                            // end is unconfirmed, so runtime state is unknown.
                            Err(failure) => {
                                ReloadGenerationOutcome::CompensationAmbiguous(format!(
                                    "policy committed but retained-route purges were not admitted: {}",
                                    failure.message
                                ))
                            }
                        }
                    }
                    Err(error) => {
                        // BFD did not commit, so the generation is ambiguous.
                        // Drop only the tentative claims it collected; earlier
                        // committed unconfirmed claims stay owed.
                        self.fence_bfd_reload().await;
                        let _ = self.end_import_retention_scope(false).await;
                        ReloadGenerationOutcome::CompensationAmbiguous(error)
                    }
                }
            }
            ReloadGenerationOutcome::CompensationAmbiguous(error) => {
                self.conditional_reconcile_fenced = true;
                self.fence_bfd_reload().await;
                let _ = self.end_import_retention_scope(false).await;
                ReloadGenerationOutcome::CompensationAmbiguous(error)
            }
            outcome => {
                self.abort_bfd_reload();
                match self.end_import_retention_scope(false).await {
                    Ok(()) => outcome,
                    Err(failure) => ReloadGenerationOutcome::CompensationAmbiguous(format!(
                        "restored policy could not withdraw the discarded policy's retained routes: {}",
                        failure.message
                    )),
                }
            }
        }
    }

    /// Apply `candidate` as one owned generation. `actions` is the session
    /// plan the coordinator derived from the prior and candidate configs.
    #[expect(
        clippy::too_many_lines,
        reason = "every refusal before the first effect is in one place, in order"
    )]
    async fn apply_reload_generation_inner(
        &mut self,
        mut candidate: Config,
        actions: Vec<ReloadPeerAction>,
        mut datasets: PreparedDatasetGeneration,
        mut transaction: Option<GenerationTransaction>,
    ) -> ReloadGenerationOutcome {
        let kind = GenerationTransaction::kind(transaction.as_ref());
        let loaded_datasets = datasets.changed_names();
        let mut changed_datasets = loaded_datasets.clone();
        let resolve = |candidate: &Config, changed: &[String]| {
            let resolved = self.resolve_reload_generation(candidate, &actions, changed, kind)?;
            let conditional = (self.conditional_set(candidate))
                .map_err(|error| format!("conditional advertisements: {error}"))?;
            Ok((resolved, conditional))
        };
        let mut plan = resolve(&candidate, &changed_datasets);
        // Published contents reach every reader of a live handle at once.
        // When a session could read them beside another generation's policy,
        // bind them to the candidate's chains instead and publish nothing.
        if let Ok((resolved, conditional)) = &plan
            && self.dataset_change_needs_new_handles(resolved, conditional, &changed_datasets)
        {
            datasets.rebind(&mut candidate);
            changed_datasets.clear();
            plan = resolve(&candidate, &changed_datasets);
        }
        let (mut resolved, conditional) = match plan {
            Ok(plan) => plan,
            Err(error) => return ReloadGenerationOutcome::RejectedNoEffect(error),
        };
        let dependents = match self
            .prepare_dataset_dependents(&candidate, &changed_datasets, &mut resolved.policy_targets)
            .await
        {
            Ok(dependents) => {
                if !resolved.retirement_pins.is_empty() {
                    resolved
                        .policy_targets
                        .append(&mut resolved.retirement_pins);
                    resolved.policy_targets.sort_unstable_by(|a, b| {
                        (a.address, &a.interface, &a.vrf).cmp(&(b.address, &b.interface, &b.vrf))
                    });
                }
                dependents
            }
            Err(error) => return ReloadGenerationOutcome::RejectedNoEffect(error),
        };
        // A chain install, dataset publication or conditional gate can send
        // immediately. Reversing the order just exposes old policy under the
        // new encoder instead. Keep admission closed through compensation too.
        let external_change = self.conditional_install_uncertain
            || conditional != self.conditional_advertisements
            || !loaded_datasets.is_empty();
        let mut holds =
            self.hot_export_holds(resolved.hot.iter().map(|(next, _)| next), external_change);
        if external_change {
            // Gate changes resync the still-registered writer before its
            // replacement. Hold both incarnations through apply or unwind.
            let replaced_members = resolved.add.iter().filter(|next| {
                resolved
                    .retiring
                    .contains(&PeerKey::new(next.address, None, next.vrf.clone()))
            });
            let replaced = resolved.replace.iter().chain(replaced_members);
            holds.extend(replaced.map(|next| next.key().rib_endpoint()));
        }
        let held = !holds.is_empty();
        if held {
            if let Some(transaction) = &mut transaction {
                transaction.holds.clone_from(&holds);
            }
            // An undo must run whatever the queue holds.
            if kind != GenerationKind::Undo
                && let Err(failure) = self.require_rib_room(OperatorReadAdmission::Served).await
            {
                return ReloadGenerationOutcome::RejectedNoEffect(failure.message);
            }
            if let Err(error) = self.set_export_reload_holds(holds).await {
                return match error {
                    rustbgpd_api::peer_types::PeerLifecycleError::Precondition(message)
                    | rustbgpd_api::peer_types::PeerLifecycleError::Unavailable(message) => {
                        ReloadGenerationOutcome::RejectedNoEffect(message)
                    }
                    error => ReloadGenerationOutcome::CompensationAmbiguous(error.to_string()),
                };
            }
        }
        // The snapshot can fail before any runtime-config step. Give its
        // own compensation both sides of every coupled import install.
        let limit_edits = match kind {
            GenerationKind::Reload => resolved.hot.as_slice(),
            // A transaction rebuilds a neighbor to change its limits.
            GenerationKind::Transaction | GenerationKind::Undo => &[],
        };
        for (next, _) in limit_edits {
            // Capture before step 1: a joint policy install can trip the
            // limit and roll back before the hot-knob priors even exist.
            let peer = self.capture_limit_rollback(next);
            // Only the snapshot's resolved import can own these limits.
            // A raw dynamic group edit can differ solely in unused sets.
            if !resolved.retiring.contains(&peer)
                && let Some(target) = resolved.policy_target(&peer)
                && let Some(pair) =
                    self.peers[&peer].pair_limits(next, target.import_policy.as_ref())
            {
                self.paired_import_limits.insert(peer, pair);
            }
        }
        let outcome = Box::pin(self.apply_resolved_generation(
            candidate,
            resolved,
            datasets,
            changed_datasets,
            &loaded_datasets,
            conditional,
            dependents,
            transaction,
        ))
        .await;
        self.paired_import_limits.clear();
        // On ambiguity the owner fences: never reopen a possibly mixed pair.
        if held
            && !matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_))
            && let Err(error) = self.set_export_reload_holds(BTreeSet::new()).await
        {
            return ReloadGenerationOutcome::CompensationAmbiguous(format!(
                "could not release export holds after {outcome:?}: {error:?}"
            ));
        }
        outcome
    }

    pub(super) async fn set_export_reload_holds(
        &mut self,
        peers: BTreeSet<rustbgpd_rib::PeerEndpoint>,
    ) -> Result<(), rustbgpd_api::peer_types::PeerLifecycleError> {
        use rustbgpd_api::peer_types::PeerLifecycleError;
        for vrf in self.rib_tables() {
            let peers = peers.iter().filter(|peer| peer.vrf == vrf);
            let (reply, response) = tokio::sync::oneshot::channel();
            let update = rustbgpd_rib::RibUpdate::SetExportReloadHolds {
                peers: peers.cloned().collect(),
                reply,
            };
            self.send_rib_update_in(vrf.as_deref(), update, OperatorReadAdmission::Served)
                .await
                .map_err(|()| {
                    let message = "RIB unavailable for export reload hold".to_owned();
                    // The tables before this one already hold.
                    if vrf.is_none() {
                        PeerLifecycleError::Unavailable(message)
                    } else {
                        PeerLifecycleError::Internal(message)
                    }
                })?;
            self.await_with_readiness(response, OperatorReadAdmission::Served)
                .await
                .map_err(|_| {
                    PeerLifecycleError::Internal(
                        "RIB dropped the export reload hold acknowledgement".into(),
                    )
                })?;
        }
        Ok(())
    }

    /// Whether changed dataset contents must come in handles of their own.
    /// Published in place, they would meet another generation's policy on a
    /// session that reads them and either continues with a changed chain,
    /// gate or export setting, or retires: its chains are pinned to the prior
    /// contents, but its conditional advertisement is not.
    fn dataset_change_needs_new_handles(
        &self,
        resolved: &ResolvedGeneration,
        conditional: &rustbgpd_rib::ConditionalAdvertisementSet,
        changed: &[String],
    ) -> bool {
        fn gate<'a>(
            set: &'a rustbgpd_rib::ConditionalAdvertisementSet,
            peer: &rustbgpd_rib::PeerEndpoint,
        ) -> Vec<&'a rustbgpd_rib::ConditionalAdvertisement> {
            let names = set.attachments.get(peer).into_iter().flatten();
            names
                .filter_map(|name| set.definitions.iter().find(|gate| gate.name == *name))
                .collect()
        }
        if changed.is_empty() {
            return false;
        }
        let gate_reads = |set, peer: &rustbgpd_rib::PeerEndpoint| {
            gate(set, peer).into_iter().any(|gate| {
                let condition = gate.condition_policy.as_ref();
                (std::iter::once(&gate.advertise_policy).chain(condition))
                    .any(|policy| reads_changing_dataset(policy.compiled(), changed))
            })
        };
        // A change in dataset contents alone can widen the import policy.
        // Bind it to the limit install only for import readers, not exporters.
        if resolved.hot.iter().any(|(next, prior)| {
            super::lifecycle::import_limits(next) != super::lifecycle::import_limits(prior)
                && next
                    .import_policy
                    .as_ref()
                    .is_some_and(|chain| reads_changing_dataset(chain.compiled(), changed))
        }) {
            return true;
        }
        let settings = self.hot_export_holds(resolved.hot.iter().map(|(next, _)| next), true);
        let installed = &self.conditional_advertisements;
        self.peers.iter().any(|(peer, managed)| {
            let endpoint = peer.rib_endpoint();
            if resolved.retiring.contains(peer) {
                return gate_reads(installed, &endpoint);
            }
            let target = resolved.policy_target(peer);
            let chains = [&managed.import_policy, &managed.export_policy];
            let next = target.map(|target| [&target.import_policy, &target.export_policy]);
            let moves = next.is_some_and(|next| next != chains)
                || settings.contains(&endpoint)
                || self.conditional_install_uncertain
                || gate(installed, &endpoint) != gate(conditional, &endpoint);
            moves
                && ((chains
                    .into_iter()
                    .chain(next.into_iter().flatten())
                    .flatten())
                .any(|chain| reads_changing_dataset(chain.compiled(), changed))
                    || gate_reads(installed, &endpoint)
                    || gate_reads(conditional, &endpoint))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "the generation keeps its ordered phases and their failure classification in one auditable flow"
    )]
    async fn apply_resolved_generation(
        &mut self,
        candidate: Config,
        mut resolved: ResolvedGeneration,
        datasets: PreparedDatasetGeneration,
        changed_datasets: Vec<String>,
        loaded_datasets: &[String],
        conditional: rustbgpd_rib::ConditionalAdvertisementSet,
        dependents: Vec<DatasetDependent>,
        transaction: Option<GenerationTransaction>,
    ) -> ReloadGenerationOutcome {
        let kind = GenerationTransaction::kind(transaction.as_ref());
        let mut receipt = ReloadGenerationReceipt {
            policy_updated: resolved.policy_targets.len(),
            hot_updated: resolved.hot.len(),
            replaced: resolved.replace.len(),
            added: resolved.add.len(),
            removed: resolved.remove.len(),
            stops_pending: Vec::new(),
            left_running: Vec::new(),
            reset_sessions: Vec::new(),
            rebuilt: Vec::new(),
            prior: None,
            datasets: (changed_datasets.is_empty() && !loaded_datasets.is_empty())
                .then(|| candidate.policy.dataset_bindings.clone()),
        };
        info!(%receipt, "reload generation resolved; applying");
        let mut applied = AppliedEffects {
            undo: kind == GenerationKind::Undo,
            ..Default::default()
        };
        applied.hot_window.cohort_manages_export_holds = true;

        // The install holds these when their `condition_policy` reads a
        // dataset this generation swaps; the re-observation after the
        // dataset publish evaluates them immediately.
        let changed_definitions: Vec<_> = conditional
            .definitions
            .iter()
            .filter(|definition| {
                !self
                    .conditional_advertisements
                    .definitions
                    .contains(definition)
            })
            .map(|definition| Arc::clone(&definition.name))
            .collect();

        // Unless the hold already checked, preflight before changing any gate.
        if kind != GenerationKind::Undo
            && let Err(failure) = self
                .require_rib_room_for(&resolved.policy_targets, OperatorReadAdmission::Served)
                .await
        {
            return ReloadGenerationOutcome::RejectedNoEffect(format!(
                "policy snapshot: {}",
                failure.message
            ));
        }

        // A session that starts or resets from here on belongs to the trial,
        // or to its undo.
        match kind {
            GenerationKind::Reload => {}
            GenerationKind::Transaction => self.begin_limit_trial(),
            GenerationKind::Undo => self.begin_trial_undo_to(&candidate),
        }

        // 0. Attach both gates before changing any chain or registering
        //    any new session. The commit's reconcile prunes the prior gate.
        //    A changed definition reading a swapped dataset keeps its prior applied
        //    state until the re-observation, since the dataset handles still
        //    hold the prior contents. This is the first candidate step, so
        //    failure to dispatch leaves the prior generation in place.
        //    An unacknowledged install is ambiguous: the RIB may
        //    have committed it. The reply has no deadline of its own; the
        //    reload's settlement budget bounds it. An undo also waits for
        //    room, since nothing would retry it.
        let conditional_wait = match kind {
            GenerationKind::Undo => ConditionalReplyWait::UntilAdmitted,
            GenerationKind::Reload | GenerationKind::Transaction => ConditionalReplyWait::Owned,
        };
        match self
            .install_conditional_advertisements(conditional, &changed_datasets, conditional_wait)
            .await
        {
            Ok(prior) => applied.conditional_prior = prior,
            Err(error @ ConditionalRequestError::NotDispatched(_)) => {
                return ReloadGenerationOutcome::RejectedNoEffect(format!(
                    "conditional advertisements: {error}"
                ));
            }
            Err(error @ ConditionalRequestError::Unacknowledged(_)) => {
                return ReloadGenerationOutcome::CompensationAmbiguous(format!(
                    "conditional advertisements: {error}"
                ));
            }
        }

        // 1. Policy chains through the rollback-capable snapshot. No session
        //    identity is at stake yet, so a failure here costs nothing beyond
        //    restoring the conditional install above. An undo is not refused
        //    for a neighbor without Route Refresh; it resets that session.
        let installed = if kind == GenerationKind::Undo {
            self.restore_resolved_policy_snapshot(
                resolved.policy_targets,
                false,
                OperatorReadAdmission::Served,
            )
            .await
            .map(|restored| {
                receipt.reset_sessions = restored.reset_sessions;
                restored.priors
            })
        } else {
            self.apply_resolved_policy_snapshot_nested(
                resolved.policy_targets,
                true,
                OperatorReadAdmission::Served,
            )
            .await
        };
        match installed {
            Ok(priors) => applied.policy_priors = Some(priors),
            Err(failure) => {
                error!(
                    error = failure.code.as_str(),
                    reason = %failure.message,
                    "reload generation policy snapshot failed"
                );
                let message = format!("policy snapshot: {}", failure.message);
                if failure.kind == PolicySnapshotFailureKind::CompensationAmbiguous {
                    return ReloadGenerationOutcome::CompensationAmbiguous(message);
                }
                let Some(prior) = applied.conditional_prior.take() else {
                    return match failure.kind {
                        PolicySnapshotFailureKind::RejectedNoEffect => {
                            ReloadGenerationOutcome::RejectedNoEffect(message)
                        }
                        _ => ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration {
                            error: message,
                            stops_pending: Vec::new(),
                        }),
                    };
                };
                return match self.restore_conditional_advertisements(prior).await {
                    Ok(()) => ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration {
                        error: message,
                        stops_pending: Vec::new(),
                    }),
                    Err(error) => ReloadGenerationOutcome::CompensationAmbiguous(format!(
                        "{message}; restoring conditional advertisements failed: {error}"
                    )),
                };
            }
        }

        // The step 0 install returned no capture if the definitions stay the
        // same, but the new contents can still change what they decide. Take
        // one before any route change can read those contents.
        if applied.conditional_prior.is_none() {
            match self
                .capture_conditional_advertisements_reading(&changed_datasets)
                .await
            {
                Ok(prior) => applied.conditional_prior = prior,
                Err(error) => {
                    let ambiguous = matches!(error, ConditionalRequestError::Unacknowledged(_));
                    return self
                        .fail_reload_generation(
                            applied,
                            format!("conditional advertisement capture: {error}"),
                            ambiguous,
                        )
                        .await;
                }
            }
        }

        // The policy phase has finished, but its last discard may still be
        // queued. Publish without yielding, then invalidate even if the last
        // dependent has gone: the RIB can still hold a memberless table.
        applied.dataset_dependents = (!changed_datasets.is_empty()).then_some(dependents);
        applied.dataset_prior = Some(datasets.publish());
        if let Some(dependents) = &applied.dataset_dependents
            && let Err(error) = self
                .refresh_dataset_generation_dependents(
                    dependents,
                    applied
                        .dataset_prior
                        .as_ref()
                        .map(crate::config::DatasetRollback::swaps),
                    OperatorReadAdmission::Served,
                )
                .await
        {
            let ambiguous = matches!(error, DatasetRefreshFailure::Ambiguous(_));
            return self
                .fail_reload_generation(applied, error.to_string(), ambiguous)
                .await;
        }

        // 2. The candidate becomes the snapshot every later session
        //    construction reads (explain settings, registry, groups).
        applied.prior_config =
            Some(self.replace_current_config_with_datasets(candidate, &changed_datasets));
        if kind != GenerationKind::Reload
            && let Some(prior) = &applied.prior_config
        {
            self.claim_retained_dynamic_imports(
                prior,
                super::retained_dynamic::ImportEdit::Snapshot,
            );
        }
        self.dynamic_neighbor_limit = self.current_config.effective_dynamic_neighbor_limit();
        self.metrics
            .set_dynamic_neighbor_capacity(self.dynamic_peer_count, self.dynamic_neighbor_limit);

        // A swapped dataset read by a `condition_policy` is external input:
        // re-observe under the ordinary debounce. A definition step 0 added
        // or changed was held rather than evaluated against the prior
        // contents, so it is evaluated now, immediately (ADR-0137 Decision
        // 6). Any failure is ambiguous. An unacknowledged request may have
        // re-observed against the candidate dataset. Even a request that
        // never left the mailbox does not prove the trackers unchanged:
        // route churn evaluated while it waited reads the already-published
        // candidate dataset. The unwind restores the capture from before the
        // publication after the dataset rollback.
        if let Err(error) = self
            .reobserve_conditional_advertisement_datasets(&changed_datasets, changed_definitions)
            .await
        {
            return self
                .fail_reload_generation(
                    applied,
                    format!("conditional advertisement re-observation: {error}"),
                    true,
                )
                .await;
        }

        // 3. Hot updates in place: knobs only, policies already match. The
        //    policy snapshot's priors name the sessions that took a step of
        //    this generation before their limits.
        let mut after_policy_step: BTreeSet<_> = applied
            .policy_priors
            .iter()
            .flatten()
            .map(ResolvedPeerPolicy::key)
            .collect();
        let mut retention_off = Vec::new();
        for (mut next, mut prior) in resolved.hot {
            let peer = next.key();
            // An unwind evaluates the kept routes again, and a session that
            // dropped them has only Route Refresh to replace them. So
            // `retain_pre_policy` goes off after the last step that can fail.
            if !next.retain_pre_policy
                && (self.peers.get(&peer)).is_some_and(|m| m.transport_config.retain_pre_policy)
            {
                next.retain_pre_policy = true;
                retention_off.push(peer.clone());
            }
            if let Some(managed) = self.peers.get(&peer).filter(|m| m.is_dynamic) {
                // The policy step may have pinned a retiring member's datasets.
                // Neither the knob update nor its undo may undo that pin.
                for config in [&mut next, &mut prior] {
                    config.import_policy = managed.import_policy.as_ref().map(PolicyChain::share);
                    config.export_policy = managed.export_policy.as_ref().map(PolicyChain::share);
                }
            }
            if self.paired_import_limits.contains_key(&peer) {
                // Undo of unrelated knobs precedes the policy restore. Keep
                // the candidate limits until that restore takes both back.
                super::lifecycle::copy_import_limits(&mut prior, &next);
            }
            let latch = self.max_prefix_latches.get(&peer).cloned();
            let rebuild = (kind == GenerationKind::Undo).then(|| next.clone());
            match self
                .hot_update_peer_in_place_owned_inner(
                    next,
                    after_policy_step.contains(&peer),
                    &mut applied.hot_window,
                )
                .await
            {
                OwnedHotUpdatePeerOutcome::Success { stop_pending } => {
                    if stop_pending {
                        receipt.stops_pending.push(peer);
                    }
                    applied.hot_priors.push((prior, latch));
                    self.drain_operator_queries(OperatorReadAdmission::Served)
                        .await;
                }
                OwnedHotUpdatePeerOutcome::RejectedNoEffect(error) => {
                    // A session whose routes wait for room in the RIB can
                    // refuse the edit. An undo must not fail for that.
                    if let Some(rebuild) = rebuild {
                        warn!(%peer, %error, "in-place undo refused; rebuilding the neighbor");
                        receipt.hot_updated -= 1;
                        receipt.replaced += 1;
                        receipt.rebuilt.push(peer);
                        resolved.replace.push(rebuild);
                        continue;
                    }
                    return self
                        .fail_reload_generation(
                            applied,
                            format!("hot update {peer}: {error}"),
                            false,
                        )
                        .await;
                }
                OwnedHotUpdatePeerOutcome::KnownDivergence(error) => {
                    return self
                        .fail_reload_generation(
                            applied,
                            format!("hot update {peer}: {error}"),
                            true,
                        )
                        .await;
                }
            }
        }

        self.record_vrf_losses(&resolved.remove, &resolved.add)
            .await;
        // 4. Removals first, each captured with its admin and gshut state,
        //    so a later replacement or addition failure re-adds them. Every
        //    removed peer is detached, then their sessions stop together
        //    (`delete_detached_peers`): sessions that stopped draining
        //    commands cost one delete window per 64 of them, not one per
        //    peer. A detach failure still deletes and records the peers
        //    detached before it, so the unwind re-adds them.
        let mut detached = Vec::with_capacity(resolved.remove.len());
        let mut runtime_state = Vec::with_capacity(resolved.remove.len());
        let mut remove_failure = None;
        for peer in resolved.remove {
            let Some(state) = self
                .peers
                .get(&peer)
                .map(|managed| (managed.enabled, managed.advertise_graceful_shutdown))
            else {
                remove_failure = Some(format!("remove {peer}: peer vanished before removal"));
                break;
            };
            match self
                .detach_peer_for_delete(peer.clone(), false, None, true, None, None)
                .await
            {
                Ok(detach) => {
                    detached.push(detach);
                    runtime_state.push(state);
                }
                Err(error) => {
                    remove_failure = Some(format!("remove {peer}: {error}"));
                    break;
                }
            }
        }
        let removed = self.delete_detached_peers(detached).await;
        if kind != GenerationKind::Reload {
            for prior in &removed {
                self.note_trial_deletion(prior);
            }
        }
        applied
            .removed
            .extend(removed.into_iter().zip(runtime_state).map(
                |(config, (enabled, graceful_shutdown))| RemovedPeer {
                    config,
                    enabled,
                    graceful_shutdown,
                },
            ));
        if let Some(error) = remove_failure {
            return self.fail_reload_generation(applied, error, false).await;
        }

        // 5. Replacements: one delete/re-add per peer with final policies.
        //    The primitive restores its own already-reshaped members. It
        //    stays one peer at a time: the shared reshape engine (ADR-0081)
        //    stops at the first failure with every later member untouched,
        //    and a first-member failure reports no effect. Stopping every
        //    member's sessions together would tear down later members
        //    before an earlier re-add can fail.
        if kind == GenerationKind::Undo && self.undoing_trial().is_none() {
            // Without a trial, only the running neighbor has operator state.
            for config in &mut resolved.replace {
                if let Some(managed) = self.peers.get(&config.key()) {
                    config.restore_admin_enabled = Some(managed.enabled);
                    config.scope_id = config.scope_id.or(managed.transport_config.peer_scope_id);
                }
            }
        }
        if !resolved.replace.is_empty() {
            match self
                .apply_peer_reshape_snapshot_classified(
                    resolved.replace,
                    applied.prior_config.as_ref(),
                    false,
                    applied.undo,
                )
                .await
            {
                PeerReshapeSnapshotOutcome::Success(priors) => {
                    applied.reshape_priors = Some(priors);
                }
                PeerReshapeSnapshotOutcome::RejectedNoEffect(error)
                | PeerReshapeSnapshotOutcome::FullyCompensated(error) => {
                    return self
                        .fail_reload_generation(applied, format!("session replace: {error}"), false)
                        .await;
                }
                PeerReshapeSnapshotOutcome::CompensationAmbiguous(error) => {
                    return self
                        .fail_reload_generation(applied, format!("session replace: {error}"), true)
                        .await;
                }
            }
        }

        // 6. Additions. A displaced dynamic member's accepting group is
        // not recoverable from either static neighbor catalog.
        let mut displaced = BTreeMap::new();
        for config in resolved.add {
            let peer = config.key();
            if let Some(member) = self.peers.get(&peer) {
                displaced.insert(peer.clone(), member.peer_group.clone());
            }
            applied.ended_members.insert(peer.clone());
            let config = if kind == GenerationKind::Reload {
                config
            } else {
                self.with_trial_deletion(config)
            };
            if let Err(error) = self.add_peer(config).await {
                return self
                    .fail_reload_generation(applied, format!("add {peer}: {error}"), false)
                    .await;
            }
            applied.added.push(peer);
        }

        if let Some(transaction) = transaction {
            match self.await_config_publication(transaction).await {
                Ok(()) => self.sessions_before_commit = self.next_session_id,
                Err(PublicationFailure::NotPublished(error)) => {
                    return self.fail_reload_generation(applied, error, false).await;
                }
                Err(PublicationFailure::Unknown(error)) => {
                    return ReloadGenerationOutcome::CompensationAmbiguous(error);
                }
            }
        }

        // Nothing after this unwinds the generation, so the kept routes can go.
        // A failure here is ambiguous, as for any setting a session took.
        for peer in retention_off {
            let Some(managed) = self.peers.get(&peer) else {
                continue;
            };
            let mut config = Self::removed_peer_config(&peer, managed);
            config.retain_pre_policy = false;
            if let Err(error) = self
                .hot_update_peer_in_place(
                    config,
                    rustbgpd_transport::ImportPolicyInstall::Change,
                    true,
                    &mut applied.hot_window,
                    OperatorReadAdmission::Served,
                )
                .await
            {
                return ReloadGenerationOutcome::CompensationAmbiguous(format!(
                    "turn off retain_pre_policy for {peer}: {error}"
                ));
            }
            self.drain_operator_queries(OperatorReadAdmission::Served)
                .await;
        }

        // 7. Post-commit bookkeeping the targeted catalog paths also perform.
        // Only a committed static deletion ends an earlier dynamic member's
        // intent. Keep its place in the bounded eviction queue through undo.
        for removed in &applied.removed {
            match kind {
                GenerationKind::Reload => {
                    self.take_dead_lettered_pending(&removed.config.key());
                }
                GenerationKind::Transaction => {
                    self.end_dead_lettered_pending(&removed.config.key());
                }
                // This deletes what the transaction added. The member from
                // before then keeps its intent.
                GenerationKind::Undo => {}
            }
        }
        let prior_config = applied
            .prior_config
            .take()
            .expect("prior config retained for the whole generation");
        let mut changed_groups: Vec<(String, bool)> = self
            .current_config
            .peer_groups
            .iter()
            .filter(|(name, group)| prior_config.peer_groups.get(*name) != Some(group))
            .map(|(name, group)| {
                let purge = prior_config.peer_groups.get(name).is_some_and(|prior| {
                    crate::config::normalized_discard_path_attributes(
                        prior.discard_path_attributes.as_ref(),
                    ) != crate::config::normalized_discard_path_attributes(
                        group.discard_path_attributes.as_ref(),
                    )
                });
                (name.clone(), purge)
            })
            .collect();
        changed_groups.sort();
        // A transaction's coordinator resets its dynamic members once the
        // generation has settled, and reports those left on old settings.
        if kind != GenerationKind::Reload {
            changed_groups.clear();
        }
        let mut sessions = BTreeSet::new();
        for (name, purge) in &changed_groups {
            if *purge {
                match self.purge_dynamic_group_inheritors(name).await {
                    Ok(reset) => sessions.extend(reset),
                    Err(error) => {
                        return ReloadGenerationOutcome::CompensationAmbiguous(format!(
                            "purge dynamic inheritors of peer group {name:?}: {error}"
                        ));
                    }
                }
            }
            self.sync_dynamic_max_prefix_restart_for_group(name);
        }
        self.reconcile_stale_dynamic_max_prefix_restarts();
        if kind == GenerationKind::Reload {
            receipt.left_running = self.members_left_running(|name| {
                dynamic_group_changed(&prior_config, &self.current_config, name)
            });
        }
        for name in loaded_datasets {
            self.metrics.record_policy_dataset_loaded(name);
        }
        // Binding changes: an added dataset gets a loaded timestamp, a
        // removed one has its series reaped, as an `.rpol` sync does.
        for handle in self.current_config.policy.dataset_bindings.handles() {
            if prior_config
                .policy
                .dataset_bindings
                .get(handle.name())
                .is_none()
            {
                self.metrics.record_policy_dataset_loaded(handle.name());
            }
        }
        for handle in prior_config.policy.dataset_bindings.handles() {
            if self
                .current_config
                .policy
                .dataset_bindings
                .get(handle.name())
                .is_none()
            {
                self.metrics.reap_policy_dataset_series(handle.name());
            }
        }
        self.metrics.record_policy_generation_loaded();
        // Retirement pins protect old readers, not installs of new policy.
        // Replacements and additions take their final chains on session creation.
        after_policy_step.retain(|key| !resolved.retiring.contains(key));
        // Removed neighbors count for the policies they used. The session of a
        // deleted interface-only neighbor ends only after this commit.
        after_policy_step.extend(resolved.retiring.into_iter().filter(|key| {
            self.peers.get(key).is_none_or(|managed| {
                !managed.is_dynamic && self.current_config.neighbor_record(key).is_none()
            })
        }));
        for config in applied.reshape_priors.iter().flatten() {
            let key = config.key();
            sessions.insert(key.clone());
            after_policy_step.insert(key);
        }
        sessions.extend(applied.added.iter().cloned());
        after_policy_step.extend(applied.added);
        sessions.extend(
            applied
                .hot_priors
                .into_iter()
                .map(|(config, _)| PeerKey::new(config.address, config.interface, config.vrf)),
        );
        self.publish_reload_generation_events(
            &prior_config,
            &after_policy_step,
            &sessions,
            &displaced,
        );
        if kind != GenerationKind::Reload {
            receipt.prior = Some(Box::new(prior_config));
        }
        ReloadGenerationOutcome::Applied(receipt)
    }

    /// Every session runs the candidate: ask the coordinator to publish the
    /// config file, and wait for its answer. Exports go on meanwhile, and the
    /// events that a policy walk serves are served here too: a BFD Down stops
    /// BGP, and a session that ended is replaced. Commands wait, also a
    /// shutdown, which comes only after the transaction has settled. The holds
    /// return before an unwind, which changes sessions step by step again.
    async fn await_config_publication(
        &mut self,
        transaction: GenerationTransaction,
    ) -> Result<(), PublicationFailure> {
        let GenerationTransaction {
            undo,
            ready,
            published,
            holds,
        } = transaction;
        if !holds.is_empty()
            && let Err(error) = self.set_export_reload_holds(BTreeSet::new()).await
        {
            return Err(PublicationFailure::Unknown(format!(
                "could not release export holds before publishing the config file: {error}"
            )));
        }
        let refused = if ready.send(()).is_err() {
            "the transaction ended before its config file was published".to_owned()
        } else {
            let mut published = published;
            let deadline = tokio::time::Instant::now() + CONFIG_PUBLICATION_TIMEOUT;
            let owns_actor = self.begin_owned_walk();
            // In slices, not in one select with the next BFD change: a Down can
            // overwrite a queued level without a wake, and what this generation
            // does not handle must stay queued for its end.
            let answer = loop {
                let slice = tokio::time::Instant::now() + super::OWNED_EVENT_SLICE;
                let answer = self
                    .await_with_readiness(
                        tokio::time::timeout_at(slice.min(deadline), &mut published),
                        OperatorReadAdmission::Served,
                    )
                    .await;
                if answer.is_ok() || tokio::time::Instant::now() >= deadline {
                    break answer;
                }
                self.serve_owned_walk_events().await;
            };
            if owns_actor {
                self.end_owned_walk();
            }
            match answer {
                Ok(Ok(Ok(()))) => return Ok(()),
                Ok(Ok(Err(error))) => error,
                Ok(Err(_)) => {
                    return Err(PublicationFailure::Unknown(
                        "config_publication_unknown: the transaction ended while its config file \
                         was being published"
                            .into(),
                    ));
                }
                Err(_) => {
                    return Err(PublicationFailure::Unknown(format!(
                        "config_publication_timeout: the config file was not published within {}s",
                        CONFIG_PUBLICATION_TIMEOUT.as_secs()
                    )));
                }
            }
        };
        if !undo
            && !holds.is_empty()
            && let Err(error) = self.set_export_reload_holds(holds).await
        {
            return Err(PublicationFailure::Unknown(format!(
                "{refused}; could not hold exports to restore the prior generation: {error}"
            )));
        }
        Err(PublicationFailure::NotPublished(refused))
    }

    /// Resolve every action and policy target against `candidate` without
    /// touching a peer. Any inconsistency rejects the whole generation.
    #[expect(
        clippy::too_many_lines,
        reason = "action validation and per-peer chain resolution are one no-mutation preflight"
    )]
    fn resolve_reload_generation(
        &self,
        candidate: &Config,
        actions: &[ReloadPeerAction],
        changed_datasets: &[String],
        kind: GenerationKind,
    ) -> Result<ResolvedGeneration, String> {
        // The coordinator's post-pin `validate()` bounded every named chain,
        // and nothing after it edits one. Pins applied after that validation
        // (`honor_blackhole`, the RFC 8212 posture) can still change the
        // implicit tails of effective chains, so re-check those here.
        candidate
            .validate_effective_policy_chain_nodes()
            .map_err(|error| error.to_string())?;
        let mut kinds: BTreeMap<&PeerKey, ReloadPeerActionKind> = BTreeMap::new();
        for action in actions {
            if kinds.insert(&action.key, action.kind).is_some() {
                return Err(format!("peer {} has more than one action", action.key));
            }
        }
        let record = |peer: &PeerKey| candidate.neighbor_record(peer);
        let resolve = |peer: &PeerKey| -> Result<PeerManagerNeighborConfig, String> {
            let neighbor = record(peer)
                .ok_or_else(|| format!("peer {peer} has no neighbor record in the candidate"))?;
            let resolved = candidate
                .resolve_transaction_neighbor(&neighbor, kind == GenerationKind::Undo)
                .map_err(|error| error.to_string())?;
            Ok(Self::peer_manager_config_from_resolved(resolved, false))
        };

        let mut resolved = ResolvedGeneration {
            policy_targets: Vec::new(),
            retirement_pins: Vec::new(),
            hot: Vec::new(),
            replace: Vec::new(),
            remove: Vec::new(),
            add: Vec::new(),
            retiring: BTreeSet::new(),
        };
        for (peer, action) in &kinds {
            let managed = self.peers.get(peer);
            match action {
                ReloadPeerActionKind::Add => {
                    // A dynamic member gives way to a static neighbor.
                    if managed.is_some_and(|managed| !managed.is_dynamic) {
                        return Err(format!("peer {peer} to add is already managed"));
                    }
                    if kind != GenerationKind::Undo {
                        self.refuse_over_disabled_member(peer)?;
                    }
                    let next = resolve(peer)?;
                    if kind != GenerationKind::Reload {
                        Self::refuse_listener_change(peer, None, Some(&next))?;
                    }
                    resolved.add.push(next);
                }
                ReloadPeerActionKind::Remove
                | ReloadPeerActionKind::Replace
                | ReloadPeerActionKind::HotUpdate => {
                    let managed = managed.ok_or_else(|| format!("peer {peer} is not managed"))?;
                    if managed.is_dynamic {
                        return Err(format!(
                            "peer {peer} is a dynamic peer; reload actions cover static neighbors only"
                        ));
                    }
                    match action {
                        ReloadPeerActionKind::Remove => {
                            if kind != GenerationKind::Reload {
                                Self::refuse_listener_change(peer, Some(managed), None)?;
                            }
                            resolved.remove.push((*peer).clone());
                        }
                        ReloadPeerActionKind::Replace => {
                            let next = resolve(peer)?;
                            if kind != GenerationKind::Reload {
                                Self::refuse_listener_change(peer, Some(managed), Some(&next))?;
                            }
                            resolved.replace.push(next);
                        }
                        ReloadPeerActionKind::HotUpdate => {
                            let neighbor = record(peer).ok_or_else(|| {
                                format!("peer {peer} has no neighbor record in the candidate")
                            })?;
                            let next = candidate
                                .resolve_neighbor_for_hot_update(
                                    &neighbor,
                                    &managed.transport_config,
                                )
                                .map_err(|error| error.to_string())?;
                            let mut next = Self::peer_manager_config_from_resolved(next, false);
                            retain_installed_policy(
                                managed.import_policy.as_ref(),
                                &mut next.import_policy,
                            );
                            retain_installed_policy(
                                managed.export_policy.as_ref(),
                                &mut next.export_policy,
                            );
                            let mut prior = Self::removed_peer_config(peer, managed);
                            prior.import_policy.clone_from(&next.import_policy);
                            prior.export_policy.clone_from(&next.export_policy);
                            resolved.hot.push((next, prior));
                        }
                        ReloadPeerActionKind::Add => unreachable!("matched above"),
                    }
                }
            }
        }

        // Group-only hot edits must reach accepted dynamic members too. Their
        // captured accepting group determines inheritance, not today's matcher.
        // Session-shaping group edits retain the reconnect boundary. A
        // transaction resets its dynamic members instead.
        let mut hot_groups: Vec<_> = candidate
            .peer_groups
            .iter()
            .filter(|_| kind == GenerationKind::Reload)
            .filter_map(|(name, group)| {
                let prior = self.current_config.peer_groups.get(name)?;
                crate::config::peer_group_change_hot_applicable_in(
                    &self.current_config,
                    prior,
                    group,
                )
                .then_some(name.as_str())
            })
            .collect();
        hot_groups.sort_unstable();
        for &name in &hot_groups {
            let cohort = self
                .peer_group_hot_cohort(candidate, name, &[])
                .map_err(|error| error.to_string())?;
            // Not a member that an added neighbor is about to replace.
            resolved.hot.extend(
                cohort
                    .into_iter()
                    .filter(|(next, _)| !kinds.contains_key(&next.key())),
            );
        }

        // Skipping a policy install alone would leave the old session reading
        // the live handles. Give all retiring readers of each changing handle
        // one independent pin through the ordinary rollback-capable snapshot.
        let changing = |chain: &rustbgpd_policy::ir::CompiledChain| {
            reads_changing_dataset(chain, changed_datasets)
        };
        let mut pins = BTreeMap::new();
        let mut pin = |chain: &PolicyChain| {
            if !changing(chain.compiled()) {
                return chain.share();
            }
            let mut pinned = chain.clone();
            for member in &mut pinned.policies {
                if let Some(body) = &mut member.rpol
                    && changing(body)
                {
                    for slot in &mut Arc::make_mut(body).datasets {
                        if changing_dataset(slot, changed_datasets) {
                            let copy = pins
                                .entry(Arc::as_ptr(&slot.handle))
                                .or_insert_with(|| Arc::new(slot.handle.retirement_copy()));
                            slot.handle = Arc::clone(copy);
                        }
                    }
                }
            }
            pinned
        };

        // Final chains for every live peer that keeps its session, static and
        // dynamic. Replaced peers receive their chains on re-add.
        let mut live: Vec<&PeerKey> = self.peers.keys().collect();
        live.sort();
        let mut stores = crate::config::ChunkedSetStore::default();
        for peer in live {
            let retiring = matches!(
                kinds.get(peer),
                Some(
                    // An addition here ends the dynamic member at its address.
                    ReloadPeerActionKind::Replace
                        | ReloadPeerActionKind::Remove
                        | ReloadPeerActionKind::Add
                )
            );
            let managed = &self.peers[peer];
            let needs_pin =
                (retiring || managed.transport_config.interface_only || managed.is_dynamic)
                    && !changed_datasets.is_empty()
                    && [&managed.import_policy, &managed.export_policy]
                        .into_iter()
                        .flatten()
                        .any(|chain| changing(chain.compiled()));
            let mut retirement = || {
                needs_pin.then(|| ResolvedPeerPolicy {
                    address: peer.address,
                    interface: peer.interface.clone(),
                    vrf: peer.vrf.clone(),
                    import_policy: managed.import_policy.as_ref().map(&mut pin),
                    export_policy: managed.export_policy.as_ref().map(&mut pin),
                })
            };
            // Publication reaches established writers before the old session
            // stops. Keep its dataset readers on the retiring generation.
            if retiring {
                resolved.retiring.insert(peer.clone());
                resolved.retirement_pins.extend(retirement());
                continue;
            }
            let neighbor = match record(peer) {
                Some(neighbor) => neighbor.into_owned(),
                None if managed.is_dynamic => {
                    Self::policy_resolution_neighbor(candidate, peer.address, managed)
                }
                // ADR-0142: the candidate deletes or moves the interface-only
                // neighbor that owns this bound peer. The port reconcile ends
                // its session once the generation commits.
                None if self.unnumbered_owner_of(peer).is_some() => {
                    resolved.retiring.insert(peer.clone());
                    resolved.policy_targets.extend(retirement());
                    continue;
                }
                None => {
                    return Err(format!(
                        "static peer {peer} has no neighbor record in the candidate and no removal action"
                    ));
                }
            };
            let mut chains = match candidate.effective_policy_for_neighbor_in(
                &neighbor,
                managed.rfc8212_external,
                stores.next_store(),
            ) {
                Ok(chains) => chains,
                Err(error @ crate::config::ConfigError::PolicyChainTooLarge { .. }) => {
                    return Err(error.to_string());
                }
                Err(error) if managed.is_dynamic => {
                    warn!(
                        %peer,
                        %error,
                        "reload generation: dynamic peer chains unresolvable; session keeps its prior chains"
                    );
                    resolved.retiring.insert(peer.clone());
                    resolved.policy_targets.extend(retirement());
                    continue;
                }
                Err(error) => return Err(error.to_string()),
            };
            retain_installed_policy(managed.import_policy.as_ref(), &mut chains.import);
            retain_installed_policy(managed.export_policy.as_ref(), &mut chains.export);
            let settled = managed.policy_settled(chains.import.as_ref(), chains.export.as_ref());
            // Its gate can read a changing dataset even when its chains do not.
            let gated = !changed_datasets.is_empty() && managed.transport_config.interface_only;
            if settled && !needs_pin && !gated {
                continue;
            }
            // Keep chains, gate and RS control paired until rebind or
            // reconnect: `conditional_set_with_bindings` asks the same.
            let rebind = managed.transport_config.interface_only
                && peer
                    .interface
                    .as_deref()
                    .is_some_and(|name| self.binding_needs_replacement(name, candidate));
            let hot = managed
                .accepted_dynamic_range
                .as_ref()
                .is_some_and(|range| hot_groups.binary_search(&range.peer_group.as_str()).is_ok());
            // A transaction leaves a member alone while it changes the session
            // settings of the member's group, whichever side the member runs.
            // Otherwise an undo could not take its policy back.
            let moved = kind != GenerationKind::Reload
                && managed.dynamic_policy_deferred(&self.current_config, false);
            if rebind || moved || managed.dynamic_policy_deferred(candidate, hot) {
                resolved.retiring.insert(peer.clone());
                resolved.policy_targets.extend(retirement());
            } else if !settled {
                resolved.policy_targets.push(ResolvedPeerPolicy {
                    address: peer.address,
                    interface: peer.interface.clone(),
                    vrf: peer.vrf.clone(),
                    import_policy: chains.import,
                    export_policy: chains.export,
                });
            }
        }
        Ok(resolved)
    }

    /// Startup and SIGHUP own the listener's keys and hop limits and a
    /// session's MSS. A transaction cannot change what they hold for `peer`,
    /// which it adds as `next`, removes, or replaces with `next`.
    fn refuse_listener_change(
        peer: &PeerKey,
        managed: Option<&super::ManagedPeer>,
        next: Option<&PeerManagerNeighborConfig>,
    ) -> Result<(), String> {
        let next = next.map_or((None, None, None), |next| {
            (
                next.md5_password.as_ref(),
                next.ttl_security_hops,
                next.tcp_mss,
            )
        });
        let held = managed.map_or((None, None, None), |managed| {
            let running = &managed.transport_config;
            (
                running.md5_password.as_ref(),
                running.ttl_security_hops,
                running.tcp_mss,
            )
        });
        if held == next {
            return Ok(());
        }
        Err(format!(
            "peer {peer} changes md5_password, ttl_security, or tcp_mss; a config transaction \
             cannot change inbound listener enforcement. Use the config file and SIGHUP for \
             md5_password/ttl_security, or restart for tcp_mss"
        ))
    }

    /// Classify a failure: unwind every retained prior unless the failing
    /// primitive already left state unknown. An undo does not go back to the
    /// transaction that it removes. The earlier file is saved, so the owner
    /// fences and the restart finishes the undo.
    async fn fail_reload_generation(
        &mut self,
        applied: AppliedEffects,
        error: String,
        ambiguous: bool,
    ) -> ReloadGenerationOutcome {
        if !ambiguous && !applied.any() {
            return ReloadGenerationOutcome::RejectedNoEffect(error);
        }
        if applied.undo {
            return ReloadGenerationOutcome::CompensationAmbiguous(format!(
                "{error}; the earlier configuration is not completely back"
            ));
        }
        if ambiguous {
            return ReloadGenerationOutcome::CompensationAmbiguous(error);
        }
        // Boxed: the unwind awaits every restoring primitive, and this future
        // is otherwise inlined at each failure site of the generation.
        match Box::pin(self.unwind_reload_generation(applied)).await {
            Ok((reset, stops_pending)) => {
                let mut error = format!("{error}; prior generation restored");
                if !reset.is_empty() {
                    error.push_str("; ");
                    error.push_str(&super::reset_sessions_without_route_refresh(&reset));
                }
                ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration {
                    error,
                    stops_pending,
                })
            }
            Err(unwind) => ReloadGenerationOutcome::CompensationAmbiguous(format!(
                "{error}; restoring the prior generation failed: {unwind}"
            )),
        }
    }

    /// Undo a reload that added only `peer`.
    #[cfg(test)]
    pub(super) async fn unwind_added_neighbor(&mut self, peer: PeerKey) {
        let applied = AppliedEffects {
            added: vec![peer],
            ..Default::default()
        };
        Box::pin(self.unwind_reload_generation(applied))
            .await
            .unwrap();
    }

    fn unwind_read_admission(failures: &[String], reason: &'static str) -> OperatorReadAdmission {
        if failures.is_empty() {
            OperatorReadAdmission::Served
        } else {
            OperatorReadAdmission::Fenced { reason }
        }
    }

    /// Restore retained priors in reverse order. Keep both gates if any
    /// restoration failed: a session may still run a candidate chain.
    /// Returns the sessions that restoring an import policy reset, and the
    /// peers disabled again whose stop found no room.
    #[expect(
        clippy::too_many_lines,
        reason = "reload unwind restores each applied phase in reverse order and gates reads on prior errors"
    )]
    async fn unwind_reload_generation(
        &mut self,
        mut applied: AppliedEffects,
    ) -> Result<(Vec<PeerKey>, Vec<PeerKey>), String> {
        self.restore_bfd_reload_lookup();
        // Rebuilt peers resolve global transport settings from this snapshot.
        // Restore it before any re-add, including diagnostic retention knobs.
        if let Some(prior_config) = applied.prior_config {
            self.replace_current_config(prior_config);
            self.dynamic_neighbor_limit = self.current_config.effective_dynamic_neighbor_limit();
            self.metrics.set_dynamic_neighbor_capacity(
                self.dynamic_peer_count,
                self.dynamic_neighbor_limit,
            );
        }
        let ended = &applied.ended_members;
        if let Some(priors) = &mut applied.policy_priors {
            priors.retain(|prior| !ended.contains(&prior.key()));
        }
        if let Some(dependents) = &mut applied.dataset_dependents {
            dependents.retain(|dependent| !ended.contains(&dependent.peer));
        }
        let mut failures = Vec::new();
        for peer in applied.added.into_iter().rev() {
            if let Err(error) = self.delete_peer(peer.clone(), false).await {
                failures.push(format!("delete added {peer}: {error}"));
            }
        }
        for removed in applied.removed.into_iter().rev() {
            let peer = removed.config.key();
            if let Err(error) = self
                .add_peer_with_admin_state(removed.config, removed.enabled)
                .await
            {
                failures.push(format!("re-add removed {peer}: {error}"));
                continue;
            }
            if removed.graceful_shutdown
                && let Err(error) = self.set_graceful_shutdown(Some(peer.clone()), true).await
            {
                failures.push(format!("replay graceful shutdown on {peer}: {error}"));
            }
        }
        if let Some(priors) = applied.reshape_priors
            && let Err(error) = self
                .restore_peer_reshape_priors(
                    priors,
                    None,
                    Self::unwind_read_admission(
                        &failures,
                        "a failed earlier restoration can leave neighbor state inconsistent",
                    ),
                )
                .await
        {
            failures.push(error.to_string());
        }
        // A session that could not be put back runs the candidate's settings,
        // so the prior contents or policies beside them would be a mix. Leave
        // it and the sessions below on the candidate, holds and both gates
        // included: the owner fences and the daemon exits.
        if !failures.is_empty() {
            return Err(failures.join("; "));
        }
        // Restore the contents now that no session of the failed generation
        // runs: its chains read the live handles. Rebuilt sessions hold a copy
        // of the prior contents, so only then may the captured chains return.
        if let Some(prior) = applied.dataset_prior {
            prior.restore();
        }
        let mut stops_pending = Vec::new();
        for (prior, latch) in applied.hot_priors.into_iter().rev() {
            let peer = prior.key();
            let disabled = prior.restore_admin_enabled == Some(false);
            let step_reads = Self::unwind_read_admission(
                &failures,
                "a failed earlier restoration can leave neighbor state inconsistent",
            );
            match self
                .hot_update_peer_in_place(
                    prior,
                    rustbgpd_transport::ImportPolicyInstall::Restore,
                    false,
                    &mut applied.hot_window,
                    step_reads,
                )
                .await
            {
                Ok(stop_waits) => {
                    self.restore_max_prefix_latch(&peer, latch, disabled);
                    if stop_waits {
                        stops_pending.push(peer);
                    }
                    self.drain_operator_queries(step_reads).await;
                }
                Err(error) => failures.push(format!("restore hot update {peer}: {error}")),
            }
        }
        let mut reset = Vec::new();
        if let Some(priors) = applied.policy_priors {
            match self
                .restore_resolved_policy_snapshot(
                    priors,
                    false,
                    Self::unwind_read_admission(
                        &failures,
                        "a failed earlier restoration can leave session knobs and manager metadata inconsistent",
                    ),
                )
                .await
            {
                Ok(restored) => reset = restored.reset_sessions,
                Err(error) => {
                    failures.push(format!("restore policy chains: {}", error.message));
                }
            }
        }
        if let Some(dependents) = &applied.dataset_dependents
            && let Err(error) = self
            .refresh_dataset_generation_dependents(
                dependents,
                None,
                Self::unwind_read_admission(
                    &failures,
                    "a failed earlier restoration can leave session or policy metadata inconsistent",
                ),
            )
            .await
        {
            failures.push(format!("restore dataset dependents: {error}"));
        }
        // Re-added peers were gated throughout. Never drop the candidate
        // gate while a candidate chain may still be installed.
        if failures.is_empty()
            && let Some(prior) = applied.conditional_prior
            && let Err(error) = self.restore_conditional_advertisements(prior).await
        {
            failures.push(format!("restore conditional advertisements: {error}"));
        }
        if failures.is_empty() {
            Ok((reset, stops_pending))
        } else {
            if !reset.is_empty() {
                failures.push(super::reset_sessions_without_route_refresh(&reset));
            }
            Err(failures.join("; "))
        }
    }

    /// Publish the same catalog events the targeted mutation paths publish,
    /// one per changed definition, so event consumers see one reload
    /// generation as the mutations it contains.
    fn publish_reload_generation_events(
        &mut self,
        prior: &Config,
        installs: &BTreeSet<PeerKey>,
        sessions: &BTreeSet<PeerKey>,
        displaced: &BTreeMap<PeerKey, Option<String>>,
    ) {
        let next = &self.current_config;
        let policy = crate::config::diff_policy(&prior.policy, &next.policy);
        let groups = crate::config::diff_peer_groups(&prior.peer_groups, &next.peer_groups);
        let mut events = Vec::new();
        for name in policy
            .neighbor_sets_added
            .iter()
            .chain(&policy.neighbor_sets_changed)
        {
            if let Some(definition) = policy_admin::named_neighbor_set_from_config(next, name) {
                events.push(ConfigEvent::SetNeighborSet {
                    name: name.clone(),
                    definition,
                    ack: None,
                });
            }
        }
        for name in policy
            .definitions_added
            .iter()
            .chain(&policy.definitions_changed)
        {
            if let Some(definition) = policy_admin::named_policy_from_config(next, name) {
                events.push(ConfigEvent::SetPolicy {
                    name: name.clone(),
                    definition,
                    ack: None,
                });
            }
        }
        for name in groups.added.iter().chain(&groups.changed) {
            if let Some(definition) = policy_admin::named_peer_group_from_config(next, name) {
                events.push(ConfigEvent::SetPeerGroup {
                    name: name.clone(),
                    definition,
                    ack: None,
                });
            }
        }
        if policy.import_chain_changed {
            events.push(if next.policy.import_chain.is_empty() {
                ConfigEvent::ClearGlobalImportChain { ack: None }
            } else {
                ConfigEvent::SetGlobalImportChain {
                    policy_names: next.policy.import_chain.clone(),
                    ack: None,
                }
            });
        }
        if policy.export_chain_changed {
            events.push(if next.policy.export_chain.is_empty() {
                ConfigEvent::ClearGlobalExportChain { ack: None }
            } else {
                ConfigEvent::SetGlobalExportChain {
                    policy_names: next.policy.export_chain.clone(),
                    ack: None,
                }
            });
        }
        for name in &groups.removed {
            events.push(ConfigEvent::DeletePeerGroup {
                name: name.clone(),
                ack: None,
            });
        }
        for name in &policy.definitions_removed {
            events.push(ConfigEvent::DeletePolicy {
                name: name.clone(),
                ack: None,
            });
        }
        for name in &policy.neighbor_sets_removed {
            events.push(ConfigEvent::DeleteNeighborSet {
                name: name.clone(),
                ack: None,
            });
        }
        let counts = self.reload_event_counts(prior, &events, installs, sessions, displaced);
        for (event, count) in events.iter().zip(counts) {
            self.publish_policy_config_event(event, count);
        }
    }
}
