use std::collections::{BTreeSet, HashMap, HashSet};

use rustbgpd_api::peer_types::{
    FibTableSnapshot, PeerKey, PeerLifecycleError, PeerManagerNeighborConfig,
    PeerReconcileAuthority, PeerReconcileEffect, PeerReconcileOutcome, ReconcileFailure,
    ReconcileFailureKind, RuntimeConfigDiff, RuntimeConfigDiffError, RuntimeConfigTransactionPlan,
    RuntimeConfigTransactionPlanError, RuntimeConfigTransactionStatus,
};
use tracing::{info, warn};

use crate::config::Config;
use crate::policy_admin::fib_table_snapshot_to_config;

use super::PeerManager;

/// Load a `DiffRuntimeConfig` / `PlanConfigTransaction` candidate. This
/// reads the candidate's external policy sources, so the actor runs it on
/// the blocking pool (see `PeerManager::spawn_candidate_load`).
///
/// Only the config-transaction path captures the candidate's external
/// sources for identity verification (ADR-0130). The gNMI Set bridge plans
/// without capture, so its candidates classify as `Unverified` and keep the
/// #1370 presence fence.
///
/// `limits` confines the candidate's external sources (callers below
/// `operator_only`); `None` is for operator callers.
pub(super) fn load_runtime_candidate(
    candidate_toml: &str,
    capture_external_inputs: bool,
    limits: Option<&crate::config::CandidateSourceLimits>,
) -> Result<Config, crate::config::CandidateLoadError> {
    #[cfg(test)]
    load_latch::hold_if_marked(candidate_toml);
    Config::load_rpc_candidate(
        candidate_toml,
        "candidate runtime config",
        capture_external_inputs,
        limits,
    )
}

type RpolGraphs = HashMap<String, Option<std::sync::Arc<rustbgpd_policy::rpol::RpolFile>>>;

/// Several named policies can share one graph. Compare it once per configured
/// path, including paths without a policy in the registry.
fn rpol_graphs(policy: &crate::config::PolicyConfig) -> RpolGraphs {
    let mut graphs: HashMap<_, _> = policy
        .rpol_files
        .iter()
        .cloned()
        .map(|p| (p, None))
        .collect();
    for entry in policy.rpol.policies.values() {
        if let Some(graph) = graphs.get_mut(&entry.path) {
            graph.get_or_insert_with(|| std::sync::Arc::clone(&entry.file));
        }
    }
    graphs
}

/// Name files whose compiled graph changed, not files whose identical graph
/// moved to another configured path.
fn changed_rpol_files(mut prior: RpolGraphs, next: RpolGraphs) -> BTreeSet<String> {
    let same = |a: &Option<std::sync::Arc<rustbgpd_policy::rpol::RpolFile>>,
                b: &Option<std::sync::Arc<rustbgpd_policy::rpol::RpolFile>>| {
        match (a, b) {
            (Some(a), Some(b)) => a.content_eq(b),
            (None, None) => true,
            _ => false,
        }
    };
    let mut changed = BTreeSet::new();
    let mut added = Vec::new();
    for (path, new) in next {
        match prior.remove(&path) {
            Some(old) if same(&old, &new) => {}
            Some(_) => {
                changed.insert(path);
            }
            None => added.push((path, new)),
        }
    }
    // A configured file list is short; pair each new path with one old path.
    let mut removed: Vec<_> = prior.into_iter().collect();
    for (path, new) in added {
        if let Some(moved) = removed.iter().position(|(_, old)| same(old, &new)) {
            removed.swap_remove(moved);
        } else {
            changed.insert(path);
        }
    }
    changed.extend(removed.into_iter().map(|(path, _)| path));
    changed
}

impl PeerManager {
    /// Reconcile the peer set as one operation: one import-roster
    /// publication however many peers it adds, removes or replaces.
    pub(super) async fn reconcile_peers(
        &mut self,
        added: Vec<PeerManagerNeighborConfig>,
        removed: Vec<PeerKey>,
        changed: Vec<PeerManagerNeighborConfig>,
    ) -> PeerReconcileOutcome {
        let batch = self.peers.begin_batch();
        let result = Box::pin(self.reconcile_peers_unbatched(added, removed, changed)).await;
        self.peers.end_batch(batch);
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "peer reconciliation keeps remove, purge-aware replacement, runtime-state replay, add, and typed outcome accounting in one ordered pass"
    )]
    async fn reconcile_peers_unbatched(
        &mut self,
        added: Vec<PeerManagerNeighborConfig>,
        removed: Vec<PeerKey>,
        changed: Vec<PeerManagerNeighborConfig>,
    ) -> PeerReconcileOutcome {
        let mut effects = Vec::new();
        let mut failures = Vec::new();
        let mut authority = PeerReconcileAuthority::Known;
        let added_count = added.len();
        let removed_count = removed.len();
        let changed_count = changed.len();

        // Capture per-peer operator-runtime state that should survive a
        // delete-then-readd cycle. Runtime state is not encoded in the TOML
        // candidate, so SIGHUP reconcile must carry it across explicitly.
        // A changed config `admin_down` overrides the carried admin state.
        // Taking a peer down sends the configured reason on the teardown.
        let mut stop_reasons = HashMap::new();
        let preserved_runtime_state: HashMap<PeerKey, (bool, bool)> = changed
            .iter()
            .filter_map(|cfg| {
                let peer = cfg.key();
                self.peers.get(&peer).map(|managed| {
                    let enabled = self
                        .config_admin_enable(managed, cfg)
                        .unwrap_or(managed.enabled);
                    if let Some(reason) =
                        super::lifecycle::replacement_stop(managed.enabled, enabled, cfg)
                    {
                        stop_reasons.insert(peer.clone(), reason);
                    }
                    (peer, (enabled, managed.advertise_graceful_shutdown))
                })
            })
            .collect();

        self.record_vrf_losses(&removed, &added).await;
        // Detach removed peers, and changed peers for delete-then-re-add,
        // then stop their sessions together (`bounded_fan_out`): sessions
        // that stopped draining commands cost one delete window per 64 of
        // them, not one per peer. Each changed peer is re-added only after
        // its old sessions are gone.
        let mut detached = Vec::with_capacity(removed.len() + changed.len());
        for addr in &removed {
            match self
                .detach_peer_for_delete(addr.clone(), false, None, true, None, None)
                .await
            {
                Ok(peer) => {
                    detached.push(peer);
                    self.take_dead_lettered_pending(addr);
                }
                Err(e) => {
                    warn!(peer = %addr, error = %e, "reconcile: failed to remove peer");
                    failures.push(ReconcileFailure {
                        kind: ReconcileFailureKind::Remove,
                        peer: addr.clone(),
                        error: e.to_string(),
                    });
                    continue;
                }
            }
            effects.push(PeerReconcileEffect::Removed(addr.clone()));
        }
        // A changed peer whose discard list changes is purge-reset first;
        // every such purge is sent at once.
        let mut prepared = Vec::with_capacity(changed.len());
        let mut remove_failures = Vec::new();
        for cfg in &changed {
            let addr = cfg.key();
            match self
                .prepare_delete(addr.clone(), false, cfg.tcp_ao.as_ref(), Some(cfg))
                .await
            {
                Ok(delete) => prepared.push((cfg, delete)),
                Err(e) => remove_failures.push((addr, e)),
            }
        }
        let purging: Vec<PeerKey> = prepared
            .iter()
            .filter(|(_, delete)| delete.purge_reset)
            .map(|(_, delete)| delete.peer().clone())
            .collect();
        let purge = self.purge_reset_for_delete(&purging).await;
        let mut purged: HashMap<PeerKey, Result<(), PeerLifecycleError>> =
            purging.iter().cloned().zip(purge.results).collect();
        let mut replaced = Vec::with_capacity(changed.len());
        for (cfg, delete) in prepared {
            let addr = delete.peer().clone();
            if let Some(Err(e)) = purged.remove(&addr) {
                remove_failures.push((addr, e));
                continue;
            }
            match self.detach_prepared(delete, false, stop_reasons.remove(&addr)) {
                Ok(peer) => {
                    detached.push(peer);
                    replaced.push(cfg);
                }
                Err(e) => remove_failures.push((addr, e)),
            }
        }
        // Every purged peer is detached now, so retiring the failed peers'
        // candidates cannot mistake a purged peer's BackToIdle for a live
        // session failure.
        self.retire_purged_candidates(purge.retiring).await;
        for (addr, e) in remove_failures {
            warn!(peer = %addr, error = %e, "reconcile: failed to remove changed peer");
            failures.push(ReconcileFailure {
                kind: ReconcileFailureKind::ChangeRemove,
                peer: addr,
                error: e.to_string(),
            });
        }
        self.delete_detached_peers(detached).await;
        // Changed peers: re-add
        for cfg in replaced {
            let addr = cfg.key();
            let (was_enabled, drained) = preserved_runtime_state
                .get(&addr)
                .copied()
                .unwrap_or((true, false));
            // The new session can export before the replay below.
            let mut replacement = cfg.clone();
            replacement.restore_graceful_shutdown = drained;
            if let Err(e) = self
                .add_peer_with_admin_state(replacement, was_enabled)
                .await
            {
                warn!(peer = %addr, error = %e, "reconcile: failed to re-add changed peer");
                failures.push(ReconcileFailure {
                    kind: ReconcileFailureKind::ChangeAdd,
                    peer: addr.clone(),
                    error: e.to_string(),
                });
                effects.push(PeerReconcileEffect::RemovedForFailedReplacement(
                    addr.clone(),
                ));
                self.take_dead_lettered_pending(&addr);
                self.set_bfd_peer_disabled(&addr, true);
                self.reap_deleted_peer_metric_series_for_key(&addr);
            } else {
                // As in a runtime reconfigure: the replacement does not
                // inherit the old incident's restart countdown.
                self.invalidate_max_prefix_restart(&addr);
                #[cfg(test)]
                if self
                    .replacement_probe
                    .as_ref()
                    .is_some_and(|(remote, _)| remote.ip() == addr.address)
                {
                    let (_, resume) = self.replacement_probe.take().unwrap();
                    resume.await.expect("wire observation finished");
                }
                effects.push(PeerReconcileEffect::Replaced(addr));
            }
        }
        // Replay preserved RFC 8326 toggles onto the freshly added peers. This
        // goes through the same path as the operator's `rbgp gshut` so
        // the live session bool, ManagedPeer desired state, and RIB refresh all
        // advance in lockstep. Disabled state was already applied during
        // add_peer_with_admin_state above, so a disabled changed peer never
        // transiently starts before being disabled again.
        for (addr, (_was_enabled, gshut_enabled)) in preserved_runtime_state {
            // A failed replacement already recorded the removal. There is
            // no session to restore, and the removal is still authoritative.
            if !gshut_enabled || !self.peers.contains_key(&addr) {
                continue;
            }
            let label = addr.to_string();
            if let Err(e) = self.set_graceful_shutdown(Some(addr), true).await {
                warn!(
                    peer = %label,
                    error = %e,
                    "reconcile: failed to replay graceful-shutdown toggle on changed peer"
                );
                authority = PeerReconcileAuthority::Diverged;
            }
        }
        // Add new peers
        for cfg in added {
            let addr = cfg.key();
            if let Err(e) = self.add_peer(cfg).await {
                warn!(peer = %addr, error = %e, "reconcile: failed to add new peer");
                failures.push(ReconcileFailure {
                    kind: ReconcileFailureKind::Add,
                    peer: addr,
                    error: e.to_string(),
                });
            } else {
                effects.push(PeerReconcileEffect::Added(addr));
            }
        }
        info!(
            added = added_count,
            removed = removed_count,
            changed = changed_count,
            failures = failures.len(),
            "peer reconciliation complete"
        );
        PeerReconcileOutcome {
            effects,
            failures,
            authority,
        }
    }

    #[cfg(test)]
    pub(super) fn diff_runtime_config(
        &self,
        candidate_toml: &str,
    ) -> Result<RuntimeConfigDiff, RuntimeConfigDiffError> {
        let candidate =
            load_runtime_candidate(candidate_toml, false, Some(&self.candidate_source_limits()))?;
        self.prepare_runtime_diff(candidate)()
    }

    /// A config diff with the reload's TCP-AO live-rotation eligibility. An
    /// interface-only neighbor without a peer has no session to reset.
    pub(super) fn live_rotation_diff(&self, candidate: &Config) -> crate::config::ConfigDiff {
        let mut diff = crate::config::diff_config_running(
            &self.current_config,
            candidate,
            self.evpn_actors,
            crate::reload::tcp_ao_live_rotation_candidate,
        );
        (diff.interface_only_rebinds).retain(|label| self.interface_only_is_bound(label));
        diff
    }

    /// Pin the running datasets in the same turn as the config diff. The
    /// blocking pool walks the records, renders the reply and frees both sides.
    pub(super) fn prepare_runtime_diff(
        &self,
        candidate: Config,
    ) -> impl FnOnce() -> Result<RuntimeConfigDiff, RuntimeConfigDiffError> + use<> {
        use crate::config::{
            DatasetChange, PolicyFileDiff, SighupReloadFamilies, classify_sighup_reload,
        };

        let mut diff = self.live_rotation_diff(&candidate);
        diff.normalize_running_cluster_id(self.cluster_id);
        diff.normalize_running_fib(self.fib_reconciler_running);
        let current = &self.current_config.policy;
        let live = current.dataset_bindings.pin_all();
        let mut files = PolicyFileDiff::default();
        for (name, old) in &live {
            if !candidate.policy.datasets.contains_key(name.as_ref()) {
                files.datasets.push(DatasetChange {
                    name: name.to_string(),
                    path: current.datasets[name.as_ref()].path.clone(),
                    added: 0,
                    removed: old.data.records(),
                });
            }
        }
        let prior = diff.policy.rpol_changed.then(|| rpol_graphs(current));
        move || {
            let policy = &candidate.policy;
            if let Some(prior) = prior {
                files.rpol_files = changed_rpol_files(prior, rpol_graphs(policy));
            }
            for handle in policy.dataset_bindings.handles() {
                let name = handle.name();
                let next = handle.pin();
                let old = live.get(name);
                if old.is_some_and(|old| old.data == next.data) {
                    continue;
                }
                let common = old.map_or(0, |old| old.data.common_records(&next.data));
                files.datasets.push(DatasetChange {
                    name: name.to_string(),
                    path: policy.datasets[name.as_ref()].path.clone(),
                    added: next.data.records() - common,
                    removed: old.map_or(0, |old| old.data.records()) - common,
                });
            }
            // Capture the whole config, not just its policy field.
            drop(candidate);
            files.datasets.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            let changed = !files.datasets.is_empty();
            diff.policy.files = Some(files);
            if changed && diff.reload_validation_error.is_none() {
                // A dataset change can only take the generation or rejected route.
                diff.sighup_route = classify_sighup_reload(SighupReloadFamilies::from_diff(&diff))
                    .naming_bfd_profiles(&diff.bfd_profiles)
                    .naming_fib_policies(&diff.fib_policy_order);
            }
            runtime_config_diff_from_config_diff(&diff, None)
                .map_err(RuntimeConfigDiffError::Internal)
        }
    }

    #[cfg(test)]
    pub(super) async fn plan_config_transaction(
        &mut self,
        candidate_toml: &str,
        expected_runtime_snapshot_token: Option<&str>,
        verify_external_inputs: bool,
    ) -> Result<RuntimeConfigTransactionPlan, RuntimeConfigTransactionPlanError> {
        let mut candidate = load_runtime_candidate(
            candidate_toml,
            verify_external_inputs,
            Some(&self.candidate_source_limits()),
        );
        self.plan_loaded_config_transaction(&mut candidate, expected_runtime_snapshot_token)
            .await
    }

    /// Plan a candidate loaded off the actor by [`load_runtime_candidate`].
    /// A stale snapshot token is reported ahead of a candidate load error.
    /// The candidate is borrowed so the caller can drop it off the actor.
    pub(super) async fn plan_loaded_config_transaction(
        &mut self,
        candidate: &mut Result<Config, crate::config::CandidateLoadError>,
        expected_runtime_snapshot_token: Option<&str>,
    ) -> Result<RuntimeConfigTransactionPlan, RuntimeConfigTransactionPlanError> {
        let (live_snapshot, live_snapshot_identity, runtime_snapshot_token) = self
            .config_transaction_plan_context(expected_runtime_snapshot_token)
            .await?;
        let candidate = candidate.as_mut().map_err(|error| error.clone())?;
        let writes_file = candidate.policy.external_sources_digest.0.is_some();
        let external_inputs = self.verified_external_inputs(candidate);
        let materialization = crate::config::materialize_rfc8212_transaction_candidate(
            &self.current_config,
            candidate,
            external_inputs,
            self.cluster_id,
            self.fib_reconciler_running,
        );
        self.finish_config_transaction_plan(
            candidate,
            materialization,
            external_inputs,
            live_snapshot,
            live_snapshot_identity,
            runtime_snapshot_token,
            false,
            writes_file,
        )
    }

    pub(super) async fn plan_preloaded_config_transaction(
        &mut self,
        candidate: &mut Config,
        expected_runtime_snapshot_token: Option<&str>,
        restore: bool,
    ) -> Result<RuntimeConfigTransactionPlan, RuntimeConfigTransactionPlanError> {
        let (live_snapshot, live_snapshot_identity, runtime_snapshot_token) = self
            .config_transaction_plan_context(expected_runtime_snapshot_token)
            .await?;
        let writes_file = candidate.policy.external_sources_digest.0.is_some();
        let external_inputs = self.verified_external_inputs(candidate);
        // A retained snapshot is trusted rollback authority. Preserve every
        // non-tuple field, but carry forward an unchanged live tuple.
        let live_posture = self.current_config.rfc8212_posture();
        let candidate_posture = candidate.rfc8212_posture();
        if live_posture.config_epoch_effective == candidate_posture.config_epoch_effective
            && live_posture.policy_effective == candidate_posture.policy_effective
        {
            candidate.config_epoch = live_posture.config_epoch_raw;
            candidate.global.ebgp_requires_policy = live_posture.policy_raw;
        }
        let materialization = crate::config::materialize_rfc8212_transaction_candidate(
            &self.current_config,
            candidate,
            external_inputs,
            self.cluster_id,
            self.fib_reconciler_running,
        );
        self.finish_config_transaction_plan(
            candidate,
            materialization,
            external_inputs,
            live_snapshot,
            live_snapshot_identity,
            runtime_snapshot_token,
            restore,
            writes_file,
        )
    }

    /// What a candidate equal to the running config does to the config file:
    /// it drops each edit there that does not run, for example one that waits
    /// for a restart. An undo always puts the file back.
    fn file_only_sections(&self, restore: bool) -> Vec<String> {
        let section = crate::config::TRANSACTION_CONFIG_FILE_SECTION;
        if restore {
            return vec![format!("{section}restore")];
        }
        let Some(accepted_rx) = &self.accepted_rx else {
            return Vec::new();
        };
        let accepted = accepted_rx.borrow().clone();
        let verified = crate::config::ExternalInputsIdentity::VerifiedUnchanged;
        let (edits, _) =
            self.normalized_transaction_diffs(accepted.config_ref(), verified, None, false);
        let edits = crate::config::classify_config_transaction_v1(&edits).into_sections();
        // `[global]` beside `[global].worker_threads` would read as if the
        // whole section went.
        (edits.iter())
            .filter(|edit| !edits.iter().any(|e| e.starts_with(&format!("{edit}."))))
            .map(|edit| format!("{section}drop {edit}"))
            .collect()
    }

    /// Compare the candidate's captured external-source digest against the
    /// accepted snapshot's manifest (ADR-0130). On a byte-identical match the
    /// candidate's freshly loaded external state is verification evidence
    /// only: the running compiled `.rpol` storage and live dataset handles
    /// are re-attached in its place, so an adopted candidate cannot detach
    /// live policy state (the ADR-0121 §8 concern). Any missing digest,
    /// missing authority, or mismatch stays `Unverified` — the presence
    /// fence.
    fn verified_external_inputs(
        &self,
        candidate: &mut Config,
    ) -> crate::config::ExternalInputsIdentity {
        let Some(candidate_digest) = candidate.policy.external_sources_digest.0.take() else {
            return crate::config::ExternalInputsIdentity::Unverified;
        };
        let Some(accepted_rx) = &self.accepted_rx else {
            return crate::config::ExternalInputsIdentity::Unverified;
        };
        let accepted = accepted_rx.borrow().clone();
        if accepted.source_manifest().external_sources_sha256() != candidate_digest {
            return crate::config::ExternalInputsIdentity::Unverified;
        }
        // Re-attach the running external state. A candidate whose declared
        // roster diverges from the running config is rejected by the
        // rpol/dataset diff clauses before any executor adopts it, so a
        // rebind on such a candidate is discarded with the plan.
        candidate
            .policy
            .rpol
            .reuse_unchanged_files_from(&self.current_config.policy.rpol);
        candidate.policy.dataset_bindings = self.current_config.policy.dataset_bindings.clone();
        crate::config::ExternalInputsIdentity::VerifiedUnchanged
    }

    async fn config_transaction_plan_context(
        &mut self,
        expected_runtime_snapshot_token: Option<&str>,
    ) -> Result<
        (rustbgpd_rib::UpdateGroupSnapshot, [u8; 8], String),
        RuntimeConfigTransactionPlanError,
    > {
        // Query once and retain the exact snapshot used for both optimistic
        // concurrency and impact planning. This lets stale callers fail before
        // candidate parsing and the per-peer planning pass without introducing
        // a second RIB query or a check/use race.
        let live_snapshot = self
            .query_update_group_snapshot()
            .await
            .map_err(RuntimeConfigTransactionPlanError::Unavailable)?;
        let live_snapshot_identity = self.snapshot_key.digest_context(&live_snapshot);
        let running = crate::config::persisted_config_document_bounded(&mut self.current_config)
            .map_err(|error| RuntimeConfigTransactionPlanError::Internal(error.to_string()))?;
        // An apply also decides about the edits that are only in the config
        // file, so the token covers them. The documents are normalized: a
        // comment or another spelling is no edit. Without one, the token is
        // that of the running config, like the post-commit token.
        let file = (self.accepted_rx.as_ref())
            .map(|accepted| accepted.borrow().clone())
            .filter(|accepted| accepted.normalized_toml() != running)
            .map(|accepted| {
                self.snapshot_key
                    .digest_context(&(live_snapshot_identity, accepted.normalized_toml()))
            });
        let runtime_snapshot_token = self
            .snapshot_key
            .token_with_normalized_document(&running, &file.unwrap_or(live_snapshot_identity))
            .map_err(RuntimeConfigTransactionPlanError::Internal)?;
        if let Some(expected) = expected_runtime_snapshot_token.filter(|token| !token.is_empty())
            && expected != runtime_snapshot_token
        {
            return Err(RuntimeConfigTransactionPlanError::StaleSnapshot {
                expected: expected.to_string(),
                current: runtime_snapshot_token,
            });
        }
        Ok((
            live_snapshot,
            live_snapshot_identity,
            runtime_snapshot_token,
        ))
    }

    /// The v1 section classification, plus the ADR-0142 preflight: the first
    /// interface-only neighbor needs `CAP_NET_RAW`, and neighbors that would
    /// share a link-local address must be able to. A refusal is an
    /// unsupported section, so the plan is rejected before any effect.
    /// RFC 4456: a transaction that itself enables a derived RR mode is
    /// rejected, as the same edit would be over gRPC. An unchanged pending
    /// SIGHUP candidate (the snapshot already derives the mode) is allowed.
    fn apply_rr_enable_preflight(
        &self,
        candidate: &Config,
        classification: &mut crate::config::ConfigTransactionSectionClassification,
    ) {
        if let Some(message) = self.refuse_derived_rr_enable(candidate) {
            classification.unsupported_sections.push(message);
        }
    }

    /// The committed and RFC 8212-materialized transaction diffs, with the
    /// derived-cluster-id entry normalized against the running RR mode and
    /// `[[fib_tables]]` against the running FIB reconciler.
    fn normalized_transaction_diffs(
        &self,
        candidate: &Config,
        external_inputs: crate::config::ExternalInputsIdentity,
        materialization: Option<crate::config::ConfigDiff>,
        restore: bool,
    ) -> (crate::config::ConfigDiff, Option<crate::config::ConfigDiff>) {
        let mut committed = self.live_rotation_diff(candidate);
        committed.policy.external_inputs_identity = external_inputs;
        committed.normalize_running_cluster_id(self.cluster_id);
        if restore {
            committed.clear_derived_cluster_id_entry();
        }
        let mut materialization = materialization;
        if let Some(materialization) = &mut materialization {
            materialization.normalize_running_cluster_id(self.cluster_id);
            if restore {
                materialization.clear_derived_cluster_id_entry();
            }
        }
        for diff in std::iter::once(&mut committed).chain(&mut materialization) {
            diff.normalize_running_fib(self.fib_reconciler_running);
            diff.expect_transaction_resets();
        }
        (committed, materialization)
    }

    /// An interface neighbor may learn an address between plan and stage.
    /// Recover just the additions, without diffing or cloning whole records.
    pub(super) fn new_neighbor_addresses_still_free(&self, candidate: &Config) -> bool {
        use crate::config::neighbor_key;
        let current = &self.current_config;
        let keys: HashSet<_> = current.neighbors.iter().map(neighbor_key).collect();
        let added = candidate
            .neighbors
            .iter()
            .filter(|peer| !keys.contains(&neighbor_key(peer)))
            .map(neighbor_key);
        let groups = candidate
            .peer_groups
            .keys()
            .filter(|name| !current.peer_groups.contains_key(*name));
        self.new_neighbor_addresses_free(added, groups)
    }

    /// A member can outlive its accepting range. Conversely an address inside
    /// a range can gain a member between planning and staging. Exclude both,
    /// including idle members with retained routes, before taking ownership.
    /// A neighbor in a VRF meets neither ranges nor the global neighbors.
    fn new_neighbor_addresses_free<'a>(
        &self,
        added: impl Iterator<Item = crate::config::NeighborKey<'a>>,
        groups: impl Iterator<Item = &'a String>,
    ) -> bool {
        let mut addresses = HashSet::with_capacity(added.size_hint().0);
        for (ip, _, vrf) in added {
            let Ok(address) = ip.parse() else {
                return false;
            };
            if !addresses.insert((vrf, address))
                || (vrf.is_none() && self.match_dynamic_range(address).is_some())
            {
                return false;
            }
        }
        // A configured peer can have no task yet (for example, a missing
        // interface). Its address is still owned, irrespective of scope.
        if self.current_config.neighbors.iter().any(|peer| {
            peer.address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| addresses.contains(&(peer.vrf_name(), ip)))
        }) {
            return false;
        }
        let groups: HashSet<_> = groups.collect();
        !self.peers.iter().any(|(key, peer)| {
            addresses.contains(&(key.vrf.as_deref(), key.address))
                || (peer.is_dynamic
                    && peer
                        .accepted_dynamic_range
                        .as_ref()
                        .is_none_or(|range| groups.contains(&range.peer_group)))
        }) && !self.retained_dynamic.iter().any(|(key, peer)| {
            addresses.contains(&(key.vrf.as_deref(), key.address))
                || groups.contains(&peer.accepted.peer_group)
        })
    }

    /// Every guard on a forward edit. The abort of a transaction, whose new
    /// neighbors replace any member and which enables no RR mode, has neither.
    fn classify_forward_transaction(
        &self,
        diff: &crate::config::ConfigDiff,
        candidate: &Config,
    ) -> crate::config::ConfigTransactionSectionClassification {
        let mut classification = self.classify_config_transaction(diff, candidate);
        self.apply_rr_enable_preflight(candidate, &mut classification);
        let added = diff.neighbors.added.iter().filter_map(|neighbor| {
            let address = neighbor.address.parse().ok()?;
            Some(PeerKey::new(
                address,
                neighbor.interface.clone(),
                neighbor.vrf.as_deref().map(Into::into),
            ))
        });
        (classification.unsupported_sections)
            .extend(added.filter_map(|peer| self.refuse_over_disabled_member(&peer).err()));
        classification
    }

    fn classify_config_transaction(
        &self,
        diff: &crate::config::ConfigDiff,
        candidate: &Config,
    ) -> crate::config::ConfigTransactionSectionClassification {
        let mut classification = crate::config::classify_config_transaction_v1(diff);
        if let Some(error) = &diff.reload_validation_error {
            classification.supported_sections.clear();
            (classification.unsupported_sections).push(format!("reload.validate: {error}"));
        }
        classification
            .unsupported_sections
            .extend(self.unnumbered_preflight(candidate).err());
        classification
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "one plan assembly keeps the committed and materialized diffs together with the restore classification"
    )]
    fn finish_config_transaction_plan(
        &mut self,
        candidate: &mut Config,
        materialization: Option<crate::config::ConfigDiff>,
        external_inputs: crate::config::ExternalInputsIdentity,
        live_snapshot: rustbgpd_rib::UpdateGroupSnapshot,
        live_snapshot_identity: [u8; 8],
        runtime_snapshot_token: String,
        restore: bool,
        // The candidate is what goes to the file. A gNMI `Set`, which does not
        // capture external sources, writes another document.
        writes_file: bool,
    ) -> Result<RuntimeConfigTransactionPlan, RuntimeConfigTransactionPlanError> {
        let (committed_diff, materialization) =
            self.normalized_transaction_diffs(candidate, external_inputs, materialization, restore);
        let operational_diff = materialization.as_ref().unwrap_or(&committed_diff);
        // Transaction executors rebuild raw member edits and static reshape
        // impacts. Preserve their fresh-interface preflight while comparison
        // inventories retain accepted peers whose interface is absent.
        // A target is a `NeighborKey`: neighbors that share a
        // link-local address are separate members.
        let fresh_targets: HashSet<crate::config::NeighborKey<'_>> = operational_diff
            .neighbors
            .added
            .iter()
            .map(crate::config::NeighborAddSummary::key)
            .chain(
                operational_diff
                    .transaction_resets()
                    .map(crate::config::NeighborChangeSummary::key),
            )
            .chain(
                operational_diff
                    .effective_neighbor_impact
                    .iter()
                    .filter_map(|impact| {
                        (!impact.is_dynamic_range
                            && impact.kind
                                == crate::config::EffectiveNeighborImpactKind::SessionReshape)
                            .then_some(impact.key())
                    }),
            )
            .collect();
        let mut rebuild = BTreeSet::new();
        for neighbor in &candidate.neighbors {
            if fresh_targets.contains(&crate::config::neighbor_key(neighbor)) {
                let resolved = candidate
                    .resolve_transaction_neighbor(neighbor, restore)
                    .map_err(|error| {
                        RuntimeConfigTransactionPlanError::InvalidCandidate(error.to_string())
                    })?;
                let transport = resolved.transport_config;
                rebuild.insert(rustbgpd_rib::PeerEndpoint::new(
                    transport.remote_addr.ip(),
                    transport.peer_interface.as_deref(),
                    transport.vrf.as_deref(),
                ));
            }
        }
        let update_group_impact = self
            .plan_update_group_impact(
                candidate,
                live_snapshot,
                &rebuild,
                &operational_diff.effective_neighbor_impact,
            )
            .map_err(|error| match error {
                super::update_group_plan::UpdateGroupImpactPlanError::InvalidCandidate(message) => {
                    RuntimeConfigTransactionPlanError::InvalidCandidate(message)
                }
                super::update_group_plan::UpdateGroupImpactPlanError::Internal(message) => {
                    RuntimeConfigTransactionPlanError::Internal(message)
                }
            })?;
        let mut classification = if restore {
            // A rollback restores a prior snapshot; it never enables a mode.
            self.classify_config_transaction(operational_diff, candidate)
        } else {
            self.classify_forward_transaction(operational_diff, candidate)
        };
        // Only the pending transaction owns the inverse. A history rollback
        // is a fresh forward request, never permission to delete a catalog.
        let private_catalog =
            if restore {
                classification.only_mixed_families()
                    && crate::config::neighbor_catalog_sections(
                        &classification.supported_sections,
                        crate::config::TRANSACTION_NEIGHBOR_DELETE_SECTION,
                    )
            } else {
                classification.new_neighbor_catalog(operational_diff, candidate)
                    && self.new_neighbor_addresses_free(
                        operational_diff.neighbors.added.iter().map(|n| {
                            (n.address.as_str(), n.interface.as_deref(), n.vrf.as_deref())
                        }),
                        operational_diff.peer_groups.added.iter(),
                    )
            };
        let conflict = (classification.is_mixed() && !restore)
            .then(|| operational_diff.existing_catalog_reference(&self.current_config))
            .flatten();
        if private_catalog && conflict.is_none() {
            classification.unsupported_sections.clear();
        }
        let generation = !private_catalog
            && conflict.is_none()
            && classification.admit_generation(operational_diff)
            && classification.is_committable();
        if writes_file && classification.is_noop() {
            classification.supported_sections = self.file_only_sections(restore);
            crate::config::fence_external_policy_inputs(
                &mut classification,
                &operational_diff.policy,
            );
        }
        let status = if classification.is_noop() {
            RuntimeConfigTransactionStatus::Noop
        } else if classification.is_committable() {
            RuntimeConfigTransactionStatus::Committable
        } else {
            RuntimeConfigTransactionStatus::Rejected
        };
        let diff = runtime_config_diff_from_config_diff(
            operational_diff,
            materialization.as_ref().map(|_| &committed_diff),
        )
        .map_err(RuntimeConfigTransactionPlanError::Internal)?;
        let mut human_text = format_transaction_plan_text(
            status,
            &classification.supported_sections,
            &classification.unsupported_sections,
            &classification.restart_required_sections,
        );
        human_text.push_str(&crate::config::policy_definition_plan_note(
            operational_diff,
            &classification.supported_sections,
            &classification.unsupported_sections,
            &classification.restart_required_sections,
        ));
        if let Some(reason) = conflict {
            human_text.push_str(&reason);
            human_text.push('\n');
        }
        human_text.push_str(&crate::config::mixed_transaction_note(
            operational_diff,
            &classification.unsupported_sections,
        ));
        human_text.push_str(&crate::config::bfd_profile_plan_note(
            operational_diff,
            &classification.unsupported_sections,
        ));
        if status == RuntimeConfigTransactionStatus::Committable {
            for line in &operational_diff.srv6_traffic_loss {
                human_text.push_str(line);
                human_text.push('\n');
            }
            human_text.push_str(&crate::config::plan_summary_line(operational_diff));
            human_text.push('\n');
        }
        if materialization.is_some() {
            human_text.push_str(
                "The config file will also name its config_epoch and ebgp_requires_policy \
                 (RFC 8212); their values do not change.\n",
            );
        }
        // A committable candidate is bounded-rendered exactly once. Its token
        // hashes the canonical body slice from those exact bytes (excluding the
        // maintenance header), preserving the live kv2 token contract without
        // a second whole-config serialization.
        let (post_commit_runtime_snapshot_token, committed_candidate) = if status
            == RuntimeConfigTransactionStatus::Committable
        {
            let normalized = crate::config::persisted_config_document_bounded(candidate)
                .map_err(|error| RuntimeConfigTransactionPlanError::Internal(error.to_string()))?;
            let token = self
                .snapshot_key
                .token_with_normalized_document(&normalized, &live_snapshot_identity)
                .map_err(RuntimeConfigTransactionPlanError::Internal)?;
            (
                token,
                Some(rustbgpd_api::peer_types::RuntimeConfigTransactionCandidate::new(normalized)),
            )
        } else {
            let token = self
                .snapshot_key
                .token_with_context_bounded(candidate, &live_snapshot_identity)
                .map_err(RuntimeConfigTransactionPlanError::Internal)?;
            (token, None)
        };

        Ok(RuntimeConfigTransactionPlan {
            status,
            runtime_snapshot_token,
            post_commit_runtime_snapshot_token,
            committed_candidate,
            diff,
            generation,
            supported_sections: classification.supported_sections,
            unsupported_sections: classification.unsupported_sections,
            restart_required_sections: classification.restart_required_sections,
            human_text,
            update_group_impact,
        })
    }

    /// Atomically validate a candidate `[[fib_tables]]` set against the live
    /// runtime config and, on success, commit it into `current_config`. Builds
    /// a probe config from `current_config`'s peer groups / neighbors with the
    /// candidate table set substituted in, runs the full validator (reserved /
    /// duplicate table ids, families, ECMP caps, peer-group references), and
    /// only assigns `current_config.fib_tables` if it passes. Because the peer
    /// manager runs commands serially, validate-then-commit here cannot
    /// interleave with a peer-group deletion — closing the TOCTOU where a delete
    /// would check a snapshot that doesn't yet reflect the in-flight table.
    pub(super) fn stage_fib_tables_candidate(
        &mut self,
        tables: &[FibTableSnapshot],
    ) -> Result<(), String> {
        let staged: Vec<crate::config::FibTableConfig> =
            tables.iter().map(fib_table_snapshot_to_config).collect();
        let mut probe = self.current_config.clone();
        probe.set_global_fib_tables(staged.clone());
        probe
            .validate_structure()
            .map_err(|error| error.to_string())?;
        self.current_config.set_global_fib_tables(staged);
        Ok(())
    }

    /// Refresh the live config snapshot's `[[fib_tables]]` after a gRPC CRUD
    /// mutation acknowledged by the FIB reconciler, so `diff_runtime_config`
    /// (which compares against `current_config`) doesn't report the
    /// just-applied set as pending.
    pub(super) fn set_fib_tables_snapshot(&mut self, tables: &[FibTableSnapshot]) {
        self.current_config
            .set_global_fib_tables(tables.iter().map(fib_table_snapshot_to_config).collect());
        self.local_forwarding_state
            .publish_fib(&self.current_config.global_fib_tables());
    }
}

fn runtime_config_diff_from_config_diff(
    diff: &crate::config::ConfigDiff,
    materialized: Option<&crate::config::ConfigDiff>,
) -> Result<RuntimeConfigDiff, String> {
    let mut diff_value = crate::config::config_diff_json_value(diff);
    if let Some(materialized) = materialized {
        diff_value["has_informational_changes"] = serde_json::Value::Bool(true);
        diff_value["config_epoch"] = serde_json::to_value(materialized.config_epoch)
            .map_err(|error| format!("failed to serialize config epoch change: {error}"))?;
        diff_value["ebgp_requires_policy"] =
            serde_json::to_value(materialized.ebgp_requires_policy)
                .map_err(|error| format!("failed to serialize RFC 8212 policy change: {error}"))?;
        diff_value["informational"]["rfc8212_materialization"] = serde_json::json!({
            "config_epoch": &materialized.config_epoch,
            "ebgp_requires_policy": &materialized.ebgp_requires_policy,
            "route_behavior_changed": false,
        });
    }
    let diff_json = serde_json::to_string_pretty(&diff_value)
        .map_err(|error| format!("failed to serialize config diff: {error}"))?;
    let mut human_text = crate::config::format_config_diff(diff);
    if let Some(materialized) = materialized {
        human_text.push_str(&crate::config::format_rfc8212_transaction_materialization(
            materialized,
        ));
    }
    Ok(RuntimeConfigDiff {
        has_actionable_changes: diff.has_actionable_changes(),
        has_reload_applied_changes: diff.has_reload_applied_changes(),
        has_restart_required_changes: diff.has_restart_required_changes(),
        has_informational_changes: materialized.is_some() || diff.has_informational_changes(),
        has_any_changes: diff.has_any_changes(),
        human_text,
        diff_json,
    })
}

pub(super) fn format_transaction_plan_text(
    status: RuntimeConfigTransactionStatus,
    supported_sections: &[String],
    unsupported_sections: &[String],
    restart_required_sections: &[String],
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    match status {
        RuntimeConfigTransactionStatus::Noop => out.push_str("No changes.\n"),
        RuntimeConfigTransactionStatus::Committable => {
            out.push_str("This change can be applied.\n");
        }
        RuntimeConfigTransactionStatus::Rejected => {
            out.push_str("This change cannot be applied as one transaction.\n");
        }
    }
    if !supported_sections.is_empty() {
        let committable = status == RuntimeConfigTransactionStatus::Committable;
        out.push_str(if committable {
            "Changed sections that can be applied now:\n"
        } else {
            "Changed sections in the rejected plan:\n"
        });
        for section in supported_sections {
            let _ = writeln!(out, "  - {section}");
        }
        if committable {
            out.push_str(&crate::config::next_session_note(supported_sections));
            out.extend(crate::config::config_file_note(supported_sections));
        }
    }
    if !unsupported_sections.is_empty() {
        out.push_str("Refused:\n");
        for section in unsupported_sections {
            let _ = writeln!(out, "  - {section}");
        }
    }
    if !restart_required_sections.is_empty() {
        out.push_str("Sections that need a daemon restart:\n");
        for section in restart_required_sections {
            let _ = writeln!(out, "  - {section}");
        }
        out.push_str("To change these, edit the daemon's config file and restart rustbgpd.");
        if !supported_sections.is_empty() {
            out.push_str(
                " To check the remaining changes, keep the running values for these sections and plan again.",
            );
        }
        out.push('\n');
    }
    out
}

/// Test latch: a load whose candidate carries [`load_latch::MARKER`] blocks
/// until [`load_latch::release`], so a test can hold loads in flight for as
/// long as it needs. Only candidates with the marker are affected.
#[cfg(test)]
pub(super) mod load_latch {
    use std::sync::{Condvar, Mutex};

    pub(crate) const MARKER: &str = "# candidate-load-latch";

    /// (loads currently held, released)
    static STATE: Mutex<(usize, bool)> = Mutex::new((0, false));
    static CHANGED: Condvar = Condvar::new();

    pub(super) fn hold_if_marked(candidate_toml: &str) {
        if !candidate_toml.contains(MARKER) {
            return;
        }
        let mut state = STATE.lock().unwrap();
        state.0 += 1;
        CHANGED.notify_all();
        while !state.1 {
            state = CHANGED.wait(state).unwrap();
        }
        state.0 -= 1;
        CHANGED.notify_all();
    }

    pub(crate) fn arm() {
        *STATE.lock().unwrap() = (0, false);
    }

    /// Wait until `count` marked loads are held, at most `limit`.
    pub(crate) fn wait_held(count: usize, limit: std::time::Duration) -> bool {
        let state = STATE.lock().unwrap();
        let (state, _) = CHANGED
            .wait_timeout_while(state, limit, |state| state.0 < count)
            .unwrap();
        state.0 >= count
    }

    pub(crate) fn release() {
        STATE.lock().unwrap().1 = true;
        CHANGED.notify_all();
    }
}
