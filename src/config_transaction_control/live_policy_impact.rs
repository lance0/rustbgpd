use tokio::sync::{mpsc, oneshot};

use rustbgpd_api::peer_types::{
    ConfigEvent, DynamicPeerBounceOutcome, DynamicRangeTarget, PeerKey, PeerManagerCommand,
    PolicySnapshotApplyError, ResolvedPeerPolicy, RestoredPolicySnapshot,
};
use rustbgpd_api::runtime_config_settlement::RuntimeConfigFenceReason;
use rustbgpd_api::server::ConfigTransactionApplyError;
use rustbgpd_transport::ImportPolicyInstall;

use crate::config::{Config, diff_config_with};
use crate::peer_manager::{InternalCommand, TransactionConfigRollbackToken};

use super::{
    ApplyFailure, RuntimeConfigMutationProgress, changed_dynamic_groups, combine_rollback_errors,
    commit_config_snapshot_stage, reserve_persist_permit, restore_preloaded_config_snapshot,
    rollback_snapshot_after_error, send_bounce_dynamic_range_peers, stage_candidate_config,
    stage_preloaded_config_snapshot,
};

/// Commit a live-impact policy/peer-group/global-chain transaction: durably
/// stage the candidate on disk, stage the candidate snapshot, re-apply the
/// affected static neighbors' resolved chains to their live sessions
/// (capturing priors), publish the staged candidate, and roll back live +
/// snapshot on a publication failure. Returns the number of live sessions
/// re-evaluated, the interface-only neighbors that the peer manager rebinds,
/// the sessions reset, and the dynamic members left behind.
///
/// `install` is `Restore` only when a commit-confirmed transaction rolls
/// back (abort, gNMI cancel, auto-revert): the candidate here is the prior
/// config, and its chains are restored like a publication rollback's, not
/// applied as a forward edit. A restore is not qualified, so a peer that lost
/// Route Refresh inside the confirm window still gets its prior chain back,
/// and its session is reset. A restore that fails partway is never unwound
/// to the candidate it removes; it fences.
pub(super) async fn commit_live_policy_impact_locked(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    candidate_toml: String,
    candidate: &Config,
    install: ImportPolicyInstall,
    progress: &RuntimeConfigMutationProgress,
) -> Result<(usize, usize, Vec<PeerKey>, DynamicPeerBounceOutcome), ApplyFailure> {
    let permit = reserve_persist_permit(config_tx, progress).await?;
    progress.begin_mutation();
    let staged = stage_candidate_config(permit, candidate_toml, progress).await?;
    let rollback = stage_preloaded_config_snapshot(
        peer_mgr_internal_tx,
        Box::new(candidate.clone()),
        super::full_snapshot_scope(install),
    )
    .await?;

    let targets = match resolve_live_policy_targets(rollback.previous(), candidate) {
        Ok(targets) => targets,
        Err(error) => {
            progress.begin_settling();
            return Err(rollback_snapshot_after_error(
                peer_mgr_internal_tx,
                rollback,
                error.into(),
            )
            .await);
        }
    };

    let groups = changed_dynamic_groups(rollback.previous(), candidate);
    let reconfigured = crate::config::interface_only_rebinds(rollback.previous(), candidate).len();
    let applied = match install {
        ImportPolicyInstall::Change => send_apply_policy_impact_snapshot(peer_mgr_tx, targets)
            .await
            .map(|priors| RestoredPolicySnapshot {
                priors,
                reset_sessions: Vec::new(),
            }),
        ImportPolicyInstall::Restore => {
            send_restore_resolved_policy_snapshot(
                peer_mgr_tx,
                targets.static_targets,
                targets.dynamic_ranges,
            )
            .await
        }
    };
    let RestoredPolicySnapshot {
        priors,
        reset_sessions,
    } = match applied {
        Ok(applied) => applied,
        Err(error) => {
            // The forward command self-heals its live mutations on a
            // mid-fanout failure, so only the staged snapshot needs rollback.
            // A lost reply, a failed self-heal or a restore that failed
            // partway is fenced instead: its live mutations are unknown.
            progress.begin_settling();
            return Err(rollback_snapshot_after_error(
                peer_mgr_internal_tx,
                rollback,
                error.into(),
            )
            .await);
        }
    };

    progress.begin_settling();
    if let Err(failure) = staged.commit().await {
        if failure.fence_reason.is_some() {
            return Err(failure);
        }
        return Err(rollback_live_policy_and_snapshot(
            peer_mgr_tx,
            peer_mgr_internal_tx,
            priors,
            rollback,
            failure,
        )
        .await);
    }
    // Ambiguous-persistence window (a): candidate durable on disk from here on.
    commit_config_snapshot_stage(peer_mgr_tx).await?;
    let left = send_bounce_dynamic_range_peers(peer_mgr_tx, Vec::new(), Vec::new(), groups).await;
    Ok((priors.len(), reconfigured, reset_sessions, left))
}

#[derive(Default)]
pub(super) struct LivePolicyTargets {
    pub(super) static_targets: Vec<ResolvedPeerPolicy>,
    dynamic_ranges: Vec<DynamicRangeTarget>,
}

/// Build the resolved-chain apply set from a live-impact diff:
/// every static neighbor whose resolved import/export policy moved and every
/// dynamic range whose accepted live peers need candidate policy resolution.
pub(super) fn resolve_live_policy_targets(
    previous: &Config,
    candidate: &Config,
) -> Result<LivePolicyTargets, ConfigTransactionApplyError> {
    let diff = diff_config_with(
        previous,
        candidate,
        crate::reload::tcp_ao_live_rotation_candidate,
    );
    let dynamic_range_by_key: std::collections::HashMap<_, _> = candidate
        .dynamic_neighbors
        .iter()
        .filter_map(|range| {
            crate::config::effective_prefix_str(&range.prefix).map(|key| (key, range))
        })
        .collect();
    let mut targets = LivePolicyTargets::default();
    for impact in &diff.effective_neighbor_impact {
        if !impact.kind.is_policy_chain() {
            // A committable live-impact plan only carries policy-chain-only
            // impacts; anything else is an internal inconsistency — fail closed
            // rather than silently skip.
            return Err(ConfigTransactionApplyError::Internal(format!(
                "live-policy executor received an unsupported impact for {}",
                impact.address
            )));
        }
        if impact.is_dynamic_range {
            let Some((addr, prefix_len)) = crate::config::effective_prefix_str(&impact.address)
            else {
                return Err(ConfigTransactionApplyError::Internal(format!(
                    "live-policy impact references invalid dynamic range {}",
                    impact.address
                )));
            };
            let Some(range) = dynamic_range_by_key.get(&(addr, prefix_len)) else {
                return Err(ConfigTransactionApplyError::Internal(format!(
                    "live-policy impact references dynamic range {} absent from the candidate",
                    impact.address
                )));
            };
            targets.dynamic_ranges.push(DynamicRangeTarget {
                addr,
                prefix_len,
                peer_group: range.peer_group.clone(),
            });
            continue;
        }
        if let Some(interface) = &impact.interface_only {
            // ADR-0142: the target is the interface-only neighbor's bound
            // peer, which the peer manager resolves from the interface; an
            // unbound neighbor takes the chains when it binds.
            let (import_policy, export_policy) = candidate
                .neighbors
                .interface_only_on(interface)
                .and_then(|neighbor| candidate.interface_only_policy_chains(neighbor))
                .ok_or_else(|| {
                    ConfigTransactionApplyError::Internal(format!(
                        "live-policy impact references interface-only neighbor on {interface} \
                         absent from the candidate"
                    ))
                })?;
            targets.static_targets.push(ResolvedPeerPolicy {
                address: std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                interface: Some(interface.clone()),
                vrf: None,
                import_policy,
                export_policy,
            });
            continue;
        }
        let Some(neighbor) = candidate
            .neighbors
            .iter()
            .find(|neighbor| impact.names(neighbor))
        else {
            return Err(ConfigTransactionApplyError::Internal(format!(
                "live-policy impact references neighbor {} absent from the candidate",
                impact.label()
            )));
        };
        let address = neighbor.address.parse().map_err(|error| {
            ConfigTransactionApplyError::InvalidArgument(format!(
                "invalid neighbor address {:?}: {error}",
                neighbor.address
            ))
        })?;
        let resolved = candidate
            .effective_policy_for_neighbor(neighbor, false)
            .map_err(|error| ConfigTransactionApplyError::InvalidArgument(error.to_string()))?;
        targets.static_targets.push(ResolvedPeerPolicy {
            address,
            interface: neighbor.interface.clone(),
            vrf: neighbor.vrf(),
            import_policy: resolved.import,
            export_policy: resolved.export,
        });
    }
    Ok(targets)
}

/// Send `ApplyPolicyImpactSnapshot` and return the captured prior chains.
async fn send_apply_policy_impact_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    targets: LivePolicyTargets,
) -> Result<Vec<ResolvedPeerPolicy>, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: targets.static_targets,
            dynamic_ranges: targets.dynamic_ranges,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted policy-impact apply but dropped its reply".to_string(),
        })?
        .map_err(snapshot_apply_error)
}

/// Send `RestoreResolvedPolicySnapshot` to put prior chains back during a
/// rollback. A restore is not qualified like the forward apply, so a peer
/// whose session changed since the apply still gets its prior chain. Returns
/// the chains the restore replaced and the sessions it reset because their
/// peers did not negotiate Route Refresh.
async fn send_restore_resolved_policy_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    priors: Vec<ResolvedPeerPolicy>,
    dynamic_ranges: Vec<DynamicRangeTarget>,
) -> Result<RestoredPolicySnapshot, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::RestoreResolvedPolicySnapshot {
            priors,
            dynamic_ranges,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted resolved-policy restore but dropped its reply"
                .to_string(),
        })?
        .map_err(snapshot_apply_error)
}

/// A delivered failure settles cleanly only when the actor restored every
/// peer it changed; otherwise a session may run chains no config names, so
/// the owner fences instead of rolling back.
pub(super) fn snapshot_apply_error(error: PolicySnapshotApplyError) -> ConfigTransactionApplyError {
    match error {
        PolicySnapshotApplyError::NoEffect { message, rejection } => match rejection {
            rustbgpd_api::peer_types::PolicySnapshotRejectionClass::NotFound => {
                ConfigTransactionApplyError::NotFound(message)
            }
            rustbgpd_api::peer_types::PolicySnapshotRejectionClass::InvalidArgument => {
                ConfigTransactionApplyError::InvalidArgument(message)
            }
            rustbgpd_api::peer_types::PolicySnapshotRejectionClass::FailedPrecondition => {
                ConfigTransactionApplyError::FailedPrecondition(message)
            }
            rustbgpd_api::peer_types::PolicySnapshotRejectionClass::Unavailable => {
                ConfigTransactionApplyError::Unavailable(message)
            }
            rustbgpd_api::peer_types::PolicySnapshotRejectionClass::Internal => {
                ConfigTransactionApplyError::Internal(message)
            }
        },
        PolicySnapshotApplyError::FullyCompensated(message) => {
            ConfigTransactionApplyError::Internal(message).fully_compensated()
        }
        PolicySnapshotApplyError::CompensationAmbiguous(message) => {
            ConfigTransactionApplyError::RecoveryRequired {
                reason: RuntimeConfigFenceReason::KnownDivergence,
                message,
            }
        }
    }
}

pub(super) async fn rollback_live_policy_and_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    priors: Vec<ResolvedPeerPolicy>,
    rollback: TransactionConfigRollbackToken,
    original: ApplyFailure,
) -> ApplyFailure {
    if original.fence_reason.is_some() {
        return original;
    }
    let chains_changed = !priors.is_empty();
    // The live chains are restored while the candidate snapshot is still
    // staged, which refuses every dynamic accept: a reset dynamic peer that
    // reconnects before the snapshot is restored is dropped, never accepted
    // under the candidate's chains.
    let live_rollback = send_restore_resolved_policy_snapshot(peer_mgr_tx, priors, Vec::new())
        .await
        .map(|restored| restored.reset_sessions);
    let gates_moved = rollback.gates_moved();
    let snapshot_rollback = restore_preloaded_config_snapshot(
        peer_mgr_internal_tx,
        rollback.after_live_restore(live_rollback.is_ok()),
    )
    .await;
    match (live_rollback, snapshot_rollback) {
        // Re-evaluating and restoring chains re-advertised routes to each
        // changed peer, even if none of the sessions had to reset.
        (Ok(reset_sessions), Ok(())) if reset_sessions.is_empty() => {
            original.snapshot_restored(chains_changed || gates_moved)
        }
        // Exact, but not without effect: each reset session flapped, which
        // its peer saw, so this is not the clean no-effect refusal.
        (Ok(reset_sessions), Ok(())) => {
            ApplyFailure::from(ConfigTransactionApplyError::Internal(format!(
                "{}; the prior live policy was restored, and {} session(s) that did not \
                 negotiate Route Refresh were reset so each resends its routes under it: {}",
                original.error,
                reset_sessions.len(),
                reset_sessions
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )))
            .snapshot_restored(true)
        }
        (live_result, snapshot_result) => combine_rollback_errors(
            &original.error,
            "live policy rollback",
            live_result.err(),
            snapshot_result.err(),
        ),
    }
}
