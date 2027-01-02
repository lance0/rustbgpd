//! The executor for a transaction that no single-family executor can apply
//! alone. The peer manager applies the candidate as one generation, as SIGHUP
//! does, and holds its last steps until the config file is renamed.

use crate::peer_manager::generation::{
    GenerationTransaction, ReloadGenerationOutcome, ReloadGenerationReceipt,
};

use super::*;

/// Commit `candidate` as one generation. The candidate is staged on disk
/// first, so the peer manager waits only for the rename and its directory
/// sync. A rename that fails is undone there, in the same operation.
///
/// Returns the text of the commit and what it did to the live sessions. With
/// `FullRestore` the candidate is the configuration from before a confirmed
/// transaction. Once such an undo has begun to change sessions, a failure
/// fences, and the restart finishes it from the journal. An undo that the peer
/// manager refuses before that leaves the transaction pending for an abort, and
/// fences at the end of the confirmation window.
pub(super) async fn commit_generation_locked(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    candidate_toml: String,
    candidate: &Config,
    scope: TransactionConfigScope,
    progress: &RuntimeConfigMutationProgress,
) -> Result<(String, SessionReport), ApplyFailure> {
    let permit = reserve_persist_permit(config_tx, progress).await?;
    progress.begin_mutation();
    let staged = stage_candidate_config(permit, candidate_toml, progress).await?;
    let (transaction, publication) =
        GenerationTransaction::new(scope == TransactionConfigScope::FullRestore);
    let (reply, mut outcome) = oneshot::channel();
    peer_mgr_internal_tx
        .send(InternalCommand::ApplyTransactionGeneration {
            candidate: Box::new(candidate.clone()),
            transaction,
            reply,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    // Dropped unanswered when the generation ends before its last step.
    let asked = publication.ready.await.is_ok();
    progress.begin_settling();
    let mut not_published = None;
    if asked {
        let committed = tokio::select! {
            biased;
            committed = staged.commit() => committed,
            _ = &mut outcome => return Err(fenced(
                "the config file was not published in time; the sessions run the candidate",
                RuntimeConfigFenceReason::PublicationAmbiguous,
            )),
        };
        let answer = match committed {
            Ok(()) => Ok(()),
            // The peer manager sees the lost answer, and restores nothing over
            // a file that may be the new one.
            Err(failure) if failure.fence_reason.is_some() => return Err(failure),
            Err(failure) => {
                let message = failure.error.to_string();
                not_published = Some(failure.error);
                Err(message)
            }
        };
        // A peer manager that stopped waiting says so in its outcome.
        let _ = publication.published.send(answer);
    } else {
        drop(staged);
    }
    let receipt = match outcome.await {
        Ok(ReloadGenerationOutcome::Applied(receipt)) => receipt,
        Ok(ReloadGenerationOutcome::RejectedNoEffect(error)) if progress.timer_undo => {
            return Err(fenced(&error, RuntimeConfigFenceReason::KnownDivergence));
        }
        Ok(ReloadGenerationOutcome::RejectedNoEffect(error)) => {
            return Err(
                ApplyFailure::from(ConfigTransactionApplyError::FailedPrecondition(error))
                    .snapshot_restored(false),
            );
        }
        Ok(ReloadGenerationOutcome::FullyCompensated(undone)) => {
            let error = match not_published {
                Some(ConfigTransactionApplyError::Internal(_)) => {
                    ConfigTransactionApplyError::Internal(undone.error)
                }
                _ => ConfigTransactionApplyError::FailedPrecondition(undone.error),
            };
            return Err(ApplyFailure::from(error).snapshot_restored(true));
        }
        Ok(ReloadGenerationOutcome::CompensationAmbiguous(error)) => {
            return Err(fenced(&error, RuntimeConfigFenceReason::KnownDivergence));
        }
        Err(_) => {
            return Err(fenced(
                "peer manager accepted the config transaction but dropped its reply",
                RuntimeConfigFenceReason::AcknowledgementLost,
            ));
        }
    };
    Ok(settle_sessions(peer_mgr_tx, receipt, candidate).await)
}

/// The daemon stops, and no caller gets an answer: the log has the reason.
fn fenced(error: &str, reason: RuntimeConfigFenceReason) -> ApplyFailure {
    error!(error, ?reason, "config transaction could not settle");
    ApplyFailure::fenced(
        ConfigTransactionApplyError::Internal(error.to_string()),
        reason,
    )
}

/// Reset the dynamic members whose session settings changed. They take the
/// committed configuration when they connect again.
async fn settle_sessions(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    receipt: ReloadGenerationReceipt,
    candidate: &Config,
) -> (String, SessionReport) {
    let prior = receipt.prior.as_deref();
    let (mut ranges, mut purges, mut failures) = (Vec::new(), Vec::new(), Vec::new());
    let (mut groups, mut rebinds) = (Vec::new(), 0);
    if let Some(prior) = prior {
        let diff = diff_config_with(
            prior,
            candidate,
            crate::reload::tcp_ao_live_rotation_candidate,
        );
        let impacts = diff.effective_neighbor_impact.iter();
        for impact in impacts.filter(|i| i.is_dynamic_range && !i.kind.is_policy_chain()) {
            match dynamic_bounce_target(prior, candidate, impact) {
                Ok((range, purge)) => {
                    if purge {
                        purges.push(range.clone());
                    }
                    ranges.push(range);
                }
                Err(error) => failures.push(error.to_string()),
            }
        }
        groups = changed_dynamic_groups(prior, candidate);
        rebinds = diff.interface_only_rebinds.len();
    }
    let mut dynamic_bounce =
        send_bounce_dynamic_range_peers(peer_mgr_tx, ranges, purges, groups).await;
    dynamic_bounce.failures.extend(failures);
    let mut message = "Committed combined runtime config transaction.\n".to_string();
    for (count, what) in [
        (receipt.added, "neighbor(s) added"),
        (receipt.removed, "neighbor(s) removed"),
        (
            receipt.hot_updated + receipt.replaced + rebinds,
            "neighbor(s) reconfigured",
        ),
        (
            receipt.policy_updated,
            "live session(s) re-evaluated under the new resolved policy",
        ),
        (
            dynamic_bounce.signaled,
            "live dynamic session(s) signaled to reset; they re-accept under the committed config on reconnect",
        ),
    ] {
        if count > 0 {
            let _ = writeln!(message, "{count} {what}.");
        }
    }
    let sessions = SessionReport {
        limit_trial: None,
        rebuilt: receipt.rebuilt,
        reset_sessions: receipt.reset_sessions,
        dynamic_bounce,
    };
    (message, sessions)
}
