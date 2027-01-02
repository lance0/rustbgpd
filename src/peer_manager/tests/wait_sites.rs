//! Operator-read admission at every peer-manager transaction wait.
//!
//! Every `await_with_readiness*` call site
//! is one row of [`WAIT_SITES`]: what the site awaits, how a stub parks the
//! transaction there, and whether a
//! concurrent operator read (`ListPeers`, `HasPeerAddress`) is
//! served or deliberately fenced while it is parked.
//!
//! `GetPolicyStats` import counters, peer validation and dataset status no
//! longer use the operator lane (ADR-0136): they read the peer manager's
//! published import roster. Removing `QueryImportPolicyTermHits` removed the
//! one wait that finished an admitted import collector,
//! `mod.rs::handle_operator_query` (`finish_admitted_operator_read`), and its
//! row. The export stage reads the RIB's published export roster; removing
//! the RIB summary-lane `ExportPolicyTermHits` and the general-lane
//! `QueryExportPolicyTermHits` left `GetPolicyStats` with no actor wait, and
//! it never had a row here. One driver runs every
//! row. [`wait_site_table_covers_every_call_site`] fails when a call site is
//! added without a row, so an admission decision cannot go unnoticed.
//! [`bare_rib_waits_are_listed_with_a_reason`] fails when a function sends
//! to the RIB or awaits its reply without a wait helper and without a
//! recorded reason, so a wait that was never wrapped cannot escape the table
//! either.

use super::*;
use rustbgpd_rib::PeerId;

use std::collections::BTreeMap;

use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::{
    CompensatedGeneration, GenerationTransaction, ReloadGenerationOutcome,
};
use rustbgpd_api::peer_types::{PeerInfo, PeerManagerOperatorQuery, ResolvedPeerPolicy};
use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;
use rustbgpd_rib::{
    ConditionalAdvertisementCapture, ExportPolicyCohortOutcome, PeerExportPolicyRestoreReceipt,
};
use rustbgpd_transport::ImportPolicyTermHits;

/// Fresh caller budget used by this matrix (`PEER_MANAGER_READ_TIMEOUT` in
/// the API crate). Prior queueing or other stages can consume that budget
/// before a read encounters even a shorter individual fence.
const READER_DEADLINE: Duration = Duration::from_secs(2);

/// Reads issued while the site is parked. Both contracts probe for `window`
/// (below the site's own bound) so no later wait can satisfy the proof.
#[derive(Clone, Copy, Debug)]
enum Contract {
    Served,
    Fenced { reason: &'static str },
    Unreachable { why: &'static str },
}

/// How the stub RIB parks the transaction.
#[derive(Clone, Copy)]
enum RibHold {
    None,
    /// Prefill the only slot and hold the receiver before the owner starts.
    Capacity,
    /// Hold the reply of the first matching command until release.
    Reply(fn(&RibUpdate) -> bool),
    /// Answer the first `n` matching commands, then hold the next one's reply.
    LaterReply(fn(&RibUpdate) -> bool, usize),
    /// Answer the first matching command, then stop receiving until release,
    /// so the next send parks on the full (capacity 1) channel.
    Receiver(fn(&RibUpdate) -> bool),
    /// Answer the first matching command, then drop the receiver.
    ExitAfter(fn(&RibUpdate) -> bool),
    /// Answer the first matching command, refill the freed slot, then stop
    /// receiving until release, so the next send parks on a full channel
    /// even though earlier round trips had to complete.
    FullAfter(fn(&RibUpdate) -> bool),
}

#[derive(Clone, Copy)]
enum SessionAction {
    Answer,
    Fail,
    /// Keep the reply alive and never answer: the command times out.
    Stall,
    Hold,
}

/// The first peer's session follows the row's script, indexed per command
/// kind; the second peer answers everything.
type SessionScript = fn(&PeerCommand, usize) -> SessionAction;

#[derive(Clone, Copy)]
enum CohortReply {
    Committed,
    Authoritative,
    /// The authoritative batch hands every member back; one paced command
    /// then applies them all.
    Paced,
    Rejected,
}

#[derive(Clone, Copy)]
enum Drive {
    /// Two Established peers sharing one export move, driven as the forward
    /// reload owner (`allow_operator_reads = true`).
    ForwardCohort {
        import_delta: bool,
        cohort_reply: CohortReply,
    },
    /// One target: the authoritative walk, forward owner. Its RIB step is a
    /// batch of one.
    ForwardWalk {
        clean: bool,
    },
    /// As `ForwardWalk`, with the target carrying export retry intent: its
    /// RIB step is the per-peer command.
    ForwardRetryWalk,
    /// Forward owner rolling back a changed import after the source has exited.
    EndedImport,
    /// A committed change for an idle dynamic member.
    RetainedImport,
    /// One target moving the RFC 8212 import verdict (preflight qualifies it).
    Rfc8212Transition {
        established: bool,
    },
    /// Forward live-impact transaction and catalog-mutation entries.
    ApiPolicyImpact,
    CatalogPolicyRefresh,
    HonorGracefulShutdown,
    HonorBlackhole,
    /// API publication-failure compensation replays captured prior policies
    /// while admitted reads report the sources' current values.
    ApiPublicationCompensation,
    /// A reload generation whose session replace is rejected after its
    /// policy cohort committed, so the unwind replays the prior chains
    /// with reads admitted after earlier restoration steps succeeded.
    CompensatingReplay,
    ValidationRefresh,
    /// RFC 9324 local re-evaluation fan-out (`[rpki] local_revalidation`).
    LocalRevalidation,
    DatasetImportProof,
    DatasetGeneration {
        compensate: bool,
    },
    RetainedStaleCapacity,
    /// An edit that changes an export policy checks the queue for room.
    ExportRoomCheck,
    ExportReplacementCapacity,
    DatasetInvalidationCapacity,
    DatasetExportCapacity {
        failed_restore: bool,
    },
    MaxPrefixRestart,
    OutboundRefresh,
    /// A hot edit changes both the export policy and its wire settings.
    ExportHold,
    /// A group edit gives its second member a first IPv6 next hop.
    Ipv6UnlockPacing,
    GracefulShutdown,
    OutboundReplay,
    /// Reload settlement publishes the configured-owner catalogue to the RIB.
    ConfiguredOwnerPublication,
    /// A reload commits a BFD membership change and awaits the BFD actor.
    BfdReload,
    /// A config transaction's generation waits for its config file.
    ConfigPublication,
    /// A reload or catalog change installs conditional advertisements.
    ConditionalInstall,
    /// A dynamic wire-history source went idle: its notification round
    /// awaits the primary-lane RIB barrier before deciding its removal.
    DampeningRetirement,
    /// Config-transaction planning queries the RIB's update groups.
    UpdateGroupSnapshot,
    /// An unstoppable primary is replaced and its RIB generation fenced.
    ReplacePrimary,
    /// A capacity-blocked dampening source with a pending inbound collision
    /// candidate is disabled; the candidate's `PeerDown` is sent first.
    DampeningDisable,
    /// Peer removal defers the RIB's `PeerDeleted` reap marker behind a full
    /// mailbox; a session start at the same label then waits for it.
    PeerRemoval,
    /// An unbound interface-only neighbor's reconcile round asks the RIB
    /// whether its GR or LLGR routes are still retained.
    UnboundRetention,
}

#[derive(Clone, Copy)]
enum Completion {
    ExportApplied,
    ImportApplied,
    ExportRestored,
    Finished,
    PeerEnabled,
    /// The first peer, a dynamic neighbor, is gone and the manager runs on.
    DynamicRemoved,
}

struct WaitSite {
    /// `file::enclosing_fn`; the completeness guard keys on this.
    site: &'static str,
    awaits: &'static str,
    drive: Drive,
    rib: RibHold,
    session: SessionScript,
    /// `Some` when the row re-exercises a site another row already covers,
    /// through a different production entry point. Such rows are not
    /// counted by the call-site guard.
    additional_entry: Option<&'static str>,
    window: Duration,
    contract: Contract,
    completion: Completion,
}

const HELD_FOREVER: Duration = Duration::from_secs(1);
const HALF_QUERY: Duration = Duration::from_millis(50);

fn answer_all(_: &PeerCommand, _: usize) -> SessionAction {
    SessionAction::Answer
}

fn hold_first_state(command: &PeerCommand, index: usize) -> SessionAction {
    match command {
        PeerCommand::QueryState { .. } if index == 0 => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

/// An import-moving forward drive queries each session first in the import
/// preflight and again in cohort admission, so its third query is the first
/// one inside the cohort transaction.
fn hold_third_state(command: &PeerCommand, index: usize) -> SessionAction {
    match command {
        PeerCommand::QueryState { .. } if index == 2 => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn stall_then_hold_state(command: &PeerCommand, index: usize) -> SessionAction {
    match (command, index) {
        (PeerCommand::QueryState { .. }, 0) => SessionAction::Stall,
        (PeerCommand::QueryState { .. }, 1) => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn hold_first_refresh(command: &PeerCommand, index: usize) -> SessionAction {
    match command {
        PeerCommand::SendRouteRefresh { .. } if index == 0 => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn stall_then_hold_refresh(command: &PeerCommand, index: usize) -> SessionAction {
    match (command, index) {
        (PeerCommand::SendRouteRefresh { .. }, 0) => SessionAction::Stall,
        (PeerCommand::SendRouteRefresh { .. }, 1) => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn hold_first_gshut(command: &PeerCommand, index: usize) -> SessionAction {
    match command {
        PeerCommand::UpdateGracefulShutdown { .. } if index == 0 => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn hold_first_revalidate(command: &PeerCommand, index: usize) -> SessionAction {
    match command {
        PeerCommand::RevalidateImport { .. } if index == 0 => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn hold_first_export_apply(command: &PeerCommand, index: usize) -> SessionAction {
    match command {
        PeerCommand::UpdateExportPolicy { .. } if index == 0 => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn fail_export_then_hold_state(command: &PeerCommand, index: usize) -> SessionAction {
    match (command, index) {
        (PeerCommand::UpdateExportPolicy { .. }, 0) => SessionAction::Fail,
        // After the import preflight's and cohort admission's queries.
        (PeerCommand::QueryState { .. }, 2) => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn hold_first_replay(command: &PeerCommand, index: usize) -> SessionAction {
    match command {
        PeerCommand::ReplayOutbound { .. } if index == 0 => SessionAction::Hold,
        _ => SessionAction::Answer,
    }
}

fn is_outbound_refresh(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::OperatorRefreshOutbound { .. })
}

fn is_installed_export_chain(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::QueryInstalledExportChain { .. })
}

fn is_prestage(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::PrepareExportPolicyDestination { .. })
}

fn is_cohort_replace(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::ReplacePeerExportPolicies { .. })
}

fn is_neighbor_snapshot(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::QueryNeighborRibSnapshots { .. })
}

fn is_authoritative_replace(update: &RibUpdate) -> bool {
    matches!(
        update,
        RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
    )
}

fn is_paced_apply(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::ApplyPacedExportPolicies { .. })
}

fn is_single_replace(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::ReplacePeerExportPolicy { .. })
}

fn is_restore(update: &RibUpdate) -> bool {
    matches!(
        update,
        RibUpdate::RestorePeerExportPoliciesAuthoritatively { .. }
    )
}

fn is_retained_stale(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::QueryPeerRetainedStale { .. })
}

fn is_owner_publication(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::PublishDampeningOwners { .. })
}

fn is_conditional_install(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::InstallConditionalAdvertisements { .. })
}

fn is_rib_barrier(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::QueryLocRibCount { .. })
}

fn is_peer_retention(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::QueryPeerRetention { .. })
}

fn is_update_group_snapshot(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::QueryUpdateGroupSnapshot { .. })
}

fn is_reevaluate(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::ReevaluatePeerExportPolicies { .. })
}

const FORWARD_COHORT: Drive = Drive::ForwardCohort {
    import_delta: false,
    cohort_reply: CohortReply::Committed,
};

/// One row per actor wait-helper call site, in source order.
const WAIT_SITES: &[WaitSite] = &[
    WaitSite {
        site: "policy.rs::qualify_rfc8212_import_transition",
        awaits: "PeerCommand::QueryState of the transitioning peer (preflight)",
        drive: Drive::Rfc8212Transition { established: true },
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::ImportApplied,
    },
    WaitSite {
        site: "policy.rs::query_peer_retained_stale",
        awaits: "RibUpdate::QueryPeerRetainedStale reply (preflight, down peer)",
        drive: Drive::Rfc8212Transition { established: false },
        rib: RibHold::Reply(is_retained_stale),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ImportApplied,
    },
    WaitSite {
        site: "policy.rs::qualify_import_changes",
        awaits: "PeerCommand::QueryState of each import-moving target (preflight)",
        drive: Drive::ForwardCohort {
            import_delta: true,
            cohort_reply: CohortReply::Committed,
        },
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::export_only_policy_cohort_mask",
        awaits: "PeerCommand::QueryState of each winning cohort member",
        drive: FORWARD_COHORT,
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::hot_apply_session_policy",
        awaits: "PeerCommand::UpdateExportPolicy / UpdateImportPolicy acknowledgement",
        drive: FORWARD_COHORT,
        rib: RibHold::None,
        session: hold_first_export_apply,
        additional_entry: None,
        window: Duration::from_millis(250),
        contract: Contract::Fenced {
            reason: "the session is mid-install: until it acknowledges, neither chain is \
                     provably running, so a snapshot row could not be attributed to a \
                     generation; bounded by PEER_POLICY_UPDATE_TIMEOUT attention time (500 ms), \
                     below the 2 s reader deadline",
        },
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::query_clean_session_state",
        awaits: "PeerCommand::QueryState, first probe",
        drive: Drive::ForwardWalk { clean: true },
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::query_clean_session_state",
        awaits: "PeerCommand::QueryState, bounded retry",
        drive: Drive::ForwardWalk { clean: true },
        rib: RibHold::None,
        session: stall_then_hold_state,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::prepare_cohort_destination",
        awaits: "RibUpdate::PrepareExportPolicyDestination reply (initial or resumed cohort)",
        drive: FORWARD_COHORT,
        rib: RibHold::Reply(is_prestage),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::try_apply_export_only_policy_cohort",
        awaits: "PeerCommand::QueryState after reasserting a failed member's import chain",
        drive: Drive::ForwardCohort {
            import_delta: true,
            cohort_reply: CohortReply::Committed,
        },
        rib: RibHold::None,
        session: fail_export_then_hold_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Fenced {
            reason: "failure path mid-unwind of one member: its prior chains were just \
                     reasserted and its Route Refresh debt is undecided; bounded by \
                     PEER_QUERY_TIMEOUT (100 ms), below the 2 s reader deadline",
        },
        completion: Completion::ExportRestored,
    },
    WaitSite {
        site: "policy.rs::dispatch_deferred_refresh",
        awaits: "PeerCommand::QueryState before the deferred Route Refresh (non-clean reload)",
        drive: Drive::ForwardCohort {
            import_delta: true,
            cohort_reply: CohortReply::Committed,
        },
        rib: RibHold::None,
        session: hold_third_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::await_export_policy_cohort_rib_reply",
        awaits: "RibUpdate::ReplacePeerExportPolicies reply (cohort transition)",
        drive: FORWARD_COHORT,
        rib: RibHold::Reply(is_cohort_replace),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    // Forward API entries share the SIGHUP owner's read admission.
    WaitSite {
        site: "policy.rs::await_export_policy_cohort_rib_reply",
        awaits: "RibUpdate::ReplacePeerExportPolicies reply (cohort transition)",
        drive: Drive::ApiPolicyImpact,
        rib: RibHold::Reply(is_cohort_replace),
        session: answer_all,
        additional_entry: Some("apply_policy_impact_snapshot forward API transaction"),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::await_export_policy_cohort_rib_reply",
        awaits: "RibUpdate::ReplacePeerExportPolicies reply (cohort transition)",
        drive: Drive::CatalogPolicyRefresh,
        rib: RibHold::Reply(is_cohort_replace),
        session: answer_all,
        additional_entry: Some("apply_policy_change_owned forward catalog refresh"),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    // This entry restores captured priors after API publication failed.
    // It is not the forward API transaction entry.
    WaitSite {
        site: "policy.rs::await_export_policy_cohort_rib_reply",
        awaits: "RibUpdate::ReplacePeerExportPolicies reply (cohort transition)",
        drive: Drive::ApiPublicationCompensation,
        rib: RibHold::Reply(is_cohort_replace),
        session: answer_all,
        additional_entry: Some(
            "PeerManagerCommand::RestoreResolvedPolicySnapshot publication-failure compensation",
        ),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    // Clean generation replay admits live reads. The failed hot-knob restore
    // counterexample in reload_generation keeps the owner's full fence.
    WaitSite {
        site: "policy.rs::prepare_cohort_destination",
        awaits: "RibUpdate::PrepareExportPolicyDestination reply (initial or resumed cohort)",
        drive: Drive::CompensatingReplay,
        rib: RibHold::LaterReply(is_prestage, 1),
        session: answer_all,
        additional_entry: Some(
            "apply_reload_generation unwind (compensating replay of the prior generation's \
             chains after a rejected session replace, no earlier restoration failure)",
        ),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportRestored,
    },
    WaitSite {
        site: "policy.rs::peer_policy_update_groups",
        awaits: "RibUpdate::QueryNeighborRibSnapshots send and reply (shared forward budget)",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Authoritative,
        },
        rib: RibHold::Reply(is_neighbor_snapshot),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::apply_export_policy_replacements_authoritatively",
        awaits: "RibUpdate::ReplacePeerExportPoliciesAuthoritatively send (full RIB channel)",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Authoritative,
        },
        rib: RibHold::Receiver(is_cohort_replace),
        session: answer_all,
        additional_entry: Some(
            "the batch wait parked at RIB admission: one shared-budget future covers the send \
             and the reply, so this is the reply row's call site",
        ),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::apply_export_policy_replacements_authoritatively",
        awaits: "RibUpdate::ReplacePeerExportPoliciesAuthoritatively send and reply (shared forward budget)",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Authoritative,
        },
        rib: RibHold::Reply(is_authoritative_replace),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::walk_paced_export_policies",
        awaits: "RibUpdate::ApplyPacedExportPolicies send and reply (shared forward budget)",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Paced,
        },
        rib: RibHold::Reply(is_paced_apply),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::replace_peer_export_policy_in_rib",
        awaits: "RibUpdate::ReplacePeerExportPolicy reply (authoritative walk step)",
        drive: Drive::ForwardRetryWalk,
        rib: RibHold::Reply(is_single_replace),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    // The rollback owner admits live peer-manager reads at both waits. The
    // RIB's general-query lane is a separate contract, not exercised here.
    WaitSite {
        site: "policy.rs::register_policy_rollback_rib",
        awaits: "rollback RestorePeerExportPoliciesAuthoritatively enqueue acknowledgement",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Rejected,
        },
        rib: RibHold::Receiver(is_cohort_replace),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportRestored,
    },
    WaitSite {
        site: "policy.rs::register_policy_rollback_rib",
        awaits: "the detached rollback task after its enqueue failed",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Rejected,
        },
        rib: RibHold::ExitAfter(is_cohort_replace),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Unreachable {
            why: "the JoinHandle is awaited only in the arm where the detached task already \
                  returned (its RIB send failed and dropped the acknowledgement), so the wait \
                  completes on the next poll: no constant bounds it and nothing can hold it",
        },
        completion: Completion::ExportRestored,
    },
    // The forward owner admits live reads through compensation. OLD was
    // adopted before the read; it is the original producer's receipt, not
    // a read of this manager, that can discharge the import obligation.
    WaitSite {
        site: "policy.rs::finish_ended_import",
        awaits: "the exited source's ordered ConfirmImportRollbackTeardown reply",
        drive: Drive::EndedImport,
        rib: RibHold::Reply(|update| {
            matches!(update, RibUpdate::ConfirmImportRollbackTeardown { .. })
        }),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::settle_retained_imports",
        awaits: "ordered EndRetainedThrough acknowledgement at policy commit",
        drive: Drive::RetainedImport,
        rib: RibHold::Reply(|update| matches!(update, RibUpdate::EndRetainedThrough { .. })),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    // Deliberately served together with the rollback enqueue row above.
    WaitSite {
        site: "policy.rs::restore_resolved_policies",
        awaits: "rollback RestorePeerExportPoliciesAuthoritatively aggregate reply",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Rejected,
        },
        rib: RibHold::Reply(is_restore),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportRestored,
    },
    // The retry shares the probe retry's allowance and its read admission.
    WaitSite {
        site: "policy.rs::send_policy_refresh",
        awaits: "PeerCommand::SendRouteRefresh, the rollback refresh's bounded retry",
        drive: Drive::ForwardCohort {
            import_delta: true,
            cohort_reply: CohortReply::Rejected,
        },
        rib: RibHold::None,
        session: stall_then_hold_refresh,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportRestored,
    },
    WaitSite {
        site: "policy.rs::send_policy_refresh",
        awaits: "PeerCommand::SendRouteRefresh after a committed RIB step",
        drive: Drive::ForwardCohort {
            import_delta: true,
            cohort_reply: CohortReply::Committed,
        },
        rib: RibHold::None,
        session: hold_first_refresh,
        additional_entry: Some("the forward refresh of a changed import chain"),
        window: Duration::from_millis(250),
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::revalidate_import_validation_dependents",
        awaits: "PeerCommand::RevalidateImport answers of every validation-dependent peer at \
                 once, and the Route Refresh any of them needs",
        drive: Drive::LocalRevalidation,
        rib: RibHold::None,
        session: hold_first_revalidate,
        additional_entry: None,
        window: Duration::from_millis(250),
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::soft_reset_import_validation_dependents",
        awaits: "RevalidateImport for kept input; for other dependents QueryState, then \
                 SendRouteRefresh of each Established one",
        drive: Drive::ValidationRefresh,
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Fenced {
            reason: "each probe or local replay request (at most 500 ms) and the \
                     refresh it admits (PEER_POLICY_UPDATE_TIMEOUT) run as one chain, 64 \
                     chains at once: at most one second per 64 dependents, so a read \
                     can wait past the 2 s reader deadline behind more than 128 of them; \
                     the readiness lane is drained after them",
        },
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::finish_dataset_import",
        awaits: "PeerCommand::ConfirmDownImport ordered RIB reply",
        drive: Drive::DatasetImportProof,
        rib: RibHold::None,
        session: |command, _| match command {
            PeerCommand::ConfirmDownImport { .. } => SessionAction::Hold,
            _ => SessionAction::Answer,
        },
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::reevaluate_dataset_exports_in",
        awaits: "RibUpdate::ReevaluatePeerExportPolicies reply",
        drive: Drive::DatasetGeneration { compensate: false },
        rib: RibHold::Reply(is_reevaluate),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "lifecycle.rs::restart_max_prefix_peers",
        awaits: "join_all of PeerCommand::Start sends to every due peer",
        drive: Drive::MaxPrefixRestart,
        rib: RibHold::None,
        session: answer_all,
        additional_entry: None,
        window: Duration::from_millis(250),
        contract: Contract::Fenced {
            reason: "every Start send shares one absolute PEER_LIFECYCLE_COMMAND_TIMEOUT \
                     deadline (500 ms) regardless of how many peers are due, below the 2 s \
                     reader deadline; the latch is consumed before the send, so a read would \
                     otherwise show a disabled peer whose restart is already committed",
        },
        completion: Completion::PeerEnabled,
    },
    WaitSite {
        site: "policy.rs::apply_runtime_policies_for_peer_key",
        awaits: "post-ACK authoritative state query after matching bookkeeping",
        drive: Drive::ForwardWalk { clean: false },
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: None,
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "policy.rs::apply_runtime_policies_for_peer_key",
        awaits: "honor_graceful_shutdown fan-out post-ACK state query",
        drive: Drive::HonorGracefulShutdown,
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: Some("SIGHUP honor_graceful_shutdown fan-out"),
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::apply_runtime_policies_for_peer_key",
        awaits: "honor_blackhole fan-out post-ACK state query",
        drive: Drive::HonorBlackhole,
        rib: RibHold::None,
        session: hold_first_state,
        additional_entry: Some("SIGHUP honor_blackhole fan-out"),
        window: HALF_QUERY,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::reevaluate_dataset_exports_in",
        awaits: "compensating dataset generation ReevaluatePeerExportPolicies reply",
        drive: Drive::DatasetGeneration { compensate: true },
        rib: RibHold::LaterReply(is_reevaluate, 1),
        session: answer_all,
        additional_entry: Some("dataset generation restoration after rejected session replacement"),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::reevaluate_dataset_exports_in",
        awaits: "full RIB channel before invalidating memberless tables without peer targets",
        drive: Drive::DatasetInvalidationCapacity,
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::reevaluate_dataset_exports_in",
        awaits: "full RIB channel capacity before dispatch",
        drive: Drive::DatasetExportCapacity {
            failed_restore: false,
        },
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::query_peer_retained_stale",
        awaits: "full RIB channel capacity before dispatch",
        drive: Drive::RetainedStaleCapacity,
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: Some("full RIB channel before retained-stale proof"),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::require_rib_room",
        awaits: "room in the RIB channel before an export edit's first effect",
        drive: Drive::ExportRoomCheck,
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: None,
        window: Duration::from_millis(200),
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::replace_peer_export_policy_in_rib",
        awaits: "full RIB channel capacity before dispatch",
        drive: Drive::ExportReplacementCapacity,
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: Some("full RIB channel before authoritative replacement"),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "policy.rs::reevaluate_dataset_exports_in",
        awaits: "dataset export capacity after an earlier failed restoration",
        drive: Drive::DatasetExportCapacity {
            failed_restore: true,
        },
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: Some("failed prior restoration keeps the shared capacity wait fenced"),
        window: HELD_FOREVER,
        contract: Contract::Fenced {
            reason: "earlier failed restoration can leave session and manager metadata inconsistent",
        },
        completion: Completion::Finished,
    },
    WaitSite {
        site: "lifecycle.rs::refresh_peer_outbound_in_rib",
        awaits: "RibUpdate::OperatorRefreshOutbound acknowledgement",
        drive: Drive::OutboundRefresh,
        rib: RibHold::Reply(is_outbound_refresh),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "generation.rs::set_export_reload_holds",
        // The hold changes only outbound admission. No session command is
        // outstanding, so reads can report the current live configuration.
        awaits: "RibUpdate::SetExportReloadHolds acknowledgement",
        drive: Drive::ExportHold,
        rib: RibHold::Reply(|update| matches!(update, RibUpdate::SetExportReloadHolds { .. })),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "generation.rs::await_config_publication",
        awaits: "the coordinator's rename and directory sync of the staged config file",
        drive: Drive::ConfigPublication,
        rib: RibHold::None,
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        // Every step has landed, so reads report the configuration the
        // sessions run.
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "lifecycle.rs::pace_ipv6_unlock",
        awaits: "the RIB's turn with the IPv6 table of the edit's last unlocked neighbor",
        drive: Drive::Ipv6UnlockPacing,
        rib: RibHold::Reply(is_installed_export_chain),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "mod.rs::await_session_sweep",
        awaits: "per-peer session commands of a lifecycle sweep, all at once (here the \
                 graceful-shutdown toggles)",
        drive: Drive::GracefulShutdown,
        rib: RibHold::None,
        session: hold_first_gshut,
        additional_entry: None,
        window: Duration::from_millis(250),
        contract: Contract::Fenced {
            reason: "until each command settles, sessions and manager bookkeeping can \
                     disagree. A single command per peer is sent to every peer at once and \
                     takes one 500 ms window; a chain per peer (a delete: up to 1.5 s) runs \
                     PEER_SHUTDOWN_CONCURRENCY at once, one chain window per 64 wedged \
                     sessions, so a read queued behind more than 64 wedged delete chains \
                     misses the 2 s reader deadline",
        },
        completion: Completion::Finished,
    },
    WaitSite {
        site: "lifecycle.rs::replay_outbound",
        awaits: "PeerCommand::ReplayOutbound scheduling acknowledgement",
        drive: Drive::OutboundReplay,
        rib: RibHold::None,
        session: hold_first_replay,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "configured_owners.rs::configured_owner_publication",
        awaits: "RibUpdate::PublishDampeningOwners acknowledgement (reload settlement)",
        drive: Drive::ConfiguredOwnerPublication,
        rib: RibHold::Reply(is_owner_publication),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "bfd.rs::commit_bfd_reload_with_ack",
        awaits: "BfdReloadCommand acknowledgement from the BFD actor",
        drive: Drive::BfdReload,
        rib: RibHold::None,
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    WaitSite {
        site: "conditional.rs::conditional_rib_request",
        awaits: "RibUpdate::InstallConditionalAdvertisements acknowledgement",
        drive: Drive::ConditionalInstall,
        rib: RibHold::Reply(is_conditional_install),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    // Capacity disable and owned enable share this helper and its fence.
    WaitSite {
        site: "dampening_control.rs::rib_control",
        awaits: "RibUpdate::QueryLocRibCount acknowledgement after capacity disable",
        drive: Drive::DampeningDisable,
        rib: RibHold::Reply(is_rib_barrier),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Fenced {
            reason: "capacity disable or owned enable is unacknowledged against the RIB block; \
                     bounded by RIB_REPLY_TIMEOUT",
        },
        completion: Completion::Finished,
    },
    // The two rows below re-enter `await_session_sweep` from the round pumps
    // this file's session-sweep inventory lists: what they hold is a RIB
    // reply the round polls beside its session waits.
    WaitSite {
        site: "mod.rs::await_session_sweep",
        awaits: "RibUpdate::QueryLocRibCount barrier after dynamic source retirement \
                 (notification round)",
        drive: Drive::DampeningRetirement,
        rib: RibHold::Reply(is_rib_barrier),
        session: answer_all,
        additional_entry: Some("notifications.rs::finish_notification_round"),
        window: HELD_FOREVER,
        contract: Contract::Fenced {
            reason: "the retiring dynamic peer is out of the peer table until the barrier \
                     decides whether it returns; the barrier is queued without waiting and \
                     its acknowledgement is bounded by RIB_REPLY_TIMEOUT (5 s)",
        },
        completion: Completion::DynamicRemoved,
    },
    WaitSite {
        site: "mod.rs::await_session_sweep",
        awaits: "RibUpdate::QueryPeerRetention reply (unbound interface-only reconcile round)",
        drive: Drive::UnboundRetention,
        rib: RibHold::Reply(is_peer_retention),
        session: answer_all,
        additional_entry: Some("unnumbered.rs::reconcile_unnumbered"),
        window: Duration::from_millis(250),
        contract: Contract::Fenced {
            reason: "the reply is one of the round's owned waits, polled beside other ports' \
                     session commands, so reads stay queued until the round settles; \
                     admission is a try_send and the reply shares the port's 500 ms window",
        },
        completion: Completion::Finished,
    },
    WaitSite {
        site: "update_group_plan.rs::query_update_group_snapshot",
        awaits: "RibUpdate::QueryUpdateGroupSnapshot reply (config transaction planning)",
        drive: Drive::UpdateGroupSnapshot,
        rib: RibHold::Reply(is_update_group_snapshot),
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::Finished,
    },
    // RIB mailbox admission waits for primary-lane capacity for as long as
    // the RIB runs: dropping an update would desynchronize the RIB, so no
    // constant bounds these waits. Each caller chooses its read admission;
    // a reply, where the update carries one, is awaited separately.
    WaitSite {
        site: "mod.rs::flush_deferred_rib_updates_in",
        awaits: "RibUpdate::PeerDown fence for a replaced unstoppable primary (full RIB channel)",
        drive: Drive::ReplacePrimary,
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: None,
        window: HELD_FOREVER,
        contract: Contract::Fenced {
            reason: "the replacement actor is installed but the old session is not yet \
                     unregistered, so the peer's session identity is mid-swap",
        },
        completion: Completion::Finished,
    },
    WaitSite {
        site: "mod.rs::flush_deferred_rib_updates_in",
        awaits: "RibUpdate::PeerDown fence for a capacity-blocked collision candidate",
        drive: Drive::DampeningDisable,
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: Some("disable_dampening_capacity pending-inbound fence"),
        window: HELD_FOREVER,
        contract: Contract::Fenced {
            reason: "the dampening source is mid-transition: the peer is disabled but the \
                     capacity disable is not yet acknowledged against the RIB block",
        },
        completion: Completion::Finished,
    },
    WaitSite {
        site: "mod.rs::flush_deferred_rib_updates_in",
        awaits: "a deleted neighbor's deferred PeerDeleted and ReleasePeer, before a new \
                 session at its label starts (full RIB channel)",
        drive: Drive::PeerRemoval,
        rib: RibHold::Capacity,
        session: answer_all,
        additional_entry: Some("admit_deferred_rib_updates_for"),
        window: HELD_FOREVER,
        contract: Contract::Fenced {
            reason: "the new session is not installed yet and the deleted neighbor's RIB \
                     cleanup has not been admitted",
        },
        completion: Completion::Finished,
    },
    WaitSite {
        site: "mod.rs::flush_deferred_rib_updates_in",
        awaits: "RibUpdate::ReplacePeerExportPolicies send (cohort transition, full RIB channel)",
        drive: FORWARD_COHORT,
        rib: RibHold::FullAfter(is_prestage),
        session: answer_all,
        additional_entry: Some("try_apply_export_only_policy_cohort transition send"),
        window: HELD_FOREVER,
        contract: Contract::Served,
        completion: Completion::ExportApplied,
    },
    WaitSite {
        site: "mod.rs::flush_deferred_rib_updates_in",
        awaits: "RibUpdate::DiscardPreparedExportPolicyDestination send (full RIB channel)",
        drive: Drive::ForwardCohort {
            import_delta: false,
            cohort_reply: CohortReply::Authoritative,
        },
        rib: RibHold::FullAfter(is_cohort_replace),
        session: answer_all,
        additional_entry: Some("discard_prepared_export_destination before the per-peer fallback"),
        window: HELD_FOREVER,
        contract: Contract::Fenced {
            reason: "the cohort transition did not commit: the caller is unwinding it or \
                     falling back to per-peer applies",
        },
        completion: Completion::ExportApplied,
    },
];

/// Shared hold point: a stub signals `held` when it parks the transaction and
/// resumes when the driver releases. Every stub of one row shares one gate.
#[derive(Clone)]
struct Gate {
    held: Arc<Notify>,
    release: tokio::sync::watch::Receiver<bool>,
    release_tx: Arc<tokio::sync::watch::Sender<bool>>,
}

impl Gate {
    fn new() -> Self {
        let (release_tx, release) = tokio::sync::watch::channel(false);
        Self {
            held: Arc::new(Notify::new()),
            release,
            release_tx: Arc::new(release_tx),
        }
    }

    async fn hold(&self) {
        self.held.notify_one();
        let mut release = self.release.clone();
        while !*release.borrow() {
            if release.changed().await.is_err() {
                break;
            }
        }
    }

    async fn held(&self) {
        self.held.notified().await;
    }

    fn release(&self) {
        let _ = self.release_tx.send(true);
    }
}

/// `capture` acknowledges a conditional-advertisement install; rows that
/// never install one pass `None`.
fn answer_rib(
    update: RibUpdate,
    cohort_reply: CohortReply,
    capture: Option<&ConditionalAdvertisementCapture>,
) {
    match update {
        RibUpdate::EndRetainedThrough { reply, .. } => {
            let _ = reply.send(rustbgpd_rib::RetainedEnd::Nothing);
        }
        RibUpdate::QueryInstalledExportChain { reply, .. } => {
            let _ = reply.send(None);
        }
        RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
            let _ = reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
        }
        RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
            let _ = reply.send(match cohort_reply {
                CohortReply::Committed => Ok(ExportPolicyCohortOutcome::Committed),
                CohortReply::Authoritative | CohortReply::Paced => Ok(
                    ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                        prepared_batch: None,
                    },
                ),
                CohortReply::Rejected => Err("test: cohort rejected".to_string()),
            });
        }
        RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } => {
            let _ = reply.send(Ok(if matches!(cohort_reply, CohortReply::Paced) {
                replacements
                    .iter()
                    .map(|replacement| replacement.peer)
                    .collect()
            } else {
                Vec::new()
            }));
        }
        RibUpdate::ApplyPacedExportPolicies {
            replacements,
            reply,
            ..
        } => {
            let _ = reply.send(Ok(rustbgpd_rib::PacedApplyOutcome {
                restored_sessions: Vec::new(),
                pending: Vec::new(),
                skipped: Vec::new(),
                applied: replacements.len(),
                cost: Some(rustbgpd_rib::PacedMemberCost::default()),
            }));
        }
        RibUpdate::ReplacePeerExportPolicy { reply, .. }
        | RibUpdate::RefreshPeerOutbound { reply, .. }
        | RibUpdate::OperatorRefreshOutbound { reply, .. }
        | RibUpdate::ReevaluatePeerExportPolicies { reply, .. } => {
            let _ = reply.send(Ok(()));
        }
        RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } => {
            let _ = reply.send(Ok(replacements
                .iter()
                .rev()
                .map(|replacement| PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: replacement.peer,
                })
                .collect()));
        }
        RibUpdate::QueryPeerRetainedStale { reply, .. } | RibUpdate::QueryLocRibCount { reply } => {
            let _ = reply.send(0);
        }
        RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. } => {
            let _ = reply.send(super::ungrouped_snapshot_response(peers));
        }
        RibUpdate::PublishDampeningOwners { reply, .. } => {
            let _ = reply.send(Ok(()));
        }
        RibUpdate::SetExportReloadHolds { reply, .. } => {
            let _ = reply.send(());
        }
        RibUpdate::InstallConditionalAdvertisements { reply, .. } => {
            let _ = reply.send(capture.expect("the row supplies a capture").clone());
        }
        RibUpdate::QueryUpdateGroupSnapshot { reply } => {
            let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot::default());
        }
        RibUpdate::QueryPeerRetention { reply, .. } => {
            let _ = reply.send(rustbgpd_rib::PeerRetention {
                stale_routes: 0,
                next_deadline: None,
            });
        }
        _ => {}
    }
}

/// A real RIB's capture of an empty install, for the stub to acknowledge with.
pub(super) async fn conditional_capture() -> ConditionalAdvertisementCapture {
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, mpsc::channel(1).1, None, None, BgpMetrics::new())
            .run(),
    );
    let (reply, capture) = oneshot::channel();
    rib_tx
        .send(RibUpdate::InstallConditionalAdvertisements {
            set: rustbgpd_rib::ConditionalAdvertisementSet::default(),
            prior_gates: std::collections::BTreeMap::new(),
            swapping_datasets: Vec::new(),
            reply,
        })
        .await
        .unwrap();
    let capture = capture.await.unwrap();
    rib.abort();
    capture
}

fn spawn_rib(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    gate: Gate,
    hold: RibHold,
    cohort_reply: CohortReply,
    capture: Option<ConditionalAdvertisementCapture>,
    filler: Option<mpsc::WeakSender<RibUpdate>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if matches!(hold, RibHold::Capacity) {
            gate.hold().await;
        }
        let mut armed = true;
        let mut skip = match hold {
            RibHold::LaterReply(_, skip) => skip,
            _ => 0,
        };
        while let Some(update) = recv_after_clean_restore_raw(&mut rib_rx).await {
            let matcher = match hold {
                RibHold::None | RibHold::Capacity => None,
                RibHold::Reply(matcher)
                | RibHold::LaterReply(matcher, _)
                | RibHold::Receiver(matcher)
                | RibHold::ExitAfter(matcher)
                | RibHold::FullAfter(matcher) => Some(matcher),
            };
            if !(armed && matcher.is_some_and(|matcher| matcher(&update))) {
                answer_rib(update, cohort_reply, capture.as_ref());
                continue;
            }
            if skip > 0 {
                skip -= 1;
                answer_rib(update, cohort_reply, capture.as_ref());
                continue;
            }
            armed = false;
            match hold {
                RibHold::Reply(..) | RibHold::LaterReply(..) => {
                    let gate = gate.clone();
                    let capture = capture.clone();
                    tokio::spawn(async move {
                        gate.hold().await;
                        answer_rib(update, cohort_reply, capture.as_ref());
                    });
                }
                RibHold::Receiver(_) => {
                    answer_rib(update, cohort_reply, capture.as_ref());
                    gate.hold().await;
                }
                RibHold::ExitAfter(_) => {
                    answer_rib(update, cohort_reply, capture.as_ref());
                    break;
                }
                RibHold::FullAfter(_) => {
                    // Fill the slot before answering, so the owner's next
                    // send cannot slip into it.
                    let (reply, _) = oneshot::channel();
                    filler
                        .as_ref()
                        .and_then(mpsc::WeakSender::upgrade)
                        .expect("the row supplies a filler sender")
                        .try_send(RibUpdate::QueryPeerRetainedStale {
                            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                            reply,
                        })
                        .expect("the matched command freed the only slot");
                    answer_rib(update, cohort_reply, capture.as_ref());
                    gate.hold().await;
                }
                RibHold::None | RibHold::Capacity => unreachable!("matched without a matcher"),
            }
        }
    })
}

fn command_kind(command: &PeerCommand) -> &'static str {
    match command {
        PeerCommand::QueryState { .. } => "QueryState",
        PeerCommand::UpdateExportPolicy { .. } => "UpdateExportPolicy",
        PeerCommand::UpdateImportPolicy { .. } => "UpdateImportPolicy",
        PeerCommand::SendRouteRefresh { .. } => "SendRouteRefresh",
        PeerCommand::QueryImportPolicyTermHits { .. } => "QueryImportPolicyTermHits",
        PeerCommand::ReplayOutbound { .. } => "ReplayOutbound",
        PeerCommand::RevalidateImport { .. } => "RevalidateImport",
        PeerCommand::UpdateGracefulShutdown { .. } => "UpdateGracefulShutdown",
        _ => "other",
    }
}

pub(super) fn answer_session(command: PeerCommand, addr: IpAddr, established: bool, fail: bool) {
    let failure = || {
        rustbgpd_transport::PeerCommandError::CommandFailed("test: injected failure".to_string())
    };
    match command {
        PeerCommand::QueryState { reply } => {
            let mut state = policy_test_peer_state(
                addr,
                if established {
                    SessionState::Established
                } else {
                    SessionState::Idle
                },
            );
            state.negotiated_session = established.then(|| test_negotiated_session(true));
            let _ = reply.send(state);
        }
        PeerCommand::UpdateExportPolicy { reply, .. }
        | PeerCommand::UpdateImportPolicy { reply, .. }
        | PeerCommand::ReplayOutbound { reply }
        | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
            let _ = reply.send(if fail { Err(failure()) } else { Ok(()) });
        }
        PeerCommand::SendRouteRefresh { reply, .. } => {
            let _ = reply.send(if fail {
                Err(failure())
            } else {
                Ok(rustbgpd_transport::RefreshAnswer::Requested)
            });
        }
        PeerCommand::UpdateRuntimeConfig { config, reply, .. } => {
            // A newly configured IPv6 next hop unlocks the withheld family,
            // which the session itself re-emits. In production that happens
            // only when the session came up while the next hop was absent,
            // so IPv6 unicast was withheld; this stub answers it for any
            // session whose update carries a next hop.
            let _ = reply.send(if fail {
                Err(failure())
            } else {
                Ok(config.local_ipv6_nexthop.is_some())
            });
        }
        PeerCommand::RevalidateImport { reply, .. } => {
            let _ = reply.send(if established {
                rustbgpd_transport::ImportRevalidation::Local {
                    refresh_families: Vec::new(),
                }
            } else {
                rustbgpd_transport::ImportRevalidation::NotEstablished
            });
        }
        PeerCommand::QueryImportPolicyTermHits { reply } => {
            let _ = reply.send(Some(ImportPolicyTermHits {
                generation: 1,
                evals: 0,
                eval_errors: 0,
                last_error: None,
                terms: Vec::new(),
            }));
        }
        _ => {}
    }
}

/// `parked`: the receiver holds at the gate before draining anything, with a
/// capacity of one so a pre-filled channel parks the next send.
fn spawn_session(
    addr: IpAddr,
    established: bool,
    gate: Gate,
    script: SessionScript,
    parked: bool,
) -> (PeerHandle, mpsc::Sender<PeerCommand>) {
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(if parked { 1 } else { 16 });
    let (publication, receiver) =
        tokio::sync::watch::channel(Some(installed_policy(1, Some(&PolicyChain::new(vec![])))));
    let commands = session_tx.clone();
    let task = tokio::spawn(async move {
        if parked {
            gate.hold().await;
        }
        let mut counts: HashMap<&'static str, usize> = HashMap::new();
        let mut stalled = Vec::new();
        let mut import_generation = 1;
        while let Some(command) = session_rx.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                break;
            }
            let index = counts.entry(command_kind(&command)).or_default();
            let seen = *index;
            *index += 1;
            let action = script(&command, seen);
            if matches!(action, SessionAction::Answer)
                && let PeerCommand::UpdateImportPolicy { policy, .. } = &command
            {
                import_generation += 1;
                publication
                    .send_replace(Some(installed_policy(import_generation, policy.as_deref())));
            }
            match action {
                SessionAction::Answer => answer_session(command, addr, established, false),
                SessionAction::Fail => answer_session(command, addr, established, true),
                SessionAction::Stall => stalled.push(command),
                SessionAction::Hold => {
                    let gate = gate.clone();
                    tokio::spawn(async move {
                        gate.hold().await;
                        answer_session(command, addr, established, false);
                    });
                }
            }
        }
        drop(publication);
        Ok(())
    });
    (
        PeerHandle::from_parts_with_import_policy_counters(session_tx, task, receiver),
        commands,
    )
}

pub(super) fn dataset_policy_chain() -> PolicyChain {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::{AsnSet, SetStore};

    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::new(DatasetHandle::new(
        "customers",
        DatasetKind::Asn,
        DatasetData::Asn(AsnSet::new([64500])),
    )));
    let compiled = RpolFile::parse(
        "dataset asn-set customers\npolicy p { term t { if route.origin-as in customers { accept } } }",
    )
    .expect("dataset policy parses")
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .expect("policy compiles")
    .expect("dataset binding is complete");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )])
}

/// Reload configs for the compensating replay: the candidate gives the two
/// matrix peers an export chain (a cohort) and changes a third, policy-free
/// neighbor's session-bound `remote_asn` (a replace, which is rejected); the
/// manager's prior config is the same neighbors without either. The rpol file
/// lives in a directory kept alive for the row.
fn reload_config(dir: &std::path::Path, candidate: bool) -> Config {
    let export = if candidate {
        "export_policy_chain = [\"members-out\"]"
    } else {
        ""
    };
    load_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = [{rpol:?}]

[[neighbors]]
address = "10.39.0.1"
remote_asn = 65002
{export}

[[neighbors]]
address = "10.39.0.2"
remote_asn = 65003
{export}

[[neighbors]]
address = "10.39.0.3"
remote_asn = {replaced_asn}
"#,
        rpol = dir.join("members.rpol").to_str().unwrap(),
        replaced_asn = if candidate { 65014 } else { 65004 },
    ))
}

pub(super) fn dataset_generation_config(dir: &std::path::Path) -> Config {
    let rpol = dir.join("members.rpol");
    let data = dir.join("customers.list");
    std::fs::write(&rpol, "dataset asn-set customers\npolicy members-out { term all { if route.origin-as in customers { accept } } }").unwrap();
    std::fs::write(&data, "64500\n").unwrap();
    let toml = format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = [{rpol:?}]
[policy.datasets.customers]
path = {data:?}
[[neighbors]]
address = "10.39.0.1"
remote_asn = 65002
import_policy_chain = ["members-out"]
export_policy_chain = ["members-out"]
[[neighbors]]
address = "10.39.0.2"
remote_asn = 65003
import_policy_chain = ["members-out"]
export_policy_chain = ["members-out"]
[[neighbors]]
address = "10.39.0.3"
remote_asn = 65004
"#,
        rpol = rpol.to_str().unwrap(),
        data = data.to_str().unwrap()
    );
    let path = dir.join("rustbgpd.toml");
    std::fs::write(&path, tier_authorized_uds_test_config(&toml)).unwrap();
    Config::load_with_diagnostics(path.to_str().unwrap()).unwrap()
}

fn replay_fixture(prior: &Config) -> Config {
    let dir = prior
        .policy
        .rpol_files
        .first()
        .and_then(|path| std::path::Path::new(path).parent())
        .expect("the prior config names the rpol directory")
        .to_path_buf();
    reload_config(&dir, true)
}

fn target(address: IpAddr, import: bool, export: bool) -> ResolvedPeerPolicy {
    ResolvedPeerPolicy {
        address,
        interface: None,
        vrf: None,
        import_policy: import.then(deny_policy_chain),
        export_policy: export.then(deny_policy_chain),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the matrix drives the real policy and dataset generation entries, including compensation"
)]
async fn drive(
    manager: &mut PeerManager,
    drive: Drive,
    peers: [IpAddr; 2],
    gate: &Gate,
) -> Result<(), String> {
    let (targets, clean) = match drive {
        Drive::ForwardCohort { import_delta, .. } => (
            peers
                .iter()
                .map(|&peer| target(peer, import_delta, true))
                .collect(),
            false,
        ),
        Drive::ForwardWalk { clean } => (vec![target(peers[0], false, true)], clean),
        Drive::ForwardRetryWalk => {
            manager
                .peers
                .get_mut(&key(peers[0]))
                .unwrap()
                .pending_export_apply = true;
            (vec![target(peers[0], false, true)], false)
        }
        Drive::Rfc8212Transition { .. } => (vec![target(peers[0], true, false)], false),
        Drive::ApiPolicyImpact | Drive::ApiPublicationCompensation => (
            peers
                .iter()
                .map(|&peer| target(peer, false, true))
                .collect(),
            false,
        ),
        Drive::CatalogPolicyRefresh
        | Drive::EndedImport
        | Drive::RetainedImport
        | Drive::HonorGracefulShutdown
        | Drive::HonorBlackhole
        | Drive::CompensatingReplay
        | Drive::ValidationRefresh
        | Drive::LocalRevalidation
        | Drive::DatasetImportProof
        | Drive::DatasetGeneration { .. }
        | Drive::RetainedStaleCapacity
        | Drive::ExportRoomCheck
        | Drive::ExportReplacementCapacity
        | Drive::DatasetInvalidationCapacity
        | Drive::DatasetExportCapacity { .. }
        | Drive::OutboundRefresh
        | Drive::ExportHold
        | Drive::Ipv6UnlockPacing
        | Drive::GracefulShutdown
        | Drive::OutboundReplay
        | Drive::MaxPrefixRestart
        | Drive::ConfiguredOwnerPublication
        | Drive::BfdReload
        | Drive::ConfigPublication
        | Drive::ConditionalInstall
        | Drive::UpdateGroupSnapshot
        | Drive::ReplacePrimary
        | Drive::DampeningDisable
        | Drive::DampeningRetirement
        | Drive::PeerRemoval
        | Drive::UnboundRetention => (Vec::new(), false),
    };
    match drive {
        Drive::ForwardCohort { .. }
        | Drive::ForwardWalk { .. }
        | Drive::ForwardRetryWalk
        | Drive::Rfc8212Transition { .. } => manager
            .apply_resolved_policy_snapshot_with_prestage_reads(
                targets,
                clean,
                OperatorReadAdmission::Served,
            )
            .await
            .map(drop)
            .map_err(|failure| failure.message),
        Drive::EndedImport => {
            super::dynamic_retention::ended_import::drive_wait_site(manager).await;
            Ok(())
        }
        Drive::RetainedImport => {
            super::dynamic_retention::drive_retained_import_wait(manager).await;
            Ok(())
        }
        Drive::ApiPolicyImpact => manager
            .apply_policy_impact_snapshot(targets, Vec::new())
            .await
            .map(drop)
            .map_err(|error| error.to_string()),
        Drive::HonorGracefulShutdown => manager
            .set_honor_graceful_shutdown(true, None)
            .await
            .map_err(|error| error.to_string()),
        Drive::HonorBlackhole => manager
            .set_honor_blackhole(true, None)
            .await
            .map_err(|error| error.to_string()),
        Drive::CatalogPolicyRefresh => {
            use rustbgpd_api::peer_types::{
                ConfigEvent, NamedPolicyDefinition, OwnedCatalogMutationOutcome,
            };

            manager.current_config.neighbors = peers
                .into_iter()
                .map(|peer| {
                    let mut neighbor = config_neighbor(peer, 65002);
                    neighbor.export_policy_chain = vec!["edge-export".to_string()];
                    neighbor
                })
                .collect();
            match manager
                .apply_policy_change_owned(
                    ConfigEvent::SetPolicy {
                        name: "edge-export".to_string(),
                        definition: NamedPolicyDefinition {
                            default_action: "deny".to_string(),
                            statements: Vec::new(),
                        },
                        ack: None,
                    },
                    None,
                )
                .await
            {
                OwnedCatalogMutationOutcome::Success => Ok(()),
                outcome => Err(format!("catalog mutation failed: {outcome:?}")),
            }
        }
        Drive::ApiPublicationCompensation => manager
            .restore_resolved_policy_snapshot(targets, false, OperatorReadAdmission::Served)
            .await
            .map(drop)
            .map_err(|failure| failure.message),
        Drive::CompensatingReplay => {
            let candidate = replay_fixture(&manager.current_config);
            let actions = plan_reload_peer_actions(&manager.current_config, &candidate)
                .map_err(|error| error.to_string())?;
            match Box::pin(manager.apply_reload_generation(
                candidate,
                actions,
                PreparedDatasetGeneration::default(),
            ))
            .await
            {
                ReloadGenerationOutcome::Applied(receipt) => Err(format!(
                    "the rejected session replace must unwind the generation: {receipt}"
                )),
                ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error: message, .. }) => Err(message),
                outcome => panic!("the replay must fully compensate: {outcome:?}"),
            }
        }
        Drive::ValidationRefresh => {
            manager
                .soft_reset_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(None))
                .await
        }
        Drive::LocalRevalidation => {
            manager
                .revalidate_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(
                    None,
                ))
                .await
        }
        Drive::DatasetImportProof => {
            let mut targets = vec![target(peers[0], true, false)];
            let candidate = manager.current_config.clone();
            // Releasing this read drops the proof. No candidate may take effect.
            let result = manager
                .prepare_dataset_dependents(&candidate, &["customers".into()], &mut targets)
                .await;
            assert!(matches!(result, Err(ref e) if e.contains("(import)")));
            assert!(manager.peers[&key(peers[0])].pending_refresh);
            Ok(())
        }
        Drive::DatasetGeneration { compensate } => {
            let dir = std::path::Path::new(&manager.current_config.policy.rpol_files[0])
                .parent()
                .unwrap();
            std::fs::write(dir.join("customers.list"), "64500\n64999\n").unwrap();
            let mut candidate = Config::load_with_diagnostics_and_staged_datasets(
                dir.join("rustbgpd.toml").to_str().unwrap(),
                &manager.current_config.policy.dataset_bindings,
            )
            .unwrap();
            if compensate {
                candidate.neighbors[2].remote_asn = 65014.into();
            }
            let staged =
                candidate.prepare_staged_datasets(&manager.current_config.policy.dataset_bindings);
            let prepared = staged
                .prepare_generation(&manager.current_config, &candidate)
                .unwrap();
            let actions = plan_reload_peer_actions(&manager.current_config, &candidate).unwrap();
            let outcome =
                Box::pin(manager.apply_reload_generation(candidate, actions, prepared)).await;
            assert!(
                if compensate {
                    matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_))
                } else {
                    matches!(outcome, ReloadGenerationOutcome::Applied(_))
                },
                "{outcome:?}"
            );
            Ok(())
        }
        Drive::RetainedStaleCapacity => manager.query_peer_retained_stale(
            &key(peers[0]), None, OperatorReadAdmission::Served).await.map(drop).map_err(|e| e.to_string()),
        Drive::ExportRoomCheck => {
            manager.begin_import_retention_scope();
            let room = manager.require_rib_room(OperatorReadAdmission::Served).await;
            manager.end_import_retention_scope(false).await.unwrap();
            room.map_err(|failure| failure.message)
        }
        Drive::ExportReplacementCapacity => manager.replace_peer_export_policy_in_rib(
            manager.rib_peer_of(&key(peers[0])), Some(deny_policy_chain()), None, None, OperatorReadAdmission::Served).await.map_err(|e| e.to_string()),
        Drive::DatasetInvalidationCapacity => manager
            .reevaluate_dataset_exports(Vec::new(), OperatorReadAdmission::Served, None)
            .await
            .map_err(|error| error.to_string()),
        Drive::DatasetExportCapacity { failed_restore } => manager.reevaluate_dataset_exports(
            peers.iter().copied().map(key).collect(), if failed_restore { OperatorReadAdmission::Fenced {
                reason: "an earlier failed restoration retains its fence while awaiting capacity",
            }} else { OperatorReadAdmission::Served }, None).await.map_err(|e| e.to_string()),
        Drive::MaxPrefixRestart => {
            manager.handle_due_max_prefix_restarts().await;
            Ok(())
        }
        Drive::OutboundRefresh => manager
            .refresh_outbound(key(peers[0]))
            .await
            .map_err(|error| error.to_string()),
        Drive::ExportHold => {
            let peer = key(peers[0]);
            let mut config = PeerManager::removed_peer_config(&peer, &manager.peers[&peer]);
            config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
            config.export_policy = Some(deny_policy_chain());
            manager.hot_update_peer_in_place(
                config,
                rustbgpd_transport::ImportPolicyInstall::Change,
                false,
                &mut super::super::policy::CleanStateQueryWindow::default(),
                OperatorReadAdmission::Served,
            ).await.map(drop).map_err(|error| error.to_string())
        }
        Drive::Ipv6UnlockPacing => {
            let peer = key(peers[0]);
            let mut config = PeerManager::removed_peer_config(&peer, &manager.peers[&peer]);
            config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
            let mut window = super::super::policy::CleanStateQueryWindow::default();
            window.ipv6_unlocked = Some(PeerId::from_addr(peers[1]));
            manager
                .hot_update_peer_in_place(
                    config,
                    rustbgpd_transport::ImportPolicyInstall::Change,
                    false,
                    &mut window,
                    OperatorReadAdmission::Served,
                )
                .await
                .map(drop)
                .map_err(|error| error.to_string())
        }
        Drive::GracefulShutdown => manager
            .set_graceful_shutdown(Some(key(peers[0])), true)
            .await
            .map_err(|error| error.to_string()),
        Drive::OutboundReplay => replay_outbound_result(manager, key(peers[0]))
            .await
            .map_err(|error| error.to_string()),
        Drive::ConfiguredOwnerPublication => {
            use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;
            let receipt = manager
                .configured_owner_publication(Publication::Begin)
                .await
                .map_err(|error| error.to_string())?;
            // A session capture keeps the RIB barrier; an unchanged roster
            // with no capture would settle without this wait.
            let asn = manager.current_config.global.asn;
            manager
                .configured_owner_admission_for_static(key(peers[0]), asn)
                .map_err(|error| format!("{error:?}"))?;
            let published = manager
                .configured_owner_publication(Publication::Publish(receipt))
                .await
                .map_err(|error| error.to_string())?;
            assert_eq!(published, receipt);
            Ok(())
        }
        Drive::ConfigPublication => {
            let (transaction, publication) = GenerationTransaction::new(false);
            let candidate = manager.current_config.clone();
            let publish = async {
                publication.ready.await.unwrap();
                gate.hold().await;
                publication.published.send(Ok(())).unwrap();
            };
            let apply = Box::pin(manager.apply_transaction_generation(candidate, transaction));
            match tokio::join!(apply, publish).0 {
                ReloadGenerationOutcome::Applied(_) => Ok(()),
                outcome => Err(format!("{outcome:?}")),
            }
        }
        Drive::BfdReload => {
            let coupling = manager.bfd_coupling.as_mut().unwrap();
            let mut replacement = bfd_session(peers[0]);
            replacement.revision = 1;
            coupling.pending = Some(std::collections::HashMap::from([(peers[0], replacement)]));
            coupling.reloading = true;
            manager.commit_bfd_reload(None).await
        }
        Drive::ConditionalInstall => {
            let set = rustbgpd_rib::ConditionalAdvertisementSet {
                definitions: Vec::new(),
                attachments: BTreeMap::from([(peers[0].into(), vec![Arc::from("backup")])]),
            };
            let prior = manager
                .install_conditional_advertisements(
                    set.clone(),
                    &[],
                    crate::peer_manager::conditional::ConditionalReplyWait::Owned,
                )
                .await
                .map_err(|error| error.to_string())?;
            assert!(prior.is_some());
            assert_eq!(manager.conditional_advertisements, set);
            Ok(())
        }
        Drive::DampeningRetirement => {
            let session_id = manager.peers[&key(peers[0])].session_id();
            manager
                .handle_session_notification(SessionNotification::BackToIdle {
                    session_id,
                    role: rustbgpd_transport::SessionRole::Primary,
                    peer_addr: peers[0],
                })
                .await;
            if manager.dampening_control_failed {
                Err("the retirement barrier went unacknowledged".to_owned())
            } else {
                Ok(())
            }
        }
        Drive::UpdateGroupSnapshot => manager.query_update_group_snapshot().await.map(drop),
        Drive::UnboundRetention => {
            manager.reconcile_unnumbered().await;
            Ok(())
        }
        Drive::ReplacePrimary => {
            manager.replace_unstoppable_primary(&key(peers[0]), true).await;
            Ok(())
        }
        Drive::DampeningDisable => {
            use rustbgpd_rib::update::{PeerSourceContext, ReceivedRouteSource};
            let admission = manager.peers[&key(peers[0])]
                .transport_config
                .dampening_admission
                .clone()
                .unwrap();
            let (asn, reason) = admission.capacity_failure().unwrap();
            let notice = rustbgpd_rib::dampening::DampeningCapacityNotice {
                source: ReceivedRouteSource {
                    peer: PeerId::from_addr(peers[0]),
                    session_id: 1,
                    peer_asn: Some(asn),
                    context: Some(Arc::new(PeerSourceContext {
                        exact_export_families: Vec::new(),
                        dampening_admission: Some(admission.clone()),
                        peer_interface: None,
                        accepted_dynamic_range: None,
                        route_server_client: false,
                    })),
                },
                reason,
            };
            match manager.disable_dampening_capacity(notice).await {
                rustbgpd_api::peer_types::OwnedDampeningControlOutcome::Applied => {
                    assert!(admission.capacity_disable_complete());
                    Ok(())
                }
                outcome => Err(format!("{outcome:?}")),
            }
        }
        Drive::PeerRemoval => {
            let removed = PeerKey::new(IpAddr::V4(Ipv4Addr::new(10, 39, 0, 9)), None, None);
            manager.reap_deleted_peer_metric_series_for_key(&removed);
            manager.admit_deferred_rib_updates_for(&removed).await;
            Ok(())
        }
    }
}

fn bfd_session(peer: IpAddr) -> crate::bfd_runtime::BfdSessionParams {
    crate::bfd_runtime::BfdSessionParams {
        revision: 0,
        peer,
        peer_label: peer.to_string(),
        peer_interface: String::new(),
        scope_id: None,
        destination: crate::bfd_runtime::bfd_destination(peer, None, false)
            .expect("global test peer destination"),
        desired_min_tx_us: 300_000,
        required_min_rx_us: 300_000,
        detect_mult: 3,
        strict: false,
        enabled: true,
        multihop: false,
        source: None,
    }
}

/// Attach BFD coupling for `peer` with a BFD actor stub that parks each
/// reload acknowledgement on `gate`.
fn attach_held_bfd_actor(manager: PeerManager, peer: IpAddr, gate: Gate) -> PeerManager {
    let (desired_tx, _desired_rx) =
        tokio::sync::watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    tokio::spawn(async move {
        while let Some(command) = reload_rx.recv().await {
            gate.hold().await;
            let acks = command
                .desired
                .sessions
                .iter()
                .filter(|params| params.enabled)
                .map(|params| crate::bfd_runtime::BfdStateChange {
                    scope_permit: None,
                    revision: params.revision,
                    peer: params.peer,
                    state: rustbgpd_bfd::SessionState::Down,
                    diagnostic: rustbgpd_bfd::Diagnostic::ControlDetectionTimeExpired,
                    remote_admin_down: false,
                    previous: None,
                })
                .collect();
            let _ = command.reply.send(acks);
        }
    });
    manager
        .with_bfd_coupling(
            desired_tx,
            state_rx,
            std::collections::HashMap::from([(peer, bfd_session(peer))]),
        )
        .with_bfd_reload(reload_tx)
}

async fn list_peers(
    operator_tx: &mpsc::Sender<EnqueuedOperatorQuery>,
) -> oneshot::Receiver<Vec<PeerInfo>> {
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    response
}

async fn has_peer_address(
    operator_tx: &mpsc::Sender<EnqueuedOperatorQuery>,
    address: IpAddr,
) -> oneshot::Receiver<bool> {
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::HasPeerAddress { address, reply }.into())
        .await
        .unwrap();
    response
}

#[expect(
    clippy::too_many_lines,
    reason = "one driver runs every row: setup, hold, probe, release, and completion stay together"
)]
async fn run(row: &WaitSite) {
    let site = row.site;
    let first = IpAddr::V4(Ipv4Addr::new(10, 39, 0, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 39, 0, 2));
    let gate = Gate::new();
    let cohort_reply = match row.drive {
        Drive::ForwardCohort { cohort_reply, .. } => cohort_reply,
        _ => CohortReply::Committed,
    };
    let rib_capacity = if matches!(
        row.rib,
        RibHold::Receiver(_) | RibHold::FullAfter(_) | RibHold::Capacity
    ) {
        1
    } else {
        16
    };
    let (rib_tx, rib_rx) = mpsc::channel(rib_capacity);
    let capture = if matches!(row.drive, Drive::ConditionalInstall) {
        Some(conditional_capture().await)
    } else {
        None
    };
    let rib = spawn_rib(
        rib_rx,
        gate.clone(),
        row.rib,
        cohort_reply,
        capture,
        Some(rib_tx.downgrade()),
    );
    if matches!(row.rib, RibHold::Capacity) {
        let (reply, _response) = oneshot::channel();
        rib_tx
            .try_send(RibUpdate::QueryPeerRetainedStale {
                peer: PeerId::from_addr(first),
                reply,
            })
            .unwrap();
        assert_eq!(rib_tx.capacity(), 0);
    }
    let (command_tx, command_rx) = mpsc::channel(16);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx)
    .with_readiness_queries(readiness_rx);

    let first_established = !matches!(
        row.drive,
        Drive::Rfc8212Transition { established: false } | Drive::DatasetImportProof
    );
    let parked = matches!(row.drive, Drive::MaxPrefixRestart);
    let (handle, first_commands) =
        spawn_session(first, first_established, gate.clone(), row.session, parked);
    insert_test_managed_peer_with_asn(&mut manager, first, 65002, handle, false);
    let (handle, _) = spawn_session(second, true, gate.clone(), answer_all, false);
    insert_test_managed_peer_with_asn(&mut manager, second, 65003, handle, false);
    let _unnumbered = if matches!(row.drive, Drive::UnboundRetention) {
        let (attached, channels) = Box::pin(super::unnumbered::attach_unbound_port(manager)).await;
        manager = attached;
        Some(channels)
    } else {
        None
    };
    let _rpol_dir = match row.drive {
        Drive::CompensatingReplay => {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("members.rpol"),
                "policy members-out { term all { set med 20; accept } }",
            )
            .unwrap();
            manager.replace_current_config(reload_config(dir.path(), false));
            let replaced = IpAddr::V4(Ipv4Addr::new(10, 39, 0, 3));
            let (handle, _) = spawn_session(replaced, true, gate.clone(), answer_all, false);
            insert_test_managed_peer_with_asn(&mut manager, replaced, 65004, handle, false);
            manager.inject_reconfigure_failures.insert(key(replaced), 0);
            Some(dir)
        }
        Drive::DatasetGeneration { compensate } => {
            let dir = tempfile::tempdir().unwrap();
            manager.replace_current_config(dataset_generation_config(dir.path()));
            for peer in [first, second] {
                let neighbor = manager
                    .current_config
                    .neighbors
                    .iter()
                    .find(|n| n.address == peer.to_string())
                    .unwrap();
                let resolved = manager.current_config.resolve_neighbor(neighbor).unwrap();
                let entry = manager.peers.get_mut(&key(peer)).unwrap();
                entry.import_policy = resolved.import_policy;
                entry.export_policy = resolved.export_policy;
            }
            let third = IpAddr::V4(Ipv4Addr::new(10, 39, 0, 3));
            let (handle, _) = spawn_session(third, true, gate.clone(), answer_all, false);
            insert_test_managed_peer_with_asn(&mut manager, third, 65004, handle, false);
            if compensate {
                manager.inject_reconfigure_failures.insert(key(third), 0);
            }
            Some(dir)
        }
        _ => None,
    };
    match row.drive {
        Drive::Rfc8212Transition { .. } => {
            manager.peers.get_mut(&key(first)).unwrap().import_policy =
                Some(crate::config::reserved_rfc8212_deny_chain(
                    crate::config::RFC8212_MISSING_IMPORT_POLICY,
                ));
        }
        // The rolled-back cohort restores an installed import chain, so the
        // sessions still publish import rows while its refresh is parked.
        Drive::ForwardCohort {
            import_delta: true,
            cohort_reply: CohortReply::Rejected,
        } => {
            for peer in [first, second] {
                manager.peers.get_mut(&key(peer)).unwrap().import_policy =
                    Some(distinct_deny_policy_chain(1));
            }
        }
        Drive::ValidationRefresh | Drive::LocalRevalidation => {
            for peer in [first, second] {
                manager.peers.get_mut(&key(peer)).unwrap().import_policy =
                    Some(validation_policy_chain(ImportValidationDependency::Rpki));
            }
        }
        Drive::DatasetImportProof => {
            let dependent = manager.peers.get_mut(&key(first)).unwrap();
            dependent.import_policy = Some(dataset_policy_chain());
            dependent.pending_refresh = true;
        }
        Drive::MaxPrefixRestart => {
            let session_id = manager.peers[&key(first)].session_id();
            let latched = manager.peers.get_mut(&key(first)).unwrap();
            latched.enabled = false;
            latched.max_prefix_restart_seconds = Some(1);
            assert!(manager.install_max_prefix_latch(
                key(first),
                session_id,
                "test: max-prefix".to_string(),
                Some(1),
            ));
            manager
                .max_prefix_latches
                .get_mut(&key(first))
                .unwrap()
                .deadline = Some(tokio::time::Instant::now());
            // Fill the parked session's single slot so the Start send parks.
            first_commands
                .try_send(PeerCommand::Start)
                .expect("the parked session channel has one free slot");
        }
        Drive::ForwardCohort { .. }
        | Drive::ForwardWalk { .. }
        | Drive::ForwardRetryWalk
        | Drive::EndedImport
        | Drive::RetainedImport
        | Drive::ApiPolicyImpact
        | Drive::CatalogPolicyRefresh
        | Drive::HonorGracefulShutdown
        | Drive::HonorBlackhole
        | Drive::ApiPublicationCompensation
        | Drive::CompensatingReplay
        | Drive::DatasetGeneration { .. }
        | Drive::RetainedStaleCapacity
        | Drive::ExportRoomCheck
        | Drive::ExportReplacementCapacity
        | Drive::DatasetInvalidationCapacity
        | Drive::DatasetExportCapacity { .. }
        | Drive::OutboundRefresh
        | Drive::ExportHold
        | Drive::Ipv6UnlockPacing
        | Drive::GracefulShutdown
        | Drive::OutboundReplay
        | Drive::ConfiguredOwnerPublication
        | Drive::ConditionalInstall
        | Drive::UpdateGroupSnapshot
        | Drive::ReplacePrimary
        | Drive::PeerRemoval
        | Drive::UnboundRetention => {}
        Drive::ConfigPublication => drop(manager.replace_current_config(load_test_config(
            "[global]\nasn = 65001\nrouter_id = '10.0.0.1'\nlisten_port = 1179\n\
             [global.telemetry]\nlog_format = 'json'\n\
             [[neighbors]]\naddress = '10.39.0.1'\nremote_asn = 65002\n\
             [[neighbors]]\naddress = '10.39.0.2'\nremote_asn = 65003\n",
        ))),
        Drive::DampeningRetirement => {
            let admission = Box::pin(super::dampening_control::wire_history_admission()).await;
            let retiring = manager.peers.get_mut(&key(first)).unwrap();
            retiring.is_dynamic = true;
            retiring.transport_config.dampening_admission = Some(admission);
            manager.dynamic_peer_count = 1;
        }
        Drive::BfdReload => {
            manager = attach_held_bfd_actor(manager, first, gate.clone());
        }
        Drive::DampeningDisable => {
            let admission = Box::pin(super::dampening_control::capacity_blocked_admission()).await;
            let (candidate, _) = spawn_session(first, false, gate.clone(), answer_all, false);
            let blocked = manager.peers.get_mut(&key(first)).unwrap();
            blocked.transport_config.dampening_admission = Some(admission);
            blocked.pending_inbound = Some(PendingInbound {
                recovery_reset: None,
                restart_reconnect: false,
                handle: candidate,
                session_id: 99,
            });
            manager.register_session(99, &key(first));
        }
    }

    let import_roster = manager.import_roster();
    let peers = [first, second];
    let drive_kind = row.drive;
    let drive_gate = gate.clone();
    let transaction = tokio::spawn(async move {
        let result = drive(&mut manager, drive_kind, peers, &drive_gate).await;
        (manager, result)
    });

    if let Contract::Unreachable { why } = row.contract {
        // Nothing can hold the site: prove the transaction passes through it
        // without a release.
        let (mut manager, result) = tokio::time::timeout(HELD_FOREVER, transaction)
            .await
            .unwrap_or_else(|_| {
                panic!("{site}: an unreachable site parked the transaction ({why})")
            })
            .unwrap();
        check_completion(row, &mut manager, result).await;
        drop(manager);
        rib.await.unwrap();
        return;
    }

    tokio::time::timeout(Duration::from_mins(5), gate.held())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{site}: the stub never parked the transaction on {}",
                row.awaits
            )
        });
    // Capacity rows call the exact helper directly; no earlier admitted
    // probe can satisfy the reads intended for its reserve wait.
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    let (mutation_reply, mut mutation_response) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::SyncExplainConfig {
            enabled: false,
            cache_size: 17,
            reject_retention_enabled: true,
            reject_retention_capacity: 1024,
            reply: mutation_reply,
        })
        .await
        .unwrap();
    let expected = match row.drive {
        Drive::DatasetGeneration { .. } | Drive::CompensatingReplay => 3,
        Drive::EndedImport => 4,
        _ => 2,
    };
    // Import statistics read the published roster at every site, served or
    // fenced: they never wait for the parked owner (ADR-0136).
    let rows = tokio::time::timeout(HALF_QUERY, roster_import_rows(&import_roster))
        .await
        .unwrap_or_else(|_| panic!("{site}: import stats waited for the parked owner"));
    if matches!(row.drive, Drive::EndedImport) {
        // The held producer really exited. Its roster read must fail promptly,
        // not return fabricated counters or wait for the manager to replay its exit.
        assert!(
            matches!(
                rows,
                Err(rustbgpd_transport::handle::ImportPolicyStatsError::SessionGone)
            ),
            "{site}: {rows:?}"
        );
    } else {
        // A session whose drive installed no import chain adds no row.
        assert!(
            matches!(&rows, Ok(rows) if !rows.is_empty() && rows.len() <= expected),
            "{site}: {rows:?}"
        );
    }
    let read_deadline = tokio::time::Instant::now() + row.window;
    let mut infos = list_peers(&operator_tx).await;
    let mut known = has_peer_address(&operator_tx, first).await;
    // Readiness is served at every parked site, fenced or not.
    let (reply, response) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::Ping { reply })
        .await
        .unwrap();
    tokio::time::timeout_at(read_deadline, response)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{site}: a readiness ping must be served while {} is awaited",
                row.awaits
            )
        })
        .unwrap();
    match row.contract {
        Contract::Served => {
            let infos = tokio::time::timeout_at(read_deadline, &mut infos)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{site}: a neighbor snapshot must be served while {} is awaited",
                        row.awaits
                    )
                })
                .unwrap();
            assert_eq!(infos.len(), expected, "{site}");
            let known = tokio::time::timeout_at(read_deadline, &mut known)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{site}: a peer lookup must be served while {} is awaited",
                        row.awaits
                    )
                })
                .unwrap();
            assert!(known, "{site}");
        }
        Contract::Fenced { reason } => {
            assert!(
                tokio::time::timeout(row.window, &mut infos).await.is_err(),
                "{site}: a neighbor snapshot was served while {} is awaited, but the row says \
                 the site is fenced ({reason}); flip the row if that is now intended",
                row.awaits
            );
            assert!(
                tokio::time::timeout(Duration::ZERO, &mut known)
                    .await
                    .is_err(),
                "{site}: a peer lookup was served at a fenced site"
            );
        }
        Contract::Unreachable { .. } => unreachable!(),
    }
    assert!(
        !transaction.is_finished(),
        "{site}: the transaction must still be parked on {}",
        row.awaits
    );

    assert!(
        matches!(
            mutation_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "{site}: queued mutation must remain behind its owner"
    );
    gate.release();
    let (mut manager, result) = tokio::time::timeout(Duration::from_mins(5), transaction)
        .await
        .unwrap_or_else(|_| panic!("{site}: the transaction did not complete after release"))
        .unwrap();
    check_completion(row, &mut manager, result).await;
    drop(operator_tx);
    drop(manager);
    rib.await.unwrap();
}

async fn check_completion(row: &WaitSite, manager: &mut PeerManager, result: Result<(), String>) {
    let site = row.site;
    let first = IpAddr::V4(Ipv4Addr::new(10, 39, 0, 1));
    if matches!(row.completion, Completion::DynamicRemoved) {
        assert!(result.is_ok(), "{site}: {result:?}");
        assert!(
            !manager.peers.contains_key(&key(first)),
            "{site}: the acknowledged barrier found no block, so the dynamic peer is removed"
        );
    }
    let first_peer = manager.peers.get(&key(first));
    let first_peer = || first_peer.expect("the first peer stays in the table");
    match row.completion {
        Completion::ExportApplied => {
            assert!(result.is_ok(), "{site}: {result:?}");
            assert_eq!(
                first_peer().export_policy,
                Some(if matches!(row.drive, Drive::CatalogPolicyRefresh) {
                    named_deny_policy_chain(&[Some("edge-export")])
                } else {
                    deny_policy_chain()
                }),
                "{site}"
            );
        }
        Completion::ImportApplied => {
            assert!(result.is_ok(), "{site}: {result:?}");
            assert_eq!(
                first_peer().import_policy,
                Some(deny_policy_chain()),
                "{site}"
            );
        }
        Completion::ExportRestored => {
            let error = result.expect_err(site);
            assert_eq!(first_peer().export_policy, None, "{site}: {error}");
            if let Contract::Unreachable { .. } = row.contract {
                assert!(
                    error.contains(
                        RuntimeConfigPolicyFailureCode::RollbackBatchUnavailable.as_str()
                    ),
                    "{site}: the failed-enqueue arm must report the unavailable batch: {error}"
                );
            }
        }
        Completion::Finished | Completion::DynamicRemoved => {
            assert!(result.is_ok(), "{site}: {result:?}");
        }
        Completion::PeerEnabled => {
            assert!(result.is_ok(), "{site}: {result:?}");
            assert!(
                first_peer().enabled,
                "{site}: the released Start must re-enable the peer"
            );
        }
    }
    for (_, managed) in manager.peers.drain() {
        let _ =
            tokio::time::timeout(Duration::from_secs(5), managed.into_parts().0.shutdown()).await;
    }
}

#[tokio::test(start_paused = true)]
async fn every_wait_site_honours_its_operator_read_contract() {
    for row in WAIT_SITES {
        tokio::time::timeout(Duration::from_mins(15), Box::pin(run(row)))
            .await
            .unwrap_or_else(|_| panic!("{}: the row did not complete", row.site));
    }
}

/// Every production source file of the module, keyed by file name, so a new
/// file cannot escape the source guards. `read_dir` is not recursive:
/// `tests/` holds only test drivers, which make no actor waits of their own.
fn peer_manager_sources() -> BTreeMap<String, String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/peer_manager");
    let mut sources = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|extension| extension == "rs") {
            let file = path.file_name().unwrap().to_str().unwrap().to_owned();
            sources.insert(file, std::fs::read_to_string(&path).unwrap());
        }
    }
    assert!(
        ["mod.rs", "policy.rs", "configured_owners.rs"]
            .iter()
            .all(|file| sources.contains_key(*file)),
        "the scan must cover the module's source files: {:?}",
        sources.keys()
    );
    sources
}

/// Each non-comment line paired with the name of its enclosing function.
fn lines_by_fn(source: &str) -> Vec<(&str, &str)> {
    let mut lines = Vec::new();
    let mut current = "<none>";
    for line in source.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().take(5).collect();
        if let Some(name) = tokens
            .iter()
            .position(|token| *token == "fn")
            .and_then(|position| tokens.get(position + 1))
        {
            current = name
                .split(['(', '<'])
                .next()
                .expect("split yields at least one piece");
        }
        lines.push((current, trimmed));
    }
    lines
}

/// Call sites of the wait helpers per enclosing function, excluding the
/// helper definitions themselves.
fn wait_call_sites(file: &str, source: &str) -> BTreeMap<String, usize> {
    const HELPERS: [&str; 2] = ["await_with_readiness", "await_with_readiness_budget"];
    let mut sites = BTreeMap::new();
    for (current, line) in lines_by_fn(source) {
        let calls = line.matches(".await_with_readiness").count();
        if calls > 0 && !HELPERS.contains(&current) {
            *sites.entry(format!("{file}::{current}")).or_default() += calls;
        }
    }
    sites
}

/// Functions with more RIB waits than wait-helper calls, the number of
/// unwrapped waits, and the reason each is safe. The run loop does not poll
/// the readiness lane while a RIB send or reply is awaited bare, so `/readyz`
/// goes unanswered for the whole wait.
const BARE_RIB_WAIT_FNS: &[(&str, usize, &str)] = &[
    (
        "bmp.rs::publish_bmp",
        1,
        "RIB switch future is polled in the main select alongside readiness, never awaited in a command",
    ),
    (
        "lifecycle.rs::run_outbound_refresher",
        2,
        "a detached task, not the actor: it waits for RIB acceptance and overlaps up to \
         eight bounded replay completion waits while the manager keeps serving readiness",
    ),
    (
        "configured_owners.rs::send_configured_owners",
        1,
        "returns the round trip to its callers: configured_owner_publication wraps it, and the \
         startup publication runs once, against a freshly started RIB, before the run loop \
         serves any readiness query",
    ),
    (
        "mod.rs::run",
        2,
        "the deferred-update drains, of the global RIB and of the VRFs' RIBs, are run-loop \
         select arms beside the readiness lane, never awaited inside a transaction",
    ),
    (
        "mod.rs::await_with_readiness",
        1,
        "the drain of the VRFs' deferred updates is a select arm beside the readiness lane",
    ),
    (
        "mod.rs::await_with_readiness_budget_and_walk",
        1,
        "the drain of the VRFs' deferred updates is a select arm beside the readiness lane",
    ),
    (
        "mod.rs::send_if_granted",
        1,
        "polls the deferred drain once with now_or_never and never waits",
    ),
    (
        "mod.rs::poll_send_oldest",
        1,
        "the deferred-update drain itself: only the run loop and the await_with_readiness \
         waits poll it, each as a select arm beside the readiness lane",
    ),
    (
        "mod.rs::defer_rib_update_in",
        1,
        "try_send never waits: a full mailbox defers the update, which the run loop sends as a \
         select branch beside the readiness lane, or the next flush sends under \
         await_with_readiness",
    ),
    (
        "policy.rs::admit_rib_command_before",
        1,
        "returns the admission to its caller: the authoritative batch and the paced walk await \
         it inside the step each runs under await_with_readiness, bounded by the walk's forward \
         deadline",
    ),
    (
        "policy.rs::restore_export_policies_in_rib",
        3,
        "not the actor: the body of the detached rollback task, which owns the clean restore, \
         the restore batch and each paced restore command to the end; the actor awaits the task under \
         await_with_readiness (restore_resolved_policies)",
    ),
    (
        "notifications.rs::defer_retired_session_down",
        1,
        "try_send never waits; a full lane transfers the exact retired owner's late end to the existing deferred FIFO",
    ),
    (
        "unnumbered.rs::query_peer_retention_until",
        1,
        "an owned round future: admission is immediate try_send and its reply shares the round deadline; reconcile_unnumbered polls it under await_session_sweep beside all other targets",
    ),
    (
        "unnumbered.rs::bind_port",
        1,
        "the neighbor's RebindPeer uses try_send before any other side effect and never \
         waits: a full mailbox returns with nothing applied, for its caller to retry or refuse",
    ),
    (
        "retained_dynamic.rs::check_due_retained_dynamic",
        1,
        "never awaited by the actor: the batched retention query and its reply run in a \
         spawned task, bounded by RETENTION_QUERY_TIMEOUT (5 s), whose answer the run loop \
         handles as its own event",
    ),
    (
        "snapshot.rs::query_bmp_peer_stats",
        1,
        "admission and reply share one PEER_QUERY_TIMEOUT (100 ms) deadline, joined with the \
         other BMP tick probes, inside the 200 ms readiness deadline",
    ),
    (
        "snapshot.rs::query_bmp_loc_rib_stats",
        1,
        "admission and reply share one PEER_QUERY_TIMEOUT (100 ms) deadline, joined with the \
         other BMP tick probes, inside the 200 ms readiness deadline",
    ),
];

/// Per function that mentions `rib_tx` or drives a deferred RIB update, how
/// many RIB waits it holds beyond its wait-helper calls: the textual shape
/// of a RIB send or round trip awaited bare. A deferred update's drain
/// (`send_oldest`) or reservation (`poll_reserve`) waits for mailbox room
/// like a send, without naming `rib_tx`. A function's waits are the larger of its `oneshot::channel`
/// replies and its direct `rib_tx` sends or reservations (a `rib_tx` line
/// with `.send(`, `.try_send(` or `.reserve` on it or on the next line).
/// This is a count, not a pairing. A function may hold more wrapped waits
/// than RIB waits (capacity reservations, session probes, or two waits for
/// one round trip), and each such spare wait can mask one bare wait added to
/// the same function.
fn bare_rib_wait_fns(file: &str, source: &str) -> BTreeMap<String, usize> {
    const SENDS: [&str; 3] = [".send(", ".try_send(", ".reserve"];
    const DEFERRED_SENDS: [&str; 2] = [".send_oldest(", ".poll_reserve("];
    let lines = lines_by_fn(source);
    let mut seen: BTreeMap<&str, (bool, usize, usize, usize)> = BTreeMap::new();
    for (index, &(current, line)) in lines.iter().enumerate() {
        let (rib, replies, sends, waits) = seen.entry(current).or_default();
        let next = lines.get(index + 1).map_or("", |&(_, next)| next);
        if DEFERRED_SENDS.iter().any(|send| line.contains(send)) {
            *rib = true;
            *sends += 1;
        } else if line.contains("rib_tx") {
            *rib = true;
            if SENDS
                .iter()
                .any(|send| line.contains(send) || next.starts_with(send))
            {
                *sends += 1;
            }
        }
        *replies += line.matches("oneshot::channel").count();
        *waits += line.matches("await_with_readiness").count();
    }
    seen.into_iter()
        .filter_map(|(current, (rib, replies, sends, waits))| {
            let bare = replies.max(sends).saturating_sub(waits);
            (rib && bare > 0).then(|| (format!("{file}::{current}"), bare))
        })
        .collect()
}

/// A RIB send or reply awaited outside `await_with_readiness*` must be
/// listed in `BARE_RIB_WAIT_FNS`, with its count and the reason it cannot
/// hold `/readyz` past its deadline. A second bare wait in a listed or
/// wrapped function raises its count unless a spare wrapped wait masks it
/// (see [`bare_rib_wait_fns`]). Stale entries fail too, so the list cannot
/// outlive its code.
#[test]
fn bare_rib_waits_are_listed_with_a_reason() {
    let found: BTreeMap<String, usize> = peer_manager_sources()
        .iter()
        .flat_map(|(file, source)| bare_rib_wait_fns(file, source))
        .collect();
    let listed: BTreeMap<String, usize> = BARE_RIB_WAIT_FNS
        .iter()
        .map(|(site, count, _)| ((*site).to_string(), *count))
        .collect();
    assert_eq!(
        found, listed,
        "a peer-manager function awaits a RIB send or reply without serving readiness (left: found in \
         the source, right: BARE_RIB_WAIT_FNS); run the wait under await_with_readiness with a \
         WAIT_SITES row, or list it with the reason it is bounded below the readiness deadline"
    );
}

/// A new actor wait-helper call site must get a row in `WAIT_SITES`
/// stating whether operator reads are served or fenced there, and why. Rows
/// that re-exercise a covered site through another entry point
/// (`additional_entry`) are not counted, so each site is keyed once.
#[test]
fn wait_site_table_covers_every_call_site() {
    let sources: BTreeMap<String, usize> = peer_manager_sources()
        .iter()
        .flat_map(|(file, source)| wait_call_sites(file, source))
        .collect();
    let mut table = BTreeMap::new();
    for row in WAIT_SITES
        .iter()
        .filter(|row| row.additional_entry.is_none())
    {
        *table.entry(row.site.to_string()).or_default() += 1_usize;
    }
    assert_eq!(
        sources, table,
        "every actor wait-helper call site needs exactly one WAIT_SITES row keyed by \
         file::enclosing_fn (left: call sites in the source, right: table rows); add a row \
         stating whether operator reads are served or fenced at the new site, and why"
    );
}

/// Every `await_session_sweep` call site by enclosing function, the number
/// of calls there, and what the sweep holds. Operator reads are fenced at
/// all of them (`mod.rs::await_session_sweep` has the behavioural row); a
/// new sweep must say here what it waits for, so a session wait routed
/// through the helper is still an inventoried wait.
const SESSION_SWEEP_SITES: &[(&str, usize, &str)] = &[
    (
        "dynamic.rs::reap_dynamic_peers_unbatched",
        1,
        "the bounded shutdowns of every reaped dynamic neighbor",
    ),
    (
        "inbound.rs::retire_primary_for_promotion",
        2,
        "one conditional retirement, 500 ms: a primary can answer QueryState during a \
         shared encode while holding the collision dump or GR close behind it",
    ),
    (
        "inbound.rs::keep_primary_established_since_idle",
        1,
        "one conditional collision dump of a primary just read as Idle, 500 ms",
    ),
    (
        "lifecycle.rs::apply_hot_update",
        1,
        "runtime knobs after any policy step, 500 ms including reply",
    ),
    (
        "mod.rs::dispatch_command",
        2,
        "ExplainImportPolicy or ListRejectedRoutes, 500 ms including reply; like a knob \
         update or rotation these can follow a reset that is still draining output",
    ),
    (
        "rotation.rs::preflight_tcp_ao_rotation",
        3,
        "one read-only plan: serial add, parallel select or delete; 500 ms send + 500 ms reply per session",
    ),
    (
        "rotation.rs::apply_tcp_ao_add_only",
        2,
        "each serial apply and the failed peer's sibling resets",
    ),
    (
        "rotation.rs::apply_tcp_ao_delete",
        2,
        "parallel deletion and affected cohort reset on failure",
    ),
    (
        "rotation.rs::apply_tcp_ao_selection",
        5,
        "parallel apply, observe and commit phases, plus cohort reset on apply or observation failure",
    ),
    (
        "lifecycle.rs::quiesce_retiring_session",
        1,
        "one retiring session's bounded collision dump and shutdown",
    ),
    (
        "lifecycle.rs::shutdown_handle_bounded",
        1,
        "one session's bounded shutdown",
    ),
    (
        "lifecycle.rs::bounce_dynamic_peers_recording",
        1,
        "concurrent, bounded stop or purge signals to dynamic members of the changed ranges",
    ),
    (
        "lifecycle.rs::purge_reset_for_delete",
        1,
        "the purge resets of every peer a delete batch removes",
    ),
    (
        "lifecycle.rs::retire_purged_candidates",
        1,
        "the bounded shutdowns of purged peers' pending candidates",
    ),
    (
        "lifecycle.rs::delete_detached_peers",
        1,
        "each deleted peer's pending-then-primary stop chain",
    ),
    (
        "lifecycle.rs::start_enabled_peer",
        1,
        "enable: Start admission on the existing primary, 500 ms",
    ),
    (
        "lifecycle.rs::disable_peer_inner",
        1,
        "operator disable: Stop admission after candidate retirement, 500 ms; reload polls once",
    ),
    (
        "lifecycle.rs::reset_peer",
        1,
        "administrative reset admission after candidate retirement, 500 ms",
    ),
    (
        "lifecycle.rs::soft_reset_in_reporting_delivery",
        1,
        "SoftResetTarget::send, 500 ms per family, including the on-wire reply",
    ),
    (
        "policy.rs::apply_runtime_policies_for_peer_key",
        2,
        "individual import and export installs, each 500 ms for admission and acknowledgement",
    ),
    (
        "policy.rs::hot_apply_session_policy",
        1,
        "the answer of a session that took the policy before the 500 ms deadline: it replies in \
         the same turn, without an await, or drops the reply when it exits",
    ),
    (
        "lifecycle.rs::set_graceful_shutdown",
        1,
        "the graceful-shutdown toggles of every targeted peer",
    ),
    (
        "notifications.rs::idle_primary_state_for_pending",
        1,
        "the Idle primary's state before a pending candidate is promoted, bounded by \
         PEER_QUERY_TIMEOUT (100 ms)",
    ),
    (
        "notifications.rs::finish_notification_round",
        1,
        "one notification round: every retiring peer's Stop and session joins under one 500 ms \
         window, and a dynamic source's RIB retirement barrier under RIB_REPLY_TIMEOUT",
    ),
    (
        "unnumbered.rs::shut_down_unless_established",
        1,
        "one bound session's conditional retirement (reconfigure and inbound rebind)",
    ),
    (
        "unnumbered.rs::reconcile_unnumbered",
        1,
        "one reconcile round: every port's state query, conditional retirement, retention \
         reply and delete stop chain, each port under its own 500 ms window",
    ),
    (
        "unnumbered.rs::learn_inbound_endpoint",
        1,
        "the bound session's state before an inbound connection may rebind the port",
    ),
];

fn session_sweep_call_sites(file: &str, source: &str) -> BTreeMap<String, usize> {
    let mut sites = BTreeMap::new();
    for (current, line) in lines_by_fn(source) {
        let calls = line.matches(".await_session_sweep(").count();
        if calls > 0 {
            *sites.entry(format!("{file}::{current}")).or_default() += calls;
        }
    }
    sites
}

#[test]
fn session_sweep_call_sites_are_listed() {
    let found: BTreeMap<String, usize> = peer_manager_sources()
        .iter()
        .flat_map(|(file, source)| session_sweep_call_sites(file, source))
        .collect();
    let listed: BTreeMap<String, usize> = SESSION_SWEEP_SITES
        .iter()
        .map(|(site, count, _)| ((*site).to_string(), *count))
        .collect();
    assert_eq!(
        found, listed,
        "an await_session_sweep call site is not in SESSION_SWEEP_SITES (left: call sites in \
         the source, right: listed); say what the new sweep waits for and how it is bounded"
    );
}

/// Functions with more session-command calls than wait-helper calls, the
/// number left over, and the enclosing wait or direct bound. While the
/// actor awaits a session command bare it serves no readiness query, and a
/// session that is slow to answer costs the whole command deadline.
const BARE_SESSION_WAIT_FNS: &[(&str, usize, &str)] = &[
    (
        "bmp.rs::advance_bmp",
        1,
        "session switches are polled in the main select alongside readiness, not awaited in the command",
    ),
    (
        "dampening_control.rs::disable_dampening_capacity",
        1,
        "direct abort and join of the pending candidate, not a command: cancellation \
         completes at the next suspension, with no wall-clock bound",
    ),
    (
        "inbound.rs::spawn_pending_inbound",
        1,
        "direct Start admission to the new candidate's empty queue, bounded by 500 ms",
    ),
    (
        "inbound.rs::close_silent_candidate",
        1,
        "spawn_pending_inbound asks an older candidate, 100 ms: it never Established, so it \
         has no output to drain",
    ),
    (
        "inbound.rs::handle_inbound_in",
        1,
        "direct 100 ms primary state query unless published Established without negotiated GR",
    ),
    (
        "inbound.rs::resolve_by_primary_state",
        1,
        "resolve_collision directly queries the primary after the candidate's OPEN, 100 ms",
    ),
    (
        "inbound.rs::claim_pending_inbound",
        1,
        "500 ms including reply, still before release_collision_hold: only a candidate \
         without a prior Established session, not the primary that can be encoding",
    ),
    (
        "inbound.rs::sync_promotion_candidate",
        4,
        "import, export, graceful shutdown and knobs before claim, 500 ms each. A candidate \
         holds KEEPALIVE at OpenConfirm: no PeerUp, export or replay yet; reset removes it",
    ),
    (
        "inbound.rs::activate_promoted_max_prefix_metrics",
        1,
        "500 ms for the newly promoted winner: activation itself releases the collision hold. \
         Buffered input can run before ack, but no old output drain precedes this command",
    ),
    (
        "inbound.rs::replace_with_inbound",
        1,
        "direct StartInbound admission to the new primary's empty queue, bounded by 500 ms",
    ),
    (
        "lifecycle.rs::send_max_prefix_start_before",
        1,
        "restart_max_prefix_peers joins all Start sends under await_with_readiness \
         with one shared 500 ms deadline",
    ),
    (
        "lifecycle.rs::stop_and_shutdown_handle_until",
        2,
        "replacement shutdown or ordinary Stop, under the same absolute deadline: \
         polled by the detached-peer sweep or the interface retirement round, \
         not awaited inline by the manager",
    ),
    (
        "lifecycle.rs::provision_new_peer_session",
        1,
        "direct Start admission to a newly provisioned peer's empty queue, bounded by 500 ms",
    ),
    (
        "lifecycle.rs::sync_owned_session_metrics",
        1,
        "500 ms on a newly spawned handle after Start, still inside the add: no earlier \
         manager reset or replacement to drain on that session",
    ),
    (
        "lifecycle.rs::shutdown_handle_until_owned",
        1,
        "an owned future: every caller polls it under await_session_sweep, alone \
         (shutdown_handle_bounded), in a fan-out, or inside a round's retirement",
    ),
    (
        "lifecycle.rs::request_outbound_refresh",
        1,
        "not a session: starts the detached outbound refresher",
    ),
    (
        "lifecycle.rs::send",
        1,
        "owned SoftResetTarget: soft_reset_in_reporting_delivery uses await_session_sweep, \
         policy retry and validation fan-out use readiness waits; 500 ms per family or \
         the caller's shorter remaining budget",
    ),
    (
        "mod.rs::dispatch_command",
        1,
        "shutdown is the unnumbered discovery actor, not a peer command",
    ),
    (
        "mod.rs::shutdown_managed_peer",
        1,
        "the stop of a prepared restart: one task per session while the daemon ends, \
         bounded by 500 ms like the ordinary stop beside it",
    ),
    (
        "notifications.rs::wait",
        2,
        "an owned future: the notification round polls each retirement's Stop, optional \
         collision dump, and join under await_session_sweep sharing one deadline",
    ),
    (
        "notifications.rs::replace_unstoppable_primary",
        1,
        "no command wait: aborts the session task and joins the cancellation, which \
         completes at the task's next suspension point",
    ),
    (
        "policy.rs::end_import_changed_retention_claim",
        1,
        "hot_apply_session_policy polls queue admission and reply together under \
         await_with_readiness_budget (500 ms); readiness is served, ordinary \
         operator reads stay fenced during the session step",
    ),
    (
        "policy.rs::run_local_validation_pass",
        1,
        "both validation fan-outs poll this owned future under await_with_readiness; \
         command and reply share PEER_POLICY_UPDATE_TIMEOUT, then any refresh has one more window",
    ),
    (
        "policy.rs::settle_retained_imports",
        1,
        "the live session send and retired registration's delivered wait are alternatives \
         in the same join_all under await_with_readiness; admission, teardown and RIB \
         replies share one batch deadline",
    ),
    (
        "policy.rs::try_apply_export_only_policy_cohort",
        4,
        "four owned installs and restores: hot_apply_session_policy uses await_with_readiness_budget \
         with 500 ms of actor attention per operation. The Prepare wait used to mask one here; \
         both initial and resumed Prepare now wait in prepare_cohort_destination",
    ),
    (
        "retained_dynamic.rs::check_due_retained_dynamic",
        1,
        "never awaited by the actor: RibRegistrationState::delivered (scanned because \
         handle.rs defines it) waits for a retired session's held hand-off inside the \
         spawned retention-query task, bounded by RETENTION_QUERY_TIMEOUT (5 s)",
    ),
    (
        "rotation.rs::apply_to_session",
        1,
        "apply_tcp_ao_add_only uses await_session_sweep per session, 500 ms send + 500 ms reply",
    ),
    (
        "rotation.rs::preflight_session",
        1,
        "serial visits inside the add preflight sweep, 500 ms send + 500 ms reply each",
    ),
    (
        "rotation.rs::preflight_selection_session",
        1,
        "parallel selection preflight sweep, 500 ms send + 500 ms reply",
    ),
    (
        "rotation.rs::apply_selection_session",
        1,
        "parallel selection apply sweep, 500 ms send + 500 ms reply",
    ),
    (
        "rotation.rs::observe_selection_session",
        1,
        "parallel selection observation sweep, 500 ms send + 500 ms reply",
    ),
    (
        "rotation.rs::commit_selection_session",
        1,
        "parallel selection commit sweep, 500 ms send + 500 ms reply",
    ),
    (
        "rotation.rs::preflight_delete_session",
        1,
        "parallel deletion preflight sweep, 500 ms send + 500 ms reply",
    ),
    (
        "rotation.rs::apply_delete_session",
        1,
        "parallel deletion apply sweep, 500 ms send + 500 ms reply",
    ),
    (
        "snapshot.rs::collect_session_states",
        1,
        "list_peers and the BMP tick join concurrent state queries with one 100 ms deadline",
    ),
    (
        "snapshot.rs::query_warm_checkpoint_capture",
        1,
        "shutdown capture joins concurrent tasks directly, 100 ms per task from its start; \
         answer_warm_checkpoint_capture cancels the whole capture on caller drop",
    ),
    (
        "snapshot.rs::get_peer_info",
        1,
        "GetPeerState directly queries one session, 100 ms for admission and reply",
    ),
    (
        "snapshot.rs::detach_list_peers",
        1,
        "immediate try_reserve_owned and permit send; complete_detached_list_peers waits \
         off the actor under the snapshot's shared 100 ms deadline",
    ),
    (
        "unnumbered.rs::wait",
        3,
        "owned futures: one port's state query or conditional retirement, polled by the \
         reconcile round under await_session_sweep",
    ),
    (
        "unnumbered.rs::query_peer_retention_until",
        1,
        "an owned round future: RibRegistrationState::delivered (scanned because handle.rs \
         defines it) waits for a held session end inside the round's timeout_at deadline, \
         and reconcile_unnumbered polls it under await_session_sweep beside all other targets",
    ),
    (
        "unnumbered.rs::shutdown",
        1,
        "not a session: stops the discovery actor at daemon shutdown",
    ),
    (
        "unnumbered.rs::add_port",
        1,
        "not a session: starts discovery on an interface",
    ),
    (
        "unnumbered.rs::sync_unnumbered_ports",
        1,
        "not a session: stops the discovery actor when the last neighbor is removed",
    ),
    (
        "unnumbered.rs::remove_port",
        1,
        "not a session: stops discovery on a removed interface",
    ),
    (
        "test_support.rs::resets_once_drained",
        1,
        "test-only: a test drains a fake session's queue before reading its reset log; \
         never runs on the actor",
    ),
];

/// The session handle's async commands, read from the transport crate so a
/// command added there is covered here without an edit.
fn session_command_names() -> Vec<String> {
    let handle = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/transport/src/handle.rs"),
    )
    .unwrap();
    let mut names: Vec<String> = handle
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("pub async fn "))
        .filter_map(|rest| rest.split(['(', '<']).next())
        // The notification receiver's `recv`, not a session command.
        .filter(|name| *name != "recv")
        .map(str::to_owned)
        .collect();
    names.sort();
    names.dedup();
    assert!(
        names.len() > 40 && names.iter().any(|name| name == "shutdown_until"),
        "the scan must read the session handle's commands: {names:?}"
    );
    names
}

/// Per function, the session-command calls beyond its wait-helper calls: the
/// textual shape of a session command awaited bare. A call is a handle
/// method (`.name(` or `::name(`) or a direct `PeerCommand` send. As with
/// [`bare_rib_wait_fns`] this is a count, not a pairing: a spare wrapped wait
/// can mask one bare wait added to the same function, and a method of
/// another type that shares a command's name is counted and listed as such.
fn bare_session_wait_fns(file: &str, source: &str, commands: &[String]) -> BTreeMap<String, usize> {
    let mut seen: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (current, line) in lines_by_fn(source) {
        let (calls, waits) = seen.entry(current).or_default();
        *calls += commands
            .iter()
            .map(|name| {
                line.matches(&format!(".{name}(")).count()
                    + line.matches(&format!("::{name}(")).count()
            })
            .sum::<usize>();
        if line.contains(".send(") && line.contains("PeerCommand::") {
            *calls += 1;
        }
        *waits += line.matches("await_session_sweep").count()
            + line.matches("await_with_readiness").count();
    }
    seen.into_iter()
        .filter_map(|(current, (calls, waits))| {
            let bare = calls.saturating_sub(waits);
            (bare > 0).then(|| (format!("{file}::{current}"), bare))
        })
        .collect()
}

/// A session command awaited outside `await_session_sweep` (or another wait
/// helper) must be listed in `BARE_SESSION_WAIT_FNS` with its count and the
/// enclosing wait or direct bound. Stale entries fail too.
#[test]
fn bare_session_waits_are_listed_with_a_reason() {
    let commands = session_command_names();
    let found: BTreeMap<String, usize> = peer_manager_sources()
        .iter()
        .flat_map(|(file, source)| bare_session_wait_fns(file, source, &commands))
        .collect();
    let listed: BTreeMap<String, usize> = BARE_SESSION_WAIT_FNS
        .iter()
        .map(|(site, count, _)| ((*site).to_string(), *count))
        .collect();
    assert_eq!(
        found, listed,
        "a peer-manager function awaits a session command without serving readiness (left: \
         found in the source, right: BARE_SESSION_WAIT_FNS); run the wait under \
         await_session_sweep, or list it with its caller and bound"
    );
}

/// Each session is healthy within its unchanged command/probe budget, but
/// their serial walk exceeds an operator RPC deadline. Probe the real owner
/// before the first acknowledgement, then require a complete read before
/// the walk ends and keep an ordinary mutation queued throughout.
#[expect(
    clippy::too_many_lines,
    reason = "one receipt keeps healthy serial sessions, held acknowledgement, read completion, and owner settlement together"
)]
async fn serial_policy_walk_serves_reads(drive_kind: Drive, preflight: bool) {
    let cohort = matches!(drive_kind, Drive::ForwardCohort { .. });
    let honor = matches!(
        drive_kind,
        Drive::HonorGracefulShutdown | Drive::HonorBlackhole
    );
    let count = if preflight { 32 } else { 8 };
    let gate = Gate::new();
    let (rib_tx, rib_rx) = mpsc::channel(16);
    let rib = spawn_rib(
        rib_rx,
        gate.clone(),
        RibHold::None,
        CohortReply::Committed,
        None,
        None,
    );
    let (command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx);
    let mut targets = Vec::new();
    let installs = Arc::new(AtomicUsize::new(0));
    for index in 0..count {
        let address = IpAddr::V4(Ipv4Addr::new(10, 39, 1, u8::try_from(index + 1).unwrap()));
        let (commands, mut receiver) = mpsc::channel::<PeerCommand>(16);
        let (publication, counters) =
            tokio::sync::watch::channel(Some(installed_policy(1, Some(&PolicyChain::new(vec![])))));
        let started = gate.held.clone();
        let installs = installs.clone();
        let task = tokio::spawn(async move {
            let mut import_generation = 1;
            while let Some(command) = receiver.recv().await {
                match command {
                    PeerCommand::Shutdown => break,
                    command @ PeerCommand::QueryState { .. } if preflight => {
                        started.notify_one();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            answer_session(command, address, true, false);
                        });
                    }
                    command @ (PeerCommand::UpdateImportPolicy { .. }
                    | PeerCommand::UpdateExportPolicy { .. }) => {
                        started.notify_one();
                        if !preflight {
                            tokio::time::sleep(Duration::from_millis(400)).await;
                        }
                        installs.fetch_add(1, Ordering::SeqCst);
                        if let PeerCommand::UpdateImportPolicy { policy, .. } = &command {
                            import_generation += 1;
                            publication.send_replace(Some(installed_policy(
                                import_generation,
                                policy.as_deref(),
                            )));
                        }
                        answer_session(command, address, true, false);
                    }
                    command => answer_session(command, address, true, false),
                }
            }
            drop(publication);
            Ok(())
        });
        insert_test_managed_peer(
            &mut manager,
            address,
            PeerHandle::from_parts_with_import_policy_counters(commands, task, counters),
            false,
        );
        if !preflight && !honor {
            manager.current_config.global.ebgp_requires_policy = Some(true);
            let entry = manager.peers.get_mut(&key(address)).unwrap();
            entry.rfc8212_external = true;
            entry.export_policy = Some(crate::config::reserved_rfc8212_deny_chain(
                crate::config::RFC8212_MISSING_EXPORT_POLICY,
            ));
        }
        if preflight && !cohort {
            manager.peers.get_mut(&key(address)).unwrap().import_policy =
                Some(crate::config::reserved_rfc8212_deny_chain(
                    crate::config::RFC8212_MISSING_IMPORT_POLICY,
                ));
        }
        targets.push(ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: (preflight && !cohort).then(deny_policy_chain),
            export_policy: (!preflight || cohort).then(|| {
                if cohort {
                    deny_policy_chain()
                } else {
                    distinct_deny_policy_chain(index)
                }
            }),
        });
    }
    let import_roster = manager.import_roster();
    let started = tokio::time::Instant::now();
    let transaction = tokio::spawn(async move {
        let result = if honor {
            drive(
                &mut manager,
                drive_kind,
                [targets[0].address, targets[1].address],
                &Gate::new(),
            )
            .await
        } else {
            manager
                .apply_resolved_policy_snapshot_with_prestage_reads(
                    targets,
                    false,
                    OperatorReadAdmission::Served,
                )
                .await
                .map(drop)
                .map_err(|failure| failure.message)
        };
        (manager, result)
    });
    gate.held().await;
    let (reply, mut mutation) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::SyncExplainConfig {
            enabled: false,
            cache_size: 17,
            reject_retention_enabled: true,
            reject_retention_capacity: 1024,
            reply,
        })
        .await
        .unwrap();
    let mut infos = list_peers(&operator_tx).await;
    if !preflight {
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut infos)
                .await
                .is_err(),
            "reads stay queued while the first session acknowledgement is held"
        );
        assert_eq!(installs.load(Ordering::SeqCst), 0);
    }
    let infos = tokio::time::timeout(READER_DEADLINE, infos)
        .await
        .expect("neighbor read finishes during the walk")
        .unwrap();
    assert_eq!(infos.len(), count);
    assert!(infos.iter().all(|info| !info.stale));
    if !preflight {
        assert_eq!(installs.load(Ordering::SeqCst), 1);
    }
    if !preflight && !honor {
        assert_eq!(
            infos
                .iter()
                .filter(|info| info.rfc8212_export_policy
                    == rustbgpd_api::peer_types::Rfc8212PolicyStatus::Present)
                .count(),
            1,
            "the acknowledged session and managed policy bookkeeping advance together before read service"
        );
    }
    let rows = tokio::time::timeout(READER_DEADLINE, roster_import_rows(&import_roster))
        .await
        .expect("complete import stats finish during the walk");
    assert!(matches!(rows, Ok(ref rows) if rows.len() == count));
    assert!(
        !transaction.is_finished(),
        "read must finish while the owner still walks"
    );
    assert!(matches!(
        mutation.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let (mut manager, result) = tokio::time::timeout(Duration::from_secs(20), transaction)
        .await
        .unwrap()
        .unwrap();
    result.expect("every session and RIB step succeeds");
    if honor {
        assert_eq!(installs.load(Ordering::SeqCst), count);
        assert!(if matches!(drive_kind, Drive::HonorBlackhole) {
            manager.current_config.global.honor_blackhole
        } else {
            manager.current_config.global.honor_graceful_shutdown
        });
        assert!(
            manager
                .peers
                .values()
                .all(|peer| peer.import_policy.is_some())
        );
    }
    assert!(
        started.elapsed() > READER_DEADLINE,
        "walk must exceed an operator deadline"
    );
    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
    drop(manager);
    rib.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn successful_hot_apply_walk_serves_reads_between_acknowledged_peers() {
    for drive in [Drive::ForwardWalk { clean: false }, FORWARD_COHORT] {
        serial_policy_walk_serves_reads(drive, false).await;
    }
}

#[tokio::test(start_paused = true)]
async fn successful_preflight_and_selection_walks_serve_reads_before_completion() {
    for drive in [Drive::ForwardWalk { clean: false }, FORWARD_COHORT] {
        serial_policy_walk_serves_reads(drive, true).await;
    }
}

#[tokio::test(start_paused = true)]
async fn honor_graceful_shutdown_fanout_serves_reads_between_acknowledged_peers() {
    serial_policy_walk_serves_reads(Drive::HonorGracefulShutdown, false).await;
}

#[tokio::test(start_paused = true)]
async fn honor_blackhole_fanout_serves_reads_between_acknowledged_peers() {
    serial_policy_walk_serves_reads(Drive::HonorBlackhole, false).await;
}

/// The session never answers a state query, so an admitted neighbor
/// snapshot spends its whole `PEER_QUERY_TIMEOUT` inside the owner's wait.
fn stall_state(command: &PeerCommand, _: usize) -> SessionAction {
    match command {
        PeerCommand::QueryState { .. } => SessionAction::Stall,
        _ => SessionAction::Answer,
    }
}

/// Advance to just before the owner's `deadline`, then admit a single-peer
/// read whose stalled session query carries the owner past it.
/// `GetPeerState` is always served in place, unlike a detached `ListPeers`.
async fn admit_snapshot_across_deadline(
    operator_tx: &mpsc::Sender<EnqueuedOperatorQuery>,
    peer: IpAddr,
    deadline: Duration,
) -> oneshot::Receiver<Option<PeerInfo>> {
    tokio::time::advance(deadline.saturating_sub(PEER_QUERY_TIMEOUT / 2)).await;
    let (reply, infos) = oneshot::channel();
    operator_tx
        .send(
            PeerManagerOperatorQuery::GetPeerState {
                peer: key(peer),
                reply,
            }
            .into(),
        )
        .await
        .unwrap();
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(PEER_QUERY_TIMEOUT * 3 / 4).await;
    infos
}

/// The retained-stale proof and the export replacement have a capacity
/// deadline only as steps of a policy walk, whose shared budget bounds them;
/// their single-peer step runs inside an owned hot update and waits for
/// capacity instead
/// (`inline_capacity_wait_outlives_rib_reply_timeout_and_then_dispatches`).
#[derive(Clone, Copy)]
enum CapacityStep {
    RetainedStale,
    ExportReplacement,
    DatasetExport,
}

#[tokio::test(start_paused = true)]
async fn expired_capacity_wait_finishes_its_admitted_read_without_late_dispatch() {
    for step in [
        CapacityStep::RetainedStale,
        CapacityStep::ExportReplacement,
        CapacityStep::DatasetExport,
    ] {
        let peer = PeerId::from_addr("10.39.3.1".parse::<IpAddr>().unwrap());
        let gate = Gate::new();
        let (mut manager, _) = rfc8212_status_manager();
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let (reply, _response) = oneshot::channel();
        rib_tx
            .try_send(RibUpdate::QueryPeerRetainedStale { peer, reply })
            .unwrap();
        manager.rib_tx = rib_tx;
        let (operator_tx, operator_rx) = mpsc::channel(4);
        manager = manager.with_operator_queries(operator_rx);
        let (handle, _) = spawn_session(peer.addr(), true, gate.clone(), stall_state, false);
        insert_test_managed_peer(&mut manager, peer.addr(), handle, false);
        let transaction = tokio::spawn(async move {
            let target = key(peer.addr());
            let mut walk = super::super::policy::LazyRibBudget::default();
            let reads = OperatorReadAdmission::Served;
            let result = match step {
                CapacityStep::RetainedStale => manager
                    .query_peer_retained_stale(&target, Some(&mut walk), reads)
                    .await
                    .map(drop)
                    .map_err(|error| error.to_string()),
                CapacityStep::ExportReplacement => manager
                    .replace_peer_export_policy_in_rib(
                        manager.rib_peer_of(&target),
                        Some(deny_policy_chain()),
                        None,
                        Some(&mut walk),
                        reads,
                    )
                    .await
                    .map_err(|error| error.to_string()),
                CapacityStep::DatasetExport => {
                    drive(
                        &mut manager,
                        Drive::DatasetExportCapacity {
                            failed_restore: false,
                        },
                        [peer.addr(), peer.addr()],
                        &Gate::new(),
                    )
                    .await
                }
            };
            (manager, result)
        });
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let deadline = match step {
            CapacityStep::DatasetExport => RIB_REPLY_TIMEOUT,
            CapacityStep::RetainedStale | CapacityStep::ExportReplacement => {
                RIB_BATCH_REPLY_TIMEOUT
            }
        };
        let infos = admit_snapshot_across_deadline(&operator_tx, peer.addr(), deadline).await;
        assert!(
            !transaction.is_finished(),
            "owner expiry must not abandon an admitted read"
        );
        assert!(matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::QueryPeerRetainedStale { .. })
        ));
        let infos = tokio::time::timeout(PEER_QUERY_TIMEOUT, infos)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(infos, Some(ref info) if info.stale));
        let (mut manager, result) = tokio::time::timeout(Duration::from_mins(5), transaction)
            .await
            .expect("an expired capacity wait returns")
            .unwrap();
        assert!(
            result.is_err(),
            "expired capacity must reject before dispatch"
        );
        assert!(matches!(
            rib_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        for (_, managed) in manager.peers.drain() {
            managed.into_parts().0.shutdown().await.unwrap().unwrap();
        }
    }
}

async fn registered_retry_rib(
    manager: &PeerManager,
    addr: IpAddr,
) -> (
    mpsc::Sender<RibUpdate>,
    mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (actual, inbox) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(
            inbox,
            mpsc::channel(1).1,
            None,
            None,
            manager.metrics.clone(),
        )
        .run(),
    );
    let client = super::policy_apply::register_rib_session(&actual, manager, addr, None).await;
    (actual, client, actor)
}

/// The single RIB command is already admitted when `GetPeerState` holds the
/// manager. Only a guarded OLD retry observed before its deadline earns credit;
/// even the rejected rows leave its real install intact.
#[tokio::test(start_paused = true)]
async fn original_export_credit_uses_its_deadline_after_admission() {
    assert_export_receipt_deadline(DeadlineExport::Original).await;
}

#[tokio::test(start_paused = true)]
async fn fresh_export_install_and_typed_absence_require_timely_receipts() {
    assert_export_receipt_deadline(DeadlineExport::Registered).await;
    assert_export_receipt_deadline(DeadlineExport::Absent).await;
}

#[derive(Clone, Copy, Debug)]
enum DeadlineExport {
    Original,
    Registered,
    Absent,
}

async fn remove_registered_writer(
    manager: &PeerManager,
    addr: IpAddr,
    actual: &mpsc::Sender<RibUpdate>,
) {
    let member = &manager.peers[&key(addr)];
    member
        .handle()
        .rib_registration_state()
        .send_test_lifecycle(
            actual,
            RibUpdate::PeerDown {
                peer: manager.rib_peer_of(&key(addr)),
                session_id: member.session_id(),
            },
        )
        .await
        .unwrap();
}

async fn assert_deadline_install(actual: &mpsc::Sender<RibUpdate>, peer: PeerId, absent: bool) {
    let (reply, installed) = oneshot::channel();
    actual
        .send(RibUpdate::QueryInstalledExportChain { peer, reply })
        .await
        .unwrap();
    assert_eq!(
        installed
            .await
            .unwrap()
            .and_then(|installed| installed.chain),
        (!absent).then(|| deny_policy_chain().compiled_shared())
    );
}

async fn advance_to_millis(start: tokio::time::Instant, ms: u64) {
    tokio::time::advance(
        (start + Duration::from_millis(ms)).saturating_duration_since(tokio::time::Instant::now()),
    )
    .await;
}

async fn assert_export_receipt_deadline(kind: DeadlineExport) {
    // Milliseconds after the operator read begins, 50 ms before expiry.
    for (reply_at, resume_at, timely) in [
        (Some(40), 40, true),
        (Some(50), 50, false),
        (Some(51), 51, false),
        (Some(40), 51, false),
        (None, 51, false),
    ] {
        let (mut manager, _) = rfc8212_status_manager();
        let addr = "10.39.3.5".parse::<IpAddr>().unwrap();
        let gate = Gate::new();
        let (handle, _) = spawn_session(addr, true, gate.clone(), hold_first_state, false);
        insert_test_managed_peer(&mut manager, addr, handle, false);
        let (actual, _client, actor) = registered_retry_rib(&manager, addr).await;
        let member = &manager.peers[&key(addr)];
        let peer = manager.rib_peer_of(&key(addr));
        let original = member
            .handle()
            .capture_export_registration(peer, member.session_id())
            .unwrap();
        let absent = matches!(kind, DeadlineExport::Absent);
        if absent {
            remove_registered_writer(&manager, addr, &actual).await;
        }
        let (send, mut received) = mpsc::channel(1);
        manager.rib_tx = send;
        let (operator, reads) = mpsc::channel(1);
        manager = manager.with_operator_queries(reads);
        let start = tokio::time::Instant::now();
        let operation = tokio::spawn(async move {
            let mut walk = super::super::policy::LazyRibBudget::default();
            manager
                .replace_peer_export_policy_in_rib(
                    peer,
                    Some(deny_policy_chain()),
                    matches!(kind, DeadlineExport::Original).then_some(&original),
                    Some(&mut walk),
                    OperatorReadAdmission::Served,
                )
                .await
        });
        let mut command = received.recv().await.unwrap();
        let RibUpdate::ReplacePeerExportPolicy { reply, .. } = &mut command else {
            panic!("replacement not admitted")
        };
        let (real, applied) = oneshot::channel();
        let mut caller = Some(std::mem::replace(reply, real));
        let read_at = start + RIB_BATCH_REPLY_TIMEOUT - Duration::from_millis(50);
        tokio::time::sleep_until(read_at).await;
        let (reply, row) = oneshot::channel();
        operator
            .send(
                PeerManagerOperatorQuery::GetPeerState {
                    peer: key(addr),
                    reply,
                }
                .into(),
            )
            .await
            .unwrap();
        gate.held().await;
        if let Some(ms) = reply_at {
            advance_to_millis(read_at, ms).await;
        }
        actual.send(command).await.unwrap();
        let receipt = applied.await.unwrap();
        assert_eq!(
            matches!(receipt, Err(rustbgpd_rib::RibCommandError::NotFound(_))),
            absent
        );
        if reply_at.is_some() {
            caller.take().unwrap().send(receipt).unwrap();
        }
        advance_to_millis(read_at, resume_at).await;
        assert!(
            !operation.is_finished(),
            "admitted GetPeerState must finish"
        );
        gate.release();
        assert!(!row.await.unwrap().unwrap().stale);
        let result = operation.await.unwrap();
        match (timely, absent, result) {
            (true, true, Err(rustbgpd_rib::RibCommandError::NotFound(_)))
            | (true, false, Ok(())) => {}
            (false, _, Err(error)) => assert!(error.to_string().contains("budget"), "{error}"),
            (_, _, result) => panic!("{kind:?} {reply_at:?}/{resume_at}: {result:?}"),
        }
        drop(caller);
        assert_deadline_install(&actual, peer, absent).await;
        actor.abort();
    }
}

/// The single-peer export replacement runs only inside an owned hot update,
/// whose settlement owner bounds it, and a miss there fences. So with no
/// walk budget it waits for capacity past `RIB_REPLY_TIMEOUT` rather than
/// refusing, and dispatches once the mailbox drains.
#[tokio::test(start_paused = true)]
async fn inline_capacity_wait_outlives_rib_reply_timeout_and_then_dispatches() {
    let peer = "10.39.3.3".parse::<IpAddr>().unwrap();
    let gate = Gate::new();
    let (mut manager, _) = rfc8212_status_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let (reply, _response) = oneshot::channel();
    rib_tx
        .try_send(RibUpdate::QueryPeerRetainedStale {
            peer: PeerId::from_addr(peer),
            reply,
        })
        .unwrap();
    manager.rib_tx = rib_tx;
    let (handle, _) = spawn_session(peer, true, gate.clone(), stall_state, false);
    insert_test_managed_peer(&mut manager, peer, handle, false);
    let transaction = tokio::spawn(async move {
        let result = manager
            .replace_peer_export_policy_in_rib(
                manager.rib_peer_of(&key(peer)),
                Some(deny_policy_chain()),
                None,
                None,
                OperatorReadAdmission::Served,
            )
            .await;
        (manager, result)
    });
    tokio::time::sleep(RIB_REPLY_TIMEOUT + Duration::from_millis(1)).await;
    assert!(
        !transaction.is_finished(),
        "the owned step still waits for capacity"
    );
    assert!(matches!(
        recv_after_clean_restore(&mut rib_rx).await,
        Some(RibUpdate::QueryPeerRetainedStale { .. })
    ));
    let Some(RibUpdate::ReplacePeerExportPolicy { reply, .. }) =
        recv_after_clean_restore(&mut rib_rx).await
    else {
        panic!("the replacement dispatches once capacity returns");
    };
    reply.send(Ok(())).unwrap();
    let (mut manager, result) = tokio::time::timeout(Duration::from_mins(1), transaction)
        .await
        .expect("the replacement completes once the RIB answers")
        .unwrap();
    result.unwrap();
    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

/// The single-peer retained-stale proof (an owned hot update's RFC 8212
/// qualification) waits for the RIB's answer past `RIB_REPLY_TIMEOUT`
/// instead of failing the update, which would fence its owner.
#[tokio::test(start_paused = true)]
async fn inline_retained_stale_proof_waits_past_rib_reply_timeout() {
    let peer = "10.39.3.4".parse::<IpAddr>().unwrap();
    let gate = Gate::new();
    let (mut manager, _) = rfc8212_status_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    manager.rib_tx = rib_tx;
    let (handle, _) = spawn_session(peer, true, gate.clone(), stall_state, false);
    insert_test_managed_peer(&mut manager, peer, handle, false);
    let transaction = tokio::spawn(async move {
        let result = manager
            .query_peer_retained_stale(&key(peer), None, OperatorReadAdmission::Served)
            .await
            .map_err(|error| error.to_string());
        (manager, result)
    });
    let Some(RibUpdate::QueryPeerRetainedStale { reply, .. }) =
        recv_after_clean_restore(&mut rib_rx).await
    else {
        panic!("the proof dispatches");
    };
    tokio::time::sleep(RIB_REPLY_TIMEOUT + Duration::from_millis(1)).await;
    let _ = reply.send(3);
    let (mut manager, result) = tokio::time::timeout(Duration::from_mins(1), transaction)
        .await
        .expect("the proof completes once the RIB answers")
        .unwrap();
    assert_eq!(result, Ok(3));
    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

/// A dispatched dataset re-evaluation is uncancellable RIB work. Its reply
/// is awaited to completion while reads are served, however long the
/// full-table work takes; no five-second timer may report it ambiguous.
#[tokio::test(start_paused = true)]
async fn dataset_reply_waits_for_completion_past_rib_reply_timeout() {
    let peer = "10.39.3.2".parse::<IpAddr>().unwrap();
    let gate = Gate::new();
    let (mut manager, _) = rfc8212_status_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    manager.rib_tx = rib_tx;
    let (operator_tx, operator_rx) = mpsc::channel(4);
    manager = manager.with_operator_queries(operator_rx);
    let (handle, _) = spawn_session(peer, true, gate.clone(), stall_state, false);
    insert_test_managed_peer(&mut manager, peer, handle, false);
    let transaction = tokio::spawn(async move {
        let result = manager
            .reevaluate_dataset_exports(vec![key(peer)], OperatorReadAdmission::Served, None)
            .await;
        (manager, result)
    });
    let RibUpdate::ReevaluatePeerExportPolicies { reply, .. } =
        recv_after_clean_restore(&mut rib_rx).await.unwrap()
    else {
        panic!("expected actual dataset reevaluation dispatch")
    };
    let infos = admit_snapshot_across_deadline(&operator_tx, peer, RIB_REPLY_TIMEOUT).await;
    assert!(
        tokio::time::timeout(PEER_QUERY_TIMEOUT, infos)
            .await
            .unwrap()
            .is_ok(),
        "the owner serves an admitted read while the RIB works"
    );
    tokio::time::advance(RIB_REPLY_TIMEOUT * 120).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(
        !transaction.is_finished(),
        "accepted RIB work is awaited to completion, not timed out"
    );
    reply.send(Ok(())).unwrap();
    let (mut manager, result) = transaction.await.unwrap();
    assert!(result.is_ok(), "accepted re-evaluation completes");
    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

// ---------------------------------------------------------------------------
// Detached neighbor snapshots at transaction waits (ADR-0132, 2026-10-10
// amendment). Paused time: every step is a channel handshake, and nothing
// awaits an idle runtime while a session reply is held, so the 100 ms query
// deadline cannot elapse unless a test means it to.

/// A session whose commands the test observes in dequeue order. While
/// `hold` is set, the task hands each command to the test and dequeues the
/// next one only after the test resumes it; otherwise it answers normally.
struct ObservedSession {
    commands: mpsc::Sender<PeerCommand>,
    observed: mpsc::UnboundedReceiver<(PeerCommand, oneshot::Sender<()>)>,
    hold: Arc<AtomicBool>,
}

impl ObservedSession {
    fn queued(&self) -> usize {
        self.commands.max_capacity() - self.commands.capacity()
    }
}

fn spawn_observed_session(addr: IpAddr, capacity: usize) -> (PeerHandle, ObservedSession) {
    let (commands, mut rx) = mpsc::channel::<PeerCommand>(capacity);
    let (observed_tx, observed) = mpsc::unbounded_channel();
    let hold = Arc::new(AtomicBool::new(false));
    let task_hold = Arc::clone(&hold);
    let (publication, receiver) =
        tokio::sync::watch::channel(Some(installed_policy(1, Some(&PolicyChain::new(vec![])))));
    let task = tokio::spawn(async move {
        // The installed-policy publication lives as long as the session.
        let _publication = publication;
        while let Some(command) = rx.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                break;
            }
            if task_hold.load(Ordering::SeqCst) {
                let (resume, resumed) = oneshot::channel();
                if observed_tx.send((command, resume)).is_err() {
                    break;
                }
                let _ = resumed.await;
            } else {
                answer_session(command, addr, true, false);
            }
        }
        Ok(())
    });
    (
        PeerHandle::from_parts_with_import_policy_counters(commands.clone(), task, receiver),
        ObservedSession {
            commands,
            observed,
            hold,
        },
    )
}

const DETACH_FIRST: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 41, 0, 1));
const DETACH_SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 41, 0, 2));

/// A manager with two observed sessions and an operator lane of
/// `operator_capacity` (the detached-snapshot limit).
fn detach_fixture(
    rib_tx: mpsc::Sender<RibUpdate>,
    operator_capacity: usize,
    first_capacity: usize,
) -> (
    PeerManager,
    mpsc::Sender<EnqueuedOperatorQuery>,
    ObservedSession,
    ObservedSession,
) {
    let (_command_tx, command_rx) = mpsc::channel(16);
    let (operator_tx, operator_rx) = mpsc::channel(operator_capacity);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx);
    let (handle, first) = spawn_observed_session(DETACH_FIRST, first_capacity);
    insert_test_managed_peer_with_asn(&mut manager, DETACH_FIRST, 65002, handle, false);
    let (handle, second) = spawn_observed_session(DETACH_SECOND, 16);
    insert_test_managed_peer_with_asn(&mut manager, DETACH_SECOND, 65003, handle, false);
    (manager, operator_tx, first, second)
}

fn row(infos: &[PeerInfo], addr: IpAddr) -> &PeerInfo {
    infos
        .iter()
        .find(|info| info.address == addr)
        .expect("every admission-time peer has a row")
}

/// Admit one `ListPeers` exactly as an owner's wait helper does.
async fn admit_list_peers(manager: &mut PeerManager) -> oneshot::Receiver<Vec<PeerInfo>> {
    let (reply, response) = oneshot::channel();
    manager
        .handle_waiting_operator_query(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await;
    response
}

/// Take the held session's next command, which must be a state query.
async fn held_state_query(
    session: &mut ObservedSession,
) -> (oneshot::Sender<PeerSessionState>, oneshot::Sender<()>) {
    let (command, resume) = session.observed.recv().await.expect("session alive");
    let PeerCommand::QueryState { reply } = command else {
        panic!(
            "expected the admitted QueryState, got {}",
            command_kind(&command)
        );
    };
    (reply, resume)
}

#[tokio::test(start_paused = true)]
async fn detached_snapshot_lets_the_reload_finish_while_a_session_reply_is_held() {
    let gate = Gate::new();
    let (rib_tx, rib_rx) = mpsc::channel(16);
    let rib = spawn_rib(
        rib_rx,
        gate.clone(),
        RibHold::Reply(is_cohort_replace),
        CohortReply::Committed,
        None,
        None,
    );
    let (manager, operator_tx, mut first, _second) = detach_fixture(rib_tx, 4, 16);
    let transaction = tokio::spawn(async move {
        let mut manager = manager;
        let result = drive(
            &mut manager,
            FORWARD_COHORT,
            [DETACH_FIRST, DETACH_SECOND],
            &Gate::new(),
        )
        .await;
        (manager, result)
    });

    // The owner is parked on the cohort RIB reply; admit a neighbor read and
    // hold the first session's answer to it.
    gate.held().await;
    first.hold.store(true, Ordering::SeqCst);
    let mut infos = list_peers(&operator_tx).await;
    let (state_reply, resume) = held_state_query(&mut first).await;

    // Releasing the RIB reply completes the transaction although the read
    // is still waiting for that session.
    gate.release();
    let (manager, result) = transaction.await.unwrap();
    result.expect("the cohort transaction commits");
    assert!(
        matches!(infos.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "the owner must not wait for an admitted neighbor snapshot's session replies"
    );

    // A later owner command to the held session queues behind the query.
    let mutation = tokio::spawn(async move {
        let mut manager = manager;
        let result = manager
            .set_graceful_shutdown(Some(key(DETACH_FIRST)), true)
            .await;
        (manager, result)
    });
    while first.queued() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(
        first.observed.try_recv().is_err(),
        "the session dequeued a later owner command before answering the admitted query"
    );
    let mut answered = policy_test_peer_state(DETACH_FIRST, SessionState::Established);
    answered.updates_sent = 7;
    state_reply.send(answered).unwrap();
    resume.send(()).unwrap();

    let (command, resume) = first.observed.recv().await.unwrap();
    let PeerCommand::UpdateGracefulShutdown { enabled, reply, .. } = command else {
        panic!("expected the graceful-shutdown update");
    };
    assert!(enabled);
    reply.send(Ok(())).unwrap();
    resume.send(()).unwrap();
    first.hold.store(false, Ordering::SeqCst);

    let infos = infos.await.expect("the detached snapshot replies");
    assert_eq!(infos.len(), 2);
    let held = row(&infos, DETACH_FIRST);
    assert!(!held.stale, "the held session answered within its deadline");
    assert_eq!(
        held.updates_sent, 7,
        "session half: the answer to the admitted query"
    );
    assert!(
        !held.graceful_shutdown_advertise_intent,
        "manager half: the value at admission, before the later command"
    );
    assert!(!row(&infos, DETACH_SECOND).stale);

    let (manager, result) = mutation.await.unwrap();
    result.expect("graceful-shutdown toggle");
    assert!(manager.peers[&key(DETACH_FIRST)].advertise_graceful_shutdown);
    drop(manager);
    rib.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn full_session_channel_serves_the_snapshot_in_place() {
    let (rib_tx, _rib_rx) = mpsc::channel(16);
    let (mut manager, _operator_tx, mut first, _second) = detach_fixture(rib_tx, 4, 1);
    first.hold.store(true, Ordering::SeqCst);
    // One command parked in the session, one filling its only slot.
    let (parked, _parked_rx) = oneshot::channel();
    first
        .commands
        .try_send(PeerCommand::QueryState { reply: parked })
        .unwrap();
    let _held = first.observed.recv().await.unwrap();
    let (filler, _filler_rx) = oneshot::channel();
    first
        .commands
        .try_send(PeerCommand::QueryState { reply: filler })
        .unwrap();
    assert_eq!(first.commands.capacity(), 0);

    let mut infos = admit_list_peers(&mut manager).await;
    assert!(
        manager.detached_list_peers.is_empty(),
        "nothing was detached"
    );
    let infos = infos
        .try_recv()
        .expect("an in-place snapshot replies before the owner resumes");
    assert!(
        row(&infos, DETACH_FIRST).stale,
        "the full session timed out"
    );
    assert!(!row(&infos, DETACH_SECOND).stale);
}

#[tokio::test(start_paused = true)]
async fn detached_snapshots_are_capped_at_the_operator_lane_capacity() {
    let (rib_tx, _rib_rx) = mpsc::channel(16);
    let (mut manager, _operator_tx, mut first, _second) = detach_fixture(rib_tx, 2, 16);
    first.hold.store(true, Ordering::SeqCst);
    let mut detached = Vec::new();
    for _ in 0..2 {
        let mut infos = admit_list_peers(&mut manager).await;
        assert!(
            matches!(infos.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
            "a snapshot under the limit is detached"
        );
        detached.push(infos);
    }
    assert_eq!(manager.detached_list_peers.len(), 2);
    let _held = held_state_query(&mut first).await;

    let mut third = admit_list_peers(&mut manager).await;
    assert_eq!(
        manager.detached_list_peers.len(),
        2,
        "the third snapshot is not detached"
    );
    let third = third
        .try_recv()
        .expect("a snapshot over the limit is answered in place");
    assert_eq!(third.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn canceled_detached_snapshot_drops_its_session_queries() {
    let (rib_tx, _rib_rx) = mpsc::channel(16);
    let (mut manager, _operator_tx, mut first, _second) = detach_fixture(rib_tx, 4, 16);
    first.hold.store(true, Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    let infos = admit_list_peers(&mut manager).await;
    let (mut state_reply, _resume) = held_state_query(&mut first).await;
    drop(infos);
    state_reply.closed().await;
    assert!(
        started.elapsed() < PEER_QUERY_TIMEOUT,
        "caller cancellation, not the query deadline, released the session query"
    );
}

#[tokio::test(start_paused = true)]
async fn dropping_the_manager_aborts_detached_snapshots() {
    let (rib_tx, _rib_rx) = mpsc::channel(16);
    let (mut manager, _operator_tx, mut first, _second) = detach_fixture(rib_tx, 4, 16);
    first.hold.store(true, Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    let infos = admit_list_peers(&mut manager).await;
    let _held = held_state_query(&mut first).await;
    drop(manager);
    assert!(
        infos.await.is_err(),
        "shutdown drops the reply instead of answering after the owner is gone"
    );
    assert!(started.elapsed() < PEER_QUERY_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn session_replaced_mid_snapshot_reports_the_row_stale() {
    let (rib_tx, _rib_rx) = mpsc::channel(16);
    let (mut manager, _operator_tx, mut first, _second) = detach_fixture(rib_tx, 4, 16);
    let label = manager.peer_metric_label(&key(DETACH_FIRST));
    manager.metrics.record_message_sent(&label, "keepalive");
    first.hold.store(true, Ordering::SeqCst);
    let infos = admit_list_peers(&mut manager).await;
    // The predecessor session exits with the admitted query unanswered.
    manager.metrics.record_message_sent(&label, "update");
    let (state_reply, resume) = held_state_query(&mut first).await;
    drop((state_reply, resume));
    drop(first);
    let (handle, replacement) = spawn_observed_session(DETACH_FIRST, 16);
    replacement.hold.store(true, Ordering::SeqCst);
    insert_test_managed_peer_with_asn(&mut manager, DETACH_FIRST, 65002, handle, false);

    let infos = infos.await.expect("the snapshot completes");
    assert!(
        row(&infos, DETACH_FIRST).stale,
        "the exited predecessor's row is unavailable"
    );
    assert_eq!(
        row(&infos, DETACH_FIRST).messages_sent,
        1,
        "counter at admission"
    );
    assert_eq!(
        replacement.queued(),
        0,
        "the replacement session never receives the earlier snapshot's query"
    );
}

/// Every row shares the admission deadline: a row joined after an earlier
/// held row does not get a fresh timeout of its own.
#[tokio::test(start_paused = true)]
async fn detached_snapshot_reply_after_the_deadline_is_stale_behind_a_held_row() {
    let (rib_tx, _rib_rx) = mpsc::channel(16);
    let (mut manager, _operator_tx, mut first, mut second) = detach_fixture(rib_tx, 4, 16);
    first.hold.store(true, Ordering::SeqCst);
    second.hold.store(true, Ordering::SeqCst);
    // Rows follow peer-table order; hold whichever row is joined first.
    let first_row = manager.peers.keys().next().unwrap().address;
    let (held, late) = if first_row == DETACH_FIRST {
        (&mut first, &mut second)
    } else {
        (&mut second, &mut first)
    };
    let late_addr = if first_row == DETACH_FIRST {
        DETACH_SECOND
    } else {
        DETACH_FIRST
    };
    let admitted = tokio::time::Instant::now();
    let infos = admit_list_peers(&mut manager).await;
    let (_held_reply, _held_resume) = held_state_query(held).await;
    let (late_reply, _late_resume) = held_state_query(late).await;
    let answer = tokio::spawn(async move {
        tokio::time::sleep_until(admitted + PEER_QUERY_TIMEOUT + Duration::from_millis(1)).await;
        let _ = late_reply.send(policy_test_peer_state(late_addr, SessionState::Established));
    });
    let infos = infos.await.unwrap();
    answer.await.unwrap();
    assert!(
        row(&infos, late_addr).stale,
        "a reply after the deadline is not fresh"
    );
}

/// The peer manager drains ready commands back to back inside one task poll,
/// up to Tokio's cooperative budget. A readiness reply sent mid-queue wakes
/// the probe's task into this worker's LIFO slot, which no other worker can
/// steal, so without a yield the answered probe waits for the rest of the
/// poll. The hook holds every later command until the answered probe has run:
/// a stranded probe cannot run, the hold times out and the test fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "the regression drives a held command queue through the run loop with a handshake"
)]
async fn readiness_ping_runs_while_commands_stay_queued() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const COMMANDS: usize = 64;
    let (commands, command_rx) = mpsc::channel(COMMANDS);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (ran_tx, ran_rx) = std::sync::mpsc::channel::<()>();
    let probe_ran = Arc::new(AtomicBool::new(false));
    let stranded = Arc::new(AtomicBool::new(false));
    let dispatched = Arc::new(AtomicUsize::new(0));
    manager.test_command_hook = Some(Arc::new({
        let entered_tx = Mutex::new(entered_tx);
        let release_rx = Mutex::new(release_rx);
        let ran_rx = Mutex::new(ran_rx);
        let probe_ran = Arc::clone(&probe_ran);
        let stranded = Arc::clone(&stranded);
        let dispatched = Arc::clone(&dispatched);
        let readiness_tx = readiness_tx.clone();
        move |_, command| {
            if !matches!(command, PeerManagerCommand::Ping { .. }) {
                return;
            }
            if dispatched.fetch_add(1, Ordering::SeqCst) == 0 {
                // Hold the first command inside the actor's poll until the
                // probe is queued behind the rest of the queue.
                entered_tx.lock().unwrap().send(()).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .expect("test releases the first command");
                return;
            }
            // The readiness lane has capacity 1, so a free slot means the
            // actor has dequeued the probe and, in the same arm, replied.
            let answered = readiness_tx.capacity() == readiness_tx.max_capacity();
            if answered
                && !probe_ran.load(Ordering::SeqCst)
                && !stranded.load(Ordering::SeqCst)
                && ran_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(1))
                    .is_err()
            {
                // Bounded so the unfixed actor fails instead of hanging.
                stranded.store(true, Ordering::SeqCst);
            }
        }
    }));
    let actor = tokio::spawn(manager.run());

    // Command replies are dropped, so answering them wakes no task.
    for _ in 0..COMMANDS {
        let (reply, _) = oneshot::channel();
        commands
            .send(PeerManagerCommand::Ping { reply })
            .await
            .unwrap();
    }
    tokio::task::spawn_blocking(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("actor dispatches the first command");
    })
    .await
    .unwrap();

    let (armed_tx, armed_rx) = oneshot::channel::<()>();
    let probe = tokio::spawn({
        let probe_ran = Arc::clone(&probe_ran);
        async move {
            let (reply, mut response) = oneshot::channel();
            let started = std::time::Instant::now();
            readiness_tx
                .send(rustbgpd_api::peer_types::PeerManagerReadinessQuery::Ping { reply })
                .await
                .unwrap();
            // Signal only once the reply waker is registered, so the actor's
            // reply has to wake this task rather than find it already ready.
            let mut armed = Some(armed_tx);
            let result = std::future::poll_fn(|cx| {
                let poll = std::future::Future::poll(std::pin::Pin::new(&mut response), cx);
                if poll.is_pending()
                    && let Some(armed) = armed.take()
                {
                    armed.send(()).unwrap();
                }
                poll
            })
            .await;
            let elapsed = started.elapsed();
            probe_ran.store(true, Ordering::SeqCst);
            let _ = ran_tx.send(());
            (result, elapsed)
        }
    });
    armed_rx.await.unwrap();
    release_tx.send(()).unwrap();

    let (result, elapsed) = probe.await.unwrap();
    result.unwrap();
    assert!(
        !stranded.load(Ordering::SeqCst),
        "the answered readiness ping stayed parked on the actor's worker behind queued commands"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "readiness ping took {elapsed:?} behind queued commands"
    );

    commands.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
    assert_eq!(dispatched.load(Ordering::SeqCst), COMMANDS);
}

/// New session owners wait for or refuse a pending deletion under their
/// label. The two notification reinsertion sites instead retain the same
/// locally owned peer state, identity slot and retirement fence throughout;
/// no mutating input or deletion can run during their owned session waits.
/// A crashed primary's replacement keeps its peer's state the same way, so
/// it fences only on the owned path that waits for the RIB.
#[test]
fn every_session_spawn_is_fenced_behind_deferred_rib_cleanup() {
    const FENCES: [&str; 2] = [
        "admit_deferred_rib_updates_for(",
        "refuse_inbound_behind_deferred_cleanup(",
    ];
    let mut spawns = 0;
    let mut unfenced = Vec::new();
    for (file, source) in peer_manager_sources() {
        let mut fenced: BTreeMap<&str, bool> = BTreeMap::new();
        for (current, line) in lines_by_fn(&source) {
            let fence = fenced.entry(current).or_default();
            if FENCES.iter().any(|call| line.contains(call)) && !line.contains("fn ") {
                *fence = true;
            }
            if line.contains("PeerHandle::spawn") {
                spawns += 1;
                if !*fence {
                    unfenced.push(format!("{file}::{current}"));
                }
            }
        }
    }
    assert_eq!(spawns, 7, "the scan finds every session spawn site");
    unfenced.sort();
    assert_eq!(
        unfenced,
        [
            "notifications.rs::finish_dynamic_notification_retirement",
            "notifications.rs::finish_notification_replacement",
        ],
        "only the two ownership-preserving reinsertions may skip a new-label admission fence"
    );
}

#[derive(Clone, Copy, Debug)]
enum HonorKnobKind {
    GracefulShutdown,
    Blackhole,
}

impl HonorKnobKind {
    async fn apply(
        self,
        manager: &mut PeerManager,
        enabled: bool,
    ) -> Result<(), rustbgpd_api::peer_types::HonorKnobPartial> {
        match self {
            Self::GracefulShutdown => manager.set_honor_graceful_shutdown(enabled, None).await,
            Self::Blackhole => manager.set_honor_blackhole(enabled, None).await,
        }
    }
}

#[derive(Clone, Copy)]
enum HonorMiddleMode {
    /// Park every command (the install times out).
    Silent,
    /// Park `UpdateImportPolicy` so install times out, while still answering `QueryState`.
    ParkImportInstall,
    /// Accept install and report Established, then park `SendRouteRefresh` (Route Refresh).
    StallRouteRefresh,
    /// Delay 400 ms on `UpdateImportPolicy`, then refuse with `RouteRefreshUnsupported`.
    SlowRefusedInstall,
    /// Park `QueryState` during RFC 8212 import-presence qualification.
    StallQualifyState,
    /// Accept install, state, and refresh immediately, then delay 400 ms on `PurgeImportRetention`.
    SlowRetentionPurge,
}

fn spawn_honor_test_session(
    addr: IpAddr,
    middle_mode: Arc<std::sync::Mutex<Option<HonorMiddleMode>>>,
) -> PeerHandle {
    let (commands, mut receiver) = mpsc::channel::<PeerCommand>(16);
    let (publication, counters) =
        tokio::sync::watch::channel(Some(installed_policy(1, Some(&PolicyChain::new(vec![])))));
    let task = tokio::spawn(async move {
        let mut import_generation = 1;
        let mut parked_commands = Vec::new();
        while let Some(command) = receiver.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                break;
            }
            let mode = *middle_mode.lock().unwrap();
            match (mode, command) {
                (Some(HonorMiddleMode::Silent), cmd)
                | (
                    Some(HonorMiddleMode::ParkImportInstall),
                    cmd @ PeerCommand::UpdateImportPolicy { .. },
                )
                | (
                    Some(HonorMiddleMode::StallRouteRefresh),
                    cmd @ PeerCommand::SendRouteRefresh { .. },
                )
                | (
                    Some(HonorMiddleMode::StallQualifyState),
                    cmd @ PeerCommand::QueryState { .. },
                ) => {
                    // Keep reply channels open without answering so the manager
                    // waits out the full per-session timeout.
                    parked_commands.push(cmd);
                }
                (
                    Some(HonorMiddleMode::SlowRefusedInstall),
                    PeerCommand::UpdateImportPolicy { reply, .. },
                ) => {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let _ = reply.send(Err(
                        rustbgpd_transport::PeerCommandError::RouteRefreshUnsupported,
                    ));
                }
                (
                    Some(HonorMiddleMode::SlowRetentionPurge),
                    PeerCommand::PurgeImportRetention { reply },
                ) => {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let _ = reply.send(Ok(None));
                }
                (_, cmd) => {
                    if let PeerCommand::UpdateImportPolicy { policy, .. } = &cmd {
                        import_generation += 1;
                        publication.send_replace(Some(installed_policy(
                            import_generation,
                            policy.as_deref(),
                        )));
                    }
                    answer_session(cmd, addr, true, false);
                }
            }
        }
        drop(parked_commands);
        drop(publication);
        Ok(())
    });
    PeerHandle::from_parts_with_import_policy_counters(commands, task, counters)
}

fn honor_walk_peer_ip(index: usize) -> IpAddr {
    let offset = u16::try_from(index + 1).expect("test peer count fits in u16");
    IpAddr::V4(Ipv4Addr::new(
        10,
        39,
        u8::try_from(offset / 250).unwrap(),
        u8::try_from(offset % 250 + 1).unwrap(),
    ))
}

/// Insert `middle_count + 2` EBGP peers and mark the exact first and last peers
/// in `PeerTable` iteration order as healthy with `pending_export_apply = true`
/// (all peers in between run `mode`). This keeps the walk ordering
/// deterministic regardless of hash-map iteration seed.
fn populate_honor_walk_peers_with_mode(
    manager: &mut PeerManager,
    middle_count: usize,
    mode: HonorMiddleMode,
    retained: Option<&rustbgpd_transport::handle::RetainedConnectionState>,
) -> (IpAddr, IpAddr) {
    let mut modes = HashMap::new();
    for index in 0..(middle_count + 2) {
        let addr = honor_walk_peer_ip(index);
        let cell = Arc::new(std::sync::Mutex::new(Some(mode)));
        let handle = spawn_honor_test_session(addr, Arc::clone(&cell));
        insert_test_managed_peer(manager, addr, handle, false);
        modes.insert(addr, cell);
    }
    let order: Vec<PeerKey> = manager.peers.iter().map(|(k, _)| k.clone()).collect();
    let first = order.first().expect("non-empty peers").clone();
    let last = order.last().expect("non-empty peers").clone();
    for endpoint in [&first, &last] {
        *modes[&endpoint.address].lock().unwrap() = None;
        manager
            .peers
            .get_mut(endpoint)
            .unwrap()
            .pending_export_apply = true;
    }
    for endpoint in order.iter().skip(1).take(middle_count) {
        let (handle, state) = manager.peers.get_mut_with_handle(endpoint).unwrap();
        if matches!(mode, HonorMiddleMode::StallQualifyState) {
            state.import_policy = Some(crate::config::reserved_rfc8212_deny_chain(
                crate::config::RFC8212_MISSING_IMPORT_POLICY,
            ));
        }
        if let Some(retained_state) = retained {
            handle.inherit_retained_connection(retained_state);
        }
    }
    (first.address, last.address)
}

fn populate_honor_walk_peers(manager: &mut PeerManager, silent_count: usize) -> (IpAddr, IpAddr) {
    populate_honor_walk_peers_with_mode(manager, silent_count, HonorMiddleMode::Silent, None)
}

async fn assert_honor_walk_exclusion_preserves_later_rib_step(
    kind: HonorKnobKind,
    middle_count: usize,
    mode: HonorMiddleMode,
    retained: Option<&rustbgpd_transport::handle::RetainedConnectionState>,
    expected_failures: usize,
) {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(32);
    let rib_replacements = Arc::new(std::sync::Mutex::new(Vec::<PeerId>::new()));
    let recorded = Arc::clone(&rib_replacements);
    let rib = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { peer, reply, .. } = update {
                recorded.lock().unwrap().push(peer);
                let _ = reply.send(Ok(()));
            }
        }
    });
    let (_cmd_tx, cmd_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );

    let (first, last) =
        populate_honor_walk_peers_with_mode(&mut manager, middle_count, mode, retained);

    let started = tokio::time::Instant::now();
    let outcome = kind.apply(&mut manager, true).await;
    let elapsed = started.elapsed();

    assert!(
        elapsed > RIB_BATCH_REPLY_TIMEOUT,
        "session waits must push wall time past the 2-minute RIB budget (elapsed={elapsed:?})"
    );
    match outcome {
        Ok(()) => assert_eq!(
            expected_failures, 0,
            "expected {expected_failures} middle failures, got Ok(())"
        ),
        Err(err) => {
            assert_eq!(
                err.failed.len(),
                expected_failures,
                "only the {expected_failures} middle peers should fail; later healthy peer failed: {:?}",
                err.failed.iter().find(|(peer, _)| peer.address == last)
            );
            assert!(
                !err.failed.iter().any(|(peer, _)| peer.address == last),
                "healthy peer {last} must not fail its RIB step after session waits"
            );
        }
    }
    assert!(
        !manager.peers[&key(last)].pending_export_apply,
        "healthy peer {last} must clear pending_export_apply after RIB success"
    );
    assert_eq!(
        rib_replacements.lock().unwrap().as_slice(),
        &[PeerId::from_addr(first), PeerId::from_addr(last)]
    );

    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
    drop(manager);
    rib.await.unwrap();
}

/// Time spent waiting on silent sessions during an honor-knob walk must not
/// burn the shared RIB budget for later healthy peers.
#[tokio::test(start_paused = true)]
async fn honor_walk_silent_sessions_do_not_exhaust_rib_budget_for_later_healthy_peer() {
    // 246 silent peers x 500 ms import timeout = 123 s > 2 min.
    const SILENT_COUNT: usize = 246;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        assert_honor_walk_exclusion_preserves_later_rib_step(
            kind,
            SILENT_COUNT,
            HonorMiddleMode::Silent,
            None,
            SILENT_COUNT,
        )
        .await;
    }
}

/// Sessions that accept import-policy install and answer state queries but
/// never answer Route Refresh (> 240 x 500 ms) must not exhaust the shared
/// RIB budget for later peers that owe an export update.
#[tokio::test(start_paused = true)]
async fn honor_walk_route_refresh_waits_do_not_exhaust_rib_budget() {
    // 245 peers x 500 ms Route Refresh timeout = 122.5 s > 2 min.
    const COUNT: usize = 245;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        assert_honor_walk_exclusion_preserves_later_rib_step(
            kind,
            COUNT,
            HonorMiddleMode::StallRouteRefresh,
            None,
            COUNT,
        )
        .await;
    }
}

/// Slow session refusals on import-policy install (`refused_unchanged` early
/// return) must not exhaust the shared RIB budget for later peers.
#[tokio::test(start_paused = true)]
async fn honor_walk_refused_install_waits_do_not_exhaust_rib_budget() {
    // 305 peers x 400 ms refused install = 122 s > 2 min.
    const COUNT: usize = 305;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        assert_honor_walk_exclusion_preserves_later_rib_step(
            kind,
            COUNT,
            HonorMiddleMode::SlowRefusedInstall,
            None,
            COUNT,
        )
        .await;
    }
}

/// RFC 8212 import-presence qualification state queries must not exhaust the
/// shared RIB budget for later peers.
#[tokio::test(start_paused = true)]
async fn honor_walk_rfc8212_qualify_waits_do_not_exhaust_rib_budget() {
    // 1205 peers x 100 ms state query timeout = 120.5 s > 2 min.
    const COUNT: usize = 1205;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        assert_honor_walk_exclusion_preserves_later_rib_step(
            kind,
            COUNT,
            HonorMiddleMode::StallQualifyState,
            None,
            COUNT,
        )
        .await;
    }
}

/// Standalone import-retention purge waits after each peer's apply must not
/// exhaust the shared RIB budget for later peers (both honor-knob loops).
#[tokio::test]
async fn honor_walk_retention_purge_waits_do_not_exhaust_rib_budget() {
    // 305 peers x 400 ms PurgeImportRetention = 122 s > 2 min.
    const COUNT: usize = 305;

    // Acquire one genuine bound retention state on real time before pausing.
    let retained_state = Box::pin(super::gr_static_reload::bound_import_retention_state()).await;
    tokio::time::pause();

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        assert_honor_walk_exclusion_preserves_later_rib_step(
            kind,
            COUNT,
            HonorMiddleMode::SlowRetentionPurge,
            Some(&retained_state),
            0,
        )
        .await;
    }
}

/// A RIB that stops answering still exhausts the walk's two-minute RIB
/// budget and stays expired across later silent sessions.
#[tokio::test(start_paused = true)]
async fn honor_walk_stalled_rib_stays_expired_across_later_silent_sessions() {
    const SILENT_COUNT: usize = 3;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(32);
        let rib_count = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::clone(&rib_count);
        let rib = tokio::spawn(async move {
            let mut parked_replies = Vec::new();
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                    recorded.fetch_add(1, Ordering::SeqCst);
                    // Never answer: simulate a stalled RIB.
                    parked_replies.push(reply);
                }
            }
            drop(parked_replies);
        });
        let (_cmd_tx, cmd_rx) = mpsc::channel(4);
        let mut manager = PeerManager::new(
            cmd_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
        );

        let (first, last) = populate_honor_walk_peers(&mut manager, SILENT_COUNT);

        let err = kind
            .apply(&mut manager, true)
            .await
            .expect_err("stalled RIB and silent sessions must fail");

        assert!(
            err.failed.iter().any(|(peer, _)| peer.address == first),
            "first peer must fail when the RIB stalls"
        );
        assert!(
            err.failed.iter().any(|(peer, _)| peer.address == last),
            "later peer must still fail once the RIB budget expired"
        );
        assert_eq!(
            rib_count.load(Ordering::SeqCst),
            1,
            "expired RIB budget must not enqueue another command after silent sessions"
        );

        for (_, managed) in manager.peers.drain() {
            managed.into_parts().0.shutdown().await.unwrap().unwrap();
        }
        drop(manager);
        rib.await.unwrap();
    }
}

/// Excluding silent session waits keeps the RIB's own cumulative wait time
/// bounded to `RIB_BATCH_REPLY_TIMEOUT` across the walk.
#[tokio::test(start_paused = true)]
async fn honor_walk_cumulative_rib_waits_still_hit_two_minute_budget() {
    const SILENT_COUNT: usize = 246;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(32);
        let rib_seen = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::clone(&rib_seen);
        let rib = tokio::spawn(async move {
            let mut seen = 0usize;
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                    seen += 1;
                    recorded.store(seen, Ordering::SeqCst);
                    // First RIB reply takes 70 s; second takes 60 s (70 + 60 = 130 s > 120 s).
                    let delay = if seen == 1 {
                        Duration::from_secs(70)
                    } else {
                        Duration::from_secs(60)
                    };
                    tokio::time::sleep(delay).await;
                    let _ = reply.send(Ok(()));
                }
            }
        });
        let (_cmd_tx, cmd_rx) = mpsc::channel(4);
        let mut manager = PeerManager::new(
            cmd_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
        );

        let (first, last) = populate_honor_walk_peers(&mut manager, SILENT_COUNT);

        let started = tokio::time::Instant::now();
        let err = kind
            .apply(&mut manager, true)
            .await
            .expect_err("second RIB wait exceeds remaining 50 s of the 2-minute RIB budget");
        let elapsed = started.elapsed();

        assert_eq!(
            rib_seen.load(Ordering::SeqCst),
            2,
            "both boundary peers must reach the RIB; silent sessions must not starve peer 2 before dispatch"
        );
        assert!(
            elapsed >= Duration::from_secs(70 + 123 + 49)
                && elapsed < Duration::from_secs(70 + 123 + 55),
            "second peer should time out after spending the remaining 50 s of the 2-minute RIB budget (elapsed={elapsed:?})"
        );

        assert!(
            !err.failed.iter().any(|(peer, _)| peer.address == first),
            "first peer (70 s RIB wait) should succeed"
        );
        assert!(
            err.failed.iter().any(|(peer, _)| peer.address == last),
            "second peer (60 s RIB wait after 70 s already spent) must exceed the 2-minute RIB budget"
        );

        for (_, managed) in manager.peers.drain() {
            managed.into_parts().0.shutdown().await.unwrap().unwrap();
        }
        drop(manager);
        rib.await.unwrap();
    }
}

fn honor_walk_command(
    kind: HonorKnobKind,
    enabled: bool,
) -> (
    PeerManagerCommand,
    oneshot::Receiver<Result<(), rustbgpd_api::peer_types::HonorKnobPartial>>,
) {
    let (reply, rx) = oneshot::channel();
    let cmd = match kind {
        HonorKnobKind::GracefulShutdown => {
            PeerManagerCommand::SetHonorGracefulShutdown { enabled, reply }
        }
        HonorKnobKind::Blackhole => PeerManagerCommand::SetHonorBlackhole { enabled, reply },
    };
    (cmd, rx)
}

fn honor_manager_with_operator_lane() -> (
    PeerManager,
    mpsc::Sender<PeerManagerCommand>,
    mpsc::Sender<rustbgpd_api::peer_types::EnqueuedOperatorQuery>,
    mpsc::Receiver<RibUpdate>,
) {
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let (cmd_tx, cmd_rx) = mpsc::channel::<PeerManagerCommand>(8);
    let (operator_tx, operator_rx) = mpsc::channel(16);
    let manager = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx);
    (manager, cmd_tx, operator_tx, rib_rx)
}

/// With 700 silent sessions, an operator read sent during an honor-knob walk
/// must be answered after the current peer finishes (~600 ms, plus at most one
/// 100 ms snapshot fan-out for `ListPeers`), while queued mutations still wait
/// for the whole walk to finish.
#[tokio::test(start_paused = true)]
async fn honor_walk_silent_sessions_serve_operator_reads_between_failed_peers() {
    use rustbgpd_api::peer_types::{EnqueuedOperatorQuery, PeerManagerOperatorQuery};

    const SILENT_COUNT: usize = 700;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (mut manager, cmd_tx, operator_tx, _rib_rx) = honor_manager_with_operator_lane();
        for index in 0..SILENT_COUNT {
            let addr = honor_walk_peer_ip(index);
            let mode = Arc::new(std::sync::Mutex::new(Some(HonorMiddleMode::Silent)));
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_honor_test_session(addr, mode),
                false,
            );
        }
        let target_peer = honor_walk_peer_ip(0);
        let manager_task = tokio::spawn(manager.run());

        let (walk_cmd, mut walk_rx) = honor_walk_command(kind, true);
        cmd_tx.send(walk_cmd).await.unwrap();
        let (mut_tx, mut mut_rx) = oneshot::channel();
        cmd_tx
            .send(PeerManagerCommand::DisablePeer {
                peer: key(target_peer),
                reason: None,
                reply: mut_tx,
            })
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(1)).await;
        let read_1s_started = tokio::time::Instant::now();
        let (list_tx, list_rx) = oneshot::channel();
        operator_tx
            .send(EnqueuedOperatorQuery::from(
                PeerManagerOperatorQuery::ListPeers { reply: list_tx },
            ))
            .await
            .unwrap();
        let peers = list_rx.await.unwrap();
        let wait_1s = read_1s_started.elapsed();
        assert_eq!(peers.len(), SILENT_COUNT);
        assert!(
            wait_1s <= Duration::from_millis(750),
            "1 s operator read waited too long during 700 silent sessions: wait_1s={wait_1s:?}"
        );
        assert!(
            mut_rx.try_recv().is_err(),
            "queued mutation must not run ahead of the active honor walk"
        );
        assert!(
            walk_rx.try_recv().is_err(),
            "honor walk must still be in progress when the 1 s read answers"
        );

        let boundary_started = tokio::time::Instant::now();
        let (has_tx, has_rx) = oneshot::channel();
        operator_tx
            .send(EnqueuedOperatorQuery::from(
                PeerManagerOperatorQuery::HasPeerAddress {
                    address: target_peer,
                    reply: has_tx,
                },
            ))
            .await
            .unwrap();
        assert!(has_rx.await.unwrap());
        let wait_boundary = boundary_started.elapsed();
        let longest_wait = wait_1s.max(wait_boundary);
        assert!(
            longest_wait <= Duration::from_millis(750),
            "operator read waited too long during 700 silent sessions: wait_1s={wait_1s:?}, \
             wait_boundary={wait_boundary:?}, longest={longest_wait:?}"
        );
        assert!(
            mut_rx.try_recv().is_err(),
            "queued mutation must remain behind the walk after the second read"
        );

        let partial = walk_rx
            .await
            .unwrap()
            .expect_err("all 700 silent peers must report failure");
        assert_eq!(partial.failed.len(), SILENT_COUNT);
        let _ = mut_rx.await.unwrap();

        drop(cmd_tx);
        drop(operator_tx);
        manager_task.await.unwrap();
    }
}

async fn query_operator_peer_state(
    operator_tx: &mpsc::Sender<rustbgpd_api::peer_types::EnqueuedOperatorQuery>,
    peer: &PeerKey,
) -> rustbgpd_api::peer_types::PeerInfo {
    use rustbgpd_api::peer_types::{EnqueuedOperatorQuery, PeerManagerOperatorQuery};

    let (reply, rx) = oneshot::channel();
    operator_tx
        .send(EnqueuedOperatorQuery::from(
            PeerManagerOperatorQuery::GetPeerState {
                peer: peer.clone(),
                reply,
            },
        ))
        .await
        .unwrap();
    rx.await.unwrap().expect("peer exists")
}

/// An operator read answered right after a peer fails its import-policy install
/// must observe that peer's old policy (not a half-applied state) while the
/// rest of the walk is still running.
#[tokio::test(start_paused = true)]
async fn honor_walk_operator_read_after_failed_peer_shows_old_policy() {
    use rustbgpd_api::peer_types::Rfc8212PolicyStatus;

    const SILENT_TAIL: usize = 10;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (mut manager, cmd_tx, operator_tx, _rib_rx) = honor_manager_with_operator_lane();
        manager.current_config.global.ebgp_requires_policy = Some(true);

        let mut modes = HashMap::new();
        for index in 0..=SILENT_TAIL {
            let addr = honor_walk_peer_ip(index);
            let mode = Arc::new(std::sync::Mutex::new(Some(HonorMiddleMode::Silent)));
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_honor_test_session(addr, Arc::clone(&mode)),
                false,
            );
            modes.insert(addr, mode);
        }

        let order: Vec<PeerKey> = manager.peers.iter().map(|(k, _)| k.clone()).collect();
        let failed_key = order[0].clone();
        *modes[&failed_key.address].lock().unwrap() = Some(HonorMiddleMode::ParkImportInstall);
        manager.peers.get_mut(&failed_key).unwrap().import_policy =
            Some(crate::config::reserved_rfc8212_deny_chain(
                crate::config::RFC8212_MISSING_IMPORT_POLICY,
            ));
        for peer_key in &order {
            let addr = peer_key.address;
            let cfg_neighbor: crate::config::Neighbor = toml::from_str(&format!(
                "address = \"{addr}\"\nremote_asn = 65002\n\
                 [[import_policy]]\naction = \"permit\"\nprefix = \"0.0.0.0/0\"\n"
            ))
            .unwrap();
            manager.current_config.neighbors.push(cfg_neighbor);
            let state = manager.peers.get_mut(peer_key).unwrap();
            state.export_policy = Some(crate::config::reserved_rfc8212_deny_chain(
                crate::config::RFC8212_MISSING_EXPORT_POLICY,
            ));
            if *peer_key != failed_key {
                state.import_policy = Some(PolicyChain::new(vec![]));
            }
        }
        let manager_task = tokio::spawn(manager.run());

        let before_info = query_operator_peer_state(&operator_tx, &failed_key).await;
        assert_eq!(
            before_info.rfc8212_import_policy,
            Rfc8212PolicyStatus::Missing
        );
        assert!(!before_info.stale);

        let (walk_cmd, mut walk_rx) = honor_walk_command(kind, true);
        cmd_tx.send(walk_cmd).await.unwrap();

        tokio::time::sleep(Duration::from_millis(250)).await;
        let read_started = tokio::time::Instant::now();
        let mid_info = query_operator_peer_state(&operator_tx, &failed_key).await;
        let read_wait = read_started.elapsed();

        assert!(
            read_wait <= Duration::from_millis(350),
            "read must be answered right after the first peer fails (wait={read_wait:?})"
        );
        assert!(
            walk_rx.try_recv().is_err(),
            "walk must still be visiting the remaining {SILENT_TAIL} silent peers"
        );
        assert_eq!(mid_info.rfc8212_import_policy, Rfc8212PolicyStatus::Missing);
        assert_eq!(mid_info.address, before_info.address);
        assert_eq!(mid_info.state, before_info.state);
        assert_eq!(mid_info.stale, before_info.stale);
        assert_eq!(mid_info.enabled, before_info.enabled);
        assert_eq!(
            mid_info.rfc8212_export_policy,
            before_info.rfc8212_export_policy
        );
        assert_eq!(
            mid_info.import_policy_routes_permitted,
            before_info.import_policy_routes_permitted
        );
        assert_eq!(
            mid_info.import_policy_routes_denied,
            before_info.import_policy_routes_denied
        );

        let partial = walk_rx
            .await
            .unwrap()
            .expect_err("failed peer and silent tail must report failure");
        assert_eq!(partial.failed.len(), SILENT_TAIL + 1);
        assert!(
            partial
                .failed
                .iter()
                .all(|(_, msg)| msg.starts_with("hot-apply:"))
        );
        assert!(partial.failed.iter().any(|(peer, _)| *peer == failed_key));

        drop(cmd_tx);
        drop(operator_tx);
        manager_task.await.unwrap();
    }
}

/// Read servicing after a failed peer is not RIB time: 1,230 silent sessions
/// with one 100 ms read each spend 123 s on reads alone, and the last healthy
/// peer must still get its RIB step.
#[tokio::test(start_paused = true)]
async fn honor_walk_reads_after_failed_peers_do_not_exhaust_rib_budget() {
    const SILENT_COUNT: usize = 1_230;

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (mut manager, _cmd_tx, operator_tx, mut rib_rx) = honor_manager_with_operator_lane();
        let rib = tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                    let _ = reply.send(Ok(()));
                }
            }
        });
        let (_first, last) = populate_honor_walk_peers(&mut manager, SILENT_COUNT);
        let silent = manager.peers.iter().nth(1).unwrap().0.clone();
        // One read is always waiting, and a silent session costs it 100 ms.
        let reader = tokio::spawn(async move {
            let mut served = 0_usize;
            loop {
                let info = query_operator_peer_state(&operator_tx, &silent).await;
                assert!(info.stale);
                served += 1;
                if served == SILENT_COUNT {
                    return;
                }
            }
        });

        let partial = kind.apply(&mut manager, true).await.unwrap_err();
        assert_eq!(partial.failed.len(), SILENT_COUNT);
        assert!(
            !partial.failed.iter().any(|(peer, _)| peer.address == last),
            "healthy peer {last} must not lose its RIB step to served reads"
        );
        tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("one read is served after every failed peer")
            .unwrap();

        for (_, managed) in manager.peers.drain() {
            managed.into_parts().0.shutdown().await.unwrap().unwrap();
        }
        drop(manager);
        rib.await.unwrap();
    }
}

/// Reads whose callers gave up are discarded without spending the one answer
/// a seam allows, so a live read in the last slot of a full lane is still
/// served at the next one. Each discarded read still reports its queue wait.
#[tokio::test(start_paused = true)]
async fn honor_walk_abandoned_reads_do_not_delay_a_live_one() {
    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (mut manager, cmd_tx, operator_tx, _rib_rx) = honor_manager_with_operator_lane();
        for index in 0..20 {
            let addr = honor_walk_peer_ip(index);
            let mode = Arc::new(std::sync::Mutex::new(Some(HonorMiddleMode::Silent)));
            let session = spawn_honor_test_session(addr, mode);
            insert_test_managed_peer(&mut manager, addr, session, false);
        }
        let metrics = manager.metrics.clone();
        let manager_task = tokio::spawn(manager.run());
        let (walk_cmd, walk_rx) = honor_walk_command(kind, true);
        cmd_tx.send(walk_cmd).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;

        let started = tokio::time::Instant::now();
        let abandoned = operator_tx.max_capacity() - 1;
        for index in 0..abandoned {
            if index % 2 == 0 {
                drop(list_peers(&operator_tx).await);
            } else {
                drop(has_peer_address(&operator_tx, honor_walk_peer_ip(0)).await);
            }
        }
        let live = has_peer_address(&operator_tx, honor_walk_peer_ip(0)).await;
        assert!(live.await.unwrap());
        let waited = started.elapsed();
        assert!(
            waited <= Duration::from_millis(750),
            "abandoned reads delayed a live one: {waited:?}"
        );
        let (observed, _, _) = super::operator_read_wait::wait_series(&metrics, "unfenced");
        assert_eq!(observed, u64::try_from(abandoned + 1).unwrap());

        walk_rx.await.unwrap().unwrap_err();
        drop((cmd_tx, operator_tx));
        manager_task.await.unwrap();
    }
}

/// How a purge test session answers; every other command succeeds.
#[derive(Default)]
struct PurgeSession {
    /// `PurgeImportRetention` commands received.
    attempts: AtomicUsize,
    /// Answer the purge instead of keeping it waiting.
    answers: std::sync::atomic::AtomicBool,
    /// Refuse the export install that follows an accepted import install.
    refuses_export: std::sync::atomic::AtomicBool,
}

/// A session with a purge of its own to settle when `retained` is given.
fn insert_purge_session(
    manager: &mut PeerManager,
    addr: IpAddr,
    retained: Option<&rustbgpd_transport::handle::RetainedConnectionState>,
) -> Arc<PurgeSession> {
    let script = Arc::new(PurgeSession::default());
    let session = Arc::clone(&script);
    let (commands, mut receiver) = mpsc::channel::<PeerCommand>(64);
    let (publication, counters) =
        tokio::sync::watch::channel(Some(installed_policy(1, Some(&PolicyChain::new(vec![])))));
    let task = tokio::spawn(async move {
        let mut import_generation = 1;
        let mut parked = Vec::new();
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::Shutdown => break,
                PeerCommand::PurgeImportRetention { reply } => {
                    session.attempts.fetch_add(1, Ordering::SeqCst);
                    if session.answers.load(Ordering::SeqCst) {
                        let _ = reply.send(Ok(None));
                    } else {
                        parked.push(reply);
                    }
                }
                command => {
                    if let PeerCommand::UpdateImportPolicy { policy, .. } = &command {
                        import_generation += 1;
                        publication.send_replace(Some(installed_policy(
                            import_generation,
                            policy.as_deref(),
                        )));
                    }
                    let fail = matches!(command, PeerCommand::UpdateExportPolicy { .. })
                        && session.refuses_export.load(Ordering::SeqCst);
                    answer_session(command, addr, true, fail);
                }
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts_with_import_policy_counters(commands, task, counters);
    if let Some(retained) = retained {
        handle.inherit_retained_connection(retained);
    }
    insert_test_managed_peer(manager, addr, handle, false);
    script
}

fn failed_addresses(
    partial: &rustbgpd_api::peer_types::HonorKnobPartial,
) -> std::collections::BTreeSet<IpAddr> {
    partial
        .failed
        .iter()
        .map(|(peer, _)| peer.address)
        .collect()
}

fn spawn_export_acking_rib(mut rib_rx: mpsc::Receiver<RibUpdate>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    })
}

/// A purge that isn't confirmed is attempted once per honor change, whatever
/// the number of neighbors, and only its own neighbor is reported.
#[tokio::test]
async fn honor_walk_attempts_each_open_purge_once() {
    const SILENT: usize = 4;
    let retained = Box::pin(super::gr_static_reload::bound_import_retention_state()).await;
    tokio::time::pause();

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        for total in [8_usize, 32] {
            let (mut manager, _cmd_tx, _op_tx, rib_rx) = honor_manager_with_operator_lane();
            let _rib = spawn_export_acking_rib(rib_rx);
            let sessions: Vec<_> = (0..total)
                .map(|index| {
                    insert_purge_session(
                        &mut manager,
                        honor_walk_peer_ip(index),
                        (index < SILENT).then_some(&retained),
                    )
                })
                .collect();
            let silent = (0..SILENT).map(honor_walk_peer_ip).collect();

            // The second change finds the first one's purges still open.
            for (round, enabled) in [(1, true), (2, false)] {
                let partial = kind
                    .apply(&mut manager, enabled)
                    .await
                    .expect_err("unconfirmed purges are reported");
                let attempts: Vec<_> = sessions
                    .iter()
                    .map(|session| session.attempts.load(Ordering::SeqCst))
                    .collect();
                assert!(
                    attempts[..SILENT].iter().all(|count| *count == round)
                        && attempts[SILENT..].iter().all(|count| *count == 0),
                    "{kind:?}, {total} neighbors, change {round}: {attempts:?}"
                );
                assert_eq!(partial.failed.len(), SILENT, "{partial}");
                assert_eq!(failed_addresses(&partial), silent, "{partial}");
                assert_eq!(manager.outstanding_import_retention.len(), SILENT);
            }
        }
    }
}

/// With 40 sessions that don't answer their purge, a read waits for one of
/// them, not for all.
#[tokio::test]
async fn honor_walk_serves_a_read_between_two_unanswered_purges() {
    const SILENT: usize = 40;
    let retained = Box::pin(super::gr_static_reload::bound_import_retention_state()).await;
    tokio::time::pause();

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (mut manager, cmd_tx, operator_tx, rib_rx) = honor_manager_with_operator_lane();
        let _rib = spawn_export_acking_rib(rib_rx);
        for index in 0..SILENT {
            insert_purge_session(&mut manager, honor_walk_peer_ip(index), Some(&retained));
        }
        let manager_task = tokio::spawn(manager.run());
        let started = tokio::time::Instant::now();
        let (command, reply) = honor_walk_command(kind, true);
        cmd_tx.send(command).await.unwrap();

        tokio::time::sleep(Duration::from_millis(250)).await;
        let asked = tokio::time::Instant::now();
        assert!(
            has_peer_address(&operator_tx, honor_walk_peer_ip(0))
                .await
                .await
                .unwrap()
        );
        assert!(
            asked.elapsed() <= PEER_POLICY_UPDATE_TIMEOUT,
            "{kind:?}: read waited {:?}",
            asked.elapsed()
        );

        let partial = reply.await.unwrap().expect_err("40 unconfirmed purges");
        assert_eq!(partial.failed.len(), SILENT);
        assert!(
            started.elapsed() <= PEER_POLICY_UPDATE_TIMEOUT * 41,
            "{kind:?}: one timeout per session, took {:?}",
            started.elapsed()
        );
        drop((cmd_tx, operator_tx));
        manager_task.await.unwrap();
    }
}

/// A neighbor can take the new import chain and then fail a later step. Its
/// purge is attempted and reported with that failure, and an unchanged
/// re-drive, which sees no import change, still settles it.
#[tokio::test]
async fn honor_walk_settles_the_purge_of_a_neighbor_that_failed_a_later_step() {
    let retained = Box::pin(super::gr_static_reload::bound_import_retention_state()).await;
    tokio::time::pause();

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (mut manager, _cmd_tx, _op_tx, rib_rx) = honor_manager_with_operator_lane();
        let _rib = spawn_export_acking_rib(rib_rx);
        let failing = honor_walk_peer_ip(0);
        let session = insert_purge_session(&mut manager, failing, Some(&retained));
        session.refuses_export.store(true, Ordering::SeqCst);
        manager
            .peers
            .get_mut(&key(failing))
            .unwrap()
            .export_install_unknown = true;
        for index in 1..4 {
            insert_purge_session(&mut manager, honor_walk_peer_ip(index), None);
        }

        let partial = kind.apply(&mut manager, true).await.unwrap_err();
        let [(peer, reason)] = partial.failed.as_slice() else {
            panic!("{kind:?}: only the failing neighbor is reported: {partial}");
        };
        assert_eq!(peer.address, failing);
        assert!(
            reason.contains("hot-apply: ") && reason.contains("; purge: "),
            "{kind:?}: {reason}"
        );

        session.refuses_export.store(false, Ordering::SeqCst);
        session.answers.store(true, Ordering::SeqCst);
        kind.apply(&mut manager, true)
            .await
            .expect("the re-drive settles the neighbor");
        assert_eq!(session.attempts.load(Ordering::SeqCst), 2);
        assert!(manager.outstanding_import_retention.is_empty());
    }
}

/// An open purge survives an unrelated edit that fails or is rolled back. A
/// re-drive retries it even though its neighbor needs nothing else, and one
/// the session settled by itself costs no further command.
#[tokio::test]
async fn open_purges_survive_a_failed_edit_and_settle_on_the_redrive() {
    let retained = Box::pin(super::gr_static_reload::bound_import_retention_state()).await;
    tokio::time::pause();

    for kind in [HonorKnobKind::GracefulShutdown, HonorKnobKind::Blackhole] {
        let (mut manager, _cmd_tx, _op_tx, rib_rx) = honor_manager_with_operator_lane();
        let _rib = spawn_export_acking_rib(rib_rx);
        let [late, reconnected, healthy] = [0, 1, 2].map(honor_walk_peer_ip);
        let late_session = insert_purge_session(&mut manager, late, Some(&retained));
        let reconnected_session = insert_purge_session(&mut manager, reconnected, Some(&retained));
        insert_purge_session(&mut manager, healthy, None);
        let open = [key(late), key(reconnected)].into();

        kind.apply(&mut manager, true).await.unwrap_err();
        assert_eq!(manager.outstanding_import_retention, open);

        manager.begin_import_retention_scope();
        manager.pending_import_retention.insert(key(healthy));
        manager.end_import_retention_scope(false).await.unwrap();
        assert!(manager.pending_import_retention.is_empty());
        assert_eq!(manager.outstanding_import_retention, open);

        manager.pending_import_retention.insert(key(healthy));
        manager.discard_pending_import_retention();
        assert!(manager.pending_import_retention.is_empty());
        assert_eq!(manager.outstanding_import_retention, open);

        // A new connection clears the claim the old one left behind.
        manager.peers[&key(reconnected)]
            .handle()
            .inherit_retained_connection(
                &rustbgpd_transport::handle::RetainedConnectionState::default(),
            );
        let partial = kind
            .apply(&mut manager, true)
            .await
            .expect_err("a purge that is still open is never reported clean");
        assert_eq!(failed_addresses(&partial), [late].into());

        late_session.answers.store(true, Ordering::SeqCst);
        kind.apply(&mut manager, true)
            .await
            .expect("the late answer settles the purge");
        assert!(manager.outstanding_import_retention.is_empty());
        assert_eq!(late_session.attempts.load(Ordering::SeqCst), 3);
        assert_eq!(reconnected_session.attempts.load(Ordering::SeqCst), 1);
    }
}
