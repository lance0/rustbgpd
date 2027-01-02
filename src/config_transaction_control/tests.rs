use super::*;
use crate::config::FibTableConfig;
use crate::fib_runtime::{FibRuntimeCommand, OwnedFibReplaceOutcome};
use crate::test_support::{assert_tier_authorized_test_config, tier_authorized_uds_test_config};
use rustbgpd_api::peer_types::{
    CatalogMutationError, ConfigPersistAck, ConfigPersistError, FibTableSnapshot,
    PolicySnapshotApplyError, RestoredPolicySnapshot, RuntimeConfigDiff,
    RuntimeConfigTransactionCandidate, RuntimeConfigTransactionPlan,
    RuntimeConfigTransactionPlanError,
};
use rustbgpd_api::rib_service::FibTableControlError;
use rustbgpd_policy::PolicyAction;
use rustbgpd_rib::PeerId;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
#[cfg(debug_assertions)]
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use tokio::sync::Mutex;

fn tier_transaction_test_config(source: &str) -> String {
    let prepared = tier_authorized_uds_test_config(source);
    let config = Config::load_toml_with_diagnostics(&prepared, "transaction test config")
        .expect("transaction test config must parse");
    assert_tier_authorized_test_config(&config);
    prepared
}

fn base_toml(extra: &str) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002

{extra}
"#
    ))
}

/// Body of the function whose signature starts with `signature`, from its
/// opening brace through the matching closing brace. Braces inside string
/// literals are not skipped; none of the extracted bodies contain an
/// unbalanced one.
fn fn_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let rest = &source[source.find(signature).expect("function signature present")..];
    let open = rest.find('{').expect("function has a body");
    let mut depth = 0usize;
    for (offset, byte) in rest.bytes().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &rest[open..=offset];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced braces after {signature}");
}

#[test]
fn srv6_apply_summary_names_machine_check_and_vrf_command() {
    let summary = super::srv6_apply_summary(2, 1);
    assert!(
        summary.contains("2 VRF(s), 1 locator(s) configured."),
        "{summary}"
    );
    assert!(
        summary.contains("`rbgp vrf` shows if each VRF is ready."),
        "{summary}"
    );
}

#[test]
fn fn_body_ends_at_the_matching_brace_and_excludes_the_next_item() {
    let first = "fn first() {\n    if a { b(); }\n    first_tail();\n}\n";
    let second = "fn second() {\n    second_marker();\n}\n";
    let first_then_second = format!("{first}\n{second}");
    let second_then_first = format!("{second}\n{first}");
    let body = fn_body(&first_then_second, "fn first");
    assert!(body.starts_with('{') && body.ends_with('}'));
    assert!(body.contains("first_tail();"));
    assert!(!body.contains("second_marker"));
    assert_eq!(fn_body(&second_then_first, "fn first"), body);
}

#[test]
fn production_snapshot_callers_are_fenced_to_the_accepted_helper() {
    fn count_all(sources: &[&str], needle: &str) -> usize {
        sources
            .iter()
            .map(|source| source.matches(needle).count())
            .sum()
    }

    let source = include_str!("../config_transaction_control.rs");
    let production = source.split("#[cfg(test)]\nmod tests;").next().unwrap();
    let live_policy_impact = include_str!("live_policy_impact.rs");
    let production_sources = [production, live_policy_impact];
    assert_eq!(
        count_all(&production_sources, ".accepted_runtime_snapshot()"),
        2,
        "gNMI Set construction plus the test-only authority fallback use the accepted helper"
    );
    assert_eq!(
        count_all(&production_sources, ".accepted_prior_snapshot()"),
        1,
        "confirmed rollback must bind one accepted provenance generation"
    );
    assert_eq!(
        count_all(
            &production_sources,
            "use crate::reload::runtime_config_snapshot;"
        ),
        0
    );
    let apply = production
        .rsplit_once("let committed_candidate_toml")
        .unwrap()
        .1;
    assert!(!apply.contains("request.candidate_toml"));
    assert_eq!(
        count_all(&production_sources, "stage_preloaded_config_snapshot("),
        7,
        "one typed staging helper plus all six transaction-family calls"
    );
    assert_eq!(
        count_all(&production_sources, "TransactionConfigScope::FibTablesOnly"),
        1,
        "only the pure-FIB family may use the overlay scope"
    );
    assert_eq!(
        count_all(
            &production_sources,
            "PeerManagerCommand::StageConfigSnapshot"
        ),
        0
    );
    assert_eq!(
        count_all(
            &production_sources,
            "PeerManagerCommand::RestoreConfigSnapshot"
        ),
        0
    );

    let reload = include_str!("../reload.rs");
    let legacy = reload
        .find("pub(crate) async fn runtime_config_snapshot(")
        .unwrap();
    assert!(reload[..legacy].ends_with("#[cfg(test)]\n"));
}

#[test]
fn unwatched_apply_retains_response_attachment_through_settlement() {
    let source = include_str!("../config_transaction_control.rs");
    let production = source.split("#[cfg(test)]\nmod tests;").next().unwrap();
    let fallback = production
        .rsplit_once("let Some((watchdog, daemon_gate)) = self.settlement.clone() else {")
        .unwrap()
        .1
        .split_once("};")
        .unwrap()
        .0;
    let apply = fallback.find(".apply_locked(").unwrap();
    let detach = fallback.find("drop(context);").unwrap();
    let response = fallback.find("return result;").unwrap();
    assert!(apply < detach && detach < response);
}

#[tokio::test(start_paused = true)]
async fn unwatched_owned_operation_panic_reports_task_lost() {
    let (peer_tx, _peer_rx) = mpsc::channel(1);
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx, None, Vec::new()),
        BgpMetrics::new(),
    );
    let (context, _attachment) = OwnedRuntimeConfigRequestContext::unary();
    let operation = controller.execute_owned_operation::<(), ConfigTransactionApplyError, _, _>(
        RuntimeConfigOperationKind::Apply,
        None,
        context,
        "test shutdown message",
        "unwatched owned operation task lost",
        |_, _| async { panic!("injected owned operation panic") },
    );
    let result = tokio::time::timeout(Duration::from_secs(1), operation)
        .await
        .expect("an unwatched panicking task must report task-lost instead of parking");
    assert!(matches!(
        result,
        Err(ConfigTransactionApplyError::Internal(_))
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the source proof inventories every transaction family mutation and recovery boundary"
)]
fn owned_transaction_phase_boundaries_are_closed() {
    fn body<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
        source
            .split_once(start)
            .unwrap()
            .1
            .split_once(end)
            .unwrap()
            .0
    }

    let source = include_str!("../config_transaction_control.rs");
    let live_policy_impact = include_str!("live_policy_impact.rs");
    let generation = include_str!("generation.rs");
    let apply = body(
        source,
        "async fn apply_config_transaction_locked_with_preloaded",
        "async fn commit_apply_family(",
    );
    assert!(
        apply
            .find("let (plan, candidate, typed_plan) = if let")
            .unwrap()
            < apply.find("commit_apply_family(").unwrap()
    );
    assert!(
        apply.find("plan_loaded_candidate(").unwrap()
            < apply.find("progress.begin_mutation()").unwrap()
    );
    assert!(
        apply.find("progress.begin_mutation()").unwrap()
            < apply
                .find("ConfiguredOwnerPublicationOperation::Begin")
                .unwrap()
    );
    assert!(
        apply
            .find("ConfiguredOwnerPublicationOperation::Begin")
            .unwrap()
            < apply.find("commit_apply_family(").unwrap()
    );
    assert!(
        apply
            .find("response.runtime_snapshot_token = authoritative.plan.runtime_snapshot_token")
            .unwrap()
            < apply
                .find("ConfiguredOwnerPublicationOperation::Publish(publication)")
                .unwrap()
    );

    let dispatch = body(
        source,
        "async fn commit_apply_family(",
        "fn confirmed_apply_loosens_outbound_limits",
    );
    assert!(
        dispatch
            .find("prepare_outbound_prefix_limit_transaction")
            .unwrap()
            < dispatch.find("commit_apply_family_inner(").unwrap()
    );
    assert!(!dispatch.contains("progress.begin_mutation()"));

    let reload = include_str!("../reload.rs");
    for (start, end) in [
        (
            "async fn dispatch_rib_mutation_step",
            "/// Preflight `config`'s outbound prefix maxima",
        ),
        ("async fn dispatch_actor_mutation_step", "fn step_result"),
    ] {
        let mutation_dispatch = body(reload, start, end);
        let reserve = mutation_dispatch.find(".reserve().await").unwrap();
        let mutation = mutation_dispatch.find("progress.begin_mutation()").unwrap();
        let send = mutation_dispatch
            .find("permit.send(build(reply_tx))")
            .unwrap();
        assert!(reserve < mutation && mutation < send, "{start}");
    }
    for (send, phase) in [
        (
            "permit.send(PeerManagerCommand::ReconcilePeers",
            "progress.begin_mutation()",
        ),
        (
            "permit.send(FibRuntimeCommand::OwnedReplaceTables",
            "progress.begin_mutation()",
        ),
    ] {
        let send = reload.find(send).unwrap();
        let mutation = reload[..send].rfind(phase).unwrap();
        let reserve = reload[..mutation].rfind(".reserve().await").unwrap();
        assert!(reserve < mutation && mutation < send);
    }

    let rotation = include_str!("../peer_manager/rotation.rs");
    for (start, end) in [
        (
            "async fn preflight_tcp_ao_add_only(",
            "async fn apply_tcp_ao_add_only(",
        ),
        (
            "async fn preflight_tcp_ao_delete(",
            "async fn apply_tcp_ao_delete(",
        ),
        (
            "async fn preflight_tcp_ao_selection(",
            "async fn apply_tcp_ao_selection(",
        ),
    ] {
        let preflight = body(rotation, start, end);
        // Each preflight owns only the plan: no access to manager state,
        // even while the manager pumps readiness around it.
        assert!(!preflight.contains("self"), "{start}");
    }
    for (start, end) in [
        (
            "fn build_tcp_ao_add_only_plan(",
            "fn build_tcp_ao_selection_plan(",
        ),
        (
            "fn build_tcp_ao_selection_plan(",
            "fn build_tcp_ao_deletion_plan(",
        ),
        (
            "fn build_tcp_ao_deletion_plan(",
            "async fn preflight_tcp_ao_rotation(",
        ),
    ] {
        assert!(body(rotation, start, end).contains("&self,"), "{start}");
    }
    let dispatch = body(
        rotation,
        "async fn preflight_tcp_ao_rotation(",
        "async fn apply_tcp_ao_rotation(",
    );
    for mutation in [
        "retain_desired_inventory",
        "mark_tcp_ao_rotation_failed",
        "self.tcp_ao_rotation =",
        ".get_mut(",
    ] {
        assert!(!dispatch.contains(mutation), "preflight: {mutation}");
    }
    for (start, end, first_session_mutation, phase) in [
        (
            "async fn apply_tcp_ao_add_only(",
            "async fn preflight_tcp_ao_delete(",
            "apply_to_session(",
            "TcpAoRotationPhase::AddOnly",
        ),
        (
            "async fn apply_tcp_ao_delete(",
            "async fn preflight_tcp_ao_selection(",
            "apply_delete_session(",
            "TcpAoRotationPhase::Deleting",
        ),
        (
            "async fn apply_tcp_ao_selection(",
            "#[cfg(test)]\nmod tests",
            "apply_selection_session(",
            "TcpAoRotationPhase::Selecting",
        ),
    ] {
        let apply = body(rotation, start, end);
        assert!(
            apply.find(phase).unwrap() < apply.find(first_session_mutation).unwrap(),
            "{start}"
        );
    }

    let listener = include_str!("../../crates/transport/src/listener.rs");
    let listener_dispatch = body(
        listener,
        "async fn dispatch<T, F>(",
        "/// Validate the complete desired listener inventory",
    );
    let reserve = listener_dispatch.find("self.tx.reserve()").unwrap();
    let phase = listener_dispatch.find("before_dispatch();").unwrap();
    let send = listener_dispatch.find("permit.send(command)").unwrap();
    assert!(reserve < phase && phase < send);

    let evpn = include_str!("../evpn_runtime_converger.rs");
    let changed_apply = body(
        evpn,
        "pub(crate) async fn apply_config_if_changed",
        "fn reload_state(",
    );
    // One occurrence in the function body: the apply compares the file
    // against the committed baseline before it converges.
    assert_eq!(
        changed_apply.matches("changed(&config, &baseline)").count(),
        1
    );
    assert!(
        changed_apply.find("changed(&config, &baseline)").unwrap()
            < changed_apply
                .find("apply_candidate_config_locked(&config, false, begin_mutation)")
                .unwrap()
    );
    let candidate_apply = body(
        evpn,
        "async fn apply_evpn_runtime_candidate_locked",
        "/// Apply the #268-decomposed primitive steps",
    );
    let commit_path = candidate_apply.split_once("if plan.is_noop() {").unwrap().1;
    assert!(
        commit_path.find("validate_supported_plan_shape").unwrap()
            < commit_path.find("begin_mutation();").unwrap()
    );
    assert!(
        commit_path.rfind("begin_mutation();").unwrap()
            < commit_path.find("converger.converge(").unwrap()
    );

    for (family_source, start, end, first_mutation) in [
        (
            source,
            "async fn commit_fib_transaction(",
            "fn apply_family(",
            "stage_preloaded_config_snapshot(",
        ),
        (
            source,
            "async fn commit_candidate_snapshot_locked(",
            "async fn commit_dynamic_neighbors_locked(",
            "stage_preloaded_config_snapshot(",
        ),
        (
            source,
            "async fn commit_dynamic_neighbors_locked(",
            "async fn commit_static_neighbors_locked(",
            "stage_preloaded_config_snapshot(",
        ),
        (
            source,
            "async fn commit_static_neighbors_locked(",
            "struct PeerSessionReshapeCommit",
            "stage_preloaded_config_snapshot(",
        ),
        (
            live_policy_impact,
            "async fn commit_live_policy_impact_locked(",
            "#[derive(Default)]",
            "stage_preloaded_config_snapshot(",
        ),
        (
            source,
            "async fn commit_peer_session_reshape_locked(",
            "async fn send_bounce_dynamic_range_peers(",
            "stage_preloaded_config_snapshot(",
        ),
        (
            generation,
            "async fn commit_generation_locked(",
            "async fn settle_sessions(",
            "InternalCommand::ApplyTransactionGeneration",
        ),
    ] {
        let owned = body(family_source, start, end);
        let reserve = owned.find("reserve_persist_permit(").unwrap();
        let mutation = owned.find("progress.begin_mutation()").unwrap();
        let staged = owned.find("stage_candidate_config(").unwrap();
        let first_mutation = owned.find(first_mutation).unwrap();
        let settling = owned.find("progress.begin_settling()").unwrap();
        let publication = owned.find("staged.commit()").unwrap();
        // The durable disk stage is the first thing after the owned phase
        // begins and precedes every runtime mutation; publication of that
        // stage is the last step after settling begins.
        assert!(reserve < mutation && mutation < staged, "{start}");
        assert!(
            staged < first_mutation && first_mutation < settling,
            "{start}"
        );
        assert!(settling < publication, "{start}");
    }

    for (family_source, start, end, rollback, expected) in [
        (
            source,
            "async fn commit_fib_transaction(",
            "fn apply_family(",
            "restore_preloaded_snapshot_after_error(",
            1,
        ),
        (
            source,
            "async fn commit_dynamic_neighbors_locked(",
            "async fn commit_static_neighbors_locked(",
            "rollback_snapshot_after_error(",
            1,
        ),
        (
            source,
            "async fn commit_static_neighbors_locked(",
            "struct PeerSessionReshapeCommit",
            "rollback_snapshot_after_error(",
            2,
        ),
        (
            source,
            "async fn commit_static_neighbors_locked(",
            "struct PeerSessionReshapeCommit",
            "rollback_static_and_snapshot(",
            6,
        ),
        (
            live_policy_impact,
            "async fn commit_live_policy_impact_locked(",
            "#[derive(Default)]",
            "rollback_snapshot_after_error(",
            2,
        ),
        (
            source,
            "async fn commit_peer_session_reshape_locked(",
            "async fn send_bounce_dynamic_range_peers(",
            "rollback_snapshot_after_error(",
            3,
        ),
    ] {
        let owned = body(family_source, start, end);
        let pre_persist = owned.split_once("staged.commit()").unwrap().0;
        assert_eq!(pre_persist.matches(rollback).count(), expected, "{start}");
        for prefix in pre_persist.split(rollback).take(expected) {
            let after_phase = prefix.rsplit_once("progress.begin_settling();").unwrap().1;
            let structural = after_phase
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            assert_eq!(structural, "returnErr(", "{start}: {rollback}");
        }
    }

    let confirmed = body(
        source,
        "async fn apply_confirmed_locked(",
        "async fn confirm(",
    );
    assert!(
        confirmed.find("progress.begin_settling()").unwrap()
            < confirmed.find("match launch.publish(").unwrap()
    );
    let confirm = body(source, "async fn confirm_locked(", "async fn abort(");
    assert!(
        confirm.find("matching_pending(").unwrap()
            < confirm.find("progress.begin_settling()").unwrap()
    );
    let abort = body(
        source,
        "async fn abort_locked(",
        "async fn reset_rollback_duration_locked(",
    );
    assert!(
        abort.find("matching_pending(").unwrap() < abort.find("progress.begin_settling()").unwrap()
    );
    let auto = body(
        source,
        "async fn auto_revert(",
        "async fn matching_pending(",
    );
    assert!(
        auto.find("pending_for_timeout(").unwrap()
            < auto.find("progress.begin_settling()").unwrap()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one closed source inventory covers every runtime-config owner and prohibited bypass"
)]
fn runtime_config_coordinator_inventory_is_complete_and_closed() {
    fn production(source: &'static str) -> &'static str {
        source
            .split_once("\n#[cfg(test)]\nmod tests")
            .map_or(source, |v| v.0)
    }

    let server = production(include_str!("../../crates/api/src/server.rs"));
    let settlement = production(include_str!(
        "../../crates/api/src/runtime_config_settlement.rs"
    ));
    let neighbor = production(include_str!("../../crates/api/src/neighbor_service.rs"));
    let peer_group = production(include_str!("../../crates/api/src/peer_group_service.rs"));
    let policy = production(include_str!("../../crates/api/src/policy_service.rs"));
    let fib = production(include_str!("../fib_table_control.rs"));
    let transaction = production(include_str!("../config_transaction_control.rs"))
        .split_once("\n#[cfg(test)]\nasync fn apply_config_transaction(")
        .unwrap()
        .0;
    let main = production(include_str!("../main.rs"));
    let config_service = production(include_str!("../../crates/api/src/config_service.rs"));
    let gnmi_service = production(include_str!("../../crates/api/src/gnmi_service.rs"));
    let owners = [server, neighbor, peer_group, policy, fib, transaction, main];

    #[rustfmt::skip]
    let inventory = [
        (main, "RuntimeConfigCoordinator::new()", 1),
        (main, "\n                lock: runtime_config_lock.clone(),", 2),
        (main, "runtime_config_lock: runtime_config_lock.clone(),", 1),
        (main, "runtime_config_lock.acquire()", 0),
        (main, "RuntimeConfigOperationKind::Sighup,", 1),
        (main, "tokio::time::timeout_at(runtime_config_deadline, runtime_config_lock.acquire())", 0),
        (main, "RuntimeConfigSettlementWatchdog::new()", 1),
        (main, ".with_runtime_config_settlement(", 1),
        (main, "move || settlement_wait.wait_until_idle()", 0),
        (main, "move || settlement_wait.wait_until_idle_or_fail_stop()", 1),
        // Two owned mutation acquisitions plus the bounded, request-scoped
        // preview history capture; the preview is never a watchdog owner.
        (transaction, "self.deps.lock.acquire()", 3),
        (transaction, ".acquire().await", 0),
        (transaction, "CONFIG_TRANSACTION_COORDINATOR_ACQUIRE_TIMEOUT,", 3),
        (transaction, "acquire.await?", 0),
        (transaction, "self.acquire_for_auto_revert(acquire, auto_revert).await?", 1),
        (transaction, "return acquire.await;", 1),
        (transaction, "permit = &mut acquire =>", 1),
        (transaction, ".execute_owned_operation(", 5),
        (settlement, "let coordinator_permit = coordinator.acquire().await?;", 1),
        (settlement, "watchdog.register_owned(", 1),
        (fib, ".acquire()", 0),
        (neighbor, "self.execute_owned_neighbor_mutation(", 4),
        (neighbor, "reserve_config_event_slot(self.config_tx.clone(), principal).await?", 4),
        (server, "runtime_config_lock.acquire()", 0),
        (server, ".with_runtime_config_settlement(", 6),
        (server, "PeerGroupService::with_runtime_config_coordinator(", 2),
        (peer_group, "self.execute_owned_peer_group_mutation(", 4),
        (peer_group, "reserve_config_event_slot(self.config_tx.clone(), principal).await?", 4),
        (policy, "self.execute_owned_policy_mutation(", 12),
        (policy, "reserve_config_event_slot(self.config_tx.clone(), principal).await?", 12),
    ];
    for (source, shape, count) in inventory {
        assert_eq!(source.matches(shape).count(), count, "{shape}");
    }
    let preview = fn_body(transaction, "async fn preview_rollback");
    assert_eq!(preview.matches("self.deps.lock.acquire()").count(), 1);
    assert_eq!(
        preview
            .matches("CONFIG_TRANSACTION_COORDINATOR_ACQUIRE_TIMEOUT,")
            .count(),
        1
    );
    assert!(preview.contains("Some(self.deps.lock.clone())"));
    assert!(!preview.contains("execute_owned_operation"));
    assert!(!preview.contains("RuntimeConfigOperationKind"));
    assert!(!preview.contains("register_owned"));
    assert_eq!(
        server.matches(".try_acquire_owned()").count(),
        1,
        "only the explicit nonblocking coordinator API may probe ownership"
    );

    // AutoRevert appears twice: its registration, and the one deliberate
    // exemption from the bounded coordinator acquire.
    for (kind, count) in [
        ("GnmiSet", 1),
        ("Confirm", 1),
        ("Abort", 1),
        ("Rollback", 1),
        ("AutoRevert", 2),
    ] {
        assert_eq!(
            transaction
                .matches(&format!("RuntimeConfigOperationKind::{kind}"))
                .count(),
            count,
            "settlement registration inventory for {kind}"
        );
    }
    assert_eq!(
        transaction
            .matches("if kind == RuntimeConfigOperationKind::AutoRevert {")
            .count(),
        1,
        "only auto-revert may wait for the coordinator without a bound"
    );
    assert!(!settlement.contains("set_response_attached"));
    assert!(!server.contains("ConfigTransactionResponseAttachment"));
    assert!(!transaction.contains("response_attached: bool"));
    assert_eq!(
        main.matches("OwnedRuntimeConfigRequestContext::detached()")
            .count(),
        1,
        "SIGHUP must register as detached"
    );
    assert_eq!(
        transaction
            .matches("OwnedRuntimeConfigRequestContext::detached()")
            .count(),
        1,
        "AutoRevert must register as detached"
    );
    assert_eq!(
        config_service
            .matches("OwnedRuntimeConfigRequestContext::unary()")
            .count(),
        1,
        "Confirm must carry a unary attachment context"
    );
    assert_eq!(
        config_service
            .matches("OwnedRuntimeConfigRequestContext::unary_with_principal(")
            .count(),
        2,
        "Abort and Rollback must carry unary attachment contexts with attribution"
    );
    assert_eq!(
        gnmi_service
            .matches("OwnedRuntimeConfigRequestContext::unary_with_principal(")
            .count(),
        1,
        "gNMI Set must carry one unary attachment context"
    );
    let credential_reload = main
        .find("match reload_sighup_credentials(credentials.clone()).await")
        .unwrap();
    let credential_success = main[credential_reload..].find("Ok(generation) =>").unwrap();
    let credential_mutating = main[credential_reload..]
        .find("operation.advance_phase(RuntimeConfigSettlementPhase::Mutating)")
        .unwrap();
    let credential_effect = main[credential_reload..]
        .find("operation.mark_sighup_accepted_effect()")
        .unwrap();
    assert!(
        credential_success < credential_mutating && credential_mutating < credential_effect,
        "SIGHUP credential reload enters Mutating only after atomic publication"
    );
    let reload_dispatch = main
        .find("let outcome = reload_config_with_tcp_ao_recorded(")
        .unwrap();
    let acknowledged_arm = main
        .find("SighupReloadOutcome::Acknowledged(mut authority) => {")
        .unwrap();
    assert!(
        reload_dispatch < acknowledged_arm && acknowledged_arm < credential_reload,
        "SIGHUP credential rotation runs only for an acknowledged runtime generation"
    );
    let clean_arm = main
        .find("SighupReloadOutcome::CleanNoEffect(error) =>")
        .unwrap();
    let fenced_arm = main
        .find("SighupReloadOutcome::RecoveryFenced { error, reason } =>")
        .unwrap();
    assert_eq!(
        main.matches("finalize_sighup_authority(").count(),
        1,
        "exactly one SIGHUP finalization call site"
    );
    let finalize_call = main.find("finalize_sighup_authority(").unwrap();
    assert!(
        reload_dispatch < clean_arm
            && clean_arm < acknowledged_arm
            && fenced_arm < acknowledged_arm
            && acknowledged_arm < finalize_call,
        "finalize_sighup_authority adopts only an acknowledged SIGHUP generation: the call \
         site must follow the Acknowledged arm and never sit between the CleanNoEffect or \
         RecoveryFenced arms and it"
    );
    for kind in [
        "NeighborAdd",
        "NeighborDelete",
        "DynamicNeighborAdd",
        "DynamicNeighborDelete",
    ] {
        assert_eq!(
            neighbor
                .matches(&format!("RuntimeConfigOperationKind::{kind}"))
                .count(),
            1,
            "Neighbor4 settlement registration inventory for {kind}"
        );
        assert_eq!(
            settlement.matches(&format!("    {kind},")).count(),
            1,
            "closed operation-kind roster for {kind}"
        );
    }
    for kind in [
        "PolicySet",
        "PolicyDelete",
        "NeighborSetSet",
        "NeighborSetDelete",
        "GlobalImportChainSet",
        "GlobalExportChainSet",
        "GlobalImportChainClear",
        "GlobalExportChainClear",
        "NeighborImportChainSet",
        "NeighborExportChainSet",
        "NeighborImportChainClear",
        "NeighborExportChainClear",
    ] {
        assert_eq!(
            policy
                .matches(&format!("RuntimeConfigOperationKind::{kind}"))
                .count(),
            1,
            "Policy12 settlement registration inventory for {kind}"
        );
        assert_eq!(
            settlement.matches(&format!("    {kind},")).count(),
            1,
            "closed operation-kind roster for {kind}"
        );
    }
    for kind in [
        "PeerGroupSet",
        "PeerGroupDelete",
        "NeighborPeerGroupSet",
        "NeighborPeerGroupClear",
    ] {
        assert_eq!(
            peer_group
                .matches(&format!("RuntimeConfigOperationKind::{kind}"))
                .count(),
            1,
            "PeerGroup4 settlement registration inventory for {kind}"
        );
        assert_eq!(
            settlement.matches(&format!("    {kind},")).count(),
            1,
            "closed operation-kind roster for {kind}"
        );
    }
    let acquired = settlement
        .find("let coordinator_permit = coordinator.acquire().await?;")
        .unwrap();
    let registered = settlement.find("watchdog.register_owned(").unwrap();
    let body = settlement
        .find("let outcome = body(operation.clone()).await;")
        .unwrap();
    assert!(acquired < registered && registered < body);
    let owned_body = fn_body(neighbor, "async fn owned_neighbor_mutation_body");
    assert!(!owned_body.contains(".code()"));
    assert!(!owned_body.contains(".message()"));
    assert!(!owned_body.contains("to_string().contains"));
    let gate = owned_body.find("check_config_mutation_gate(").unwrap();
    let mutating = owned_body
        .find("advance_phase(RuntimeConfigSettlementPhase::Mutating)")
        .unwrap();
    let stage = owned_body
        .find("stage_runtime_config_event_typed(")
        .unwrap();
    let actor = owned_body
        .find("dispatch_owned_neighbor_mutation(")
        .unwrap();
    let settling = owned_body
        .find("advance_phase(RuntimeConfigSettlementPhase::SettlingRollback)")
        .unwrap();
    let commit = owned_body.find("staged.commit_typed()").unwrap();
    assert!(gate < mutating && mutating < stage && stage < actor);
    assert!(actor < settling && settling < commit);
    for legacy in [
        "PeerManagerCommand::DeletePeer",
        "PeerManagerCommand::DeleteDynamicRange",
    ] {
        assert!(!neighbor.contains(legacy), "Neighbor4 bypass: {legacy}");
    }
    let peer_manager = production(include_str!("../peer_manager/mod.rs"));
    assert_eq!(
        peer_manager.matches("coordinator.try_acquire()").count(),
        1,
        "rollback preview has one nonblocking planner-entry baseline check"
    );
    assert_eq!(
        peer_manager
            .matches("PeerManagerCommand::OwnedNeighborMutation")
            .count(),
        1
    );
    let owned_peer_group_body = fn_body(peer_group, "async fn owned_peer_group_mutation_body");
    assert!(!owned_peer_group_body.contains(".code()"));
    assert!(!owned_peer_group_body.contains(".message()"));
    assert!(!owned_peer_group_body.contains("to_string().contains"));
    let gate = owned_peer_group_body
        .find("check_config_mutation_gate(")
        .unwrap();
    let mutating = owned_peer_group_body
        .find("advance_phase(RuntimeConfigSettlementPhase::Mutating)")
        .unwrap();
    let stage = owned_peer_group_body
        .find("stage_runtime_config_event_typed(")
        .unwrap();
    let actor = owned_peer_group_body
        .find("dispatch_owned_catalog_mutation(")
        .unwrap();
    let settling = owned_peer_group_body
        .find("advance_phase(RuntimeConfigSettlementPhase::SettlingRollback)")
        .unwrap();
    let commit = owned_peer_group_body.find("staged.commit_typed()").unwrap();
    assert!(gate < mutating && mutating < stage && stage < actor);
    assert!(actor < settling && settling < commit);
    assert_eq!(
        peer_manager
            .matches("PeerManagerCommand::OwnedCatalogMutation")
            .count(),
        1
    );
    let owned_policy_body = fn_body(policy, "async fn owned_policy_mutation_body");
    assert!(!owned_policy_body.contains(".code()"));
    assert!(!owned_policy_body.contains(".message()"));
    assert!(!owned_policy_body.contains("to_string().contains"));
    let gate = owned_policy_body
        .find("check_config_mutation_gate(")
        .unwrap();
    let mutating = owned_policy_body
        .find("advance_phase(RuntimeConfigSettlementPhase::Mutating)")
        .unwrap();
    let stage = owned_policy_body
        .find("stage_runtime_config_event_typed(")
        .unwrap();
    let actor = owned_policy_body
        .find("dispatch_owned_catalog_mutation(")
        .unwrap();
    let settling = owned_policy_body
        .find("advance_phase(RuntimeConfigSettlementPhase::SettlingRollback)")
        .unwrap();
    let commit = owned_policy_body.find("staged.commit_typed()").unwrap();
    assert!(gate < mutating && mutating < stage && stage < actor);
    assert!(actor < settling && settling < commit);
    for legacy in [
        "PeerManagerCommand::SetPolicy",
        "PeerManagerCommand::DeletePolicy",
        "PeerManagerCommand::SetNeighborSet",
        "PeerManagerCommand::DeleteNeighborSet",
        "PeerManagerCommand::SetGlobalImportChain",
        "PeerManagerCommand::SetGlobalExportChain",
        "PeerManagerCommand::ClearGlobalImportChain",
        "PeerManagerCommand::ClearGlobalExportChain",
        "PeerManagerCommand::SetNeighborImportChain",
        "PeerManagerCommand::SetNeighborExportChain",
        "PeerManagerCommand::ClearNeighborImportChain",
        "PeerManagerCommand::ClearNeighborExportChain",
    ] {
        assert!(!policy.contains(legacy), "Policy12 bypass: {legacy}");
    }

    #[rustfmt::skip]
    let prohibited_apis = ["add_permits", "forget", "acquire_many", "wait_idle", "reopen", "pub fn reset", "impl Default for RuntimeConfigCoordinator"];
    for prohibited in prohibited_apis {
        assert!(!server.contains(prohibited), "{prohibited}");
    }
    assert_eq!(server.matches(".close();").count(), 1);
    assert_eq!(main.matches("runtime_config_lock.close();").count(), 1);
    let shutdown_gate = main.find("daemon_gate.begin_shutdown();").unwrap();
    let watched_idle = main
        .find("move || settlement_wait.wait_until_idle_or_fail_stop()")
        .unwrap();
    let drained = main
        .find("runtime_config_lock.wait_until_drained().await;")
        .unwrap();
    let closed = main.find("runtime_config_lock.close();").unwrap();
    assert!(shutdown_gate < closed && closed < watched_idle && watched_idle < drained);
    assert!(
        owners[1..6]
            .iter()
            .all(|source| !source.contains(".close();"))
    );
    let qualified_mutex = ["Arc<tokio::sync::Mutex<", "()>>"].concat();
    let imported_mutex = ["Arc<Mutex<", "()>>"].concat();
    for source in &owners[..6] {
        assert!(!source.contains(&qualified_mutex));
        assert!(!source.contains(&imported_mutex));
    }
    assert!(
        !main.contains(
            "let runtime_config_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));"
        )
    );
}

/// LAN-910: the `[[dynamic_neighbors]]` executor commits by snapshot
/// replacement, so this inventory comparison is its only listener fence —
/// `delete_dynamic_range`'s per-range fence never runs for transactions.
#[test]
fn dynamic_range_listener_auth_inventory_flags_protected_range_changes() {
    const MD5_RANGE: &str = r#"
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "md5-members"
"#;
    const GTSM_RANGE: &str = r#"
[[dynamic_neighbors]]
prefix = "10.10.0.0/24"
peer_group = "gtsm-members"
"#;
    const PLAIN_RANGE: &str = r#"
[[dynamic_neighbors]]
prefix = "10.8.0.0/24"
peer_group = "plain"
"#;
    let load = |ranges: &str| {
        Config::load_toml_with_diagnostics(
            &format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.md5-members]
md5_password = "secret"

[peer_groups.gtsm-members]
ttl_security = true

[peer_groups.plain]
{ranges}
"#
            ),
            "inventory test config",
        )
        .expect("inventory test config must parse")
    };
    let full = load(&format!("{MD5_RANGE}{GTSM_RANGE}{PLAIN_RANGE}"));
    let no_plain = load(&format!("{MD5_RANGE}{GTSM_RANGE}"));
    let no_md5 = load(&format!("{GTSM_RANGE}{PLAIN_RANGE}"));
    let no_gtsm = load(&format!("{MD5_RANGE}{PLAIN_RANGE}"));

    assert_eq!(
        dynamic_range_listener_auth_inventory(&full),
        dynamic_range_listener_auth_inventory(&no_plain),
        "removing an unprotected range must not change the listener inventory"
    );
    assert_ne!(
        dynamic_range_listener_auth_inventory(&full),
        dynamic_range_listener_auth_inventory(&no_md5),
        "removing an MD5-protected range must change the listener inventory"
    );
    assert_ne!(
        dynamic_range_listener_auth_inventory(&full),
        dynamic_range_listener_auth_inventory(&no_gtsm),
        "removing a GTSM-protected range must change the listener inventory"
    );
}

#[tokio::test]
async fn accepted_runtime_snapshot_keeps_split_runtime_external_state_document_only() {
    let dir = tempfile::tempdir().unwrap();
    let runtime_rpol = dir.path().join("runtime.rpol");
    let runtime_dataset = dir.path().join("runtime-customers.txt");
    let desired_rpol = dir.path().join("desired.rpol");
    let desired_dataset = dir.path().join("desired-customers.txt");
    for path in [
        &runtime_rpol,
        &runtime_dataset,
        &desired_rpol,
        &desired_dataset,
    ] {
        std::fs::write(path, "captured then deleted\n").unwrap();
    }

    let mut runtime = Config::load_toml_with_diagnostics(&base_toml(""), "runtime").unwrap();
    runtime.policy.rpol_files = vec![runtime_rpol.display().to_string()];
    runtime.policy.import_chain = vec!["runtime-in".to_string()];
    runtime.policy.datasets.insert(
        "runtime-customers".to_string(),
        crate::config::DatasetFileConfig {
            path: runtime_dataset.display().to_string(),
        },
    );

    let mut desired = Config::load_toml_with_diagnostics(&base_toml(""), "desired").unwrap();
    desired.policy.rpol_files = vec![desired_rpol.display().to_string()];
    desired.policy.import_chain = vec!["desired-in".to_string()];
    desired.policy.datasets.insert(
        "desired-customers".to_string(),
        crate::config::DatasetFileConfig {
            path: desired_dataset.display().to_string(),
        },
    );
    let desired_handle = Arc::new(rustbgpd_policy::datasets::DatasetHandle::new(
        "desired-customers",
        rustbgpd_policy::datasets::DatasetKind::Asn,
        rustbgpd_policy::datasets::DatasetData::Asn(rustbgpd_policy::sets::AsnSet::new([64500])),
    ));
    desired
        .policy
        .dataset_bindings
        .insert(Arc::clone(&desired_handle));
    let desired = AcceptedConfigSnapshot::from_config_for_test(desired);
    let (_accepted_tx, accepted_rx) = watch::channel(desired);

    let runtime_toml = crate::config::persisted_config_document(&runtime).unwrap();
    let runtime_rpol_files = runtime.policy.rpol_files.clone();
    for path in [runtime_rpol, runtime_dataset, desired_rpol, desired_dataset] {
        std::fs::remove_file(path).unwrap();
    }
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        for _ in 0..2 {
            let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = peer_rx.recv().await
            else {
                panic!("accepted snapshot helper must request the PM runtime TOML");
            };
            reply
                .send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: runtime_toml.clone(),
                    rpol_files: runtime_rpol_files.clone(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                }))
                .unwrap();
        }
    });
    let controller = ConfigTransactionController::new_accepted(
        deps_value(None, peer_tx, None, Vec::new()),
        BgpMetrics::new(),
        accepted_rx,
    );

    let gnmi_construction = controller.accepted_runtime_snapshot().await.unwrap();
    let confirmed_rollback = controller.accepted_runtime_snapshot().await.unwrap();
    for snapshot in [&gnmi_construction, &confirmed_rollback] {
        assert_eq!(snapshot.policy.import_chain, ["runtime-in"]);
        assert!(snapshot.policy.datasets.contains_key("runtime-customers"));
        assert!(!snapshot.policy.datasets.contains_key("desired-customers"));
        assert!(
            snapshot
                .policy
                .dataset_bindings
                .get("runtime-customers")
                .is_none()
        );
        assert!(
            snapshot
                .policy
                .dataset_bindings
                .get("desired-customers")
                .is_none()
        );
        assert!(snapshot.policy.rpol.policies.is_empty());
    }
    assert!(Arc::strong_count(&desired_handle) >= 1);
}

#[tokio::test]
async fn accepted_prior_snapshot_keeps_one_provenance_generation_across_await() {
    // Destructive proof: borrowing accepted_rx after the peer-manager await
    // labels the old runtime config with the replacement source manifest
    // sent while the reply is in flight, changing source_sha256 below.
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("policy.rpol");
    let config_path = dir.path().join("rustbgpd.toml");
    let customers = dir.path().join("customers.list");
    std::fs::write(&customers, "64500\n").unwrap();
    std::fs::write(
        &source,
        "dataset asn-set customers\n\
         policy p { term rest { if route.origin-as in customers { accept } } }\n",
    )
    .unwrap();
    std::fs::write(
        &config_path,
        base_toml(&format!(
            "[policy]\nrpol_files = [{source:?}]\nimport_chain = [\"p\"]\n\n\
             [policy.datasets.customers]\npath = {customers:?}\n"
        )),
    )
    .unwrap();
    let prior = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    std::fs::write(
        &source,
        "dataset asn-set customers\npolicy p { term rest { reject } }\n",
    )
    .unwrap();
    let replacement = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    assert_ne!(prior.source_sha256(), replacement.source_sha256());

    let runtime_toml = prior.normalized_toml().to_string();
    let runtime_rpol_files = prior.config_ref().policy.rpol_files.clone();
    let runtime_rpol = prior.config_ref().policy.rpol.clone();
    let expected_rpol = runtime_rpol.clone();
    let prior_source_sha256 = prior.source_sha256();
    let replacement_source_sha256 = replacement.source_sha256();
    let (accepted_tx, accepted_rx) = watch::channel(prior);
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = peer_rx.recv().await else {
            panic!("accepted prior helper must request the runtime snapshot");
        };
        accepted_tx.send(replacement).unwrap();
        reply
            .send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                toml: runtime_toml,
                rpol_files: runtime_rpol_files,
                rpol: runtime_rpol,
            }))
            .unwrap();
    });
    let controller = ConfigTransactionController::new_accepted(
        deps_value(None, peer_tx, None, Vec::new()),
        BgpMetrics::new(),
        accepted_rx,
    );

    std::fs::remove_file(&source).unwrap();
    std::fs::remove_file(&customers).unwrap();
    let (document, runtime) = controller.accepted_prior_snapshot().await.unwrap();
    // An undo restores this config, so it holds the policies that run now.
    assert_eq!(runtime.config_ref().policy.rpol, expected_rpol);
    runtime
        .config_ref()
        .validate()
        .expect("the running config is valid without a read of its policy files");
    for snapshot in [document, runtime] {
        assert_eq!(snapshot.source_sha256(), prior_source_sha256);
        assert_ne!(snapshot.source_sha256(), replacement_source_sha256);
    }
}

fn config_transaction_lifecycle_metric(
    controller: &ConfigTransactionController,
    operation: &str,
    outcome: &str,
) -> f64 {
    controller
        .metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_config_transaction_lifecycle_total")
        .and_then(|family| {
            family.get_metric().iter().find(|metric| {
                let label_value = |name| {
                    metric
                        .get_label()
                        .iter()
                        .find(|label| label.name() == name)
                        .map(prometheus::proto::LabelPair::value)
                };
                label_value("operation") == Some(operation)
                    && label_value("outcome") == Some(outcome)
            })
        })
        .map_or(0.0, |metric| metric.get_counter().get_value())
}

fn assert_config_transaction_lifecycle_metric(
    controller: &ConfigTransactionController,
    operation: &str,
    outcome: &str,
    expected: f64,
) {
    let actual = config_transaction_lifecycle_metric(controller, operation, outcome);
    assert!(
        (actual - expected).abs() < f64::EPSILON,
        "metric operation={operation} outcome={outcome}: got {actual}, expected {expected}"
    );
}

use crate::test_support::basic_fib_table as table;

fn snapshot(table: &FibTableConfig) -> FibTableSnapshot {
    FibTableSnapshot {
        name: table.name.clone(),
        table_id: table.table_id,
        metric: table.metric,
        protocol: table.protocol,
        resolve_via_table: table.resolve_via_table,
        families: table.families.clone(),
        allowed_peer_groups: table.allowed_peer_groups.clone(),
        allowed_neighbors: table.allowed_neighbors.clone(),
        max_routes: table.max_routes,
        maximum_paths: table.maximum_paths,
        maximum_paths_ebgp: table.maximum_paths_ebgp,
        maximum_paths_ibgp: table.maximum_paths_ibgp,
        policy: table.policy.clone(),
        allow_default_route: table.allow_default_route,
        preferred_sources: table.preferred_sources.clone(),
    }
}

fn custom_protocol_table() -> FibTableConfig {
    FibTableConfig {
        protocol: 201,
        ..table("core", 1001)
    }
}

fn fib_config(table: &FibTableConfig) -> Config {
    let protocol = if table.protocol == crate::config::DEFAULT_FIB_PROTOCOL {
        String::new()
    } else {
        format!("protocol = {}\n", table.protocol)
    };
    Config::load_toml_with_diagnostics(
        &base_toml(&format!(
            "[[fib_tables]]\nname = {:?}\ntable_id = {}\nmetric = {}\nfamilies = [\"ipv4_unicast\"]\n{protocol}",
            table.name, table.table_id, table.metric
        )),
        "FIB transaction fixture",
    )
    .unwrap()
}

/// Otherwise a dynamic member that an earlier edit left behind is named again
/// by an edit of the diagnostic settings.
#[test]
fn next_session_settings_change_no_dynamic_group() {
    let old = Config::load_toml_with_diagnostics(
        &base_toml(
            "[peer_groups.clients]\nfamilies = [\"ipv4_unicast\"]\n\n[[dynamic_neighbors]]\n\
             prefix = \"10.9.0.0/16\"\npeer_group = \"clients\"\nremote_asn = 65009\n",
        ),
        "dynamic range fixture",
    )
    .unwrap();
    let mut new = old.clone();
    new.policy.explain.enabled = !old.policy.explain.enabled;
    new.policy.reject_retention.enabled = !old.policy.reject_retention.enabled;
    assert_eq!(changed_dynamic_groups(&old, &new), [] as [String; 0]);
    new.peer_groups.get_mut("clients").unwrap().hold_time = Some(30);
    assert_eq!(changed_dynamic_groups(&old, &new), ["clients"]);
}

fn peer_config_from_toml(toml: &str, address: &str) -> PeerManagerNeighborConfig {
    let config =
        Config::load_toml_with_diagnostics(toml, "test config").expect("test config must parse");
    let address: std::net::IpAddr = address.parse().expect("test address must parse");
    let resolved = config.resolved_neighbors().expect("neighbors must resolve");
    let neighbor = resolved
        .iter()
        .find(|neighbor| neighbor.transport_config.remote_addr.ip() == address)
        .expect("neighbor must exist");
    crate::reload::build_peer_mgr_config(neighbor)
}

fn gnmi_set_add_neighbor(
    address: &str,
    remote_asn: u64,
) -> rustbgpd_api::server::GnmiSetTransaction {
    rustbgpd_api::server::GnmiSetTransaction {
        prefix: None,
        operations: vec![rustbgpd_api::server::GnmiSetOperation::Update(gnmi_update(
            gnmi_neighbor_config_path(address, "peer-as"),
            rustbgpd_api::gnmi::typed_value::Value::UintVal(remote_asn),
        ))],
        commit_action: None,
    }
}

fn gnmi_set_add_neighbor_confirmed(
    address: &str,
    remote_asn: u64,
    confirm_id: &str,
    timeout_seconds: u32,
) -> rustbgpd_api::server::GnmiSetTransaction {
    let mut transaction = gnmi_set_add_neighbor(address, remote_asn);
    transaction.commit_action = Some(rustbgpd_api::server::GnmiSetCommitAction::Commit {
        confirm_id: confirm_id.to_string(),
        confirm_timeout_seconds: timeout_seconds,
    });
    transaction
}

fn gnmi_set_commit_confirm(confirm_id: &str) -> rustbgpd_api::server::GnmiSetTransaction {
    rustbgpd_api::server::GnmiSetTransaction {
        prefix: None,
        operations: Vec::new(),
        commit_action: Some(rustbgpd_api::server::GnmiSetCommitAction::Confirm {
            confirm_id: confirm_id.to_string(),
        }),
    }
}

fn gnmi_set_commit_cancel(confirm_id: &str) -> rustbgpd_api::server::GnmiSetTransaction {
    rustbgpd_api::server::GnmiSetTransaction {
        prefix: None,
        operations: Vec::new(),
        commit_action: Some(rustbgpd_api::server::GnmiSetCommitAction::Cancel {
            confirm_id: confirm_id.to_string(),
        }),
    }
}

fn gnmi_set_peer_group_hold_time(
    name: &str,
    hold_time: u64,
) -> rustbgpd_api::server::GnmiSetTransaction {
    rustbgpd_api::server::GnmiSetTransaction {
        prefix: None,
        operations: vec![rustbgpd_api::server::GnmiSetOperation::Update(gnmi_update(
            gnmi_peer_group_path(name, &["timers", "config", "hold-time"]),
            rustbgpd_api::gnmi::typed_value::Value::UintVal(hold_time),
        ))],
        commit_action: None,
    }
}

fn gnmi_set_dynamic_neighbor(
    prefix: &str,
    peer_group: &str,
) -> rustbgpd_api::server::GnmiSetTransaction {
    rustbgpd_api::server::GnmiSetTransaction {
        prefix: None,
        operations: vec![
            rustbgpd_api::server::GnmiSetOperation::Update(gnmi_update(
                gnmi_dynamic_neighbor_path(prefix, &["config", "prefix"]),
                rustbgpd_api::gnmi::typed_value::Value::StringVal(prefix.to_string()),
            )),
            rustbgpd_api::server::GnmiSetOperation::Update(gnmi_update(
                gnmi_dynamic_neighbor_path(prefix, &["config", "peer-group"]),
                rustbgpd_api::gnmi::typed_value::Value::StringVal(peer_group.to_string()),
            )),
        ],
        commit_action: None,
    }
}

fn gnmi_set_rollback_duration(
    confirm_id: &str,
    timeout_seconds: u32,
) -> rustbgpd_api::server::GnmiSetTransaction {
    rustbgpd_api::server::GnmiSetTransaction {
        prefix: None,
        operations: Vec::new(),
        commit_action: Some(
            rustbgpd_api::server::GnmiSetCommitAction::SetRollbackDuration {
                confirm_id: confirm_id.to_string(),
                confirm_timeout_seconds: timeout_seconds,
            },
        ),
    }
}

fn gnmi_update(
    path: rustbgpd_api::gnmi::Path,
    value: rustbgpd_api::gnmi::typed_value::Value,
) -> rustbgpd_api::gnmi::Update {
    rustbgpd_api::gnmi::Update {
        path: Some(path),
        #[allow(deprecated)]
        value: None,
        val: Some(rustbgpd_api::gnmi::TypedValue { value: Some(value) }),
        duplicates: 0,
    }
}

fn gnmi_neighbor_config_path(address: &str, leaf: &str) -> rustbgpd_api::gnmi::Path {
    rustbgpd_api::gnmi::Path {
        #[allow(deprecated)]
        element: Vec::new(),
        origin: String::new(),
        elem: vec![
            gnmi_pe("network-instances"),
            gnmi_keyed_pe("network-instance", "name", "DEFAULT"),
            gnmi_pe("protocols"),
            gnmi_protocol_pe(),
            gnmi_pe("bgp"),
            gnmi_pe("neighbors"),
            gnmi_keyed_pe("neighbor", "neighbor-address", address),
            gnmi_pe("config"),
            gnmi_pe(leaf),
        ],
        target: String::new(),
    }
}

fn gnmi_peer_group_path(name: &str, tail: &[&str]) -> rustbgpd_api::gnmi::Path {
    let mut elem = vec![
        gnmi_pe("network-instances"),
        gnmi_keyed_pe("network-instance", "name", "DEFAULT"),
        gnmi_pe("protocols"),
        gnmi_protocol_pe(),
        gnmi_pe("bgp"),
        gnmi_pe("peer-groups"),
        gnmi_keyed_pe("peer-group", "peer-group-name", name),
    ];
    elem.extend(tail.iter().map(|name| gnmi_pe(name)));
    rustbgpd_api::gnmi::Path {
        #[allow(deprecated)]
        element: Vec::new(),
        origin: String::new(),
        elem,
        target: String::new(),
    }
}

fn gnmi_dynamic_neighbor_path(prefix: &str, tail: &[&str]) -> rustbgpd_api::gnmi::Path {
    let mut elem = vec![
        gnmi_pe("network-instances"),
        gnmi_keyed_pe("network-instance", "name", "DEFAULT"),
        gnmi_pe("protocols"),
        gnmi_protocol_pe(),
        gnmi_pe("bgp"),
        gnmi_pe("global"),
        gnmi_pe("dynamic-neighbor-prefixes"),
        gnmi_keyed_pe("dynamic-neighbor-prefix", "prefix", prefix),
    ];
    elem.extend(tail.iter().map(|name| gnmi_pe(name)));
    rustbgpd_api::gnmi::Path {
        #[allow(deprecated)]
        element: Vec::new(),
        origin: String::new(),
        elem,
        target: String::new(),
    }
}

fn gnmi_pe(name: &str) -> rustbgpd_api::gnmi::PathElem {
    rustbgpd_api::gnmi::PathElem {
        name: name.to_string(),
        key: HashMap::new(),
    }
}

fn gnmi_keyed_pe(name: &str, key: &str, value: &str) -> rustbgpd_api::gnmi::PathElem {
    rustbgpd_api::gnmi::PathElem {
        name: name.to_string(),
        key: HashMap::from([(key.to_string(), value.to_string())]),
    }
}

fn gnmi_protocol_pe() -> rustbgpd_api::gnmi::PathElem {
    rustbgpd_api::gnmi::PathElem {
        name: "protocol".to_string(),
        key: HashMap::from([
            ("identifier".to_string(), "BGP".to_string()),
            ("name".to_string(), "BGP".to_string()),
        ]),
    }
}

/// A session reconfigure or reshape reply keeps the actor's classification:
/// restored sessions mark the error, and a failed restore fences instead of
/// settling as a clean failure.
#[test]
fn peer_reconfigure_errors_keep_their_settlement_class() {
    let invalid = || PeerLifecycleError::Invalid("bad target".to_string());
    assert!(matches!(
        peer_reconfigure_error_to_apply_error(PeerReconfigureError::NoEffect(invalid())),
        ConfigTransactionApplyError::InvalidArgument(_)
    ));
    assert!(matches!(
        peer_reconfigure_error_to_apply_error(PeerReconfigureError::FullyCompensated(invalid())),
        ConfigTransactionApplyError::FullyCompensated(inner)
            if matches!(*inner, ConfigTransactionApplyError::InvalidArgument(_))
    ));
    assert!(matches!(
        peer_reconfigure_error_to_apply_error(PeerReconfigureError::CompensationAmbiguous(
            PeerLifecycleError::Internal("restore failed".to_string())
        )),
        ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::KnownDivergence,
            ref message,
        } if message == "restore failed"
    ));
}

#[test]
fn resolve_static_neighbors_resolves_only_touched_neighbors() {
    let candidate = Config::load_toml_with_diagnostics(
        &base_toml(
            r#"
[peer_groups.edge]
hold_time = 75
max_prefixes = 9000

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "edge"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "edge"
"#,
        ),
        "candidate config",
    )
    .expect("candidate must parse");
    let touched = candidate
        .neighbors
        .iter()
        .find(|neighbor| neighbor.address == "10.0.0.3")
        .expect("target neighbor must exist")
        .clone();

    let resolved = resolve_static_neighbors(&candidate, &[touched], TransactionConfigScope::Full)
        .expect("target neighbor must resolve");

    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].address.to_string(), "10.0.0.3");
    assert_eq!(resolved[0].peer_group.as_deref(), Some("edge"));
    assert_eq!(resolved[0].hold_time, Some(75));
    assert_eq!(resolved[0].max_prefixes, Some(9000));
}

#[test]
fn peer_lifecycle_errors_map_to_transaction_apply_classes() {
    let peer = PeerKey::new("10.0.0.2".parse().unwrap(), None, None);
    let duplicate =
        peer_lifecycle_error_to_apply_error(PeerLifecycleError::AlreadyExists(peer.clone()));
    assert!(matches!(
        duplicate,
        ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("already exists")
    ));

    let missing = peer_lifecycle_error_to_apply_error(PeerLifecycleError::NotFound(peer));
    assert!(matches!(
        missing,
        ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("not found")
    ));

    let invalid =
        peer_lifecycle_error_to_apply_error(PeerLifecycleError::Invalid("bad".to_string()));
    assert!(matches!(
        invalid,
        ConfigTransactionApplyError::InvalidArgument(ref message) if message == "bad"
    ));

    let restart = peer_lifecycle_error_to_apply_error(PeerLifecycleError::RestartRequired(
        "restart".to_string(),
    ));
    assert!(matches!(
        restart,
        ConfigTransactionApplyError::FailedPrecondition(ref message) if message == "restart"
    ));

    let internal =
        peer_lifecycle_error_to_apply_error(PeerLifecycleError::Internal("boom".to_string()));
    assert!(matches!(
        internal,
        ConfigTransactionApplyError::Internal(ref message) if message == "boom"
    ));
}

/// A busy session or RIB stays a retry through a transaction, on both paths.
#[test]
fn busy_refusals_stay_retryable_in_a_transaction() {
    use rustbgpd_api::peer_types::{PolicySnapshotApplyError, PolicySnapshotRejectionClass};
    for error in [
        peer_lifecycle_error_to_apply_error(PeerLifecycleError::Unavailable("busy".into())),
        live_policy_impact::snapshot_apply_error(PolicySnapshotApplyError::NoEffect {
            message: "busy".into(),
            rejection: PolicySnapshotRejectionClass::Unavailable,
        }),
    ] {
        assert_eq!(
            error,
            ConfigTransactionApplyError::Unavailable("busy".into())
        );
    }
}

#[test]
fn transaction_plan_errors_map_without_string_matching() {
    let stale = plan_error_to_status(RuntimeConfigTransactionPlanError::StaleSnapshot {
        expected: "old".to_string(),
        current: "new".to_string(),
    });
    assert!(matches!(
        &stale,
        ConfigTransactionApplyError::Refused(ConfigErrorReason::Replan, message)
            if message.contains("expected old, current new")
    ));

    assert!(matches!(
        plan_error_to_status(RuntimeConfigTransactionPlanError::Unavailable("retry preview".into())),
        ConfigTransactionApplyError::Unavailable(message) if message == "retry preview"
    ));

    let invalid = plan_error_to_status(RuntimeConfigTransactionPlanError::InvalidCandidate(
        "bad toml".to_string(),
    ));
    assert!(matches!(
        invalid,
        ConfigTransactionApplyError::InvalidArgument(ref message) if message == "bad toml"
    ));
}

fn diff() -> RuntimeConfigDiff {
    RuntimeConfigDiff {
        has_actionable_changes: true,
        has_reload_applied_changes: true,
        has_restart_required_changes: false,
        has_informational_changes: false,
        has_any_changes: true,
        human_text: "Reload-applied changes:\n".to_string(),
        diff_json: "{}".to_string(),
    }
}

fn plan(
    status: RuntimeConfigTransactionStatus,
    supported_sections: Vec<String>,
) -> RuntimeConfigTransactionPlan {
    RuntimeConfigTransactionPlan {
        status,
        runtime_snapshot_token: "kv1:old:1".to_string(),
        post_commit_runtime_snapshot_token: "kv1:new:2".to_string(),
        committed_candidate: None,
        diff: diff(),
        generation: false,
        supported_sections,
        unsupported_sections: Vec::new(),
        restart_required_sections: Vec::new(),
        human_text: String::new(),
        update_group_impact: rustbgpd_rib::UpdateGroupImpactPlan::default(),
    }
}

fn attach_committed_candidate(
    mut plan: RuntimeConfigTransactionPlan,
    candidate_toml: &str,
) -> RuntimeConfigTransactionPlan {
    if plan.status == RuntimeConfigTransactionStatus::Committable
        && plan.committed_candidate.is_none()
    {
        let candidate = Config::load_toml_with_diagnostics(
            candidate_toml,
            "fake transaction planner candidate",
        )
        .expect("fake planner candidate must load");
        plan.committed_candidate = Some(RuntimeConfigTransactionCandidate::new(
            crate::config::persisted_config_document(&candidate)
                .expect("fake planner candidate must serialize"),
        ));
    }
    plan
}

/// Protocol state for caller fixtures: an admitted publication must settle
/// before another mutation can begin, and finalization must use its receipt.
#[derive(Default)]
struct FakeConfiguredOwners {
    next: u64,
    pending: Option<rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt>,
}

impl FakeConfiguredOwners {
    fn apply(
        &mut self,
        operation: ConfiguredOwnerPublicationOperation,
    ) -> rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt {
        match operation {
            ConfiguredOwnerPublicationOperation::Begin => {
                assert!(self.pending.is_none(), "prior publication was not settled");
                self.next += 1;
                let receipt =
                    rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt(self.next);
                self.pending = Some(receipt);
                receipt
            }
            ConfiguredOwnerPublicationOperation::Publish(receipt)
            | ConfiguredOwnerPublicationOperation::Discard(receipt) => {
                assert_eq!(self.pending.take(), Some(receipt));
                receipt
            }
        }
    }
}

async fn fake_peer_manager(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    staged: Arc<Mutex<Vec<FibTableSnapshot>>>,
) {
    let mut owners = FakeConfiguredOwners::default();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let _ = reply.send(Ok(owners.apply(operation)));
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                reply,
                ..
            } => {
                let _ = reply.send(Ok(attach_committed_candidate(
                    plan.clone(),
                    &candidate_toml,
                )));
            }
            PeerManagerCommand::StageFibTables { tables, reply } => {
                *staged.lock().await = tables;
                let _ = reply.send(Ok(()));
            }
            PeerManagerCommand::SetFibTablesSnapshot { tables, reply } => {
                *staged.lock().await = tables;
                let _ = reply.send(());
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                let _ = reply.send(Ok(()));
            }
            _ => panic!("unexpected peer-manager command in config transaction test"),
        }
    }
}

async fn fake_fib_actor(
    mut rx: mpsc::Receiver<FibRuntimeCommand>,
    state: Arc<Mutex<Vec<FibTableConfig>>>,
    replace_result: Option<Result<(), String>>,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            FibRuntimeCommand::GetTables { reply } => {
                let _ = reply.send(state.lock().await.clone());
            }
            FibRuntimeCommand::OwnedReplaceTables { tables, reply } => {
                let result = replace_result.clone().unwrap_or(Ok(()));
                let outcome = match result {
                    Ok(()) => {
                        *state.lock().await = tables;
                        OwnedFibReplaceOutcome::Applied
                    }
                    Err(error) => OwnedFibReplaceOutcome::RejectedNoEffect(error),
                };
                let _ = reply.send(outcome);
            }
        }
    }
}

fn spawn_typed_transaction_manager(
    snapshot_toml: Arc<Mutex<String>>,
    response: RuntimeConfigTransactionPlan,
) -> mpsc::Sender<InternalCommand> {
    spawn_typed_transaction_manager_controlled(
        snapshot_toml,
        response,
        TypedTransactionFakeControl::default(),
    )
}

#[derive(Clone, Default)]
struct TypedTransactionFakeControl {
    plans: Arc<Mutex<VecDeque<RuntimeConfigTransactionPlan>>>,
    stage_results: Arc<Mutex<VecDeque<Result<(), String>>>>,
    /// `StageTransactionConfig` commands received, answered or not.
    stage_calls: Arc<AtomicUsize>,
    /// The scope of every one of them.
    stage_scopes: Arc<Mutex<Vec<TransactionConfigScope>>>,
    /// The `restore` flag of every `PlanAcceptedTransactionConfig` received.
    accepted_plan_restores: Arc<Mutex<Vec<bool>>>,
    faults: Arc<TransactionFaultSchedule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum TransactionTestActor {
    Peer,
    Typed,
    Persist,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum TransactionTestFault {
    NotAccepted,
    DropReply,
    NoReply,
}

#[derive(Default)]
struct TransactionFaultSchedule {
    fault: Option<(usize, TransactionTestFault)>,
    baseline: Vec<TransactionTestActor>,
    interactions: std::sync::Mutex<Vec<(TransactionTestActor, &'static str)>>,
    injected: AtomicBool,
    // An applied effect stays outstanding until its restoration is acknowledged.
    // Observing a restored fake alone is not proof that the controller knows it.
    outstanding: std::sync::atomic::AtomicU8,
    publication_outstanding: AtomicBool,
}

impl TransactionFaultSchedule {
    fn drop_reply_at(index: usize) -> Arc<Self> {
        Arc::new(Self {
            fault: Some((index, TransactionTestFault::DropReply)),
            ..Self::default()
        })
    }

    fn accepted(
        &self,
        actor: TransactionTestActor,
        name: &'static str,
    ) -> Option<TransactionTestFault> {
        let mut interactions = self.interactions.lock().unwrap();
        let index = interactions.len();
        interactions.push((actor, name));
        self.fault.and_then(|(target, fault)| {
            if index != target || self.injected.swap(true, Ordering::SeqCst) {
                return None;
            }
            assert_ne!(fault, TransactionTestFault::NotAccepted);
            Some(fault)
        })
    }

    /// Close a receiver before the target send. Closing it after its previous
    /// accepted command but before replying orders the controller's next send.
    fn reject_next(&self, actor: TransactionTestActor, local_index: usize) -> bool {
        let Some((index, TransactionTestFault::NotAccepted)) = self.fault else {
            return false;
        };
        if self.baseline[index] != actor
            || self.baseline[..index]
                .iter()
                .filter(|&&a| a == actor)
                .count()
                != local_index
        {
            return false;
        }
        self.injected.store(true, Ordering::SeqCst);
        true
    }

    fn effect(&self, actor: TransactionTestActor) {
        self.outstanding
            .fetch_or(1 << actor as u8, Ordering::SeqCst);
    }

    fn restored(&self, actor: TransactionTestActor) {
        self.outstanding
            .fetch_and(!(1 << actor as u8), Ordering::SeqCst);
    }
}

async fn transaction_test_reply<T>(
    reply: oneshot::Sender<T>,
    value: T,
    fault: Option<TransactionTestFault>,
) -> bool {
    match fault {
        Some(TransactionTestFault::DropReply) => false,
        Some(TransactionTestFault::NoReply) => {
            let _held_reply = reply;
            std::future::pending().await
        }
        None => reply.send(value).is_ok(),
        Some(TransactionTestFault::NotAccepted) => {
            unreachable!("rejected sends are never received")
        }
    }
}

fn spawn_typed_transaction_manager_controlled(
    snapshot_toml: Arc<Mutex<String>>,
    response: RuntimeConfigTransactionPlan,
    control: TypedTransactionFakeControl,
) -> mpsc::Sender<InternalCommand> {
    let initial = Config::load_toml_with_diagnostics(
        snapshot_toml
            .try_lock()
            .expect("typed transaction fake snapshot must be idle")
            .as_str(),
        "typed transaction fake initial config",
    )
    .expect("typed transaction fake initial config must load");
    let current = Arc::new(Mutex::new(initial));
    let (tx, mut rx) = mpsc::channel(1);
    if control.faults.reject_next(TransactionTestActor::Typed, 0) {
        rx.close();
    }
    tokio::spawn(fake_typed_transaction_manager_actor(
        rx,
        current,
        snapshot_toml,
        response,
        control,
    ));
    tx
}

fn spawn_typed_transaction_manager_with_current(
    current: Arc<Mutex<Config>>,
    response: RuntimeConfigTransactionPlan,
) -> mpsc::Sender<InternalCommand> {
    let snapshot_toml = Arc::new(Mutex::new(
        crate::config::persisted_config_document(
            &current
                .try_lock()
                .expect("typed transaction fake config must be idle"),
        )
        .expect("typed transaction fake config must serialize"),
    ));
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(fake_typed_transaction_manager_actor(
        rx,
        current,
        snapshot_toml,
        response,
        TypedTransactionFakeControl::default(),
    ));
    tx
}

#[expect(
    clippy::too_many_lines,
    reason = "the typed fake keeps plan, stage, and acknowledged restoration under one fault schedule"
)]
async fn fake_typed_transaction_manager_actor(
    mut rx: mpsc::Receiver<InternalCommand>,
    current: Arc<Mutex<Config>>,
    snapshot_toml: Arc<Mutex<String>>,
    response: RuntimeConfigTransactionPlan,
    control: TypedTransactionFakeControl,
) {
    let mut plan_calls = 0usize;
    let mut calls = 0usize;
    while let Some(command) = rx.recv().await {
        let name = match &command {
            InternalCommand::PlanTransactionConfig { .. } => "plan",
            InternalCommand::PlanAcceptedTransactionConfig { .. } => "accepted plan",
            InternalCommand::StageTransactionConfig { .. } => "stage snapshot",
            InternalCommand::RestoreTransactionConfig { .. } => "restore snapshot",
            InternalCommand::FinishTransactionLimits { .. } => "settle prefix limits",
            _ => panic!("unexpected command in typed transaction fake"),
        };
        let fault = control.faults.accepted(TransactionTestActor::Typed, name);
        calls += 1;
        if control
            .faults
            .reject_next(TransactionTestActor::Typed, calls)
        {
            rx.close();
        }
        match command {
            InternalCommand::PendingStops { .. }
            | InternalCommand::ResetVrf { .. }
            | InternalCommand::ParkVrfs
            | InternalCommand::SequentialCatalogDelete { .. } => {
                panic!("unexpected sequential reload deletion")
            }
            InternalCommand::PlanTransactionConfig {
                candidate, reply, ..
            } => {
                let candidate_toml = crate::config::persisted_config_document(&candidate)
                    .expect("typed fake candidate must serialize");
                let response = control
                    .plans
                    .lock()
                    .await
                    .pop_front()
                    .unwrap_or_else(|| response.clone());
                let mut plan = attach_committed_candidate(response.clone(), &candidate_toml);
                if plan_calls > 0 {
                    plan.runtime_snapshot_token =
                        response.post_commit_runtime_snapshot_token.clone();
                }
                plan_calls += 1;
                transaction_test_reply(
                    reply,
                    Ok(PlannedTransactionConfig { plan, candidate }),
                    fault,
                )
                .await;
            }
            InternalCommand::PlanAcceptedTransactionConfig {
                snapshot,
                restore,
                reply,
                ..
            } => {
                control.accepted_plan_restores.lock().await.push(restore);
                let candidate = Box::new(snapshot.config());
                let candidate_toml = crate::config::persisted_config_document(&candidate)
                    .expect("typed fake retained candidate must serialize");
                let response = control
                    .plans
                    .lock()
                    .await
                    .pop_front()
                    .unwrap_or_else(|| response.clone());
                let mut plan = attach_committed_candidate(response.clone(), &candidate_toml);
                if plan_calls > 0 {
                    plan.runtime_snapshot_token =
                        response.post_commit_runtime_snapshot_token.clone();
                }
                plan_calls += 1;
                transaction_test_reply(
                    reply,
                    Ok(PlannedTransactionConfig { plan, candidate }),
                    fault,
                )
                .await;
            }
            InternalCommand::StageTransactionConfig {
                candidate,
                scope,
                reply,
            } => {
                control.stage_calls.fetch_add(1, Ordering::Relaxed);
                control.stage_scopes.lock().await.push(scope);
                if let Some(Err(error)) = control.stage_results.lock().await.pop_front() {
                    let _ = reply.send(Err(ConfigTransactionApplyError::InvalidArgument(error)));
                    continue;
                }
                let mut current = current.lock().await;
                let staged = match scope {
                    TransactionConfigScope::Full
                    | TransactionConfigScope::NewNeighborCatalog
                    | TransactionConfigScope::FullRestore => *candidate,
                    TransactionConfigScope::FibTablesOnly => {
                        let mut staged = current.clone();
                        staged.fib_tables.clone_from(&candidate.fib_tables);
                        staged.config_epoch = candidate.config_epoch;
                        staged.global.ebgp_requires_policy = candidate.global.ebgp_requires_policy;
                        staged
                    }
                };
                let previous = std::mem::replace(&mut *current, staged);
                *snapshot_toml.lock().await = crate::config::persisted_config_document(&current)
                    .expect("typed fake staged config must serialize");
                let rollback = TransactionConfigRollbackToken::capture(Box::new(previous));
                control.faults.effect(TransactionTestActor::Typed);
                transaction_test_reply(reply, Ok(rollback), fault).await;
            }
            InternalCommand::FinishTransactionLimits { reply, .. } => {
                transaction_test_reply(reply, String::new(), fault).await;
            }
            InternalCommand::RestoreTransactionConfig { rollback, reply } => {
                *current.lock().await = rollback.previous().clone();
                *snapshot_toml.lock().await =
                    crate::config::persisted_config_document(rollback.previous())
                        .expect("typed fake restored config must serialize");
                if transaction_test_reply(reply, Ok(()), fault).await {
                    control.faults.restored(TransactionTestActor::Typed);
                }
            }
            InternalCommand::ReplaceConfigSnapshot { .. }
            | InternalCommand::PreflightReloadGeneration { .. }
            | InternalCommand::OpenDynamicBfdSockets { .. }
            | InternalCommand::ApplyTransactionGeneration { .. }
            | InternalCommand::ApplyReloadGeneration { .. } => {
                panic!("unexpected internal command in transaction snapshot fake")
            }
        }
    }
}

async fn fake_snapshot_peer_manager(
    rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
    peers: Arc<Mutex<Vec<PeerManagerNeighborConfig>>>,
) {
    fake_snapshot_peer_manager_recording_bounces(
        rx,
        plan,
        snapshot_toml,
        peers,
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;
}

/// `fake_snapshot_peer_manager` with a recorder for
/// `BounceDynamicRangePeers` selectors. The fake reports one signaled
/// session per targeted range and no failures.
async fn fake_snapshot_peer_manager_recording_bounces(
    rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
    peers: Arc<Mutex<Vec<PeerManagerNeighborConfig>>>,
    bounce_calls: Arc<Mutex<Vec<Vec<DynamicRangeTarget>>>>,
) {
    fake_snapshot_peer_manager_recording_bounces_and_purges(
        rx,
        plan,
        snapshot_toml,
        peers,
        bounce_calls,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;
}

/// `fake_snapshot_peer_manager` with a recorder for every
/// `ApplyPeerReshapeSnapshot` fan-out, in order. A committed reshape records
/// one entry; a compensated one records the apply and then the restore; a
/// transaction refused before runtime records nothing.
async fn fake_snapshot_peer_manager_recording_reshapes(
    rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
    peers: Arc<Mutex<Vec<PeerManagerNeighborConfig>>>,
    reshape_calls: Arc<Mutex<Vec<Vec<PeerManagerNeighborConfig>>>>,
) {
    fake_snapshot_peer_manager_recording_bounces_and_purges(
        rx,
        plan,
        snapshot_toml,
        peers,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        reshape_calls,
    )
    .await;
}

async fn fake_snapshot_peer_manager_recording_bounces_and_purges(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
    peers: Arc<Mutex<Vec<PeerManagerNeighborConfig>>>,
    bounce_calls: Arc<Mutex<Vec<Vec<DynamicRangeTarget>>>>,
    purge_calls: Arc<Mutex<Vec<Vec<DynamicRangeTarget>>>>,
    reshape_calls: Arc<Mutex<Vec<Vec<PeerManagerNeighborConfig>>>>,
) {
    let mut owners = FakeConfiguredOwners::default();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let _ = reply.send(Ok(owners.apply(operation)));
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                reply,
                ..
            } => {
                let _ = reply.send(Ok(attach_committed_candidate(
                    plan.clone(),
                    &candidate_toml,
                )));
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                let _ = reply.send(Ok(()));
            }
            PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: snapshot_toml.lock().await.clone(),
                    rpol_files: Vec::new(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                }));
            }
            PeerManagerCommand::AddPeer { config, reply, .. } => {
                let mut peers = peers.lock().await;
                let key = PeerKey::new(config.address, config.interface.clone(), None);
                if peers
                    .iter()
                    .any(|peer| PeerKey::new(peer.address, peer.interface.clone(), None) == key)
                {
                    let _ = reply.send(Err(PeerReconfigureError::NoEffect(
                        PeerLifecycleError::AlreadyExists(key),
                    )));
                } else {
                    peers.push(config);
                    let _ = reply.send(Ok(()));
                }
            }
            PeerManagerCommand::DeletePeer { peer, reply, .. } => {
                let mut peers = peers.lock().await;
                if let Some(index) = peers.iter().position(|config| {
                    PeerKey::new(config.address, config.interface.clone(), None) == peer
                }) {
                    let _ = reply.send(Ok(peers.remove(index)));
                } else {
                    let _ = reply.send(Err(PeerLifecycleError::NotFound(peer)));
                }
            }
            PeerManagerCommand::ReconfigurePeer { config, reply, .. } => {
                let mut peers = peers.lock().await;
                let _ = reply.send(
                    fake_replace_peer_config(&mut peers, config)
                        .map_err(PeerReconfigureError::NoEffect),
                );
            }
            PeerManagerCommand::HotUpdatePeer { config, reply } => {
                let mut peers = peers.lock().await;
                fake_replace_peer_config(&mut peers, config).unwrap();
                let _ = reply.send(OwnedHotUpdatePeerOutcome::Success {
                    stop_pending: false,
                });
            }
            PeerManagerCommand::ApplyPeerReshapeSnapshot { targets, reply } => {
                reshape_calls.lock().await.push(targets.clone());
                let mut peers = peers.lock().await;
                let _ = reply.send(fake_apply_peer_reshape_snapshot(&mut peers, targets));
            }
            PeerManagerCommand::BounceDynamicRangePeers {
                ranges,
                purge_ranges,
                reply,
                ..
            } => {
                let signaled = ranges.len();
                bounce_calls.lock().await.push(ranges);
                purge_calls.lock().await.push(purge_ranges);
                let _ = reply.send(DynamicPeerBounceOutcome {
                    signaled,
                    ..Default::default()
                });
            }
            _ => panic!("unexpected peer-manager command in snapshot transaction test"),
        }
    }
}

fn fake_replace_peer_config(
    peers: &mut [PeerManagerNeighborConfig],
    config: PeerManagerNeighborConfig,
) -> Result<PeerManagerNeighborConfig, PeerLifecycleError> {
    let key = PeerKey::new(config.address, config.interface.clone(), None);
    if let Some(existing) = peers
        .iter_mut()
        .find(|existing| PeerKey::new(existing.address, existing.interface.clone(), None) == key)
    {
        Ok(std::mem::replace(existing, config))
    } else {
        Err(PeerLifecycleError::NotFound(key))
    }
}

fn fake_apply_peer_reshape_snapshot(
    peers: &mut [PeerManagerNeighborConfig],
    targets: Vec<PeerManagerNeighborConfig>,
) -> Result<Vec<PeerManagerNeighborConfig>, PeerReconfigureError> {
    let mut seen = BTreeSet::new();
    for target in &targets {
        let key = PeerKey::new(target.address, target.interface.clone(), None);
        if !seen.insert(key.clone()) {
            return Err(PeerReconfigureError::NoEffect(PeerLifecycleError::Invalid(
                format!("peer reshape target {key} appears more than once"),
            )));
        }
    }
    let mut priors = Vec::with_capacity(targets.len());
    for target in targets {
        match fake_replace_peer_config(peers, target) {
            Ok(prior) => priors.push(prior),
            Err(error) if priors.is_empty() => return Err(PeerReconfigureError::NoEffect(error)),
            Err(error) => {
                for prior in priors.into_iter().rev() {
                    let _ = fake_replace_peer_config(peers, prior);
                }
                return Err(PeerReconfigureError::FullyCompensated(error));
            }
        }
    }
    Ok(priors)
}

/// Like `fake_snapshot_peer_manager`, but answers each successive
/// `PlanConfigTransaction` with the next queued plan — lets a test give
/// the initial apply a Committable plan and the rollback re-apply a
/// Rejected one.
async fn fake_snapshot_peer_manager_with_plans(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    plans: Arc<Mutex<VecDeque<RuntimeConfigTransactionPlan>>>,
    snapshot_toml: Arc<Mutex<String>>,
    peers: Arc<Mutex<Vec<PeerManagerNeighborConfig>>>,
) {
    let mut owners = FakeConfiguredOwners::default();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let _ = reply.send(Ok(owners.apply(operation)));
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                reply,
                ..
            } => {
                let plan = plans
                    .lock()
                    .await
                    .pop_front()
                    .expect("test queued too few transaction plans");
                let _ = reply.send(Ok(attach_committed_candidate(plan, &candidate_toml)));
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                let _ = reply.send(Ok(()));
            }
            PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: snapshot_toml.lock().await.clone(),
                    rpol_files: Vec::new(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                }));
            }
            PeerManagerCommand::AddPeer { config, reply, .. } => {
                peers.lock().await.push(config);
                let _ = reply.send(Ok(()));
            }
            _ => panic!("unexpected peer-manager command in queued-plan transaction test"),
        }
    }
}

/// A config with one static neighbor whose import chain resolves to a
/// named policy whose `default_action` is `action`. Diffing permit vs deny
/// produces a pure static-neighbor policy-chain impact.
/// Dynamic-range transaction tests use `dynamic_live_policy_toml`.
fn live_policy_toml(action: &str) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.f]
default_action = "{action}"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
import_policy_chain = ["f"]
"#
    ))
}

/// Run a transaction with the `save` that answers its file event. A refused
/// transaction sends no such event and ends without the save.
pub(crate) async fn with_save<T>(
    transaction: impl Future<Output = T>,
    save: impl Future<Output = ()>,
) -> T {
    let mut transaction = Box::pin(transaction);
    tokio::pin!(save);
    tokio::select! {
        result = &mut transaction => result,
        () = &mut save => transaction.await,
    }
}

/// Exercise the actual planner, stage, apply and persistence boundary with a
/// peer manager whose dynamic session has already gone idle.
pub(crate) async fn apply_live_policy_test_transaction(
    peers: mpsc::Sender<PeerManagerCommand>,
    internal: mpsc::Sender<InternalCommand>,
    candidate_toml: String,
    persist: bool,
) {
    let plan = plan_candidate(&peers, candidate_toml.clone(), String::new(), true)
        .await
        .unwrap();
    assert_eq!(plan.status, RuntimeConfigTransactionStatus::Committable);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let apply = apply_config_transaction_with_internal(
        deps(None, peers, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: plan.runtime_snapshot_token,
            candidate_toml,
            ..Default::default()
        },
        internal,
    );
    let save = async {
        let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        else {
            panic!("expected a persistence request");
        };
        if persist {
            ack.accept().await;
        } else {
            ack.fail_write("test refused persistence");
        }
    };
    let result = with_save(apply, save).await;
    if persist {
        let response = result.unwrap();
        assert!(response.human_text.contains("live policy-impact"));
    } else {
        let error = result.unwrap_err();
        assert!(
            matches!(&error, ConfigTransactionApplyError::FailedPrecondition(msg) if msg == "test refused persistence"),
            "{error:?}"
        );
    }
}

/// Drive one live-policy transaction whose persistence stage is acknowledged
/// and whose publication is refused after `after_apply` runs. The runtime
/// policy apply has completed when the callback runs; the staged candidate is
/// still live, so the transaction rolls both back on the refused publication.
pub(crate) async fn apply_live_policy_test_transaction_failing_publish<F>(
    peers: mpsc::Sender<PeerManagerCommand>,
    internal: mpsc::Sender<InternalCommand>,
    candidate_toml: String,
    after_apply: F,
) -> ConfigTransactionApplyError
where
    F: Future<Output = ()>,
{
    let plan = plan_candidate(&peers, candidate_toml.clone(), String::new(), true)
        .await
        .unwrap();
    assert_eq!(plan.status, RuntimeConfigTransactionStatus::Committable);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let apply = apply_config_transaction_with_internal(
        deps(None, peers, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: plan.runtime_snapshot_token,
            candidate_toml,
            ..Default::default()
        },
        internal,
    );
    let save = async {
        let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        else {
            panic!("expected a persistence request");
        };
        let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
            panic!("a live policy transaction stages before applying");
        };
        let _ = staged.send(Ok(()));
        let reply = commit
            .await
            .expect("the live policy apply requests publication");
        after_apply.await;
        let _ = reply.send(ConfigPersistCommitOutcome::NotPublished(
            "test refused persistence".to_string(),
        ));
    };
    let result = with_save(apply, save).await;
    result.unwrap_err()
}

fn dynamic_live_policy_toml(action: &str) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
import_policy_chain = ["f"]

[policy.definitions.f]
default_action = "{action}"

[[dynamic_neighbors]]
prefix = "10.30.0.9/16"
peer_group = "ix"
remote_asn = 65030
"#
    ))
}

fn peer_group_reshape_toml(hold_time: u32) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = {hold_time}

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "edge"
"#
    ))
}

/// Peer group referenced only by a `[[dynamic_neighbors]]` range: a
/// hold-time edit is a dynamic-range session reshape with no static
/// members.
fn dynamic_peer_group_reshape_toml(hold_time: u32) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
hold_time = {hold_time}

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#
    ))
}

fn dynamic_discard_reshape_toml(discard_med: bool) -> String {
    let discard = if discard_med {
        "discard_path_attributes = [4]"
    } else {
        ""
    };
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
route_server_client = true
{discard}

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#,
    ))
}

/// The same dynamic-only peer group varying `md5_password` instead of
/// `hold_time`: a session reshape that also moves the startup/SIGHUP-pinned
/// listener key inventory for the range's prefix.
fn dynamic_peer_group_md5_reshape_toml(md5_password: &str) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
hold_time = 90
md5_password = "{md5_password}"

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#
    ))
}

fn dynamic_required_families_toml(required: bool) -> String {
    let required = if required {
        "required_families = [\"ipv6_unicast\"]"
    } else {
        "required_families = []"
    };
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[peer_groups.ix]
families = ["ipv4_unicast", "ipv6_unicast"]
{required}
[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#
    ))
}

/// Peer group with one static member and one `[[dynamic_neighbors]]`
/// range: a hold-time edit reshapes the static member and resets the
/// range's live dynamic sessions.
fn mixed_peer_group_reshape_toml(hold_time: u32) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = {hold_time}

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "edge"

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "edge"
remote_asn = 65030
"#
    ))
}

fn peer_group_reassignment_toml(group: &str) -> String {
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[peer_groups.core]
hold_time = 45

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "{group}"
"#
    ))
}

fn resolved_static_peer_configs(toml: &str) -> Vec<PeerManagerNeighborConfig> {
    let config = Config::load_toml_with_diagnostics(toml, "peer reshape test config")
        .expect("test config must load");
    resolve_static_neighbors(&config, &config.neighbors, TransactionConfigScope::Full)
        .expect("test config peers must resolve")
}

fn peer_session_reshape_plan() -> RuntimeConfigTransactionPlan {
    plan(
        RuntimeConfigTransactionStatus::Committable,
        vec![
            "[peer_groups] catalog".to_string(),
            "effective neighbor session reshape".to_string(),
        ],
    )
}

/// Public half of the live-impact executor fake: serves the plan and drives
/// each policy-impact apply or rollback restore from `apply_results` (Ok
/// returns the next `captured_priors` entry to a forward apply, falling back
/// to echoing targets when the test does not care about the returned prior
/// payload; Err simulates a mid-fanout failure). Records static targets and
/// restored priors in `apply_calls` and dynamic selectors in
/// `dynamic_calls`. A rollback sent as a forward apply panics.
async fn fake_live_policy_peer_manager(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
    apply_results: Arc<Mutex<VecDeque<Result<(), PolicySnapshotApplyError>>>>,
    captured_priors: Arc<Mutex<VecDeque<Vec<ResolvedPeerPolicy>>>>,
    apply_calls: Arc<Mutex<Vec<Vec<ResolvedPeerPolicy>>>>,
    dynamic_calls: Arc<Mutex<Vec<Vec<DynamicRangeTarget>>>>,
) {
    let mut plan_calls = 0usize;
    let mut owners = FakeConfiguredOwners::default();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let _ = reply.send(Ok(owners.apply(operation)));
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                expected_runtime_snapshot_token,
                verify_external_inputs: _,
                operator_sources: _,
                reply,
            } => {
                let mut response = attach_committed_candidate(plan.clone(), &candidate_toml);
                if plan_calls > 0 {
                    response.runtime_snapshot_token =
                        plan.post_commit_runtime_snapshot_token.clone();
                }
                plan_calls += 1;
                if let Some(expected) =
                    expected_runtime_snapshot_token.filter(|value| !value.is_empty())
                    && expected != response.runtime_snapshot_token
                {
                    let _ = reply.send(Err(RuntimeConfigTransactionPlanError::StaleSnapshot {
                        expected,
                        current: response.runtime_snapshot_token,
                    }));
                } else {
                    let _ = reply.send(Ok(response));
                }
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                let _ = reply.send(Ok(()));
            }
            PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: snapshot_toml.lock().await.clone(),
                    rpol_files: Vec::new(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                }));
            }
            PeerManagerCommand::ApplyPolicyImpactSnapshot {
                static_targets,
                dynamic_ranges,
                reply,
            } => {
                apply_calls.lock().await.push(static_targets.clone());
                dynamic_calls.lock().await.push(dynamic_ranges);
                match apply_results.lock().await.pop_front().unwrap_or(Ok(())) {
                    Ok(()) => {
                        let priors = captured_priors
                            .lock()
                            .await
                            .pop_front()
                            .unwrap_or_else(|| static_targets.clone());
                        let _ = reply.send(Ok(priors));
                    }
                    Err(error) => {
                        let _ = reply.send(Err(error));
                    }
                }
            }
            PeerManagerCommand::RestoreResolvedPolicySnapshot {
                priors,
                dynamic_ranges,
                reply,
            } => {
                apply_calls.lock().await.push(priors.clone());
                dynamic_calls.lock().await.push(dynamic_ranges);
                let _ = reply.send(
                    apply_results
                        .lock()
                        .await
                        .pop_front()
                        .unwrap_or(Ok(()))
                        .map(|()| RestoredPolicySnapshot {
                            priors,
                            reset_sessions: Vec::new(),
                        }),
                );
            }
            PeerManagerCommand::BounceDynamicRangePeers { ranges, reply, .. } => {
                assert!(ranges.is_empty(), "a policy change resets no member");
                let _ = reply.send(DynamicPeerBounceOutcome::default());
            }
            _ => panic!("unexpected peer-manager command in live-policy transaction test"),
        }
    }
}

fn deps_value(
    fib_cmd_tx: Option<mpsc::Sender<FibRuntimeCommand>>,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    config_tx: Option<mpsc::Sender<rustbgpd_api::peer_types::ConfigEvent>>,
    startup_tables: Vec<FibTableConfig>,
) -> FibTableControlDeps {
    FibTableControlDeps {
        local_forwarding_state: None,
        fib_cmd_tx,
        peer_mgr_tx,
        rib_tx: None,
        config_tx,
        lock: crate::RuntimeConfigCoordinator::new(),
        config_mutation_gate: None,
        startup_tables,
        confirm_journal_path: None,
        config_history_dir: None,
        accepted_rx: None,
    }
}

fn deps(
    fib_cmd_tx: Option<mpsc::Sender<FibRuntimeCommand>>,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    config_tx: Option<mpsc::Sender<rustbgpd_api::peer_types::ConfigEvent>>,
    startup_tables: Vec<FibTableConfig>,
) -> Arc<FibTableControlDeps> {
    Arc::new(deps_value(
        fib_cmd_tx,
        peer_mgr_tx,
        config_tx,
        startup_tables,
    ))
}

#[tokio::test(start_paused = true)]
async fn apply_times_out_before_coordinator_ownership_without_mutation() {
    let coordinator = crate::RuntimeConfigCoordinator::new();
    let blocker = coordinator.acquire().await.expect("coordinator owner");
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (fib_tx, mut fib_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let runtime = tempfile::tempdir().unwrap();
    let journal = runtime.path().join("commit-confirm-journal.json");
    let controller = ConfigTransactionController::new(
        FibTableControlDeps {
            local_forwarding_state: None,
            lock: coordinator.clone(),
            rib_tx: Some(rib_tx),
            confirm_journal_path: Some(journal.clone()),
            ..deps_value(Some(fib_tx), peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
    );
    let apply = tokio::spawn(controller.clone().apply(confirmed_dynamic_request(
        base_toml("[peer_groups.blocked]"),
        "blocked-apply",
        60,
    )));
    tokio::task::yield_now().await;

    // This wall-clock oracle intentionally does not use the implementation constant: any
    // production drift from the ten-minute contract must make the test fail.
    tokio::time::advance(Duration::from_secs(599)).await;
    tokio::task::yield_now().await;
    assert!(!apply.is_finished(), "apply timed out before ten minutes");
    tokio::time::advance(Duration::from_secs(1)).await;
    let error = apply.await.unwrap().unwrap_err();
    assert_eq!(
        error,
        ConfigTransactionApplyError::DeadlineExceeded(
            "config transaction timed out waiting for the runtime config coordinator; \
             coordinator ownership was not acquired and apply did not begin"
                .to_string()
        )
    );

    assert!(peer_rx.try_recv().is_err());
    assert!(fib_rx.try_recv().is_err());
    assert!(rib_rx.try_recv().is_err());
    assert!(config_rx.try_recv().is_err());
    assert!(!journal.exists());
    let state = controller.state.lock().await;
    assert!(state.applying_confirm_id.is_none());
    assert!(state.pending.is_none());
    assert!(state.last.is_none());
    assert!(state.ambiguous_failure_confirm_id.is_none());
    drop(state);

    drop(blocker);
    let next = tokio::spawn(
        controller
            .clone()
            .apply(proto::ApplyConfigTransactionRequest {
                candidate_toml: base_toml(""),
                expected_runtime_snapshot_token: "kv1:old:1".to_string(),
                client_request_id: "after-timeout".to_string(),
                comment: String::new(),
                confirm_id: String::new(),
                confirm_timeout_seconds: 0,
            }),
    );
    let PeerManagerCommand::PlanConfigTransaction {
        candidate_toml,
        reply,
        ..
    } = peer_rx.recv().await.unwrap()
    else {
        panic!("unexpected peer-manager command after coordinator timeout");
    };
    assert_eq!(
        candidate_toml,
        base_toml(""),
        "timed-out apply remained queued"
    );
    reply
        .send(Ok(plan(RuntimeConfigTransactionStatus::Noop, Vec::new())))
        .unwrap();
    let response = next.await.unwrap().unwrap();
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Noop as i32
    );
    assert!(fib_rx.try_recv().is_err());
    assert!(rib_rx.try_recv().is_err());
    assert!(config_rx.try_recv().is_err());
}

const OWNED_OPERATION_COORDINATOR_BUSY: &str = "config operation timed out waiting for the runtime \
     config coordinator; coordinator ownership was not acquired and the operation did not begin";

/// Drive `operation` against a held coordinator and return its error once the
/// ten-minute acquire bound has elapsed. The wall-clock oracle intentionally
/// does not use the implementation constant.
async fn owned_operation_error_at_coordinator_deadline<T, E>(
    name: &str,
    operation: impl std::future::Future<Output = Result<T, E>> + Send + 'static,
) -> E
where
    T: Send + 'static,
    E: Send + 'static,
{
    let operation = tokio::spawn(operation);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(599)).await;
    tokio::task::yield_now().await;
    assert!(
        !operation.is_finished(),
        "{name} gave up before ten minutes"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(1), operation)
        .await
        .unwrap_or_else(|_| panic!("{name} must not wait for the coordinator without a bound"))
        .unwrap()
        .err()
        .unwrap_or_else(|| panic!("{name} acquired a held coordinator"))
}

#[tokio::test(start_paused = true)]
async fn request_driven_owned_operations_time_out_before_coordinator_ownership() {
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let history = tempfile::tempdir().unwrap();
    let controller = ConfigTransactionController::new(
        FibTableControlDeps {
            config_history_dir: Some(history.path().to_path_buf()),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
    );
    let _owner = controller.deps.lock.acquire().await.expect("coordinator");
    let busy =
        || ConfigTransactionApplyError::DeadlineExceeded(OWNED_OPERATION_COORDINATOR_BUSY.into());

    let confirm = controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        });
    assert_eq!(
        owned_operation_error_at_coordinator_deadline("Confirm", confirm).await,
        busy()
    );
    let abort = controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        });
    assert_eq!(
        owned_operation_error_at_coordinator_deadline("Abort", abort).await,
        busy()
    );
    let rollback = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        });
    assert_eq!(
        owned_operation_error_at_coordinator_deadline("Rollback", rollback).await,
        busy()
    );
    // gNMI Set has no deadline status in its vocabulary: same text, UNAVAILABLE.
    let gnmi_set = controller
        .clone()
        .apply_gnmi_set(gnmi_set_commit_confirm("deploy-1"));
    assert!(matches!(
        owned_operation_error_at_coordinator_deadline("gNMI Set", gnmi_set).await,
        GnmiSetError::Unavailable(message) if message == OWNED_OPERATION_COORDINATOR_BUSY
    ));

    assert!(peer_rx.try_recv().is_err());
    assert!(config_rx.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn auto_revert_outwaits_the_acquire_bound_and_reverts_once_the_coordinator_frees() {
    let previous_toml = base_toml("");
    let (controller, snapshot_toml, ack_task) =
        confirmed_dynamic_controller(previous_toml.clone(), dynamic_candidate_toml()).await;
    {
        let mut state = controller.state.lock().await;
        state.timer.take().expect("confirm timer").abort();
        state.pending.as_mut().unwrap().deadline = tokio::time::Instant::now();
    }
    let owner = controller.deps.lock.acquire().await.expect("coordinator");
    let wait = auto_revert_wait(&controller, "deploy-1").await;
    let revert = tokio::spawn(controller.clone().auto_revert(wait));
    tokio::task::yield_now().await;

    // Past the request-driven bound the safety net is still queued, and the
    // transaction is still fenced and truthfully pending.
    tokio::time::advance(Duration::from_secs(3_600)).await;
    tokio::task::yield_now().await;
    assert!(
        !revert.is_finished(),
        "auto-revert abandoned the pending transaction"
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("an unreverted transaction must keep the mutation fence closed");

    drop(owner);
    tokio::time::timeout(Duration::from_secs(1), revert)
        .await
        .expect("auto-revert must run once the coordinator frees")
        .unwrap()
        .expect("auto-revert must succeed");
    let status = controller.status().await.unwrap().confirmation.unwrap();
    assert_eq!(
        status.status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    assert_config_transaction_lifecycle_metric(&controller, "auto_revert", "success", 1.0);
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    controller
        .reject_if_pending("test mutation")
        .await
        .expect("a completed auto-revert reopens config admission");
    ack_task.abort();
}

/// A confirmed transaction whose timer has fired against a held coordinator,
/// advanced to the first overdue tick. Wall-clock oracles are literal and do
/// not use the implementation constants.
struct OverdueAutoRevertWait {
    controller: ConfigTransactionController,
    snapshot_toml: Arc<Mutex<String>>,
    ack_task: tokio::task::JoinHandle<()>,
    owner: RuntimeConfigCoordinatorPermit,
    timer_id: tokio::task::Id,
    metadata_path: std::path::PathBuf,
    _journal_dir: tempfile::TempDir,
    previous_toml: String,
    candidate_toml: String,
}

async fn overdue_auto_revert_wait() -> OverdueAutoRevertWait {
    let previous_toml = base_toml("");
    let candidate_toml = dynamic_candidate_toml();
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let journal_dir = tempfile::tempdir().unwrap();
    let journal_path = journal_dir.path().join("commit-confirm-journal.json");
    let controller = with_test_preloaded_plan(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_path),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            journal_dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );
    let metadata_path = journal_dir
        .path()
        .join(crate::confirm_journal::v3::METADATA_FILE_NAME);
    controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml.clone(),
            "deploy-1",
            60,
        ))
        .await
        .expect("confirmed apply must succeed");
    let timer_id = controller
        .state
        .lock()
        .await
        .timer
        .as_ref()
        .expect("confirm timer")
        .id();

    let owner = controller.deps.lock.acquire().await.expect("coordinator");
    // The timer fires and its auto-revert queues behind the holder.
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    // Not overdue until ten minutes past the deadline.
    tokio::time::advance(Duration::from_secs(599)).await;
    tokio::task::yield_now().await;
    assert_eq!(overdue_warnings(&controller).await, 0, "overdue too early");
    assert_eq!(
        controller.status().await.unwrap().human_text,
        "Confirmed config transaction is awaiting confirmation.\n"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    OverdueAutoRevertWait {
        controller,
        snapshot_toml,
        ack_task,
        owner,
        timer_id,
        metadata_path,
        _journal_dir: journal_dir,
        previous_toml,
        candidate_toml,
    }
}

async fn overdue_warnings(controller: &ConfigTransactionController) -> u32 {
    controller
        .state
        .lock()
        .await
        .pending
        .as_ref()
        .map_or(0, |pending| pending.auto_revert_overdue_warnings)
}

#[tokio::test(start_paused = true)]
async fn overdue_auto_revert_wait_is_reported_without_failing_and_reverts_once_freed() {
    let wait = overdue_auto_revert_wait().await;
    let controller = &wait.controller;
    let journal_before = std::fs::read(&wait.metadata_path).unwrap();

    // First warning at deadline + 10 min; one reminder per further 10 min.
    assert_eq!(overdue_warnings(controller).await, 1);
    tokio::time::advance(Duration::from_secs(599)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        overdue_warnings(controller).await,
        1,
        "reminders are rate-limited"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(overdue_warnings(controller).await, 2);

    // Status stays pending and names the due time and the wait; nothing
    // failed, nothing was journaled, and the timer is the same task.
    let status = controller.status().await.unwrap();
    let confirmation = status.confirmation.clone().unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-1");
    let expected = format!(
        "Confirmed config transaction timed out at unix {}; its automatic rollback is waiting \
         for the runtime-config coordinator and runs as soon as the current owner finishes, \
         with no action required. A confirm or abort issued now waits behind it for the same \
         owner and may time out as coordinator busy.",
        confirmation.deadline_unix_seconds
    );
    assert_eq!(confirmation.human_text, expected);
    assert_eq!(status.human_text, format!("{expected}\n"));
    {
        let state = controller.state.lock().await;
        let pending = state.pending.as_ref().unwrap();
        assert_eq!(pending.rollback_failed, None);
        let timer = state.timer.as_ref().expect("timer must stay armed");
        assert_eq!(timer.id(), wait.timer_id);
        assert!(!timer.is_finished(), "the waiting timer must not be lost");
    }
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "failure", 0.0);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 0.0);
    assert_eq!(
        std::fs::read(&wait.metadata_path).unwrap(),
        journal_before,
        "merely waiting must not write the journal"
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("an unreverted transaction keeps the mutation fence closed");
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.candidate_toml);

    // Release: exactly one rollback runs and the wait resolves.
    let timer = controller.state.lock().await.timer.take().unwrap();
    drop(wait.owner);
    tokio::time::timeout(Duration::from_secs(1), timer)
        .await
        .expect("auto-revert must run once the coordinator frees")
        .unwrap();
    let status = controller.status().await.unwrap().confirmation.unwrap();
    assert_eq!(
        status.status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 1.0);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "failure", 0.0);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.previous_toml);
    assert!(controller.state.lock().await.pending.is_none());
    controller
        .reject_if_pending("test mutation")
        .await
        .expect("a completed auto-revert reopens config admission");
    wait.ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn shutdown_releases_a_queued_auto_revert_without_consuming_the_journal() {
    let wait = overdue_auto_revert_wait().await;
    let controller = &wait.controller;
    assert_eq!(overdue_warnings(controller).await, 1);
    let before = std::fs::read(&wait.metadata_path).unwrap();
    let timer = controller.state.lock().await.timer.take().unwrap();

    // Main closes admission before it waits for the current owner. A timer
    // still in the queue must leave the undo to the next boot.
    controller.deps.lock.close();
    tokio::time::timeout(Duration::from_secs(1), timer)
        .await
        .expect("timer must stop waiting even though the owner is still present")
        .unwrap();
    drop(wait.owner);
    assert_eq!(std::fs::read(&wait.metadata_path).unwrap(), before);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.candidate_toml);
    let state = controller.state.lock().await;
    let pending = state.pending.as_ref().expect("boot still owes a revert");
    assert_eq!(pending.confirm_id, "deploy-1");
    assert_eq!(pending.rollback_failed, None);
    assert_eq!(pending.auto_revert_overdue_warnings, 0);
    wait.ack_task.abort();
}

/// Confirm and abort also need the coordinator, so in production they win
/// only when queued ahead of the timer; the locked paths model that here.
#[tokio::test(start_paused = true)]
async fn confirm_while_auto_revert_wait_is_overdue_skips_the_rollback() {
    let wait = overdue_auto_revert_wait().await;
    let controller = &wait.controller;
    assert_eq!(overdue_warnings(controller).await, 1);

    controller
        .confirm_locked(
            "deploy-1".to_string(),
            &RuntimeConfigMutationProgress::default(),
        )
        .await
        .expect("confirm must succeed");
    let timer = controller.state.lock().await.timer.take();
    assert!(timer.is_none(), "confirm consumes the timer");
    drop(wait.owner);
    tokio::time::sleep(Duration::from_secs(1)).await;

    let status = controller.status().await.unwrap().confirmation.unwrap();
    assert_eq!(
        status.status,
        proto::ConfigTransactionConfirmationStatus::Confirmed as i32
    );
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 0.0);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "failure", 0.0);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.candidate_toml);
    wait.ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn abort_while_auto_revert_wait_is_overdue_rolls_back_once() {
    let wait = overdue_auto_revert_wait().await;
    let controller = &wait.controller;
    assert_eq!(overdue_warnings(controller).await, 1);

    controller
        .abort_locked(
            "deploy-1".to_string(),
            &RuntimeConfigMutationProgress::default(),
        )
        .await
        .expect("abort must succeed");
    drop(wait.owner);
    tokio::time::sleep(Duration::from_secs(1)).await;

    let status = controller.status().await.unwrap().confirmation.unwrap();
    assert_eq!(
        status.status,
        proto::ConfigTransactionConfirmationStatus::Aborted as i32
    );
    assert_config_transaction_lifecycle_metric(controller, "abort", "success", 1.0);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 0.0);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "failure", 0.0);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.previous_toml);
    wait.ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn rollback_duration_reset_clears_overdue_wait_and_the_old_timer_cannot_re_mark_it() {
    let wait = overdue_auto_revert_wait().await;
    let controller = &wait.controller;
    assert_eq!(overdue_warnings(controller).await, 1);

    // Re-arm for an hour: same confirm id, new deadline generation.
    controller
        .reset_rollback_duration_locked(
            "deploy-1".to_string(),
            3_600,
            &RuntimeConfigMutationProgress::default(),
        )
        .await
        .expect("reset must succeed");
    assert_eq!(
        overdue_warnings(controller).await,
        0,
        "reset clears the diagnostic"
    );
    let new_timer_id = controller.state.lock().await.timer.as_ref().unwrap().id();
    assert_ne!(new_timer_id, wait.timer_id);

    // The old wait's next reminder must not mark the re-armed transaction.
    tokio::time::advance(Duration::from_secs(600)).await;
    tokio::task::yield_now().await;
    assert_eq!(overdue_warnings(controller).await, 0);
    assert_eq!(
        controller.status().await.unwrap().human_text,
        "Confirmed config transaction is awaiting confirmation.\n"
    );

    // Freed: the old wait acquires, sees the future deadline and does nothing.
    drop(wait.owner);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 0.0);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.candidate_toml);
    assert_eq!(
        controller
            .status()
            .await
            .unwrap()
            .confirmation
            .unwrap()
            .status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );

    // The re-armed timer produces the one outcome.
    let timer = controller.state.lock().await.timer.take().unwrap();
    tokio::time::advance(Duration::from_secs(3_600)).await;
    tokio::time::timeout(Duration::from_secs(1), timer)
        .await
        .expect("re-armed timer must auto-revert")
        .unwrap();
    assert_eq!(
        controller
            .status()
            .await
            .unwrap()
            .confirmation
            .unwrap()
            .status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 1.0);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "failure", 0.0);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.previous_toml);
    wait.ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn stale_auto_revert_waiter_does_not_revert_a_re_armed_transaction() {
    let wait = overdue_auto_revert_wait().await;
    let controller = &wait.controller;
    assert_eq!(overdue_warnings(controller).await, 1);

    // Re-arm for an hour while the old waiter stays queued (its timer task
    // was aborted by the re-arm, but the detached acquisition lives on).
    controller
        .reset_rollback_duration_locked(
            "deploy-1".to_string(),
            3_600,
            &RuntimeConfigMutationProgress::default(),
        )
        .await
        .expect("reset must succeed");
    let re_armed_deadline = controller
        .status()
        .await
        .unwrap()
        .confirmation
        .unwrap()
        .deadline_unix_seconds;
    let re_armed_timer = controller.state.lock().await.timer.take().unwrap();
    // Queue position between the stale waiter and the re-armed one: this
    // acquisition observes the state right after the stale waiter releases.
    let lock = controller.deps.lock.clone();
    let observer = tokio::spawn(async move { lock.acquire().await });
    tokio::task::yield_now().await;

    // The holder outlives the re-armed deadline, so both waiters are queued.
    tokio::time::advance(Duration::from_secs(3_600)).await;
    tokio::task::yield_now().await;
    drop(wait.owner);
    let observer = tokio::time::timeout(Duration::from_secs(1), observer)
        .await
        .expect("stale waiter must release the coordinator")
        .unwrap()
        .expect("coordinator");
    let status = controller.status().await.unwrap().confirmation.unwrap();
    assert_eq!(
        status.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32,
        "a waiter bound to the old deadline must not revert the re-armed transaction"
    );
    assert_eq!(status.deadline_unix_seconds, re_armed_deadline);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 0.0);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.candidate_toml);

    // The re-armed waiter produces the one outcome.
    drop(observer);
    tokio::time::timeout(Duration::from_secs(1), re_armed_timer)
        .await
        .expect("re-armed timer must auto-revert")
        .unwrap();
    assert_eq!(
        controller
            .status()
            .await
            .unwrap()
            .confirmation
            .unwrap()
            .status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "success", 1.0);
    assert_config_transaction_lifecycle_metric(controller, "auto_revert", "failure", 0.0);
    assert_snapshot_matches_config(&wait.snapshot_toml.lock().await, &wait.previous_toml);
    wait.ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn apply_close_before_deadline_is_unavailable_without_mutation() {
    let coordinator = crate::RuntimeConfigCoordinator::new();
    let _owner = coordinator.acquire().await.expect("coordinator owner");
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (fib_tx, mut fib_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let runtime = tempfile::tempdir().unwrap();
    let journal = runtime.path().join("commit-confirm-journal.json");
    let controller = ConfigTransactionController::new(
        FibTableControlDeps {
            local_forwarding_state: None,
            lock: coordinator.clone(),
            rib_tx: Some(rib_tx),
            confirm_journal_path: Some(journal.clone()),
            ..deps_value(Some(fib_tx), peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
    );
    let apply = tokio::spawn(controller.clone().apply(confirmed_dynamic_request(
        base_toml("[peer_groups.blocked]"),
        "closed-apply",
        60,
    )));
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_secs(599)).await;
    tokio::task::yield_now().await;
    assert!(
        !apply.is_finished(),
        "apply ended before coordinator closure"
    );
    coordinator.close();
    let error = apply.await.unwrap().unwrap_err();
    assert!(
        matches!(error, ConfigTransactionApplyError::Unavailable(ref message)
            if message.contains("coordinator is closed")),
        "{error:?}"
    );
    assert!(peer_rx.try_recv().is_err());
    assert!(fib_rx.try_recv().is_err());
    assert!(rib_rx.try_recv().is_err());
    assert!(config_rx.try_recv().is_err());
    assert!(!journal.exists());
    let state = controller.state.lock().await;
    assert!(state.applying_confirm_id.is_none());
    assert!(state.pending.is_none());
    assert!(state.last.is_none());
    assert!(state.ambiguous_failure_confirm_id.is_none());
}

#[tokio::test]
async fn apply_requires_snapshot_token() {
    let (peer_tx, _peer_rx) = mpsc::channel(1);
    let err = apply_config_transaction(
        deps(None, peer_tx, None, Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: base_toml(""),
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, ConfigTransactionApplyError::InvalidArgument(ref message) if message.contains("expected_runtime_snapshot_token")),
        "{err:?}"
    );
}

#[tokio::test]
async fn apply_rejects_cross_family_candidate_without_mutation() {
    let (peer_tx, peer_rx) = mpsc::channel(8);
    let staged = Arc::new(Mutex::new(Vec::new()));
    let mixed = plan(
        RuntimeConfigTransactionStatus::Committable,
        vec![
            "[[dynamic_neighbors]]".to_string(),
            "[[fib_tables]]".to_string(),
        ],
    );
    tokio::spawn(fake_peer_manager(peer_rx, mixed.clone(), staged.clone()));
    let internal = spawn_typed_transaction_manager(Arc::new(Mutex::new(base_toml(""))), mixed);
    let (config_tx, mut config_rx) = mpsc::channel(1);

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: base_toml(
                r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
"#,
            ),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Rejected as i32
    );
    assert_eq!(response.committed_sections.len(), 0);
    assert!(staged.lock().await.is_empty());
    assert!(matches!(
        config_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty
            | tokio::sync::mpsc::error::TryRecvError::Disconnected)
    ));
}

#[tokio::test]
async fn apply_commits_dynamic_neighbors_full_set_after_persist_ack() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
    );
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("[[dynamic_neighbors]]"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(response.committed_sections, vec!["[[dynamic_neighbors]]"]);
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
}

async fn ack_config_transaction_commits(mut config_rx: mpsc::Receiver<ConfigEvent>) {
    while let Some(ConfigEvent::ConfigTransactionCommitted { ack, .. }) = config_rx.recv().await {
        if let Some(ack) = ack {
            ack.accept().await;
        }
    }
}

/// Persister that reports a clean write failure: the config file was
/// provably NOT replaced (unambiguous persist failure).
async fn reject_config_transaction_commits(mut config_rx: mpsc::Receiver<ConfigEvent>) {
    while let Some(ConfigEvent::ConfigTransactionCommitted { ack, .. }) = config_rx.recv().await {
        if let Some(ack) = ack {
            ack.fail_write("persist rejected by test");
        }
    }
}

/// Persister whose commit acknowledgement is lost (ambiguous window (b)):
/// the stage is acknowledged, the executor applies and asks to publish, and
/// the caller can never learn whether the write happened.
async fn drop_config_transaction_commit_acks(mut config_rx: mpsc::Receiver<ConfigEvent>) {
    while let Some(ConfigEvent::ConfigTransactionCommitted { ack, .. }) = config_rx.recv().await {
        if let Some(ack) = ack {
            lose_commit_ack(ack).await;
        }
    }
}

/// Persister that stages cleanly but reports a pre-rename publication
/// failure: the config file was provably NOT replaced, after the executor
/// already applied its runtime change.
async fn reject_config_transaction_publishes(mut config_rx: mpsc::Receiver<ConfigEvent>) {
    while let Some(ConfigEvent::ConfigTransactionCommitted { ack, .. }) = config_rx.recv().await {
        if let Some(ack) = ack {
            fail_publish(ack, "persist rejected by test").await;
        }
    }
}

/// Drive one staged handshake to a pre-rename publication failure:
/// acknowledge the stage, wait for the executor's commit, and answer it
/// `NotPublished(message)`.
async fn fail_publish(ack: ConfigPersistAck, message: &str) {
    let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
        panic!("config transactions must stage before applying")
    };
    let _ = staged.send(Ok(()));
    if let Ok(reply) = commit.await {
        let _ = reply.send(ConfigPersistCommitOutcome::NotPublished(
            message.to_string(),
        ));
    }
}

/// Drive one staged handshake to a lost commit acknowledgement: acknowledge
/// the stage, wait for the executor's commit, then drop its reply channel.
async fn lose_commit_ack(ack: ConfigPersistAck) {
    let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
        panic!("config transactions must stage before applying")
    };
    let _ = staged.send(Ok(()));
    drop(commit.await);
}

/// What the config bridge observed from one staged transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StagedBridgeObservation {
    /// The executor dropped its commit channel: the stage was discarded.
    Discarded,
    /// The executor asked the bridge to publish the stage.
    Committed,
}

/// Fake config bridge for the staged transaction handshake. Answers the
/// stage with `stage`; if the executor then commits, answers with `commit`
/// (`None` drops the reply, losing the acknowledgement). Records what the
/// executor did in `observed`, then returns.
async fn staged_transaction_bridge(
    mut config_rx: mpsc::Receiver<ConfigEvent>,
    stage: Result<(), ConfigPersistError>,
    commit: Option<ConfigPersistCommitOutcome>,
    observed: Arc<Mutex<Option<StagedBridgeObservation>>>,
) {
    let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
        config_rx.recv().await
    else {
        return;
    };
    let ConfigPersistAck::Staged {
        staged,
        commit: commit_rx,
        ..
    } = ack
    else {
        panic!("config transactions must stage before applying")
    };
    let _ = staged.send(stage);
    match commit_rx.await {
        Err(_) => *observed.lock().await = Some(StagedBridgeObservation::Discarded),
        Ok(reply) => {
            *observed.lock().await = Some(StagedBridgeObservation::Committed);
            if let Some(outcome) = commit {
                let _ = reply.send(outcome);
            }
        }
    }
}

/// `fake_snapshot_peer_manager`, except `CommitConfigSnapshotStage` drops
/// its reply — the persist has already succeeded when that command runs,
/// so this simulates a post-persist finalization failure (LAN-277 window
/// (a)).
async fn fake_snapshot_peer_manager_dropping_stage_commit(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
) {
    let mut owners = FakeConfiguredOwners::default();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let _ = reply.send(Ok(owners.apply(operation)));
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                reply,
                ..
            } => {
                let _ = reply.send(Ok(attach_committed_candidate(
                    plan.clone(),
                    &candidate_toml,
                )));
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                drop(reply);
            }
            PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: snapshot_toml.lock().await.clone(),
                    rpol_files: Vec::new(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                }));
            }
            _ => panic!("unexpected peer-manager command in stage-commit-drop test"),
        }
    }
}

fn confirmed_dynamic_request(
    candidate_toml: String,
    confirm_id: &str,
    confirm_timeout_seconds: u32,
) -> proto::ApplyConfigTransactionRequest {
    proto::ApplyConfigTransactionRequest {
        candidate_toml,
        expected_runtime_snapshot_token: "kv1:old:1".to_string(),
        client_request_id: "deploy-1".to_string(),
        comment: "confirmed deploy".to_string(),
        confirm_id: confirm_id.to_string(),
        confirm_timeout_seconds,
    }
}

/// The timer identity for the pending transaction `confirm_id`, as
/// `spawn_confirm_timeout` would carry it into `auto_revert`.
async fn auto_revert_wait(
    controller: &ConfigTransactionController,
    confirm_id: &str,
) -> AutoRevertWait {
    let state = controller.state.lock().await;
    AutoRevertWait {
        confirm_id: confirm_id.to_string(),
        deadline: state
            .pending
            .as_ref()
            .map_or_else(tokio::time::Instant::now, |pending| pending.deadline),
    }
}

async fn confirmed_dynamic_controller(
    previous_toml: String,
    candidate_toml: String,
) -> (
    ConfigTransactionController,
    Arc<Mutex<String>>,
    tokio::task::JoinHandle<()>,
) {
    confirmed_dynamic_controller_with_journal(previous_toml, candidate_toml, None).await
}

async fn confirmed_dynamic_controller_with_journal(
    previous_toml: String,
    candidate_toml: String,
    confirm_journal_path: Option<std::path::PathBuf>,
) -> (
    ConfigTransactionController,
    Arc<Mutex<String>>,
    tokio::task::JoinHandle<()>,
) {
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            FibTableControlDeps {
                confirm_journal_path,
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );

    let response = controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml.clone(),
            "deploy-1",
            60,
        ))
        .await
        .expect("confirmed apply must succeed");
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    let confirmation = response
        .confirmation
        .as_ref()
        .expect("confirmed apply must return pending metadata");
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-1");
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    (controller, snapshot_toml, ack_task)
}

fn assert_snapshot_matches_config(snapshot_toml: &str, expected_toml: &str) {
    let snapshot = Config::load_toml_with_diagnostics(snapshot_toml, "restored runtime snapshot")
        .expect("restored snapshot must parse");
    let expected = Config::load_toml_with_diagnostics(expected_toml, "expected runtime snapshot")
        .expect("expected snapshot must parse");
    // Durable snapshots materialize the effective epoch/policy; compare the
    // complete canonical fixpoint rather than raw Option presence.
    assert_eq!(
        crate::config::persisted_config_document(&snapshot).unwrap(),
        crate::config::persisted_config_document(&expected).unwrap(),
    );
}

fn with_v3_test_authority(
    deps: FibTableControlDeps,
    dir: &std::path::Path,
    prior_toml: &str,
) -> ConfigTransactionController {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config_path = dir.join("rustbgpd.toml");
    std::fs::write(&config_path, prior_toml).unwrap();
    ConfigTransactionController::new(deps, BgpMetrics::new()).with_confirm_v3_launch(
        crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap(),
    )
}

fn with_test_preloaded_plan(
    controller: ConfigTransactionController,
    response: rustbgpd_api::peer_types::RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
) -> ConfigTransactionController {
    with_test_preloaded_plan_controlled(
        controller,
        response,
        snapshot_toml,
        TypedTransactionFakeControl::default(),
    )
}

fn with_test_preloaded_plan_controlled(
    controller: ConfigTransactionController,
    response: rustbgpd_api::peer_types::RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
    control: TypedTransactionFakeControl,
) -> ConfigTransactionController {
    controller.with_preloaded_planner(spawn_typed_transaction_manager_controlled(
        snapshot_toml,
        response,
        control,
    ))
}

fn dynamic_candidate_toml() -> String {
    base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    )
}

#[tokio::test]
async fn v3_publication_failure_never_enters_peer_or_persister_apply() {
    // Destructive proof: moving publication below planning/staging makes
    // one of these receiver assertions observe a command before failure.
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let state_dir = root.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config_path = root.path().join("rustbgpd.toml");
    let previous = base_toml("");
    std::fs::write(&config_path, &previous).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, mut peer_rx) = mpsc::channel(8);
    let peer_apply_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&peer_apply_seen);
    let runtime = previous.clone();
    tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                    let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                        toml: runtime.clone(),
                        rpol_files: Vec::new(),
                        rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                    }));
                }
                _ => {
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
    });
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let journal = state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();

    // An unsafe fixed-slot occupant blocks publication and is never
    // removed based on its name alone.
    std::fs::create_dir(state_dir.join(crate::confirm_journal::v3::RAW_FILE_NAME)).unwrap();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(journal),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_confirm_v3_launch(launch);
    let error = controller
        .apply(confirmed_dynamic_request(
            dynamic_candidate_toml(),
            "publisher-failure",
            60,
        ))
        .await
        .unwrap_err();
    // ADR-0127: no authority retained and nothing mutated — a clean
    // no-effect refusal, so the client sees FailedPrecondition.
    assert!(matches!(
        error,
        ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("publication failed")
    ));
    assert!(!peer_apply_seen.load(std::sync::atomic::Ordering::SeqCst));
    assert!(config_rx.try_recv().is_err());
    assert_eq!(std::fs::read_to_string(config_path).unwrap(), previous);
}

#[tokio::test]
async fn oversized_v3_prior_is_a_precondition_failure_before_publication_or_mutation() {
    // Destructive proof: deleting the controller preflight replaces this
    // stable message with the publisher's limit refusal (which lacks the
    // "without confirmation" guidance asserted below); moving it after
    // publication or apply makes the empty-authority or mutation
    // assertions red.
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let state_dir = root.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config_path = root.path().join("rustbgpd.toml");
    let previous = base_toml("");
    std::fs::write(&config_path, &previous).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let prior_bytes = accepted.normalized_toml().len();
    let limit = prior_bytes
        .checked_sub(1)
        .expect("canonical persisted config must not be empty");
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, mut peer_rx) = mpsc::channel(8);
    let peer_mutation_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&peer_mutation_seen);
    let runtime = previous.clone();
    let peer_task = tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                    let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                        toml: runtime.clone(),
                        rpol_files: Vec::new(),
                        rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                    }));
                }
                _ => {
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
    });
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let journal = state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path)
        .unwrap()
        .with_max_raw_bytes_for_test(limit);
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(journal),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_confirm_v3_launch(launch);

    let error = controller
        .clone()
        .apply(confirmed_dynamic_request(
            dynamic_candidate_toml(),
            "oversized-prior",
            60,
        ))
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
            if message.contains(&format!("{prior_bytes} bytes"))
                && message.contains(&format!("limit of {limit} bytes"))
                && message.contains("without confirmation")
    ));
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), previous);
    assert!(!locator.exists());
    assert!(std::fs::read_dir(&state_dir).unwrap().next().is_none());
    drop(controller);
    assert!(config_rx.recv().await.is_none());
    peer_task.await.unwrap();
    assert!(!peer_mutation_seen.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn v3_uncertain_locator_publication_arms_controller_mutation_fence() {
    // Destructive proof: treating the post-rename failure as ordinary
    // leaves this state unfenced even though boot authority is present.
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let state_dir = root.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config_path = root.path().join("rustbgpd.toml");
    let previous = base_toml("");
    std::fs::write(&config_path, &previous).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, mut peer_rx) = mpsc::channel(8);
    let peer_apply_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&peer_apply_seen);
    let runtime = previous.clone();
    tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                    let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                        toml: runtime.clone(),
                        rpol_files: Vec::new(),
                        rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                    }));
                }
                _ => {
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
    });
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let journal = state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path)
        .unwrap()
        .fail_locator_directory_sync_for_test();
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(journal),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_confirm_v3_launch(launch);
    assert!(
        controller
            .clone()
            .apply(confirmed_dynamic_request(
                dynamic_candidate_toml(),
                "uncertain-locator",
                60,
            ))
            .await
            .is_err()
    );
    assert!(locator.exists());
    assert_eq!(
        controller
            .state
            .lock()
            .await
            .ambiguous_failure_confirm_id
            .as_deref(),
        Some("uncertain-locator")
    );
    assert!(!peer_apply_seen.load(std::sync::atomic::Ordering::SeqCst));
    assert!(config_rx.try_recv().is_err());
}

struct DiskBackedFibHarness {
    _root: tempfile::TempDir,
    controller: ConfigTransactionController,
    source: std::path::PathBuf,
    journal: std::path::PathBuf,
    locator: std::path::PathBuf,
    raw: std::path::PathBuf,
    metadata: std::path::PathBuf,
    fib_state: Arc<Mutex<Vec<FibTableConfig>>>,
    seen_preloaded: Arc<Mutex<Option<Arc<AcceptedConfigSnapshot>>>>,
    first_ack_released_at: Arc<Mutex<Option<tokio::time::Instant>>>,
    confirmation: proto::ConfigTransactionConfirmation,
    ack_task: tokio::task::JoinHandle<()>,
}

struct V3ExternalFenceHarness {
    _root: tempfile::TempDir,
    controller: ConfigTransactionController,
    current_toml: String,
    journal: std::path::PathBuf,
    locator: std::path::PathBuf,
}

fn v3_external_fence_harness(status: RuntimeConfigTransactionStatus) -> V3ExternalFenceHarness {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join("config");
    let state_dir = root.path().join("state");
    std::fs::create_dir(&config_dir).unwrap();
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let source = config_dir.join("policy.rpol");
    std::fs::write(&source, "policy p { term rest { accept } }\n").unwrap();
    let config_path = config_dir.join("rustbgpd.toml");
    std::fs::write(
        &config_path,
        base_toml(&format!(
            "[policy]\nrpol_files = [{:?}]\n",
            source.display().to_string()
        )),
    )
    .unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let current_toml = accepted.normalized_toml().to_string();
    let runtime_rpol_files = accepted.config_ref().policy.rpol_files.clone();
    let runtime_rpol = accepted.config_ref().policy.rpol.clone();
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let mut plan = plan(status, vec!["[[neighbors]] modify".to_string()]);
    if status == RuntimeConfigTransactionStatus::Rejected {
        plan.unsupported_sections = vec!["[policy] external inputs".to_string()];
    }
    let (peer_tx, mut peer_rx) = mpsc::channel(8);
    let runtime_toml = current_toml.clone();
    tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                    let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                        toml: runtime_toml.clone(),
                        rpol_files: runtime_rpol_files.clone(),
                        rpol: runtime_rpol.clone(),
                    }));
                }
                PeerManagerCommand::PlanConfigTransaction {
                    candidate_toml,
                    reply,
                    ..
                } => {
                    let _ = reply.send(Ok(attach_committed_candidate(
                        plan.clone(),
                        &candidate_toml,
                    )));
                }
                _ => panic!("unexpected peer-manager command in v3 external fence harness"),
            }
        }
    });
    let journal = state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(journal.clone()),
            ..deps_value(None, peer_tx, None, Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_confirm_v3_launch(launch);
    V3ExternalFenceHarness {
        _root: root,
        controller,
        current_toml,
        journal,
        locator,
    }
}

#[tokio::test]
async fn v3_activation_preserves_native_and_gnmi_full_snapshot_fence() {
    // Destructive proof: bypassing the ordinary planner makes either
    // full-snapshot request committable; publishing after the verdict or
    // skipping cleanup leaves v3 authority after the rejection.
    //
    // LAN-1020: the second publication used to race the first apply's
    // detached residue-cleanup thread over the tombstone names and could
    // fail with NotFound before the fence was consulted; remove_named_safe
    // now tolerates losing that unlink race, so publication succeeds and
    // only the plan verdict can reject here.
    let harness = v3_external_fence_harness(RuntimeConfigTransactionStatus::Rejected);
    let mut candidate: Config = toml::from_str(&harness.current_toml).unwrap();
    candidate.neighbors[0].description = Some("must remain fenced".to_string());
    let response = harness
        .controller
        .clone()
        .apply(confirmed_dynamic_request(
            toml::to_string_pretty(&candidate).unwrap(),
            "native-full-snapshot",
            60,
        ))
        .await
        .expect("external-input refusal is a rejected plan");
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Rejected as i32
    );
    assert!(!harness.locator.exists());
    assert!(!harness.journal.exists());

    let Err(error) = harness
        .controller
        .clone()
        .apply_gnmi_set(gnmi_set_add_neighbor_confirmed(
            "10.0.0.3",
            65003,
            "gnmi-full-snapshot",
            60,
        ))
        .await
    else {
        panic!("confirmed gNMI full-snapshot mutation remains fenced");
    };
    assert!(
        matches!(error, GnmiSetError::FailedPrecondition(_)),
        "expected FailedPrecondition, got: {error:?}"
    );
    assert!(!harness.locator.exists());
    assert!(!harness.journal.exists());
}

#[tokio::test]
async fn v3_publication_failure_without_authority_is_failed_precondition() {
    // LAN-1020 / ADR-0127: a pre-rename publication failure retains no v3
    // authority and precedes every runtime mutation — a determinate clean
    // no-effect refusal that must surface as FailedPrecondition (matching
    // the NotPublished persistence mapping), never Internal, and must not
    // fence later applies.
    use std::os::unix::fs::PermissionsExt as _;

    let harness = v3_external_fence_harness(RuntimeConfigTransactionStatus::Rejected);
    let pending_dir = harness.journal.parent().unwrap().to_path_buf();
    let read_only = std::fs::Permissions::from_mode(0o500);
    std::fs::set_permissions(&pending_dir, read_only).unwrap();

    let Err(error) = harness
        .controller
        .clone()
        .apply(confirmed_dynamic_request(
            harness.current_toml.clone(),
            "native-unpublishable",
            60,
        ))
        .await
    else {
        panic!("unpublishable v3 pending storage must refuse the confirmed apply");
    };
    assert!(
        matches!(
            &error,
            ConfigTransactionApplyError::FailedPrecondition(message)
                if message.contains("publication failed")
        ),
        "expected FailedPrecondition, got: {error:?}"
    );
    assert!(!harness.locator.exists());
    assert!(!harness.journal.exists());

    // No fence: the next confirmed apply is admitted and refused the
    // same clean way on the gNMI surface.
    let Err(error) = harness
        .controller
        .clone()
        .apply_gnmi_set(gnmi_set_add_neighbor_confirmed(
            "10.0.0.3",
            65003,
            "gnmi-unpublishable",
            60,
        ))
        .await
    else {
        panic!("unpublishable v3 pending storage must refuse the confirmed gNMI set");
    };
    assert!(
        matches!(
            &error,
            GnmiSetError::FailedPrecondition(message)
                if message.contains("publication failed")
        ),
        "expected FailedPrecondition, got: {error:?}"
    );
    std::fs::set_permissions(&pending_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn v3_group_writable_directory_refusal_names_the_directory_and_the_fix() {
    use std::os::unix::fs::PermissionsExt as _;

    let harness = v3_external_fence_harness(RuntimeConfigTransactionStatus::Rejected);
    let uid = nix::unistd::geteuid().as_raw();
    let config_dir = std::fs::canonicalize(harness.locator.parent().unwrap()).unwrap();
    let state_dir = std::fs::canonicalize(harness.journal.parent().unwrap()).unwrap();

    for (label, dir) in [("config", &config_dir), ("state", &state_dir)] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let Err(error) = harness
            .controller
            .clone()
            .apply(confirmed_dynamic_request(
                harness.current_toml.clone(),
                &format!("confirm-0775-{label}"),
                60,
            ))
            .await
        else {
            panic!("0775 {label} directory must refuse confirmed apply");
        };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let ConfigTransactionApplyError::FailedPrecondition(message) = error else {
            panic!("expected FailedPrecondition for 0775 {label} dir, got: {error:?}");
        };
        let dir = dir.display();
        assert_eq!(
            message,
            format!(
                "refusing confirmed apply: v3 pending authority publication failed: directory \
                 {dir} has mode 0775 and owner uid {uid}, but it must belong to the daemon \
                 (uid {uid}) and not be group- or world-writable; run `chmod go-w '{dir}'`; the \
                 candidate and runtime remain untouched"
            ),
            "{label}"
        );
        assert!(!harness.locator.exists());
        assert!(!harness.journal.exists());
    }
}

/// The file check comes before the publication, so a stop during the refusal
/// cannot leave a journal that the changed files make a start refuse.
#[tokio::test]
async fn changed_sources_refuse_a_confirmed_apply_before_the_journal_exists() {
    use std::os::unix::fs::PermissionsExt as _;

    let harness = v3_external_fence_harness(RuntimeConfigTransactionStatus::Rejected);
    let source = harness.locator.with_file_name("policy.rpol");
    // A publication would fail with another error.
    let pending_dir = harness.journal.parent().unwrap();
    std::fs::set_permissions(pending_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let refusal = || async {
        let request = confirmed_dynamic_request(harness.current_toml.clone(), "changed", 60);
        harness.controller.clone().apply(request).await.unwrap_err()
    };
    let edited = "policy p { term rest { reject } }\n";
    let first = format!("{source:?} is the first file that differs");
    for (text, expected) in [
        (Some(edited), first.as_str()),
        (Some("policy p { secret-text }\n"), "policy.rpol"),
        (None, "policy.rpol"),
    ] {
        match text {
            Some(text) => std::fs::write(&source, text).unwrap(),
            None => std::fs::remove_file(&source).unwrap(),
        }
        let error = refusal().await;
        let ConfigTransactionApplyError::FailedPrecondition(message) = error else {
            panic!("{text:?}: {error:?}");
        };
        assert!(
            message.contains("a restart could not undo") && message.contains(expected),
            "{text:?}: {message}"
        );
        assert!(!message.contains("secret-text"), "{message}");
    }
    // A check that hangs keeps its slot, so a retry starts no second one.
    let hung = Arc::clone(&harness.controller.document_check)
        .try_acquire_owned()
        .unwrap();
    let error = refusal().await;
    assert!(
        matches!(&error, ConfigTransactionApplyError::Unavailable(message)
            if message.contains("has not finished")),
        "{error:?}"
    );
    drop(hung);
    std::fs::set_permissions(pending_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn v3_activation_preserves_external_true_noop_exception() {
    // Destructive proof: reinstating the declaration fence rejects this
    // before planning; treating Noop as pending leaves authority or a
    // confirmation window for a transaction that changed nothing.
    let harness = v3_external_fence_harness(RuntimeConfigTransactionStatus::Noop);
    let response = harness
        .controller
        .clone()
        .apply(confirmed_dynamic_request(
            harness.current_toml.clone(),
            "external-noop",
            60,
        ))
        .await
        .expect("true no-op with unchanged external inputs remains allowed");
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Noop as i32
    );
    assert!(response.confirmation.is_none());
    assert!(!harness.locator.exists());
    assert!(!harness.journal.exists());
    assert!(harness.controller.state.lock().await.pending.is_none());
}

#[expect(
    clippy::too_many_lines,
    reason = "the focused harness keeps one complete external-source FIB transaction fixture"
)]
async fn external_fib_harness(
    timeout_seconds: u32,
    first_ack_delay: Option<Duration>,
) -> DiskBackedFibHarness {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join("config");
    let state_dir = root.path().join("state");
    std::fs::create_dir(&config_dir).unwrap();
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let source = config_dir.join("policy.rpol");
    std::fs::write(&source, "policy p { term rest { accept } }\n").unwrap();
    let source_text = source.display();
    let previous_toml = base_toml(&format!(
        r#"
[policy]
rpol_files = ["{source_text}"]

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_unicast"]
"#
    ));
    let candidate_toml = base_toml(&format!(
        r#"
[policy]
rpol_files = ["{source_text}"]

[[fib_tables]]
name = "core"
table_id = 1001
metric = 200
protocol = 201
families = ["ipv4_unicast"]
"#
    ));
    let config_path = config_dir.join("rustbgpd.toml");
    std::fs::write(&config_path, &previous_toml).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let runtime_rpol_files = accepted.config_ref().policy.rpol_files.clone();
    let runtime_config = Arc::new(Mutex::new(accepted.config_ref().clone()));
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);

    let original = table("edge", 1000);
    let replacement = custom_protocol_table();
    let fib_state = Arc::new(Mutex::new(vec![original.clone()]));
    let (fib_tx, fib_rx) = mpsc::channel(8);
    tokio::spawn(fake_fib_actor(fib_rx, fib_state.clone(), None));

    let staged = Arc::new(Mutex::new(vec![snapshot(&original)]));
    let (peer_tx, mut peer_rx) = mpsc::channel(16);
    let runtime_toml = previous_toml.clone();
    tokio::spawn(async move {
        let mut owners = FakeConfiguredOwners::default();
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                    let _ = reply.send(Ok(owners.apply(operation)));
                }
                PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                    let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                        toml: runtime_toml.clone(),
                        rpol_files: runtime_rpol_files.clone(),
                        rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                    }));
                }
                PeerManagerCommand::PlanConfigTransaction {
                    candidate_toml,
                    reply,
                    ..
                } => {
                    let response = plan(
                        RuntimeConfigTransactionStatus::Committable,
                        vec!["[[fib_tables]]".to_string()],
                    );
                    let _ = reply.send(Ok(attach_committed_candidate(response, &candidate_toml)));
                }
                PeerManagerCommand::StageFibTables { tables, reply } => {
                    *staged.lock().await = tables;
                    let _ = reply.send(Ok(()));
                }
                PeerManagerCommand::SetFibTablesSnapshot { tables, reply } => {
                    *staged.lock().await = tables;
                    let _ = reply.send(());
                }
                PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                    let _ = reply.send(Ok(()));
                }
                _ => panic!("unexpected peer-manager command in v3 FIB harness"),
            }
        }
    });

    let seen_preloaded = Arc::new(Mutex::new(None));
    let seen = seen_preloaded.clone();
    let current = runtime_config.clone();
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(command) = internal_rx.recv().await {
            match command {
                InternalCommand::PendingStops { .. }
                | InternalCommand::ResetVrf { .. }
                | InternalCommand::ParkVrfs
                | InternalCommand::FinishTransactionLimits { .. }
                | InternalCommand::SequentialCatalogDelete { .. } => {
                    panic!("unexpected sequential reload deletion")
                }
                InternalCommand::PlanTransactionConfig {
                    candidate,
                    expected_runtime_snapshot_token,
                    reply,
                    ..
                } => {
                    let candidate_toml = crate::config::persisted_config_document(&candidate)
                        .expect("v3 FIB fake planner candidate must serialize");
                    let mut response = plan(
                        RuntimeConfigTransactionStatus::Committable,
                        vec!["[[fib_tables]]".to_string()],
                    );
                    response.runtime_snapshot_token =
                        expected_runtime_snapshot_token.unwrap_or_else(|| "kv1:old:1".to_string());
                    let plan = attach_committed_candidate(response, &candidate_toml);
                    let _ = reply.send(Ok(PlannedTransactionConfig { plan, candidate }));
                }
                InternalCommand::PlanAcceptedTransactionConfig {
                    snapshot,
                    expected_runtime_snapshot_token,
                    reply,
                    ..
                } => {
                    let candidate_toml =
                        crate::config::persisted_config_document(snapshot.config_ref())
                            .expect("v3 FIB fake planner candidate must serialize");
                    let candidate = Box::new(snapshot.config());
                    *seen.lock().await = Some(snapshot);
                    let mut response = plan(
                        RuntimeConfigTransactionStatus::Committable,
                        vec!["[[fib_tables]]".to_string()],
                    );
                    response.runtime_snapshot_token =
                        expected_runtime_snapshot_token.unwrap_or_else(|| "kv1:new:2".to_string());
                    response.post_commit_runtime_snapshot_token = "kv1:rollback:3".to_string();
                    let plan = attach_committed_candidate(response, &candidate_toml);
                    let _ = reply.send(Ok(PlannedTransactionConfig { plan, candidate }));
                }
                InternalCommand::StageTransactionConfig {
                    candidate,
                    scope,
                    reply,
                } => {
                    let mut current = current.lock().await;
                    let staged = match scope {
                        TransactionConfigScope::Full
                        | TransactionConfigScope::NewNeighborCatalog
                        | TransactionConfigScope::FullRestore => *candidate,
                        TransactionConfigScope::FibTablesOnly => {
                            let mut staged = current.clone();
                            staged.fib_tables.clone_from(&candidate.fib_tables);
                            staged.config_epoch = candidate.config_epoch;
                            staged.global.ebgp_requires_policy =
                                candidate.global.ebgp_requires_policy;
                            staged
                        }
                    };
                    let previous = std::mem::replace(&mut *current, staged);
                    let _ = reply.send(Ok(TransactionConfigRollbackToken::capture(Box::new(
                        previous,
                    ))));
                }
                InternalCommand::RestoreTransactionConfig { rollback, reply } => {
                    *current.lock().await = rollback.previous().clone();
                    let _ = reply.send(Ok(()));
                }
                InternalCommand::ReplaceConfigSnapshot { .. }
                | InternalCommand::PreflightReloadGeneration { .. }
                | InternalCommand::OpenDynamicBfdSockets { .. }
                | InternalCommand::ApplyTransactionGeneration { .. }
                | InternalCommand::ApplyReloadGeneration { .. } => {
                    panic!("unexpected private command in v3 FIB harness")
                }
            }
        }
    });

    let (config_tx, mut config_rx) = mpsc::channel(8);
    let journal = state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME);
    let raw = state_dir.join(crate::confirm_journal::v3::RAW_FILE_NAME);
    let metadata = state_dir.join(crate::confirm_journal::v3::METADATA_FILE_NAME);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            local_forwarding_state: None,
            fib_cmd_tx: Some(fib_tx),
            peer_mgr_tx: peer_tx,
            rib_tx: None,
            config_tx: Some(config_tx),
            lock: crate::RuntimeConfigCoordinator::new(),
            config_mutation_gate: None,
            startup_tables: vec![original],
            confirm_journal_path: Some(journal.clone()),
            config_history_dir: None,
            accepted_rx: None,
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx);
    let controller = controller.with_confirm_v3_launch(launch);
    let ack_controller = controller.clone();
    let ack_locator = locator.clone();
    let ack_raw = raw.clone();
    let ack_metadata = metadata.clone();
    let first_ack_released_at = Arc::new(Mutex::new(None));
    let ack_released_at = Arc::clone(&first_ack_released_at);
    let ack_task = tokio::spawn(async move {
        let mut first_ack_delay = first_ack_delay;
        while let Some(event) = config_rx.recv().await {
            match event {
                ConfigEvent::FibTablesReplaced { ack: Some(ack), .. }
                | ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. } => {
                    if let Some(delay) = first_ack_delay.take() {
                        let state = ack_controller.state.lock().await;
                        assert_eq!(state.applying_confirm_id.as_deref(), Some("external-fib"));
                        assert!(state.pending.is_none());
                        drop(state);
                        assert!(ack_locator.exists() && ack_raw.exists() && ack_metadata.exists());
                        tokio::time::sleep(delay).await;
                        let authority: serde_json::Value =
                            serde_json::from_slice(&std::fs::read(&ack_metadata).unwrap()).unwrap();
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        assert!(authority["deadline_unix_seconds"].as_u64().unwrap() <= now);
                        *ack_released_at.lock().await = Some(tokio::time::Instant::now());
                    }
                    ack.accept().await;
                }
                _ => panic!("unexpected persistence event in v3 FIB harness"),
            }
        }
    });
    let response = controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml,
            "external-fib",
            timeout_seconds,
        ))
        .await
        .expect("external pure-FIB confirmed apply must remain committable");
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    let confirmation = response.confirmation.unwrap();
    assert_eq!(*fib_state.lock().await, vec![replacement]);
    let state = controller.state.lock().await;
    let pending = state.pending.as_ref().unwrap();
    assert!(pending.v3_files.is_some());
    drop(state);

    DiskBackedFibHarness {
        _root: root,
        controller,
        source,
        journal,
        locator,
        raw,
        metadata,
        fib_state,
        seen_preloaded,
        first_ack_released_at,
        confirmation,
        ack_task,
    }
}

#[tokio::test]
async fn v3_pending_retains_prior_without_duplicate_toml() {
    // Destructive proof: restoring the eager `to_string()` allocation
    // makes the harness assertion observe both full representations.
    let harness = external_fib_harness(60, None).await;
    harness.ack_task.abort();
}

#[tokio::test]
async fn slow_v3_apply_starts_full_confirmation_window_after_commit() {
    // Destructive proofs: the delayed-ack harness asserts authority exists
    // while Apply is unfinished; moving the public wall deadline before
    // the ack collapses the distinct authority/public values, and moving
    // the live monotonic deadline before the ack violates its exact lower
    // bound. Dropping the timer fails the bounded terminal wait. Rebuilding
    // the prior from mutated source bytes breaks the Arc and FIB assertions.
    let harness = external_fib_harness(1, Some(Duration::from_millis(1_100))).await;
    let authority: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&harness.metadata).unwrap()).unwrap();
    let authority_deadline = authority["deadline_unix_seconds"].as_u64().unwrap();
    assert!(harness.confirmation.deadline_unix_seconds > authority_deadline);
    let ack_released_at = harness.first_ack_released_at.lock().await.unwrap();
    assert!(
        harness
            .controller
            .state
            .lock()
            .await
            .pending
            .as_ref()
            .unwrap()
            .deadline
            >= ack_released_at + Duration::from_secs(1)
    );
    assert_eq!(
        harness
            .controller
            .status()
            .await
            .unwrap()
            .confirmation
            .unwrap()
            .deadline_unix_seconds,
        harness.confirmation.deadline_unix_seconds
    );
    let prior = harness
        .controller
        .state
        .lock()
        .await
        .pending
        .as_ref()
        .unwrap()
        .prior_snapshot
        .clone();
    std::fs::write(&harness.source, "policy p { term rest { reject } }\n").unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = harness
                .controller
                .status()
                .await
                .unwrap()
                .confirmation
                .unwrap();
            if status.status == proto::ConfigTransactionConfirmationStatus::AutoReverted as i32 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("post-commit timer must auto-revert");
    assert!(Arc::ptr_eq(
        &prior,
        harness.seen_preloaded.lock().await.as_ref().unwrap()
    ));
    assert_eq!(*harness.fib_state.lock().await, vec![table("edge", 1000)]);
    assert!(!harness.locator.exists() && !harness.journal.exists());
    harness.ack_task.abort();
}

#[tokio::test]
async fn v3_external_fib_abort_reuses_exact_prior_and_is_terminal() {
    // Destructive proof: restoring from rollback TOML instead of the
    // retained Arc rereads the mutated rpol file and fails; dual-writing
    // retired authority creates the locator-free file; metadata-first cleanup leaves the
    // locator present at successful return.
    let harness = external_fib_harness(60, None).await;
    assert!(
        std::fs::read(&harness.metadata)
            .unwrap()
            .starts_with(b"{\"version\":3,")
    );
    assert!(!harness.journal.exists());
    assert!(harness.locator.exists());
    let prior = harness
        .controller
        .state
        .lock()
        .await
        .pending
        .as_ref()
        .unwrap()
        .prior_snapshot
        .clone();
    std::fs::write(&harness.source, "policy p { term rest { reject } }\n").unwrap();
    harness
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "external-fib".to_string(),
        })
        .await
        .expect("live abort must reuse verified prior state without source reread");
    let seen = harness.seen_preloaded.lock().await.clone().unwrap();
    assert!(Arc::ptr_eq(&prior, &seen));
    assert_eq!(*harness.fib_state.lock().await, vec![table("edge", 1000)]);
    assert!(!harness.locator.exists());
    assert!(!harness.journal.exists());
    harness.ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn v3_external_fib_timeout_reuses_prior_after_source_mutation() {
    // Destructive proof: removing the preloaded timeout lane or rebuilding
    // provenance from current external bytes leaves the replacement table
    // active and the locator armed after the timer fires.
    let harness = external_fib_harness(1, None).await;
    let prior = harness
        .controller
        .state
        .lock()
        .await
        .pending
        .as_ref()
        .unwrap()
        .prior_snapshot
        .clone();
    std::fs::write(&harness.source, "policy p { term rest { reject } }\n").unwrap();
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let status = harness.controller.status().await.unwrap();
    assert_eq!(
        status.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    let seen = harness.seen_preloaded.lock().await.clone().unwrap();
    assert!(Arc::ptr_eq(&prior, &seen));
    assert_eq!(*harness.fib_state.lock().await, vec![table("edge", 1000)]);
    assert!(!harness.locator.exists());
    assert!(!harness.journal.exists());
    harness.ack_task.abort();
}

#[tokio::test]
async fn v3_confirm_is_terminal_before_residue_cleanup() {
    // Destructive proof: retaining v1's journal-as-authority rule or
    // clearing in-memory pending state before locator durability leaves
    // the locator present when the RPC reports permanent success.
    let harness = external_fib_harness(60, None).await;
    harness
        .controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "external-fib".to_string(),
        })
        .await
        .expect("confirm must durably remove v3 locator authority");
    assert!(!harness.locator.exists());
    assert!(!harness.journal.exists());
    assert_eq!(
        *harness.fib_state.lock().await,
        vec![custom_protocol_table()]
    );
    harness.ack_task.abort();
}

#[tokio::test]
async fn v3_locator_sync_failure_keeps_confirm_pending_until_retry() {
    let harness = external_fib_harness(60, None).await;
    let files = harness
        .controller
        .state
        .lock()
        .await
        .pending
        .as_ref()
        .unwrap()
        .v3_files
        .clone()
        .unwrap();
    files.fail_locator_directory_sync_once_for_test();
    assert!(
        harness
            .controller
            .clone()
            .confirm(proto::ConfirmConfigTransactionRequest {
                confirm_id: "external-fib".to_string(),
            })
            .await
            .is_err()
    );
    assert!(harness.controller.state.lock().await.pending.is_some());
    assert!(!harness.locator.exists());
    assert!(harness.raw.exists() && harness.metadata.exists());

    harness
        .controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "external-fib".to_string(),
        })
        .await
        .expect("retry must record terminal confirmation");
    assert!(harness.controller.state.lock().await.pending.is_none());
    harness.ack_task.abort();
}

#[tokio::test]
async fn uncommitted_authority_locator_sync_failure_is_ambiguous() {
    let harness = external_fib_harness(60, None).await;
    let files = harness
        .controller
        .state
        .lock()
        .await
        .pending
        .as_ref()
        .unwrap()
        .v3_files
        .clone()
        .unwrap();
    files.fail_locator_directory_sync_once_for_test();
    let error = harness
        .controller
        .cleanup_uncommitted_authority(
            "external-fib",
            Some(files.as_ref()),
            "fault-injected cleanup",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::PublicationAmbiguous,
            ref message,
        }
            if message.contains("confirm outcome is ambiguous")
                && message.contains("daemon will exit for supervised recovery")
    ));
    assert_eq!(
        harness
            .controller
            .state
            .lock()
            .await
            .ambiguous_failure_confirm_id
            .as_deref(),
        Some("external-fib")
    );
    harness.ack_task.abort();
}

#[tokio::test]
async fn stalled_v3_residue_cleanup_releases_terminal_paths_and_is_singleton() {
    use std::os::unix::fs::PermissionsExt as _;

    let harness = external_fib_harness(60, None).await;
    let files = harness
        .controller
        .state
        .lock()
        .await
        .pending
        .as_ref()
        .unwrap()
        .v3_files
        .clone()
        .unwrap();
    let stall = crate::confirm_journal::v3::ResidueCleanupStall::default();
    files.stall_residue_cleanup_for_test(stall.clone());

    tokio::time::timeout(
        Duration::from_secs(1),
        harness
            .controller
            .clone()
            .confirm(proto::ConfirmConfigTransactionRequest {
                confirm_id: "external-fib".to_string(),
            }),
    )
    .await
    .expect("residue cleanup must not delay confirm")
    .unwrap();
    // The cleanup runs on a dedicated OS thread; await its own signal rather
    // than polling, and keep the timeout only as a hang guard.
    tokio::time::timeout(Duration::from_secs(30), stall.started())
        .await
        .expect("detached residue cleanup must start");
    assert!(!harness.locator.exists());
    assert!(!harness.raw.exists() && !harness.metadata.exists());
    assert!(harness.controller.state.lock().await.pending.is_none());
    harness
        .controller
        .reject_if_pending("ordinary or streamed config mutation")
        .await
        .expect("terminal state must reopen config admission");
    let _coordinator = tokio::time::timeout(
        Duration::from_secs(1),
        harness.controller.deps.lock.acquire(),
    )
    .await
    .expect("cleanup must not retain the coordinator")
    .unwrap();
    assert!(
        harness
            .controller
            .v3_residue_cleanup_active
            .load(Ordering::Acquire)
    );

    let second_root = tempfile::tempdir().unwrap();
    let second_state = second_root.path().join("state");
    std::fs::create_dir(&second_state).unwrap();
    std::fs::set_permissions(second_root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&second_state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let second_config = second_root.path().join("rustbgpd.toml");
    std::fs::write(&second_config, base_toml("")).unwrap();
    let second_prior = AcceptedConfigSnapshot::load(&second_config, None).unwrap();
    let second_launch =
        crate::confirm_journal::v3::LaunchIdentity::resolve(&second_config).unwrap();
    let second_files = second_launch
        .publish(&second_state, "second", 9, &second_prior)
        .unwrap();
    second_files.remove_locator_authority().unwrap();
    let second_handoff = harness
        .controller
        .claim_v3(&second_files, "second terminal transaction");
    assert!(second_handoff.is_none());
    let residue = [
        crate::confirm_journal::v3::RAW_FILE_NAME,
        crate::confirm_journal::v3::METADATA_FILE_NAME,
    ];
    assert!(residue.iter().all(|name| second_state.join(name).exists()));

    let cleanup_active = Arc::clone(&harness.controller.v3_residue_cleanup_active);
    let cleanup_thread = harness
        .controller
        .v3_residue_cleanup_thread
        .lock()
        .expect("cleanup thread handle slot must not be poisoned")
        .take()
        .expect("confirm must have spawned the residue cleanup thread");
    harness.ack_task.abort();
    let drop_started = std::time::Instant::now();
    drop(harness.controller);
    assert!(drop_started.elapsed() < Duration::from_secs(1));
    stall.release();
    // Joining the thread is the completion signal: the singleton reservation
    // is released before the thread exits, so no polling is needed and the
    // timeout is only a hang guard.
    tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || cleanup_thread.join()),
    )
    .await
    .expect("detached cleanup must finish after release")
    .expect("the blocking task joining the residue cleanup thread was cancelled or panicked")
    .expect("residue cleanup thread must not panic");
    assert!(!cleanup_active.load(Ordering::Acquire));
}

#[tokio::test]
async fn residue_thread_spawn_failure_is_terminal_and_releases_singleton() {
    let harness = external_fib_harness(60, None).await;
    harness
        .controller
        .v3_residue_cleanup_spawn_fail
        .store(true, Ordering::Release);
    harness
        .controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "external-fib".to_string(),
        })
        .await
        .expect("thread spawn failure must be terminal warning-only");
    assert!(!harness.locator.exists());
    assert!(harness.controller.state.lock().await.pending.is_none());
    assert!(
        !harness
            .controller
            .v3_residue_cleanup_active
            .load(Ordering::Acquire)
    );
    assert!(!harness.raw.exists() && !harness.metadata.exists());
    assert!(
        harness
            .raw
            .with_file_name("commit-confirm-v3-prior.cleanup")
            .exists()
            || harness
                .metadata
                .with_file_name("commit-confirm-v3-metadata.cleanup")
                .exists()
    );
    harness.ack_task.abort();
}

#[tokio::test]
async fn rejected_confirmed_apply_leaves_no_journal() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("commit-confirm-journal.json");
    let history_dir = dir.path().join("history");
    std::fs::create_dir(&history_dir).unwrap();
    let history_sentinel = history_dir.join("existing.json");
    std::fs::write(&history_sentinel, "retained history").unwrap();
    let original_snapshot = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(original_snapshot.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(RuntimeConfigTransactionStatus::Rejected, Vec::new()),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let mut deps = deps_value(None, peer_tx, Some(config_tx), Vec::new());
    deps.confirm_journal_path = Some(journal_path.clone());
    deps.config_history_dir = Some(history_dir.clone());
    let controller = with_v3_test_authority(deps, dir.path(), &original_snapshot);

    let response = controller
        .clone()
        .apply(confirmed_dynamic_request(
            dynamic_candidate_toml(),
            "deploy-1",
            60,
        ))
        .await
        .expect("apply must return a rejected plan, not an error");
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Rejected as i32
    );
    assert!(
        !journal_path.exists(),
        "a rejected confirmed apply must not leave a journal behind"
    );
    assert_eq!(*snapshot_toml.lock().await, original_snapshot);
    assert_eq!(
        std::fs::read_to_string(&history_sentinel).unwrap(),
        "retained history"
    );
    assert_eq!(std::fs::read_dir(&history_dir).unwrap().count(), 1);
    assert!(matches!(
        config_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

async fn assert_ambiguous_apply_failure_wedges(
    controller: &ConfigTransactionController,
    dir: &tempfile::TempDir,
    previous_toml: &str,
) -> ConfigTransactionApplyError {
    let err = controller
        .clone()
        .apply(confirmed_dynamic_request(
            dynamic_candidate_toml(),
            "deploy-1",
            60,
        ))
        .await
        .expect_err("the ambiguous confirmed apply must fail");
    let config_path = dir.path().join("rustbgpd.toml");
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    assert!(
        launch.locator_path().exists(),
        "ambiguous completion must retain v3 authority"
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("the mutation fence must stay closed after an ambiguous failure");
    let overlap_err = controller
        .clone()
        .apply(confirmed_dynamic_request(
            dynamic_candidate_toml(),
            "deploy-2",
            60,
        ))
        .await
        .expect_err("a second confirmed apply must be rejected while wedged");
    assert!(
        matches!(&overlap_err, ConfigTransactionApplyError::Refused(ConfigErrorReason::OutcomeUnknown, message)
            if message.contains("ambiguous")),
        "{overlap_err:?}"
    );
    let status = controller.status().await.expect("status must succeed");
    assert!(
        status.human_text.contains("ambiguous"),
        "status must name the wedged state: {}",
        status.human_text
    );

    // Boot recovery: the retained journal reverts the (possibly-committed)
    // on-disk candidate back to the pre-transaction config.
    std::fs::write(&config_path, "unconfirmed candidate bytes").unwrap();
    let revert = launch
        .boot_revert_check()
        .expect("boot revert must apply")
        .expect("retained journal must trigger a boot revert");
    assert_eq!(revert.notice.confirm_id, "deploy-1");
    assert_snapshot_matches_config(
        &std::fs::read_to_string(&config_path).unwrap(),
        previous_toml,
    );
    assert!(
        !launch.locator_path().exists(),
        "boot revert must consume authority"
    );
    err
}

#[tokio::test]
async fn unconfirmed_retained_routes_after_persistence_fence_the_transaction() {
    use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

    let (tx, mut rx) = mpsc::channel(1);
    let deny_finalization = async {
        let Some(PeerManagerCommand::CommitConfigSnapshotStage { reply }) = rx.recv().await else {
            panic!("expected durable snapshot finalization")
        };
        reply
            .send(Err(RuntimeConfigPolicyFailureCode::SessionApplyRejected))
            .unwrap();
    };
    let (result, ()) = tokio::join!(commit_config_snapshot_stage(&tx), deny_finalization);
    let failure = result.expect_err("unconfirmed withdrawals cannot be a clean commit");
    assert_eq!(
        failure.fence_reason,
        Some(RuntimeConfigFenceReason::KnownDivergence)
    );
}

/// LAN-277 window (a): the candidate persisted, then finalization
/// (`CommitConfigSnapshotStage`) failed. On disk the candidate IS
/// committed while the caller sees an error — the journal must be
/// retained and mutations fenced until a restart boot-reverts.
#[tokio::test]
async fn confirmed_apply_post_persist_finalize_failure_retains_journal_and_fences_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("commit-confirm-journal.json");
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_dropping_stage_commit(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = with_test_preloaded_plan(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_path.clone()),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );

    let err = assert_ambiguous_apply_failure_wedges(&controller, &dir, &previous_toml).await;
    assert!(
        matches!(err, ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            ref message,
        } if message.contains("finalization") && message.contains("dropped its reply")),
        "{err:?}"
    );
    ack_task.abort();
}

/// The candidate persisted, then the RIB refused to activate its outbound
/// prefix maxima because a preflighted session had outgrown them (ADR-0113).
/// The file and the live limits differ, so the journal must be retained and
/// mutations fenced until a restart boot-reverts.
#[tokio::test]
async fn confirmed_apply_outbound_limit_drift_retains_journal_and_fences_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("commit-confirm-journal.json");
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let rib_task = tokio::spawn(async move {
        let Some(rustbgpd_rib::RibUpdate::PrepareOutboundPrefixLimits { reply, .. }) =
            rib_rx.recv().await
        else {
            panic!("expected prefix-limit preparation");
        };
        reply.send(Ok(())).unwrap();
        let Some(rustbgpd_rib::RibUpdate::ApplyOutboundPrefixLimits {
            activate: true,
            reply,
            ..
        }) = rib_rx.recv().await
        else {
            panic!("expected prefix-limit activation");
        };
        reply.send(Err("admission drift".to_string())).unwrap();
    });
    let controller = with_test_preloaded_plan(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_path.clone()),
                rib_tx: Some(rib_tx),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );

    let err = assert_ambiguous_apply_failure_wedges(&controller, &dir, &previous_toml).await;
    assert!(
        matches!(err, ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::KnownDivergence,
            ref message,
        } if message.contains("could not be activated") && message.contains("admission drift")),
        "{err:?}"
    );
    rib_task.await.unwrap();
    ack_task.abort();
}

/// Plan the same candidate twice, apply it as a generation that ends with
/// `outcome`, and return the answer and what the RIB was asked to do with the
/// outbound prefix maxima.
async fn apply_as_generation(
    first_plan_combined: bool,
    outcome: crate::peer_manager::generation::ReloadGenerationOutcome,
) -> (ConfigTransactionApplyError, Vec<&'static str>) {
    use rustbgpd_rib::RibUpdate;
    let combined = |combined| RuntimeConfigTransactionPlan {
        generation: combined,
        ..plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        )
    };
    let (peer_tx, peer_rx) = mpsc::channel(8);
    let peers = tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        combined(first_plan_combined),
        Arc::new(Mutex::new(base_toml(""))),
        Arc::new(Mutex::new(Vec::new())),
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let persister = tokio::spawn(ack_config_transaction_commits(config_rx));
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let rib = tokio::spawn(async move {
        let mut steps = Vec::new();
        while let Some(update) = rib_rx.recv().await {
            let (step, answered) = match update {
                RibUpdate::PrepareOutboundPrefixLimits { reply, .. } => {
                    ("prepare", reply.send(Ok(())).is_ok())
                }
                RibUpdate::StageOutboundPrefixLimits { reply, .. } => {
                    ("stage", reply.send(Ok(())).is_ok())
                }
                RibUpdate::ApplyOutboundPrefixLimits {
                    activate, reply, ..
                } => {
                    let step = if activate { "activate" } else { "discard" };
                    (step, reply.send(Ok(())).is_ok())
                }
                _ => panic!("unexpected RIB update"),
            };
            assert!(answered, "{step}");
            steps.push(step);
        }
        steps
    });
    let (internal, mut commands) = mpsc::channel(8);
    let manager = tokio::spawn(async move {
        let Some(InternalCommand::PlanTransactionConfig {
            candidate, reply, ..
        }) = commands.recv().await
        else {
            panic!("expected the plan of the loaded candidate");
        };
        let document = crate::config::persisted_config_document(&candidate).unwrap();
        let plan = attach_committed_candidate(combined(true), &document);
        let planned = PlannedTransactionConfig { plan, candidate };
        assert!(reply.send(Ok(planned)).is_ok());
        let Some(InternalCommand::ApplyTransactionGeneration { reply, .. }) = commands.recv().await
        else {
            panic!("expected the combined generation");
        };
        assert!(reply.send(outcome).is_ok());
        if let Some(InternalCommand::FinishTransactionLimits { reply, .. }) = commands.recv().await
        {
            reply.send(String::new()).unwrap();
        }
    });
    let deps = FibTableControlDeps {
        rib_tx: Some(rib_tx),
        ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
    };
    let request = proto::ApplyConfigTransactionRequest {
        expected_runtime_snapshot_token: "kv1:old:1".to_string(),
        candidate_toml: dynamic_candidate_toml(),
        ..Default::default()
    };
    let failure = apply_config_transaction_locked(
        &deps,
        request,
        None,
        Some(&internal),
        &RuntimeConfigMutationProgress::default(),
        true,
    )
    .await
    .unwrap_err();
    drop((deps, internal));
    manager.await.unwrap();
    peers.abort();
    persister.abort();
    (failure.error, rib.await.unwrap())
}

/// An interface learns a new neighbor's address between the two plans of one
/// apply. The second plan then needs a generation, and it picks the executor.
#[tokio::test]
async fn the_last_plan_of_a_transaction_picks_the_executor() {
    use crate::peer_manager::generation::ReloadGenerationOutcome::RejectedNoEffect;
    let (error, steps) = apply_as_generation(false, RejectedNoEffect("refused".into())).await;
    assert!(
        matches!(&error, ConfigTransactionApplyError::FailedPrecondition(text) if text == "refused"),
        "{error:?}"
    );
    assert_eq!(steps, ["prepare", "stage", "discard"]);
}

/// After a generation with an unknown outcome, sessions can still run the
/// candidate. The tighter outbound prefix maxima stay until the daemon stops.
#[tokio::test]
async fn a_fenced_generation_keeps_the_tighter_outbound_maxima() {
    use crate::peer_manager::generation::ReloadGenerationOutcome::CompensationAmbiguous;
    let (error, steps) = apply_as_generation(true, CompensationAmbiguous("unknown".into())).await;
    assert!(
        matches!(&error, ConfigTransactionApplyError::Internal(text) if text == "unknown"),
        "{error:?}"
    );
    assert_eq!(steps, ["prepare", "stage"]);
}

/// LAN-277 window (b): the persistence acknowledgement was lost — the
/// caller never learns whether the config file now holds the candidate.
/// Even though the runtime snapshot rollback succeeds, the journal must
/// be retained and mutations fenced.
#[tokio::test]
async fn confirmed_apply_persist_ack_loss_retains_journal_and_fences_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("commit-confirm-journal.json");
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(drop_config_transaction_commit_acks(config_rx));
    let controller = with_test_preloaded_plan(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_path.clone()),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );

    let err = assert_ambiguous_apply_failure_wedges(&controller, &dir, &previous_toml).await;
    assert!(
        matches!(err, ConfigTransactionApplyError::RecoveryRequired { ref message, .. }
            if message.contains("persistence acknowledgement") && message.contains("ambiguous")),
        "{err:?}"
    );
    ack_task.abort();
}

/// LAN-277 window (c): the persist failed cleanly but the compound
/// rollback of the staged snapshot then failed too — the runtime is left
/// part-candidate. The journal must be retained and mutations fenced.
#[tokio::test]
async fn confirmed_apply_compound_rollback_failure_retains_journal_and_fences_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("commit-confirm-journal.json");
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let control = TypedTransactionFakeControl {
        faults: TransactionFaultSchedule::drop_reply_at(2),
        ..TypedTransactionFakeControl::default()
    };
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(reject_config_transaction_publishes(config_rx));
    let controller = with_test_preloaded_plan_controlled(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_path.clone()),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        control,
    );

    let err = assert_ambiguous_apply_failure_wedges(&controller, &dir, &previous_toml).await;
    assert!(
        matches!(err, ConfigTransactionApplyError::RecoveryRequired { ref message, .. }
            if message.contains("rollback failed") && message.contains("ambiguous")),
        "{err:?}"
    );
    ack_task.abort();
}

/// Counterpart to the ambiguous-window tests: a persistence failure the
/// persister itself reported is a provably-clean failure — the journal is
/// removed and the fence opens — whether it refused the stage before any
/// runtime change or the publication after one, in which case the rollback
/// restored the pre-transaction snapshot.
async fn confirmed_clean_persist_failure_case(publish_phase: bool) {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("commit-confirm-journal.json");
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = if publish_phase {
        tokio::spawn(reject_config_transaction_publishes(config_rx))
    } else {
        tokio::spawn(reject_config_transaction_commits(config_rx))
    };
    let controller = with_test_preloaded_plan(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_path.clone()),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );

    let err = controller
        .clone()
        .apply(confirmed_dynamic_request(
            dynamic_candidate_toml(),
            "deploy-1",
            60,
        ))
        .await
        .expect_err("the rejected persist must fail the apply");
    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("persist rejected by test")),
        "{err:?}"
    );
    assert!(
        !journal_path.exists(),
        "a provably-clean failure must not retain the journal"
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect("a clean failure must not fence later mutations");
    // Stage refusal never touched the snapshot; publication failure rolled
    // it back. Either way it is the pre-transaction snapshot.
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    ack_task.abort();
}

#[tokio::test]
async fn confirmed_apply_clean_persist_failure_removes_journal_and_opens_fence() {
    confirmed_clean_persist_failure_case(true).await;
}

#[tokio::test]
async fn confirmed_apply_stage_refusal_removes_journal_and_opens_fence() {
    confirmed_clean_persist_failure_case(false).await;
}

#[tokio::test]
async fn confirmed_apply_enters_pending_and_confirm_clears_gate() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let (controller, _snapshot_toml, ack_task) =
        confirmed_dynamic_controller(previous_toml, candidate_toml).await;

    let status = controller
        .clone()
        .status()
        .await
        .expect("status must succeed");
    assert_eq!(
        status.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    let gate_err = controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("pending confirmed transaction must block mutations");
    assert!(matches!(
        gate_err,
        ConfigTransactionApplyError::Refused(ConfigErrorReason::Pending, _)
    ));

    let confirmed = controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("confirm must succeed");
    assert_eq!(
        confirmed.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::Confirmed as i32
    );
    assert_config_transaction_lifecycle_metric(&controller, "confirm", "success", 1.0);
    assert_config_transaction_lifecycle_metric(&controller, "confirm", "failure", 0.0);
    let wait = auto_revert_wait(&controller, "deploy-1").await;
    controller
        .clone()
        .auto_revert(wait)
        .await
        .expect("stale timeout after confirm must be a no-op");
    let status = controller
        .clone()
        .status()
        .await
        .expect("status must succeed");
    assert_eq!(
        status.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::Confirmed as i32
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect("confirmed transaction should release mutation gate");
    let repeated = controller
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        repeated,
        ConfigTransactionApplyError::Refused(ConfigErrorReason::NoPending, _)
    ));
    ack_task.abort();
}

#[tokio::test]
async fn confirmed_abort_rolls_back_previous_snapshot() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let (controller, snapshot_toml, ack_task) =
        confirmed_dynamic_controller(previous_toml.clone(), candidate_toml).await;

    let aborted = controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("abort must roll back");
    assert_eq!(
        aborted.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::Aborted as i32
    );
    assert_config_transaction_lifecycle_metric(&controller, "abort", "success", 1.0);
    assert_config_transaction_lifecycle_metric(&controller, "abort", "failure", 0.0);
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    ack_task.abort();
}

/// The abort rollback must plan the prior snapshot as a restore: the derived
/// RR-mode guard and restart entry do not apply to a restored state.
/// The abort row belongs to the caller restoring it, not the original applier.
#[tokio::test]
async fn confirmed_abort_plans_the_prior_snapshot_as_a_restore() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(async move {
        for expected in ["deployer", "on-call"] {
            let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
                config_rx.recv().await
            else {
                panic!("missing transaction for {expected}")
            };
            let ConfigPersistAck::Staged { principal, .. } = &ack else {
                panic!("config transactions must stage before applying")
            };
            assert_eq!(principal.as_deref(), Some(expected));
            assert!(ack.accept().await, "expected a published snapshot");
        }
    });
    let control = TypedTransactionFakeControl::default();
    let restores = Arc::clone(&control.accepted_plan_restores);
    let scopes = Arc::clone(&control.stage_scopes);
    let controller = with_test_preloaded_plan_controlled(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        control,
    );

    let (apply, _apply_response) =
        ConfigTransactionApplyContext::unary_with_principal(Some(Arc::from("deployer")));
    controller
        .clone()
        .apply_with_context(
            confirmed_dynamic_request(candidate_toml, "deploy-1", 60),
            apply,
        )
        .await
        .expect("confirmed apply must succeed");
    let (abort, _abort_response) =
        OwnedRuntimeConfigRequestContext::unary_with_principal(Some(Arc::from("on-call")));
    controller
        .abort_with_context(
            proto::AbortConfigTransactionRequest {
                confirm_id: "deploy-1".to_string(),
            },
            abort,
        )
        .await
        .expect("abort must roll back");
    ack_task.await.unwrap();

    assert_eq!(
        *restores.lock().await,
        vec![true],
        "the abort rollback must plan the prior snapshot as a restore"
    );
    assert_eq!(
        *scopes.lock().await,
        [
            TransactionConfigScope::Full,
            TransactionConfigScope::FullRestore
        ],
        "the apply is refused by a busy RIB, but the abort waits for it"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
}

#[tokio::test]
async fn confirmed_confirm_wrong_id_keeps_pending() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let (controller, _snapshot_toml, ack_task) =
        confirmed_dynamic_controller(previous_toml, candidate_toml).await;

    let err = controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "wrong-id".to_string(),
        })
        .await
        .expect_err("wrong confirm_id must fail");
    assert!(
        matches!(&err, ConfigTransactionApplyError::Refused(ConfigErrorReason::Pending, message)
            if message.contains("confirmed config transaction id mismatch")),
        "{err:?}"
    );

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-1");
    assert!(
        (config_transaction_lifecycle_metric(&controller, "confirm", "failure") - 0.0).abs()
            < f64::EPSILON,
        "precondition/id-mismatch errors are not lifecycle transitions"
    );
    let gate_err = controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("pending transaction must still gate mutations");
    assert!(matches!(
        gate_err,
        ConfigTransactionApplyError::Refused(ConfigErrorReason::Pending, _)
    ));
    ack_task.abort();
}

#[tokio::test]
async fn confirmed_apply_rejects_overlap_while_pending() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let (controller, _snapshot_toml, ack_task) =
        confirmed_dynamic_controller(previous_toml, candidate_toml.clone()).await;

    let err = controller
        .clone()
        .apply(confirmed_dynamic_request(candidate_toml, "deploy-2", 60))
        .await
        .expect_err("second confirmed apply must fail while pending");
    assert!(
        matches!(&err, ConfigTransactionApplyError::Refused(ConfigErrorReason::Pending, message)
            if message.contains("already awaiting confirmation")),
        "{err:?}"
    );

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-1");
    ack_task.abort();
}

/// LAN-277: a failed abort rollback leaves the unconfirmed candidate
/// running — that is NOT a terminal outcome. The transaction must stay
/// pending (mutation fence closed, second mutations rejected) and a retry
/// of the abort must be able to resolve it.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the test proves the complete failed-abort, fence, retry, and resolution lifecycle"
)]
async fn confirmed_abort_failure_keeps_pending_fence_and_allows_retry() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let control = TypedTransactionFakeControl {
        stage_results: Arc::new(Mutex::new(VecDeque::from([
            Ok(()),
            Err("stage rollback failed".to_string()),
        ]))),
        ..TypedTransactionFakeControl::default()
    };
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let journal_dir = tempfile::tempdir().unwrap();
    let journal_path = journal_dir.path().join("commit-confirm-journal.json");
    let controller = with_test_preloaded_plan_controlled(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_path.clone()),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            journal_dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        control,
    );
    let metadata_path = journal_dir
        .path()
        .join(crate::confirm_journal::v3::METADATA_FILE_NAME);
    let rollback_failed = || {
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&metadata_path).unwrap()).unwrap();
        value["rollback_failed"].as_bool().unwrap()
    };

    controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml.clone(),
            "deploy-1",
            60,
        ))
        .await
        .expect("confirmed apply must succeed");
    assert!(
        !rollback_failed(),
        "a fresh journal must not carry a rollback failure"
    );

    let err = controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect_err("abort rollback failure must be reported");
    // The retained on-disk journal now records the failed rollback, so a
    // restart's boot-revert diagnostics can say the pre-restart state was
    // uncertain rather than the generic never-confirmed message.
    assert!(
        rollback_failed(),
        "a failed rollback must be recorded in the retained journal"
    );
    // A rollback re-apply that fails candidate validation is an internal
    // condition (the captured snapshot is bad), not a malformed abort
    // request, so the abort surfaces INTERNAL rather than INVALID_ARGUMENT.
    assert!(
        matches!(err, ConfigTransactionApplyError::Internal(ref message)
            if message.contains("failed to abort confirmed config transaction")
                && message.contains("rollback failed")
                && message.contains("stage rollback failed")),
        "{err:?}"
    );

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::AbortFailed as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-1");
    assert_eq!(
        status.human_text,
        "Abort rollback failed; the transaction is still pending: retry abort, confirm, or restart to boot-revert from the retained journal.\n"
    );
    assert_eq!(confirmation.human_text, status.human_text.trim_end());
    assert_config_transaction_lifecycle_metric(&controller, "abort", "failure", 1.0);
    assert_config_transaction_lifecycle_metric(&controller, "abort", "success", 0.0);
    // The fence must stay closed: the unconfirmed candidate is still
    // running, and a second mutation on top of that inconsistency would
    // later be clobbered by a boot revert from the retained journal.
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("failed abort must keep the pending mutation gate closed");
    let overlap_err = controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml.clone(),
            "deploy-2",
            60,
        ))
        .await
        .expect_err("a second confirmed apply must be rejected after a failed abort");
    assert!(
        matches!(&overlap_err, ConfigTransactionApplyError::Refused(ConfigErrorReason::Pending, message)
            if message.contains("awaiting confirmation")),
        "{overlap_err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);

    // Retrying the abort (the queued stage failure is consumed) resolves
    // the inconsistency: rollback succeeds, the fence opens.
    let aborted = controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("abort retry must succeed once the rollback can commit");
    assert_eq!(
        aborted.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::Aborted as i32
    );
    assert_config_transaction_lifecycle_metric(&controller, "abort", "success", 1.0);
    controller
        .reject_if_pending("test mutation")
        .await
        .expect("successful abort retry must open the mutation gate");
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    assert!(
        !journal_path.exists(),
        "a successful abort retry must consume the journal"
    );
    ack_task.abort();
}

/// A rollback re-apply whose plan comes back `Rejected` returns `Ok`
/// at the RPC level but commits nothing — the aborted candidate is
/// still running. The abort must report `AbortFailed`, not record a
/// success while the runtime still holds the unconfirmed config.
/// LAN-277: the transaction stays pending (fence closed) and the
/// operator can resolve it by confirming the candidate.
#[tokio::test]
async fn confirmed_abort_with_rejected_rollback_keeps_pending_until_confirm() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let plans = Arc::new(Mutex::new(VecDeque::from([
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        plan(RuntimeConfigTransactionStatus::Rejected, Vec::new()),
    ])));
    let control = TypedTransactionFakeControl {
        plans: Arc::new(Mutex::new(VecDeque::from([
            plan(
                RuntimeConfigTransactionStatus::Committable,
                vec!["[[dynamic_neighbors]]".to_string()],
            ),
            plan(RuntimeConfigTransactionStatus::Rejected, Vec::new()),
        ]))),
        ..TypedTransactionFakeControl::default()
    };
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_with_plans(
        peer_rx,
        plans,
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = with_test_preloaded_plan_controlled(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(RuntimeConfigTransactionStatus::Rejected, Vec::new()),
        snapshot_toml.clone(),
        control,
    );

    controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml.clone(),
            "deploy-1",
            60,
        ))
        .await
        .expect("confirmed apply must succeed");

    let err = controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect_err("a rejected rollback re-apply must fail the abort");
    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("rollback failed")
                && message.contains("rejected")
                && message.contains("still running")),
        "{err:?}"
    );

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::AbortFailed as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-1");
    assert_config_transaction_lifecycle_metric(&controller, "abort", "failure", 1.0);
    assert_config_transaction_lifecycle_metric(&controller, "abort", "success", 0.0);
    // The candidate snapshot is untouched — the rejected rollback
    // committed nothing.
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    // LAN-277: the fence stays closed while the inconsistency persists.
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("failed abort must keep the pending mutation gate closed");

    // Confirming the still-running candidate is a valid resolution: it
    // clears the pending state (and would consume the journal), and the
    // fence opens.
    let confirmed = controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("confirm must resolve a failed-abort pending transaction");
    assert_eq!(
        confirmed.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::Confirmed as i32
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect("confirm must open the mutation gate");
    ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn confirmed_timeout_auto_reverts_previous_snapshot() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let control = TypedTransactionFakeControl::default();
    let restores = Arc::clone(&control.accepted_plan_restores);
    let scopes = Arc::clone(&control.stage_scopes);
    let controller = with_test_preloaded_plan_controlled(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        control,
    );

    controller
        .clone()
        .apply(confirmed_dynamic_request(candidate_toml, "deploy-1", 1))
        .await
        .expect("confirmed apply must succeed");
    // Virtual time (start_paused): auto-advances past the 1s confirm
    // timeout so the spawned timer fires and runs auto-revert to completion,
    // deterministically and with no real wall-clock cost.
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let status = controller.status().await.expect("status must succeed");
    assert_eq!(
        status.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    assert_config_transaction_lifecycle_metric(&controller, "auto_revert", "success", 1.0);
    assert_config_transaction_lifecycle_metric(&controller, "auto_revert", "failure", 0.0);
    assert_eq!(
        *restores.lock().await,
        vec![true],
        "the timeout rollback must plan the prior snapshot as a restore"
    );
    assert_eq!(
        *scopes.lock().await,
        [
            TransactionConfigScope::Full,
            TransactionConfigScope::FullRestore
        ],
        "the apply is refused by a busy RIB, but the one-shot timer waits for it"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn gnmi_set_rollback_duration_reset_shortens_timer() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let (controller, snapshot_toml, ack_task) =
        confirmed_dynamic_controller(previous_toml.clone(), candidate_toml).await;

    controller
        .clone()
        .apply_gnmi_set(gnmi_set_rollback_duration("deploy-1", 1))
        .await
        .expect("rollback-duration reset must succeed");

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.timeout_seconds, 1);

    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let status = controller.status().await.expect("status must succeed");
    assert_eq!(
        status.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn gnmi_set_rollback_duration_reset_extends_timer() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );
    controller
        .clone()
        .apply(confirmed_dynamic_request(candidate_toml, "deploy-1", 1))
        .await
        .expect("confirmed apply must succeed");

    controller
        .clone()
        .apply_gnmi_set(gnmi_set_rollback_duration("deploy-1", 10))
        .await
        .expect("rollback-duration reset must succeed");
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.timeout_seconds, 10);

    controller
        .clone()
        .apply_gnmi_set(gnmi_set_commit_confirm("deploy-1"))
        .await
        .expect("confirm after timer extension must succeed");
    ack_task.abort();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the test proves the failed auto-revert, duration reset, and restart lifecycle"
)]
async fn auto_revert_failure_records_lifecycle_metric_and_reset_rearms_retry() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let control = TypedTransactionFakeControl {
        stage_results: Arc::new(Mutex::new(VecDeque::from([
            Ok(()),
            Err("stage rollback failed".to_string()),
        ]))),
        ..TypedTransactionFakeControl::default()
    };
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let journal_dir = tempfile::tempdir().unwrap();
    let controller = with_test_preloaded_plan_controlled(
        with_v3_test_authority(
            FibTableControlDeps {
                confirm_journal_path: Some(journal_dir.path().join("commit-confirm-journal.json")),
                ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
            },
            journal_dir.path(),
            &previous_toml,
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        control,
    );

    controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml.clone(),
            "deploy-1",
            1,
        ))
        .await
        .expect("confirmed apply must succeed");
    {
        let mut state = controller.state.lock().await;
        state
            .pending
            .as_mut()
            .expect("confirmed apply should be pending")
            .deadline = tokio::time::Instant::now();
    }
    let wait = auto_revert_wait(&controller, "deploy-1").await;
    controller
        .clone()
        .auto_revert(wait)
        .await
        .expect_err("auto-revert rollback should fail");

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::AutoRevertFailed as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-1");
    assert_eq!(
        status.human_text,
        "Automatic rollback failed; the transaction is still pending: retry abort, confirm, or restart to boot-revert from the retained journal.\n"
    );
    assert_eq!(confirmation.human_text, status.human_text.trim_end());
    assert_config_transaction_lifecycle_metric(&controller, "auto_revert", "failure", 1.0);
    assert_config_transaction_lifecycle_metric(&controller, "auto_revert", "success", 0.0);
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    // LAN-277: a failed auto-revert keeps the transaction pending and the
    // mutation fence closed until the operator resolves it.
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("failed auto-revert must keep the mutation fence closed");
    let metadata_path = journal_dir
        .path()
        .join(crate::confirm_journal::v3::METADATA_FILE_NAME);
    let persisted_rollback_failed = || {
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&metadata_path).unwrap()).unwrap();
        value["rollback_failed"].as_bool().unwrap()
    };
    assert!(persisted_rollback_failed());

    // Resetting the rollback duration re-arms the automatic retry, so status
    // reports a pending transaction at the new deadline, not a failed
    // rollback that needs manual action.
    let before_reset = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    controller
        .clone()
        .apply_gnmi_set(gnmi_set_rollback_duration("deploy-1", 120))
        .await
        .expect("rollback-duration reset after a failed auto-revert must succeed");
    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.timeout_seconds, 120);
    assert!(confirmation.deadline_unix_seconds >= before_reset + 120);
    assert!(
        !status.human_text.contains("rollback failed"),
        "{}",
        status.human_text
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("the re-armed transaction must keep the mutation fence closed");

    // The journal keeps the earlier failure for the boot-revert banner: a
    // restart before the retry still reverts and still reports that a live
    // rollback failed, because nothing has repaired that state since.
    assert!(persisted_rollback_failed());
    let config_path = journal_dir.path().join("rustbgpd.toml");
    std::fs::write(&config_path, &candidate_toml).unwrap();
    let revert = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path)
        .unwrap()
        .boot_revert_check()
        .expect("boot revert must apply")
        .expect("the retained journal must trigger a boot revert");
    assert_eq!(revert.notice.confirm_id, "deploy-1");
    assert!(revert.notice.rollback_failed);
    assert_snapshot_matches_config(
        &std::fs::read_to_string(&config_path).unwrap(),
        &previous_toml,
    );
    ack_task.abort();
}

/// A pending confirmed transaction behind the real peer manager and the real
/// RIB, so every runtime snapshot token is the production keyed hash over the
/// config and the live update-group membership rather than a fake's string.
struct RealTokenConfirmWindow {
    controller: ConfigTransactionController,
    peer_tx: mpsc::Sender<PeerManagerCommand>,
    previous_toml: String,
    _rib_tx: mpsc::Sender<rustbgpd_rib::RibUpdate>,
    _outbound_rx: mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
}

impl RealTokenConfirmWindow {
    /// The rollback restored the pre-transaction config and released the
    /// pending-transaction mutation fence.
    async fn assert_restored_and_unfenced(
        &self,
        terminal: proto::ConfigTransactionConfirmationStatus,
    ) {
        let status = self.controller.status().await.expect("status must succeed");
        assert_eq!(
            proto::ConfigTransactionConfirmationStatus::try_from(
                status.confirmation.unwrap().status
            ),
            Ok(terminal)
        );
        let runtime = crate::reload::runtime_config_snapshot(&self.peer_tx)
            .await
            .expect("real peer manager must return its runtime config");
        assert_snapshot_matches_config(
            &crate::config::persisted_config_document(&runtime).unwrap(),
            &self.previous_toml,
        );
        self.controller
            .reject_if_pending("test mutation")
            .await
            .expect("a completed rollback must reopen the mutation fence");
    }
}

/// `PeerUp` for the confirm-window harness's one Established eBGP session.
fn flap_window_peer_up(
    peer: std::net::IpAddr,
    outbound_tx: mpsc::Sender<rustbgpd_rib::OutboundRouteUpdate>,
) -> rustbgpd_rib::RibUpdate {
    use rustbgpd_wire::{Afi, Safi};

    rustbgpd_rib::RibUpdate::PeerUp {
        supersedes: None,
        peer: PeerId::from_addr(peer),
        session_id: 1,
        peer_asn: 65002,
        peer_router_id: std::net::Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

/// Apply a confirmed transaction with a real caller token, then drop the one
/// Established session inside the confirm window so the live update-group
/// snapshot no longer matches the one the post-commit token was derived from.
async fn real_token_confirm_window_after_session_drop(
    confirm_timeout_seconds: u32,
) -> RealTokenConfirmWindow {
    // One transaction family: the peer group already exists, the candidate
    // only adds the dynamic range.
    let previous_toml = base_toml("[peer_groups.ix-members]\n");
    let candidate_toml = dynamic_candidate_toml();
    let current = Config::load_toml_with_diagnostics(&previous_toml, "flap window current")
        .expect("current config must parse");
    let (rib_tx, rib_rx) = mpsc::channel(128);
    let (_query_tx, query_rx) = mpsc::channel(1);
    tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    tokio::spawn(peer_manager.run());

    let peer: std::net::IpAddr = "10.0.0.2".parse().unwrap();
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    rib_tx
        .send(flap_window_peer_up(peer, outbound_tx))
        .await
        .expect("real RIB must accept PeerUp");
    assert_eq!(
        query_real_update_group_snapshot(&rib_tx).await.peers.len(),
        1
    );

    let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
        .await
        .expect("real plan must succeed");
    assert_eq!(planned.status, RuntimeConfigTransactionStatus::Committable);
    assert_ne!(planned.runtime_snapshot_token.len(), 0);

    let (config_tx, config_rx) = mpsc::channel(8);
    tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        BgpMetrics::new(),
    )
    .with_preloaded_planner(internal_tx);
    let applied = controller
        .clone()
        .apply(proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: planned.runtime_snapshot_token.clone(),
            ..confirmed_dynamic_request(candidate_toml.clone(), "deploy-1", confirm_timeout_seconds)
        })
        .await
        .expect("confirmed apply with the real planned token must succeed");
    assert_eq!(
        applied.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_ne!(applied.runtime_snapshot_token.len(), 0);
    assert_ne!(
        applied.runtime_snapshot_token,
        planned.runtime_snapshot_token
    );

    rib_tx
        .send(rustbgpd_rib::RibUpdate::PeerDown {
            peer: PeerId::from_addr(peer),
            session_id: 1,
        })
        .await
        .expect("real RIB must accept PeerDown");
    assert_eq!(
        query_real_update_group_snapshot(&rib_tx).await.peers.len(),
        0
    );

    // The caller-facing optimistic check is unchanged: the post-commit token
    // a client holds went stale when the session dropped.
    let stale = plan_candidate(
        &peer_tx,
        candidate_toml,
        applied.runtime_snapshot_token.clone(),
        true,
    )
    .await
    .expect_err("a caller's token from before the session drop must be stale");
    assert!(
        matches!(&stale, ConfigTransactionApplyError::Refused(ConfigErrorReason::Replan, message)
            if message.contains("runtime config snapshot changed")),
        "unexpected stale-token error: {stale:?}"
    );

    RealTokenConfirmWindow {
        controller,
        peer_tx,
        previous_toml,
        _rib_tx: rib_tx,
        _outbound_rx: outbound_rx,
    }
}

#[tokio::test]
async fn confirmed_abort_survives_session_drop_inside_confirm_window() {
    let window = real_token_confirm_window_after_session_drop(60).await;
    let response = window
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("a session drop must not make abort fail");
    assert_ne!(response.runtime_snapshot_token.len(), 0);
    window
        .assert_restored_and_unfenced(proto::ConfigTransactionConfirmationStatus::Aborted)
        .await;
}

#[tokio::test]
async fn gnmi_commit_cancel_survives_session_drop_inside_confirm_window() {
    let window = real_token_confirm_window_after_session_drop(60).await;
    window
        .controller
        .clone()
        .apply_gnmi_set(gnmi_set_commit_cancel("deploy-1"))
        .await
        .expect("a session drop must not make gNMI commit cancel fail");
    window
        .assert_restored_and_unfenced(proto::ConfigTransactionConfirmationStatus::Aborted)
        .await;
}

#[tokio::test(start_paused = true)]
async fn confirm_timeout_auto_revert_survives_session_drop_inside_confirm_window() {
    let window = real_token_confirm_window_after_session_drop(1).await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    window
        .assert_restored_and_unfenced(proto::ConfigTransactionConfirmationStatus::AutoReverted)
        .await;
    assert_config_transaction_lifecycle_metric(&window.controller, "auto_revert", "success", 1.0);
    assert_config_transaction_lifecycle_metric(&window.controller, "auto_revert", "failure", 0.0);
}

/// A transaction moves an Established peer's import chain live; the peer
/// then reconnects without Route Refresh, and publication fails. The
/// rollback, run by the real controller and peer manager, reinstalls the
/// prior chain and resets that one session after the install, so the peer
/// resends its routes under the prior chain. The outcome is exact but
/// visible to the peer: an unfenced `INTERNAL` naming the peer, not the clean
/// `FAILED_PRECONDITION` and not a recovery fence.
///
/// The capability is lost when the forward apply's own Route Refresh is
/// answered, so the rollback always observes it.
#[tokio::test]
async fn publication_rollback_resets_a_session_that_lost_route_refresh() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let current = Config::load_toml_with_diagnostics(&previous_toml, "reset current")
        .expect("current config must parse");
    let resolved = current.resolved_neighbors().expect("neighbors resolve");
    let (rib_tx, rib_rx) = mpsc::channel(128);
    let (_query_tx, query_rx) = mpsc::channel(1);
    tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    let acks = peer_manager.install_established_policy_test_peer_losing_route_refresh(
        resolved.into_iter().next().unwrap(),
        1,
    );
    tokio::spawn(peer_manager.run());

    let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
        .await
        .expect("real plan must succeed");
    let (config_tx, config_rx) = mpsc::channel(8);
    tokio::spawn(reject_config_transaction_publishes(config_rx));
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        BgpMetrics::new(),
    )
    .with_preloaded_planner(internal_tx);

    let err = controller
        .clone()
        .apply(proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: planned.runtime_snapshot_token,
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        })
        .await
        .expect_err("an unpublished candidate is rolled back");

    let chains = acks.import_chains();
    assert_eq!(chains.len(), 2, "candidate, then the prior chain: {err:?}");
    let resets = tokio::time::timeout(Duration::from_secs(5), acks.resets_after(1))
        .await
        .unwrap_or_else(|_| panic!("the session must be reset: {err:?}"));
    assert_eq!(
        resets,
        vec![2],
        "one reset, after the prior chain was installed: {err:?}"
    );
    assert!(
        matches!(compensated(&err), ConfigTransactionApplyError::Internal(message)
            if message.contains("persist rejected by test")
                && message.contains("10.0.0.2")
                && message.contains("did not negotiate Route Refresh")),
        "a rollback that reset a session is an unfenced INTERNAL naming it: {err:?}"
    );
    let runtime = crate::reload::runtime_config_snapshot(&peer_tx)
        .await
        .expect("real peer manager must return its runtime config");
    assert_snapshot_matches_config(
        &crate::config::persisted_config_document(&runtime).unwrap(),
        &previous_toml,
    );
}

/// A confirmed transaction that moved the import chain of the one
/// Established peer from `permit` to `deny`, awaiting confirmation, run by
/// the real controller and peer manager. With `lose_route_refresh` the peer
/// reconnected without Route Refresh after taking the candidate: the
/// capability goes when the forward apply's own refresh is answered, so
/// every rollback observes it. With `intercept_restore` every
/// `RestoreResolvedPolicySnapshot` is answered as ambiguous instead of
/// reaching the peer manager, as when a session times out partway through
/// the restore.
struct ConfirmedImportEdit {
    controller: ConfigTransactionController,
    peer_tx: mpsc::Sender<PeerManagerCommand>,
    acks: crate::peer_manager::test_support::EstablishedPolicyPeerAcks,
    previous_toml: String,
    metrics: BgpMetrics,
    policy_timestamp_before_commit: i64,
}

async fn confirmed_import_edit(
    confirm_timeout_seconds: u32,
    lose_route_refresh: bool,
    intercept_restore: bool,
) -> ConfirmedImportEdit {
    confirmed_import_edit_inner(
        confirm_timeout_seconds,
        lose_route_refresh,
        intercept_restore,
        false,
    )
    .await
}

async fn confirmed_import_edit_after_clock_tick(
    confirm_timeout_seconds: u32,
    lose_route_refresh: bool,
    intercept_restore: bool,
) -> ConfirmedImportEdit {
    confirmed_import_edit_inner(
        confirm_timeout_seconds,
        lose_route_refresh,
        intercept_restore,
        true,
    )
    .await
}

async fn wait_for_next_unix_second(after: i64) {
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();
        if now > after {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn confirmed_import_edit_inner(
    confirm_timeout_seconds: u32,
    lose_route_refresh: bool,
    intercept_restore: bool,
    wait_for_next_second: bool,
) -> ConfirmedImportEdit {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let current = Config::load_toml_with_diagnostics(&previous_toml, "confirmed import edit")
        .expect("current config must parse");
    let neighbor = current
        .resolved_neighbors()
        .expect("neighbors resolve")
        .into_iter()
        .next()
        .unwrap();
    let (rib_tx, rib_rx) = mpsc::channel(128);
    let (_query_tx, query_rx) = mpsc::channel(1);
    tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let metrics = BgpMetrics::new();
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
        None,
        current,
    );
    let acks = if lose_route_refresh {
        peer_manager.install_established_policy_test_peer_losing_route_refresh(neighbor, 1)
    } else {
        peer_manager.install_established_policy_test_peer(neighbor, 1)
    };
    tokio::spawn(peer_manager.run());
    let controller_tx = if intercept_restore {
        let (proxy_tx, mut proxy_rx) = mpsc::channel(64);
        let inner = peer_tx.clone();
        tokio::spawn(async move {
            while let Some(command) = proxy_rx.recv().await {
                if let PeerManagerCommand::RestoreResolvedPolicySnapshot { reply, .. } = command {
                    let _ = reply.send(Err(PolicySnapshotApplyError::CompensationAmbiguous(
                        "injected: a session timed out partway through the restore".to_string(),
                    )));
                } else if inner.send(command).await.is_err() {
                    return;
                }
            }
        });
        proxy_tx
    } else {
        peer_tx.clone()
    };

    let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
        .await
        .expect("real plan must succeed");
    let (config_tx, config_rx) = mpsc::channel(8);
    tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = ConfigTransactionController::new(
        deps_value(None, controller_tx, Some(config_tx), Vec::new()),
        metrics.clone(),
    )
    .with_preloaded_planner(internal_tx);
    let policy_timestamp_before_commit = metrics.policy_generation_loaded_timestamp_seconds();
    if wait_for_next_second {
        wait_for_next_unix_second(policy_timestamp_before_commit).await;
    }
    let applied = controller
        .clone()
        .apply(proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: planned.runtime_snapshot_token,
            ..confirmed_dynamic_request(candidate_toml, "deploy-1", confirm_timeout_seconds)
        })
        .await
        .expect("the confirmed import edit applies");
    assert_eq!(
        applied.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    let edit = ConfirmedImportEdit {
        controller,
        peer_tx,
        acks,
        previous_toml,
        metrics,
        policy_timestamp_before_commit,
    };
    assert_eq!(edit.installed_actions(), vec![Some(PolicyAction::Deny)]);
    edit
}

impl ConfirmedImportEdit {
    /// The default action of every import chain the session installed, in
    /// order.
    fn installed_actions(&self) -> Vec<Option<PolicyAction>> {
        self.acks
            .import_chains()
            .iter()
            .map(|chain| {
                chain
                    .as_ref()
                    .map(|chain| chain.policies[0].policy.default_action)
            })
            .collect()
    }

    /// The rollback put the prior chain back, then reset the session once,
    /// after that install, and the pending transaction ended in `terminal`
    /// with a record naming the reset peer.
    async fn assert_restored_and_reset(
        &self,
        terminal: proto::ConfigTransactionConfirmationStatus,
    ) {
        assert_eq!(
            self.installed_actions(),
            vec![Some(PolicyAction::Deny), Some(PolicyAction::Permit)],
            "the rollback reinstalls the prior import chain"
        );
        let resets = tokio::time::timeout(Duration::from_secs(5), self.acks.resets_after(1))
            .await
            .expect("the session that lost Route Refresh must be reset");
        assert_eq!(resets, vec![2], "one reset, after the prior chain");
        let status = self.controller.status().await.expect("status must succeed");
        let confirmation = status.confirmation.unwrap();
        assert_eq!(
            proto::ConfigTransactionConfirmationStatus::try_from(confirmation.status),
            Ok(terminal)
        );
        assert_names_reset_peer(&confirmation.human_text);
        let runtime = crate::reload::runtime_config_snapshot(&self.peer_tx)
            .await
            .expect("real peer manager must return its runtime config");
        assert_snapshot_matches_config(
            &crate::config::persisted_config_document(&runtime).unwrap(),
            &self.previous_toml,
        );
        self.controller
            .reject_if_pending("test mutation")
            .await
            .expect("a completed rollback must reopen the mutation fence");
    }
}

fn assert_names_reset_peer(text: &str) {
    assert!(
        text.contains("10.0.0.2") && text.contains("did not negotiate Route Refresh"),
        "the result must name the reset peer: {text:?}"
    );
}

/// An abort restores the prior import chain even though the peer lost Route
/// Refresh inside the confirm window, and resets that one session. Before,
/// the rollback ran as a forward edit, which refuses an import change for
/// such a peer, so the abort failed with the candidate still live.
#[tokio::test]
async fn confirmed_abort_restores_import_policy_on_a_peer_that_lost_route_refresh() {
    let edit = confirmed_import_edit(60, true, false).await;
    let response = edit
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("the abort restores the prior import chain");
    assert_names_reset_peer(&response.human_text);
    edit.assert_restored_and_reset(proto::ConfigTransactionConfirmationStatus::Aborted)
        .await;
    assert_config_transaction_lifecycle_metric(&edit.controller, "abort", "success", 1.0);
}

#[tokio::test]
async fn gnmi_commit_cancel_restores_import_policy_on_a_peer_that_lost_route_refresh() {
    let edit = confirmed_import_edit(60, true, false).await;
    edit.controller
        .clone()
        .apply_gnmi_set(gnmi_set_commit_cancel("deploy-1"))
        .await
        .expect("the gNMI cancel restores the prior import chain");
    edit.assert_restored_and_reset(proto::ConfigTransactionConfirmationStatus::Aborted)
        .await;
}

/// The timeout auto-revert has no caller to answer, so its status record
/// names the reset peer. Virtual time drives the confirm deadline.
#[tokio::test(start_paused = true)]
async fn confirm_timeout_auto_revert_restores_import_policy_on_a_peer_that_lost_route_refresh() {
    let edit = confirmed_import_edit(1, true, false).await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    tokio::time::timeout(Duration::from_secs(5), edit.acks.resets_after(1))
        .await
        .expect("the auto-revert must reset the session that lost Route Refresh");
    // The auto-revert owns the coordinator until it has recorded its
    // outcome, so this acquisition orders the reads below after it.
    drop(edit.controller.deps.lock.acquire().await.unwrap());
    edit.assert_restored_and_reset(proto::ConfigTransactionConfirmationStatus::AutoReverted)
        .await;
    assert_config_transaction_lifecycle_metric(&edit.controller, "auto_revert", "success", 1.0);
    assert_config_transaction_lifecycle_metric(&edit.controller, "auto_revert", "failure", 0.0);
}

/// With every peer able to refresh, the rollback refreshes and resets
/// nothing, and the abort reads exactly as before.
#[tokio::test]
async fn confirmed_abort_with_route_refresh_resets_nothing() {
    let edit = confirmed_import_edit(60, false, false).await;
    let response = edit
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("the abort restores the prior import chain");
    assert_eq!(
        response.human_text,
        "Aborted confirmed config transaction and restored the previous runtime config.\n"
    );
    assert_eq!(
        edit.installed_actions(),
        vec![Some(PolicyAction::Deny), Some(PolicyAction::Permit)]
    );
    assert_eq!(edit.acks.route_refreshes(), 2, "apply and rollback refresh");
    assert_eq!(edit.acks.resets_once_drained().await, Vec::<usize>::new());
    edit.controller
        .reject_if_pending("test mutation")
        .await
        .expect("a completed rollback must reopen the mutation fence");
}

/// Only the rollback restores: an ordinary import edit, confirmed or not,
/// for a peer without Route Refresh is still refused before anything is
/// applied, and no session is reset.
#[tokio::test]
async fn forward_import_edit_on_a_peer_without_route_refresh_is_still_refused() {
    let edit = confirmed_import_edit(60, true, false).await;
    edit.controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("the candidate is confirmed");
    // The forward edit moves only the import chain back, from the running
    // config, so nothing but that change is planned.
    let runtime = crate::reload::runtime_config_snapshot(&edit.peer_tx)
        .await
        .expect("real peer manager must return its runtime config");
    let running = crate::config::persisted_config_document(&runtime).unwrap();
    let forward = running.replace(r#"default_action = "deny""#, r#"default_action = "permit""#);
    assert_ne!(forward, running);
    for (confirm_id, confirm_timeout_seconds) in [("", 0), ("deploy-2", 60)] {
        let planned = plan_candidate(&edit.peer_tx, forward.clone(), String::new(), true)
            .await
            .expect("real plan must succeed");
        assert_eq!(
            planned.status,
            RuntimeConfigTransactionStatus::Committable,
            "{}",
            planned.human_text
        );
        let error = edit
            .controller
            .clone()
            .apply(proto::ApplyConfigTransactionRequest {
                expected_runtime_snapshot_token: planned.runtime_snapshot_token,
                ..confirmed_dynamic_request(forward.clone(), confirm_id, confirm_timeout_seconds)
            })
            .await
            .expect_err("a forward import edit for a peer without Route Refresh is refused");
        assert!(
            error
                .to_string()
                .contains("did not negotiate Route Refresh")
                && error.fence_reason().is_none(),
            "{confirm_id:?}: {error:?}"
        );
        assert_eq!(
            edit.installed_actions(),
            vec![Some(PolicyAction::Deny)],
            "{confirm_id:?}: nothing is installed"
        );
        assert!(
            edit.acks.resets_once_drained().await.is_empty(),
            "{confirm_id:?}"
        );
        edit.controller
            .reject_if_pending("test mutation")
            .await
            .expect("a refused edit leaves nothing pending");
    }
}

/// An operator's history rollback is a forward edit, not a restore: moving
/// the import chain of a peer without Route Refresh back to a retained
/// config is refused before anything is applied, and no session is reset.
#[tokio::test]
async fn history_rollback_import_edit_on_a_peer_without_route_refresh_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let edit = confirmed_import_edit(60, true, false).await;
    edit.controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("the candidate is confirmed");
    let runtime = crate::reload::runtime_config_snapshot(&edit.peer_tx)
        .await
        .expect("real peer manager must return its runtime config");
    let running = crate::config::persisted_config_document(&runtime).unwrap();

    // History: the prior `permit` config at index 1, the running one at 0.
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    record_v2_history(dir.path(), &edit.previous_toml);
    record_v2_history(dir.path(), &running);
    let config_path = dir.path().join("runtime.toml");
    std::fs::write(&config_path, &running).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (config_tx, config_rx) = mpsc::channel(8);
    tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            config_history_dir: Some(dir.path().to_path_buf()),
            ..deps_value(None, edit.peer_tx.clone(), Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(edit.controller.peer_mgr_internal_tx.clone().unwrap());

    let error = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .expect_err("a history rollback of an import edit for a peer without Route Refresh");
    assert!(
        error
            .to_string()
            .contains("did not negotiate Route Refresh")
            && error.fence_reason().is_none(),
        "{error:?}"
    );
    assert_eq!(
        edit.installed_actions(),
        vec![Some(PolicyAction::Deny)],
        "the rollback installs nothing"
    );
    assert!(
        edit.acks.resets_once_drained().await.is_empty(),
        "no session reset"
    );
    let runtime = crate::reload::runtime_config_snapshot(&edit.peer_tx)
        .await
        .expect("real peer manager must return its runtime config");
    assert_eq!(
        crate::config::persisted_config_document(&runtime).unwrap(),
        running,
        "the running config is unchanged"
    );
    controller
        .reject_if_pending("test mutation")
        .await
        .expect("a refused rollback leaves nothing pending");
}

/// A rollback restore that fails partway is never unwound back to the
/// candidate: the abort fences for supervised recovery (the restart
/// boot-reverts from the retained journal) instead of reporting an abort
/// failure with the candidate reinstalled.
#[tokio::test]
async fn confirmed_abort_whose_restore_fails_partway_fences() {
    let edit = confirmed_import_edit(60, false, true).await;
    let error = edit
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect_err("an ambiguous restore is not a completed abort");
    assert_eq!(
        error.fence_reason(),
        Some(RuntimeConfigFenceReason::KnownDivergence),
        "{error:?}"
    );
    let status = edit.controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        proto::ConfigTransactionConfirmationStatus::try_from(confirmation.status),
        Ok(proto::ConfigTransactionConfirmationStatus::AbortFailed)
    );
    assert_eq!(
        status.human_text,
        "Abort rollback failed; recovery is required. Config mutations are fenced. Retrying abort or confirming will not help. Check the journal locator and the recovery result after restart.\n"
    );
    assert_eq!(confirmation.human_text, status.human_text.trim_end());
    edit.controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("the transaction stays pending with its journal");
}

#[tokio::test]
async fn apply_commits_catalog_snapshot_after_persist_ack() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.prep-only]
hold_time = 120

[policy.neighbor_sets.ixp]
addresses = ["10.0.0.2"]

[policy.definitions.prep-only]
default_action = "permit"
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec![
                "[policy] definitions".to_string(),
                "[policy] neighbor_sets".to_string(),
                "[peer_groups] catalog".to_string(),
            ],
        ),
    );
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec![
                "[policy] definitions".to_string(),
                "[policy] neighbor_sets".to_string(),
                "[peer_groups] catalog".to_string(),
            ],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("[policy.definitions.prep-only]"));
            assert!(candidate_toml.contains("[peer_groups.prep-only]"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(
        response.committed_sections,
        vec![
            "[policy] definitions",
            "[policy] neighbor_sets",
            "[peer_groups] catalog",
        ]
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    assert!(response.human_text.contains("catalog-only"));
}

fn live_impact_plan() -> RuntimeConfigTransactionPlan {
    plan(
        RuntimeConfigTransactionStatus::Committable,
        vec![
            "[policy] definitions".to_string(),
            "[policy] live impact".to_string(),
        ],
    )
}

fn resolved_policy_targets(previous_toml: &str, candidate_toml: &str) -> Vec<ResolvedPeerPolicy> {
    let previous = Config::load_toml_with_diagnostics(previous_toml, "previous config")
        .expect("previous config must parse");
    let candidate = Config::load_toml_with_diagnostics(candidate_toml, "candidate config")
        .expect("candidate config must parse");
    resolve_live_policy_targets(&previous, &candidate)
        .expect("live policy targets must resolve")
        .static_targets
}

fn import_default_action(target: &ResolvedPeerPolicy) -> PolicyAction {
    target
        .import_policy
        .as_ref()
        .and_then(|chain| chain.policies.first())
        .map(|policy| policy.default_action)
        .expect("test target must carry one import policy")
}

fn missing_interface_policy_config(action: &str, hold_time: u32) -> Config {
    assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
    let source = format!(
        r#"{}
[peer_groups.edge]
hold_time = {hold_time}

[[neighbors]]
address = "fe80::5"
interface = "rbgp-missing"
remote_asn = 65005
peer_group = "edge"
import_policy_chain = ["f"]
"#,
        live_policy_toml(action)
    );
    Config::load_toml_with_diagnostics(&source, "missing-interface policy config").unwrap()
}

#[test]
fn live_policy_targets_retain_missing_interface_member() {
    let previous = missing_interface_policy_config("permit", 90);
    let candidate = missing_interface_policy_config("deny", 90);
    let diff = crate::config::diff_config(&previous, &candidate);
    assert_eq!(diff.effective_neighbor_impact.len(), 2);
    assert!(diff.effective_neighbor_impact.iter().all(|impact| {
        impact.kind == EffectiveNeighborImpactKind::PolicyChain && !impact.is_dynamic_range
    }));
    let class = crate::config::classify_config_transaction_v1(&diff);
    assert!(class.is_committable(), "{class:?}");
    assert!(
        class
            .supported_sections
            .contains(&"[policy] live impact".to_string())
    );
    let targets = resolve_live_policy_targets(&previous, &candidate).unwrap();
    assert_eq!(targets.static_targets.len(), 2);
    for target in &targets.static_targets {
        assert_eq!(import_default_action(target), PolicyAction::Deny);
    }
    let scoped = targets
        .static_targets
        .iter()
        .find(|target| target.address == "fe80::5".parse::<std::net::IpAddr>().unwrap())
        .expect("the accepted scoped member must receive the changed policy");
    assert_eq!(scoped.interface.as_deref(), Some("rbgp-missing"));
}

#[test]
fn session_reshape_targets_require_missing_interface_resolution() {
    let previous = missing_interface_policy_config("permit", 90);
    let candidate = missing_interface_policy_config("permit", 180);
    let diff = crate::config::diff_config(&previous, &candidate);
    assert_eq!(diff.effective_neighbor_impact.len(), 1);
    assert_eq!(diff.effective_neighbor_impact[0].address, "fe80::5");
    assert_eq!(
        diff.effective_neighbor_impact[0].kind,
        EffectiveNeighborImpactKind::SessionReshape
    );
    let forward = TransactionConfigScope::Full;
    for error in [
        resolve_peer_session_reshape_targets(&previous, &candidate, forward).err(),
        resolve_static_neighbors(&candidate, &candidate.neighbors, forward).err(),
    ] {
        let error = error.expect("a replacement must resolve a fresh interface before mutation");
        let ConfigTransactionApplyError::InvalidArgument(reason) = error else {
            panic!("unexpected reshape error: {error:?}");
        };
        assert!(reason.contains("rbgp-missing"), "{reason}");
    }
    // An undo accepts what a start with that config accepts.
    let undo = TransactionConfigScope::FullRestore;
    assert!(resolve_peer_session_reshape_targets(&previous, &candidate, undo).is_ok());
    assert!(resolve_static_neighbors(&candidate, &candidate.neighbors, undo).is_ok());
}

/// `fe80::5` on a missing interface (group `core`) and on `lo` (group
/// `edge`, chain `f`): two neighbors that share one link-local address,
/// listed so that a match by address alone finds the wrong one.
fn same_address_policy_config(action: &str, hold_time: u32) -> Config {
    assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
    let source = format!(
        r#"{}
[peer_groups.edge]
hold_time = {hold_time}

[peer_groups.core]

[[neighbors]]
address = "fe80::5"
interface = "rbgp-missing"
remote_asn = 65005
peer_group = "core"

[[neighbors]]
address = "fe80::5"
interface = "lo"
remote_asn = 65005
peer_group = "edge"
import_policy_chain = ["f"]
"#,
        live_policy_toml(action)
    );
    Config::load_toml_with_diagnostics(&source, "same-address policy config").unwrap()
}

#[test]
fn transaction_targets_select_one_of_same_address_neighbors() {
    let previous = same_address_policy_config("permit", 90);

    let targets = resolve_live_policy_targets(&previous, &same_address_policy_config("deny", 90))
        .unwrap()
        .static_targets;
    let scoped = targets
        .iter()
        .filter(|target| target.address == "fe80::5".parse::<std::net::IpAddr>().unwrap())
        .map(|target| (target.interface.as_deref(), import_default_action(target)))
        .collect::<Vec<_>>();
    assert_eq!(scoped, [(Some("lo"), PolicyAction::Deny)]);

    let reshape = resolve_peer_session_reshape_targets(
        &previous,
        &same_address_policy_config("permit", 180),
        TransactionConfigScope::Full,
    )
    .unwrap();
    let reshaped = reshape
        .static_targets
        .iter()
        .map(|target| (target.address.to_string(), target.interface.as_deref()))
        .collect::<Vec<_>>();
    assert_eq!(reshaped, [("fe80::5".to_string(), Some("lo"))]);
}

/// A group edit resets its members, while another neighbor in the same file only
/// writes out the value it inherits. What the plan offers must be applicable.
#[test]
fn a_group_edit_commits_next_to_a_neighbor_that_only_writes_out_its_settings() {
    let load = |edge: u32, port: u32, own: &str| {
        let toml = base_toml(&format!(
            r#"
[peer_groups.edge]
hold_time = {edge}
[peer_groups.core]
hold_time = 90
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "edge"
[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "core"
{own}
[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv6_unicast"]
hold_time = {port}
"#
        ));
        Config::load_toml_with_diagnostics(&toml, "group edit").unwrap()
    };
    let previous = load(90, 90, "");
    for (edge, port, reset) in [(60, 90, vec!["10.0.0.3"]), (90, 60, vec![])] {
        let candidate = load(edge, port, "hold_time = 90");
        let diff = crate::config::diff_config(&previous, &candidate);
        let class = crate::config::classify_config_transaction_v1(&diff);
        assert!(class.is_committable(), "{class:?}");
        let family = apply_family(&class.supported_sections);
        assert!(matches!(family, Some(ApplyFamily::PeerSessionReshape)));
        let scope = TransactionConfigScope::Full;
        let targets = resolve_peer_session_reshape_targets(&previous, &candidate, scope).unwrap();
        let targets = targets.static_targets.iter().map(|t| t.address.to_string());
        assert_eq!(targets.collect::<Vec<_>>(), reset);
    }
}

fn resolved_dynamic_policy_target(toml: &str, address: &str) -> ResolvedPeerPolicy {
    let config =
        Config::load_toml_with_diagnostics(toml, "dynamic policy config").expect("valid TOML");
    let range = config
        .dynamic_neighbors
        .first()
        .expect("test config must define a dynamic range");
    let group = config
        .peer_groups
        .get(&range.peer_group)
        .expect("test config must define the range peer group");
    let address = address.parse().expect("valid test address");
    let resolved = config
        .resolve_dynamic_neighbor(
            address,
            range.remote_asn,
            "dynamic:ix",
            group,
            &range.peer_group,
            false,
        )
        .expect("dynamic policy must resolve");
    ResolvedPeerPolicy {
        address,
        interface: None,
        vrf: None,
        import_policy: resolved.import_policy,
        export_policy: resolved.export_policy,
    }
}

#[tokio::test]
async fn apply_commits_live_policy_impact_after_persist_ack() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let captured_priors = Arc::new(Mutex::new(VecDeque::from([resolved_policy_targets(
        &candidate_toml,
        &previous_toml,
    )])));
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    let apply_results = Arc::new(Mutex::new(VecDeque::from([Ok(())])));
    let apply_calls = Arc::new(Mutex::new(Vec::new()));
    let dynamic_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        apply_results,
        captured_priors,
        apply_calls.clone(),
        dynamic_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(
        response.committed_sections,
        vec!["[policy] definitions", "[policy] live impact"]
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    assert!(response.human_text.contains("live policy-impact"));
    assert_eq!(response.runtime_snapshot_token, "kv1:new:2");
    let chained = plan_candidate(
        &peer_tx,
        candidate_toml.clone(),
        response.runtime_snapshot_token.clone(),
        true,
    )
    .await
    .expect("returned post-commit token must chain into a second plan");
    assert_eq!(
        chained.runtime_snapshot_token,
        response.runtime_snapshot_token
    );
    let calls = apply_calls.lock().await;
    assert_eq!(calls.len(), 1, "exactly one apply call");
    assert_eq!(calls[0].len(), 1, "one impacted static neighbor");
    assert_eq!(calls[0][0].address.to_string(), "10.0.0.2");
    assert_eq!(import_default_action(&calls[0][0]), PolicyAction::Deny);
    assert_eq!(
        dynamic_calls.lock().await.as_slice(),
        &[Vec::<DynamicRangeTarget>::new()],
        "static live-policy impact must not send dynamic selectors"
    );
}

/// Live policy-impact executor whose post-commit re-plan reply is dropped:
/// the candidate is durably committed and live before the re-plan runs.
fn replan_dropped_live_policy_fakes(
    previous_toml: &str,
    candidate_toml: &str,
) -> (
    mpsc::Sender<PeerManagerCommand>,
    mpsc::Sender<InternalCommand>,
    Arc<Mutex<String>>,
) {
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.to_string()));
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot_toml.clone(),
        live_impact_plan(),
        TypedTransactionFakeControl {
            faults: TransactionFaultSchedule::drop_reply_at(2),
            ..TypedTransactionFakeControl::default()
        },
    );
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        Arc::new(Mutex::new(VecDeque::from([Ok(())]))),
        Arc::new(Mutex::new(VecDeque::from([resolved_policy_targets(
            candidate_toml,
            previous_toml,
        )]))),
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    ));
    (peer_tx, internal_tx, snapshot_toml)
}

fn spawn_accepting_persister(mut config_rx: mpsc::Receiver<ConfigEvent>) {
    tokio::spawn(async move {
        while let Some(event) = config_rx.recv().await {
            if let ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. } = event {
                ack.accept().await;
            }
        }
    });
}

#[tokio::test]
async fn unconfirmed_live_policy_replan_loss_after_commit_is_not_a_clean_failure() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let (peer_tx, internal_tx, snapshot_toml) =
        replan_dropped_live_policy_fakes(&previous_toml, &candidate_toml);
    let (config_tx, config_rx) = mpsc::channel(8);
    spawn_accepting_persister(config_rx);

    let error = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .expect_err("a lost post-commit re-plan cannot report success");

    // The candidate committed before the re-plan ran; the outcome must be a
    // recovery fence, never an error that reads as "nothing changed".
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    assert!(
        matches!(
            &error,
            ConfigTransactionApplyError::RecoveryRequired {
                reason: RuntimeConfigFenceReason::KnownDivergence,
                message,
            } if message.contains("was committed")
        ),
        "post-commit re-plan loss must fence as known divergence, got: {error:?}"
    );
}

#[tokio::test]
async fn confirmed_live_policy_replan_loss_after_commit_retains_revert_authority() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join("config");
    let state_dir = root.path().join("state");
    for dir in [&config_dir, &state_dir] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let config_path = config_dir.join("rustbgpd.toml");
    std::fs::write(&config_path, &previous_toml).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, internal_tx, snapshot_toml) =
        replan_dropped_live_policy_fakes(&previous_toml, &candidate_toml);
    let (config_tx, config_rx) = mpsc::channel(8);
    spawn_accepting_persister(config_rx);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME)),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx)
    .with_confirm_v3_launch(launch);

    let error = controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml.clone(),
            "live-policy-replan-lost",
            60,
        ))
        .await
        .expect_err("a lost post-commit re-plan cannot report success");

    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    assert!(
        locator.exists(),
        "the revert authority must survive while the unconfirmed candidate is live"
    );
    assert!(
        matches!(
            error,
            ConfigTransactionApplyError::RecoveryRequired {
                reason: RuntimeConfigFenceReason::KnownDivergence,
                ..
            }
        ),
        "post-commit re-plan loss must fence as known divergence, got: {error:?}"
    );
    let state = controller.state.lock().await;
    assert_eq!(
        state.ambiguous_failure_confirm_id.as_deref(),
        Some("live-policy-replan-lost")
    );
    assert!(state.pending.is_none());
}

/// A confirmed live-policy apply whose policy-impact command fails with
/// `apply_error`, against a real controller and confirm journal. Returns the
/// controller, its result, the snapshot, and whether the revert locator is
/// still on disk.
async fn confirmed_live_policy_apply_failing_with(
    apply_error: PolicySnapshotApplyError,
) -> (
    ConfigTransactionController,
    ConfigTransactionApplyError,
    String,
    bool,
) {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join("config");
    let state_dir = root.path().join("state");
    for dir in [&config_dir, &state_dir] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let config_path = config_dir.join("rustbgpd.toml");
    std::fs::write(&config_path, &previous_toml).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        Arc::new(Mutex::new(VecDeque::from([Err(apply_error)]))),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    spawn_accepting_persister(config_rx);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME)),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx)
    .with_confirm_v3_launch(launch);
    let error = controller
        .clone()
        .apply(confirmed_dynamic_request(
            candidate_toml,
            "live-policy-apply-failed",
            60,
        ))
        .await
        .expect_err("a failed policy-impact apply cannot report success");
    let snapshot = snapshot_toml.lock().await.clone();
    (controller, error, snapshot, locator.exists())
}

/// The policy-impact command's own restore failed: a session may still run
/// the candidate chain, so the apply fences as known divergence, keeps its
/// revert authority, and refuses the next mutation instead of rolling back
/// to a clean failure.
#[tokio::test]
async fn live_policy_impact_apply_with_an_ambiguous_restore_fences() {
    let (controller, error, snapshot, locator) = confirmed_live_policy_apply_failing_with(
        PolicySnapshotApplyError::CompensationAmbiguous("peer restore rejected".to_string()),
    )
    .await;
    // Mutation-red: flattening the reply to an internal error rolls back and
    // settles clean.
    assert!(
        matches!(
            &error,
            ConfigTransactionApplyError::RecoveryRequired {
                reason: RuntimeConfigFenceReason::KnownDivergence,
                message,
            } if message.contains("peer restore rejected")
        ),
        "{error:?}"
    );
    assert!(locator, "the revert authority survives the unknown effect");
    assert_snapshot_matches_config(&snapshot, &live_policy_toml("deny"));
    assert_eq!(
        controller
            .state
            .lock()
            .await
            .ambiguous_failure_confirm_id
            .as_deref(),
        Some("live-policy-apply-failed")
    );
    let refused = controller
        .reject_if_pending("next mutation")
        .await
        .expect_err("the next mutation is refused");
    assert!(refused.to_string().contains("is blocked"), "{refused}");
}

/// Every peer the command changed was restored: the apply rolls the staged
/// snapshot back and settles as a clean failure, admitting the next mutation.
/// The changed peers saw their routes re-evaluated twice, so the failure
/// carries the fully-compensated marker.
#[tokio::test]
async fn live_policy_impact_apply_with_a_compensated_restore_is_clean() {
    let (controller, error, snapshot, locator) = confirmed_live_policy_apply_failing_with(
        PolicySnapshotApplyError::FullyCompensated("peer apply rejected".to_string()),
    )
    .await;
    assert!(
        matches!(compensated(&error), ConfigTransactionApplyError::Internal(message) if message.contains("peer apply rejected")),
        "{error:?}"
    );
    assert!(!locator, "a clean failure releases the revert authority");
    assert_snapshot_matches_config(&snapshot, &live_policy_toml("permit"));
    assert!(
        controller
            .state
            .lock()
            .await
            .ambiguous_failure_confirm_id
            .is_none()
    );
    controller.reject_if_pending("next mutation").await.unwrap();
}

#[tokio::test]
async fn apply_commits_dynamic_range_live_policy_impact_after_persist_ack() {
    let previous_toml = dynamic_live_policy_toml("permit");
    let candidate_toml = dynamic_live_policy_toml("deny");
    let captured_priors = Arc::new(Mutex::new(VecDeque::from([vec![
        resolved_dynamic_policy_target(&previous_toml, "10.30.0.7"),
    ]])));
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    let apply_results = Arc::new(Mutex::new(VecDeque::from([Ok(())])));
    let apply_calls = Arc::new(Mutex::new(Vec::new()));
    let dynamic_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        apply_results,
        captured_priors,
        apply_calls.clone(),
        dynamic_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(
        response.committed_sections,
        vec!["[policy] definitions", "[policy] live impact"]
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    assert!(response.human_text.contains("1 live session"));
    let calls = apply_calls.lock().await;
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].is_empty(),
        "dynamic-only live-policy impact must not send static targets"
    );
    let dynamic_calls = dynamic_calls.lock().await;
    assert_eq!(dynamic_calls.len(), 1);
    assert_eq!(dynamic_calls[0].len(), 1);
    assert_eq!(dynamic_calls[0][0].addr.to_string(), "10.30.0.0");
    assert_eq!(dynamic_calls[0][0].prefix_len, 16);
    assert_eq!(dynamic_calls[0][0].peer_group, "ix");
}

#[tokio::test]
async fn apply_commits_peer_session_reshape_after_persist_ack() {
    let previous_toml = peer_group_reshape_toml(90);
    let candidate_toml = peer_group_reshape_toml(45);
    let initial_peers = resolved_static_peer_configs(&previous_toml);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(initial_peers));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("hold_time = 45"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(
        response.committed_sections,
        vec![
            "[peer_groups] catalog",
            "effective neighbor session reshape",
        ]
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    assert!(response.human_text.contains("1 neighbor(s) reconfigured"));
    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].hold_time, Some(45));
}

#[tokio::test]
async fn apply_commits_static_peer_group_reassignment_after_persist_ack() {
    let previous_toml = peer_group_reassignment_toml("edge");
    let candidate_toml = peer_group_reassignment_toml("core");
    let initial_peers = resolved_static_peer_configs(&previous_toml);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec![
                "[[neighbors]] modify".to_string(),
                "effective neighbor session reshape".to_string(),
            ],
        ),
    );
    let peers = Arc::new(Mutex::new(initial_peers));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec![
                "[[neighbors]] modify".to_string(),
                "effective neighbor session reshape".to_string(),
            ],
        ),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("peer_group = \"core\""));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(
        response.committed_sections,
        vec!["[[neighbors]] modify", "effective neighbor session reshape"]
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer_group.as_deref(), Some("core"));
    assert_eq!(peers[0].hold_time, Some(45));
}

#[tokio::test]
async fn apply_commits_dynamic_range_peer_group_reshape_after_persist_ack() {
    let previous_toml = dynamic_peer_group_reshape_toml(90);
    let candidate_toml = dynamic_peer_group_reshape_toml(45);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(Vec::new()));
    let bounce_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_bounces(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        bounce_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("hold_time = 45"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    // No static members: the reshape fan-out reconfigures nothing.
    assert!(peers.lock().await.is_empty());
    let bounce_calls = bounce_calls.lock().await;
    assert_eq!(bounce_calls.len(), 1, "{bounce_calls:?}");
    assert_eq!(bounce_calls[0].len(), 1);
    assert_eq!(bounce_calls[0][0].addr.to_string(), "10.30.0.0");
    assert_eq!(bounce_calls[0][0].prefix_len, 16);
    assert_eq!(bounce_calls[0][0].peer_group, "ix");
    assert!(
        response
            .human_text
            .contains("1 live dynamic session(s) signaled to reset"),
        "{}",
        response.human_text
    );
}

#[tokio::test]
async fn dynamic_discard_transaction_marks_the_range_for_purge_reset() {
    let previous_toml = dynamic_discard_reshape_toml(false);
    let candidate_toml = dynamic_discard_reshape_toml(true);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(Vec::new()));
    let bounce_calls = Arc::new(Mutex::new(Vec::new()));
    let purge_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_bounces_and_purges(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers,
        bounce_calls.clone(),
        purge_calls.clone(),
        Arc::new(Mutex::new(Vec::new())),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("discard_path_attributes = [4]"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    let bounce_calls = bounce_calls.lock().await;
    let purge_calls = purge_calls.lock().await;
    assert_eq!(bounce_calls.len(), 1, "{bounce_calls:?}");
    assert_eq!(purge_calls.len(), 1, "{purge_calls:?}");
    assert_eq!(purge_calls[0], bounce_calls[0]);
    assert_eq!(purge_calls[0][0].peer_group, "ix");
}

/// LAN-911: a peer-group field reshape whose only members are
/// `[[dynamic_neighbors]]` ranges resolves zero static targets, so the
/// MD5/GTSM fence in `apply_peer_reshape_snapshot` never runs. Changing
/// the group's `md5_password` must still be refused restart-required
/// rather than bouncing the live sessions into a listener still pinned to
/// the old key.
#[tokio::test]
async fn dynamic_range_peer_group_auth_reshape_is_refused_restart_required() {
    let previous_toml = dynamic_peer_group_md5_reshape_toml("old-secret");
    let candidate_toml = dynamic_peer_group_md5_reshape_toml("new-secret");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(Vec::new()));
    let bounce_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_bounces(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        bounce_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(
            err,
            ConfigTransactionApplyError::FailedPrecondition(ref message)
                if message.contains("md5_password or ttl_security")
        ),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    assert!(peers.lock().await.is_empty());
    assert!(
        bounce_calls.lock().await.is_empty(),
        "a refused reshape must not signal dynamic session resets"
    );
}

#[tokio::test]
async fn apply_required_family_reshape_bounces_dynamic_range_after_persist_ack() {
    // Load-bearing: reverting the config field makes the candidate
    // invalid; removing dynamic SessionReshape targeting or the
    // post-persist range bounce produces zero exact bounce calls.
    let previous_toml = dynamic_required_families_toml(false);
    let candidate_toml = dynamic_required_families_toml(true);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(Vec::new()));
    let bounce_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_bounces(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers,
        bounce_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("required_families = [\"ipv6_unicast\"]"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    let bounce_calls = bounce_calls.lock().await;
    assert_eq!(bounce_calls.len(), 1, "{bounce_calls:?}");
    assert_eq!(bounce_calls[0].len(), 1);
    assert_eq!(bounce_calls[0][0].addr.to_string(), "10.30.0.0");
    assert_eq!(bounce_calls[0][0].prefix_len, 16);
}

#[tokio::test]
async fn apply_commits_mixed_static_and_dynamic_peer_group_reshape_after_persist_ack() {
    let previous_toml = mixed_peer_group_reshape_toml(90);
    let candidate_toml = mixed_peer_group_reshape_toml(45);
    let initial_peers = resolved_static_peer_configs(&previous_toml);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(initial_peers));
    let bounce_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_bounces(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        bounce_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("hold_time = 45"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    {
        let peers = peers.lock().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].hold_time, Some(45));
    }
    let bounce_calls = bounce_calls.lock().await;
    assert_eq!(bounce_calls.len(), 1, "{bounce_calls:?}");
    assert_eq!(bounce_calls[0].len(), 1);
    assert_eq!(bounce_calls[0][0].peer_group, "edge");
    assert!(response.human_text.contains("1 neighbor(s) reconfigured"));
    assert!(
        response
            .human_text
            .contains("1 live dynamic session(s) signaled to reset"),
        "{}",
        response.human_text
    );
}

/// The plan counts the reset of an interface-only neighbor, so the result
/// counts the neighbor too, with either executor that can commit the edit.
#[tokio::test]
async fn apply_reports_a_reconfigured_interface_only_neighbor() {
    let swp = |name: &str, extra: &str| {
        format!(
            "[[neighbors]]\ninterface = \"{name}\"\nremote_asn = \"external\"\n\
             families = [\"ipv6_unicast\"]\n{extra}\n"
        )
    };
    let deny = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
    let chain = "import_policy_chain = [\"deny-all\"]";
    let previous_toml = base_toml(&format!("{deny}{}{}", swp("swp1", ""), swp("swp2", "")));
    let edit = |swp2: &str| {
        let swp1 = swp("swp1", "hold_time = 60");
        base_toml(&format!("{deny}{swp1}{}", swp("swp2", swp2)))
    };
    let reshape = [
        TRANSACTION_INTERFACE_ONLY_SECTION,
        TRANSACTION_SESSION_RESHAPE_SECTION,
    ];
    let live = [
        TRANSACTION_INTERFACE_ONLY_SECTION,
        TRANSACTION_POLICY_LIVE_IMPACT_SECTION,
        TRANSACTION_SESSION_RESHAPE_SECTION,
    ];
    for (candidate_toml, sections) in [(edit(""), &reshape[..]), (edit(chain), &live[..])] {
        let load = |toml: &str| Config::load_toml_with_diagnostics(toml, "test").unwrap();
        let diff = crate::config::diff_config(&load(&previous_toml), &load(&candidate_toml));
        let class = crate::config::classify_config_transaction_v1(&diff);
        assert_eq!(class.supported_sections, sections);
        assert!(class.is_committable(), "{class:?}");

        let plan = plan(
            RuntimeConfigTransactionStatus::Committable,
            class.supported_sections,
        );
        let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
        let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), plan.clone());
        let (peer_tx, peer_rx) = mpsc::channel(8);
        if sections.len() == 2 {
            tokio::spawn(fake_snapshot_peer_manager_recording_bounces(
                peer_rx,
                plan,
                snapshot_toml,
                Arc::default(),
                Arc::default(),
            ));
        } else {
            tokio::spawn(fake_live_policy_peer_manager(
                peer_rx,
                plan,
                snapshot_toml,
                Arc::new(Mutex::new(VecDeque::from([Ok(())]))),
                Arc::default(),
                Arc::default(),
                Arc::default(),
            ));
        }
        let (config_tx, config_rx) = mpsc::channel(8);
        spawn_accepting_persister(config_rx);
        let response = apply_config_transaction_with_internal(
            deps(None, peer_tx, Some(config_tx), Vec::new()),
            proto::ApplyConfigTransactionRequest {
                candidate_toml,
                expected_runtime_snapshot_token: "kv1:old:1".to_string(),
                ..Default::default()
            },
            internal_tx,
        )
        .await
        .unwrap();
        let text = response.human_text;
        assert!(text.contains("\n1 neighbor(s) reconfigured.\n"), "{text}");
    }
}

#[tokio::test]
async fn dynamic_range_peer_group_reshape_persistence_failure_skips_bounce() {
    // The dynamic reset is post-persist by contract: a failed transaction
    // must never flap a live dynamic session.
    let previous_toml = dynamic_peer_group_reshape_toml(90);
    let candidate_toml = dynamic_peer_group_reshape_toml(45);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(Vec::new()));
    let bounce_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_bounces(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        bounce_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref m) if m == "persist failed"),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    assert!(
        bounce_calls.lock().await.is_empty(),
        "a failed transaction must not signal dynamic session resets"
    );
}

#[tokio::test]
async fn peer_session_reshape_persistence_failure_rolls_back_live_and_snapshot() {
    let previous_toml = peer_group_reshape_toml(90);
    let candidate_toml = peer_group_reshape_toml(45);
    let initial_peers = resolved_static_peer_configs(&previous_toml);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(initial_peers));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(compensated(&err), ConfigTransactionApplyError::FailedPrecondition(m) if m == "persist failed"),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].hold_time, Some(90));
}

fn reshape_request(candidate_toml: String) -> proto::ApplyConfigTransactionRequest {
    proto::ApplyConfigTransactionRequest {
        candidate_toml,
        expected_runtime_snapshot_token: "kv1:old:1".to_string(),
        client_request_id: String::new(),
        comment: String::new(),
        confirm_id: String::new(),
        confirm_timeout_seconds: 0,
    }
}

/// Everything a reshape failure-class regression asserts on: the error, the
/// reshape fan-outs the peer manager saw in order, how many typed snapshot
/// stages it was asked for, the final peers and snapshot, and what the bridge
/// observed the executor do with its stage.
struct ReshapeFailureRun {
    err: ConfigTransactionApplyError,
    reshape_calls: Vec<Vec<PeerManagerNeighborConfig>>,
    stage_calls: usize,
    peers: Vec<PeerManagerNeighborConfig>,
    snapshot_toml: String,
    observed: Option<StagedBridgeObservation>,
}

/// Drive a peer-group `hold_time` reshape (90 → 45) against a bridge that
/// answers the stage with `stage` and, if committed, the commit with `commit`.
async fn run_reshape_failure(
    stage: Result<(), ConfigPersistError>,
    commit: Option<ConfigPersistCommitOutcome>,
) -> ReshapeFailureRun {
    let previous_toml = peer_group_reshape_toml(90);
    let candidate_toml = peer_group_reshape_toml(45);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let control = TypedTransactionFakeControl::default();
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot_toml.clone(),
        peer_session_reshape_plan(),
        control.clone(),
    );
    let peers = Arc::new(Mutex::new(resolved_static_peer_configs(&previous_toml)));
    let reshape_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_reshapes(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        reshape_calls.clone(),
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        stage,
        commit,
        observed.clone(),
    ));

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        reshape_request(candidate_toml),
        internal_tx,
    )
    .await
    .unwrap_err();
    bridge.await.unwrap();
    ReshapeFailureRun {
        err,
        reshape_calls: reshape_calls.lock().await.clone(),
        stage_calls: control.stage_calls.load(Ordering::Relaxed),
        peers: peers.lock().await.clone(),
        snapshot_toml: snapshot_toml.lock().await.clone(),
        observed: *observed.lock().await,
    }
}

/// The point of staging first: a stage the persister refuses (an unwritable
/// or read-only directory, a full filesystem) is reported while the peer
/// manager has never been asked to reshape a session or stage the candidate
/// snapshot. Under apply-then-persist the recorder held two fan-outs — the
/// apply and its compensating restore — and one typed snapshot stage.
#[tokio::test]
async fn peer_session_reshape_stage_rejection_precedes_every_runtime_mutation() {
    let run = run_reshape_failure(
        Err(ConfigPersistError::Write(
            "stage refused: permission denied".to_string(),
        )),
        None,
    )
    .await;
    assert!(
        matches!(run.err, ConfigTransactionApplyError::FailedPrecondition(ref m)
            if m == "stage refused: permission denied"),
        "{:?}",
        run.err
    );
    assert!(
        run.reshape_calls.is_empty(),
        "a refused stage must never reach the peer manager"
    );
    assert_eq!(
        run.stage_calls, 0,
        "a refused stage must precede the typed snapshot stage"
    );
    assert_eq!(run.peers[0].hold_time, Some(90));
    assert_snapshot_matches_config(&run.snapshot_toml, &peer_group_reshape_toml(90));
    assert_eq!(run.observed, Some(StagedBridgeObservation::Discarded));
}

/// A candidate the bridge cannot derive from the accepted snapshot (its
/// external roster or identity does not match) is the same clean refusal as
/// an unwritable directory: reported before any runtime mutation.
#[tokio::test]
async fn peer_session_reshape_stage_identity_rejection_precedes_every_runtime_mutation() {
    let run = run_reshape_failure(
        Err(ConfigPersistError::Rejected(CatalogMutationError::invalid(
            "invalid committed config transaction: external policy roster changed",
        ))),
        None,
    )
    .await;
    assert!(
        matches!(run.err, ConfigTransactionApplyError::FailedPrecondition(ref m)
            if m.contains("external policy roster changed")),
        "{:?}",
        run.err
    );
    assert!(run.reshape_calls.is_empty());
    assert_eq!(run.stage_calls, 0);
    assert_eq!(run.peers[0].hold_time, Some(90));
    assert_eq!(run.observed, Some(StagedBridgeObservation::Discarded));
}

/// A staging acknowledgement the bridge never sends: publication needs a
/// commit the bridge can no longer relay, so nothing was published and,
/// because staging precedes runtime, nothing was mutated. Clean and
/// unfenced — unlike the same loss after commit.
#[tokio::test]
async fn peer_session_reshape_lost_stage_acknowledgement_is_clean_and_unapplied() {
    let previous_toml = peer_group_reshape_toml(90);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let control = TypedTransactionFakeControl::default();
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot_toml.clone(),
        peer_session_reshape_plan(),
        control.clone(),
    );
    let peers = Arc::new(Mutex::new(resolved_static_peer_configs(&previous_toml)));
    let reshape_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_reshapes(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        reshape_calls.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(async move {
        let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        else {
            panic!("the transaction must stage its candidate")
        };
        let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
            panic!("config transactions must stage before applying")
        };
        drop(staged);
        assert!(
            commit.await.is_err(),
            "a lost staging acknowledgement must discard the stage"
        );
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        reshape_request(peer_group_reshape_toml(45)),
        internal_tx,
    )
    .await
    .unwrap_err();
    bridge.await.unwrap();
    assert!(
        matches!(err, ConfigTransactionApplyError::Unavailable(ref m)
            if m.contains("staging acknowledgement")),
        "{err:?}"
    );
    assert!(reshape_calls.lock().await.is_empty());
    assert_eq!(control.stage_calls.load(Ordering::Relaxed), 0);
    assert_eq!(peers.lock().await[0].hold_time, Some(90));
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
}

/// Pre-rename commit failure: the persister proves the candidate was not
/// published, so the runtime change is determinate and compensated — the
/// apply fan-out is followed by exactly one restoring fan-out, the prior
/// peers and snapshot are back, and nothing is fenced.
#[tokio::test]
async fn peer_session_reshape_pre_rename_commit_failure_compensates_runtime() {
    let run = run_reshape_failure(
        Ok(()),
        Some(ConfigPersistCommitOutcome::NotPublished(
            "rename refused".to_string(),
        )),
    )
    .await;
    assert!(
        matches!(compensated(&run.err), ConfigTransactionApplyError::FailedPrecondition(m)
            if m == "rename refused"),
        "{:?}",
        run.err
    );
    assert_eq!(
        run.reshape_calls.len(),
        2,
        "the apply must be followed by exactly one compensating restore"
    );
    assert_eq!(run.reshape_calls[0][0].hold_time, Some(45));
    assert_eq!(run.reshape_calls[1][0].hold_time, Some(90));
    assert_eq!(run.stage_calls, 1);
    assert_eq!(run.peers[0].hold_time, Some(90));
    assert_snapshot_matches_config(&run.snapshot_toml, &peer_group_reshape_toml(90));
    assert_eq!(run.observed, Some(StagedBridgeObservation::Committed));
}

/// Post-rename directory-sync failure: the candidate is visible but its
/// durability is unproved. That is publication ambiguity, not a clean
/// rollback — the runtime keeps the candidate, no compensation runs, and the
/// failure carries the same `PublicationAmbiguous` fence the settlement
/// watchdog exits 70 on.
#[tokio::test]
async fn peer_session_reshape_post_rename_sync_failure_fences_as_publication_ambiguous() {
    let run = run_reshape_failure(
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublicationAmbiguous(
            "post-rename directory fsync failed".to_string(),
        )),
    )
    .await;
    assert!(
        matches!(run.err, ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::PublicationAmbiguous,
            ref message,
        } if message.contains("post-rename directory fsync failed")),
        "{:?}",
        run.err
    );
    assert_eq!(
        run.reshape_calls.len(),
        1,
        "an ambiguous publication must never be compensated"
    );
    assert_eq!(run.peers[0].hold_time, Some(45));
    assert_snapshot_matches_config(&run.snapshot_toml, &peer_group_reshape_toml(45));
    assert_eq!(run.observed, Some(StagedBridgeObservation::Committed));
}

/// Lost commit acknowledgement: the executor asked to publish and never
/// heard back, so the on-disk outcome is unknowable. The runtime keeps the
/// candidate and the failure carries the `AcknowledgementLost` fence.
#[tokio::test]
async fn peer_session_reshape_lost_commit_acknowledgement_fences() {
    let run = run_reshape_failure(Ok(()), None).await;
    assert!(
        matches!(run.err, ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            ref message,
        } if message.contains("persistence acknowledgement")),
        "{:?}",
        run.err
    );
    assert_eq!(run.reshape_calls.len(), 1);
    assert_eq!(run.peers[0].hold_time, Some(45));
    assert_eq!(run.observed, Some(StagedBridgeObservation::Committed));
}

/// Peer-manager fake that answers planning but parks the reshape fan-out,
/// holding its reply open, and reports once it has done so.
async fn fake_peer_manager_parking_reshape(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    snapshot_toml: Arc<Mutex<String>>,
    parked: oneshot::Sender<()>,
) {
    let mut parked = Some(parked);
    let mut held = Vec::new();
    let mut owners = FakeConfiguredOwners::default();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let _ = reply.send(Ok(owners.apply(operation)));
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                reply,
                ..
            } => {
                let _ = reply.send(Ok(attach_committed_candidate(
                    plan.clone(),
                    &candidate_toml,
                )));
            }
            PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: snapshot_toml.lock().await.clone(),
                    rpol_files: Vec::new(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                }));
            }
            PeerManagerCommand::ApplyPeerReshapeSnapshot { reply, .. } => {
                held.push(reply);
                if let Some(parked) = parked.take() {
                    let _ = parked.send(());
                }
            }
            _ => panic!("unexpected peer-manager command in parked reshape test"),
        }
    }
}

/// Caller cancellation between stage and commit: the executor future is
/// dropped while its reshape fan-out is in flight. The stage it owned is
/// discarded through the dropped commit channel — no stale authority is left
/// behind for a later transaction to publish.
#[tokio::test]
async fn peer_session_reshape_executor_cancellation_discards_stage() {
    let previous_toml = peer_group_reshape_toml(90);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let (peer_tx, peer_rx) = mpsc::channel(8);
    let (parked_tx, parked_rx) = oneshot::channel();
    tokio::spawn(fake_peer_manager_parking_reshape(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml,
        parked_tx,
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));
    let deps = deps(None, peer_tx, Some(config_tx), Vec::new());
    let request = reshape_request(peer_group_reshape_toml(45));
    let executor = tokio::spawn(async move {
        let _guard = deps.lock.acquire().await.expect("coordinator");
        apply_config_transaction_locked(
            &deps,
            request,
            None,
            Some(&internal_tx),
            &RuntimeConfigMutationProgress::default(),
            true,
        )
        .await
        .map_err(ApplyFailure::into_apply_error)
    });

    parked_rx
        .await
        .expect("the reshape fan-out must be in flight");
    executor.abort();
    assert!(
        executor
            .await
            .expect_err("the executor must have been cancelled")
            .is_cancelled()
    );
    tokio::time::timeout(Duration::from_secs(5), bridge)
        .await
        .expect("the bridge must observe the dropped commit channel")
        .unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Discarded)
    );
}

/// The RPC-level cancellation shield is preserved under stage-first: an
/// `ApplyConfigTransaction` future dropped while its stage is still
/// outstanding does not abort the executor, which goes on to apply and
/// publish exactly once.
#[tokio::test]
async fn peer_session_reshape_rpc_cancellation_after_stage_still_commits() {
    let previous_toml = peer_group_reshape_toml(90);
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx =
        spawn_typed_transaction_manager(snapshot_toml.clone(), peer_session_reshape_plan());
    let peers = Arc::new(Mutex::new(resolved_static_peer_configs(&previous_toml)));
    let reshape_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_reshapes(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        reshape_calls.clone(),
    ));
    let (staged_seen_tx, staged_seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(async move {
        let Some(ConfigEvent::ConfigTransactionCommitted {
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        else {
            panic!("config transactions must stage before applying")
        };
        let _ = staged_seen_tx.send(());
        release_rx.await.expect("release");
        let _ = staged.send(Ok(()));
        let reply = commit
            .await
            .expect("the shielded executor must still commit");
        let _ = reply.send(ConfigPersistCommitOutcome::PublishedDurable);
    });

    let apply = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        reshape_request(peer_group_reshape_toml(45)),
        internal_tx,
    );
    tokio::select! {
        biased;
        _ = staged_seen_rx => {}
        result = apply => panic!("apply must still be waiting on its stage: {result:?}"),
    }
    // The RPC future is gone; the shielded executor task is not.
    release_tx
        .send(())
        .expect("the executor must survive its caller");
    tokio::time::timeout(Duration::from_secs(5), bridge)
        .await
        .expect("the executor must publish after its caller left")
        .unwrap();
    assert_eq!(reshape_calls.lock().await.len(), 1);
    assert_eq!(peers.lock().await[0].hold_time, Some(45));
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &peer_group_reshape_toml(45));
}

/// The real bridge and persister over a config directory the daemon cannot
/// write: `EACCES` on the stage is reported as a clean precondition failure,
/// the peer manager never sees the reshape, the config file bytes and the
/// accepted authority are exactly what they were, and no stage file is left
/// behind.
#[cfg(unix)]
#[tokio::test]
async fn peer_session_reshape_unwritable_directory_refuses_before_runtime() {
    use std::os::unix::fs::PermissionsExt as _;

    if nix::unistd::geteuid().is_root() {
        eprintln!("skipping: directory mode bits do not restrict root");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let previous_toml = peer_group_reshape_toml(90);
    std::fs::write(&config_path, &previous_toml).unwrap();
    let initial = Arc::new(
        crate::config::AcceptedConfigSnapshot::load(&config_path, None)
            .expect("reshape test config must load"),
    );
    let before = std::fs::read(&config_path).unwrap();

    let (event_tx, event_rx) = mpsc::channel(1);
    let (_replace_tx, replace_rx) = mpsc::channel(1);
    let (mutation_tx, mutation_rx) = mpsc::channel(4);
    let (accepted_tx, accepted_rx) = watch::channel(Arc::clone(&initial));
    tokio::spawn(
        crate::config_persister::ConfigPersister::new_accepted(
            mutation_rx,
            config_path.clone(),
            Arc::clone(&initial),
            None,
        )
        .run(
            crate::RuntimeConfigCoordinator::new()
                .try_acquire()
                .unwrap(),
        ),
    );
    tokio::spawn(crate::reload::run_config_bridge_accepted(
        event_rx,
        replace_rx,
        mutation_tx,
        accepted_tx,
    ));

    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let control = TypedTransactionFakeControl::default();
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot_toml.clone(),
        peer_session_reshape_plan(),
        control.clone(),
    );
    let peers = Arc::new(Mutex::new(resolved_static_peer_configs(&previous_toml)));
    let reshape_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager_recording_reshapes(
        peer_rx,
        peer_session_reshape_plan(),
        snapshot_toml.clone(),
        peers.clone(),
        reshape_calls.clone(),
    ));

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(event_tx), Vec::new()),
        reshape_request(peer_group_reshape_toml(45)),
        internal_tx,
    )
    .await
    .unwrap_err();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref m)
            if m.contains("ermission denied")),
        "{err:?}"
    );
    assert!(reshape_calls.lock().await.is_empty());
    assert_eq!(control.stage_calls.load(Ordering::Relaxed), 0);
    assert_eq!(peers.lock().await[0].hold_time, Some(90));
    assert_eq!(std::fs::read(&config_path).unwrap(), before);
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("config.toml")]);
    assert!(
        Arc::ptr_eq(&accepted_rx.borrow(), &initial),
        "a refused stage must not advance the accepted authority"
    );
}

#[tokio::test]
async fn live_policy_impact_persistence_failure_rolls_back_live_and_snapshot() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    let captured_priors = Arc::new(Mutex::new(VecDeque::from([resolved_policy_targets(
        &candidate_toml,
        &previous_toml,
    )])));
    // commit apply succeeds; the rollback restore apply also succeeds.
    let apply_results = Arc::new(Mutex::new(VecDeque::from([Ok(()), Ok(())])));
    let apply_calls = Arc::new(Mutex::new(Vec::new()));
    let dynamic_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        apply_results,
        captured_priors,
        apply_calls.clone(),
        dynamic_calls,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(compensated(&err), ConfigTransactionApplyError::FailedPrecondition(m) if m == "persist failed"),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    let calls = apply_calls.lock().await;
    assert_eq!(calls.len(), 2, "commit apply + rollback restore");
    assert_eq!(
        calls[1][0].address.to_string(),
        "10.0.0.2",
        "restore re-applies the captured priors"
    );
    assert_eq!(import_default_action(&calls[0][0]), PolicyAction::Deny);
    assert_eq!(import_default_action(&calls[1][0]), PolicyAction::Permit);
}

#[tokio::test]
async fn live_policy_impact_mid_fanout_failure_rolls_back_snapshot() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    // The apply itself fails; the peer-manager command self-heals its live
    // mutations, so the executor only rolls back the snapshot.
    let apply_results = Arc::new(Mutex::new(VecDeque::from([Err(
        PolicySnapshotApplyError::NoEffect {
            message: "peer apply failed".to_string(),
            rejection: rustbgpd_api::peer_types::PolicySnapshotRejectionClass::Internal,
        },
    )])));
    let captured_priors = Arc::new(Mutex::new(VecDeque::new()));
    let apply_calls = Arc::new(Mutex::new(Vec::new()));
    let dynamic_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        apply_results,
        captured_priors,
        apply_calls.clone(),
        dynamic_calls,
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(8);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(format!("{err}").contains("peer apply failed"), "{err:?}");
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    let calls = apply_calls.lock().await;
    assert_eq!(
        calls.len(),
        1,
        "only the failed apply; no restore (command self-heals)"
    );
    // Publication must never be reached: the stage is discarded.
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Discarded)
    );
}

#[tokio::test]
async fn live_policy_impact_apply_reply_loss_is_not_a_clean_failure() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    let (fake_tx, fake_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        fake_rx,
        live_impact_plan(),
        snapshot_toml,
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    ));
    // The peer manager accepts the mutating apply and drops its reply; every
    // other command (including any restore) is served normally, so a clean
    // error could only come from misclassifying the lost acknowledgement.
    let accepted_applies = Arc::new(AtomicUsize::new(0));
    let (peer_tx, mut peer_rx) = mpsc::channel(8);
    let accepted = accepted_applies.clone();
    tokio::spawn(async move {
        while let Some(cmd) = peer_rx.recv().await {
            if let PeerManagerCommand::ApplyPolicyImpactSnapshot { reply, .. } = cmd {
                accepted.fetch_add(1, Ordering::SeqCst);
                drop(reply);
            } else if fake_tx.send(cmd).await.is_err() {
                break;
            }
        }
    });
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(8);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert_eq!(accepted_applies.load(Ordering::SeqCst), 1);
    assert!(
        matches!(
            &err,
            ConfigTransactionApplyError::RecoveryRequired {
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
                message,
            } if message.contains("policy-impact")
        ),
        "an accepted live policy apply with a lost reply must fence, got: {err:?}"
    );
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Discarded)
    );
}

#[tokio::test]
async fn live_policy_impact_compound_rollback_failure_reports_internal() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let captured_priors = Arc::new(Mutex::new(VecDeque::from([resolved_policy_targets(
        &candidate_toml,
        &previous_toml,
    )])));
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    // commit apply succeeds; the rollback restore apply FAILS too.
    let apply_results = Arc::new(Mutex::new(VecDeque::from([
        Ok(()),
        Err(PolicySnapshotApplyError::NoEffect {
            message: "restore failed".to_string(),
            rejection: rustbgpd_api::peer_types::PolicySnapshotRejectionClass::Internal,
        }),
    ])));
    let apply_calls = Arc::new(Mutex::new(Vec::new()));
    let dynamic_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        apply_results,
        captured_priors,
        apply_calls,
        dynamic_calls,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(matches!(
        &err,
        ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::KnownDivergence,
            ..
        }
    ));
    let message = format!("{err}");
    assert!(message.contains("persist failed"), "{message}");
    assert!(message.contains("live policy rollback"), "{message}");
}

#[tokio::test]
async fn catalog_snapshot_persistence_failure_rolls_back_snapshot() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[policy.definitions.prep-only]
default_action = "permit"
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[policy] definitions".to_string()],
        ),
    );
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[policy] definitions".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message) if message == "persist failed"),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
}

#[tokio::test]
async fn dynamic_neighbor_persistence_failure_rolls_back_snapshot() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
    );
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message) if message == "persist failed"),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
}

#[tokio::test]
async fn dropped_typed_stage_reply_fences_without_persisting() {
    let previous_toml = base_toml("");
    let candidate_toml = dynamic_candidate_toml();
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let control = TypedTransactionFakeControl {
        faults: TransactionFaultSchedule::drop_reply_at(1),
        ..TypedTransactionFakeControl::default()
    };
    let transaction_plan = plan(
        RuntimeConfigTransactionStatus::Committable,
        vec!["[[dynamic_neighbors]]".to_string()],
    );
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot_toml.clone(),
        transaction_plan.clone(),
        control,
    );
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        transaction_plan,
        snapshot_toml,
        Arc::new(Mutex::new(Vec::new())),
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(matches!(
        err,
        ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            ..
        }
    ));
    // The candidate was staged before the typed snapshot stage, so the fence
    // must discard that stage rather than publish it.
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Discarded)
    );
}

#[tokio::test]
async fn persistence_failure_reports_snapshot_rollback_failure() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let control = TypedTransactionFakeControl {
        faults: TransactionFaultSchedule::drop_reply_at(2),
        ..TypedTransactionFakeControl::default()
    };
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        control,
    );
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml,
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(matches!(
        err,
        ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            ..
        }
    ));
}

#[tokio::test]
async fn apply_commits_static_neighbor_add_after_persist_ack() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
    );
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml,
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("10.0.0.3"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(response.committed_sections, vec!["[[neighbors]] add"]);
    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address.to_string(), "10.0.0.3");
}

const TWO_NEW_CUSTOMERS: &str = r#"
[peer_groups.customers]
import_policy_chain = ["customers-in"]
[policy.definitions.customers-in]
default_action = "permit"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "customers"
[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "customers"
"#;

/// The second address can already have a runtime owner when `AddPeer` runs.
/// It must survive compensation, while the first add and its catalog go away.
#[tokio::test]
async fn new_neighbor_catalog_failure_restores_the_prior_snapshot_and_peers() {
    let previous = base_toml("");
    let candidate = base_toml(TWO_NEW_CUSTOMERS);
    let sections = vec![
        TRANSACTION_NEIGHBOR_ADD_SECTION.to_owned(),
        TRANSACTION_POLICY_DEFINITIONS_SECTION.to_owned(),
        TRANSACTION_PEER_GROUP_CATALOG_SECTION.to_owned(),
    ];
    for (stage, commit, expected, observation) in [
        (
            Ok(()),
            None,
            "already exists",
            StagedBridgeObservation::Discarded,
        ),
        (
            Err(ConfigPersistError::Write("write refused".into())),
            None,
            "write refused",
            StagedBridgeObservation::Discarded,
        ),
        (
            Ok(()),
            Some(ConfigPersistCommitOutcome::NotPublished(
                "rename refused".into(),
            )),
            "rename refused",
            StagedBridgeObservation::Committed,
        ),
    ] {
        let staged = stage.is_ok();
        let occupied = staged && commit.is_none();
        let snapshot = Arc::new(Mutex::new(previous.clone()));
        let control = TypedTransactionFakeControl::default();
        let plan = plan(
            RuntimeConfigTransactionStatus::Committable,
            sections.clone(),
        );
        let internal = spawn_typed_transaction_manager_controlled(
            snapshot.clone(),
            plan.clone(),
            control.clone(),
        );
        let mut initial = vec![peer_config_from_toml(&previous, "10.0.0.2")];
        if occupied {
            initial.push(peer_config_from_toml(&candidate, "10.0.0.4"));
        }
        let peers = Arc::new(Mutex::new(initial));
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(fake_snapshot_peer_manager(
            rx,
            plan,
            snapshot.clone(),
            peers.clone(),
        ));
        let (config_tx, config_rx) = mpsc::channel(1);
        let observed = Arc::new(Mutex::new(None));
        let bridge = tokio::spawn(staged_transaction_bridge(
            config_rx,
            stage,
            commit,
            observed.clone(),
        ));
        let error = apply_config_transaction_with_internal(
            deps(None, tx, Some(config_tx), Vec::new()),
            plain_transaction_request(candidate.clone()),
            internal,
        )
        .await
        .unwrap_err();
        let cause = if staged { compensated(&error) } else { &error };
        assert!(
            matches!(cause, ConfigTransactionApplyError::FailedPrecondition(message) if message.contains(expected)),
            "{error:?}"
        );
        bridge.await.unwrap();
        assert_eq!(*observed.lock().await, Some(observation));
        assert_eq!(
            control.stage_calls.load(Ordering::Relaxed),
            usize::from(staged)
        );
        assert_snapshot_matches_config(&snapshot.lock().await, &previous);
        let peers = peers.lock().await;
        assert_eq!(peers.len(), 1 + usize::from(occupied));
        assert_eq!(peers[0].address.to_string(), "10.0.0.2");
        if occupied {
            assert_eq!(peers[1].address.to_string(), "10.0.0.4");
        }
    }
}

#[tokio::test]
async fn gnmi_set_hook_commits_static_neighbor_add_through_transactions() {
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let persisted = Arc::new(Mutex::new(String::new()));
    let persisted_task = Arc::clone(&persisted);
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            *persisted_task.lock().await = candidate_toml;
            ack.accept().await;
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
    );

    controller
        .apply_gnmi_set(gnmi_set_add_neighbor("10.0.0.3", 65003))
        .await
        .unwrap();

    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address.to_string(), "10.0.0.3");
    assert_eq!(peers[0].remote_asn, 65003);
    let persisted = persisted.lock().await;
    assert!(persisted.contains("10.0.0.3"));
    assert_eq!(*snapshot_toml.lock().await, *persisted);
}

/// The accepted file can differ from the running config after a reload. A Set
/// adds its change to both and carries no other difference across.
#[tokio::test]
async fn gnmi_set_changes_the_accepted_file_and_the_running_config_separately() {
    for other_sources in [false, true] {
        let running_toml = base_toml("");
        let mut accepted = Config::load_toml_with_diagnostics(
            &base_toml("[[fib_tables]]\nname = \"waiting\"\ntable_id = 1000\nmetric = 100\n"),
            "accepted",
        )
        .unwrap();
        if other_sources {
            accepted.policy.rpol_files = vec!["waiting.rpol".to_string()];
        }
        let (_accepted_tx, accepted_rx) =
            watch::channel(AcceptedConfigSnapshot::from_config_for_test(accepted));
        let snapshot_toml = Arc::new(Mutex::new(running_toml.clone()));
        let peers = Arc::new(Mutex::new(Vec::new()));
        let add_plan = || {
            plan(
                RuntimeConfigTransactionStatus::Committable,
                vec!["[[neighbors]] add".to_string()],
            )
        };
        let (peer_tx, peer_rx) = mpsc::channel(8);
        tokio::spawn(fake_snapshot_peer_manager(
            peer_rx,
            add_plan(),
            snapshot_toml.clone(),
            peers.clone(),
        ));
        let written = Arc::new(Mutex::new(None));
        let written_task = Arc::clone(&written);
        let (config_tx, mut config_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            if let Some(ConfigEvent::ConfigTransactionCommitted {
                candidate_toml,
                ack: Some(ack),
                ..
            }) = config_rx.recv().await
            {
                *written_task.lock().await = Some(candidate_toml);
                ack.accept().await;
            }
        });
        let controller = with_test_preloaded_plan(
            ConfigTransactionController::new_accepted(
                deps_value(None, peer_tx, Some(config_tx), Vec::new()),
                BgpMetrics::new(),
                accepted_rx,
            ),
            add_plan(),
            snapshot_toml.clone(),
        );

        let result = controller
            .apply_gnmi_set(gnmi_set_add_neighbor("10.0.0.3", 65003))
            .await
            .map(|_| ());

        let running = snapshot_toml.lock().await.clone();
        let written = written.lock().await.clone();
        if other_sources {
            assert!(
                matches!(&result, Err(GnmiSetError::FailedPrecondition(message))
                    if message.contains("policy-source inventory")),
                "{result:?}"
            );
            assert_eq!(written, None);
            assert_eq!(running, running_toml);
            assert!(peers.lock().await.is_empty());
        } else {
            result.unwrap();
            let written = written.expect("a committed Set must write the file");
            assert!(written.contains("10.0.0.3") && written.contains("waiting"));
            assert!(running.contains("10.0.0.3") && !running.contains("waiting"));
            assert_eq!(peers.lock().await.len(), 1);
        }
    }
}

/// The operations of a Set can fit the running config and not the accepted
/// file. That is a precondition of the daemon, not a malformed request.
#[tokio::test]
async fn gnmi_set_that_conflicts_with_the_accepted_file_is_a_failed_precondition() {
    let second = "[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\n";
    let describe = |address: &str| rustbgpd_api::server::GnmiSetTransaction {
        operations: vec![rustbgpd_api::server::GnmiSetOperation::Update(gnmi_update(
            gnmi_neighbor_config_path(address, "description"),
            rustbgpd_api::gnmi::typed_value::Value::StringVal("core".to_string()),
        ))],
        ..gnmi_set_add_neighbor(address, 65009)
    };
    let accepted = Config::load_toml_with_diagnostics(&base_toml(""), "accepted").unwrap();
    let (_accepted_tx, accepted_rx) =
        watch::channel(AcceptedConfigSnapshot::from_config_for_test(accepted));
    let snapshot_toml = Arc::new(Mutex::new(base_toml(second)));
    let noop = || plan(RuntimeConfigTransactionStatus::Noop, Vec::new());
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        noop(),
        snapshot_toml.clone(),
        Arc::new(Mutex::new(Vec::new())),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new_accepted(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
            accepted_rx,
        ),
        noop(),
        snapshot_toml,
    );
    // Only the accepted file lacks 10.0.0.9.
    let result = controller
        .clone()
        .apply_gnmi_set(describe("10.0.0.9"))
        .await
        .map(|_| ());
    assert!(
        matches!(&result, Err(GnmiSetError::FailedPrecondition(message))
            if message.contains("accepted config file") && message.contains("peer-as")),
        "{result:?}"
    );
    // Both lack 10.0.0.8, so the request itself is wrong.
    let result = controller
        .apply_gnmi_set(describe("10.0.0.8"))
        .await
        .map(|_| ());
    assert!(
        matches!(&result, Err(GnmiSetError::InvalidArgument(_))),
        "{result:?}"
    );
    assert!(config_rx.try_recv().is_err());
}

/// The accepted config with a listener that waits for a restart and names
/// `token`.
fn waiting_listener_toml(token: &std::path::Path) -> String {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(token, "0123456789abcdef0123456789abcdef\n").unwrap();
    std::fs::set_permissions(token, std::fs::Permissions::from_mode(0o600)).unwrap();
    format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:0\"\ntoken_file = \"{}\"\n\
         principal = \"{}\"\n",
        base_toml(""),
        token.display(),
        "rustbgpd://operator/test-only"
    )
}

/// One check that hangs holds one thread. A later revert does not wait for it:
/// it writes the running config, and it does not touch the named file.
#[tokio::test]
async fn revert_does_not_wait_for_a_hung_check_of_the_config_files() {
    let dir = tempfile::tempdir().unwrap();
    let accepted_toml = waiting_listener_toml(&dir.path().join("token"));
    let accepted = Config::load_toml_with_diagnostics(&accepted_toml, "accepted").unwrap();
    let (_accepted_tx, accepted_rx) =
        watch::channel(AcceptedConfigSnapshot::from_config_for_test(accepted));
    let dynamic_plan = || {
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        )
    };
    let snapshot_toml = Arc::new(Mutex::new(base_toml("")));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        dynamic_plan(),
        snapshot_toml.clone(),
        Arc::new(Mutex::new(Vec::new())),
    ));
    let documents = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&documents);
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        {
            recorded.lock().await.push(candidate_toml);
            let _ = staged.send(Ok(()));
            if let Ok(reply) = commit.await {
                let _ = reply.send(ConfigPersistCommitOutcome::PublishedDurable);
            }
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new_accepted(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
            accepted_rx,
        ),
        dynamic_plan(),
        snapshot_toml.clone(),
    );
    // With a free slot the waiting edit is kept, and with a taken one dropped.
    for (id, hung) in [("free", false), ("hung", true)] {
        controller
            .clone()
            .apply(confirmed_dynamic_request(dynamic_candidate_toml(), id, 60))
            .await
            .unwrap();
        let _hung_check = hung.then(|| {
            Arc::clone(&controller.document_check)
                .try_acquire_owned()
                .unwrap()
        });
        controller
            .clone()
            .abort(proto::AbortConfigTransactionRequest {
                confirm_id: id.to_string(),
            })
            .await
            .unwrap();
        let document = documents.lock().await.pop().unwrap();
        assert_eq!(document.contains("token_file"), !hung, "{id}: {document}");
        assert!(!document.contains("192.0.2.0/24"), "{id}: {document}");
        assert!(!snapshot_toml.lock().await.contains("192.0.2.0/24"), "{id}");
    }
}

/// The daemon stops while it undoes a confirmed transaction, so the journal is
/// still there at the next start. If the undo already wrote the running config
/// because a waiting edit names a file that is gone, that file must start the
/// daemon. A candidate that the undo did not replace must never start, nor does
/// a file that the journal does not know.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one real transaction runs from its commit to the next start"
)]
async fn a_stop_during_an_undo_that_dropped_an_edit_does_not_block_the_next_start() {
    use std::os::unix::fs::PermissionsExt as _;

    for (gone, undo_written, recorded) in [
        (false, true, true),
        (true, false, true),
        (true, true, true),
        (true, true, false),
    ] {
        let case = format!(
            "named file gone: {gone}, undo written: {undo_written}, digest kept: {recorded}"
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config_path = dir.path().join("rustbgpd.toml");
        let token = dir.path().join("token");
        let accepted_toml = waiting_listener_toml(&token);
        std::fs::write(&config_path, &accepted_toml).unwrap();
        let accepted = Config::load_toml_with_diagnostics(&accepted_toml, "accepted").unwrap();
        let (_accepted_tx, accepted_rx) =
            watch::channel(AcceptedConfigSnapshot::from_config_for_test(accepted));
        let dynamic_plan = || {
            plan(
                RuntimeConfigTransactionStatus::Committable,
                vec!["[[dynamic_neighbors]]".to_string()],
            )
        };
        let snapshot_toml = Arc::new(Mutex::new(base_toml("")));
        let (peer_tx, peer_rx) = mpsc::channel(8);
        tokio::spawn(fake_snapshot_peer_manager(
            peer_rx,
            dynamic_plan(),
            snapshot_toml.clone(),
            Arc::new(Mutex::new(Vec::new())),
        ));
        // The first write is the candidate. The second is the undo, which gets
        // no answer: the daemon stops there.
        let (stopped_tx, stopped) = oneshot::channel();
        let (config_tx, mut config_rx) = mpsc::channel(8);
        let written_path = config_path.clone();
        tokio::spawn(async move {
            let mut stopped_tx = Some(stopped_tx);
            let mut undo = false;
            while let Some(ConfigEvent::ConfigTransactionCommitted {
                candidate_toml,
                ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
                ..
            }) = config_rx.recv().await
            {
                let _ = staged.send(Ok(()));
                let Ok(reply) = commit.await else { continue };
                if !undo || undo_written {
                    std::fs::write(&written_path, &candidate_toml).unwrap();
                }
                if undo {
                    let _ = stopped_tx.take().unwrap().send((candidate_toml, reply));
                    return;
                }
                undo = true;
                let _ = reply.send(ConfigPersistCommitOutcome::PublishedDurable);
            }
        });
        let mut deps = deps_value(None, peer_tx, Some(config_tx), Vec::new());
        deps.confirm_journal_path = Some(dir.path().join("commit-confirm-journal.json"));
        let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
        let controller = with_test_preloaded_plan(
            ConfigTransactionController::new_accepted(deps, BgpMetrics::new(), accepted_rx)
                .with_confirm_v3_launch(launch.clone()),
            dynamic_plan(),
            snapshot_toml,
        );
        controller
            .clone()
            .apply(confirmed_dynamic_request(
                dynamic_candidate_toml(),
                "deploy-1",
                60,
            ))
            .await
            .unwrap();
        let candidate = std::fs::read_to_string(&config_path).unwrap();
        assert!(candidate.contains("192.0.2.0/24"), "{case}");
        if gone {
            std::fs::remove_file(&token).unwrap();
        }
        let abort = tokio::spawn(controller.abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        }));
        let (undo_document, _unanswered) = tokio::time::timeout(Duration::from_secs(30), stopped)
            .await
            .expect("the undo must reach its config write")
            .unwrap();
        assert_eq!(undo_document.contains("token_file"), !gone, "{case}");
        assert!(launch.locator_path().exists(), "{case}");

        let metadata = dir
            .path()
            .join(crate::confirm_journal::v3::METADATA_FILE_NAME);
        let journal = std::fs::read_to_string(&metadata).unwrap();
        assert_eq!(journal.contains("undo_sha256"), gone, "{case}");
        if !recorded {
            let (before, after) = journal.split_once("\"undo_sha256\":\"").unwrap();
            let after = after.split_once("\",").unwrap().1;
            std::fs::write(&metadata, format!("{before}{after}")).unwrap();
        }

        let before = std::fs::read_to_string(&config_path).unwrap();
        let boot = launch.boot_revert_check().map(|_| ());
        let on_disk = std::fs::read_to_string(&config_path).unwrap();
        if undo_written && recorded {
            assert_eq!(boot, Ok(()), "{case}");
            assert_snapshot_matches_config(&on_disk, &undo_document);
            assert!(!launch.locator_path().exists(), "{case}");
        } else {
            assert!(boot.is_err(), "{case}: nothing proves that this may start");
            assert_eq!(on_disk, before, "{case}");
            assert!(launch.locator_path().exists(), "{case}");
        }
        abort.abort();
    }
}

/// A waiting edit is dropped only if the file that it names is the problem.
#[test]
fn a_revert_drops_the_waiting_edit_only_if_that_helps() {
    let dir = tempfile::tempdir().unwrap();
    let running_token = dir.path().join("running-token");
    let waiting_token = dir.path().join("waiting-token");
    let running = waiting_listener_toml(&running_token);
    let unrelated = running.replace("[global]\n", "[global]\nworker_threads = 3\n");
    let names_file = running.replace(
        running_token.to_str().unwrap(),
        waiting_token.to_str().unwrap(),
    );
    assert_ne!(unrelated, running);
    let load = |toml: &str| Config::load_toml_with_diagnostics(toml, "test").unwrap();
    std::fs::copy(&running_token, &waiting_token).unwrap();
    let running = load(&running);
    let unrelated = load(&unrelated);
    let names_file = load(&names_file);

    let nothing = check_revertible(
        &names_file,
        &running,
        crate::config::EvpnActors::of(&running),
    );
    assert!(nothing.dropped.is_none() && nothing.invalid.is_none());

    std::fs::remove_file(&waiting_token).unwrap();
    let RevertCheck { dropped, invalid } = check_revertible(
        &names_file,
        &running,
        crate::config::EvpnActors::of(&running),
    );
    let (error, edits) = dropped.expect("the edit names the missing file");
    assert!(error.contains("waiting-token"), "{error}");
    assert!(edits.contains("grpc_tcp"), "{edits}");
    assert_eq!(invalid, None);

    std::fs::remove_file(&running_token).unwrap();
    for accepted in [&running, &unrelated] {
        let RevertCheck { dropped, invalid } =
            check_revertible(accepted, &running, crate::config::EvpnActors::of(&running));
        assert_eq!(dropped, None, "dropping the edit does not help");
        assert!(invalid.unwrap().contains("running-token"));
    }
    let RevertCheck { dropped, invalid } = check_revertible(
        &names_file,
        &running,
        crate::config::EvpnActors::of(&running),
    );
    assert!(dropped.unwrap().0.contains("waiting-token"));
    assert!(invalid.unwrap().contains("running-token"));
}

/// A revert classifies dropped edits with the actors the daemon started with,
/// not the EVPN tables that its running config now holds.
#[test]
fn check_revertible_uses_startup_evpn_actors_after_removal() {
    let dir = tempfile::tempdir().unwrap();
    let running_token = dir.path().join("running-token");
    let waiting_token = dir.path().join("waiting-token");
    let running_toml = waiting_listener_toml(&running_token);
    let _ = waiting_listener_toml(&waiting_token);
    let accepted_toml = format!(
        "{}\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
         route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
        running_toml.replace(
            running_token.to_str().unwrap(),
            waiting_token.to_str().unwrap()
        )
    );
    let load = |toml: &str| Config::load_toml_with_diagnostics(toml, "test").unwrap();
    let running = load(&running_toml);
    let accepted = load(&accepted_toml);
    std::fs::remove_file(&waiting_token).unwrap();

    let startup_actors = crate::config::EvpnActors::of(&accepted);
    let RevertCheck { dropped, .. } = check_revertible(&accepted, &running, startup_actors);
    let (error, edits) = dropped.expect("the missing listener token drops the waiting edit");
    assert!(error.contains("waiting-token"), "{error}");
    assert!(
        edits.contains("EVPN runtime coordinator"),
        "startup actors make the EVPN edit reload-applied: {edits}"
    );
    assert!(
        !edits.contains("[[evpn_instances]]"),
        "the EVPN edit must not be named as restart-required: {edits}"
    );

    let RevertCheck { dropped, .. } =
        check_revertible(&accepted, &running, crate::config::EvpnActors::of(&running));
    assert!(
        dropped
            .expect("the missing listener token drops the waiting edit")
            .1
            .contains("[[evpn_instances]]")
    );
}

/// A Set that changes nothing that runs is refused if the accepted file would
/// change, and succeeds if neither would.
#[tokio::test]
async fn gnmi_set_without_a_running_change_is_refused_if_the_file_would_change() {
    use rustbgpd_api::server::{GnmiSetOperation, GnmiSetTransaction};

    let delete = |address: &str| {
        let mut path = gnmi_neighbor_config_path(address, "peer-as");
        path.elem.truncate(path.elem.len() - 2);
        GnmiSetOperation::Delete(path)
    };
    let second = "[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\n";
    let waiting = "[[fib_tables]]\nname = \"waiting\"\ntable_id = 1000\nmetric = 100\n";
    let recreate = || {
        let mut operations = vec![delete("10.0.0.2")];
        operations.extend(gnmi_set_add_neighbor("10.0.0.2", 65002).operations);
        operations
    };
    let cases = [
        (
            "neighbor only in the file",
            "",
            second,
            vec![delete("10.0.0.9")],
            true,
        ),
        ("nothing differs", "", "", vec![delete("10.0.0.9")], false),
        (
            "another edit waits",
            "",
            waiting,
            vec![delete("10.0.0.9")],
            false,
        ),
        ("only the order changes", second, second, recreate(), false),
    ];
    for (case, running, accepted, operations, refused) in cases {
        for confirmed in [false, true] {
            let running_toml = base_toml(running);
            let accepted =
                Config::load_toml_with_diagnostics(&base_toml(accepted), "accepted").unwrap();
            let (_accepted_tx, accepted_rx) =
                watch::channel(AcceptedConfigSnapshot::from_config_for_test(accepted));
            let snapshot_toml = Arc::new(Mutex::new(running_toml.clone()));
            let noop = || plan(RuntimeConfigTransactionStatus::Noop, Vec::new());
            let (peer_tx, peer_rx) = mpsc::channel(8);
            tokio::spawn(fake_snapshot_peer_manager(
                peer_rx,
                noop(),
                snapshot_toml.clone(),
                Arc::new(Mutex::new(Vec::new())),
            ));
            let (config_tx, mut config_rx) = mpsc::channel(8);
            let controller = with_test_preloaded_plan(
                ConfigTransactionController::new_accepted(
                    deps_value(None, peer_tx, Some(config_tx), Vec::new()),
                    BgpMetrics::new(),
                    accepted_rx,
                ),
                noop(),
                snapshot_toml.clone(),
            );

            let mut transaction = GnmiSetTransaction {
                operations: operations.clone(),
                ..gnmi_set_add_neighbor("10.0.0.9", 65009)
            };
            if confirmed {
                transaction.commit_action =
                    gnmi_set_add_neighbor_confirmed("10.0.0.9", 65009, "noop", 60).commit_action;
            }
            let result = controller.apply_gnmi_set(transaction).await.map(|_| ());
            if refused {
                assert!(
                    matches!(&result, Err(GnmiSetError::FailedPrecondition(message))
                        if message.contains("nothing was changed")),
                    "{case}, confirmed {confirmed}: {result:?}"
                );
            } else {
                assert!(result.is_ok(), "{case}, confirmed {confirmed}: {result:?}");
            }
            assert!(config_rx.try_recv().is_err(), "{case}: nothing is written");
            assert_eq!(*snapshot_toml.lock().await, running_toml, "{case}");
        }
    }
}

#[tokio::test]
async fn gnmi_set_hook_commits_peer_group_catalog_through_transactions() {
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[peer_groups] catalog".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let persisted = Arc::new(Mutex::new(String::new()));
    let persisted_task = Arc::clone(&persisted);
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            *persisted_task.lock().await = candidate_toml;
            ack.accept().await;
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[peer_groups] catalog".to_string()],
        ),
        snapshot_toml.clone(),
    );

    controller
        .apply_gnmi_set(gnmi_set_peer_group_hold_time("rs-clients", 45))
        .await
        .unwrap();

    let persisted = persisted.lock().await;
    assert!(persisted.contains("[peer_groups.rs-clients]"));
    assert!(persisted.contains("hold_time = 45"));
    assert_eq!(*snapshot_toml.lock().await, *persisted);
}

#[tokio::test]
async fn gnmi_set_hook_commits_dynamic_neighbors_through_transactions() {
    let previous_toml = base_toml(
        r"
[peer_groups.ix-members]
",
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let persisted = Arc::new(Mutex::new(String::new()));
    let persisted_task = Arc::clone(&persisted);
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            *persisted_task.lock().await = candidate_toml;
            ack.accept().await;
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
    );

    controller
        .apply_gnmi_set(gnmi_set_dynamic_neighbor("10.0.0.0/24", "ix-members"))
        .await
        .unwrap();

    let persisted = persisted.lock().await;
    assert!(persisted.contains("[[dynamic_neighbors]]"));
    assert!(persisted.contains("prefix = \"10.0.0.0/24\""));
    assert!(persisted.contains("peer_group = \"ix-members\""));
    assert!(persisted.contains("remote_asn = 0"));
    assert_eq!(*snapshot_toml.lock().await, *persisted);
}

#[tokio::test]
async fn gnmi_set_commit_request_enters_confirmed_pending() {
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
    );

    controller
        .clone()
        .apply_gnmi_set(gnmi_set_add_neighbor_confirmed(
            "10.0.0.3",
            65003,
            "deploy-42",
            120,
        ))
        .await
        .unwrap();

    let status = controller.status().await.unwrap();
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-42");
    assert_eq!(confirmation.timeout_seconds, 120);
    assert_eq!(peers.lock().await.len(), 1);
}

#[tokio::test]
async fn gnmi_set_commit_confirm_finalizes_pending_transaction() {
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
    );
    controller
        .clone()
        .apply_gnmi_set(gnmi_set_add_neighbor_confirmed(
            "10.0.0.3",
            65003,
            "deploy-42",
            120,
        ))
        .await
        .unwrap();

    controller
        .clone()
        .apply_gnmi_set(gnmi_set_commit_confirm("deploy-42"))
        .await
        .unwrap();

    let status = controller.status().await.unwrap();
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Confirmed as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-42");
}

#[tokio::test]
async fn gnmi_set_commit_cancel_rolls_back_pending_transaction() {
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec![TRANSACTION_NEIGHBOR_DELETE_SECTION.to_string()],
        ),
        snapshot_toml.clone(),
    );
    controller
        .clone()
        .apply_gnmi_set(gnmi_set_add_neighbor_confirmed(
            "10.0.0.3",
            65003,
            "deploy-42",
            120,
        ))
        .await
        .unwrap();

    controller
        .clone()
        .apply_gnmi_set(gnmi_set_commit_cancel("deploy-42"))
        .await
        .unwrap();

    let status = controller.status().await.unwrap();
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Aborted as i32
    );
    assert_eq!(confirmation.confirm_id, "deploy-42");
}

#[tokio::test]
async fn gnmi_set_confirm_and_cancel_validate_confirm_id() {
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml,
        peers,
    ));
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx, None, Vec::new()),
        BgpMetrics::new(),
    );

    let Err(err) = controller
        .clone()
        .apply_gnmi_set(gnmi_set_commit_confirm("bad\nid"))
        .await
    else {
        panic!("malformed gNMI confirm id must reject");
    };
    assert!(matches!(
        err,
        GnmiSetError::InvalidArgument(ref message)
            if message.contains("must not contain control characters")
    ));

    let Err(err) = controller
        .apply_gnmi_set(gnmi_set_commit_cancel("bad\nid"))
        .await
    else {
        panic!("malformed gNMI cancel id must reject");
    };
    assert!(matches!(
        err,
        GnmiSetError::InvalidArgument(ref message)
            if message.contains("must not contain control characters")
    ));
}

#[tokio::test]
async fn gnmi_set_rollback_duration_rejects_missing_pending_wrong_id_and_zero_timeout() {
    let controller = ConfigTransactionController::new(
        deps_value(None, mpsc::channel(1).0, None, Vec::new()),
        BgpMetrics::new(),
    );
    let Err(err) = controller
        .clone()
        .apply_gnmi_set(gnmi_set_rollback_duration("deploy-1", 120))
        .await
    else {
        panic!("rollback-duration reset without pending transaction must reject");
    };
    assert!(matches!(
        err,
        GnmiSetError::FailedPrecondition(ref message)
            if message.contains("no confirmed config transaction is pending")
    ));

    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#,
    );
    let (controller, _snapshot_toml, ack_task) =
        confirmed_dynamic_controller(previous_toml, candidate_toml).await;

    let Err(err) = controller
        .clone()
        .apply_gnmi_set(gnmi_set_rollback_duration("wrong-id", 120))
        .await
    else {
        panic!("rollback-duration reset with wrong id must reject");
    };
    assert!(matches!(
        err,
        GnmiSetError::FailedPrecondition(ref message)
            if message.contains("confirmed config transaction id mismatch")
    ));

    let Err(err) = controller
        .clone()
        .apply_gnmi_set(gnmi_set_rollback_duration("deploy-1", 0))
        .await
    else {
        panic!("rollback-duration reset with zero timeout must reject");
    };
    assert!(matches!(
        err,
        GnmiSetError::InvalidArgument(ref message)
            if message.contains("confirm_timeout_seconds must be positive")
    ));

    let status = controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.timeout_seconds, 60);
    ack_task.abort();
}

#[tokio::test]
async fn gnmi_set_rejects_normal_set_while_confirmed_pending() {
    let previous_toml = base_toml("");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml.clone(),
    );
    controller
        .clone()
        .apply_gnmi_set(gnmi_set_add_neighbor_confirmed(
            "10.0.0.3",
            65003,
            "deploy-42",
            120,
        ))
        .await
        .unwrap();

    let Err(err) = controller
        .apply_gnmi_set(gnmi_set_add_neighbor("10.0.0.4", 65004))
        .await
    else {
        panic!("normal gNMI Set must reject while confirmed transaction is pending");
    };
    assert!(matches!(
        err,
        GnmiSetError::FailedPrecondition(ref message)
            if message.contains("gnmi.gNMI/Set")
    ));
}

#[tokio::test]
async fn static_neighbor_add_resolves_canonical_ipv6_address() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[[neighbors]]
address = "2001:0db8:0000:0000:0000:0000:0000:0003"
remote_asn = 65003
"#,
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
    );
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        ),
        snapshot_toml,
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address.to_string(), "2001:db8::3");
}

#[tokio::test]
async fn apply_commits_static_neighbor_modify_after_persist_ack() {
    let previous_toml = base_toml("");
    let candidate_toml =
        previous_toml.replace("remote_asn = 65002", "remote_asn = 65002\nhold_time = 45");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let previous_peer = peer_config_from_toml(&previous_toml, "10.0.0.2");
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] modify".to_string()],
        ),
    );
    let peers = Arc::new(Mutex::new(vec![previous_peer]));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] modify".to_string()],
        ),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("hold_time = 45"));
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(response.committed_sections, vec!["[[neighbors]] modify"]);
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address.to_string(), "10.0.0.2");
    assert_eq!(peers[0].hold_time, Some(45));
}

#[tokio::test]
async fn static_neighbor_modify_persistence_failure_rolls_back_peer_and_snapshot() {
    let previous_toml = base_toml("");
    let candidate_toml =
        previous_toml.replace("remote_asn = 65002", "remote_asn = 65002\nhold_time = 45");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let previous_peer = peer_config_from_toml(&previous_toml, "10.0.0.2");
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] modify".to_string()],
        ),
    );
    let peers = Arc::new(Mutex::new(vec![previous_peer.clone()]));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] modify".to_string()],
        ),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(compensated(&err), ConfigTransactionApplyError::FailedPrecondition(message) if message == "persist failed"),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    let peers = peers.lock().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address, previous_peer.address);
    assert_eq!(peers[0].hold_time, previous_peer.hold_time);
}

/// A peer cannot see the undo of a label, so the error carries no compensation
/// marker. It can see the undo of an edit that rewrites its routes.
#[tokio::test]
async fn failed_publication_undoes_an_edit_in_place() {
    for (edit, seen) in [
        ("description = \"rack 1\"", false),
        ("remove_private_as = \"all\"", true),
    ] {
        failed_publication_undoes(edit, seen).await;
    }
}

async fn failed_publication_undoes(edit: &str, seen: bool) {
    let previous_toml = base_toml("");
    let modify = plan(
        RuntimeConfigTransactionStatus::Committable,
        vec!["[[neighbors]] modify".to_string()],
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let previous_peer = peer_config_from_toml(&previous_toml, "10.0.0.2");
    let peers = Arc::new(Mutex::new(vec![previous_peer.clone()]));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), modify.clone());
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        modify,
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let live = peers.clone();
    let fields = |peer: &PeerManagerNeighborConfig| {
        (
            peer.description.clone(),
            format!("{:?}", peer.remove_private_as),
        )
    };
    let before = fields(&previous_peer);
    let original = before.clone();
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        {
            staged.send(Ok(())).unwrap();
            let reply = commit.await.unwrap();
            assert_ne!(fields(&live.lock().await[0]), before);
            let _ = reply.send(ConfigPersistCommitOutcome::NotPublished(
                "persist failed".to_string(),
            ));
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: previous_toml
                .replace("remote_asn = 65002", &format!("remote_asn = 65002\n{edit}")),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    let error = if seen { compensated(&err) } else { &err };
    assert!(
        matches!(error, ConfigTransactionApplyError::FailedPrecondition(message) if message == "persist failed"),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    assert_eq!(fields(&peers.lock().await[0]), original);
}

/// A session can refuse an edit in place while its routes wait for the RIB.
/// That refuses a forward edit. An undo rebuilds the neighbor instead.
#[tokio::test]
async fn a_refused_undo_in_place_rebuilds_the_neighbor() {
    for undo in [false, true] {
        let config = peer_config_from_toml(&base_toml(""), "10.0.0.2");
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let edit = tokio::spawn(async move {
            hot_update_static_peer(&peer_tx, config, undo)
                .await
                .map_err(|error| format!("{error:?}"))
        });
        let Some(PeerManagerCommand::HotUpdatePeer { reply, .. }) = peer_rx.recv().await else {
            panic!("expected an edit in place");
        };
        let refusal = PeerLifecycleError::Precondition("routes wait".to_string());
        reply
            .send(OwnedHotUpdatePeerOutcome::RejectedNoEffect(refusal))
            .unwrap();
        if undo {
            let Some(PeerManagerCommand::ReconfigurePeer {
                config,
                undo: true,
                reply,
            }) = peer_rx.recv().await
            else {
                panic!("expected a rebuild");
            };
            assert!(reply.send(Ok(config)).is_ok());
        }
        let result = edit.await.unwrap();
        assert_eq!(result.is_ok(), undo, "{result:?}");
        assert!(peer_rx.recv().await.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn refused_undo_reports_the_rebuilt_neighbor_on_abort() {
    check_refused_undo_report(false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_undo_reports_the_rebuilt_neighbor_on_timeout() {
    check_refused_undo_report(true).await;
}

async fn check_refused_undo_report(timeout: bool) {
    let prior = base_toml("");
    let next = prior.replace(
        "remote_asn = 65002",
        "remote_asn = 65002\ngr_stale_routes_time = 200",
    );
    let snapshot = Arc::new(Mutex::new(prior.clone()));
    let modify = plan(
        RuntimeConfigTransactionStatus::Committable,
        vec!["[[neighbors]] modify".to_string()],
    );
    let (manager_tx, manager_rx) = mpsc::channel(8);
    let peers = Arc::new(Mutex::new(vec![peer_config_from_toml(&prior, "10.0.0.2")]));
    tokio::spawn(fake_snapshot_peer_manager(
        manager_rx,
        modify.clone(),
        snapshot.clone(),
        peers,
    ));
    let (peer_tx, rebuilds) = refuse_edits_in_place(manager_tx, 1);
    let (config_tx, config_rx) = mpsc::channel(8);
    let acks = tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = with_test_preloaded_plan(
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        ),
        modify,
        snapshot.clone(),
    );
    let applied = controller
        .clone()
        .apply(confirmed_dynamic_request(next, "deploy-1", 60))
        .await
        .unwrap();
    assert!(!applied.human_text.contains("rebuilt"));
    let check = |text: &str| {
        assert!(
            text.contains("10.0.0.2") && text.contains("in-place undo"),
            "{text}"
        );
        assert!(!text.contains("Route Refresh"), "{text}");
    };
    let reply = if timeout {
        tokio::time::sleep(Duration::from_secs(61)).await;
        drop(controller.deps.lock.acquire().await.unwrap());
        None
    } else {
        Some(
            controller
                .clone()
                .abort(proto::AbortConfigTransactionRequest {
                    confirm_id: "deploy-1".to_string(),
                })
                .await
                .unwrap(),
        )
    };
    assert_eq!(rebuilds.load(Ordering::SeqCst), 1);
    assert_snapshot_matches_config(&snapshot.lock().await, &prior);
    if let Some(reply) = reply {
        check(&reply.human_text);
    }
    check(
        &controller
            .status()
            .await
            .unwrap()
            .confirmation
            .unwrap()
            .human_text,
    );
    acks.abort();
}

/// Run a modify of one or two neighbors against a manager that refuses the
/// edits in place from number `refused_from` on. Returns the error and the
/// number of rebuilds that the manager was asked for.
async fn modify_with_refused_edits_in_place(
    edits: &[(&str, &str)],
    refused_from: usize,
) -> (ConfigTransactionApplyError, usize) {
    let previous_toml = base_toml("[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\n");
    let mut candidate_toml = previous_toml.clone();
    for (anchor, edit) in edits {
        candidate_toml = candidate_toml.replace(anchor, &format!("{anchor}\n{edit}"));
    }
    let modify = plan(
        RuntimeConfigTransactionStatus::Committable,
        vec!["[[neighbors]] modify".to_string()],
    );
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let peers = Arc::new(Mutex::new(vec![
        peer_config_from_toml(&previous_toml, "10.0.0.2"),
        peer_config_from_toml(&previous_toml, "10.0.0.3"),
    ]));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), modify.clone());
    let (manager_tx, manager_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        manager_rx,
        modify,
        snapshot_toml,
        peers,
    ));
    let (peer_tx, rebuilds) = refuse_edits_in_place(manager_tx, refused_from);
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted {
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        {
            staged.send(Ok(())).unwrap();
            if let Ok(reply) = commit.await {
                let _ = reply.send(ConfigPersistCommitOutcome::NotPublished(
                    "persist failed".to_string(),
                ));
            }
        }
    });
    let error = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();
    (error, rebuilds.load(Ordering::SeqCst))
}

fn refuse_edits_in_place(
    manager_tx: mpsc::Sender<PeerManagerCommand>,
    refused_from: usize,
) -> (mpsc::Sender<PeerManagerCommand>, Arc<AtomicUsize>) {
    let (peer_tx, mut peer_rx) = mpsc::channel(8);
    let rebuilds = Arc::new(AtomicUsize::new(0));
    let counted = rebuilds.clone();
    tokio::spawn(async move {
        let mut in_place = 0;
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::HotUpdatePeer { reply, .. } if in_place >= refused_from => {
                    let refusal = PeerLifecycleError::Precondition("routes wait".to_string());
                    let _ = reply.send(OwnedHotUpdatePeerOutcome::RejectedNoEffect(refusal));
                }
                command => {
                    in_place +=
                        usize::from(matches!(command, PeerManagerCommand::HotUpdatePeer { .. }));
                    if matches!(command, PeerManagerCommand::ReconfigurePeer { .. }) {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    manager_tx.send(command).await.unwrap();
                }
            }
        }
    });
    (peer_tx, rebuilds)
}

/// The peer sees the reset of an undo that had to rebuild its neighbor, so the
/// error carries the compensation marker even if the edit itself was unseen.
#[tokio::test]
async fn an_undo_that_rebuilds_a_neighbor_is_reported_as_compensated() {
    let edit = [("remote_asn = 65002", "gr_stale_routes_time = 200")];
    let (error, rebuilds) = modify_with_refused_edits_in_place(&edit, 1).await;
    assert_eq!(rebuilds, 1);
    compensated(&error);
}

/// An edit in place can be refused, so it runs before any session is reset.
#[tokio::test]
async fn a_refused_edit_in_place_resets_no_other_neighbor() {
    let edits = [
        ("remote_asn = 65002", "hold_time = 30"),
        ("remote_asn = 65003", "gr_stale_routes_time = 200"),
    ];
    let (error, rebuilds) = modify_with_refused_edits_in_place(&edits, 0).await;
    assert_eq!(rebuilds, 0, "{error:?}");
}

/// The error a transaction reported under the fully-compensated marker.
/// Panics when the error is unmarked: the failure followed a runtime change
/// a peer or the kernel saw, which a bare code would hide from the caller.
fn compensated(err: &ConfigTransactionApplyError) -> &ConfigTransactionApplyError {
    match err {
        ConfigTransactionApplyError::FullyCompensated(inner) => inner,
        other => panic!("expected a fully-compensated error, got {other:?}"),
    }
}

/// Run a `[[neighbors]] delete` of 10.0.0.3 whose publication fails after
/// the runtime delete. Returns the error and the fake peer table.
async fn run_static_neighbor_delete_publish_failure() -> (
    ConfigTransactionApplyError,
    String,
    String,
    Vec<PeerManagerNeighborConfig>,
) {
    let previous_toml = base_toml(
        r#"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#,
    );
    let candidate_toml = base_toml("");
    let delete_plan = || {
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] delete".to_string()],
        )
    };
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), delete_plan());
    let peers = Arc::new(Mutex::new(vec![
        peer_config_from_toml(&previous_toml, "10.0.0.2"),
        peer_config_from_toml(&previous_toml, "10.0.0.3"),
    ]));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        delete_plan(),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        {
            fail_publish(ack, "rename refused").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();
    let snapshot = snapshot_toml.lock().await.clone();
    let peers = peers.lock().await.clone();
    (err, snapshot, previous_toml, peers)
}

/// The delete stopped 10.0.0.3's session (a Cease to the peer) before the
/// rename failed; the executor re-added it. The final state is the prior
/// one, but the peer saw the teardown, so the status must not read as a
/// clean no-effect `FAILED_PRECONDITION`: it carries the shared
/// fully-compensated marker that neighbor CRUD uses.
#[tokio::test]
async fn static_neighbor_delete_publish_failure_reports_fully_compensated() {
    let (err, snapshot, previous_toml, peers) = run_static_neighbor_delete_publish_failure().await;

    assert!(
        matches!(&err, ConfigTransactionApplyError::FullyCompensated(inner)
            if matches!(**inner, ConfigTransactionApplyError::FailedPrecondition(ref m)
                if m == "rename refused")),
        "{err:?}"
    );
    let status = err.into_status();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        status.message(),
        "runtime effects were fully compensated; retry may repeat transient runtime changes: rename refused"
    );
    assert_eq!(
        status
            .metadata()
            .get("rustbgpd-runtime-config-outcome")
            .expect("compensated transaction carries the outcome trailer"),
        "fully-compensated"
    );
    assert_snapshot_matches_config(&snapshot, &previous_toml);
    let addresses: Vec<String> = peers.iter().map(|peer| peer.address.to_string()).collect();
    assert_eq!(
        addresses,
        ["10.0.0.2", "10.0.0.3"],
        "the deleted peer is re-added"
    );
}

/// A static-neighbor failure before any peer changed stays a bare refusal:
/// the staged snapshot is restored, no session was touched, and a retry is
/// safe.
#[tokio::test]
async fn static_neighbor_failure_before_any_peer_change_has_no_marker() {
    let previous_toml = base_toml("");
    let candidate_toml = base_toml(
        r#"
[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
"#,
    );
    let add_plan = || {
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        )
    };
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), add_plan());
    // The fake already holds 10.0.0.4, so the first add is refused.
    let peers = Arc::new(Mutex::new(vec![peer_config_from_toml(
        &candidate_toml,
        "10.0.0.4",
    )]));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        add_plan(),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(8);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("already exists")),
        "{err:?}"
    );
    let status = err.into_status();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status
            .metadata()
            .get("rustbgpd-runtime-config-outcome")
            .is_none()
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Discarded)
    );
}

/// The executor runs every add before any delete, so a delete that fails
/// always follows the add: the add's session started, the rollback removes
/// it again, and the error is marked as fully compensated.
#[tokio::test]
async fn static_neighbor_failure_after_an_add_rolls_back_the_add_and_snapshot() {
    let previous_toml = base_toml(
        r#"
[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
"#,
    );
    let candidate_toml = base_toml(
        r#"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#,
    );
    let sections = vec![
        "[[neighbors]] add".to_string(),
        "[[neighbors]] delete".to_string(),
    ];
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            sections.clone(),
        ),
    );
    // 10.0.0.4 is missing from the runtime, so its delete fails.
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(RuntimeConfigTransactionStatus::Committable, sections),
        snapshot_toml.clone(),
        peers.clone(),
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(8);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(compensated(&err), ConfigTransactionApplyError::FailedPrecondition(message)
            if message.contains("10.0.0.4") && message.contains("not found")),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    assert!(
        peers.lock().await.is_empty(),
        "the rollback must delete the added 10.0.0.3 again"
    );
    // The candidate was staged before the batch began; the failure must
    // discard that stage along with the add.
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Discarded)
    );
}

#[tokio::test]
async fn apply_commits_fib_full_set_after_persist_ack() {
    let original = table("edge", 1000);
    let replacement = custom_protocol_table();
    let fib_state = Arc::new(Mutex::new(vec![original.clone()]));
    let staged = Arc::new(Mutex::new(vec![snapshot(&original)]));
    let current = Arc::new(Mutex::new(fib_config(&original)));
    let internal_tx = spawn_typed_transaction_manager_with_current(
        current.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[fib_tables]]".to_string()],
        ),
    );

    let (fib_tx, fib_rx) = mpsc::channel(8);
    tokio::spawn(fake_fib_actor(fib_rx, fib_state.clone(), None));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[fib_tables]]".to_string()],
        ),
        staged.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(rustbgpd_api::peer_types::ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            assert!(candidate_toml.contains("config_epoch = 1"));
            assert!(candidate_toml.contains("name = \"core\""));
            assert!(
                candidate_toml.contains("protocol = 201"),
                "non-default protocol must reach the committed document: {candidate_toml}"
            );
            ack.accept().await;
        }
    });

    let response = apply_config_transaction_with_internal(
        deps(
            Some(fib_tx),
            peer_tx,
            Some(config_tx),
            vec![original.clone()],
        ),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: base_toml(
                r#"
[[fib_tables]]
name = "core"
table_id = 1001
metric = 200
protocol = 201
families = ["ipv4_unicast"]
"#,
            ),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: "deploy-1".to_string(),
            comment: "commit FIB".to_string(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(response.committed_sections, vec!["[[fib_tables]]"]);
    assert!(response.runtime_snapshot_token.starts_with("kv1:"));
    assert_eq!(*fib_state.lock().await, vec![replacement.clone()]);
    assert_eq!(current.lock().await.fib_tables, vec![replacement]);
    assert_eq!(*staged.lock().await, vec![snapshot(&original)]);
}

#[tokio::test]
async fn persistence_rejection_rolls_back_fib_transaction() {
    let original = table("edge", 1000);
    let fib_state = Arc::new(Mutex::new(vec![original.clone()]));
    let staged = Arc::new(Mutex::new(vec![snapshot(&original)]));
    let prior = fib_config(&original);
    let current = Arc::new(Mutex::new(prior.clone()));
    let internal_tx = spawn_typed_transaction_manager_with_current(
        current.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[fib_tables]]".to_string()],
        ),
    );

    let (fib_tx, fib_rx) = mpsc::channel(8);
    tokio::spawn(fake_fib_actor(fib_rx, fib_state.clone(), None));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[fib_tables]]".to_string()],
        ),
        staged.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Some(rustbgpd_api::peer_types::ConfigEvent::ConfigTransactionCommitted {
            ack: Some(ack),
            ..
        }) = config_rx.recv().await
        {
            fail_publish(ack, "persist failed").await;
        }
    });

    let err = apply_config_transaction_with_internal(
        deps(
            Some(fib_tx),
            peer_tx,
            Some(config_tx),
            vec![original.clone()],
        ),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: base_toml(
                r#"
[[fib_tables]]
name = "core"
table_id = 1001
metric = 200
families = ["ipv4_unicast"]
"#,
            ),
            expected_runtime_snapshot_token: "kv1:old:1".to_string(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(compensated(&err), ConfigTransactionApplyError::FailedPrecondition(message) if message == "persist failed"),
        "{err:?}"
    );
    assert_eq!(*fib_state.lock().await, vec![original.clone()]);
    assert_eq!(*staged.lock().await, vec![snapshot(&original)]);
    assert_eq!(*current.lock().await, prior);
}

#[tokio::test]
async fn fib_stage_rejection_precedes_reconciler_and_persistence() {
    let edge = table("edge", 1000);
    let core = table("core", 1001);
    let (fib_tx, mut fib_rx) = mpsc::channel(4);
    let fib_task = tokio::spawn(async move {
        let Some(FibRuntimeCommand::GetTables { reply }) = fib_rx.recv().await else {
            panic!("FIB stage ordering must read the prior first");
        };
        reply.send(vec![edge]).unwrap();
        assert!(
            fib_rx.recv().await.is_none(),
            "stage rejection must precede typed FIB replacement"
        );
    });
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let Some(InternalCommand::StageTransactionConfig { reply, .. }) = internal_rx.recv().await
        else {
            panic!("transaction must stage its full snapshot");
        };
        reply
            .send(Err(ConfigTransactionApplyError::InvalidArgument(
                "stage rejected".to_string(),
            )))
            .unwrap();
    });
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));
    let deps = deps(
        Some(fib_tx),
        mpsc::channel(1).0,
        Some(config_tx.clone()),
        Vec::new(),
    );
    let error = commit_fib_transaction(
        &deps,
        &internal_tx,
        &config_tx,
        "candidate".to_string(),
        fib_config(&core),
        "next".to_string(),
        proto::UpdateGroupImpactPlan::default(),
        &RuntimeConfigMutationProgress::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error.error,
        ConfigTransactionApplyError::InvalidArgument(_)
    ));
    drop(deps);
    drop(config_tx);
    fib_task.await.unwrap();
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Discarded),
        "a rejected typed stage must discard the staged candidate, never publish it"
    );
}

#[tokio::test]
async fn fib_ack_loss_is_ambiguous_but_restores_tables_and_raw_snapshot() {
    let edge = table("edge", 1000);
    let core = table("core", 1001);
    let fib_state = Arc::new(Mutex::new(vec![edge.clone()]));
    let current = Arc::new(Mutex::new(fib_config(&edge)));
    let prior = current.lock().await.clone();
    let (fib_tx, fib_rx) = mpsc::channel(8);
    tokio::spawn(fake_fib_actor(fib_rx, fib_state.clone(), None));
    let internal_tx = spawn_typed_transaction_manager_with_current(
        current.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[fib_tables]]".to_string()],
        ),
    );
    let (config_tx, mut config_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        else {
            panic!("FIB transaction must use the full-config persistence seam")
        };
        lose_commit_ack(ack).await;
    });
    let deps = deps(
        Some(fib_tx),
        mpsc::channel(1).0,
        Some(config_tx.clone()),
        vec![edge.clone()],
    );
    let failure = commit_fib_transaction(
        &deps,
        &internal_tx,
        &config_tx,
        "candidate".to_string(),
        fib_config(&core),
        "next".to_string(),
        proto::UpdateGroupImpactPlan::default(),
        &RuntimeConfigMutationProgress::default(),
    )
    .await
    .unwrap_err();
    assert!(failure.fence_reason.is_some());
    assert_eq!(*fib_state.lock().await, vec![core]);
    assert_ne!(*current.lock().await, prior);
}

#[test]
fn fib_errors_map_to_apply_errors() {
    assert_eq!(
        fib_error_to_apply_error(FibTableControlError::Unavailable("busy".to_string())),
        ConfigTransactionApplyError::Unavailable("busy".to_string())
    );
    let restored = FibTableControlError::FullyCompensated(Box::new(
        FibTableControlError::FailedPrecondition("no file".to_string()),
    ));
    assert_eq!(
        fib_error_to_apply_error(restored),
        ConfigTransactionApplyError::FailedPrecondition("no file".to_string()).fully_compensated()
    );
}

#[test]
fn apply_response_preserves_the_accepted_plan_impact_exactly() {
    let impact = proto::UpdateGroupImpactPlan {
        schema_version: 1,
        capacity_class: "within_mixed".to_string(),
        capacity_basis: "fixture".to_string(),
        ..proto::UpdateGroupImpactPlan::default()
    };
    let response = committable_response(
        "after".to_string(),
        vec!["[policy]".to_string()],
        "committed".to_string(),
        Some(impact.clone()),
    );
    assert_eq!(response.update_group_impact, Some(impact));
}

fn update_group_equivalence_toml(candidate: bool) -> String {
    let peer_groups = if candidate {
        r#"
[peer_groups.ga]
export_policy_chain = ["new-shared"]
[peer_groups.gb]
export_policy_chain = ["b-private"]
[peer_groups.gc]
export_policy_chain = ["new-shared"]
[peer_groups.gd]
export_policy_chain = ["stable"]
[peer_groups.ge]
export_policy_chain = ["stable"]
"#
    } else {
        r#"
[peer_groups.ga]
export_policy_chain = ["old-shared"]
[peer_groups.gb]
export_policy_chain = ["old-shared"]
[peer_groups.gc]
export_policy_chain = ["c-distinct"]
[peer_groups.gd]
export_policy_chain = ["d-private"]
[peer_groups.ge]
export_policy_chain = ["stable"]
"#
    };
    tier_transaction_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.neighbor_sets.peer-context]
addresses = ["10.0.0.12"]

[policy.definitions.old-shared]
default_action = "permit"

[policy.definitions.c-distinct]
default_action = "deny"

[policy.definitions.d-private]
default_action = "permit"
[[policy.definitions.d-private.statements]]
match_neighbor_set = "peer-context"
action = "deny"

[policy.definitions.stable]
default_action = "permit"
[[policy.definitions.stable.statements]]
prefix = "203.0.113.0/24"
action = "deny"

[policy.definitions.new-shared]
default_action = "permit"
[[policy.definitions.new-shared.statements]]
prefix = "198.51.100.0/24"
action = "deny"

[policy.definitions.b-private]
default_action = "permit"
[[policy.definitions.b-private.statements]]
match_neighbor_set = "peer-context"
action = "deny"

{peer_groups}

[[neighbors]]
address = "10.0.0.11"
remote_asn = 65001
families = ["ipv4_unicast", "ipv6_unicast"]
peer_group = "ga"

[[neighbors]]
address = "10.0.0.12"
remote_asn = 65001
families = ["ipv4_unicast", "ipv6_unicast"]
peer_group = "gb"

[[neighbors]]
address = "10.0.0.13"
remote_asn = 65001
families = ["ipv4_unicast", "ipv6_unicast"]
peer_group = "gc"

[[neighbors]]
address = "10.0.0.14"
remote_asn = 65001
families = ["ipv4_unicast", "ipv6_unicast"]
peer_group = "gd"

[[neighbors]]
address = "10.0.0.15"
remote_asn = 65001
families = ["ipv4_unicast", "ipv6_unicast"]
peer_group = "ge"
"#
    ))
}

async fn query_real_update_group_snapshot(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
) -> rustbgpd_rib::UpdateGroupSnapshot {
    let (reply, receive) = oneshot::channel();
    rib_tx
        .send(rustbgpd_rib::RibUpdate::QueryUpdateGroupSnapshot { reply })
        .await
        .expect("real RIB must accept update-group snapshot query");
    receive
        .await
        .expect("real RIB must return update-group snapshot")
}

fn candidate_state_for_peer(
    impact: &rustbgpd_rib::UpdateGroupImpactPlan,
    peer: std::net::IpAddr,
) -> rustbgpd_rib::PlannedGroupability {
    let mut states = impact
        .entries
        .iter()
        .filter(|row| row.peer == peer.into())
        .map(|row| &row.candidate);
    let first = states
        .next()
        .expect("peer must have at least one planned family")
        .clone();
    assert!(
        states.all(|state| state == &first),
        "one candidate state across peer families"
    );
    first
}

fn planned_families(
    impact: &rustbgpd_rib::UpdateGroupImpactPlan,
    peer: std::net::IpAddr,
) -> BTreeSet<(u16, u8)> {
    impact
        .entries
        .iter()
        .filter(|row| row.peer == peer.into())
        .map(|row| (row.afi, row.safi))
        .collect()
}

fn planned_group_id(state: &rustbgpd_rib::PlannedGroupability) -> Option<&str> {
    match state {
        rustbgpd_rib::PlannedGroupability::Group { id } => Some(id),
        _ => None,
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the end-to-end oracle keeps the real plan, apply, persistence, RIB, and re-plan assertions in one auditable scenario"
)]
async fn config_transaction_plan_matches_real_post_apply_update_groups() {
    use rustbgpd_rib::{PlannedGroupability, UpdateGroupClassification, UpdateGroupImpactRollup};
    use rustbgpd_wire::{Afi, Safi};

    let current_toml = update_group_equivalence_toml(false);
    let candidate_toml = update_group_equivalence_toml(true);
    let current = Config::load_toml_with_diagnostics(&current_toml, "current parity config")
        .expect("current parity config must parse");
    let resolved = current
        .resolved_neighbors()
        .expect("current parity neighbors must resolve");
    assert_eq!(resolved.len(), 5);

    let (rib_tx, rib_rx) = mpsc::channel(128);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_manager =
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let rib_task = tokio::spawn(rib_manager.run());

    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current.clone(),
    );

    let mut session_acks = BTreeMap::new();
    let mut outbound_receivers = Vec::new();
    for (index, neighbor) in resolved.into_iter().enumerate() {
        let peer = PeerId::from_addr(neighbor.transport_config.remote_addr.ip());
        let session_id = u64::try_from(index + 1).unwrap();
        session_acks.insert(
            peer,
            peer_manager.install_established_policy_test_peer(neighbor.clone(), session_id),
        );
        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        rib_tx
            .send(rustbgpd_rib::RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id,
                peer_asn: neighbor.transport_config.peer.remote_asn,
                peer_router_id: std::net::Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: neighbor.export_policy,
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
                is_ebgp: false,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: Vec::new(),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            })
            .await
            .expect("real RIB must accept PeerUp");
        let initial = outbound_rx
            .recv()
            .await
            .expect("real RIB must emit initial EoR");
        assert!(initial.announce.is_empty());
        assert_eq!(initial.withdraw.len(), 0);
        assert_eq!(
            initial
                .end_of_rib
                .iter()
                .map(|(afi, safi)| (*afi as u16, *safi as u8))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([(1, 1), (2, 1)])
        );
        outbound_receivers.push(outbound_rx);
    }
    let peer_task = tokio::spawn(peer_manager.run());

    let before = query_real_update_group_snapshot(&rib_tx).await;
    assert_eq!(before.peers.len(), 5, "all real PeerUp rows are visible");

    let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
        .await
        .expect("real PlanConfigTransaction flow must succeed");
    assert_eq!(planned.status, RuntimeConfigTransactionStatus::Committable);
    let committed_candidate_toml = planned
        .committed_candidate
        .as_ref()
        .expect("committable plan carries the exact committed candidate")
        .as_str()
        .to_string();
    assert_eq!(planned.update_group_impact.entries.len(), 10);
    assert_eq!(
        planned.update_group_impact.rollup,
        UpdateGroupImpactRollup {
            affected_peers: 4,
            affected_families: 8,
            no_op: 2,
            regroup: 4,
            shared_migration: 2,
            private_resync: 2,
            indeterminate: 0,
            projected_shared_groups: 2,
            projected_private_views: 1,
            local_resyncs: 8,
            remote_route_refreshes: 0,
        }
    );
    assert!(
        planned
            .update_group_impact
            .entries
            .iter()
            .all(|row| !row.remote_route_refresh)
    );

    let peers = (11_u8..=15)
        .map(|last| std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last)))
        .collect::<Vec<_>>();
    let expected_transitions = [
        "regroup",
        "private_resync",
        "regroup",
        "shared_migration",
        "no_op",
    ];
    for (&peer, expected) in peers.iter().zip(expected_transitions) {
        let rows = planned
            .update_group_impact
            .entries
            .iter()
            .filter(|row| row.peer == peer.into())
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.transition == expected));
        assert_eq!(
            planned_families(&planned.update_group_impact, peer),
            BTreeSet::from([(1, 1), (2, 1)])
        );
    }

    let peer_a = candidate_state_for_peer(&planned.update_group_impact, peers[0]);
    let peer_b = candidate_state_for_peer(&planned.update_group_impact, peers[1]);
    let peer_c = candidate_state_for_peer(&planned.update_group_impact, peers[2]);
    let peer_d = candidate_state_for_peer(&planned.update_group_impact, peers[3]);
    let peer_e = candidate_state_for_peer(&planned.update_group_impact, peers[4]);
    assert_eq!(planned_group_id(&peer_a), planned_group_id(&peer_c));
    assert_eq!(planned_group_id(&peer_d), planned_group_id(&peer_e));
    assert_ne!(planned_group_id(&peer_a), planned_group_id(&peer_d));
    let planned_private_fingerprint = match &peer_b {
        PlannedGroupability::Private {
            reason,
            fingerprint,
        } => {
            assert_eq!(reason, "policy_peer_context");
            fingerprint.clone()
        }
        other => panic!("peer B must plan private, got {other:?}"),
    };

    let persisted = Arc::new(Mutex::new(None));
    let persisted_task = Arc::clone(&persisted);
    let (config_tx, mut config_rx) = mpsc::channel(4);
    let persist_task = tokio::spawn(async move {
        let event = config_rx
            .recv()
            .await
            .expect("ApplyConfigTransaction must persist the candidate");
        let ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        } = event
        else {
            panic!("expected persisted config transaction event");
        };
        *persisted_task.lock().await = Some(candidate_toml);
        ack.accept().await;
    });

    let expected_apply_impact =
        rustbgpd_api::update_group_impact_to_proto(planned.update_group_impact.clone());
    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: planned.runtime_snapshot_token.clone(),
            client_request_id: "plan-apply-parity".to_string(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .expect("real ApplyConfigTransaction flow must succeed");
    persist_task.await.unwrap();
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(response.update_group_impact, Some(expected_apply_impact));
    assert_eq!(
        persisted.lock().await.as_deref(),
        Some(committed_candidate_toml.as_str())
    );

    let after = query_real_update_group_snapshot(&rib_tx).await;
    let live = after
        .peers
        .iter()
        .map(|row| (row.peer, row))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(live.len(), 5);

    for &peer in &peers {
        let row = live[&PeerId::from_addr(peer)];
        assert_eq!(
            row.input
                .sendable_families
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            planned_families(&planned.update_group_impact, peer),
            "planned family rows must match the real negotiated snapshot"
        );
    }

    for &peer in &[peers[0], peers[2], peers[3], peers[4]] {
        assert!(matches!(
            live[&PeerId::from_addr(peer)].classification,
            UpdateGroupClassification::Groupable(_)
        ));
        assert!(
            live[&PeerId::from_addr(peer)]
                .runtime_membership
                .starts_with("group:")
        );
    }
    assert_eq!(
        live[&PeerId::from_addr(peers[1])].classification.reason(),
        Some("policy_peer_context")
    );
    assert_eq!(
        live[&PeerId::from_addr(peers[1])].runtime_membership,
        "policy_peer_context"
    );
    assert_eq!(
        planned_private_fingerprint,
        format!("{:?}", live[&PeerId::from_addr(peers[1])].input),
        "planned private fingerprint must equal the real post-apply classifier input"
    );

    for receiver in &mut outbound_receivers {
        assert!(!receiver.is_closed(), "real RIB outbound stream stays live");
        while receiver.try_recv().is_ok() {}
    }

    for left in 0..peers.len() {
        for right in (left + 1)..peers.len() {
            let left_plan = candidate_state_for_peer(&planned.update_group_impact, peers[left]);
            let right_plan = candidate_state_for_peer(&planned.update_group_impact, peers[right]);
            if let (Some(left_id), Some(right_id)) =
                (planned_group_id(&left_plan), planned_group_id(&right_plan))
            {
                assert_eq!(
                    left_id == right_id,
                    live[&PeerId::from_addr(peers[left])].runtime_membership
                        == live[&PeerId::from_addr(peers[right])].runtime_membership,
                    "plan-local group equality must equal real runtime partition equality"
                );
            }
        }
    }

    let live_shared_groups = live
        .values()
        .filter(|row| matches!(row.classification, UpdateGroupClassification::Groupable(_)))
        .map(|row| row.runtime_membership.as_str())
        .collect::<BTreeSet<_>>();
    let live_private_views = live
        .values()
        .filter(|row| row.classification.reason().is_some())
        .count();
    assert_eq!(live_shared_groups.len(), 2);
    assert_eq!(live_private_views, 1);
    assert_eq!(
        u32::try_from(live_shared_groups.len()).unwrap(),
        planned.update_group_impact.rollup.projected_shared_groups
    );
    assert_eq!(
        u32::try_from(live_private_views).unwrap(),
        planned.update_group_impact.rollup.projected_private_views
    );

    for (index, peer) in peers.iter().enumerate() {
        let acks = &session_acks[&PeerId::from_addr(*peer)];
        if index < 4 {
            assert_eq!(acks.state_queries(), 1, "changed peer {peer}");
            assert_eq!(acks.export_updates(), 1, "changed peer {peer}");
        } else {
            assert_eq!(acks.state_queries(), 0, "stable peer {peer}");
            assert_eq!(acks.export_updates(), 0, "stable peer {peer}");
        }
        assert_eq!(acks.import_updates(), 0, "export-only peer {peer}");
        assert_eq!(acks.route_refreshes(), 0, "export-only peer {peer}");
    }

    let replanned = plan_candidate(&peer_tx, committed_candidate_toml, String::new(), true)
        .await
        .expect("re-plan of the committed candidate must succeed");
    assert_eq!(replanned.status, RuntimeConfigTransactionStatus::Noop);
    assert_eq!(replanned.update_group_impact.entries.len(), 10);
    assert!(
        replanned
            .update_group_impact
            .entries
            .iter()
            .all(|row| row.transition == "no_op")
    );
    assert_eq!(
        replanned.update_group_impact.rollup,
        UpdateGroupImpactRollup {
            no_op: 10,
            projected_shared_groups: 2,
            projected_private_views: 1,
            ..UpdateGroupImpactRollup::default()
        }
    );

    drop(peer_tx);
    peer_task.await.unwrap();
    for (peer, acks) in &session_acks {
        tokio::time::timeout(std::time::Duration::from_secs(1), acks.wait_for_exit())
            .await
            .unwrap_or_else(|_| panic!("Established test session {peer} did not exit"));
    }
    drop(rib_tx);
    rib_task.await.unwrap();
    drop(outbound_receivers);
}

const HETEROGENEOUS_UPDATE_GROUP_TOML: &str = r#"
policy = { definitions = { old-shared = { default_action = "permit" }, new-shared = { default_action = "permit", statements = [{ prefix = "198.51.100.0/24", action = "deny" }] } } }
peer_groups = { changed = { export_policy_chain = ["CHANGED_POLICY"] } }
neighbors = [
  { address = "10.0.0.11", remote_asn = 65002, peer_group = "changed" },
  { address = "10.0.0.12", remote_asn = 65001, peer_group = "changed" },
  { address = "10.0.0.13", remote_asn = 65001, route_reflector_client = true, peer_group = "changed" },
  { address = "10.0.0.14", remote_asn = 65001, route_reflector_client = true, orr_vantage = "192.0.2.14" },
  { address = "10.0.0.15", remote_asn = 65003, add_path = { send = true, send_max = 4 } },
]
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one oracle joins plan and live RIB")]
async fn config_transaction_plan_matches_real_post_apply_heterogeneous_update_groups() {
    use rustbgpd_rib::{PlannedGroupability, UpdateGroupImpactRollup};
    use rustbgpd_wire::{Afi, Safi};

    let current_toml = tier_transaction_test_config(
        &HETEROGENEOUS_UPDATE_GROUP_TOML.replace("CHANGED_POLICY", "old-shared"),
    );
    let candidate_toml = tier_transaction_test_config(
        &HETEROGENEOUS_UPDATE_GROUP_TOML.replace("CHANGED_POLICY", "new-shared"),
    );
    let current = Config::load_toml_with_diagnostics(&current_toml, "heterogeneous current")
        .expect("heterogeneous current config must parse");
    let resolved = current
        .resolved_neighbors()
        .expect("heterogeneous current neighbors must resolve");
    let peers = resolved
        .iter()
        .map(|row| row.transport_config.remote_addr.ip())
        .collect::<Vec<_>>();
    let expected_peers = (11..=15)
        .map(|last| std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last)))
        .collect::<Vec<_>>();
    assert_eq!(peers, expected_peers);
    let (rib_tx, rib_rx) = mpsc::channel(128);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current.clone(),
    );

    let mut session_acks = BTreeMap::new();
    let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
    for (index, neighbor) in resolved.into_iter().enumerate() {
        let peer = PeerId::from_addr(neighbor.transport_config.remote_addr.ip());
        let session_id = u64::try_from(index + 1).unwrap();
        session_acks.insert(
            peer,
            peer_manager.install_established_policy_test_peer(neighbor.clone(), session_id),
        );
        // Production PeerUp negotiated-state fixture; wire OPEN is out of scope.
        let add_path = (index == 4).then_some(vec![((Afi::Ipv4, Safi::Unicast), 4)]);
        rib_tx
            .send(rustbgpd_rib::RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id,
                peer_asn: neighbor.transport_config.peer.remote_asn,
                peer_router_id: std::net::Ipv4Addr::UNSPECIFIED,
                outbound_tx: outbound_tx.clone(),
                export_policy: neighbor.export_policy,
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                is_ebgp: neighbor.transport_config.peer.remote_asn != current.global.asn,
                route_reflector_client: neighbor.transport_config.route_reflector_client,
                sole_neighbor: false,
                orr_vantage: neighbor.transport_config.orr_vantage,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: add_path.clone().unwrap_or_default(),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            })
            .await
            .expect("real RIB must accept heterogeneous PeerUp");
    }
    let peer_task = tokio::spawn(peer_manager.run());
    let before = query_real_update_group_snapshot(&rib_tx).await;
    assert_eq!(before.peers.len(), 5, "all heterogeneous peers are live");
    while outbound_rx.try_recv().is_ok() {}
    let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
        .await
        .expect("heterogeneous plan must succeed");
    assert_eq!(planned.status, RuntimeConfigTransactionStatus::Committable);
    let committed_candidate_toml = planned
        .committed_candidate
        .as_ref()
        .expect("committable plan carries the exact committed candidate")
        .as_str()
        .to_string();
    let impact = &planned.update_group_impact;
    assert_eq!(impact.entries.len(), 5);
    assert_eq!(
        impact.rollup,
        UpdateGroupImpactRollup {
            affected_peers: 3,
            affected_families: 3,
            no_op: 2,
            regroup: 3,
            projected_shared_groups: 3,
            projected_private_views: 2,
            local_resyncs: 3,
            ..UpdateGroupImpactRollup::default()
        }
    );
    for (index, peer) in peers.iter().enumerate() {
        let rows = impact
            .entries
            .iter()
            .filter(|row| row.peer == (*peer).into())
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].afi, rows[0].safi), (1, 1));
        assert_eq!(
            rows[0].transition,
            if index < 3 { "regroup" } else { "no_op" }
        );
    }
    let candidates = peers
        .iter()
        .map(|peer| candidate_state_for_peer(impact, *peer))
        .collect::<Vec<_>>();
    assert_eq!(
        candidates[..3]
            .iter()
            .map(|state| planned_group_id(state).unwrap().to_string())
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    let private_fingerprints = peers[3..]
        .iter()
        .zip(["orr_vantage", "add_path_send"])
        .zip(&candidates[3..])
        .map(|((peer, expected_reason), state)| match state {
            PlannedGroupability::Private {
                reason,
                fingerprint,
            } => {
                assert_eq!(reason, expected_reason);
                (*peer, fingerprint.clone())
            }
            other => panic!("{peer} must plan private, got {other:?}"),
        })
        .collect::<BTreeMap<_, _>>();

    let (config_tx, config_rx) = mpsc::channel(4);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    apply_config_transaction_with_internal(
        deps(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: planned.runtime_snapshot_token.clone(),
            client_request_id: "heterogeneous-plan-live-parity".to_string(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        },
        internal_tx,
    )
    .await
    .expect("heterogeneous apply must succeed");
    ack_task.await.unwrap();
    while outbound_rx.try_recv().is_ok() {}

    let after = query_real_update_group_snapshot(&rib_tx).await;
    let live = after
        .peers
        .iter()
        .map(|row| (row.peer, row))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        live.values()
            .filter(|row| row.classification.reason().is_none())
            .map(|row| row.runtime_membership.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    for (peer, reason) in peers[3..].iter().zip(["orr_vantage", "add_path_send"]) {
        assert_eq!(
            live[&PeerId::from_addr(*peer)].classification.reason(),
            Some(reason)
        );
        assert_eq!(
            private_fingerprints[peer],
            format!("{:?}", live[&PeerId::from_addr(*peer)].input)
        );
    }
    for left in 0..peers.len() {
        for right in (left + 1)..peers.len() {
            assert_eq!(
                candidates[left] == candidates[right],
                live[&PeerId::from_addr(peers[left])].runtime_membership
                    == live[&PeerId::from_addr(peers[right])].runtime_membership,
                "planned equality must exactly match live partition equality"
            );
        }
    }
    for (index, peer) in peers.iter().enumerate() {
        let acks = &session_acks[&PeerId::from_addr(*peer)];
        assert_eq!(acks.state_queries(), u32::from(index < 3));
        assert_eq!(acks.export_updates(), u32::from(index < 3));
        assert_eq!((acks.import_updates(), acks.route_refreshes()), (0, 0));
    }

    let replanned = plan_candidate(&peer_tx, committed_candidate_toml, String::new(), true)
        .await
        .expect("re-plan of the committed candidate must succeed");
    assert_eq!(replanned.status, RuntimeConfigTransactionStatus::Noop);
    assert!(
        replanned
            .update_group_impact
            .entries
            .iter()
            .all(|row| row.transition == "no_op")
    );
    assert_eq!(
        replanned.update_group_impact.rollup,
        UpdateGroupImpactRollup {
            no_op: 5,
            projected_shared_groups: 3,
            projected_private_views: 2,
            ..UpdateGroupImpactRollup::default()
        }
    );

    drop(peer_tx);
    peer_task.await.unwrap();
    for (peer, acks) in &session_acks {
        tokio::time::timeout(std::time::Duration::from_secs(1), acks.wait_for_exit())
            .await
            .unwrap_or_else(|_| panic!("Established test session {peer} did not exit"));
    }
    drop(rib_tx);
    rib_task.await.unwrap();
}
// -----------------------------------------------------------------
// Recorded config history + rollback (Junos `rollback N`)
// -----------------------------------------------------------------

/// Red proof: removing the public snapshot barrier, sending the private
/// command first, cloning a replacement snapshot, or routing through the
/// public TOML planner breaks the ordering and pointer assertions below.
#[tokio::test]
async fn preloaded_plan_waits_for_public_barrier_and_carries_same_arc() {
    let config = Config::load_toml_with_diagnostics(&base_toml(""), "barrier test").unwrap();
    let snapshot = AcceptedConfigSnapshot::from_config_for_test(config);
    let (peer_tx, mut peer_rx) = mpsc::channel(2);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx, None, Vec::new()),
        BgpMetrics::new(),
    )
    .with_preloaded_planner(internal_tx);
    let planned_snapshot = snapshot.clone();
    let task = tokio::spawn(async move {
        controller
            .plan_preloaded_snapshot(
                planned_snapshot,
                Some("expected-token".to_string()),
                None,
                false,
            )
            .await
    });

    let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = peer_rx.recv().await else {
        panic!("public runtime snapshot barrier must be first");
    };
    assert!(
        matches!(
            internal_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "private preloaded planning must wait for the public barrier reply"
    );
    reply
        .send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
            toml: snapshot.normalized_toml().to_string(),
            rpol_files: Vec::new(),
            rpol: snapshot.config_ref().policy.rpol.clone(),
        }))
        .unwrap();
    let command = internal_rx.recv().await.unwrap();
    let InternalCommand::PlanAcceptedTransactionConfig {
        snapshot: received,
        expected_runtime_snapshot_token,
        reply,
        ..
    } = command
    else {
        panic!("private lane must receive a preloaded plan command");
    };
    assert!(Arc::ptr_eq(&snapshot, &received));
    assert_eq!(
        expected_runtime_snapshot_token.as_deref(),
        Some("expected-token")
    );
    reply
        .send(Ok(PlannedTransactionConfig {
            plan: plan(RuntimeConfigTransactionStatus::Noop, Vec::new()),
            candidate: Box::new(received.config()),
        }))
        .unwrap();
    assert_eq!(
        task.await.unwrap().unwrap().plan.status,
        RuntimeConfigTransactionStatus::Noop
    );
}

/// Controller wired with a real on-disk history dir and the dynamic
/// snapshot harness. Returns (controller, live runtime snapshot).
fn rollback_controller(
    history_dir: &std::path::Path,
    journal_path: Option<std::path::PathBuf>,
    current_toml: String,
) -> (
    ConfigTransactionController,
    Arc<Mutex<String>>,
    tokio::task::JoinHandle<()>,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(history_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let snapshot_toml = Arc::new(Mutex::new(current_toml.clone()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let (config_tx, config_rx) = mpsc::channel(8);
    let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
    let config_path = history_dir.join("runtime.toml");
    std::fs::write(&config_path, current_toml).unwrap();
    let launch = journal_path
        .as_ref()
        .map(|_| crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap());
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let internal_tx = spawn_typed_transaction_manager(
        snapshot_toml.clone(),
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
    );
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: journal_path,
            config_history_dir: Some(history_dir.to_path_buf()),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx);
    let controller = launch.map_or(controller.clone(), |launch| {
        controller.with_confirm_v3_launch(launch)
    });
    (controller, snapshot_toml, ack_task)
}

fn record_v2_history(dir: &std::path::Path, toml: &str) -> Arc<AcceptedConfigSnapshot> {
    let snapshot = AcceptedConfigSnapshot::from_config_for_test(
        Config::load_toml_with_diagnostics(toml, "v2 history test").unwrap(),
    );
    crate::config_history::record_accepted(dir, &snapshot).unwrap();
    snapshot
}

/// The preview must not enter the apply path, append history, or create
/// confirmation authority even when the retained plan is committable.
#[tokio::test]
async fn rollback_preview_is_read_only_and_matches_rollback_plan() {
    let dir = tempfile::tempdir().unwrap();
    let previous = base_toml("");
    let current = dynamic_candidate_toml();
    record_v2_history(dir.path(), &previous);
    record_v2_history(dir.path(), &current);
    let journal = dir.path().join("confirm.json");
    let (controller, runtime, ack_task) =
        rollback_controller(dir.path(), Some(journal.clone()), current.clone());
    let history = controller.history().unwrap();
    let runtime_file = std::fs::read(dir.path().join("runtime.toml")).unwrap();
    let result = controller.preview_rollback(1).await.unwrap();
    assert_eq!(result.status, RuntimeConfigTransactionStatus::Committable);
    assert_eq!(result.supported_sections, vec!["[[dynamic_neighbors]]"]);
    assert_snapshot_matches_config(&runtime.lock().await, &current);
    assert_eq!(
        std::fs::read(dir.path().join("runtime.toml")).unwrap(),
        runtime_file
    );
    assert_eq!(controller.history().unwrap(), history);
    assert!(!journal.exists());
    assert!(controller.state.lock().await.pending.is_none());
    let rollback = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        rollback.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(rollback.committed_sections, result.supported_sections);
    assert_snapshot_matches_config(&runtime.lock().await, &previous);
    ack_task.abort();
}

#[tokio::test]
async fn rollback_preview_rejects_invalid_missing_and_corrupt_rows() {
    let dir = tempfile::tempdir().unwrap();
    record_v2_history(dir.path(), &base_toml(""));
    let current = dynamic_candidate_toml();
    record_v2_history(dir.path(), &current);
    let (controller, runtime, ack_task) = rollback_controller(dir.path(), None, current.clone());
    assert!(matches!(
        controller.preview_rollback(0).await,
        Err(ConfigTransactionApplyError::InvalidArgument(_))
    ));
    assert!(matches!(controller.preview_rollback(9).await,
        Err(ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)) if message.contains("out of range")));
    let previous = std::fs::read_dir(dir.path())
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("v2-00000000000000000001-")
        })
        .unwrap()
        .path();
    std::fs::write(&previous, "corrupt private payload").unwrap();
    let error = controller.preview_rollback(1).await.unwrap_err();
    assert!(
        matches!(&error, ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
        if message == "cannot roll back an unreadable config history entry")
    );
    std::fs::remove_file(previous).unwrap();
    assert!(matches!(controller.preview_rollback(1).await,
        Err(ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)) if message.contains("out of range")));
    assert_snapshot_matches_config(&runtime.lock().await, &current);
    ack_task.abort();
}

#[tokio::test]
async fn rollback_preview_rejects_changed_external_source_like_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("policy.rpol");
    let config_path = dir.path().join("prior.toml");
    std::fs::write(&source, "policy p { term rest { accept } }\n").unwrap();
    std::fs::write(
        &config_path,
        base_toml(&format!(
            "[policy]\nrpol_files = [{:?}]\n",
            source.display().to_string()
        )),
    )
    .unwrap();
    let prior = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
    crate::config_history::record_accepted(dir.path(), &prior).unwrap();
    let current = dynamic_candidate_toml();
    record_v2_history(dir.path(), &current);
    let (controller, runtime, ack_task) = rollback_controller(dir.path(), None, current.clone());
    std::fs::write(&source, "policy p { term rest { reject } }\n").unwrap();
    let preview_error = controller.preview_rollback(1).await.unwrap_err();
    let rollback_error = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(preview_error.to_string(), rollback_error.to_string());
    assert!(
        matches!(preview_error, ConfigTransactionApplyError::FailedPrecondition(message)
        if message.contains("external source is missing, unreadable, or changed"))
    );
    assert_snapshot_matches_config(&runtime.lock().await, &current);
    ack_task.abort();
}

fn record_raw_v2_history(dir: &std::path::Path, raw_toml: &str) {
    use sha2::Digest as _;
    let manifest = crate::config_history::v2::Manifest {
        toml_sha256: sha2::Sha256::digest(raw_toml.as_bytes()).into(),
        rpol_units: Vec::new(),
        datasets: Vec::new(),
    };
    crate::config_history::v2::record_v2(dir, raw_toml, manifest).unwrap();
}

#[tokio::test]
async fn rollback_and_preview_report_validation_and_toml_reasons_without_leaking_secrets() {
    // 1. Validation refusal (older history entry holds a setting combination
    //    this release refuses, alongside an md5_password secret).
    let dir = tempfile::tempdir().unwrap();
    let refused_toml = format!(
        "{}\n[[neighbors]]\naddress = \"192.0.2.10\"\nremote_asn = 65010\nmd5_password = \"history-secret-validation\"\ndiscard_path_attributes = [8]\n",
        base_toml(""),
    );
    record_raw_v2_history(dir.path(), &refused_toml);
    let current = dynamic_candidate_toml();
    record_v2_history(dir.path(), &current);
    let (controller, runtime, ack_task) = rollback_controller(dir.path(), None, current.clone());
    let preview_error = controller.preview_rollback(1).await.unwrap_err();
    let rollback_error = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(preview_error.to_string(), rollback_error.to_string());
    let ConfigTransactionApplyError::FailedPrecondition(message) = preview_error else {
        panic!("expected FailedPrecondition, got {preview_error:?}");
    };
    assert!(
        message.contains("discard_path_attributes")
            && message.contains("route_server_client = true")
            && message.contains("nothing was changed"),
        "expected validation setting, reason, and no-change note: {message}"
    );
    assert!(
        !message.contains("declared external source is missing, unreadable, or changed"),
        "must not blame external sources: {message}"
    );
    assert!(
        !message.contains("history-secret-validation"),
        "must not leak config secret: {message}"
    );
    assert_snapshot_matches_config(&runtime.lock().await, &current);
    ack_task.abort();

    // 2. TOML deserialization refusal (e.g. unknown/removed field) with a
    //    secret on the neighboring line: must use toml_error_summary and leak
    //    neither the secret nor source lines.
    let dir2 = tempfile::tempdir().unwrap();
    let bad_toml = format!(
        "{}\n[[neighbors]]\naddress = \"192.0.2.11\"\nremote_asn = 65011\nmd5_password = \"history-secret-toml-line\"\nremoved_legacy_knob = \"secret-value-leak-check\"\n",
        base_toml(""),
    );
    record_raw_v2_history(dir2.path(), &bad_toml);
    record_v2_history(dir2.path(), &current);
    let (controller2, runtime2, ack_task2) =
        rollback_controller(dir2.path(), None, current.clone());
    let preview_error = controller2.preview_rollback(1).await.unwrap_err();
    let rollback_error = controller2
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(preview_error.to_string(), rollback_error.to_string());
    let ConfigTransactionApplyError::FailedPrecondition(message) = preview_error else {
        panic!("expected FailedPrecondition, got {preview_error:?}");
    };
    assert!(
        message.contains("removed_legacy_knob") && message.contains("nothing was changed"),
        "expected TOML error summary and no-change note: {message}"
    );
    assert!(
        !message.contains("history-secret-toml-line")
            && !message.contains("secret-value-leak-check"),
        "must not leak TOML source or secret values: {message}"
    );
    assert_snapshot_matches_config(&runtime2.lock().await, &current);
    ack_task2.abort();
}

/// These entries name no policy or dataset file, so no refusal may blame one.
#[tokio::test]
async fn rollback_and_preview_blame_no_file_when_the_entry_names_none() {
    let current = dynamic_candidate_toml();
    for (extra, reason) in [
        (
            "[policy]\nrpol_max_graph_bytes = 1\n",
            "rpol_max_graph_bytes = 1 out of range; expected 1048576..=4294967296",
        ),
        (
            "[policy.datasets.members]\npath = \"/nonexistent/members\"\n",
            "[policy.datasets.members] does not match any `dataset` declaration",
        ),
        // Valid, but not in the form in which this release records it.
        ("", "this release would record this entry differently"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        record_raw_v2_history(dir.path(), &format!("{}\n{extra}", base_toml("")));
        record_v2_history(dir.path(), &current);
        let (controller, runtime, ack_task) =
            rollback_controller(dir.path(), None, current.clone());
        let preview = controller.preview_rollback(1).await.unwrap_err();
        let rollback = controller
            .clone()
            .rollback(proto::RollbackConfigTransactionRequest {
                index: 1,
                ..Default::default()
            })
            .await
            .unwrap_err();
        for error in [preview, rollback] {
            let ConfigTransactionApplyError::FailedPrecondition(message) = error else {
                panic!("expected FailedPrecondition, got {error:?}");
            };
            assert!(message.contains(reason), "{message}");
            assert!(message.ends_with("; nothing was changed"), "{message}");
            assert!(!message.contains("external"), "{message}");
        }
        assert_snapshot_matches_config(&runtime.lock().await, &current);
        ack_task.abort();
    }
}

#[tokio::test]
async fn rollback_and_preview_keep_external_source_error_for_missing_or_edited_rpol() {
    let current = dynamic_candidate_toml();
    // 1. Missing external file still gives today's exact message.
    let dir3 = tempfile::tempdir().unwrap();
    let source = dir3.path().join("missing.rpol");
    let config_path = dir3.path().join("prior.toml");
    std::fs::write(&source, "policy p { term rest { accept } }\n").unwrap();
    std::fs::write(
        &config_path,
        base_toml(&format!(
            "[policy]\nrpol_files = [{:?}]\n",
            source.display().to_string()
        )),
    )
    .unwrap();
    let prior = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
    crate::config_history::record_accepted(dir3.path(), &prior).unwrap();
    record_v2_history(dir3.path(), &current);
    let (controller3, runtime3, ack_task3) =
        rollback_controller(dir3.path(), None, current.clone());
    std::fs::remove_file(&source).unwrap();
    let preview_error = controller3.preview_rollback(1).await.unwrap_err();
    let rollback_error = controller3
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(preview_error.to_string(), rollback_error.to_string());
    assert!(matches!(
        preview_error,
        ConfigTransactionApplyError::FailedPrecondition(message)
            if message == "cannot restore retained external-source snapshot: a declared external source is missing, unreadable, or changed"
    ));
    assert_snapshot_matches_config(&runtime3.lock().await, &current);
    ack_task3.abort();

    // 4. Edited external .rpol that removes a referenced policy (so validate()
    //    fails with UndefinedPolicy) still reports the external-source mismatch.
    let dir4 = tempfile::tempdir().unwrap();
    let source4 = dir4.path().join("edited.rpol");
    let config_path4 = dir4.path().join("prior.toml");
    std::fs::write(
        &source4,
        "policy p { term rest { accept } }
",
    )
    .unwrap();
    std::fs::write(
        &config_path4,
        base_toml(&format!(
            "[policy]\nrpol_files = [{:?}]\nexport_chain = [\"p\"]\n",
            source4.display().to_string()
        )),
    )
    .unwrap();
    let prior4 = AcceptedConfigSnapshot::load(&config_path4, None).unwrap();
    crate::config_history::record_accepted(dir4.path(), &prior4).unwrap();
    record_v2_history(dir4.path(), &current);
    let (controller4, runtime4, ack_task4) =
        rollback_controller(dir4.path(), None, current.clone());
    std::fs::write(
        &source4,
        "policy renamed { term rest { accept } }
",
    )
    .unwrap();
    let preview_error = controller4.preview_rollback(1).await.unwrap_err();
    let rollback_error = controller4
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(preview_error.to_string(), rollback_error.to_string());
    assert!(matches!(
        preview_error,
        ConfigTransactionApplyError::FailedPrecondition(message)
            if message == "cannot restore retained external-source snapshot: a declared external source is missing, unreadable, or changed"
    ));
    assert_snapshot_matches_config(&runtime4.lock().await, &current);
    ack_task4.abort();
}

#[tokio::test(start_paused = true)]
async fn rollback_preview_releases_coordinator_before_planning_and_on_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    record_v2_history(dir.path(), &base_toml(""));
    let current = dynamic_candidate_toml();
    record_v2_history(dir.path(), &current);
    let path = dir.path().join("runtime.toml");
    std::fs::write(&path, &current).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted.clone());
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            config_history_dir: Some(dir.path().to_path_buf()),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx);
    let history = controller.history().unwrap();
    let preview = controller.clone();
    let task = tokio::spawn(async move { preview.preview_rollback(1).await });
    let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = peer_rx.recv().await else {
        panic!("preview must enter public planning barrier");
    };
    let permit = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        controller.deps.lock.acquire(),
    )
    .await
    .expect("stalled public barrier must not hold coordinator")
    .unwrap();
    drop(permit);
    reply
        .send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
            toml: accepted.normalized_toml().to_string(),
            rpol_files: Vec::new(),
            rpol: accepted.config_ref().policy.rpol.clone(),
        }))
        .unwrap();
    let Some(InternalCommand::PlanAcceptedTransactionConfig {
        mut reply,
        read_coordinator: Some(read_coordinator),
        ..
    }) = internal_rx.recv().await
    else {
        panic!("preview must use the existing preloaded planner");
    };
    let permit = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        controller.deps.lock.acquire(),
    )
    .await
    .expect("stalled planner must not hold coordinator")
    .unwrap();
    assert!(
        read_coordinator.try_acquire().is_none(),
        "preview must carry the same mutation coordinator"
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    reply.closed().await;
    assert!(matches!(
        config_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(controller.history().unwrap(), history);
    assert_eq!(std::fs::read_to_string(path).unwrap(), current);
    drop(permit);
    let permit = controller.deps.lock.acquire().await.unwrap();
    let error = controller.preview_rollback(1).await.unwrap_err();
    assert!(matches!(
        error,
        ConfigTransactionApplyError::DeadlineExceeded(_)
    ));
    drop(permit);
    assert!(matches!(
        peer_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

/// Red proof: removing the v2 preloaded planning lane or changing index
/// ordering restores the wrong snapshot or bypasses the exact Arc path.
#[tokio::test]
async fn rollback_restores_the_previous_v2_config() {
    let dir = tempfile::tempdir().unwrap();
    let previous_toml = base_toml("");
    let current_toml = dynamic_candidate_toml();
    let previous = record_v2_history(dir.path(), &previous_toml);
    let current = record_v2_history(dir.path(), &current_toml);
    let (controller, runtime, ack_task) =
        rollback_controller(dir.path(), None, current_toml.clone());

    let listed = controller.history().unwrap();
    assert_eq!(listed.entries.len(), 2);
    assert!(listed.entries.iter().all(|entry| {
        entry.provenance_status == proto::ConfigHistoryProvenanceStatus::Recorded as i32
            && !entry.source_sha256.is_empty()
    }));
    assert_eq!(
        listed.entries[0].sha256,
        crate::config_history::v2::encode_hex(
            &crate::config_history::stored_manifest(&current).toml_sha256,
        )
    );
    assert_eq!(
        listed.entries[1].sha256,
        crate::config_history::v2::encode_hex(
            &crate::config_history::stored_manifest(&previous).toml_sha256,
        )
    );

    let response = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        })
        .await
        .expect("verified v2 rollback must use the preloaded plan lane");
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_snapshot_matches_config(&runtime.lock().await, &previous_toml);
    assert!(
        response
            .human_text
            .contains("Rolled back to applied config 1")
    );
    ack_task.abort();
}

#[tokio::test]
async fn rollback_beyond_history_errors_cleanly_without_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let current_toml = dynamic_candidate_toml();
    let _ = record_v2_history(dir.path(), &current_toml);
    let (controller, snapshot_toml, ack_task) =
        rollback_controller(dir.path(), None, current_toml.clone());

    let err = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 5,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        })
        .await
        .expect_err("out-of-range rollback must fail");
    assert!(
        matches!(&err, ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
            if message.contains("index 5 is out of range") && message.contains("1 retained entry")),
        "{err:?}"
    );
    // MUTATION PROOF: nothing was applied.
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &current_toml);
    ack_task.abort();
}

#[tokio::test]
async fn rollback_rejects_index_zero_and_timeout_without_confirm_id() {
    let dir = tempfile::tempdir().unwrap();
    let current_toml = dynamic_candidate_toml();
    let _ = record_v2_history(dir.path(), &current_toml);
    let (controller, snapshot_toml, ack_task) =
        rollback_controller(dir.path(), None, current_toml.clone());

    let err = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 0,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        })
        .await
        .expect_err("rollback 0 must be rejected");
    assert!(
        matches!(err, ConfigTransactionApplyError::InvalidArgument(ref message)
            if message.contains("index must be >= 1")),
        "{err:?}"
    );

    let err = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 60,
        })
        .await
        .expect_err("timeout without confirm_id must be rejected");
    assert!(
        matches!(err, ConfigTransactionApplyError::InvalidArgument(ref message)
            if message.contains("confirm_id is required")),
        "{err:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &current_toml);
    ack_task.abort();
}

#[tokio::test]
async fn rollback_with_confirm_id_defaults_zero_timeout_and_rejects_oversized_timeout() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let journal = dir.path().join("confirm.json");
    let history = dir.path().join("config-history");
    let previous = base_toml("");
    record_v2_history(&history, &previous);
    let current = dynamic_candidate_toml();
    record_v2_history(&history, &current);
    let (controller, snapshot_toml, ack_task) =
        rollback_controller(&history, Some(journal), current.clone());

    let invalid = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            confirm_id: "rollback-confirm".to_string(),
            confirm_timeout_seconds: rustbgpd_api::MAX_CONFIRM_TIMEOUT_SECONDS + 1,
            ..Default::default()
        })
        .await
        .expect_err("an oversized explicit confirm timeout with a valid id must be rejected");
    assert!(matches!(
        invalid,
        ConfigTransactionApplyError::InvalidArgument(_)
    ));
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &current);

    let response = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            confirm_id: "rollback-confirm".to_string(),
            confirm_timeout_seconds: 0,
            ..Default::default()
        })
        .await
        .expect("an explicit zero timeout with a valid confirm id must default");
    let confirmation = response
        .confirmation
        .expect("confirmed rollback must open a confirm window");
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(
        confirmation.timeout_seconds,
        DEFAULT_CONFIRM_TIMEOUT_SECONDS
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous);
    ack_task.abort();
}

#[tokio::test]
async fn history_and_rollback_fail_closed_without_history_dir() {
    let snapshot_toml = Arc::new(Mutex::new(base_toml("")));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        ),
        snapshot_toml.clone(),
        peers,
    ));
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx, None, Vec::new()),
        BgpMetrics::new(),
    );

    let err = controller
        .history()
        .expect_err("history without a state dir must fail closed");
    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("config-history directory")),
        "{err:?}"
    );
    let err = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        })
        .await
        .expect_err("rollback without a state dir must fail closed");
    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message)
            if message.contains("config-history directory")),
        "{err:?}"
    );
}

#[tokio::test]
async fn history_lists_entries_newest_first_with_summaries() {
    // Red proof: omitting the v2 digest/status mapping or changing newest
    // ordering breaks the exact active-row assertions below.
    let dir = tempfile::tempdir().unwrap();
    let previous_toml = base_toml("");
    let current_toml = dynamic_candidate_toml();
    let previous = record_v2_history(dir.path(), &previous_toml);
    let current = record_v2_history(dir.path(), &current_toml);
    let (controller, _snapshot_toml, ack_task) =
        rollback_controller(dir.path(), None, current_toml.clone());

    let response = controller.history().expect("history must succeed");

    assert_eq!(response.entries.len(), 2);
    assert_eq!(response.entries[0].index, 0);
    assert_eq!(
        response.entries[0].sha256,
        crate::config_history::v2::encode_hex(
            &crate::config_history::stored_manifest(&current).toml_sha256
        )
    );
    assert_eq!(
        response.entries[1].sha256,
        crate::config_history::v2::encode_hex(
            &crate::config_history::stored_manifest(&previous).toml_sha256
        )
    );
    assert!(response.entries.iter().all(|entry| {
        !entry.source_sha256.is_empty()
            && entry.provenance_status == proto::ConfigHistoryProvenanceStatus::Recorded as i32
    }));
    // Summaries carry identity + counts, never document contents.
    assert!(
        response.entries[0].summary.contains("asn 65001"),
        "{}",
        response.entries[0].summary
    );
    assert!(
        response.entries[0].summary.contains("1 dynamic range(s)"),
        "{}",
        response.entries[0].summary
    );
    assert!(response.human_text.contains("2 config history row(s)"));
    assert!(
        response.human_text.contains("index 0 is newest"),
        "{}",
        response.human_text
    );
    assert!(
        response
            .human_text
            .contains("index 0 is newest and cannot be a rollback target")
            && response.human_text.contains("`rbgp config rollback N`")
            && response.human_text.contains("N >= 1"),
        "{}",
        response.human_text
    );
    // Operators read this through `rbgp config history`; RPC names are not
    // actionable there.
    assert!(
        !response.human_text.contains("RollbackConfigTransaction"),
        "{}",
        response.human_text
    );
    ack_task.abort();
}

#[tokio::test]
async fn history_redacts_unreadable_entry_metadata() {
    // Red proof: retaining either unverified digest or interpolating the
    // raw read error/path changes the exact redacted row assertions;
    // removing the controller's unreadable arm changes the exact refusal
    // to the storage-boundary fallback.
    let dir = tempfile::tempdir().unwrap();
    let previous_toml = base_toml("");
    let current_toml = dynamic_candidate_toml();
    let _ = record_v2_history(dir.path(), &previous_toml);
    let _ = record_v2_history(dir.path(), &current_toml);
    let entry_path = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("v2-00000000000000000001-")
        })
        .unwrap();
    std::fs::write(&entry_path, "corrupt secret material").unwrap();
    let (controller, snapshot_toml, ack_task) =
        rollback_controller(dir.path(), None, current_toml.clone());

    let response = controller
        .history()
        .expect("listing must degrade per entry");
    assert_eq!(response.entries.len(), 2);
    let row = &response.entries[1];
    assert_eq!(row.sha256.len(), 0);
    assert_eq!(row.source_sha256.len(), 0);
    assert_eq!(
        row.provenance_status,
        proto::ConfigHistoryProvenanceStatus::Unreadable as i32
    );
    assert_eq!(row.summary, "(unreadable config history entry)");
    assert!(!row.summary.contains(entry_path.to_string_lossy().as_ref()));
    assert!(!row.summary.contains("corrupt secret material"));

    let error = controller
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        })
        .await
        .expect_err("unreadable rollback must stop before the apply path");
    assert!(matches!(
        &error,
        ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
            if message.contains("unreadable config history entry")
    ));
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &current_toml);

    ack_task.abort();
}

#[cfg(unix)]
/// Red proof: interpolating the scanner error, directory, or filename into
/// the public history error exposes the sensitive fixture strings below.
#[tokio::test]
async fn history_storage_errors_redact_paths() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::Builder::new()
        .prefix("sensitive-history-path-")
        .tempdir()
        .unwrap();
    let history = root.path().join("private-filename");
    std::fs::create_dir(&history).unwrap();
    std::fs::set_permissions(&history, std::fs::Permissions::from_mode(0o755)).unwrap();
    let current = dynamic_candidate_toml();
    let (controller, _snapshot, ack_task) = rollback_controller(&history, None, current);
    std::fs::set_permissions(&history, std::fs::Permissions::from_mode(0o755)).unwrap();

    let error = controller.history().unwrap_err();
    let rendered = format!("{error:?}");
    assert!(rendered.contains("storage is unavailable or unsafe"));
    assert!(!rendered.contains(root.path().to_string_lossy().as_ref()));
    assert!(!rendered.contains("private-filename"));
    ack_task.abort();
}

#[tokio::test(start_paused = true)]
async fn confirmed_rollback_times_out_and_auto_reverts_the_rollback() {
    // rollback N + confirm-id + timeout: the rollback commits, opens a
    // confirm window (journal included), and when never confirmed the
    // timeout auto-revert restores the pre-rollback config — the whole
    // confirmed-commit lifecycle applies to rollback because rollback IS
    // an apply.
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let journal_path = dir.path().join("commit-confirm-journal.json");
    let history_dir = dir.path().join("config-history");
    let previous_toml = base_toml("");
    let current_toml = dynamic_candidate_toml();
    let _ = record_v2_history(&history_dir, &previous_toml);
    let _ = record_v2_history(&history_dir, &current_toml);
    let (controller, snapshot_toml, ack_task) = rollback_controller(
        &history_dir,
        Some(journal_path.clone()),
        current_toml.clone(),
    );
    let locator =
        crate::confirm_journal::v3::LaunchIdentity::resolve(&history_dir.join("runtime.toml"))
            .unwrap()
            .locator_path();

    let response = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: String::new(),
            comment: String::new(),
            confirm_id: "rollback-1".to_string(),
            confirm_timeout_seconds: 1,
        })
        .await
        .expect("confirmed rollback must succeed");
    let confirmation = response
        .confirmation
        .expect("confirmed rollback must open a confirm window");
    assert_eq!(
        confirmation.status,
        proto::ConfigTransactionConfirmationStatus::Pending as i32
    );
    assert_eq!(confirmation.confirm_id, "rollback-1");
    // The rollback is live (runtime = previous config) and journaled.
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    assert!(
        locator.exists(),
        "confirmed rollback must publish v3 authority"
    );

    tokio::time::sleep(Duration::from_millis(1_100)).await;

    // MUTATION PROOF: the unconfirmed rollback auto-reverted — the
    // runtime is back on the pre-rollback config. (The auto-revert
    // re-applies the captured snapshot, which serializes normalized, so
    // compare as parsed configs, not raw bytes.)
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &current_toml);
    let status = controller.status().await.expect("status must succeed");
    assert_eq!(
        status.confirmation.unwrap().status,
        proto::ConfigTransactionConfirmationStatus::AutoReverted as i32
    );
    assert!(!locator.exists(), "auto-revert must consume v3 authority");
    ack_task.abort();
}

/// Removing the metadata guard changes the exact refusal; reaching any actor
/// hangs the unserviced channels or leaves an observable queued command.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one retained fixture proves rollback refusal and every untouched side-effect boundary"
)]
async fn metadata_history_rollback_refuses_before_payload_planning_or_confirm_authority() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let metadata = crate::config_history::v3::Envelope {
        version: 3, sequence: 1, timestamp_unix_seconds: 9,
        principal: None,
        normalized_toml_bytes: 10 * 1024 * 1024 + 1,
        sha256: [0x11; 32], source_sha256: [0x22; 32],
        summary: "asn 65001, router-id 192.0.2.1, 0 neighbor(s), 0 dynamic range(s), 0 fib table(s), 0 policy definition(s)".into(),
        metadata_only_reason: "normalized_toml_exceeds_v2_payload_limit".into(),
    };
    let metadata_path = dir
        .path()
        .join(format!("v3-{:020}-9-{}.json", 1, "22".repeat(32)));
    let mut bytes = serde_json::to_vec(&metadata).unwrap();
    bytes.push(b'\n');
    std::fs::write(&metadata_path, bytes).unwrap();
    std::fs::set_permissions(&metadata_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let current_toml = base_toml("");
    let current = record_v2_history(dir.path(), &current_toml);
    let runtime_path = dir.path().join("runtime.toml");
    std::fs::write(&runtime_path, &current_toml).unwrap();
    let journal_path = dir.path().join("confirm.json");
    let (peer_tx, mut peer_rx) = mpsc::channel(8);
    let (config_tx, mut config_rx) = mpsc::channel(8);
    let (internal_tx, mut internal_rx) = mpsc::channel(8);
    let (_accepted_tx, accepted_rx) = watch::channel(current);
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(journal_path.clone()),
            config_history_dir: Some(dir.path().to_path_buf()),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx)
    .with_confirm_v3_launch(
        crate::confirm_journal::v3::LaunchIdentity::resolve(&runtime_path).unwrap(),
    );
    let roster = || {
        let mut rows = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), std::fs::read(entry.path()).unwrap())
            })
            .collect::<Vec<_>>();
        rows.sort();
        rows
    };
    let initial_roster = roster();
    let error = controller.preview_rollback(1).await.unwrap_err();
    assert!(
        matches!(error, ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
        if message.contains("metadata-only"))
    );
    let list = controller.history().unwrap();
    assert_eq!(
        list.entries[1].provenance_status,
        proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32
    );
    assert_eq!(list.entries[1].normalized_toml_bytes, 10 * 1024 * 1024 + 1);
    assert_eq!(
        list.entries[1].metadata_only_reason,
        metadata.metadata_only_reason
    );
    for (index, confirm_id) in [(1, ""), (1, "metadata-confirm"), (0, "metadata-confirm")] {
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            controller
                .clone()
                .rollback(proto::RollbackConfigTransactionRequest {
                    index,
                    confirm_id: confirm_id.into(),
                    confirm_timeout_seconds: if confirm_id.is_empty() { 0 } else { 60 },
                    ..Default::default()
                }),
        )
        .await
        .expect("metadata refusal must not contact an actor")
        .unwrap_err();
        if index == 0 {
            assert!(matches!(
                err,
                ConfigTransactionApplyError::InvalidArgument(_)
            ));
        } else {
            assert!(
                matches!(&err, ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
                if message == "cannot roll back: selected config-history row is metadata-only because its normalized TOML exceeded the history payload limit"),
                "{err:?}"
            );
        }
        assert!(matches!(
            peer_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            config_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            internal_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(!journal_path.exists());
        assert_eq!(
            roster(),
            initial_roster,
            "metadata rollback must create no authority or change retained files"
        );
        assert_eq!(
            std::fs::read_to_string(&runtime_path).unwrap(),
            current_toml
        );
        assert_eq!(controller.history().unwrap(), list);
    }
    // Repeat zero against an actual metadata newest row, not just a v2 newest.
    for entry in std::fs::read_dir(dir.path()).unwrap().map(Result::unwrap) {
        if entry.file_name().to_string_lossy().starts_with("v2-") {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    assert_eq!(
        controller.history().unwrap().entries[0].provenance_status,
        proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32
    );
    let err = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 0,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigTransactionApplyError::InvalidArgument(_)
    ));
    for sequence in 2..=21 {
        let path = dir
            .path()
            .join(format!("v3-{sequence:020}-9-{}.json", "22".repeat(32)));
        std::fs::write(&path, b"unreadable but recognized").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        controller.history(),
        Err(ConfigTransactionApplyError::Internal(_))
    ));
    let err = controller
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, ConfigTransactionApplyError::FailedPrecondition(ref message)
        if message == "cannot roll back: config history storage is unavailable or unsafe")
    );
}

/// Register a real settlement owner under the production budget.
async fn register_test_owner() -> (
    OwnedRuntimeConfigOperation,
    rustbgpd_api::runtime_config_settlement::RuntimeConfigExecutorGuard,
) {
    let coordinator = crate::RuntimeConfigCoordinator::new();
    let permit = coordinator.acquire().await.unwrap();
    RuntimeConfigSettlementWatchdog::new().register_owned(
        RuntimeConfigOperationKind::Apply,
        coordinator,
        permit,
        rustbgpd_api::health_probe::DaemonGate::new(),
        None,
        None,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    )
}

#[tokio::test(start_paused = true)]
async fn stalled_transaction_stage_acknowledgement_ends_clean_at_the_pre_effect_deadline() {
    let (operation, executor_guard) = register_test_owner().await;
    let deadline = operation.pre_effect_deadline();
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let config_permit = config_tx.reserve_owned().await.unwrap();
    let progress = RuntimeConfigMutationProgress::owned(&operation);
    let stage = tokio::spawn(async move {
        stage_candidate_config(config_permit, String::new(), &progress)
            .await
            .map(|_| ())
    });
    // Handshake: the persister received the stage and never answers it.
    let Some(ConfigEvent::ConfigTransactionCommitted {
        ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
        ..
    }) = config_rx.recv().await
    else {
        panic!("expected a staged transaction event")
    };
    tokio::time::sleep_until(deadline - Duration::from_millis(1)).await;
    assert!(!stage.is_finished(), "stage ended before its deadline");
    tokio::time::sleep_until(deadline).await;
    let at_deadline = tokio::time::Instant::now();
    let failure = tokio::time::timeout(Duration::from_secs(1), stage)
        .await
        .expect("a stalled stage acknowledgement must end at the pre-effect deadline")
        .unwrap()
        .expect_err("a stalled stage must not return a commit handle");
    assert_eq!(tokio::time::Instant::now(), at_deadline);
    assert!(
        failure.fence_reason.is_none(),
        "a pre-effect timeout is clean"
    );
    assert!(
        matches!(
            failure.error,
            ConfigTransactionApplyError::Unavailable(ref message)
                if message.contains("did not stage the transaction candidate in time")
        ),
        "{:?}",
        failure.error
    );
    assert!(commit.await.is_err(), "commit channel must be dropped");
    assert!(staged.send(Ok(())).is_err());
    assert!(operation.try_settle());
    drop(executor_guard);
}

#[derive(Clone, Copy)]
enum PreEffectRead {
    Snapshot,
    PublicPlan,
    TypedPlan,
}

#[expect(
    clippy::too_many_lines,
    reason = "the controlled fixture keeps actor admission, authority cleanup, and owner reuse in one proof"
)]
async fn assert_confirmed_pre_effect_read_deadline(site: PreEffectRead, block_send: bool) {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let state_dir = root.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let previous = live_policy_toml("permit");
    let config_path = root.path().join("rustbgpd.toml");
    std::fs::write(&config_path, &previous).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME)),
            ..deps_value(None, peer_tx.clone(), Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx.clone())
    .with_confirm_v3_launch(launch);
    let coordinator = controller.deps.lock.clone();
    let gate = DaemonGate::new();
    let (operation, executor_guard) = RuntimeConfigSettlementWatchdog::new().register_owned(
        RuntimeConfigOperationKind::Apply,
        coordinator.clone(),
        coordinator.acquire().await.unwrap(),
        gate.clone(),
        None,
        None,
        Arc::new(AtomicBool::new(true)),
    );
    let progress = RuntimeConfigMutationProgress::owned(&operation);
    let mut peer_slot = None;
    let mut internal_slot = None;
    if block_send && matches!(site, PreEffectRead::Snapshot) {
        peer_slot = Some(peer_tx.clone().reserve_owned().await.unwrap());
    }
    let runner = controller.clone();
    let request = confirmed_dynamic_request(live_policy_toml("deny"), "stalled-read", 60);
    let confirmed = parse_confirmed_apply_mode(&request).unwrap();
    let (started_tx, started_rx) = oneshot::channel();
    let mut apply = tokio::spawn(async move {
        let _ = started_tx.send(());
        runner
            .apply_locked(request, None, confirmed, &progress, true)
            .await
    });
    started_rx.await.unwrap();

    if !matches!(site, PreEffectRead::Snapshot) {
        let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = peer_rx.recv().await else {
            panic!("expected the confirmed prior snapshot read");
        };
        // The apply cannot have committed: its prior snapshot is still held.
        let applying = controller.status().await.unwrap().confirmation.unwrap();
        assert_eq!(
            applying.status(),
            proto::ConfigTransactionConfirmationStatus::Pending
        );
        assert_eq!(applying.confirm_id, "stalled-read");
        assert_eq!(applying.deadline_unix_seconds, 0);
        assert_eq!(applying.timeout_seconds, 0);
        assert_eq!(applying.runtime_snapshot_token, "");
        assert_eq!(applying.committed_sections, Vec::<String>::new());
        if block_send && matches!(site, PreEffectRead::PublicPlan) {
            peer_slot = Some(peer_tx.clone().reserve_owned().await.unwrap());
        }
        reply
            .send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                toml: previous.clone(),
                rpol_files: Vec::new(),
                rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
            }))
            .unwrap();
    }
    if matches!(site, PreEffectRead::TypedPlan) {
        let Some(PeerManagerCommand::PlanConfigTransaction {
            candidate_toml,
            reply,
            ..
        }) = peer_rx.recv().await
        else {
            panic!("expected the initial public plan");
        };
        if block_send {
            internal_slot = Some(internal_tx.reserve_owned().await.unwrap());
        }
        reply
            .send(Ok(attach_committed_candidate(
                live_impact_plan(),
                &candidate_toml,
            )))
            .unwrap();
    }
    // Dequeue the pure read but retain its reply, or keep its admission slot
    // occupied. Neither fault cancels actor work or fabricates an actor error.
    let held_peer = if !block_send && !matches!(site, PreEffectRead::TypedPlan) {
        Some(tokio::select! {
            command = peer_rx.recv() => command.unwrap(),
            result = &mut apply => {
                assert!(operation.try_settle());
                panic!("apply ended before the expected public read: {result:?}");
            }
        })
    } else {
        None
    };
    let held_internal = if !block_send && matches!(site, PreEffectRead::TypedPlan) {
        Some(internal_rx.recv().await.unwrap())
    } else {
        None
    };
    tokio::time::sleep_until(operation.pre_effect_deadline() - Duration::from_millis(1)).await;
    let finished_early = apply.is_finished();
    let authority_while_waiting = locator.exists();
    tokio::time::sleep_until(operation.pre_effect_deadline()).await;
    let at_deadline = tokio::time::Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(1), &mut apply).await;
    // Disarm even on the destructive red proof; no test may leave a fatal
    // production watchdog armed after its assertion fails.
    if !apply.is_finished() {
        apply.abort();
        let _ = apply.await;
    }
    assert!(operation.try_settle());
    drop(executor_guard);
    assert!(!finished_early, "the read ended before its deadline");
    assert_eq!(
        authority_while_waiting,
        !matches!(site, PreEffectRead::Snapshot)
    );
    let error = outcome
        .expect("a pure pre-effect wait must end at its deadline")
        .unwrap()
        .expect_err("the missing reply cannot report success");
    assert!(
        matches!(error, ConfigTransactionApplyError::Unavailable(_)),
        "{error:?}"
    );
    assert_eq!(tokio::time::Instant::now(), at_deadline);
    assert!(peer_rx.try_recv().is_err(), "no late public command");
    assert!(internal_rx.try_recv().is_err(), "no typed runtime effect");
    assert!(config_rx.try_recv().is_err(), "no persistence stage");
    match held_peer {
        Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) => assert!(reply.is_closed()),
        Some(PeerManagerCommand::PlanConfigTransaction { reply, .. }) => assert!(reply.is_closed()),
        None => {}
        _ => panic!("unexpected public command"),
    }
    match held_internal {
        Some(InternalCommand::PlanTransactionConfig { reply, .. }) => assert!(reply.is_closed()),
        None => {}
        _ => panic!("unexpected internal command"),
    }
    drop((peer_slot, internal_slot));
    assert!(!locator.exists(), "no uncommitted revert authority remains");
    assert_eq!(std::fs::read_to_string(config_path).unwrap(), previous);
    let state = controller.state.lock().await;
    assert!(state.applying_confirm_id.is_none());
    assert!(state.pending.is_none());
    assert!(state.ambiguous_failure_confirm_id.is_none());
    drop(state);
    assert!(operation.fence_reason().is_none());
    assert!(gate.not_ready_reason().is_none());
    controller.reject_if_pending("next mutation").await.unwrap();
    drop(
        tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
            .await
            .unwrap()
            .unwrap(),
    );
}

#[tokio::test(start_paused = true)]
async fn confirmed_snapshot_reply_ends_at_pre_effect_deadline() {
    assert_confirmed_pre_effect_read_deadline(PreEffectRead::Snapshot, false).await;
}

#[tokio::test(start_paused = true)]
async fn confirmed_snapshot_send_ends_at_pre_effect_deadline() {
    assert_confirmed_pre_effect_read_deadline(PreEffectRead::Snapshot, true).await;
}

#[tokio::test(start_paused = true)]
async fn initial_public_plan_reply_ends_at_pre_effect_deadline() {
    assert_confirmed_pre_effect_read_deadline(PreEffectRead::PublicPlan, false).await;
}

#[tokio::test(start_paused = true)]
async fn initial_public_plan_send_ends_at_pre_effect_deadline() {
    assert_confirmed_pre_effect_read_deadline(PreEffectRead::PublicPlan, true).await;
}

#[tokio::test(start_paused = true)]
async fn initial_typed_plan_reply_ends_at_pre_effect_deadline() {
    assert_confirmed_pre_effect_read_deadline(PreEffectRead::TypedPlan, false).await;
}

#[tokio::test(start_paused = true)]
async fn initial_typed_plan_send_ends_at_pre_effect_deadline() {
    assert_confirmed_pre_effect_read_deadline(PreEffectRead::TypedPlan, true).await;
}

#[tokio::test(start_paused = true)]
async fn gnmi_snapshot_reply_ends_at_pre_effect_deadline() {
    let root = tempfile::tempdir().unwrap();
    let previous = live_policy_toml("permit");
    let config_path = root.path().join("rustbgpd.toml");
    std::fs::write(&config_path, &previous).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let watchdog = RuntimeConfigSettlementWatchdog::new();
    let gate = DaemonGate::new();
    let controller = ConfigTransactionController::new_accepted(
        deps_value(None, peer_tx, Some(config_tx), Vec::new()),
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx)
    .with_runtime_config_settlement(watchdog.clone(), gate.clone());
    let mut apply = tokio::spawn(
        controller
            .clone()
            .apply_gnmi_set(gnmi_set_add_neighbor("10.0.0.3", 65003)),
    );
    let command = tokio::select! {
        command = peer_rx.recv() => command,
        _ = &mut apply => panic!("gNMI Set ended before requesting the construction snapshot"),
    };
    let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = command else {
        panic!("expected the gNMI construction snapshot");
    };
    assert!(watchdog.has_owner());
    // The owner registered before this handshake. Its production pre-effect
    // deadline is therefore no later than now + 30 minutes - 30 seconds.
    let latest_deadline =
        tokio::time::Instant::from_std(std::time::Instant::now()) + Duration::from_secs(1770);
    tokio::time::sleep_until(latest_deadline).await;
    let outcome = tokio::time::timeout(Duration::from_secs(1), &mut apply).await;
    drop(reply);
    // On the destructive red proof, closing the read reply lets the real
    // owned executor settle before the assertion reports its missed deadline.
    if outcome.is_err() {
        tokio::time::timeout(Duration::from_secs(1), &mut apply)
            .await
            .expect("closing the pure-read reply must release the owner")
            .unwrap()
            .map(|_| ())
            .expect_err("the closed snapshot reply cannot succeed");
    }
    assert!(!watchdog.has_owner());
    assert!(gate.not_ready_reason().is_none());
    let error = outcome
        .expect("gNMI snapshot must end by the pre-effect deadline")
        .unwrap()
        .map(|_| ())
        .expect_err("the missing snapshot reply cannot succeed");
    assert!(matches!(error, GnmiSetError::Unavailable(_)), "{error:?}");
    assert!(peer_rx.try_recv().is_err());
    assert!(internal_rx.try_recv().is_err());
    assert!(config_rx.try_recv().is_err());
    assert_eq!(std::fs::read_to_string(config_path).unwrap(), previous);
    controller.reject_if_pending("next mutation").await.unwrap();
    drop(
        tokio::time::timeout(Duration::from_secs(1), controller.deps.lock.acquire())
            .await
            .unwrap()
            .unwrap(),
    );
}

async fn assert_history_rollback_pre_effect_reply_deadline(hold_plan: bool) {
    let dir = tempfile::tempdir().unwrap();
    record_v2_history(dir.path(), &live_policy_toml("permit"));
    let current = live_policy_toml("deny");
    record_v2_history(dir.path(), &current);
    let config_path = dir.path().join("runtime.toml");
    std::fs::write(&config_path, &current).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let watchdog = RuntimeConfigSettlementWatchdog::new();
    let gate = DaemonGate::new();
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    let locator = launch.locator_path();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            config_history_dir: Some(dir.path().to_path_buf()),
            confirm_journal_path: Some(dir.path().join(crate::confirm_journal::JOURNAL_FILE_NAME)),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx)
    .with_confirm_v3_launch(launch)
    .with_runtime_config_settlement(watchdog.clone(), gate.clone());
    let history = controller.history().unwrap();
    let mut apply = tokio::spawn(controller.clone().rollback(
        proto::RollbackConfigTransactionRequest {
            index: 1,
            confirm_id: "stalled-history".to_string(),
            confirm_timeout_seconds: 60,
            ..Default::default()
        },
    ));
    let command = tokio::select! {
        command = peer_rx.recv() => command,
        _ = &mut apply => panic!("rollback ended before requesting the initial barrier"),
    };
    let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = command else {
        panic!("expected the initial history rollback barrier");
    };
    let mut barrier_reply = Some(reply);
    let mut plan_reply = None;
    if hold_plan {
        barrier_reply
            .take()
            .unwrap()
            .send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                toml: current.clone(),
                rpol_files: Vec::new(),
                rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
            }))
            .unwrap();
        let Some(InternalCommand::PlanAcceptedTransactionConfig { reply, .. }) =
            internal_rx.recv().await
        else {
            panic!("expected the initial retained-snapshot plan");
        };
        plan_reply = Some(reply);
    }
    assert!(watchdog.has_owner());
    let latest_deadline =
        tokio::time::Instant::from_std(std::time::Instant::now()) + Duration::from_secs(1770);
    tokio::time::sleep_until(latest_deadline).await;
    let outcome = tokio::time::timeout(Duration::from_secs(1), &mut apply).await;
    drop((barrier_reply, plan_reply));
    if outcome.is_err() {
        tokio::time::timeout(Duration::from_secs(1), &mut apply)
            .await
            .expect("closing the pure read must release the rollback owner")
            .unwrap()
            .expect_err("the closed initial read cannot succeed");
    }
    assert!(!watchdog.has_owner());
    assert!(gate.not_ready_reason().is_none());
    let error = outcome
        .expect("history rollback preparation must end by the pre-effect deadline")
        .unwrap()
        .expect_err("the missing initial reply cannot succeed");
    assert!(
        matches!(error, ConfigTransactionApplyError::Unavailable(_)),
        "{error:?}"
    );
    assert!(peer_rx.try_recv().is_err());
    assert!(internal_rx.try_recv().is_err());
    assert!(config_rx.try_recv().is_err());
    assert_eq!(std::fs::read_to_string(config_path).unwrap(), current);
    assert_eq!(controller.history().unwrap(), history);
    assert!(!locator.exists());
    controller.reject_if_pending("next mutation").await.unwrap();
    drop(
        tokio::time::timeout(Duration::from_secs(1), controller.deps.lock.acquire())
            .await
            .unwrap()
            .unwrap(),
    );
}

#[tokio::test(start_paused = true)]
async fn history_rollback_pre_effect_barrier_reply_is_bounded() {
    assert_history_rollback_pre_effect_reply_deadline(false).await;
}

#[tokio::test(start_paused = true)]
async fn history_rollback_pre_effect_plan_reply_is_bounded() {
    assert_history_rollback_pre_effect_reply_deadline(true).await;
}

#[tokio::test(start_paused = true)]
async fn stalled_transaction_fib_read_ends_clean_at_the_pre_effect_deadline() {
    let (operation, executor_guard) = register_test_owner().await;
    let deadline = operation.pre_effect_deadline();
    // Earlier waits consumed most of the budget, so the pre-effect deadline
    // now falls inside the read's own ten-minute bound, as it always does
    // under a short budget.
    tokio::time::sleep(Duration::from_mins(25)).await;
    let (fib_tx, mut fib_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let deps = deps(
        Some(fib_tx),
        mpsc::channel(1).0,
        Some(config_tx.clone()),
        Vec::new(),
    );
    let progress = RuntimeConfigMutationProgress::owned(&operation);
    let commit = tokio::spawn(async move {
        commit_fib_transaction(
            &deps,
            &internal_tx,
            &config_tx,
            "candidate".to_string(),
            fib_config(&table("core", 1001)),
            "next".to_string(),
            proto::UpdateGroupImpactPlan::default(),
            &progress,
        )
        .await
        .map(|_| ())
    });
    // Handshake: the reconciler received the read and never answers it.
    let Some(FibRuntimeCommand::GetTables { reply: _stalled }) = fib_rx.recv().await else {
        panic!("expected GetTables")
    };
    tokio::time::sleep_until(deadline - Duration::from_millis(1)).await;
    assert!(!commit.is_finished(), "read ended before its deadline");
    tokio::time::sleep_until(deadline).await;
    let at_deadline = tokio::time::Instant::now();
    let failure = tokio::time::timeout(Duration::from_secs(1), commit)
        .await
        .expect("a stalled FIB read must end at the pre-effect deadline")
        .unwrap()
        .expect_err("a stalled FIB read must not commit");
    assert_eq!(tokio::time::Instant::now(), at_deadline);
    assert!(
        failure.fence_reason.is_none(),
        "a pre-effect timeout is clean"
    );
    assert_eq!(
        failure.error,
        ConfigTransactionApplyError::Unavailable(
            "FIB reconciler did not answer GetTables in time".to_string()
        )
    );
    assert!(config_rx.try_recv().is_err(), "nothing was staged on disk");
    assert!(internal_rx.try_recv().is_err(), "no snapshot was staged");
    assert!(operation.try_settle());
    drop(executor_guard);
}

#[tokio::test(start_paused = true)]
async fn full_persistence_queue_ends_clean_at_the_pre_effect_deadline() {
    let (operation, executor_guard) = register_test_owner().await;
    let deadline = operation.pre_effect_deadline();
    // Earlier waits consumed the budget down to half a second, inside the
    // reservation's own two-second bound, as a short budget always is.
    tokio::time::sleep_until(deadline - Duration::from_millis(500)).await;
    let (fib_tx, mut fib_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    // The persistence queue is full for the whole attempt.
    let _held = config_tx.clone().reserve_owned().await.unwrap();
    let deps = deps(
        Some(fib_tx),
        mpsc::channel(1).0,
        Some(config_tx.clone()),
        Vec::new(),
    );
    let progress = RuntimeConfigMutationProgress::owned(&operation);
    let commit = tokio::spawn(async move {
        commit_fib_transaction(
            &deps,
            &internal_tx,
            &config_tx,
            "candidate".to_string(),
            fib_config(&table("core", 1001)),
            "next".to_string(),
            proto::UpdateGroupImpactPlan::default(),
            &progress,
        )
        .await
        .map(|_| ())
    });
    tokio::time::sleep_until(deadline - Duration::from_millis(1)).await;
    assert!(
        !commit.is_finished(),
        "reservation ended before its deadline"
    );
    tokio::time::sleep_until(deadline).await;
    let at_deadline = tokio::time::Instant::now();
    let failure = tokio::time::timeout(Duration::from_millis(100), commit)
        .await
        .expect("a full persistence queue must end at the pre-effect deadline")
        .unwrap()
        .expect_err("a full persistence queue must not commit");
    assert_eq!(tokio::time::Instant::now(), at_deadline);
    assert!(
        failure.fence_reason.is_none(),
        "a pre-effect timeout is clean"
    );
    assert_eq!(
        failure.error,
        ConfigTransactionApplyError::Unavailable(
            "config persistence queue busy — refusing mutation to avoid drift".to_string()
        )
    );
    assert!(
        config_rx.try_recv().is_err(),
        "nothing was sent to persistence"
    );
    assert!(fib_rx.try_recv().is_err(), "no FIB read or effect");
    assert!(internal_rx.try_recv().is_err(), "no snapshot was staged");
    assert!(operation.try_settle());
    drop(executor_guard);
}

#[cfg(debug_assertions)]
async fn enumerated_live_policy_peer(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    snapshot: Arc<Mutex<String>>,
    live: Arc<Mutex<Vec<ResolvedPeerPolicy>>>,
    schedule: Arc<TransactionFaultSchedule>,
) {
    let mut calls = 0;
    let mut owners = FakeConfiguredOwners::default();
    while let Some(command) = rx.recv().await {
        let name = match &command {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, .. } => match operation {
                ConfiguredOwnerPublicationOperation::Begin => "begin configured owners",
                ConfiguredOwnerPublicationOperation::Publish(_) => "publish configured owners",
                ConfiguredOwnerPublicationOperation::Discard(_) => "discard configured owners",
            },
            PeerManagerCommand::RuntimeConfigSnapshot { .. } => "snapshot",
            PeerManagerCommand::PlanConfigTransaction { .. } => "plan",
            PeerManagerCommand::ApplyPolicyImpactSnapshot { .. } => "apply policies",
            PeerManagerCommand::RestoreResolvedPolicySnapshot { .. } => "restore policies",
            PeerManagerCommand::CommitConfigSnapshotStage { .. } => "finalize snapshot",
            _ => panic!("unexpected live-policy peer command"),
        };
        let fault = schedule.accepted(TransactionTestActor::Peer, name);
        calls += 1;
        if schedule.reject_next(TransactionTestActor::Peer, calls) {
            rx.close();
        }
        match command {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let receipt = owners.apply(operation);
                if operation == ConfiguredOwnerPublicationOperation::Begin {
                    schedule
                        .publication_outstanding
                        .store(true, Ordering::SeqCst);
                }
                if transaction_test_reply(reply, Ok(receipt), fault).await
                    && operation != ConfiguredOwnerPublicationOperation::Begin
                {
                    schedule
                        .publication_outstanding
                        .store(false, Ordering::SeqCst);
                }
            }
            PeerManagerCommand::RuntimeConfigSnapshot { reply } => {
                let value = rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: snapshot.lock().await.clone(),
                    rpol_files: Vec::new(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                };
                transaction_test_reply(reply, Ok(value), fault).await;
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                reply,
                ..
            } => {
                transaction_test_reply(
                    reply,
                    Ok(attach_committed_candidate(
                        live_impact_plan(),
                        &candidate_toml,
                    )),
                    fault,
                )
                .await;
            }
            PeerManagerCommand::ApplyPolicyImpactSnapshot {
                static_targets,
                dynamic_ranges,
                reply,
            } => {
                assert_eq!(dynamic_ranges.len(), 0);
                let priors = std::mem::replace(&mut *live.lock().await, static_targets);
                schedule.effect(TransactionTestActor::Peer);
                transaction_test_reply(reply, Ok(priors), fault).await;
            }
            PeerManagerCommand::RestoreResolvedPolicySnapshot {
                priors,
                dynamic_ranges,
                reply,
            } => {
                assert_eq!(dynamic_ranges.len(), 0);
                let replaced = std::mem::replace(&mut *live.lock().await, priors);
                let restored = RestoredPolicySnapshot {
                    priors: replaced,
                    reset_sessions: Vec::new(),
                };
                if transaction_test_reply(reply, Ok(restored), fault).await {
                    schedule.restored(TransactionTestActor::Peer);
                }
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                transaction_test_reply(reply, Ok(()), fault).await;
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(debug_assertions)]
async fn enumerated_transaction_persister(
    mut rx: mpsc::Receiver<ConfigEvent>,
    config_path: PathBuf,
    schedule: Arc<TransactionFaultSchedule>,
) {
    let Some(ConfigEvent::ConfigTransactionCommitted {
        candidate_toml,
        ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
        ..
    }) = rx.recv().await
    else {
        return;
    };
    let fault = schedule.accepted(TransactionTestActor::Persist, "stage file");
    // The second interaction uses a oneshot, so reject its receiver before
    // acknowledging the stage, exactly as an unavailable bridge would.
    if schedule.reject_next(TransactionTestActor::Persist, 1) {
        drop(commit);
        transaction_test_reply(staged, Ok(()), fault).await;
        return;
    }
    transaction_test_reply(staged, Ok(()), fault).await;
    if let Ok(reply) = commit.await {
        let fault = schedule.accepted(TransactionTestActor::Persist, "publish file");
        std::fs::write(config_path, candidate_toml).unwrap();
        schedule.effect(TransactionTestActor::Persist);
        transaction_test_reply(reply, ConfigPersistCommitOutcome::PublishedDurable, fault).await;
    }
}

#[cfg(debug_assertions)]
const TRANSACTION_FAULT_CHILD: &str = "RUSTBGPD_TEST_TRANSACTION_FAULT_CHILD";
/// The fault child's end of the debug-build `RUSTBGPD_TEST_FAIL_STOP_HOLD`
/// seam, in its root.
const TRANSACTION_FAULT_HOLD: &str = "fail-stop.sock";

/// Serve the watchdog's fail-stop hold for this child. The watchdog asks
/// before starting the fence grace and again before its exit: the first is
/// released at once, the second only once `persisted` reports the validated
/// receipt, so the exit can never pre-empt it. A failed check never reports,
/// and the exit stays held while the test harness fails the child. The
/// returned receiver completes once the fence has passed through the hold,
/// which the watchdog reaches only after making the fence visible.
#[cfg(debug_assertions)]
fn serve_fault_child_fail_stop_hold(
    root: &Path,
    persisted: std::sync::mpsc::Receiver<()>,
) -> tokio::sync::oneshot::Receiver<()> {
    use std::io::{Read as _, Write as _};

    let listener =
        std::os::unix::net::UnixListener::bind(root.join(TRANSACTION_FAULT_HOLD)).unwrap();
    let (held, fence_held) = tokio::sync::oneshot::channel();
    let mut held = Some(held);
    std::thread::spawn(move || {
        for marker in [0u8, 1] {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            // Marker byte, then the u128 grace-elapsed nanoseconds.
            let mut frame = [0u8; 17];
            if stream.read_exact(&mut frame).is_err() || frame[0] != marker {
                return;
            }
            if marker == 0 {
                if let Some(held) = held.take() {
                    let _ = held.send(());
                }
            } else if persisted.recv().is_err() {
                return;
            }
            let _ = stream.write_all(&[1]);
        }
    });
    fence_held
}

#[expect(
    clippy::too_many_lines,
    reason = "one confirmed apply fixture checks the same terminal oracle for every scheduled interaction"
)]
#[cfg(debug_assertions)]
async fn run_confirmed_live_policy_fault_child(root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    // Pre-effect deadlines are tokio instants; the settlement budget is wall
    // clock. With tokio time paused, a stalled pre-effect wait reaches its
    // deadline as soon as every task is idle, so its clean settlement no
    // longer races the budget fence on a loaded host. Waits after an effect
    // are bounded only by the budget and still end at the real fence.
    tokio::time::pause();
    let (persisted, receipt_persisted) = std::sync::mpsc::channel();
    let fence_held = serve_fault_child_fail_stop_hold(root, receipt_persisted);
    let (baseline, fault): (
        Vec<TransactionTestActor>,
        Option<(usize, TransactionTestFault)>,
    ) = serde_json::from_slice(&std::fs::read(root.join("schedule.json")).unwrap()).unwrap();
    let schedule = Arc::new(TransactionFaultSchedule {
        fault,
        baseline,
        ..TransactionFaultSchedule::default()
    });
    let config_dir = root.join("config");
    let state_dir = root.join("state");
    for dir in [&config_dir, &state_dir] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let previous = live_policy_toml("permit");
    let candidate = live_policy_toml("deny");
    let config_path = config_dir.join("rustbgpd.toml");
    std::fs::write(&config_path, &previous).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let snapshot = Arc::new(Mutex::new(previous.clone()));
    let live = Arc::new(Mutex::new(resolved_policy_targets(&candidate, &previous)));
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot.clone(),
        live_impact_plan(),
        TypedTransactionFakeControl {
            faults: schedule.clone(),
            ..Default::default()
        },
    );
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    if schedule.reject_next(TransactionTestActor::Peer, 0) {
        peer_rx.close();
    }
    tokio::spawn(enumerated_live_policy_peer(
        peer_rx,
        snapshot.clone(),
        live.clone(),
        schedule.clone(),
    ));
    let (config_tx, mut config_rx) = mpsc::channel(1);
    if schedule.reject_next(TransactionTestActor::Persist, 0) {
        config_rx.close();
    }
    tokio::spawn(enumerated_transaction_persister(
        config_rx,
        config_path.clone(),
        schedule.clone(),
    ));
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    let locator = launch.locator_path();
    let watchdog = RuntimeConfigSettlementWatchdog::new();
    let gate = DaemonGate::new();
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            confirm_journal_path: Some(state_dir.join(crate::confirm_journal::JOURNAL_FILE_NAME)),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx)
    .with_confirm_v3_launch(launch)
    .with_runtime_config_settlement(watchdog.clone(), gate.clone());
    let applying = controller.clone().apply(confirmed_dynamic_request(
        candidate.clone(),
        "enumerated",
        60,
    ));
    tokio::pin!(applying);
    // An owned apply settles or fences within its budget; past budget plus
    // grace the watchdog has already exited the process. The watchdog runs on
    // the wall clock while tokio time is paused, so watch it from a thread.
    let (budget, grace) =
        rustbgpd_api::runtime_config_settlement::settlement_test_control::duration_override()
            .expect("the parent provides a settlement control directory");
    let (fenced_tx, fenced_rx) = tokio::sync::oneshot::channel();
    let fence_watch = watchdog.clone();
    std::thread::spawn(move || {
        let hang = std::time::Instant::now() + budget + grace;
        while fence_watch.owner_fence_reason().is_none() {
            if fenced_tx.is_closed() || std::time::Instant::now() >= hang {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = fenced_tx.send(());
    });
    let result = tokio::select! {
        result = &mut applying => Some(result),
        fenced = fenced_rx => {
            fenced.expect("owned apply must settle or actually fence within its test budget");
            None
        }
    };
    let outstanding = schedule.outstanding.load(Ordering::SeqCst)
        | (u8::from(schedule.publication_outstanding.load(Ordering::SeqCst)) << 3);
    let fence = watchdog.owner_fence_reason();
    assert_eq!(
        live.lock().await.len(),
        1,
        "the fixture has one active policy target"
    );
    // A loaded host can spend the short budget before the scheduled fault is
    // even accepted. That proves nothing about the fault, so report it and let
    // the parent repeat this one case with the full budget. Only an expired
    // budget is retried; any other fence (a panicked apply) falls through and
    // fails below.
    if fault.is_some()
        && !schedule.injected.load(Ordering::SeqCst)
        && result.is_none()
        && fence == Some("budget_expired")
    {
        let receipt = serde_json::json!({
            "interactions": *schedule.interactions.lock().unwrap(),
            "outstanding": outstanding,
            "fence": fence,
            "locator": locator.exists(),
            "fail_stop_held": false,
            "fault_reached": false,
        });
        std::fs::write(
            root.join("receipt.json"),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        return;
    }
    if fault.is_none() {
        let response = result.unwrap().expect("baseline apply succeeds");
        assert!(response.confirmation.is_some());
        assert!(controller.state.lock().await.pending.is_some());
        assert!(locator.exists());
        assert_snapshot_matches_config(&snapshot.lock().await, &candidate);
        assert_snapshot_matches_config(&std::fs::read_to_string(&config_path).unwrap(), &candidate);
        assert!(
            live.lock()
                .await
                .iter()
                .all(|target| import_default_action(target) == PolicyAction::Deny)
        );
    } else if outstanding == 0 {
        let error = result
            .expect("proved no effect or acknowledged restoration must settle cleanly")
            .expect_err("a fault cannot report successful apply");
        assert!(
            !matches!(error, ConfigTransactionApplyError::RecoveryRequired { .. }),
            "{error:?}"
        );
        assert!(fence.is_none() && gate.not_ready_reason().is_none());
        assert!(!watchdog.has_owner());
        assert!(!locator.exists());
        let state = controller.state.lock().await;
        assert!(
            state.applying_confirm_id.is_none()
                && state.pending.is_none()
                && state.ambiguous_failure_confirm_id.is_none()
        );
        drop(state);
        controller.reject_if_pending("oracle").await.unwrap();
        drop(controller.deps.lock.acquire().await.unwrap());
        assert_snapshot_matches_config(&snapshot.lock().await, &previous);
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), previous);
        assert!(
            live.lock()
                .await
                .iter()
                .all(|target| import_default_action(target) == PolicyAction::Permit)
        );
    } else {
        assert!(
            result.is_none(),
            "unrestored or unknown effects cannot return a clean result: {result:?}"
        );
        assert!(fence.is_some() && watchdog.has_owner());
        assert!(
            locator.exists(),
            "unconfirmed effects require retained revert authority"
        );
        // Readiness propagation is asynchronous after the atomic fence.
        while gate.not_ready_reason().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(controller.deps.lock.acquire().await.is_err());
    }
    assert!(fault.is_none() || schedule.injected.load(Ordering::SeqCst));
    // A handshake, not a sample: the fence reaches the hold just after it
    // becomes visible, so wait for it before claiming it.
    let fail_stop_held = fence.is_some()
        && std::env::var_os("RUSTBGPD_TEST_FAIL_STOP_HOLD").is_some()
        && fence_held.await.is_ok();
    let receipt = serde_json::json!({
        "interactions": *schedule.interactions.lock().unwrap(),
        "outstanding": outstanding,
        "fence": fence,
        "locator": locator.exists(),
        "fail_stop_held": fail_stop_held,
        "fault_reached": true,
    });
    std::fs::write(
        root.join("receipt.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    if fence.is_some() {
        // Exercise the real independent fail-stop action, released only now
        // that the receipt is persisted; the parent checks exit 70 plus this
        // already-validated receipt and then boot-reverts.
        let _ = persisted.send(());
        std::future::pending::<()>().await;
    }
}

/// A fenced fault child exited only after its validated receipt, and its
/// unconfirmed apply boot-reverts to the prior configuration.
#[cfg(debug_assertions)]
fn assert_fenced_fault_child_reverts(
    root: &Path,
    fault: Option<(usize, TransactionTestFault)>,
    receipt: &serde_json::Value,
) {
    assert_eq!(
        receipt["fail_stop_held"], true,
        "fault {fault:?}: the fence bypassed the fail-stop hold"
    );
    let config_path = root.join("config/rustbgpd.toml");
    let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config_path).unwrap();
    assert_eq!(
        launch
            .boot_revert_check()
            .unwrap()
            .unwrap()
            .notice
            .confirm_id,
        "enumerated"
    );
    assert_snapshot_matches_config(
        &std::fs::read_to_string(config_path).unwrap(),
        &live_policy_toml("permit"),
    );
    assert!(!launch.locator_path().exists());
}

#[tokio::test]
#[cfg(debug_assertions)]
#[expect(
    clippy::too_many_lines,
    reason = "one parent enumerates and retries the same fault schedule"
)]
async fn confirmed_live_policy_faults_are_enumerated() {
    use std::os::unix::fs::PermissionsExt as _;

    if let Some(root) = std::env::var_os(TRANSACTION_FAULT_CHILD) {
        run_confirmed_live_policy_fault_child(Path::new(&root)).await;
        return;
    }
    // `short_budget` marks a reply that never arrives after an effect that
    // may have happened. Only that wait needs a short budget, because the
    // wall-clock fence is what ends it. Every other outcome follows from fault ordering
    // alone, including a reply that never arrives to a pre-effect request:
    // its wait ends at the pre-effect deadline in the child's paused tokio
    // time. So it gets the schema's maximum budget, and a loaded host's
    // slow fsync cannot fence an apply that settles cleanly. The maximum
    // grace lets the child validate and persist its receipt after fencing.
    let run = |baseline: &[TransactionTestActor],
               fault: Option<(usize, TransactionTestFault)>,
               short_budget: bool| {
        let mut attempt = 0;
        loop {
            let root = tempfile::tempdir().unwrap();
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let settings = root.path().join("settings.v1");
            // The first attempt keeps the short fence for the risky case. A
            // host that spends it before the fault gets one retry with the
            // full budget; a case that still misses its fault fails.
            let budget_ms = if short_budget && attempt == 0 {
                10_000
            } else {
                60_000
            };
            std::fs::write(
                &settings,
                format!("version=settlement-control-v1\nbudget_ms={budget_ms}\ngrace_ms=5000\n"),
            )
            .unwrap();
            std::fs::set_permissions(settings, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::write(
                root.path().join("schedule.json"),
                serde_json::to_vec(&(baseline, fault)).unwrap(),
            )
            .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "config_transaction_control::tests::confirmed_live_policy_faults_are_enumerated",
                    "--nocapture",
                ])
                .env(TRANSACTION_FAULT_CHILD, root.path())
                .env("RUSTBGPD_TEST_SETTLEMENT_CONTROL_DIR", root.path())
                .env(
                    "RUSTBGPD_TEST_FAIL_STOP_HOLD",
                    root.path().join(TRANSACTION_FAULT_HOLD),
                )
                .output()
                .unwrap();
            let bytes = std::fs::read(root.path().join("receipt.json")).unwrap_or_else(|error| {
                panic!("fault {fault:?} has no validated receipt: {error}; {output:?}")
            });
            let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if receipt["fault_reached"] == false {
                assert!(
                    short_budget && attempt == 0,
                    "fault {fault:?} was not reached within 60 s: {receipt}; {output:?}"
                );
                attempt += 1;
                continue;
            }
            let fenced = !receipt["fence"].is_null();
            assert_eq!(
                output.status.code(),
                Some(if fenced { 70 } else { 0 }),
                "fault {fault:?}: {output:?}"
            );
            if fenced {
                assert_fenced_fault_child_reverts(root.path(), fault, &receipt);
            }
            eprintln!(
                "fault={fault:?} exit={} receipt={receipt}",
                output.status.code().unwrap()
            );
            return receipt;
        }
    };
    let baseline = run(&[], None, false);
    let interactions: Vec<(TransactionTestActor, String)> =
        serde_json::from_value(baseline["interactions"].clone()).unwrap();
    assert_ne!(interactions.len(), 0);
    let actors: Vec<_> = interactions.iter().map(|(actor, _)| *actor).collect();
    let check = |index: usize| {
        // Whether a reply lost at this interaction leaves an effect
        // unconfirmed, learned from the dropped reply, which fails at once
        // where the missing one would wait. A reply that never arrives must
        // end the same way: settled, or fenced.
        let mut lost_reply_fences = None;
        for fault in [
            TransactionTestFault::NotAccepted,
            TransactionTestFault::DropReply,
            TransactionTestFault::NoReply,
        ] {
            let short_budget = fault == TransactionTestFault::NoReply
                && lost_reply_fences.expect("the dropped reply runs first");
            let receipt = run(&actors, Some((index, fault)), short_budget);
            let fenced = Some(!receipt["fence"].is_null());
            if fault == TransactionTestFault::DropReply {
                lost_reply_fences = fenced;
            }
            let ends_alike = fault != TransactionTestFault::NoReply || fenced == lost_reply_fences;
            assert!(
                ends_alike,
                "a reply lost at {index} ends alike dropped or missing"
            );
            let observed: Vec<(TransactionTestActor, String)> =
                serde_json::from_value(receipt["interactions"].clone()).unwrap();
            let accepted_prefix = index + usize::from(fault != TransactionTestFault::NotAccepted);
            assert_eq!(observed[..accepted_prefix], interactions[..accepted_prefix]);
            if fault == TransactionTestFault::NotAccepted {
                assert_ne!(observed.get(index), interactions.get(index));
            }
        }
    };
    // A child that fences waits out its budget and grace in real time and
    // uses almost no CPU, so the interactions run side by side.
    std::thread::scope(|scope| {
        for index in 0..actors.len() {
            let check = &check;
            scope.spawn(move || check(index));
        }
    });
}

/// Interface-only neighbors ride the families that stage the full candidate:
/// the peer manager reconciles them once the commit clears the stage.
#[test]
fn interface_only_sections_join_the_snapshot_staging_families() {
    let section = |name: &str| name.to_string();
    // Mutation-red: an unknown section reaches no executor.
    // The next-session settings join the family of the other sections.
    for (others, family) in [
        (vec![], ApplyFamily::CatalogSnapshot),
        (
            vec![section(TRANSACTION_NEIGHBOR_ADD_SECTION)],
            ApplyFamily::StaticNeighbors,
        ),
        (
            vec![section(TRANSACTION_DYNAMIC_SECTION)],
            ApplyFamily::DynamicNeighbors,
        ),
    ] {
        let sections = [others, vec![section("[policy.explain]")]].concat();
        assert_eq!(apply_family(&sections), Some(family), "{sections:?}");
    }
    for (others, family) in [
        (vec![], ApplyFamily::CatalogSnapshot),
        (
            vec![section(TRANSACTION_NEIGHBOR_ADD_SECTION)],
            ApplyFamily::StaticNeighbors,
        ),
        (
            vec![section(TRANSACTION_DYNAMIC_SECTION)],
            ApplyFamily::DynamicNeighbors,
        ),
    ] {
        let sections = [
            others,
            vec![section(crate::config::TRANSACTION_BMP_SECTION)],
        ]
        .concat();
        assert_eq!(apply_family(&sections), Some(family), "{sections:?}");
    }
    assert_eq!(
        apply_family(&[section(TRANSACTION_INTERFACE_ONLY_SECTION)]),
        Some(ApplyFamily::CatalogSnapshot)
    );
    assert_eq!(
        apply_family(&[
            section(TRANSACTION_INTERFACE_ONLY_SECTION),
            section(TRANSACTION_POLICY_LIVE_IMPACT_SECTION),
        ]),
        Some(ApplyFamily::LivePolicyImpact)
    );
    assert_eq!(
        apply_family(&[
            section(TRANSACTION_INTERFACE_ONLY_SECTION),
            section(TRANSACTION_SESSION_RESHAPE_SECTION),
        ]),
        Some(ApplyFamily::PeerSessionReshape)
    );
    // A direct edit that resets sessions keeps its executor.
    assert_eq!(
        apply_family(&[
            section(TRANSACTION_INTERFACE_ONLY_SECTION),
            section(TRANSACTION_POLICY_LIVE_IMPACT_SECTION),
            section(TRANSACTION_SESSION_RESHAPE_SECTION),
        ]),
        Some(ApplyFamily::LivePolicyImpact)
    );
    assert_eq!(
        apply_family(&[
            section(TRANSACTION_NEIGHBOR_DELETE_SECTION),
            section(TRANSACTION_NEIGHBOR_MODIFY_SECTION),
            section(TRANSACTION_SESSION_RESHAPE_SECTION),
        ]),
        Some(ApplyFamily::StaticNeighbors)
    );
    // Static neighbor executors do not stage a snapshot.
    assert_eq!(
        apply_family(&[
            section(TRANSACTION_INTERFACE_ONLY_SECTION),
            section(TRANSACTION_NEIGHBOR_ADD_SECTION),
        ]),
        None
    );
}

#[test]
fn srv6_sections_use_the_full_snapshot_executor_as_one_family() {
    let vrf = crate::config::TRANSACTION_VRF_SECTION.to_string();
    let srv6 = crate::config::TRANSACTION_SRV6_SECTION.to_string();
    let locator = crate::config::TRANSACTION_SRV6_LOCATOR_SECTION.to_string();
    for sections in [
        vec![vrf.clone()],
        vec![srv6.clone()],
        vec![locator.clone()],
        vec![vrf.clone(), srv6.clone(), locator.clone()],
        vec![
            vrf.clone(),
            srv6.clone(),
            locator.clone(),
            "[policy.explain]".to_string(),
        ],
    ] {
        assert_eq!(
            apply_family(&sections),
            Some(ApplyFamily::Srv6),
            "{sections:?}"
        );
    }
    assert_eq!(
        apply_family(&[vrf, TRANSACTION_POLICY_DEFINITIONS_SECTION.to_string()]),
        None
    );
    assert_eq!(
        apply_family(&[srv6, TRANSACTION_NEIGHBOR_ADD_SECTION.to_string()]),
        None
    );
    assert_eq!(
        apply_family(&[locator, TRANSACTION_FIB_SECTION.to_string()]),
        None
    );
}

fn srv6_transaction_toml(
    device: &str,
    source: &str,
    behavior: &str,
    locator_prefix: &str,
) -> String {
    base_toml(&format!(
        r#"
[srv6]
source_address = "{source}"
underlay_device = "lo"
encapsulation = "reduced"

[[srv6_locators]]
name = "loc1"
prefix = "{locator_prefix}"
block_len = 32
usid = false

[[vrfs]]
name = "red"
device = "{device}"
table_id = 4200
rd = "65001:4200"
export_route_targets = ["65001:4200"]
locator = "loc1"
sid_behavior = "{behavior}"
"#
    ))
}

fn srv6_transaction_sections() -> Vec<String> {
    vec![
        crate::config::TRANSACTION_VRF_SECTION.to_string(),
        crate::config::TRANSACTION_SRV6_SECTION.to_string(),
        crate::config::TRANSACTION_SRV6_LOCATOR_SECTION.to_string(),
    ]
}

fn srv6_live_plan() -> RuntimeConfigTransactionPlan {
    plan(
        RuntimeConfigTransactionStatus::Committable,
        srv6_transaction_sections(),
    )
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn apply_commits_srv6_live_bindings_with_traffic_loss_note() {
    let previous_toml = srv6_transaction_toml("vrf-red", "fd00:111::1", "dt46", "fd00:1:1::/48");
    let candidate_toml =
        srv6_transaction_toml("vrf-blue", "fd00:222::2", "per_family", "fd00:2:2::/48");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), srv6_live_plan());
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        srv6_live_plan(),
        snapshot_toml.clone(),
        peers,
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        observed.clone(),
    ));

    let response = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        plain_transaction_request(candidate_toml.clone()),
        internal_tx,
    )
    .await
    .unwrap();

    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    assert_eq!(response.committed_sections, srv6_transaction_sections());
    assert!(
        response
            .human_text
            .contains("Committed VRF and SRv6 runtime config transaction."),
        "{}",
        response.human_text
    );
    let traffic = "SRv6 VRF \"red\" (table 4200) loses traffic: device \"vrf-red\" -> \"vrf-blue\"; sid_behavior dt46 -> per_family; source_address \"fd00:111::1\" -> \"fd00:222::2\".";
    assert!(
        response.human_text.contains(traffic),
        "{}",
        response.human_text
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Committed)
    );
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn failed_srv6_transaction_commit_restores_the_previous_snapshot() {
    let previous_toml = srv6_transaction_toml("vrf-red", "fd00:111::1", "dt46", "fd00:1:1::/48");
    let candidate_toml =
        srv6_transaction_toml("vrf-blue", "fd00:222::2", "per_family", "fd00:2:2::/48");
    let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), srv6_live_plan());
    let peers = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        srv6_live_plan(),
        snapshot_toml.clone(),
        peers,
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(1);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::NotPublished(
            "rename refused".to_string(),
        )),
        observed.clone(),
    ));

    let error = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        plain_transaction_request(candidate_toml),
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(error, ConfigTransactionApplyError::FailedPrecondition(ref message) if message == "rename refused"),
        "{error:?}"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Committed)
    );
}

/// ADR-0142: a policy-only edit of an interface-only neighbor yields a
/// live-policy target that names its interface (the peer manager applies it
/// to the bound peer), not an internal error or a dropped target.
#[test]
fn live_policy_targets_include_an_interface_only_neighbor() {
    let config = |chain: &str| {
        format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [policy.definitions.deny-all]\ndefault_action = \"deny\"\n\
             [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
             families = [\"ipv6_unicast\"]\n{chain}"
        )
    };
    // Mutation-red: an impact without an addressed record is refused.
    let targets = resolved_policy_targets(
        &config(""),
        &config("import_policy_chain = [\"deny-all\"]\n"),
    );
    assert_eq!(targets.len(), 1);
    assert!(targets[0].address.is_unspecified());
    assert_eq!(targets[0].interface.as_deref(), Some("swp1"));
    assert_eq!(import_default_action(&targets[0]), PolicyAction::Deny);
}

/// End-to-end transaction control refuses BFD edits (remove, add, profile
/// edit) on an interface-only neighbor before any runtime or persistence
/// effect, instead of committing through `CatalogSnapshot` without updating
/// the bound BFD session.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn apply_config_transaction_refuses_interface_only_bfd_edit() {
    let make_toml = |bfd_line: &str| {
        format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [[bfd_profiles]]\nname = \"fast\"\n\
             [[bfd_profiles]]\nname = \"slow\"\nmultiplier = 5\n\
             [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n{bfd_line}"
        )
    };
    let fast = make_toml("bfd = { profile = \"fast\" }\n");
    let slow = make_toml("bfd = { profile = \"slow\" }\n");
    let none = make_toml("");

    for (label, current_toml, candidate_toml) in [
        ("remove", &fast, &none),
        ("add", &none, &fast),
        ("edit", &fast, &slow),
    ] {
        let current = Config::load_toml_with_diagnostics(current_toml, "current").unwrap();
        let (rib_tx, rib_rx) = mpsc::channel(16);
        let (_query_tx, query_rx) = mpsc::channel(1);
        let rib_task = tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        let (peer_tx, peer_rx) = mpsc::channel(16);
        let (_internal_tx, internal_rx) = mpsc::channel(1);
        let peer_manager = crate::peer_manager::PeerManager::new_with_config(
            peer_rx,
            internal_rx,
            current.global.asn,
            current.global.router_id.parse().unwrap(),
            None,
            None,
            BgpMetrics::new(),
            rib_tx.clone(),
            None,
            None,
            current,
        );
        let peer_task = tokio::spawn(peer_manager.run());

        let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
            .await
            .expect("planner must return a plan");
        assert_eq!(
            planned.status,
            RuntimeConfigTransactionStatus::Rejected,
            "{label}"
        );
        assert!(
            planned
                .unsupported_sections
                .iter()
                .any(|s| s.contains("BFD")),
            "{label}: {:?}",
            planned.unsupported_sections
        );

        let (config_tx, mut config_rx) = mpsc::channel(4);
        let controller = ConfigTransactionController::new(
            deps_value(None, peer_tx.clone(), Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        );
        let response = controller
            .apply(proto::ApplyConfigTransactionRequest {
                candidate_toml: candidate_toml.clone(),
                expected_runtime_snapshot_token: planned.runtime_snapshot_token,
                comment: String::new(),
                confirm_timeout_seconds: 0,
                confirm_id: String::new(),
                client_request_id: format!("if-only-bfd-{label}"),
            })
            .await
            .expect("rejected plan returns an explicit Rejected apply response");
        assert_eq!(
            response.status,
            proto::ConfigTransactionPlanStatus::Rejected as i32,
            "{label}: {response:?}"
        );
        assert_eq!(response.committed_sections.len(), 0, "{label}");
        assert!(config_rx.try_recv().is_err(), "{label}: must not persist");

        peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        peer_task.await.unwrap();
        drop(rib_tx);
        rib_task.await.unwrap();
    }
}

/// Config-transaction rollback (`rollback_static_ops` -> `add_static_peer`)
/// must restore a startup-deferred link-local peer whose interface is still
/// absent rather than rejecting the rollback re-add with ENODEV.
#[tokio::test]
async fn config_transaction_static_rollback_restores_startup_deferred_link_local_peer() {
    const MISSING: &str = "rbgp-missing0";
    let current = Config::load_toml_with_diagnostics(
        &base_toml(&format!(
            "[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"{MISSING}\"\n\
             remote_asn = 65003\nlink_local_next_hop = true\n"
        )),
        "deferred link-local startup fixture",
    )
    .expect("config with deferred link-local neighbor must parse");
    let startup_peers: Vec<PeerManagerNeighborConfig> = current
        .resolved_neighbors_for_startup()
        .expect("startup resolution must defer missing link-local interface")
        .iter()
        .map(crate::reload::build_peer_mgr_config)
        .collect();
    let ll_key = PeerKey::new("fe80::1".parse().unwrap(), Some(MISSING.to_string()), None);
    let deferred = startup_peers
        .iter()
        .find(|peer| peer.address == ll_key.address && peer.interface == ll_key.interface)
        .expect("startup roster must include deferred link-local peer");
    assert_eq!(deferred.scope_id, None);

    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    let peer_task = tokio::spawn(peer_manager.run());

    let (add_tx, add_rx) = oneshot::channel();
    peer_tx
        .send(PeerManagerCommand::AddConfiguredPeers {
            configs: startup_peers,
            reply: add_tx,
        })
        .await
        .unwrap();
    add_rx
        .await
        .unwrap()
        .expect("startup AddConfiguredPeers must admit deferred link-local peer");

    let removed = delete_static_peer(&peer_tx, ll_key.clone())
        .await
        .expect("delete_static_peer must remove the deferred peer");
    assert_eq!(removed.scope_id, None);
    assert_eq!(removed.restore_admin_enabled, Some(true));

    let rollback =
        rollback_static_ops(&peer_tx, vec![AppliedStaticOp::Deleted(Box::new(removed))]).await;

    let (list_tx, list_rx) = oneshot::channel();
    peer_tx
        .send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .unwrap();
    let peers = list_rx.await.unwrap();

    peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    peer_task.await.unwrap();
    drop(rib_tx);
    rib_task.await.unwrap();

    rollback.expect("config-transaction rollback must restore a deferred peer while absent");
    assert!(
        peers
            .iter()
            .any(|peer| peer.address == ll_key.address && peer.interface == ll_key.interface),
        "restored deferred peer must appear in ListPeers: {peers:?}"
    );
}

/// A static-neighbor config transaction that deletes a max-prefix-latched
/// neighbor and a crash-latched neighbor, then fails in `staged.commit()`
/// (`NotPublished`), rolls back and restores both latches, their metrics, and
/// the original restart countdown (firing once at the deadline).
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end transaction delete rollback test keeps setup, rollback, metrics, and restart assertions together"
)]
async fn config_transaction_delete_rollback_restores_max_prefix_latch_and_crash_record() {
    use rustbgpd_api::peer_types::AdminDownReason;

    let current_toml = base_toml(
        "[[neighbors]]\naddress = \"10.0.0.20\"\nremote_asn = 65020\n\
         max_prefixes = 100\nmax_prefix_restart_seconds = 30\n\n\
         [[neighbors]]\naddress = \"10.0.0.21\"\nremote_asn = 65021\n",
    );
    let candidate_toml = base_toml("");
    let current = Config::load_toml_with_diagnostics(&current_toml, "tx-latch-current").unwrap();
    let candidate =
        Config::load_toml_with_diagnostics(&candidate_toml, "tx-latch-candidate").unwrap();
    let startup_peers: Vec<PeerManagerNeighborConfig> = current
        .resolved_neighbors_for_startup()
        .unwrap()
        .iter()
        .map(crate::reload::build_peer_mgr_config)
        .collect();

    let metrics = BgpMetrics::new();
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        metrics.clone(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    let mp_key = PeerKey::new("10.0.0.20".parse().unwrap(), None, None);
    let crash_key = PeerKey::new("10.0.0.21".parse().unwrap(), None, None);
    peer_manager
        .add_configured_peers_for_test(startup_peers)
        .await;
    let (_gen, deadline) = peer_manager.test_install_max_prefix_latch(
        &mp_key,
        "max-prefix limit exceeded".to_string(),
        Some(30),
    );
    let deadline = deadline.expect("restart_seconds = 30 arms deadline");
    peer_manager.test_record_session_crashes(&crash_key, 3);
    let peer_task = tokio::spawn(peer_manager.run());

    let (config_tx, config_rx) = mpsc::channel(8);
    let observed = Arc::new(Mutex::new(None));
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::NotPublished(
            "simulated rename failure".to_string(),
        )),
        Arc::clone(&observed),
    ));

    let progress = RuntimeConfigMutationProgress::default();
    let failure = commit_static_neighbors_locked(
        &peer_tx,
        &internal_tx,
        &config_tx,
        candidate_toml,
        &candidate,
        &[TRANSACTION_NEIGHBOR_DELETE_SECTION.to_string()],
        TransactionConfigScope::Full,
        &progress,
    )
    .await
    .expect_err("NotPublished must fail and roll back the deleted peers");
    assert!(
        matches!(
            failure.error,
            ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "expected FullyCompensated: {failure:?}"
    );
    assert!(failure.fence_reason.is_none(), "{failure:?}");
    bridge.await.unwrap();

    let list = |tx: mpsc::Sender<PeerManagerCommand>| async move {
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::ListPeers { reply: reply_tx })
            .await
            .unwrap();
        reply_rx.await.unwrap()
    };
    let peers = list(peer_tx.clone()).await;
    let mp_peer = peers
        .iter()
        .find(|p| p.address == mp_key.address)
        .expect("max-prefix peer must be restored");
    assert!(!mp_peer.enabled);
    assert_eq!(
        mp_peer.admin_down_reason,
        Some(AdminDownReason::MaxPrefixLatched)
    );
    assert_eq!(mp_peer.last_error, "max-prefix limit exceeded");
    let remaining_ms = mp_peer
        .max_prefix_restart_remaining_millis
        .expect("restored latch must keep its armed countdown");
    assert!(remaining_ms > 0 && remaining_ms <= 30_000, "{remaining_ms}");

    let crash_peer = peers
        .iter()
        .find(|p| p.address == crash_key.address)
        .expect("crash-latched peer must be restored");
    assert!(!crash_peer.enabled);
    assert_eq!(
        crash_peer.admin_down_reason,
        Some(AdminDownReason::SessionCrashLatched)
    );
    assert!(
        crash_peer.last_error.contains("session task crashed"),
        "{}",
        crash_peer.last_error
    );

    let gauge = |name: &str, peer_addr: &str| {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|f| f.name() == name)
            .and_then(|f| {
                f.get_metric().iter().find_map(|m| {
                    let labels: Vec<_> = m
                        .get_label()
                        .iter()
                        .map(|l| (l.name(), l.value()))
                        .collect();
                    (labels == [("interface", ""), ("peer", peer_addr)])
                        .then(|| m.get_gauge().get_value())
                })
            })
    };
    assert_eq!(gauge("bgp_max_prefix_latched", "10.0.0.20"), Some(1.0));
    assert_eq!(gauge("bgp_session_crash_latched", "10.0.0.21"), Some(1.0));

    // Before deadline: still disabled.
    tokio::time::advance(deadline - Duration::from_millis(1) - tokio::time::Instant::now()).await;
    tokio::task::yield_now().await;
    let before = list(peer_tx.clone()).await;
    assert!(
        !before
            .iter()
            .find(|p| p.address == mp_key.address)
            .unwrap()
            .enabled,
        "must not restart before original deadline"
    );

    // At the deadline the timer restarts 10.0.0.20 once, while the
    // crash-latched 10.0.0.21 stays disabled.
    tokio::time::advance(Duration::from_millis(2)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let after = list(peer_tx.clone()).await;
    let mp_after = after.iter().find(|p| p.address == mp_key.address).unwrap();
    assert!(
        mp_after.enabled,
        "must automatically restart at original deadline"
    );
    assert_eq!(mp_after.admin_down_reason, None);
    let crash_after = after
        .iter()
        .find(|p| p.address == crash_key.address)
        .unwrap();
    assert!(
        !crash_after.enabled,
        "crash-latched peer must remain disabled"
    );
    assert_eq!(
        crash_after.admin_down_reason,
        Some(AdminDownReason::SessionCrashLatched)
    );

    peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    peer_task.await.unwrap();
    drop(rib_tx);
    rib_task.await.unwrap();
}

/// When the restart deadline passes while `staged.commit()` is waiting, the
/// rolled-back neighbor restarts once as soon as the rollback finishes.
#[tokio::test(start_paused = true)]
async fn config_transaction_delete_rollback_restarts_once_when_deadline_passes_during_commit() {
    let current_toml = base_toml(
        "[[neighbors]]\naddress = \"10.0.0.20\"\nremote_asn = 65020\n\
         max_prefixes = 100\nmax_prefix_restart_seconds = 30\n",
    );
    let candidate_toml = base_toml("");
    let current = Config::load_toml_with_diagnostics(&current_toml, "tx-overdue-cur").unwrap();
    let candidate = Config::load_toml_with_diagnostics(&candidate_toml, "tx-overdue-cand").unwrap();
    let startup_peers: Vec<PeerManagerNeighborConfig> = current
        .resolved_neighbors_for_startup()
        .unwrap()
        .iter()
        .map(crate::reload::build_peer_mgr_config)
        .collect();

    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    let mp_key = PeerKey::new("10.0.0.20".parse().unwrap(), None, None);
    peer_manager
        .add_configured_peers_for_test(startup_peers)
        .await;
    peer_manager.test_install_max_prefix_latch(
        &mp_key,
        "max-prefix limit exceeded".to_string(),
        Some(30),
    );
    let peer_task = tokio::spawn(peer_manager.run());

    let (config_tx, mut config_rx) = mpsc::channel(8);
    let bridge = tokio::spawn(async move {
        let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
            config_rx.recv().await
        else {
            panic!("expected staged transaction commit");
        };
        let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
            panic!("expected staged ack");
        };
        let _ = staged.send(Ok(()));
        let reply = commit.await.expect("expected commit reply channel");
        // Advance past the 30 s restart deadline while the peer is deleted.
        tokio::time::advance(Duration::from_secs(35)).await;
        let _ = reply.send(ConfigPersistCommitOutcome::NotPublished(
            "late rename failure".to_string(),
        ));
    });

    let progress = RuntimeConfigMutationProgress::default();
    let failure = commit_static_neighbors_locked(
        &peer_tx,
        &internal_tx,
        &config_tx,
        candidate_toml,
        &candidate,
        &[TRANSACTION_NEIGHBOR_DELETE_SECTION.to_string()],
        TransactionConfigScope::Full,
        &progress,
    )
    .await
    .expect_err("NotPublished must fail and roll back");
    assert!(
        matches!(
            failure.error,
            ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    bridge.await.unwrap();

    // Yield to let PeerManager::run wake on the overdue deadline and restart once.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_tx
        .send(PeerManagerCommand::ListPeers { reply: reply_tx })
        .await
        .unwrap();
    let peers = reply_rx.await.unwrap();
    let peer = peers.iter().find(|p| p.address == mp_key.address).unwrap();
    assert!(
        peer.enabled,
        "overdue rolled-back latch must trigger restart"
    );
    assert_eq!(peer.admin_down_reason, None);

    peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    peer_task.await.unwrap();
    drop(rib_tx);
    rib_task.await.unwrap();
}

/// Removing a range protected by `md5_password` is refused only after the
/// candidate is staged. A locked neighbor of that range keeps its countdown
/// and restarts at the original time.
#[tokio::test(start_paused = true)]
async fn refused_protected_range_removal_keeps_the_dynamic_restart_countdown() {
    let group = "[peer_groups.ix]\nmd5_password = \"secret\"\nmax_prefix_restart_seconds = 30\n";
    let current_toml = base_toml(&format!(
        "{group}\n[[dynamic_neighbors]]\nprefix = \"10.30.0.0/16\"\npeer_group = \"ix\"\n"
    ));
    let candidate_toml = base_toml(group);
    let current = Config::load_toml_with_diagnostics(&current_toml, "tx-md5-current").unwrap();
    let candidate =
        Config::load_toml_with_diagnostics(&candidate_toml, "tx-md5-candidate").unwrap();

    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    let key = PeerKey::new("10.30.0.5".parse().unwrap(), None, None);
    peer_manager.test_insert_latched_dynamic_peer(&key, "ix", 30);
    let peer_task = tokio::spawn(peer_manager.run());

    let (config_tx, config_rx) = mpsc::channel(8);
    let observed = Arc::new(Mutex::new(None));
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        None,
        Arc::clone(&observed),
    ));
    let failure = commit_dynamic_neighbors_locked(
        &peer_tx,
        &internal_tx,
        &config_tx,
        candidate_toml,
        &candidate,
        TransactionConfigScope::Full,
        &RuntimeConfigMutationProgress::default(),
    )
    .await
    .expect_err("a protected range cannot be removed by a transaction");
    assert!(
        matches!(&failure.error, ConfigTransactionApplyError::FailedPrecondition(message)
            if message.contains("protected by md5_password")),
        "{failure:?}"
    );
    assert!(failure.fence_reason.is_none(), "{failure:?}");
    bridge.await.unwrap();

    let peer = || async {
        let (reply, response) = oneshot::channel();
        peer_tx
            .send(PeerManagerCommand::ListPeers { reply })
            .await
            .unwrap();
        let peers = response.await.unwrap();
        peers
            .into_iter()
            .find(|p| p.address == key.address)
            .unwrap()
    };
    let refused = peer().await;
    assert!(!refused.enabled);
    assert_eq!(refused.max_prefix_restart_remaining_millis, Some(30_000));
    tokio::time::advance(Duration::from_secs(31)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(peer().await.enabled, "restarts at the original time");

    peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    peer_task.await.unwrap();
    drop(rib_tx);
    rib_task.await.unwrap();
}

/// A peer-group edit that moves a policy chain and also changes a setting
/// the peer manager owns applies both. The live-policy executor installs
/// chains only, so such an edit takes the session-reshape executor.
#[tokio::test(start_paused = true)]
async fn a_group_policy_and_admin_down_transaction_stops_its_members() {
    let toml = |action: &str, down: &str| {
        base_toml(&format!(
            "[policy.definitions.f]\ndefault_action = \"{action}\"\n\n\
             [peer_groups.edge]\nimport_policy_chain = [\"f\"]\n{down}\n\
             [[neighbors]]\naddress = \"10.0.0.20\"\nremote_asn = 65020\n\
             peer_group = \"edge\"\n"
        ))
    };
    let current = Config::load_toml_with_diagnostics(&toml("permit", ""), "current").unwrap();
    let startup_peers = current
        .resolved_neighbors_for_startup()
        .unwrap()
        .iter()
        .map(crate::reload::build_peer_mgr_config)
        .collect();
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    peer_manager
        .add_configured_peers_for_test(startup_peers)
        .await;
    let peer_task = tokio::spawn(peer_manager.run());

    let candidate_toml = toml("deny", "admin_down = true");
    let plan = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
        .await
        .unwrap();
    assert_eq!(plan.status, RuntimeConfigTransactionStatus::Committable);
    let (config_tx, config_rx) = mpsc::channel(8);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublishedDurable),
        Arc::new(Mutex::new(None)),
    ));
    apply_config_transaction_with_internal(
        deps(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: plan.runtime_snapshot_token,
            candidate_toml,
            ..Default::default()
        },
        internal_tx,
    )
    .await
    .unwrap();
    bridge.await.unwrap();

    let (reply, response) = oneshot::channel();
    peer_tx
        .send(PeerManagerCommand::ListPeers { reply })
        .await
        .unwrap();
    let enabled: Vec<_> = response
        .await
        .unwrap()
        .into_iter()
        .map(|peer| (peer.address.to_string(), peer.enabled))
        .collect();
    assert!(enabled.contains(&("10.0.0.2".into(), true)), "{enabled:?}");
    assert!(
        enabled.contains(&("10.0.0.20".into(), false)),
        "the committed admin_down stops the member: {enabled:?}"
    );

    peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    peer_task.await.unwrap();
    drop(rib_tx);
    rib_task.await.unwrap();
}

/// What the snapshot restore reports about a live rollback whose reply is lost.
async fn restore_after_lost_live_rollback<F>(
    rollback: impl FnOnce(
        mpsc::Sender<PeerManagerCommand>,
        mpsc::Sender<InternalCommand>,
        TransactionConfigRollbackToken,
        ApplyFailure,
    ) -> F,
) -> bool
where
    F: Future<Output = ApplyFailure>,
{
    let (live, mut live_rx) = mpsc::channel(1);
    let (internal, mut internal_rx) = mpsc::channel(1);
    let config = Config::load_toml_with_diagnostics(&base_toml(""), "rollback fixture").unwrap();
    let failure = rollback(
        live,
        internal,
        TransactionConfigRollbackToken::capture(Box::new(config)),
        ConfigTransactionApplyError::Internal("publication failed".into()).into(),
    );
    let (failure, failed) = tokio::join!(failure, async {
        drop(live_rx.recv().await.expect("a live rollback command"));
        let Some(InternalCommand::RestoreTransactionConfig { rollback, reply }) =
            internal_rx.recv().await
        else {
            panic!("expected the snapshot restore");
        };
        reply.send(Ok(())).unwrap();
        rollback.live_restore_failed()
    });
    assert!(failure.fence_reason.is_some(), "{failure:?}");
    failed
}

#[tokio::test]
async fn a_lost_reshape_rollback_reaches_the_snapshot_restore() {
    let failed = restore_after_lost_live_rollback(async |live, internal, token, error| {
        rollback_peer_reshape_and_snapshot(&live, &internal, Vec::new(), token, error).await
    });
    assert!(failed.await);
}

#[tokio::test]
async fn a_lost_static_rollback_reaches_the_snapshot_restore() {
    let added = AppliedStaticOp::Added(PeerKey::new("192.0.2.1".parse().unwrap(), None, None));
    let failed = restore_after_lost_live_rollback(async |live, internal, token, error| {
        rollback_static_and_snapshot(&live, &internal, vec![added], token, error).await
    });
    assert!(failed.await);
}

#[tokio::test]
async fn a_lost_policy_rollback_reaches_the_snapshot_restore() {
    let failed = restore_after_lost_live_rollback(async |live, internal, token, error| {
        rollback_live_policy_and_snapshot(&live, &internal, Vec::new(), token, error).await
    });
    assert!(failed.await);
}

#[test]
fn an_unconfirmed_withdrawal_is_not_reported_as_an_unconfirmed_reset() {
    let bounce = DynamicPeerBounceOutcome {
        not_withdrawn: vec!["127.0.0.7: no answer".to_string()],
        ..Default::default()
    };
    let [sentence] = &not_reset(&bounce)[..] else {
        panic!("one sentence");
    };
    assert!(sentence.contains("routes of 1 dynamic session(s) that ended"));
    assert!(sentence.contains("127.0.0.7: no answer"), "{sentence}");
    assert!(!sentence.contains("old config"), "{sentence}");
}

/// The report of the members left running resets nothing, so it does not hold
/// a durable commit open, and an answer that never comes is not success.
#[tokio::test(start_paused = true)]
async fn a_missing_member_report_is_named_and_does_not_hold_the_commit() {
    for (capacity, closed) in [(1, false), (8, false), (8, true)] {
        let (tx, mut rx) = mpsc::channel(capacity);
        if capacity == 1 {
            let (reply, _) = oneshot::channel();
            tx.try_send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
                .unwrap();
        }
        if closed {
            rx.close();
        }
        let report = send_bounce_dynamic_range_peers(&tx, vec![], vec![], vec!["edge".into()]);
        let outcome = tokio::time::timeout(Duration::from_secs(60), report)
            .await
            .expect("the report has its own bound");
        let sentences = not_reset(&outcome);
        assert!(
            sentences
                .iter()
                .any(|sentence| sentence.contains("could not check")),
            "{sentences:?}"
        );
    }
}

/// Move the running import chain back to `permit` through a forward edit for
/// the peer that lost Route Refresh. The policy preflight refuses before any
/// peer is touched.
async fn refused_forward_import_edit(edit: &ConfirmedImportEdit) -> ConfigTransactionApplyError {
    edit.controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .expect("the candidate is confirmed");
    let runtime = crate::reload::runtime_config_snapshot(&edit.peer_tx)
        .await
        .expect("real peer manager must return its runtime config");
    let running = crate::config::persisted_config_document(&runtime).unwrap();
    let forward = running.replace(r#"default_action = "deny""#, r#"default_action = "permit""#);
    assert_ne!(forward, running);
    let planned = plan_candidate(&edit.peer_tx, forward.clone(), String::new(), true)
        .await
        .expect("real plan must succeed");
    assert_eq!(
        planned.status,
        RuntimeConfigTransactionStatus::Committable,
        "{}",
        planned.human_text
    );
    edit.controller
        .clone()
        .apply(proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: planned.runtime_snapshot_token,
            ..confirmed_dynamic_request(forward, "", 0)
        })
        .await
        .expect_err("a forward import edit for a peer without Route Refresh is refused")
}

#[tokio::test]
async fn error_means_unchanged_live_policy_preflight_is_failed_precondition() {
    let edit = confirmed_import_edit(60, true, false).await;
    let error = refused_forward_import_edit(&edit).await;
    assert!(
        matches!(
            error,
            rustbgpd_api::server::ConfigTransactionApplyError::FailedPrecondition(_)
        ),
        "a preflight refusal before any peer change must be FAILED_PRECONDITION, got {error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("did not negotiate Route Refresh")
    );
}

#[tokio::test]
async fn error_means_unchanged_failed_transaction_freezes_policy_generation_timestamp() {
    let edit = confirmed_import_edit(60, true, false).await;
    let before = edit.metrics.policy_generation_loaded_timestamp_seconds();
    assert!(before > 0);
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();
        if now > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _error = refused_forward_import_edit(&edit).await;
    assert_eq!(
        edit.metrics.policy_generation_loaded_timestamp_seconds(),
        before,
        "a failed config transaction must not advance the accepted-generation timestamp"
    );
}

#[tokio::test]
async fn error_means_unchanged_successful_transaction_stamps_policy_generation() {
    let edit = confirmed_import_edit_after_clock_tick(60, false, false).await;
    assert!(edit.policy_timestamp_before_commit > 0);
    assert!(
        edit.metrics.policy_generation_loaded_timestamp_seconds()
            > edit.policy_timestamp_before_commit,
        "a successful config transaction must advance the accepted policy generation at commit"
    );
}

/// One Established neighbor in the ungated group `plain`; `plain_extra` can
/// attach the withholding gate to that group.
fn first_gate_toml(action: &str, plain_extra: &str) -> String {
    tier_transaction_test_config(&format!(
        r#"
config_epoch = 1

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
ebgp_requires_policy = false

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.f]
default_action = "{action}"

[policy.definitions.all]
default_action = "permit"

[policy.conditional_advertisements.gate]
advertise_policy = "all"
advertise_if = "present"
condition_prefixes = ["198.51.100.0/24"]

[peer_groups.plain]
hold_time = 90
{plain_extra}

[peer_groups.gated]
hold_time = 90
md5_password = "secret"
conditional_advertisements = ["gate"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "plain"
import_policy_chain = ["f"]
"#
    ))
}

/// A real RIB advertising one route to 10.0.0.2 and a running peer manager.
async fn first_gate_harness() -> (
    mpsc::Sender<rustbgpd_rib::RibUpdate>,
    mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
    mpsc::Sender<PeerManagerCommand>,
    mpsc::Sender<InternalCommand>,
) {
    use rustbgpd_wire::{AsPath, AspaValidation, Ipv4Prefix, Origin, PathAttribute, Prefix};
    use std::net::{IpAddr, Ipv4Addr};

    let current =
        Config::load_toml_with_diagnostics(&first_gate_toml("permit", ""), "gate").unwrap();
    let conditional_set = current.conditional_advertisement_set().unwrap();
    let neighbor = current.resolved_neighbors().unwrap().remove(0);
    let (rib_tx, rib_rx) = mpsc::channel(128);
    let (_query_tx, query_rx) = mpsc::channel(1);
    tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (reply, installed) = oneshot::channel();
    rib_tx
        .send(rustbgpd_rib::RibUpdate::InstallConditionalAdvertisements {
            set: conditional_set,
            prior_gates: BTreeMap::new(),
            swapping_datasets: Vec::new(),
            reply,
        })
        .await
        .unwrap();
    installed.await.unwrap();
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    rib_tx
        .send(rustbgpd_rib::RibUpdate::SetPeerExportEncoder {
            peer: PeerId::from_addr("10.0.0.2".parse().unwrap()),
            session_id: 1,
            encoder: Arc::new(crate::test_support::AnyExport),
        })
        .await
        .unwrap();
    rib_tx
        .send(flap_window_peer_up(
            "10.0.0.2".parse().unwrap(),
            outbound_tx,
        ))
        .await
        .unwrap();
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let (reply, injected) = oneshot::channel();
    rib_tx
        .send(rustbgpd_rib::RibUpdate::InjectRoute {
            route: rustbgpd_rib::Route {
                prefix,
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                link_local_next_hop: None,
                next_hop_scope: None,
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                attributes: rustbgpd_rib::AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath { segments: vec![] }),
                ]),
                received_at: rustbgpd_rib::route::ReceivedAt::now(),
                origin_type: rustbgpd_rib::RouteOrigin::Local,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                is_stale: false,
                status: rustbgpd_rib::route::PathStatus::default(),
                path_id: 0,
                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                aspa_state: AspaValidation::Unknown,
                received_as_path: None,
                aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
            },
            reply,
        })
        .await
        .unwrap();
    injected.await.unwrap().unwrap();

    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let mut peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    let _acks = peer_manager.install_established_policy_test_peer_losing_route_refresh(neighbor, 1);
    tokio::spawn(peer_manager.run());
    (rib_tx, outbound_rx, peer_tx, internal_tx)
}

/// Routes (withdrawn, announced) since the last call.
async fn wire_counts(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    outbound_rx: &mut mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
) -> (usize, usize) {
    let _ = query_real_update_group_snapshot(rib_tx).await;
    let (mut withdrawn, mut announced) = (0, 0);
    while let Ok(update) = outbound_rx.try_recv() {
        withdrawn += update.withdraw.len() + update.shared_withdraw.len();
        announced += update.announce.len();
    }
    (withdrawn, announced)
}

/// Totals until the peer has the route back, at most 10 seconds.
async fn wire_counts_until_announced(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    outbound_rx: &mut mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
) -> (usize, usize) {
    let started = std::time::Instant::now();
    let mut total = (0, 0);
    while total.1 == 0 && started.elapsed() < std::time::Duration::from_secs(10) {
        let (withdrawn, announced) = wire_counts(rib_tx, outbound_rx).await;
        total = (total.0 + withdrawn, total.1 + announced);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    total
}

/// A refused transaction that attached a peer's first gate made the RIB
/// withdraw and announce its routes, so the refusal must not read as a clean
/// `FAILED_PRECONDITION`.
#[tokio::test]
async fn refused_transaction_that_moved_a_gate_is_fully_compensated() {
    let (rib_tx, mut outbound_rx, peer_tx, internal_tx) = first_gate_harness().await;
    let (config_tx, config_rx) = mpsc::channel(8);
    tokio::spawn(ack_config_transaction_commits(config_rx));
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        BgpMetrics::new(),
    )
    .with_preloaded_planner(internal_tx);
    let apply = |candidate_toml: String| {
        let (controller, peer_tx) = (controller.clone(), peer_tx.clone());
        async move {
            let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
                .await
                .unwrap();
            assert_eq!(
                planned.status,
                RuntimeConfigTransactionStatus::Committable,
                "{}",
                planned.diff.human_text
            );
            controller
                .apply(proto::ApplyConfigTransactionRequest {
                    expected_runtime_snapshot_token: planned.runtime_snapshot_token,
                    ..confirmed_dynamic_request(candidate_toml, "", 0)
                })
                .await
        }
    };
    assert_eq!(
        wire_counts(&rib_tx, &mut outbound_rx).await,
        (0, 1),
        "the peer starts with the route"
    );
    // The peer loses Route Refresh once it answers this edit's refresh.
    apply(first_gate_toml("deny", ""))
        .await
        .expect("first edit applies");
    let _ = wire_counts(&rib_tx, &mut outbound_rx).await;

    let error = apply(first_gate_toml(
        "permit",
        r#"conditional_advertisements = ["gate"]"#,
    ))
    .await
    .expect_err("a peer without Route Refresh refuses the import edit");
    assert_eq!(
        wire_counts_until_announced(&rib_tx, &mut outbound_rx).await,
        (1, 1),
        "the gate withheld the route and gave it back: {error:?}"
    );
    assert!(
        matches!(&error, ConfigTransactionApplyError::FullyCompensated(inner)
            if matches!(**inner, ConfigTransactionApplyError::FailedPrecondition(_))),
        "{error:?}"
    );
}

/// `SetNeighborPeerGroup` refused for the group's MD5 key, after the group's
/// gate was installed and restored.
#[tokio::test]
async fn refused_group_move_that_moved_a_gate_is_fully_compensated() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};

    let (rib_tx, mut outbound_rx, peer_tx, _internal_tx) = first_gate_harness().await;
    assert_eq!(
        wire_counts(&rib_tx, &mut outbound_rx).await,
        (0, 1),
        "the peer starts with the route"
    );
    let (reply, response) = oneshot::channel();
    peer_tx
        .send(PeerManagerCommand::OwnedCatalogMutation {
            mutation: OwnedCatalogMutation::SetNeighborPeerGroup {
                address: "10.0.0.2".parse().unwrap(),
                interface: None,
                peer_group: "gated".to_string(),
            },
            reply,
        })
        .await
        .unwrap();
    let outcome = response.await.unwrap();
    assert_eq!(
        wire_counts_until_announced(&rib_tx, &mut outbound_rx).await,
        (1, 1),
        "the gate withheld the route and gave it back: {outcome:?}"
    );
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
}

/// `PlanConfigTransaction` and `ApplyConfigTransaction` (`rbgp config apply`)
/// must refuse a candidate whose live edit conflicts with a restart-required
/// setting pinned to its running value, naming the restart-waiting setting and
/// telling the operator to change both with a restart.
#[tokio::test]
async fn apply_config_transaction_refuses_pinned_honor_blackhole_with_discard_communities() {
    let make_toml = |honor_blackhole: bool, extra: &str| {
        format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             install_blackhole_discard = true\nhonor_blackhole = {honor_blackhole}\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\n\
             route_server_client = true\n{extra}"
        )
    };
    let current = Config::load_toml_with_diagnostics(&make_toml(true, ""), "current").unwrap();
    let candidate_toml = make_toml(false, "discard_path_attributes = [8]\n");

    let (rib_tx, rib_rx) = mpsc::channel(16);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer_tx, peer_rx) = mpsc::channel(16);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let peer_manager = crate::peer_manager::PeerManager::new_with_config(
        peer_rx,
        internal_rx,
        current.global.asn,
        current.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        current,
    );
    let peer_task = tokio::spawn(peer_manager.run());

    let planned = plan_candidate(&peer_tx, candidate_toml.clone(), String::new(), true)
        .await
        .expect("planner must return a plan");
    assert_eq!(planned.status, RuntimeConfigTransactionStatus::Rejected);
    assert_eq!(planned.supported_sections, Vec::<String>::new());
    let expected = [
        "honor_blackhole",
        "waits for a restart",
        "Communities (8)",
        "change both with a restart",
    ];
    assert!(
        planned.unsupported_sections.iter().any(|section| {
            section.starts_with("reload.validate:")
                && expected.iter().all(|detail| section.contains(detail))
        }),
        "{:?}",
        planned.unsupported_sections
    );
    for detail in expected {
        assert!(
            planned.human_text.contains(detail),
            "{}",
            planned.human_text
        );
    }
    assert!(
        !planned
            .human_text
            .contains("To check the remaining changes"),
        "{}",
        planned.human_text
    );

    let (config_tx, mut config_rx) = mpsc::channel(4);
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx.clone(), Some(config_tx), Vec::new()),
        BgpMetrics::new(),
    );
    let response = controller
        .apply(proto::ApplyConfigTransactionRequest {
            candidate_toml,
            expected_runtime_snapshot_token: planned.runtime_snapshot_token,
            comment: String::new(),
            confirm_timeout_seconds: 0,
            confirm_id: String::new(),
            client_request_id: "pinned-honor-blackhole-discard-8".to_string(),
        })
        .await
        .expect("rejected plan returns an explicit Rejected apply response");
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Rejected as i32,
        "{response:?}"
    );
    assert_eq!(response.committed_sections, Vec::<String>::new());
    assert!(config_rx.try_recv().is_err(), "must not persist");

    peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    peer_task.await.unwrap();
    drop(rib_tx);
    rib_task.await.unwrap();
}

fn plain_transaction_request(candidate_toml: String) -> proto::ApplyConfigTransactionRequest {
    proto::ApplyConfigTransactionRequest {
        candidate_toml,
        expected_runtime_snapshot_token: "kv1:old:1".to_string(),
        ..Default::default()
    }
}

fn rollback_token() -> TransactionConfigRollbackToken {
    let config = Config::load_toml_with_diagnostics(&base_toml(""), "rollback token").unwrap();
    TransactionConfigRollbackToken::capture(Box::new(config))
}

#[tokio::test]
async fn live_policy_publication_ambiguity_fences_without_restoring_runtime() {
    let previous_toml = live_policy_toml("permit");
    let candidate_toml = live_policy_toml("deny");
    let captured_priors = Arc::new(Mutex::new(VecDeque::from([resolved_policy_targets(
        &candidate_toml,
        &previous_toml,
    )])));
    let snapshot_toml = Arc::new(Mutex::new(previous_toml));
    let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), live_impact_plan());
    let apply_calls = Arc::new(Mutex::new(Vec::new()));
    let dynamic_calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_live_policy_peer_manager(
        peer_rx,
        live_impact_plan(),
        snapshot_toml.clone(),
        Arc::new(Mutex::new(VecDeque::from([Ok(())]))),
        captured_priors,
        apply_calls.clone(),
        dynamic_calls,
    ));
    let observed = Arc::new(Mutex::new(None));
    let (config_tx, config_rx) = mpsc::channel(8);
    let bridge = tokio::spawn(staged_transaction_bridge(
        config_rx,
        Ok(()),
        Some(ConfigPersistCommitOutcome::PublicationAmbiguous(
            "post-rename fsync failed".to_string(),
        )),
        observed.clone(),
    ));

    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, Some(config_tx), Vec::new()),
        plain_transaction_request(candidate_toml.clone()),
        internal_tx,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(
            &err,
            ConfigTransactionApplyError::RecoveryRequired {
                reason: RuntimeConfigFenceReason::PublicationAmbiguous,
                message,
            } if message.contains("post-rename fsync failed")
        ),
        "{err:?}"
    );
    assert_eq!(
        apply_calls.lock().await.len(),
        1,
        "an ambiguous publication must never be rolled back as a clean failure"
    );
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    bridge.await.unwrap();
    assert_eq!(
        *observed.lock().await,
        Some(StagedBridgeObservation::Committed)
    );
}

/// A failure that may already have reached the durable config must not be
/// compensated: a rollback would undo a runtime that matches the file.
#[tokio::test]
async fn a_fenced_failure_is_not_rolled_back() {
    // Closed channels: a restore that is tried adds its own error.
    let peer_tx = mpsc::channel(1).0;
    let fib_tx = mpsc::channel(1).0;
    let internal_tx = mpsc::channel(1).0;
    let original = || {
        ApplyFailure::fenced(
            ConfigTransactionApplyError::Internal("already fenced".into()),
            RuntimeConfigFenceReason::PublicationAmbiguous,
        )
    };
    let token = rollback_token;
    let failures = [
        rollback_live_policy_and_snapshot(&peer_tx, &internal_tx, vec![], token(), original())
            .await,
        rollback_peer_reshape_and_snapshot(&peer_tx, &internal_tx, vec![], token(), original())
            .await,
        rollback_static_and_snapshot(&peer_tx, &internal_tx, vec![], token(), original()).await,
        rollback_fib_transaction_after_error(&fib_tx, &internal_tx, vec![], token(), original())
            .await,
        restore_preloaded_snapshot_after_error(&internal_tx, token(), original()).await,
    ];
    for failure in failures {
        assert_eq!(failure.error, original().error);
        assert_eq!(failure.fence_reason, original().fence_reason);
    }
}

#[tokio::test]
async fn a_failed_snapshot_restore_fences_every_kind_of_rollback() {
    let token = rollback_token;
    let original = || {
        ApplyFailure::from(ConfigTransactionApplyError::Internal(
            "publication failed".into(),
        ))
    };
    let assert_snapshot_failure = |failure: ApplyFailure, live_restore_failed: bool| {
        assert!(!live_restore_failed);
        assert_eq!(
            failure.fence_reason,
            Some(RuntimeConfigFenceReason::KnownDivergence)
        );
        assert!(
            matches!(&failure.error, ConfigTransactionApplyError::Internal(message)
                if message.contains("publication failed")
                    && message.contains("rollback failed")
                    && message.contains("snapshot rollback")
                    && message.contains("restore failed")),
            "{failure:?}"
        );
    };
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (failure, ()) = tokio::join!(
        rollback_static_and_snapshot(&peer_tx, &internal_tx, Vec::new(), token(), original()),
        async {
            let Some(InternalCommand::RestoreTransactionConfig { reply, .. }) =
                internal_rx.recv().await
            else {
                panic!("expected static snapshot rollback");
            };
            reply.send(Err("restore failed".to_string())).unwrap();
        }
    );
    assert_snapshot_failure(failure, false);
    assert!(peer_rx.try_recv().is_err());

    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (failure, live_restore_failed) = tokio::join!(
        rollback_peer_reshape_and_snapshot(&peer_tx, &internal_tx, Vec::new(), token(), original()),
        async {
            let Some(PeerManagerCommand::ApplyPeerReshapeSnapshot { reply, .. }) =
                peer_rx.recv().await
            else {
                panic!("expected reshape rollback");
            };
            assert!(reply.send(Ok(Vec::new())).is_ok());
            let Some(InternalCommand::RestoreTransactionConfig { rollback, reply }) =
                internal_rx.recv().await
            else {
                panic!("expected reshape snapshot rollback");
            };
            reply.send(Err("restore failed".to_string())).unwrap();
            rollback.live_restore_failed()
        }
    );
    assert_snapshot_failure(failure, live_restore_failed);

    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (failure, live_restore_failed) = tokio::join!(
        rollback_live_policy_and_snapshot(&peer_tx, &internal_tx, Vec::new(), token(), original()),
        async {
            let Some(PeerManagerCommand::RestoreResolvedPolicySnapshot { reply, .. }) =
                peer_rx.recv().await
            else {
                panic!("expected live-policy rollback");
            };
            reply
                .send(Ok(RestoredPolicySnapshot {
                    priors: Vec::new(),
                    reset_sessions: Vec::new(),
                }))
                .unwrap();
            let Some(InternalCommand::RestoreTransactionConfig { rollback, reply }) =
                internal_rx.recv().await
            else {
                panic!("expected live-policy snapshot rollback");
            };
            reply.send(Err("restore failed".to_string())).unwrap();
            rollback.live_restore_failed()
        }
    );
    assert_snapshot_failure(failure, live_restore_failed);

    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    let (failure, ()) = tokio::join!(
        restore_preloaded_snapshot_after_error(&internal_tx, token(), original()),
        async {
            let Some(InternalCommand::RestoreTransactionConfig { reply, .. }) =
                internal_rx.recv().await
            else {
                panic!("expected snapshot rollback");
            };
            reply.send(Err("restore failed".to_string())).unwrap();
        }
    );
    assert_snapshot_failure(failure, false);
}

/// How a FIB rollback that could not be proven complete is fenced.
#[tokio::test]
async fn a_failed_fib_rollback_reports_what_is_known_about_the_tables() {
    for (outcome, reason, expected) in [
        (
            Some(OwnedFibReplaceOutcome::Applied),
            RuntimeConfigFenceReason::KnownDivergence,
            "restore failed",
        ),
        (
            Some(OwnedFibReplaceOutcome::CompensationAmbiguous(
                "rollback diverged".into(),
            )),
            RuntimeConfigFenceReason::KnownDivergence,
            "rollback diverged",
        ),
        (
            None,
            RuntimeConfigFenceReason::AcknowledgementLost,
            "dropped its reply",
        ),
    ] {
        let (fib_tx, mut fib_rx) = mpsc::channel(1);
        let (internal_tx, mut internal_rx) = mpsc::channel(1);
        let restores_snapshot = matches!(outcome, Some(OwnedFibReplaceOutcome::Applied));
        let original = ApplyFailure::from(ConfigTransactionApplyError::FailedPrecondition(
            "original".to_string(),
        ));
        let (failure, ()) = tokio::join!(
            rollback_fib_transaction_after_error(
                &fib_tx,
                &internal_tx,
                Vec::new(),
                rollback_token(),
                original
            ),
            async {
                let Some(FibRuntimeCommand::OwnedReplaceTables { reply, .. }) = fib_rx.recv().await
                else {
                    panic!("expected the FIB table rollback");
                };
                if let Some(outcome) = outcome {
                    let _ = reply.send(outcome);
                } else {
                    drop(reply);
                }
                if restores_snapshot {
                    let Some(InternalCommand::RestoreTransactionConfig { reply, .. }) =
                        internal_rx.recv().await
                    else {
                        panic!("expected the snapshot rollback");
                    };
                    let _ = reply.send(Err("restore failed".to_string()));
                }
            }
        );
        assert_eq!(failure.fence_reason, Some(reason));
        assert!(
            matches!(&failure.error, ConfigTransactionApplyError::Internal(message)
                if message.contains(expected)),
            "{failure:?}"
        );
        assert!(internal_rx.try_recv().is_err());
    }
}

/// A refused table replacement restores the previous snapshot. One whose
/// effect is unknown keeps the candidate staged and stops later changes.
#[tokio::test]
async fn a_failed_fib_replacement_restores_the_snapshot_only_when_refused() {
    let original = table("edge", 1000);
    let core = table("core", 1001);
    for (outcome, reason, left) in [
        (
            Some(OwnedFibReplaceOutcome::RejectedNoEffect("refused".into())),
            None,
            &original,
        ),
        (
            Some(OwnedFibReplaceOutcome::CompensationAmbiguous(
                "diverged".into(),
            )),
            Some(RuntimeConfigFenceReason::KnownDivergence),
            &core,
        ),
        (
            None,
            Some(RuntimeConfigFenceReason::AcknowledgementLost),
            &core,
        ),
    ] {
        let current = Arc::new(Mutex::new(fib_config(&original)));
        let internal_tx = spawn_typed_transaction_manager_with_current(
            current.clone(),
            plan(
                RuntimeConfigTransactionStatus::Committable,
                vec!["[[fib_tables]]".to_string()],
            ),
        );
        let (fib_tx, mut fib_rx) = mpsc::channel(2);
        let installed = original.clone();
        tokio::spawn(async move {
            let Some(FibRuntimeCommand::GetTables { reply }) = fib_rx.recv().await else {
                panic!("expected the FIB table read");
            };
            let _ = reply.send(vec![installed]);
            let Some(FibRuntimeCommand::OwnedReplaceTables { reply, .. }) = fib_rx.recv().await
            else {
                panic!("expected the FIB table replacement");
            };
            if let Some(outcome) = outcome {
                let _ = reply.send(outcome);
            }
        });
        let observed = Arc::new(Mutex::new(None));
        let (config_tx, config_rx) = mpsc::channel(2);
        let bridge = tokio::spawn(staged_transaction_bridge(
            config_rx,
            Ok(()),
            Some(ConfigPersistCommitOutcome::PublishedDurable),
            observed.clone(),
        ));
        let failure = commit_fib_transaction(
            &deps(
                Some(fib_tx),
                mpsc::channel(1).0,
                Some(config_tx.clone()),
                vec![original.clone()],
            ),
            &internal_tx,
            &config_tx,
            "candidate".to_string(),
            fib_config(&core),
            "next".to_string(),
            proto::UpdateGroupImpactPlan::default(),
            &RuntimeConfigMutationProgress::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(failure.fence_reason, reason, "{failure:?}");
        assert_eq!(*current.lock().await.fib_tables, vec![left.clone()]);
        bridge.await.unwrap();
        assert_eq!(
            *observed.lock().await,
            Some(StagedBridgeObservation::Discarded)
        );
    }
}

#[tokio::test]
async fn transactions_are_refused_once_shutdown_begins() {
    let gate = DaemonGate::new();
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let (config_tx, mut config_rx) = mpsc::channel(1);
    let controller = ConfigTransactionController::new(
        deps_value(None, peer_tx, Some(config_tx), Vec::new()),
        BgpMetrics::new(),
    )
    .with_runtime_config_settlement(RuntimeConfigSettlementWatchdog::new(), gate.clone());
    gate.begin_shutdown();

    let err = controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(
        err,
        ConfigTransactionApplyError::Unavailable(
            "config transaction abort rejected: daemon is shutting down".to_string()
        )
    );
    let err = controller
        .clone()
        .apply(confirmed_dynamic_request(base_toml(""), "deploy-1", 60))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        ConfigTransactionApplyError::Unavailable(
            "config transaction rejected: daemon is shutting down".to_string()
        )
    );
    assert!(peer_rx.try_recv().is_err());
    assert!(config_rx.try_recv().is_err());
    let state = controller.state.lock().await;
    assert!(state.applying_confirm_id.is_none());
    assert!(state.pending.is_none());
    assert!(state.last.is_none());
}

/// A controller whose accepted config is `toml`, serving the one snapshot
/// read a confirmed apply starts with. Any later request finds it closed.
fn controller_after_prior_read(
    dir: &std::path::Path,
    toml: &str,
) -> (
    ConfigTransactionController,
    watch::Sender<Arc<AcceptedConfigSnapshot>>,
) {
    let config_path = dir.join("rustbgpd.toml");
    std::fs::write(&config_path, toml).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (accepted_tx, accepted_rx) = watch::channel(accepted);
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    let toml = toml.to_string();
    tokio::spawn(async move {
        let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = peer_rx.recv().await else {
            panic!("expected the prior snapshot read");
        };
        let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
            toml,
            rpol_files: Vec::new(),
            rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
        }));
    });
    let controller = ConfigTransactionController::new_accepted(
        deps_value(None, peer_tx, None, Vec::new()),
        BgpMetrics::new(),
        accepted_rx,
    );
    (controller, accepted_tx)
}

/// The timed rollback restores the old limit. If the trial had raised it, the
/// rollback could find more routes advertised than the old limit allows.
#[tokio::test]
async fn confirmed_limits_follow_the_peer_across_ipv6_spellings() {
    let prior = base_toml("max_prefixes_out_ipv6_unicast = 1").replace("10.0.0.2", "2001:db8::1");
    for setting in ["max_prefixes_out_ipv6_unicast = 2", ""] {
        let dir = tempfile::tempdir().unwrap();
        let (controller, _accepted) = controller_after_prior_read(dir.path(), &prior);
        let candidate = base_toml(setting).replace("10.0.0.2", "2001:DB8:0:0:0:0:0:1");
        let err = controller
            .clone()
            .apply(confirmed_dynamic_request(candidate, "loosen-v6", 60))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
                if message.contains("may only tighten")),
            "{err:?}"
        );
        assert!(controller.state.lock().await.pending.is_none());
    }
}

#[tokio::test]
async fn a_confirmed_apply_that_loosens_an_outbound_limit_is_refused() {
    let limited = |limit: u32| {
        base_toml("").replace(
            "remote_asn = 65002",
            &format!("remote_asn = 65002\nmax_prefixes_out_ipv4_unicast = {limit}"),
        )
    };
    let dir = tempfile::tempdir().unwrap();
    let (controller, _accepted) = controller_after_prior_read(dir.path(), &limited(100));
    let err = controller
        .clone()
        .apply(confirmed_dynamic_request(limited(200), "loosen-1", 60))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ConfigTransactionApplyError::Refused(ConfigErrorReason::InvalidRequest, message)
            if message.contains("may only tighten max_prefixes_out_ipv4_unicast")),
        "{err:?}"
    );
    let state = controller.state.lock().await;
    assert!(state.applying_confirm_id.is_none());
    assert!(state.pending.is_none());
}

#[tokio::test]
async fn a_candidate_that_changes_while_it_is_planned_asks_for_a_new_plan() {
    let request_candidate = dynamic_candidate_toml();
    let changed_candidate = base_toml("");
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let Some(PeerManagerCommand::PlanConfigTransaction {
            candidate_toml,
            reply,
            ..
        }) = peer_rx.recv().await
        else {
            panic!("expected the public plan request");
        };
        let _ = reply.send(Ok(attach_committed_candidate(
            plan(
                RuntimeConfigTransactionStatus::Committable,
                vec!["[[dynamic_neighbors]]".to_string()],
            ),
            &candidate_toml,
        )));
    });
    let (internal_tx, mut internal_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let Some(InternalCommand::PlanTransactionConfig {
            candidate, reply, ..
        }) = internal_rx.recv().await
        else {
            panic!("expected the typed plan request");
        };
        let changed =
            Config::load_toml_with_diagnostics(&changed_candidate, "changed candidate").unwrap();
        let mut response = plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        );
        response.committed_candidate = Some(RuntimeConfigTransactionCandidate::new(
            crate::config::persisted_config_document(&changed).unwrap(),
        ));
        let _ = reply.send(Ok(PlannedTransactionConfig {
            plan: response,
            candidate,
        }));
    });
    let err = apply_config_transaction_with_internal(
        deps(None, peer_tx, None, Vec::new()),
        plain_transaction_request(request_candidate),
        internal_tx,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, ConfigTransactionApplyError::Refused(ConfigErrorReason::Replan, message)
            if message.contains("typed transaction candidate changed while it was being planned")),
        "{err:?}"
    );
}

async fn fake_peer_manager_publication_failure(
    mut rx: mpsc::Receiver<PeerManagerCommand>,
    plan: RuntimeConfigTransactionPlan,
    fail_operation: &'static str,
) {
    while let Some(command) = rx.recv().await {
        match command {
            PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                let result = match operation {
                    ConfiguredOwnerPublicationOperation::Begin => {
                        Ok(ConfiguredOwnerPublicationReceipt(1))
                    }
                    ConfiguredOwnerPublicationOperation::Publish(_)
                        if fail_operation == "publish" =>
                    {
                        Err(rustbgpd_api::peer_types::ConfiguredOwnerPublicationError::StaleAuthority)
                    }
                    ConfiguredOwnerPublicationOperation::Discard(_)
                        if fail_operation == "discard" =>
                    {
                        Err(rustbgpd_api::peer_types::ConfiguredOwnerPublicationError::StaleAuthority)
                    }
                    ConfiguredOwnerPublicationOperation::Publish(receipt)
                    | ConfiguredOwnerPublicationOperation::Discard(receipt) => Ok(receipt),
                };
                let _ = reply.send(result);
            }
            PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                reply,
                ..
            } => {
                let _ = reply.send(Ok(attach_committed_candidate(
                    plan.clone(),
                    &candidate_toml,
                )));
            }
            PeerManagerCommand::CommitConfigSnapshotStage { reply } => {
                let _ = reply.send(Ok(()));
            }
            _ => panic!("unexpected peer-manager command in publication failure test"),
        }
    }
}

#[tokio::test]
async fn an_unsettled_configured_owner_publication_fences() {
    for (fail_operation, committed) in [("publish", true), ("discard", false)] {
        let plan = plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[dynamic_neighbors]]".to_string()],
        );
        let snapshot_toml = Arc::new(Mutex::new(base_toml("")));
        let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), plan.clone());
        let (peer_tx, peer_rx) = mpsc::channel(8);
        tokio::spawn(fake_peer_manager_publication_failure(
            peer_rx,
            plan.clone(),
            fail_operation,
        ));
        let (config_tx, config_rx) = mpsc::channel(8);
        if committed {
            tokio::spawn(ack_config_transaction_commits(config_rx));
        } else {
            tokio::spawn(reject_config_transaction_publishes(config_rx));
        }
        let err = apply_config_transaction_with_internal(
            deps(None, peer_tx, Some(config_tx), Vec::new()),
            plain_transaction_request(dynamic_candidate_toml()),
            internal_tx,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                ConfigTransactionApplyError::RecoveryRequired {
                    reason: RuntimeConfigFenceReason::KnownDivergence,
                    message,
                } if message.contains("configured-owner publication failed")
            ),
            "{fail_operation}: {err:?}"
        );
    }
}

/// The file may already hold the candidate, so neither kind of change is
/// undone when the persister does not answer the commit.
#[tokio::test]
async fn a_lost_commit_answer_keeps_the_applied_change_and_fences() {
    for (section, extra, added_peers) in [
        (
            "[peer_groups] catalog",
            "\n[peer_groups.prep-only]\nhold_time = 120\n",
            0,
        ),
        (
            "[[neighbors]] add",
            "\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\n",
            1,
        ),
    ] {
        let candidate_toml = base_toml(extra);
        let plan = plan(
            RuntimeConfigTransactionStatus::Committable,
            vec![section.to_string()],
        );
        let snapshot_toml = Arc::new(Mutex::new(base_toml("")));
        let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), plan.clone());
        let peers = Arc::new(Mutex::new(Vec::new()));
        let (peer_tx, peer_rx) = mpsc::channel(8);
        tokio::spawn(fake_snapshot_peer_manager(
            peer_rx,
            plan,
            snapshot_toml.clone(),
            peers.clone(),
        ));
        let (config_tx, config_rx) = mpsc::channel(8);
        tokio::spawn(drop_config_transaction_commit_acks(config_rx));
        let err = apply_config_transaction_with_internal(
            deps(None, peer_tx, Some(config_tx), Vec::new()),
            plain_transaction_request(candidate_toml.clone()),
            internal_tx,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                ConfigTransactionApplyError::RecoveryRequired {
                    reason: RuntimeConfigFenceReason::AcknowledgementLost,
                    message,
                } if message.contains("dropped transaction persistence acknowledgement")
            ),
            "{section}: {err:?}"
        );
        assert_eq!(peers.lock().await.len(), added_peers, "{section}");
        assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
    }
}

#[tokio::test]
async fn a_neighbor_that_cannot_be_added_at_runtime_restores_the_snapshot() {
    let add_plan = || {
        plan(
            RuntimeConfigTransactionStatus::Committable,
            vec!["[[neighbors]] add".to_string()],
        )
    };
    let cases = [
        (
            base_toml(
                r#"
[peer_groups.secure]
md5_password = "secret"

[[neighbors]]
address = "10.0.0.5"
remote_asn = 65005
peer_group = "secure"
"#,
            ),
            "added neighbor 10.0.0.5 resolves md5_password or ttl_security",
        ),
        (
            base_toml(
                r#"
[[neighbors]]
address = "fe80::5"
interface = "rbgp-missing"
remote_asn = 65005
"#,
            ),
            "rbgp-missing",
        ),
    ];
    for (candidate_toml, expected) in cases {
        let previous_toml = base_toml("");
        let snapshot_toml = Arc::new(Mutex::new(previous_toml.clone()));
        let internal_tx = spawn_typed_transaction_manager(snapshot_toml.clone(), add_plan());
        let peers = Arc::new(Mutex::new(Vec::new()));
        let (peer_tx, peer_rx) = mpsc::channel(8);
        tokio::spawn(fake_snapshot_peer_manager(
            peer_rx,
            add_plan(),
            snapshot_toml.clone(),
            peers.clone(),
        ));
        let observed = Arc::new(Mutex::new(None));
        let (config_tx, config_rx) = mpsc::channel(8);
        let bridge = tokio::spawn(staged_transaction_bridge(
            config_rx,
            Ok(()),
            Some(ConfigPersistCommitOutcome::PublishedDurable),
            observed.clone(),
        ));
        let err = apply_config_transaction_with_internal(
            deps(None, peer_tx, Some(config_tx), Vec::new()),
            plain_transaction_request(candidate_toml),
            internal_tx,
        )
        .await
        .unwrap_err();
        let message = match &err {
            ConfigTransactionApplyError::FailedPrecondition(message)
            | ConfigTransactionApplyError::InvalidArgument(message) => message,
            other => panic!("{expected}: unexpected error {other:?}"),
        };
        assert!(message.contains(expected), "{expected}: {err:?}");
        assert!(peers.lock().await.is_empty());
        assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
        bridge.await.unwrap();
        assert_eq!(
            *observed.lock().await,
            Some(StagedBridgeObservation::Discarded)
        );
    }
}

#[tokio::test]
async fn a_confirmed_rollback_without_changes_leaves_nothing_pending() {
    let dir = tempfile::tempdir().unwrap();
    let previous_toml = base_toml("hold_time = 45");
    record_v2_history(dir.path(), &previous_toml);
    let current_toml = base_toml("");
    let _ = record_v2_history(dir.path(), &current_toml);
    let config_path = dir.path().join("runtime.toml");
    std::fs::write(&config_path, &current_toml).unwrap();
    let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
    let (_accepted_tx, accepted_rx) = watch::channel(accepted);
    let snapshot_toml = Arc::new(Mutex::new(current_toml.clone()));
    let (peer_tx, peer_rx) = mpsc::channel(8);
    tokio::spawn(fake_snapshot_peer_manager(
        peer_rx,
        plan(RuntimeConfigTransactionStatus::Noop, Vec::new()),
        snapshot_toml.clone(),
        Arc::new(Mutex::new(Vec::new())),
    ));
    let (config_tx, _config_rx) = mpsc::channel(8);
    let control = TypedTransactionFakeControl::default();
    control
        .plans
        .lock()
        .await
        .push_back(plan(RuntimeConfigTransactionStatus::Noop, Vec::new()));
    let internal_tx = spawn_typed_transaction_manager_controlled(
        snapshot_toml.clone(),
        plan(RuntimeConfigTransactionStatus::Noop, Vec::new()),
        control,
    );
    let controller = ConfigTransactionController::new_accepted(
        FibTableControlDeps {
            config_history_dir: Some(dir.path().to_path_buf()),
            ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
        },
        BgpMetrics::new(),
        accepted_rx,
    )
    .with_preloaded_planner(internal_tx);
    let response = controller
        .clone()
        .rollback(proto::RollbackConfigTransactionRequest {
            index: 1,
            expected_runtime_snapshot_token: String::new(),
            client_request_id: "custom-rollback".to_string(),
            comment: String::new(),
            confirm_id: "same-config".to_string(),
            confirm_timeout_seconds: 0,
        })
        .await
        .unwrap();
    assert_eq!(
        response.status,
        proto::ConfigTransactionPlanStatus::Noop as i32
    );
    assert_eq!(response.human_text, "No changes.\n");
    let state = controller.state.lock().await;
    assert!(state.applying_confirm_id.is_none());
    assert!(state.pending.is_none());
    assert!(state.last.is_none());
    drop(state);
    assert_snapshot_matches_config(&snapshot_toml.lock().await, &current_toml);
}

#[tokio::test(start_paused = true)]
async fn undo_stays_fenced_until_the_journal_removal_is_durable() {
    use proto::ConfigTransactionConfirmationStatus::{AbortFailed, AutoRevertFailed};
    for expected in [AbortFailed, AutoRevertFailed] {
        let harness = external_fib_harness(60, None).await;
        let controller = &harness.controller;
        let id = "external-fib";
        {
            let mut state = controller.state.lock().await;
            let pending = state.pending.as_mut().unwrap();
            pending
                .v3_files
                .as_ref()
                .unwrap()
                .fail_locator_directory_sync_once_for_test();
            if expected == AutoRevertFailed {
                pending.deadline = tokio::time::Instant::now();
            }
        }
        let err = if expected == AbortFailed {
            controller
                .clone()
                .abort(proto::AbortConfigTransactionRequest {
                    confirm_id: id.to_string(),
                })
                .await
                .unwrap_err()
        } else {
            let wait = auto_revert_wait(controller, id).await;
            controller.clone().auto_revert(wait).await.unwrap_err()
        };
        assert!(
            matches!(
                &err,
                ConfigTransactionApplyError::RecoveryRequired {
                    reason: RuntimeConfigFenceReason::PublicationAmbiguous,
                    message,
                } if message.contains("remains nonterminal because durable v3 locator removal failed")
            ),
            "{err:?}"
        );
        assert_eq!(*harness.fib_state.lock().await, vec![table("edge", 1000)]);
        let status = controller.status().await.unwrap();
        let confirmation = status.confirmation.unwrap();
        assert_eq!(confirmation.confirm_id, id);
        assert_eq!(confirmation.status, expected as i32);
        assert!(
            status.human_text.contains("recovery is required"),
            "{}",
            status.human_text
        );
        assert_eq!(confirmation.human_text, status.human_text.trim_end());
        controller
            .reject_if_pending("edit")
            .await
            .expect_err("pending must survive failed locator removal");
        harness.ack_task.abort();
    }
}

/// The peer manager took the command, so the neighbor may have changed even
/// though the answer was lost. A closed peer manager changed nothing.
#[tokio::test]
async fn a_lost_static_neighbor_answer_fences_and_a_refused_send_does_not() {
    let peer = peer_config_from_toml(&base_toml(""), "10.0.0.2");
    let key = PeerKey::new("10.0.0.2".parse().unwrap(), None, None);
    for accepted in [true, false] {
        for operation in ["add", "delete", "reconfigure", "update"] {
            let (tx, mut rx) = mpsc::channel(1);
            if !accepted {
                rx.close();
            }
            let actor = tokio::spawn(async move { drop(rx.recv().await) });
            let error = match operation {
                "add" => add_static_peer(&tx, peer.clone()).await.err(),
                "delete" => delete_static_peer(&tx, key.clone()).await.err(),
                "reconfigure" => reconfigure_static_peer(&tx, peer.clone(), false)
                    .await
                    .err(),
                _ => hot_update_static_peer(&tx, peer.clone(), false).await.err(),
            };
            actor.await.unwrap();
            if accepted {
                assert!(
                    matches!(
                        &error,
                        Some(ConfigTransactionApplyError::RecoveryRequired {
                            reason: RuntimeConfigFenceReason::AcknowledgementLost,
                            message,
                        }) if message.contains(&format!("static-neighbor {operation}"))
                    ),
                    "{operation}: {error:?}"
                );
            } else {
                assert!(
                    matches!(&error, Some(ConfigTransactionApplyError::Unavailable(_))),
                    "{operation}: {error:?}"
                );
            }
        }
    }
}

#[test]
fn local_address_same_source_edit_resets_in_transaction() {
    let text = base_toml("");
    let mut before = Config::load_toml_with_diagnostics(&text, "test.toml").unwrap();
    before.global.listen_addresses = Some(vec!["10.0.0.1".parse().unwrap()]);
    let mut after = before.clone();
    after.neighbors[0].local_address = Some("10.0.0.1".into());
    for (old, new) in [(&before, &after), (&after, &before)] {
        let diff = crate::config::diff_config(old, new);
        assert!(!diff.neighbors.changed[0].resets_session);
        let (_, resets) = split_in_place_edits(old, new, vec![new.neighbors[0].clone()]).unwrap();
        assert_eq!(
            resets.len(),
            1,
            "ApplyConfigTransaction resets static neighbors when explicit local_address presence changes"
        );
    }
}

/// A rollback request while a confirmed transaction owns the fence reports
/// the pending transaction before reading history or its external sources.
/// The controller has no history directory here: before, that storage error
/// won over the pending refusal.
#[tokio::test]
async fn rollback_in_confirm_window_prefers_pending_over_history_errors() {
    let (controller, _snapshot, ack_task) =
        confirmed_dynamic_controller(base_toml(""), dynamic_candidate_toml()).await;
    for index in [1, 9] {
        let error = controller
            .clone()
            .rollback(proto::RollbackConfigTransactionRequest {
                index,
                ..Default::default()
            })
            .await
            .expect_err("a rollback while a confirmed transaction is pending must be refused");
        assert!(
            matches!(
                &error,
                ConfigTransactionApplyError::Refused(ConfigErrorReason::Pending, message)
                    if message.contains("\"deploy-1\"") && message.contains("awaiting confirmation")
            ),
            "{index}: {error:?}"
        );
    }
    controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("the pending transaction must still own the fence");
    ack_task.abort();
}

/// A timeout auto-revert whose restore fails partway fences for supervised
/// recovery, and status names recovery instead of offering retry or confirm.
#[tokio::test(start_paused = true)]
async fn auto_revert_partway_restore_fences_status_to_recovery() {
    let edit = confirmed_import_edit(1, false, true).await;
    {
        let mut state = edit.controller.state.lock().await;
        state
            .pending
            .as_mut()
            .expect("confirmed apply must be pending")
            .deadline = tokio::time::Instant::now();
    }
    let wait = auto_revert_wait(&edit.controller, "deploy-1").await;
    let error = edit
        .controller
        .clone()
        .auto_revert(wait)
        .await
        .expect_err("a partway restore cannot complete the auto-revert");
    assert_eq!(
        error.fence_reason(),
        Some(RuntimeConfigFenceReason::KnownDivergence),
        "{error:?}"
    );
    let status = edit.controller.status().await.expect("status must succeed");
    let confirmation = status.confirmation.unwrap();
    assert_eq!(
        proto::ConfigTransactionConfirmationStatus::try_from(confirmation.status),
        Ok(proto::ConfigTransactionConfirmationStatus::AutoRevertFailed)
    );
    assert_eq!(
        status.human_text,
        "Automatic rollback failed; recovery is required. Config mutations are fenced. Retrying abort or confirming will not help. Check the journal locator and the recovery result after restart.\n"
    );
    assert_eq!(confirmation.human_text, status.human_text.trim_end());
    edit.controller
        .reject_if_pending("test mutation")
        .await
        .expect_err("a fenced transaction must keep the mutation fence closed");
}

mod bfd_catalog {
    use super::*;

    const FAST: &str = "[[bfd_profiles]]\nname = \"fast\"\n";
    const EDIT: &str = "[[bfd_profiles]]\nname = \"fast\"\nmultiplier = 5\n";
    const MEMBER: &str = "bfd = { profile = \"fast\" }\n";

    fn controller(initial: &str, fail_save: bool) -> ConfigTransactionController {
        let current = Config::load_toml_with_diagnostics(&base_toml(initial), "current").unwrap();
        let (rib_tx, rib_rx) = mpsc::channel(16);
        let (query_tx, query_rx) = mpsc::channel(1);
        let rib = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
        tokio::spawn(async move {
            let _keep = query_tx;
            Box::pin(rib.run()).await;
        });
        let (peer_tx, peer_rx) = mpsc::channel(16);
        let (internal_tx, internal_rx) = mpsc::channel(8);
        let manager = crate::peer_manager::PeerManager::new_with_config(
            peer_rx,
            internal_rx,
            current.global.asn,
            current.global.router_id.parse().unwrap(),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            current,
        );
        tokio::spawn(manager.run());
        let (config_tx, config_rx) = mpsc::channel(8);
        if fail_save {
            tokio::spawn(reject_config_transaction_publishes(config_rx));
        } else {
            tokio::spawn(ack_config_transaction_commits(config_rx));
        }
        ConfigTransactionController::new(
            deps_value(None, peer_tx, Some(config_tx), Vec::new()),
            BgpMetrics::new(),
        )
        .with_preloaded_planner(internal_tx)
    }

    async fn profiles(c: &ConfigTransactionController) -> Vec<crate::config::BfdProfileConfig> {
        crate::reload::runtime_config_snapshot(&c.deps.peer_mgr_tx)
            .await
            .unwrap()
            .bfd_profiles
    }

    async fn apply(
        c: &ConfigTransactionController,
        extra: &str,
        timeout: u32,
    ) -> Result<(), ConfigTransactionApplyError> {
        let candidate = base_toml(extra);
        let plan = plan_candidate(&c.deps.peer_mgr_tx, candidate.clone(), String::new(), true)
            .await
            .unwrap();
        assert_eq!(
            plan.status,
            RuntimeConfigTransactionStatus::Committable,
            "{}",
            plan.human_text
        );
        let response = c
            .clone()
            .apply(proto::ApplyConfigTransactionRequest {
                expected_runtime_snapshot_token: plan.runtime_snapshot_token,
                ..confirmed_dynamic_request(
                    candidate,
                    if timeout == 0 { "" } else { "deploy-1" },
                    timeout,
                )
            })
            .await?;
        assert_eq!(
            response.status,
            proto::ConfigTransactionPlanStatus::Committable as i32,
            "{}",
            response.human_text
        );
        Ok(())
    }

    #[tokio::test]
    async fn add_edit_and_delete_unused() {
        let c = controller("", false);
        apply(&c, FAST, 0).await.unwrap();
        assert_eq!(profiles(&c).await[0].name, "fast");
        apply(&c, EDIT, 0).await.unwrap();
        assert_eq!(profiles(&c).await[0].multiplier, 5);
        apply(&c, "", 0).await.unwrap();
        assert_eq!(
            profiles(&c).await,
            Vec::<crate::config::BfdProfileConfig>::new()
        );
    }

    #[tokio::test]
    async fn refused_detach_plan_does_not_promise_a_second_reload() {
        let c = controller(&format!("{MEMBER}{FAST}"), false);
        let plan = plan_candidate(&c.deps.peer_mgr_tx, base_toml(EDIT), String::new(), true)
            .await
            .unwrap();
        assert_eq!(plan.status, RuntimeConfigTransactionStatus::Rejected);
        assert!(
            !plan.diff.human_text.contains("Reload again"),
            "{}",
            plan.diff.human_text
        );
        let json: serde_json::Value = serde_json::from_str(&plan.diff.diff_json).unwrap();
        assert!(json.get("reload_again").is_none(), "{json}");
        assert!(
            plan.human_text.contains("10.0.0.2") && plan.human_text.contains("SIGHUP first"),
            "{}",
            plan.human_text
        );
        assert!(!plan.human_text.contains("Apply [[bfd_profiles]] alone"));
    }

    #[tokio::test]
    async fn refuse_used_or_mixed() {
        let attached = format!("{MEMBER}{FAST}");
        for (initial, next, reason) in [
            (attached.as_str(), format!("{MEMBER}{EDIT}"), "10.0.0.2"),
            ("", attached.clone(), "SIGHUP"),
        ] {
            let c = controller(initial, false);
            let plan = plan_candidate(&c.deps.peer_mgr_tx, base_toml(&next), String::new(), true)
                .await
                .unwrap();
            assert_eq!(plan.status, RuntimeConfigTransactionStatus::Rejected);
            assert!(plan.human_text.contains(reason), "{}", plan.human_text);
        }
    }

    #[tokio::test]
    async fn failed_save_restores_catalog() {
        let c = controller(FAST, true);
        let before = profiles(&c).await;
        let error = apply(&c, EDIT, 0).await.unwrap_err();
        assert!(format!("{error:?}").contains("persist rejected by test"));
        assert!(error.fence_reason().is_none());
        assert_eq!(profiles(&c).await, before);
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_and_explicit_undo_restore_catalog() {
        use proto::ConfigTransactionConfirmationStatus as Status;
        for expiry in [false, true] {
            let c = controller(FAST, false);
            let before = profiles(&c).await;
            apply(&c, EDIT, if expiry { 1 } else { 60 }).await.unwrap();
            assert_eq!(profiles(&c).await[0].multiplier, 5);
            let expected = if expiry {
                tokio::time::sleep(Duration::from_millis(1100)).await;
                drop(c.deps.lock.acquire().await.unwrap());
                Status::AutoReverted
            } else {
                c.clone()
                    .abort(proto::AbortConfigTransactionRequest {
                        confirm_id: "deploy-1".into(),
                    })
                    .await
                    .unwrap();
                Status::Aborted
            };
            assert_eq!(
                c.status().await.unwrap().confirmation.unwrap().status,
                expected as i32
            );
            assert_eq!(profiles(&c).await, before);
        }
    }
}

mod bmp_switch {
    use super::*;

    fn bmp_candidate_toml() -> String {
        base_toml(
            r#"
[bmp]
sys_name = "edge"

[[bmp.collectors]]
address = "192.0.2.20:5000"
monitor = ["loc_rib"]
"#,
        )
    }

    fn bmp_controller(
        previous_toml: String,
        metrics: BgpMetrics,
    ) -> (
        ConfigTransactionController,
        Arc<Mutex<String>>,
        tokio::task::JoinHandle<()>,
    ) {
        let snapshot_toml = Arc::new(Mutex::new(previous_toml));
        let peers = Arc::new(Mutex::new(Vec::new()));
        let (peer_tx, peer_rx) = mpsc::channel(8);
        tokio::spawn(fake_snapshot_peer_manager(
            peer_rx,
            plan(
                RuntimeConfigTransactionStatus::Committable,
                vec!["[bmp]".to_string()],
            ),
            snapshot_toml.clone(),
            peers,
        ));
        let (config_tx, config_rx) = mpsc::channel(8);
        let ack_task = tokio::spawn(ack_config_transaction_commits(config_rx));
        let controller = with_test_preloaded_plan(
            ConfigTransactionController::new(
                FibTableControlDeps {
                    confirm_journal_path: None,
                    ..deps_value(None, peer_tx, Some(config_tx), Vec::new())
                },
                metrics,
            ),
            plan(
                RuntimeConfigTransactionStatus::Committable,
                vec!["[bmp]".to_string()],
            ),
            snapshot_toml.clone(),
        );
        (controller, snapshot_toml, ack_task)
    }

    #[tokio::test]
    async fn bmp_apply_reports_running_switch_only_while_pending() {
        let candidate_toml = bmp_candidate_toml();
        for pending in [false, true] {
            let metrics = BgpMetrics::new();
            metrics.set_bmp_switch_pending(pending);
            let (controller, snapshot_toml, ack_task) = bmp_controller(base_toml(""), metrics);
            let response = controller
                .clone()
                .apply(plain_transaction_request(candidate_toml.clone()))
                .await
                .expect("BMP transaction must be accepted");
            assert_eq!(
                response.status,
                proto::ConfigTransactionPlanStatus::Committable as i32
            );
            assert_eq!(
                response.human_text.matches(BMP_SWITCH_PENDING_NOTE).count(),
                usize::from(pending),
                "{pending}: {}",
                response.human_text
            );
            if pending {
                assert!(
                    response
                        .human_text
                        .contains("BMP collector switch had not finished"),
                    "{}",
                    response.human_text
                );
            }
            assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
            ack_task.abort();
        }
    }

    #[tokio::test]
    async fn confirmed_bmp_apply_and_confirm_report_running_switch() {
        let metrics = BgpMetrics::new();
        metrics.set_bmp_switch_pending(true);
        let previous_toml = base_toml("");
        let candidate_toml = bmp_candidate_toml();
        let (controller, snapshot_toml, ack_task) = bmp_controller(previous_toml, metrics);
        let response = controller
            .clone()
            .apply(confirmed_dynamic_request(
                candidate_toml.clone(),
                "deploy-bmp",
                60,
            ))
            .await
            .expect("confirmed BMP apply must be accepted");
        assert_eq!(
            response.human_text.matches(BMP_SWITCH_PENDING_NOTE).count(),
            1,
            "{}",
            response.human_text
        );
        assert!(
            response
                .human_text
                .contains("Confirmed transaction pending")
        );
        let confirmed = controller
            .clone()
            .confirm(proto::ConfirmConfigTransactionRequest {
                confirm_id: "deploy-bmp".to_string(),
            })
            .await
            .expect("confirm must accept the settled transaction");
        assert!(confirmed.human_text.contains("committed permanently"));
        assert_eq!(
            confirmed
                .human_text
                .matches(BMP_SWITCH_PENDING_NOTE)
                .count(),
            1,
            "{}",
            confirmed.human_text
        );
        assert!(
            confirmed
                .confirmation
                .as_ref()
                .expect("confirmation record")
                .human_text
                .contains(BMP_SWITCH_PENDING_NOTE)
        );
        let status = controller.status().await.expect("status must succeed");
        assert_eq!(status.human_text, confirmed.human_text);
        assert_snapshot_matches_config(&snapshot_toml.lock().await, &candidate_toml);
        ack_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn bmp_timer_undo_reports_running_switch() {
        let metrics = BgpMetrics::new();
        metrics.set_bmp_switch_pending(true);
        let previous_toml = base_toml("");
        let candidate_toml = bmp_candidate_toml();
        let (controller, snapshot_toml, ack_task) = bmp_controller(previous_toml.clone(), metrics);
        controller
            .clone()
            .apply(confirmed_dynamic_request(
                candidate_toml.clone(),
                "deploy-bmp",
                1,
            ))
            .await
            .expect("confirmed BMP apply must be accepted");
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        drop(controller.deps.lock.acquire().await.expect("coordinator"));
        let status = controller.status().await.expect("status must succeed");
        let confirmation = status.confirmation.as_ref().expect("confirmation record");
        assert_eq!(
            proto::ConfigTransactionConfirmationStatus::try_from(confirmation.status),
            Ok(proto::ConfigTransactionConfirmationStatus::AutoReverted)
        );
        assert!(
            status
                .human_text
                .contains("timed out and was automatically rolled back"),
            "{}",
            status.human_text
        );
        assert_eq!(
            status.human_text.matches(BMP_SWITCH_PENDING_NOTE).count(),
            1,
            "{}",
            status.human_text
        );
        assert!(confirmation.human_text.contains(BMP_SWITCH_PENDING_NOTE));
        assert_snapshot_matches_config(&snapshot_toml.lock().await, &previous_toml);
        ack_task.abort();
    }
}
