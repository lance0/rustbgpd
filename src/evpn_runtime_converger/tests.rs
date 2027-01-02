mod source_authority;

use std::time::{Duration, Instant as StdInstant};

use rustbgpd_evpn::runtime_plan_shape::{
    is_additive_build_up_plan, is_ip_vrf_relink_plan, is_l2vni_mixed_plan, is_l2vni_swap_plan,
    is_tenant_teardown_plan, validate_additive_build_up,
    validate_ethernet_segment_member_vnis_present, validate_ip_vrf_relink, validate_l2vni_mixed,
    validate_l2vni_swap, validate_no_unexpected_relink, validate_single_ethernet_segment_add,
    validate_single_ethernet_segment_delete, validate_single_ethernet_segment_redefine,
    validate_single_ip_vrf_delete, validate_single_ip_vrf_redefine, validate_single_l2vni_delete,
    validate_single_l2vni_redefine, validate_tenant_teardown,
};
use rustbgpd_evpn_linux::worker_progress::WorkerProgress;
use rustbgpd_rib::RibCommandError;
use tokio::sync::{broadcast, watch};

use super::*;

impl EvpnRuntimeReloadApply {
    pub(crate) async fn apply_config(
        &self,
        config: &Config,
    ) -> Result<EvpnRuntimeReloadApplyResult, GrpcEvpnRuntimeApplyError> {
        let response = self.apply_candidate_config(config, false).await?;
        let outcome = response_to_reload_outcome(response.outcome)?;
        Ok(EvpnRuntimeReloadApplyResult {
            outcome,
            message: response.message,
        })
    }
}

fn evpn_runtime_candidate_from_toml(
    candidate_toml: &str,
) -> Result<rustbgpd_evpn::EvpnRuntimeCandidate, GrpcEvpnRuntimeApplyError> {
    if candidate_toml.trim().is_empty() {
        return Err(GrpcEvpnRuntimeApplyError::InvalidArgument(
            "candidate_toml must contain a full rustbgpd config".to_string(),
        ));
    }
    let candidate_toml = crate::test_support::tier_authorized_uds_test_config(candidate_toml);
    let candidate =
        Config::load_toml_with_diagnostics(&candidate_toml, "candidate EVPN runtime config")
            .map_err(GrpcEvpnRuntimeApplyError::InvalidArgument)?;
    crate::test_support::assert_tier_authorized_test_config(&candidate);
    evpn_runtime_candidate_from_config(&candidate, &crate::config::AutoLacpEsis::default())
}

pub(crate) async fn apply_evpn_runtime_request(
    request: &proto::ApplyEvpnRuntimeRequest,
    coordinator: &Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>,
    apply_lock: &tokio::sync::Mutex<()>,
    converger: &dyn DaemonEvpnRuntimeConverger,
) -> Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError> {
    apply_evpn_runtime_request_with_metrics(
        request,
        coordinator,
        apply_lock,
        converger,
        &BgpMetrics::new(),
    )
    .await
}

/// Same as [`apply_evpn_runtime_request`] but with a caller-owned metrics
/// handle, so a test can assert the fail-stop counter moved.
pub(crate) async fn apply_evpn_runtime_request_with_metrics(
    request: &proto::ApplyEvpnRuntimeRequest,
    coordinator: &Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>,
    apply_lock: &tokio::sync::Mutex<()>,
    converger: &dyn DaemonEvpnRuntimeConverger,
    metrics: &BgpMetrics,
) -> Result<proto::ApplyEvpnRuntimeResponse, GrpcEvpnRuntimeApplyError> {
    let candidate = evpn_runtime_candidate_from_toml(&request.candidate_toml)?;
    let _apply_guard = apply_lock.lock().await;
    apply_evpn_runtime_candidate_locked(
        candidate,
        request.validate_only,
        coordinator,
        converger,
        &BTreeSet::new(),
        metrics,
        || {},
        None,
    )
    .await
}

#[derive(Clone)]
struct TestRuntimeConverger {
    result: Result<(), DaemonEvpnRuntimeConvergeError>,
}

impl TestRuntimeConverger {
    const fn ok() -> Self {
        Self { result: Ok(()) }
    }

    fn unsupported(message: &str) -> Self {
        Self {
            result: Err(DaemonEvpnRuntimeConvergeError::unsupported(message)),
        }
    }

    fn failed(message: &str) -> Self {
        Self {
            result: Err(DaemonEvpnRuntimeConvergeError::failed(message)),
        }
    }
}

impl DaemonEvpnRuntimeConverger for TestRuntimeConverger {
    fn converge<'a>(
        &'a self,
        _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async move { self.result.clone() })
    }
}

fn reload_test_state(
    generation: rustbgpd_evpn::EvpnRuntimeGeneration,
    lifecycle: rustbgpd_evpn::EvpnRuntimeLifecycle,
    mutation_state: rustbgpd_evpn::EvpnRuntimeMutationState,
) -> EvpnRuntimeReloadState {
    EvpnRuntimeReloadState {
        generation,
        lifecycle,
        mutation_state,
    }
}

#[test]
fn reload_classifier_reports_determinate_idle_rejection() {
    let state = reload_test_state(
        rustbgpd_evpn::EvpnRuntimeGeneration::STARTUP,
        rustbgpd_evpn::EvpnRuntimeLifecycle::Active,
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
    );
    let terminal = classify_reload_terminal(
        state,
        state,
        Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(
            "unsupported candidate".to_string(),
        )),
    );
    assert!(matches!(
        terminal,
        EvpnRuntimeReloadTerminal::RejectedNoEffect(_)
    ));
}

#[test]
fn reload_classifier_reports_advanced_generation_as_known_partial() {
    let before = reload_test_state(
        rustbgpd_evpn::EvpnRuntimeGeneration::STARTUP,
        rustbgpd_evpn::EvpnRuntimeLifecycle::Active,
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
    );
    let after = reload_test_state(
        rustbgpd_evpn::EvpnRuntimeGeneration::STARTUP.next(),
        rustbgpd_evpn::EvpnRuntimeLifecycle::Active,
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
    );
    let terminal = classify_reload_terminal(
        before,
        after,
        Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(
            "decomposed step failed".to_string(),
        )),
    );
    assert!(matches!(
        terminal,
        EvpnRuntimeReloadTerminal::KnownPartial(_)
    ));
}

#[test]
fn reload_classifier_reports_failed_or_degraded_state_as_divergence() {
    let before = reload_test_state(
        rustbgpd_evpn::EvpnRuntimeGeneration::STARTUP,
        rustbgpd_evpn::EvpnRuntimeLifecycle::Active,
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
    );
    let after = reload_test_state(
        before.generation,
        rustbgpd_evpn::EvpnRuntimeLifecycle::Degraded,
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed,
    );
    let terminal = classify_reload_terminal(
        before,
        after,
        Err(GrpcEvpnRuntimeApplyError::FailedPrecondition(
            "converger failed after effects".to_string(),
        )),
    );
    assert!(matches!(
        terminal,
        EvpnRuntimeReloadTerminal::KnownDivergence(_)
    ));
}

#[tokio::test]
async fn reload_classifier_reports_transport_and_join_uncertainty_as_ambiguous() {
    let state = reload_test_state(
        rustbgpd_evpn::EvpnRuntimeGeneration::STARTUP,
        rustbgpd_evpn::EvpnRuntimeLifecycle::Active,
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
    );
    for error in [
        GrpcEvpnRuntimeApplyError::Internal("internal".to_string()),
        GrpcEvpnRuntimeApplyError::Unavailable("unavailable".to_string()),
    ] {
        assert!(matches!(
            classify_reload_terminal(state, state, Err(error)),
            EvpnRuntimeReloadTerminal::PublicationAmbiguous(_)
        ));
    }

    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "test baseline");
    let candidate = load_runtime_test_config(l2vni_runtime_candidate_toml(), "test candidate");
    let reload_apply = EvpnRuntimeReloadApply::new(
        empty_evpn_runtime_coordinator(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let attempt = reload_apply
        .apply_config_if_changed(
            &candidate,
            |_, _| panic!("join-error proof"),
            false,
            || panic!("join-error must fail before mutation"),
        )
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::PublicationAmbiguous(GrpcEvpnRuntimeApplyError::Internal(_))
    ));
}

/// Signals entry into `converge` and then blocks until the test grants
/// a permit — lets a test drop the caller's future mid-converge.
struct GatedRuntimeConverger {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Semaphore>,
}

#[tokio::test]
async fn forwarding_state_evpn_changes_only_after_converge_commits() {
    use rustbgpd_transport::LocalForwardingState;
    use rustbgpd_wire::{Afi, Safi};

    for candidate_toml in [
        l2vni_runtime_candidate_toml(),
        ip_vrf_runtime_candidate_toml(),
    ] {
        let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "baseline");
        let candidate = load_runtime_test_config(candidate_toml, "candidate");
        let state = Arc::new(crate::forwarding_state::ForwardingState::new(&baseline));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let apply = EvpnRuntimeReloadApply::new(
            empty_evpn_runtime_coordinator(),
            Arc::new(tokio::sync::Mutex::new(())),
            Arc::new(GatedRuntimeConverger {
                entered: entered.clone(),
                release: release.clone(),
            }),
            baseline.clone(),
        )
        .with_forwarding_state(state.clone());

        for (config, installs) in [(&candidate, true), (&baseline, false)] {
            let before = state.kernel_families();
            let mut caller = Box::pin(apply.apply_config(config));
            tokio::select! {
                _ = &mut caller => panic!("apply must block before commit"),
                () = entered.notified() => {},
                () = tokio::time::sleep(Duration::from_secs(5)) => panic!("converge never entered"),
            }
            assert_eq!(
                state.kernel_families(),
                before,
                "candidate must stay private"
            );
            release.add_permits(1);
            caller.await.unwrap();
            // GatedRuntimeConverger returns its borrowed permit after release.
            release.try_acquire().unwrap().forget();
            assert_eq!(
                state.kernel_families(),
                if installs {
                    vec![(Afi::L2Vpn, Safi::Evpn)]
                } else {
                    Vec::new()
                }
            );
        }
    }
}

#[tokio::test]
async fn removing_the_last_evpn_instance_at_run_time_is_a_loss() {
    use crate::forwarding_state::{ForwardingState, LossLog};
    use rustbgpd_transport::LocalForwardingState;
    use rustbgpd_wire::{Afi, Safi};

    for decomposed in [false, true] {
        let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
        let log = LossLog::default();
        let state = Arc::new(ForwardingState::new(&baseline).with_loss_log(log.clone()));
        let model = runtime_candidate_from_toml(l2vni_runtime_candidate_toml());
        let coordinator = Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
            model.instances().clone(),
            model.ip_vrfs().clone(),
            model.ethernet_segments().to_vec(),
        ));
        let empty = runtime_candidate_from_toml(minimal_runtime_candidate_toml());
        let (entered, release) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        let converger = GatedRuntimeConverger {
            entered: entered.clone(),
            release: release.clone(),
        };
        // A crash during the removal must leave a trace of it.
        let before = async {
            entered.notified().await;
            let recorded = log.0.lock().unwrap().clone();
            release.add_permits(1);
            recorded
        };
        let (marks, metrics) = (BTreeSet::new(), BgpMetrics::new());
        let (recorded, ()) = tokio::join!(before, async {
            if decomposed {
                let plan = coordinator.lock().unwrap().plan_candidate(&empty);
                let steps = crate::evpn_plan_decomposer::DecomposedPlan::from_steps(vec![
                    crate::evpn_plan_decomposer::DecomposedStep::new("remove".into(), empty),
                ]);
                apply_decomposed_evpn_runtime_steps(
                    steps,
                    &plan,
                    &coordinator,
                    &converger,
                    &marks,
                    &metrics,
                    Some(&state),
                )
                .await
                .unwrap();
            } else {
                apply_evpn_runtime_candidate_locked(
                    empty,
                    false,
                    &coordinator,
                    &converger,
                    &marks,
                    &metrics,
                    || {},
                    Some(&state),
                )
                .await
                .unwrap();
            }
        });
        assert_eq!(recorded, [[false, false, true, false]]);
        assert_eq!(state.shutdown_families(), [false; 4]);
        assert_eq!(
            state.kernel_families(),
            [(Afi::L2Vpn, Safi::Evpn)],
            "a neighbor that is down can still hold the old routes"
        );
    }
}

#[tokio::test]
async fn forwarding_state_evpn_failure_preserves_model_and_possible_effects() {
    use rustbgpd_transport::LocalForwardingState;
    use rustbgpd_wire::{Afi, Safi};

    for (baseline_toml, candidate_toml) in [
        (
            minimal_runtime_candidate_toml(),
            l2vni_runtime_candidate_toml(),
        ),
        (
            l2vni_runtime_candidate_toml(),
            minimal_runtime_candidate_toml(),
        ),
    ] {
        let baseline = load_runtime_test_config(baseline_toml, "baseline");
        let candidate = load_runtime_test_config(candidate_toml, "candidate");
        let state = Arc::new(crate::forwarding_state::ForwardingState::new(&baseline));
        let model = runtime_candidate_from_toml(baseline_toml);
        let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
            model.instances().clone(),
            model.ip_vrfs().clone(),
            model.ethernet_segments().to_vec(),
        )));
        let apply = EvpnRuntimeReloadApply::new(
            coordinator.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            Arc::new(DivergentConverger),
            baseline.clone(),
        )
        .with_forwarding_state(state.clone());

        assert!(matches!(
            apply.apply_config(&candidate).await,
            Err(GrpcEvpnRuntimeApplyError::Internal(_))
        ));
        assert_eq!(state.kernel_families(), vec![(Afi::L2Vpn, Safi::Evpn)]);
        assert_eq!(coordinator.lock().unwrap().model().generation().as_u64(), 1);
        // Neither validation, no-op apply, nor an unrelated FIB publication
        // acknowledges a reconciliation of the possible EVPN effects.
        apply
            .apply_request(
                &proto::ApplyEvpnRuntimeRequest {
                    candidate_toml: baseline_toml.into(),
                    validate_only: true,
                },
                None,
            )
            .await
            .unwrap();
        apply.apply_config(&baseline).await.unwrap();
        state.publish_fib(&[]);
        assert_eq!(state.kernel_families(), vec![(Afi::L2Vpn, Safi::Evpn)]);

        let recovery = EvpnRuntimeReloadApply::new(
            coordinator,
            Arc::new(tokio::sync::Mutex::new(())),
            Arc::new(TestRuntimeConverger::ok()),
            baseline,
        )
        .with_forwarding_state(state.clone());
        recovery.apply_config(&candidate).await.unwrap();
        assert_eq!(
            state.kernel_families(),
            if candidate.evpn_instances.is_empty() {
                vec![]
            } else {
                vec![(Afi::L2Vpn, Safi::Evpn)]
            }
        );
    }
}

#[tokio::test]
async fn forwarding_state_evpn_executor_loss_retains_possible_effects() {
    use rustbgpd_transport::LocalForwardingState;
    use rustbgpd_wire::{Afi, Safi};
    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "baseline");
    let state = Arc::new(crate::forwarding_state::ForwardingState::new(&baseline));
    let entered = Arc::new(tokio::sync::Notify::new());
    let converger = GatedRuntimeConverger {
        entered: entered.clone(),
        release: Arc::new(tokio::sync::Semaphore::new(0)),
    };
    let actor_state = state.clone();
    let task = tokio::spawn(async move {
        apply_evpn_runtime_candidate_locked(
            runtime_candidate_from_toml(l2vni_runtime_candidate_toml()),
            false,
            &empty_evpn_runtime_coordinator(),
            &converger,
            &BTreeSet::new(),
            &BgpMetrics::new(),
            || {},
            Some(&actor_state),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("converge entered");
    assert!(
        state.kernel_families().is_empty(),
        "in-flight candidate remains private"
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(state.kernel_families(), vec![(Afi::L2Vpn, Safi::Evpn)]);
}

#[tokio::test]
async fn forwarding_state_evpn_unsupported_candidate_has_no_effect() {
    use rustbgpd_transport::LocalForwardingState;
    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "baseline");
    let state = Arc::new(crate::forwarding_state::ForwardingState::new(&baseline));
    let apply = EvpnRuntimeReloadApply::new(
        empty_evpn_runtime_coordinator(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::unsupported(
            "injected unsupported candidate",
        )),
        baseline,
    )
    .with_forwarding_state(state.clone());
    assert!(
        apply
            .apply_config(&load_runtime_test_config(
                l2vni_runtime_candidate_toml(),
                "candidate"
            ))
            .await
            .is_err()
    );
    assert_eq!(state.kernel_families().len(), 0);
}

impl DaemonEvpnRuntimeConverger for GatedRuntimeConverger {
    fn converge<'a>(
        &'a self,
        _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async move {
            self.entered.notify_one();
            // A closed semaphore must fail the test loudly — silently
            // proceeding would let the cancellation-shield tests pass
            // without ever blocking mid-converge.
            let _permit = self
                .release
                .acquire()
                .await
                .expect("gate semaphore closed while converge was blocked");
            Ok(())
        })
    }
}

fn l2vni_auto_lacp_es_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "auto-lacp"
interface = "bond0"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#
}

/// A daemon's segment control before any Ethernet Segment: channels
/// open, task deferred. The flag records whether the task started.
fn deferred_segment_control(
    instances: &Arc<rustbgpd_evpn::EvpnInstanceTable>,
    rib_tx: mpsc::Sender<RibUpdate>,
) -> (
    evpn_segment::EvpnSegmentRuntimeControl,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let (control, start) = evpn_segment::prepare_with_local_bias(
        instances,
        Vec::new(),
        rib_tx,
        None,
        None,
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    );
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = started.clone();
    let control = control.with_deferred_start(Box::new(move || {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        start()
    }));
    (control, started)
}

fn segment_only_converger(
    rib_tx: mpsc::Sender<RibUpdate>,
    segment: evpn_segment::EvpnSegmentRuntimeControl,
    originator: Option<evpn_originator::EvpnOriginatorRuntimeControl>,
) -> EvpnRuntimeActorConverger {
    EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator,
        svi: None,
        l3_originator: None,
        segment: Some(segment),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    }
}

fn coordinator_from_config(
    config: &Config,
    esis: &crate::config::AutoLacpEsis,
) -> Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>> {
    Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        config.resolve_evpn_instances().unwrap(),
        config.resolve_evpn_ip_vrfs().unwrap(),
        config.resolve_ethernet_segments_with(esis).unwrap(),
    )))
}

async fn wait_for_es_route(
    keys: &tokio::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>,
    esi: rustbgpd_wire::EthernetSegmentIdentifier,
    what: &str,
) {
    let deadline = StdInstant::now() + Duration::from_secs(5);
    loop {
        let observed = keys.lock().await.clone();
        if observed.iter().any(
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi: seen, .. } if *seen == esi),
        ) {
            return;
        }
        assert!(
            StdInstant::now() < deadline,
            "timed out waiting for {what} for {esi}; observed {observed:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn first_explicit_ethernet_segment_apply_starts_the_segment_actor_live() {
    // Daemon started with no Ethernet Segment: the segment task is
    // deferred. Adding the first explicit-ESI segment by a runtime apply
    // starts it without a restart, and coordinated shutdown drains it
    // like a startup actor.
    let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
    let candidate = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "candidate");
    let esi = candidate
        .resolve_ethernet_segments_with(&crate::config::AutoLacpEsis::default())
        .unwrap()[0]
        .esi;
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(segment_only_converger(rib_tx, segment.clone(), None)),
        baseline,
    );

    // Validate-only acquires the same actors but must not start one.
    apply
        .apply_candidate_config(&candidate, true)
        .await
        .expect("first segment validates");
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));

    let applied = apply
        .apply_config(&candidate)
        .await
        .expect("first segment applies");
    assert_eq!(applied.outcome, EvpnRuntimeReloadOutcome::Committed);
    assert!(
        started.load(std::sync::atomic::Ordering::SeqCst),
        "the converge that committed the first segment starts the actor"
    );
    assert_eq!(
        coordinator.lock().unwrap().model().ethernet_segments()[0].esi,
        esi
    );
    wait_for_es_route(&injects, esi, "Type 4 origination").await;

    let handle = segment
        .close_for_shutdown()
        .expect("a live-started actor is handed to the shutdown drain");
    handle.shutdown().await;
    wait_for_es_route(&withdraws, esi, "Type 4 withdrawal on shutdown").await;
}

#[tokio::test]
async fn first_bound_segment_starts_link_drained_until_the_link_coordinator_probes() {
    // The link coordinator first probes a new binding only after the
    // commit publishes it. The live-started actor must therefore start
    // with the segment link-drained and originate no Type 1/4 for it,
    // even when the bound link is down or missing.
    let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
    let bound_toml = format!(
        "{}interface = \"bond0\"\n",
        l2vni_one_es_runtime_candidate_toml()
    );
    let candidate = load_runtime_test_config(&bound_toml, "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let esi = candidate.resolve_ethernet_segments_with(&esis).unwrap()[0].esi;
    let coordinator = coordinator_from_config(&baseline, &esis);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects.clone());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let mut df_status = segment.df_status();
    let converger = segment_only_converger(rib_tx.clone(), segment.clone(), None);
    let drain = converger.es_drain.clone();
    let (bindings_tx, bindings_rx) =
        watch::channel(crate::evpn_es_link_drain::EsLinkBindings::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator,
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(converger),
        baseline,
    )
    .with_es_link_bindings_publisher(Arc::new(bindings_tx));

    let applied = apply
        .apply_config(&candidate)
        .await
        .expect("first bound segment applies");
    assert_eq!(applied.outcome, EvpnRuntimeReloadOutcome::Committed);
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    assert!(bindings_rx.borrow().contains_key(&esi));
    assert_eq!(
        drain.reasons_for(esi),
        BTreeSet::from([crate::evpn_es_drain::EsDrainReason::Link])
    );

    // The actor publishes DF status after its initial origination pass;
    // a RIB round trip after that flushes anything it queued before.
    df_status.changed().await.unwrap();
    let (reply, flushed) = tokio::sync::oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryEvpnRoutes {
            filter: None,
            reply,
        })
        .await
        .unwrap();
    flushed.await.unwrap();
    let originated: Vec<_> = injects
        .lock()
        .await
        .iter()
        .filter(|key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::EadPerEs { esi: seen, .. }
                    | rustbgpd_wire::EvpnRouteKey::EadPerEvi { esi: seen, .. }
                    | rustbgpd_wire::EvpnRouteKey::Es { esi: seen, .. }
                    if *seen == esi
            )
        })
        .copied()
        .collect();
    assert!(
        originated.is_empty(),
        "no Type 1/4 before the link coordinator probes: {originated:?}"
    );

    segment
        .close_for_shutdown()
        .expect("the live-started actor is handed to the drain")
        .shutdown()
        .await;
}

#[tokio::test]
async fn failed_first_segment_converge_leaves_the_segment_actor_unstarted() {
    // The Type 2 originator closed under the apply: the converge fails,
    // nothing is committed, and the deferred actor never starts — no
    // ES route, no task for shutdown to find.
    let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
    let candidate = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let generation = coordinator.lock().unwrap().model().generation();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects.clone());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        Arc::default(),
    )
    .expect("originator spawns for a non-empty instance table");
    let originator_control = originator.runtime_control();
    originator.shutdown().await;
    assert!(!originator_control.is_open());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let converger = Arc::new(segment_only_converger(
        rib_tx,
        segment.clone(),
        Some(originator_control),
    ));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        converger.clone(),
        baseline.clone(),
    );

    // The apply's availability gate refuses it before converging.
    assert!(apply.apply_config(&candidate).await.is_err());
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    // The converge itself, reached directly, fails the same way and
    // still starts nothing.
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let candidate_model = runtime_candidate_from_toml(l2vni_one_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate_model);
    assert!(
        converger
            .converge(&current, &candidate_model, &plan)
            .await
            .is_err()
    );
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
    assert!(segment.close_for_shutdown().is_none());
    assert!(
        !injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { .. })),
        "a failed first-segment converge originates no ES route"
    );
}

#[tokio::test]
async fn shutdown_closing_the_segment_slot_refuses_a_late_first_segment_apply() {
    // Shutdown holds the apply fence and closes the slot; an apply
    // queued behind the fence then finds the control closed. It fails
    // without committing or starting the actor, so nothing outlives the
    // teardown.
    let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
    let candidate = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let generation = coordinator.lock().unwrap().model().generation();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = runtime_converger_rib_responder(rib_rx, Arc::default());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let apply_lock = Arc::new(tokio::sync::Mutex::new(()));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        apply_lock.clone(),
        Arc::new(segment_only_converger(rib_tx, segment.clone(), None)),
        baseline,
    );

    let fence = apply_lock.lock().await;
    let late = tokio::spawn({
        let apply = apply.clone();
        async move { apply.apply_config(&candidate).await }
    });
    assert!(segment.close_for_shutdown().is_none());
    drop(fence);

    assert!(late.await.unwrap().is_err());
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!segment.is_open());
    assert!(segment.is_closed_for_shutdown());
    // A closed slot refuses the start decision even with nothing published.
    assert!(!segment.start_if_configured());
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
}

#[tokio::test]
async fn shutdown_closing_the_segment_slot_refuses_a_late_final_segment_delete() {
    // Removing the final segment has an empty candidate list. Shutdown
    // took the running actor's handle but has not drained it, so the
    // publish would still land; the closed slot must refuse the apply
    // because the committed config names a segment.
    let baseline = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "baseline");
    let candidate = load_runtime_test_config(l2vni_runtime_candidate_toml(), "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let generation = coordinator.lock().unwrap().model().generation();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = runtime_converger_rib_responder(rib_rx, Arc::default());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let one_es = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    assert!(segment.replace_segments(Arc::new(one_es.ethernet_segments().to_vec())));
    assert!(segment.start_if_configured());
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    let apply_lock = Arc::new(tokio::sync::Mutex::new(()));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        apply_lock.clone(),
        Arc::new(segment_only_converger(rib_tx, segment.clone(), None)),
        baseline,
    );

    let fence = apply_lock.lock().await;
    let late = tokio::spawn({
        let apply = apply.clone();
        async move { apply.apply_config(&candidate).await }
    });
    let handle = segment
        .close_for_shutdown()
        .expect("the running actor is handed to the drain");
    drop(fence);

    assert!(
        late.await.unwrap().is_err(),
        "a late final-segment delete is refused after the slot closed"
    );
    assert_eq!(apply.committed_config_locked().ethernet_segments.len(), 1);
    assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
    handle.shutdown().await;
}

#[tokio::test]
async fn shutdown_closing_the_segment_slot_refuses_a_late_first_auto_lacp_apply() {
    // An unready `auto-lacp` segment plans as a runtime no-op, so no
    // actor availability check runs. The closed slot must still refuse
    // it: the config does not commit and the cancelled probe stays
    // unstarted.
    let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
    let candidate =
        load_runtime_test_config(l2vni_auto_lacp_es_runtime_candidate_toml(), "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let generation = coordinator.lock().unwrap().model().generation();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = runtime_converger_rib_responder(rib_rx, Arc::default());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    // Shutdown cancels the probe token before closing the slot.
    let probe_shutdown = tokio_util::sync::CancellationToken::new();
    probe_shutdown.cancel();
    let probe = crate::evpn_auto_esi::AutoEsiProbeStarter::new(
        crate::evpn_auto_esi::AutoEsiProbe::new(BgpMetrics::new()),
        probe_shutdown,
    );
    let apply_lock = Arc::new(tokio::sync::Mutex::new(()));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        apply_lock.clone(),
        Arc::new(segment_only_converger(rib_tx, segment.clone(), None)),
        baseline,
    )
    .with_auto_lacp_esis(esis)
    .with_auto_esi_probe(probe.clone());

    let fence = apply_lock.lock().await;
    let late = tokio::spawn({
        let apply = apply.clone();
        async move { apply.apply_config(&candidate).await }
    });
    assert!(segment.close_for_shutdown().is_none());
    drop(fence);

    assert!(
        late.await.unwrap().is_err(),
        "a late auto-lacp apply is refused after the slot closed"
    );
    assert!(apply.committed_auto_lacp_interfaces().is_empty());
    assert!(!probe.started());
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
}

#[tokio::test]
async fn shutdown_closing_the_slot_after_a_segment_publish_fails_the_converge() {
    // Shutdown can take the slot between a converge's segment publish
    // and its start decision. The converge must then fail rather than
    // report success for a segment no admitted actor serves.

    // Pending: the publish lands, close drops the deferred task, and the
    // start decision reports the closed slot.
    let instances = Arc::new(
        runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml())
            .instances()
            .clone(),
    );
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects.clone());
    let (pending, pending_started) = deferred_segment_control(&instances, rib_tx.clone());
    let one_es = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    assert!(pending.replace_segments(Arc::new(one_es.ethernet_segments().to_vec())));
    assert!(pending.close_for_shutdown().is_none());
    assert!(!pending.start_if_configured());
    assert!(!pending_started.load(std::sync::atomic::Ordering::SeqCst));

    // Running: shutdown has taken the handle but not drained yet, so the
    // publish is still accepted; the converge reports the closed slot.
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let converger = segment_only_converger(rib_tx, segment.clone(), None);
    let none = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let first = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    converger
        .converge(&none, &first, &none.plan_candidate(&first))
        .await
        .expect("the first segment starts the actor");
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    let handle = segment
        .close_for_shutdown()
        .expect("the running actor is handed to the drain");
    let second = runtime_candidate_from_toml(two_l2vni_two_es_runtime_candidate_toml());
    assert!(
        converger
            .converge(&one_es, &second, &one_es.plan_candidate(&second))
            .await
            .is_err(),
        "a converge that publishes after shutdown took the slot fails"
    );
    handle.shutdown().await;
}

#[tokio::test]
async fn shutdown_close_after_the_first_segment_publish_reports_unrestored_state() {
    // Publish -> close -> start, in that order: the first segment's
    // converge publishes, shutdown closes the pending slot, and the start
    // decision is refused. The publishes are not rolled back, so the
    // apply must not answer with the no-effect FAILED_PRECONDITION.
    let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
    let candidate = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let generation = coordinator.lock().unwrap().model().generation();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = runtime_converger_rib_responder(rib_rx, Arc::default());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(segment_only_converger(rib_tx, segment.clone(), None)),
        baseline,
    );

    segment.close_at_next_start();
    let error = apply
        .apply_candidate_config(&candidate, false)
        .await
        .expect_err("a converge cut off by shutdown fails");

    let GrpcEvpnRuntimeApplyError::Unavailable(message) = &error else {
        panic!("expected UNAVAILABLE for unrestored publishes, got {error:?}");
    };
    assert!(
        message.contains("published runtime state was not restored"),
        "{message}"
    );
    assert!(segment.is_closed_for_shutdown());
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation(), generation);
    assert_eq!(
        guard.model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed,
        "the coordinator pins on the side effects left in place"
    );
    drop(guard);
    assert_eq!(apply.committed_config_locked().ethernet_segments.len(), 0);
}

#[tokio::test]
async fn shutdown_cut_off_bound_segment_add_keeps_its_link_drain_seed() {
    // A running segment actor, and an apply that adds a bound segment.
    // The apply seeds the new ESI link-drained, the converge publishes the
    // candidate segments, then shutdown closes the slot before the start
    // decision. The publishes stay in place, so the seed must stay too:
    // restoring the prior drain set would let the still-running actor
    // originate the uncommitted segment before the teardown drains it.
    let baseline = load_runtime_test_config(two_l2vni_one_es_runtime_candidate_toml(), "baseline");
    let bound_toml = format!(
        "{}interface = \"bond0\"\n",
        two_l2vni_two_es_runtime_candidate_toml()
    );
    let candidate = load_runtime_test_config(&bound_toml, "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let added = candidate.resolve_ethernet_segments_with(&esis).unwrap()[1].esi;
    let coordinator = coordinator_from_config(&baseline, &esis);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = runtime_converger_rib_responder(rib_rx, Arc::default());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let committed = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    assert!(segment.replace_segments(Arc::new(committed.ethernet_segments().to_vec())));
    assert!(segment.start_if_configured());
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    let converger = segment_only_converger(rib_tx, segment.clone(), None);
    let drain = converger.es_drain.clone();
    let (bindings_tx, _bindings_rx) =
        watch::channel(crate::evpn_es_link_drain::EsLinkBindings::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator,
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(converger),
        baseline,
    )
    .with_es_link_bindings_publisher(Arc::new(bindings_tx));

    // Shutdown takes the running slot between the publish and the start.
    segment.close_at_next_start();
    let error = apply
        .apply_candidate_config(&candidate, false)
        .await
        .expect_err("a converge cut off by shutdown fails");

    assert!(
        matches!(error, GrpcEvpnRuntimeApplyError::Unavailable(_)),
        "{error:?}"
    );
    assert_eq!(
        drain.reasons_for(added),
        BTreeSet::from([crate::evpn_es_drain::EsDrainReason::Link]),
        "the uncommitted bound segment stays link-drained"
    );
    segment
        .take_closed_handle()
        .expect("shutdown took the running actor's handle")
        .shutdown()
        .await;
}

#[tokio::test]
async fn shutdown_cut_off_final_segment_delete_reports_unrestored_state() {
    // The running actor serves the only segment; the apply removes it.
    // The converge publishes the empty segment set, then shutdown closes
    // the slot before the start decision. An empty set must not let the
    // removal commit during teardown.
    let baseline = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "baseline");
    let candidate = load_runtime_test_config(l2vni_runtime_candidate_toml(), "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let generation = coordinator.lock().unwrap().model().generation();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = runtime_converger_rib_responder(rib_rx, Arc::default());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    let one_es = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    assert!(segment.replace_segments(Arc::new(one_es.ethernet_segments().to_vec())));
    assert!(segment.start_if_configured());
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(segment_only_converger(rib_tx, segment.clone(), None)),
        baseline,
    );

    segment.close_at_next_start();
    let error = apply
        .apply_candidate_config(&candidate, false)
        .await
        .expect_err("a final-segment delete cut off by shutdown fails");

    let GrpcEvpnRuntimeApplyError::Unavailable(message) = &error else {
        panic!("expected UNAVAILABLE for unrestored publishes, got {error:?}");
    };
    assert!(
        message.contains("published runtime state was not restored"),
        "{message}"
    );
    assert_eq!(apply.committed_config_locked().ethernet_segments.len(), 1);
    let (committed_generation, mutation_state) = {
        let guard = coordinator.lock().unwrap();
        (guard.model().generation(), guard.model().mutation_state())
    };
    assert_eq!(committed_generation, generation);
    assert_eq!(
        mutation_state,
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed
    );
    segment
        .take_closed_handle()
        .expect("shutdown took the running actor's handle")
        .shutdown()
        .await;
}

#[tokio::test]
async fn segment_start_decision_covers_every_exit_path() {
    let instances = Arc::new(
        runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml())
            .instances()
            .clone(),
    );
    let one_es = Arc::new(
        runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml())
            .ethernet_segments()
            .to_vec(),
    );
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = runtime_converger_rib_responder(rib_rx, Arc::default());

    // No slot (the runtime control without daemon wiring): always true.
    let probe = evpn_segment::EvpnSegmentControlProbe::new();
    assert!(probe.control.start_if_configured());

    // Empty set on an open slot: true, the task stays deferred.
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    assert!(segment.start_if_configured());
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));

    // First segment published: true, the task starts.
    assert!(segment.replace_segments(one_es.clone()));
    assert!(segment.start_if_configured());
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));

    // Already running, set unchanged or changed (here emptied): true.
    assert!(segment.start_if_configured());
    assert!(segment.replace_segments(Arc::new(Vec::new())));
    assert!(segment.start_if_configured());

    // Closed for shutdown, empty or not: false.
    let handle = segment
        .close_for_shutdown()
        .expect("the running actor is handed to the drain");
    assert!(!segment.start_if_configured());
    assert!(segment.replace_segments(one_es.clone()));
    assert!(!segment.start_if_configured());
    handle.shutdown().await;

    // Closed while still pending: false, the task never starts.
    let (pending, pending_started) = deferred_segment_control(&instances, rib_tx);
    assert!(pending.close_for_shutdown().is_none());
    assert!(!pending.start_if_configured());
    assert!(!pending_started.load(std::sync::atomic::Ordering::SeqCst));
}

/// Converger whose every converge is cut off by shutdown after publishing.
struct ShutdownInterruptedConverger;

impl DaemonEvpnRuntimeConverger for ShutdownInterruptedConverger {
    fn converge<'a>(
        &'a self,
        _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async {
            Err(DaemonEvpnRuntimeConvergeError::InterruptedByShutdown(
                rustbgpd_evpn::EvpnRuntimeConvergeError::new(
                    "EVPN segment actor closed for shutdown during the converge",
                ),
            ))
        })
    }
}

#[tokio::test]
async fn shutdown_interrupted_decomposed_step_gives_no_config_fix_guidance() {
    // The candidate is valid and the daemon is tearing down, so the
    // decomposed path must not tell the operator to fix it and re-apply.
    let coordinator = one_es_coordinator();
    let current = coordinator.lock().unwrap().model().clone();
    let candidate = runtime_candidate_from_toml(decomposer_mixed_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let steps =
        crate::evpn_plan_decomposer::decompose_evpn_runtime_candidate(&current, &candidate, &plan)
            .expect("the mixed candidate decomposes");

    let error = apply_decomposed_evpn_runtime_steps(
        steps,
        &plan,
        &coordinator,
        &ShutdownInterruptedConverger,
        &BTreeSet::new(),
        &BgpMetrics::new(),
        None,
    )
    .await
    .unwrap_err();

    let GrpcEvpnRuntimeApplyError::Unavailable(message) = &error else {
        panic!("a shutdown-interrupted step is UNAVAILABLE, got {error:?}");
    };
    assert!(message.contains("decomposed step 1/3"), "{message}");
    assert!(message.contains("the daemon is shutting down"), "{message}");
    assert!(message.contains("needs no fix"), "{message}");
    assert!(!message.contains("re-SIGHUP"), "{message}");
    assert_eq!(
        coordinator.lock().unwrap().model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed
    );
}

#[tokio::test]
async fn first_auto_lacp_segment_apply_starts_the_probe_then_the_segment_actor() {
    // No segment at startup: the first `auto-lacp` segment commits not
    // ready and starts the readiness probe; the probe round that derives
    // its ESI re-converges an ES add, which starts the segment actor.
    let baseline = load_runtime_test_config(l2vni_runtime_candidate_toml(), "baseline");
    let candidate =
        load_runtime_test_config(l2vni_auto_lacp_es_runtime_candidate_toml(), "candidate");
    let esis = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &esis);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects.clone());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (segment, started) = deferred_segment_control(&instances, rib_tx.clone());
    // Pre-cancelled, so the spawned probe exits at once instead of
    // reading kernel bonds; this test drives its round by hand.
    let probe_shutdown = tokio_util::sync::CancellationToken::new();
    probe_shutdown.cancel();
    let probe = crate::evpn_auto_esi::AutoEsiProbeStarter::new(
        crate::evpn_auto_esi::AutoEsiProbe::new(BgpMetrics::new()),
        probe_shutdown,
    );
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(segment_only_converger(rib_tx, segment.clone(), None)),
        baseline.clone(),
    )
    .with_auto_lacp_esis(esis)
    .with_auto_esi_probe(probe.clone());
    apply.start_auto_esi_probe_if_needed(&baseline);
    assert!(!probe.started(), "no auto-lacp bond, no probe");

    // Not ready yet: the runtime plan is empty, but the config commits and
    // the new binding is applied.
    let applied = apply
        .apply_config(&candidate)
        .await
        .expect("auto-lacp applies");
    assert_eq!(applied.outcome, EvpnRuntimeReloadOutcome::Committed);
    assert!(
        probe.started(),
        "committing the first auto-lacp bond starts the probe"
    );
    assert!(
        coordinator
            .lock()
            .unwrap()
            .model()
            .ethernet_segments()
            .is_empty(),
        "the bond has no LACP partner yet, so the segment is not ready"
    );
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));

    let derived =
        rustbgpd_wire::EthernetSegmentIdentifier::new([1, 2, 0x11, 0, 0, 0, 0, 1, 0xc1, 0]);
    let round = apply
        .publish_auto_lacp_round(
            BTreeMap::from([("bond0".to_string(), derived)]),
            false,
            apply.auto_lacp_read_start().0,
        )
        .await;
    assert!(round.result.expect("round re-converges").is_some());
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    wait_for_es_route(&injects, derived, "Type 4 origination").await;
    segment
        .close_for_shutdown()
        .expect("live-started actor drains at shutdown")
        .shutdown()
        .await;
}

#[tokio::test]
async fn auto_lacp_round_publishes_only_under_the_apply_lock() {
    let toml = l2vni_auto_lacp_es_runtime_candidate_toml();
    let baseline = load_runtime_test_config(toml, "baseline");
    let model = runtime_candidate_from_toml(toml);
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        model.instances().clone(),
        model.ip_vrfs().clone(),
        model.ethernet_segments().to_vec(),
    )));
    let apply_lock = Arc::new(tokio::sync::Mutex::new(()));
    let esis = crate::config::AutoLacpEsis::default();
    let before_lock = Arc::new(tokio::sync::Notify::new());
    let mut apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        apply_lock.clone(),
        Arc::new(TestRuntimeConverger::ok()),
        baseline.clone(),
    )
    .with_auto_lacp_esis(esis.clone());
    apply.auto_lacp_before_lock = Some(before_lock.clone());

    let derived =
        rustbgpd_wire::EthernetSegmentIdentifier::new([1, 2, 0x11, 0, 0, 0, 0, 1, 0xc1, 0]);
    // A concurrent SIGHUP / ApplyEvpnRuntime holds the apply lock.
    let held = apply_lock.lock().await;
    let round = tokio::spawn({
        let apply = apply.clone();
        async move {
            apply
                .publish_auto_lacp_round(
                    BTreeMap::from([
                        ("bond0".to_string(), derived),
                        // No longer configured by the time the lock is held.
                        ("stale0".to_string(), derived),
                    ]),
                    false,
                    apply.auto_lacp_read_start().0,
                )
                .await
        }
    });
    before_lock.notified().await;
    assert_eq!(
        baseline.resolve_ethernet_segments_with(&esis).unwrap(),
        Vec::new(),
        "the lock holder must not observe the round before it takes the lock"
    );
    drop(held);

    let round = round.await.unwrap();
    assert!(round.collided.is_empty());
    assert!(
        round.result.unwrap().is_some(),
        "a new ESI must re-converge"
    );
    let segments = baseline.resolve_ethernet_segments_with(&esis).unwrap();
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].esi, derived);
    assert_eq!(
        coordinator.lock().unwrap().model().ethernet_segments()[0].esi,
        derived,
        "the published round and its re-converge commit together"
    );
    assert!(
        !esis.replace(BTreeMap::from([("bond0".to_string(), derived)])),
        "only configured bonds are published"
    );
}

#[tokio::test]
async fn auto_lacp_round_removes_a_bond_dropped_by_reload_during_the_read() {
    // `stale0` was configured (and reported) when the round's reads began;
    // a reload removed its segment before the round took the apply lock.
    let toml = l2vni_auto_lacp_es_runtime_candidate_toml();
    let baseline = load_runtime_test_config(toml, "baseline");
    let model = runtime_candidate_from_toml(toml);
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        model.instances().clone(),
        model.ip_vrfs().clone(),
        model.ethernet_segments().to_vec(),
    )));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator,
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    )
    .with_auto_lacp_esis(crate::config::AutoLacpEsis::default());
    let metrics = BgpMetrics::new();
    let mut probe = crate::evpn_auto_esi::AutoEsiProbe::new(metrics.clone());
    let no_partner = || Err(("no_partner", "bond has no LACP partner yet".to_string()));
    let reads = || {
        BTreeMap::from([
            ("bond0".to_string(), no_partner()),
            ("stale0".to_string(), no_partner()),
        ])
    };
    probe.report(reads(), &BTreeSet::new(), None);
    let series = |bond: &str| {
        crate::test_support::gather_metrics_text(&metrics)
            .contains(&format!("evpn_es_auto_esi_state{{interface=\"{bond}\""))
    };
    assert!(series("stale0"));

    let (cutoff, _) = apply.auto_lacp_read_start();
    let retry = crate::evpn_auto_esi::run_round(&mut probe, &apply, reads(), false, cutoff).await;

    assert!(!retry);
    assert!(
        !series("stale0"),
        "a bond the locked round no longer configures loses its series in that round"
    );
    assert!(series("bond0"));
}

#[tokio::test]
async fn failed_auto_lacp_reconverge_keeps_the_old_esi_binding() {
    let toml = l2vni_auto_lacp_es_runtime_candidate_toml();
    let baseline = load_runtime_test_config(toml, "baseline");
    let old =
        rustbgpd_wire::EthernetSegmentIdentifier::new([1, 2, 0x11, 0, 0, 0, 0xaa, 1, 0xc1, 0]);
    let new =
        rustbgpd_wire::EthernetSegmentIdentifier::new([1, 2, 0x11, 0, 0, 0, 0xbb, 1, 0xc1, 0]);
    let esis = crate::config::AutoLacpEsis::default();
    esis.replace(BTreeMap::from([("bond0".to_string(), old)]));
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        baseline.resolve_evpn_instances().unwrap(),
        baseline.resolve_evpn_ip_vrfs().unwrap(),
        baseline.resolve_ethernet_segments_with(&esis).unwrap(),
    )));
    let (bindings_tx, bindings_rx) =
        tokio::sync::watch::channel(Arc::new(baseline.resolve_es_link_bindings(&esis).unwrap()));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator,
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::failed("injected converge failure")),
        baseline,
    )
    .with_es_link_bindings_publisher(Arc::new(bindings_tx))
    .with_auto_lacp_esis(esis);

    // CE replaced, but the runtime fails to move to the new ESI.
    let round = apply
        .publish_auto_lacp_round(
            BTreeMap::from([("bond0".to_string(), new)]),
            false,
            apply.auto_lacp_read_start().0,
        )
        .await;
    assert!(round.result.is_err());
    let bindings = bindings_rx.borrow().clone();
    assert!(
        bindings.contains_key(&old) && !bindings.contains_key(&new),
        "the old ESI's routes may still be live, so its binding must stay: {bindings:?}"
    );
}

/// Type 1 ESI a test LACP partner derives, distinguished by `seed`.
fn drain_rig_esi(seed: u8) -> rustbgpd_wire::EthernetSegmentIdentifier {
    rustbgpd_wire::EthernetSegmentIdentifier::new([1, 2, 0x11, 0, 0, 0, seed, 1, 0xc1, 0])
}

/// Two `auto-lacp` segments: `bond0` on VNI 100 and `bond1` on VNI 200.
fn two_auto_lacp_es_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "auto-lacp"
interface = "bond0"
member_vnis = [100]
originator_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "auto-lacp"
interface = "bond1"
member_vnis = [200]
originator_ip = "10.0.0.1"
"#
}

/// An `auto-lacp` segment on `bond0` (VNI 100) beside an explicit
/// segment `explicit` (VNI 200) that a derived ESI can collide with.
fn auto_lacp_beside_explicit_es_toml(explicit: rustbgpd_wire::EthernetSegmentIdentifier) -> String {
    format!(
        r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "auto-lacp"
interface = "bond0"
member_vnis = [100]
originator_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "{explicit}"
member_vnis = [200]
originator_ip = "10.0.0.1"
"#
    )
}

/// `auto-lacp` segments driven through readiness rounds, with an
/// operator drain on the first ready bond's ESI: the rig the
/// operator-drain-across-flap regressions share.
struct AutoLacpDrainRig {
    apply: EvpnRuntimeReloadApply,
    apply_lock: Arc<tokio::sync::Mutex<()>>,
    coordinator: Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
    es_drain: crate::evpn_es_drain::EvpnEsDrainState,
    segment: evpn_segment::EvpnSegmentRuntimeControl,
    segment_handle: evpn_segment::EvpnSegmentHandle,
    injects: Arc<tokio::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
    baseline: Config,
    esi: rustbgpd_wire::EthernetSegmentIdentifier,
}

impl AutoLacpDrainRig {
    /// One segment: `bond0` ready, then operator-drained.
    async fn operator_drained() -> Self {
        Self::operator_drained_with(
            l2vni_auto_lacp_es_runtime_candidate_toml(),
            &[("bond0", drain_rig_esi(0xaa))],
        )
        .await
    }

    /// Start `toml` with the `ready` bonds, then operator-drain the first
    /// one's ESI.
    async fn operator_drained_with(
        toml: &str,
        ready: &[(&str, rustbgpd_wire::EthernetSegmentIdentifier)],
    ) -> Self {
        let rig = Self::started(toml, ready, None).await;
        let outcome = rig.drain(true).await.expect("operator drain applies");
        assert!(outcome.drained && outcome.changed);
        rig
    }

    /// Start `toml` with the `ready` bonds originating. With `bindings`,
    /// the apply publishes ADR-0085 interface bindings there, as the
    /// daemon's does for its link coordinator.
    async fn started(
        toml: &str,
        ready: &[(&str, rustbgpd_wire::EthernetSegmentIdentifier)],
        bindings: Option<Arc<watch::Sender<crate::evpn_es_link_drain::EsLinkBindings>>>,
    ) -> Self {
        let baseline = load_runtime_test_config(toml, "baseline");
        let esi = ready[0].1;
        let esis = crate::config::AutoLacpEsis::default();
        esis.replace(Self::table(ready));
        let coordinator = coordinator_from_config(&baseline, &esis);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
        let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _rib = runtime_converger_rib_responder(rib_rx, injects.clone());
        let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
        let segment_handle = evpn_segment::spawn(
            &instances,
            baseline.resolve_ethernet_segments_with(&esis).unwrap(),
            rib_tx.clone(),
            None,
            BgpMetrics::new(),
            tokio_util::sync::CancellationToken::new(),
        )
        .expect("the ready segment starts the actor");
        let segment = segment_handle.runtime_control();
        wait_for_es_route(&injects, esi, "startup Type 4 origination").await;
        let es_drain =
            crate::evpn_es_drain::EvpnEsDrainState::default().with_auto_lacp_esis(esis.clone());
        let mut converger = segment_only_converger(rib_tx, segment.clone(), None);
        converger.es_drain = es_drain.clone();
        let apply_lock = Arc::new(tokio::sync::Mutex::new(()));
        let mut apply = EvpnRuntimeReloadApply::new(
            coordinator.clone(),
            apply_lock.clone(),
            Arc::new(converger),
            baseline.clone(),
        )
        .with_auto_lacp_esis(esis);
        if let Some(bindings) = bindings {
            apply = apply.with_es_link_bindings_publisher(bindings);
            apply.publish_es_link_bindings(&baseline);
        }
        Self {
            apply,
            apply_lock,
            coordinator,
            es_drain,
            segment,
            segment_handle,
            injects,
            baseline,
            esi,
        }
    }

    fn table(
        ready: &[(&str, rustbgpd_wire::EthernetSegmentIdentifier)],
    ) -> BTreeMap<String, rustbgpd_wire::EthernetSegmentIdentifier> {
        ready
            .iter()
            .map(|(bond, esi)| ((*bond).to_string(), *esi))
            .collect()
    }

    async fn drain(
        &self,
        drained: bool,
    ) -> Result<crate::evpn_es_drain::EsDrainOutcome, crate::evpn_es_drain::EsDrainError> {
        crate::evpn_es_drain::apply_ethernet_segment_drain(
            self.esi,
            crate::evpn_es_drain::EsDrainReason::Operator,
            drained,
            &self.apply_lock,
            &self.coordinator,
            &self.es_drain,
            Some(&self.segment),
            None,
        )
        .await
    }

    /// One readiness probe round for `bond0`: `Some(esi)` has a partner.
    async fn round(&self, esi: Option<rustbgpd_wire::EthernetSegmentIdentifier>) {
        match esi {
            Some(esi) => self.round_with(&[("bond0", esi)]).await,
            None => self.round_with(&[]).await,
        }
    }

    /// One readiness probe round in which exactly the `ready` bonds have
    /// a partner.
    async fn round_with(&self, ready: &[(&str, rustbgpd_wire::EthernetSegmentIdentifier)]) {
        let round = self
            .apply
            .publish_auto_lacp_round(
                Self::table(ready),
                false,
                self.apply.auto_lacp_read_start().0,
            )
            .await;
        assert!(
            round.result.expect("round re-converges").is_some(),
            "the readiness change re-converges"
        );
    }

    fn runtime_esis(&self) -> BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier> {
        self.coordinator
            .lock()
            .unwrap()
            .model()
            .ethernet_segments()
            .iter()
            .map(|segment| segment.esi)
            .collect()
    }

    /// ES-class routes injected since `floor`, after letting the actor
    /// settle.
    async fn es_class_injections_since(&self, floor: usize) -> Vec<rustbgpd_wire::EvpnRouteKey> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        self.injects.lock().await[floor..]
            .iter()
            .filter(|key| {
                matches!(
                    key,
                    rustbgpd_wire::EvpnRouteKey::Es { .. }
                        | rustbgpd_wire::EvpnRouteKey::EadPerEs { .. }
                        | rustbgpd_wire::EvpnRouteKey::EadPerEvi { .. }
                )
            })
            .copied()
            .collect()
    }

    fn operator() -> BTreeSet<crate::evpn_es_drain::EsDrainReason> {
        BTreeSet::from([crate::evpn_es_drain::EsDrainReason::Operator])
    }

    async fn finish(self) {
        self.segment_handle.shutdown().await;
    }
}

#[tokio::test]
async fn operator_drain_survives_an_auto_lacp_bond_losing_and_regaining_its_partner() {
    let rig = AutoLacpDrainRig::operator_drained().await;

    // Carrier loss: the bond has no partner, its segment leaves the
    // runtime, but it is still configured, so the operator reason stays.
    rig.round(None).await;
    assert!(
        rig.runtime_esis().is_empty(),
        "an unready bond has no runtime segment"
    );
    assert_eq!(
        rig.es_drain.reasons_for(rig.esi),
        AutoLacpDrainRig::operator(),
        "a link flap must not clear the operator drain"
    );

    // Carrier return under the same partner: the segment comes back
    // drained and originates nothing until the operator undrains it.
    let floor = rig.injects.lock().await.len();
    rig.round(Some(rig.esi)).await;
    assert!(rig.es_drain.snapshot().contains(&rig.esi));
    assert_eq!(
        rig.es_drain.reasons_for(rig.esi),
        AutoLacpDrainRig::operator()
    );
    let after_return = rig.es_class_injections_since(floor).await;
    assert!(
        after_return.is_empty(),
        "the returning segment must stay withdrawn while operator-drained; injected {after_return:?}"
    );

    // The operator undrain is a real transition that re-originates. Only
    // injections after it count: the history holds the startup Type 4.
    rig.injects.lock().await.clear();
    let outcome = rig.drain(false).await.expect("undrain applies");
    assert!(outcome.changed && !outcome.drained);
    wait_for_es_route(&rig.injects, rig.esi, "Type 4 after the operator undrain").await;
    rig.finish().await;
}

/// ADR-0085 decision 3 across an `auto-lacp` partner flap: the segment that
/// returns under the same ESI is a recovering attachment circuit, so it
/// originates only after the recovery hold-off, not at the first probe.
/// Mutation-red: treating the returning binding as new undrains it at once
/// and the returning segment originates immediately.
#[tokio::test(start_paused = true)]
async fn auto_lacp_segment_returning_under_the_same_esi_waits_for_the_recovery_holdoff() {
    let (bindings_tx, bindings_rx) = watch::channel(Arc::default());
    let rig = AutoLacpDrainRig::started(
        l2vni_auto_lacp_es_runtime_candidate_toml(),
        &[("bond0", drain_rig_esi(0xaa))],
        Some(Arc::new(bindings_tx)),
    )
    .await;
    // The bond keeps carrier throughout: only its LACP partner flaps.
    let (_carrier_tx, carrier_rx) =
        watch::channel(Arc::new(BTreeMap::from([("bond0".to_string(), (true, 0))])));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let link = crate::evpn_es_link_drain::spawn(
        bindings_rx,
        crate::evpn_es_link_drain::CarrierFeed::Injected(carrier_rx),
        crate::evpn_es_link_drain::EsLinkDrainDeps {
            apply_lock: rig.apply_lock.clone(),
            coordinator: rig.coordinator.clone(),
            drain_state: rig.es_drain.clone(),
            segment: Some(rig.segment.clone()),
            originator: None,
            metrics: BgpMetrics::new(),
        },
        shutdown.clone(),
    );
    let link_drain = || {
        rig.es_drain
            .reasons_for(rig.esi)
            .contains(&crate::evpn_es_drain::EsDrainReason::Link)
    };
    let _ = rig.es_class_injections_since(0).await;
    assert!(!link_drain(), "up at startup originates at once");

    rig.round(None).await;
    assert!(
        rig.runtime_esis().is_empty(),
        "the partner loss parks the ESI"
    );
    let _ = rig.es_class_injections_since(0).await;

    let floor = rig.injects.lock().await.len();
    rig.round(Some(rig.esi)).await;
    let after_return = rig.es_class_injections_since(floor).await;
    assert!(
        after_return.is_empty(),
        "the returning segment must wait for the hold-off; injected {after_return:?}"
    );
    assert!(link_drain(), "the link reason holds through the hold-off");

    // Recovery: the hold-off (30 s by default) releases the link reason.
    rig.injects.lock().await.clear();
    tokio::time::sleep(Duration::from_secs(31)).await;
    wait_for_es_route(&rig.injects, rig.esi, "Type 4 after the recovery hold-off").await;
    assert!(!link_drain());

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), link)
        .await
        .expect("the link coordinator stops")
        .unwrap();
    rig.finish().await;
}

#[tokio::test]
async fn auto_lacp_flap_still_drops_link_only_drain_and_stale_esis() {
    let rig = AutoLacpDrainRig::operator_drained().await;
    let link = crate::evpn_es_drain::EsDrainReason::Link;
    let _ = rig.es_drain.set_reason(rig.esi, link, true);

    // The link owns its reason: losing the segment drops it, keeping
    // only the operator's.
    rig.round(None).await;
    assert_eq!(
        rig.es_drain.reasons_for(rig.esi),
        AutoLacpDrainRig::operator()
    );

    // A different partner is a new segment identity: the old ESI's
    // drain goes, and the new ESI starts undrained.
    let replaced = drain_rig_esi(0xbb);
    rig.round(Some(replaced)).await;
    assert!(rig.es_drain.reasons_for(rig.esi).is_empty());
    assert!(rig.es_drain.reasons_for(replaced).is_empty());
    assert!(rig.es_drain.snapshot().is_empty());
    rig.finish().await;
}

#[tokio::test]
async fn auto_lacp_partner_changes_survive_unrelated_bond_churn() {
    use crate::evpn_auto_esi::{AutoEsiProbe, run_round};

    let rig = AutoLacpDrainRig::started(
        two_auto_lacp_es_runtime_candidate_toml(),
        &[("bond0", drain_rig_esi(0xaa))],
        None,
    )
    .await;
    let mut one = rig.baseline.clone();
    one.ethernet_segments.pop();
    let mut probe = AutoEsiProbe::new(BgpMetrics::new());
    for partner in [drain_rig_esi(0xbb), drain_rig_esi(0xcc)] {
        let read = rig.apply.auto_lacp_read_start().0;
        let loss = BTreeMap::from([("bond0".to_string(), Err(("no_partner", String::new())))]);
        rig.apply.apply_config(&one).await.unwrap();
        assert!(!run_round(&mut probe, &rig.apply, loss, false, read).await);
        assert!(
            rig.runtime_esis().is_empty(),
            "bond0 must withdraw immediately"
        );

        let read = rig.apply.auto_lacp_read_start().0;
        let ready = BTreeMap::from([("bond0".to_string(), Ok(partner))]);
        rig.apply.apply_config(&rig.baseline).await.unwrap();
        assert!(!run_round(&mut probe, &rig.apply, ready, false, read).await);
        assert_eq!(rig.runtime_esis(), BTreeSet::from([partner]));
    }
    rig.finish().await;
}

#[tokio::test]
async fn auto_lacp_old_read_cannot_activate_a_readded_bond() {
    use crate::evpn_auto_esi::{AutoEsiProbe, run_round};

    let old = drain_rig_esi(0xaa);
    let new = drain_rig_esi(0xbb);
    let rig = AutoLacpDrainRig::started(
        l2vni_auto_lacp_es_runtime_candidate_toml(),
        &[("bond0", old)],
        None,
    )
    .await;
    let metrics = BgpMetrics::new();
    let mut probe = AutoEsiProbe::new(metrics.clone());
    let (cutoff, _) = rig.apply.auto_lacp_read_start();
    let mut removed = rig.baseline.clone();
    removed.ethernet_segments.clear();
    rig.apply.apply_config(&removed).await.unwrap();
    assert!(rig.apply.committed_auto_lacp_interfaces().is_empty());
    rig.apply.apply_config(&rig.baseline).await.unwrap();
    assert!(rig.apply.committed_auto_lacp_interfaces().contains("bond0"));
    assert!(rig.runtime_esis().is_empty());

    let delayed = BTreeMap::from([("bond0".to_string(), Ok(old))]);
    let retry = run_round(&mut probe, &rig.apply, delayed, false, cutoff).await;
    let before_fresh_read = rig.runtime_esis();
    assert!(
        !crate::test_support::gather_metrics_text(&metrics)
            .contains("evpn_es_auto_esi_state{interface=\"bond0\",state=\"ready\"} 1"),
        "a discarded stale read must not report bond0 ready"
    );
    let (fresh_cutoff, _) = rig.apply.auto_lacp_read_start();
    let fresh = BTreeMap::from([("bond0".to_string(), Ok(new))]);
    assert!(!run_round(&mut probe, &rig.apply, fresh, retry, fresh_cutoff).await);
    let after_fresh_read = rig.runtime_esis();
    rig.finish().await;
    assert_eq!(after_fresh_read, BTreeSet::from([new]));
    assert!(
        before_fresh_read.is_empty(),
        "a read from the removed segment activated {before_fresh_read:?} before a fresh probe"
    );
}

#[tokio::test]
async fn removing_an_unready_auto_lacp_segment_drops_its_operator_drain() {
    let rig = AutoLacpDrainRig::operator_drained().await;
    rig.round(None).await;
    assert_eq!(
        rig.es_drain.reasons_for(rig.esi),
        AutoLacpDrainRig::operator()
    );

    // ADR-0084: a config removal GCs the drain, even though removing a
    // segment that was not in the runtime plans as a no-op.
    let mut removed = rig.baseline.clone();
    removed.ethernet_segments.clear();
    let applied = rig
        .apply
        .apply_config(&removed)
        .await
        .expect("removal applies");
    assert_eq!(applied.outcome, EvpnRuntimeReloadOutcome::Committed);
    assert!(
        rig.es_drain.reasons_for(rig.esi).is_empty(),
        "a segment removed from config must not leave its drain behind"
    );
    assert!(rig.es_drain.snapshot().is_empty());
    rig.finish().await;
}

#[tokio::test]
async fn removing_a_ready_operator_drained_auto_lacp_segment_drops_its_drain() {
    // The converge GC keeps ESIs the readiness table names; the commit
    // that removes the bond from the table must still collect the drain.
    let rig = AutoLacpDrainRig::operator_drained().await;
    let mut removed = rig.baseline.clone();
    removed.ethernet_segments.clear();
    rig.apply
        .apply_config(&removed)
        .await
        .expect("removal applies");
    assert!(rig.runtime_esis().is_empty());
    assert!(
        rig.es_drain.reasons_for(rig.esi).is_empty(),
        "a segment removed from config must not leave its drain behind"
    );
    assert!(rig.es_drain.snapshot().is_empty());
    rig.finish().await;
}

#[tokio::test]
async fn mixed_auto_lacp_round_keeps_the_returning_segment_operator_drained() {
    // One round returns drained `bond0` under its old partner while
    // `bond1` loses its partner. The plan (one ES add, one ES delete)
    // converges in decomposed steps; the intermediate step's candidate
    // holds neither segment, and its GC must not strip `bond0`'s drain.
    let a = drain_rig_esi(0xaa);
    let b = drain_rig_esi(0xbb);
    let rig = AutoLacpDrainRig::operator_drained_with(
        two_auto_lacp_es_runtime_candidate_toml(),
        &[("bond0", a), ("bond1", b)],
    )
    .await;
    rig.round_with(&[("bond1", b)]).await;
    assert_eq!(rig.runtime_esis(), BTreeSet::from([b]));
    assert_eq!(rig.es_drain.reasons_for(a), AutoLacpDrainRig::operator());

    let floor = rig.injects.lock().await.len();
    rig.round_with(&[("bond0", a)]).await;
    assert_eq!(rig.runtime_esis(), BTreeSet::from([a]));
    assert_eq!(
        rig.es_drain.reasons_for(a),
        AutoLacpDrainRig::operator(),
        "the returning segment must keep its operator drain through the decomposed apply"
    );
    assert!(rig.es_drain.reasons_for(b).is_empty());
    let after_return = rig.es_class_injections_since(floor).await;
    assert!(
        after_return.is_empty(),
        "the returning segment must stay withdrawn while operator-drained; injected {after_return:?}"
    );
    rig.finish().await;
}

#[tokio::test]
async fn a_colliding_partner_ends_the_parked_operator_drain() {
    // The bond returns under a partner whose ESI collides with the
    // explicit segment: it stays unresolved, so the plan is a no-op and
    // no converge GC runs. Its old ESI is no longer parked, so the
    // post-reconverge GC must drop the drain.
    let explicit = drain_rig_esi(0xcc);
    let toml = auto_lacp_beside_explicit_es_toml(explicit);
    let rig =
        AutoLacpDrainRig::operator_drained_with(&toml, &[("bond0", drain_rig_esi(0xaa))]).await;
    rig.round(None).await;
    assert_eq!(
        rig.es_drain.reasons_for(rig.esi),
        AutoLacpDrainRig::operator()
    );

    rig.round(Some(explicit)).await;
    assert_eq!(rig.runtime_esis(), BTreeSet::from([explicit]));
    assert!(
        rig.es_drain.reasons_for(rig.esi).is_empty(),
        "a bond resolved to another partner must not keep its old ESI's drain"
    );
    assert!(rig.es_drain.snapshot().is_empty());

    // Removing the collision-suppressed bond, then configuring the old
    // ESI explicitly, starts that segment undrained (ADR-0084).
    let mut removed = rig.baseline.clone();
    removed
        .ethernet_segments
        .retain(|segment| segment.esi != crate::config::AUTO_LACP_ESI);
    rig.apply
        .apply_config(&removed)
        .await
        .expect("removal applies");
    let mut readded = removed.clone();
    let mut old = rig.baseline.ethernet_segments[0].clone();
    old.esi = rig.esi.to_string();
    old.interface = None;
    readded.ethernet_segments.push(old);
    rig.apply
        .apply_config(&readded)
        .await
        .expect("re-add applies");
    assert!(rig.runtime_esis().contains(&rig.esi));
    assert!(rig.es_drain.reasons_for(rig.esi).is_empty());
    assert!(rig.es_drain.snapshot().is_empty());
    rig.finish().await;
}

#[tokio::test]
async fn an_additive_readiness_build_up_ends_a_replaced_partner_drain() {
    // Drained `bond0` parks; then one round brings it back under a new
    // partner together with `bond1`. Two ES adds converge as an additive
    // build-up, which has no converge GC; the old ESI's drain must still go.
    let rig = AutoLacpDrainRig::operator_drained_with(
        two_auto_lacp_es_runtime_candidate_toml(),
        &[("bond0", drain_rig_esi(0xaa))],
    )
    .await;
    rig.round_with(&[]).await;
    assert!(rig.runtime_esis().is_empty());
    assert_eq!(
        rig.es_drain.reasons_for(rig.esi),
        AutoLacpDrainRig::operator()
    );

    let replaced = drain_rig_esi(0xbb);
    let other = drain_rig_esi(0xdd);
    rig.round_with(&[("bond0", replaced), ("bond1", other)])
        .await;
    assert_eq!(rig.runtime_esis(), BTreeSet::from([replaced, other]));
    assert!(
        rig.es_drain.reasons_for(rig.esi).is_empty(),
        "a replaced partner must not leave the old ESI's drain behind"
    );
    assert!(rig.es_drain.snapshot().is_empty());
    rig.finish().await;
}

fn minimal_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

"#
}

fn l2vni_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#
}

fn l2vni_one_es_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#
}

// Two committed L2VNIs + one ES over VNI 100. Config requires one
// local ES per VNI, so a second ES must target VNI 200. This is the
// pre-add baseline for the single-ES-add tests.
fn two_l2vni_one_es_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#
}

// Adds a second ES over VNI 200 on top of the one-ES baseline (one
// local ES per VNI). Used as the single-ES-add candidate.
fn two_l2vni_two_es_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:02"
member_vnis = [200]
originator_ip = "10.0.0.1"
"#
}

// Redefines the existing ES so it also covers VNI 200. Used by the
// single-ES-redefine tests.
fn two_l2vni_redefined_es_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100, 200]
originator_ip = "10.0.0.1"
"#
}

// Adds VNI 300 while trying to expand the existing ES with committed VNI
// 200 instead. The additive ES-expansion validator must reject this: every
// newly added ES member must be an L2VNI added in the same request.
fn three_l2vni_redefined_es_existing_member_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100, 200]
originator_ip = "10.0.0.1"
"#
}

// A full tenant: L2VNI 100 that is both an Ethernet Segment member and
// linked to IP-VRF tenant-blue. Tearing this down to the minimal candidate
// exercises ES-aware L2VNI delete + ES delete + linked IP-VRF delete at
// once.
fn es_member_l2vni_linked_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#
}

fn es_member_l2vni_linked_ip_vrf_svi_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"
advertise_svi_mac = true

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#
}

fn two_tenant_additive_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"
advertise_svi_mac = true

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"
advertise_svi_mac = true

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 6000
rd = "65000:6000"
route_targets = ["65000:6000"]
local_vtep_ip = "10.0.0.101"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-green"
l3vxlan_device = "vni6000"
table_id = 6000

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:02"
member_vnis = [200]
originator_ip = "10.0.0.1"
"#
}

fn relink_green_plus_l2vni_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-green"
l3vxlan_device = "vni5001"
table_id = 5001

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:02"
member_vnis = [200]
originator_ip = "10.0.0.1"
"#
}

fn l2vni_linked_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn two_l2vni_linked_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn l2vni_swap_linked_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn l2vni_mixed_redefine_linked_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn l2vni_mixed_redefine_relink_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn l2vni_mixed_redefine_delete_vni100_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 200
rd = "65000:222"
route_targets = ["65000:222"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#
}

fn l2vni_one_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn two_l2vni_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#
}

fn l2vni_swap_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#
}

fn l2vni_swap_delete_vni100_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#
}

// Two L2VNIs where VNI 100 advertises its SVI MAC. Tearing both down is a
// multi-element teardown that exercises the SVI drain leg of
// converge_tenant_teardown.
fn two_l2vni_one_svi_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
advertise_svi_mac = true

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#
}

// Redefines VNI 100's route identity (new RD + RT) on top of the
// `two_l2vni` baseline; VNI 200 is untouched. The single-L2VNI-redefine
// candidate.
fn two_l2vni_one_redefined_l2vni_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#
}

// Redefines VNI 100 by flipping its dataplane aliasing-ECMP gate off; all
// other fields (including RD/RT) are unchanged. Exercises the
// dataplane-only `FdbNhg -> SingleDst` redefine transition.
fn two_l2vni_aliasing_toggle_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
apply_aliasing_ecmp = false

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#
}

// Redefines BOTH VNIs at once — the batch-redefine composer accepts this
// as a pure L2VNI-only runtime update.
fn two_l2vni_both_redefined_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:222"
route_targets = ["65000:222"]
local_vtep_ip = "10.0.0.1"
"#
}

// Redefines VNI 100 (new RD) AND adds a standalone IP-VRF — used to assert
// the validator rejects a redefine mixed with an IP-VRF change.
fn two_l2vni_one_redefined_plus_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

// Redefines VNI 100 (new RD) while it remains an Ethernet Segment member.
fn two_l2vni_one_es_redefined_member_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#
}

fn two_l2vni_one_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

// Two declared IP-VRFs (tenant-blue, tenant-green) with L2VNI 100 linked to
// tenant-blue. The `_relinked` variant moves only the L2VNI's `ip_vrf` to
// tenant-green — every IP-VRF and L2VNI row is byte-identical, so the diff
// is a pure reference-metadata (relink) change.
fn relink_blue_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-green"
l3vxlan_device = "vni5001"
table_id = 5001
"#
}

fn relink_green_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-green"
l3vxlan_device = "vni5001"
table_id = 5001
"#
}

// The relink fixtures' two IP-VRFs with no L2VNI — a baseline for adding a
// linked L2VNI (the reference delta the central relink guard must allow).
fn ip_vrfs_blue_green_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-green"
l3vxlan_device = "vni5001"
table_id = 5001
"#
}

fn ip_vrf_redefined_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5555"
route_targets = ["65000:5555"]
local_vtep_ip = "10.0.0.101"
router_mac = "02:00:00:00:00:11"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn ip_vrf_redefined_l3vni_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5001
rd = "65000:5555"
route_targets = ["65000:5555"]
local_vtep_ip = "10.0.0.101"
router_mac = "02:00:00:00:00:11"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5001"
table_id = 5001
"#
}

fn ip_vrf_redefined_plus_l2vni_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5555"
route_targets = ["65000:5555"]
local_vtep_ip = "10.0.0.101"
router_mac = "02:00:00:00:00:11"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#
}

fn two_ip_vrf_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 6000
rd = "65000:6000"
route_targets = ["65000:6000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-green"
l3vxlan_device = "vni6000"
table_id = 6000
"#
}

fn two_ip_vrf_both_redefined_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5555"
route_targets = ["65000:5555"]
local_vtep_ip = "10.0.0.101"
router_mac = "02:00:00:00:00:11"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 6000
rd = "65000:6666"
route_targets = ["65000:6666"]
local_vtep_ip = "10.0.0.101"
router_mac = "02:00:00:00:00:12"
vrf_device = "vrf-green"
l3vxlan_device = "vni6000"
table_id = 6000
"#
}

fn empty_evpn_runtime_coordinator() -> Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>> {
    Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        rustbgpd_evpn::EvpnInstanceTable::new(),
        rustbgpd_evpn::IpVrfTable::new(),
        Vec::new(),
    )))
}

fn ip_vrf_runtime_coordinator() -> Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>> {
    let current = runtime_candidate_from_toml(ip_vrf_runtime_candidate_toml());
    Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        rustbgpd_evpn::EvpnInstanceTable::new(),
        current.ip_vrfs().clone(),
        Vec::new(),
    )))
}

fn two_ip_vrf_runtime_coordinator() -> Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>> {
    let current = runtime_candidate_from_toml(two_ip_vrf_runtime_candidate_toml());
    Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        rustbgpd_evpn::EvpnInstanceTable::new(),
        current.ip_vrfs().clone(),
        Vec::new(),
    )))
}

fn two_l2vni_runtime_coordinator() -> Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>> {
    let current = runtime_candidate_from_toml(two_l2vni_runtime_candidate_toml());
    Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        rustbgpd_evpn::IpVrfTable::new(),
        Vec::new(),
    )))
}

fn two_l2vni_one_es_runtime_coordinator() -> Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>> {
    let current = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        rustbgpd_evpn::IpVrfTable::new(),
        current.ethernet_segments().to_vec(),
    )))
}

fn runtime_model_from_candidate_toml(toml: &str) -> rustbgpd_evpn::EvpnRuntimeModel {
    let candidate = evpn_runtime_candidate_from_toml(toml).unwrap();
    rustbgpd_evpn::EvpnRuntimeModel::coordinator_startup(
        candidate.instances().clone(),
        candidate.ip_vrfs().clone(),
        candidate.ethernet_segments().to_vec(),
    )
}

fn materialize_shared_test_only_grpc_token(toml: &str) -> String {
    let token = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/grpc-test-only-operator.token"
    );
    toml.replace("/run/rustbgpd/grpc-test-only-operator.token", token)
}

fn runtime_candidate_from_toml(toml: &str) -> rustbgpd_evpn::EvpnRuntimeCandidate {
    evpn_runtime_candidate_from_toml(toml).unwrap()
}

fn load_runtime_test_config(toml: &str, source: &str) -> Config {
    let config = Config::load_toml_with_diagnostics(
        &crate::test_support::tier_authorized_uds_test_config(toml),
        source,
    )
    .unwrap();
    crate::test_support::assert_tier_authorized_test_config(&config);
    config
}

fn runtime_model_from_toml(toml: &str) -> rustbgpd_evpn::EvpnRuntimeModel {
    let candidate = runtime_candidate_from_toml(toml);
    rustbgpd_evpn::EvpnRuntimeModel::startup(
        candidate.instances().clone(),
        candidate.ip_vrfs().clone(),
        candidate.ethernet_segments().to_vec(),
    )
}

fn pre_authorized_runtime_candidate_from_toml(toml: &str) -> rustbgpd_evpn::EvpnRuntimeCandidate {
    let config = Config::load_toml_with_diagnostics(toml, "pre-authorized test config").unwrap();
    crate::test_support::assert_tier_authorized_test_config(&config);
    evpn_runtime_candidate_from_config(&config, &crate::config::AutoLacpEsis::default()).unwrap()
}

fn pre_authorized_runtime_model_from_toml(toml: &str) -> rustbgpd_evpn::EvpnRuntimeModel {
    let candidate = pre_authorized_runtime_candidate_from_toml(toml);
    rustbgpd_evpn::EvpnRuntimeModel::coordinator_startup(
        candidate.instances().clone(),
        candidate.ip_vrfs().clone(),
        candidate.ethernet_segments().to_vec(),
    )
}

fn runtime_converger_rib_responder(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    injects: Arc<tokio::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (events_tx, _) = broadcast::channel(16);
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                RibUpdate::QueryEvpnSessionsSynced { reply } => {
                    let _ = reply.send(rustbgpd_rib::EvpnSessionsSync {
                        established: 1,
                        stale: 0,
                        synced: true,
                    });
                }
                RibUpdate::QueryEvpnRoutes { reply, .. }
                | RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    injects.lock().await.push(route.key());
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    })
}

// Like `runtime_converger_rib_responder` but also records withdraws,
// for tests that need to observe drains (e.g. ES-add re-stamping a
// member VNI's local MAC origination).
fn runtime_converger_rib_recorder(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    injects: Arc<tokio::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
    withdraws: Arc<tokio::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (events_tx, _) = broadcast::channel(16);
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                RibUpdate::QueryEvpnSessionsSynced { reply } => {
                    let _ = reply.send(rustbgpd_rib::EvpnSessionsSync {
                        established: 1,
                        stale: 0,
                        synced: true,
                    });
                }
                RibUpdate::QueryEvpnRoutes { reply, .. }
                | RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    injects.lock().await.push(route.key());
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    withdraws.lock().await.push(key);
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    })
}

/// Cross the actor's published recovery deadline on the paused test clock.
/// The normal route assertions still prove origination and withdrawal effects.
async fn complete_segment_df_wait(
    control: &evpn_segment::EvpnSegmentRuntimeControl,
    esi: rustbgpd_wire::EthernetSegmentIdentifier,
) {
    let mut status = control.df_status();
    let deadline = tokio::time::timeout(Duration::from_secs(2), async {
        status
            .wait_for(|states| {
                states
                    .get(&esi)
                    .is_some_and(|s| s.recovery_deadline.is_some())
            })
            .await
            .unwrap()[&esi]
            .recovery_deadline
            .unwrap()
    })
    .await
    .expect("segment must publish its pending DF wait");
    let remaining = deadline - tokio::time::Instant::now();
    assert!(remaining > Duration::ZERO && remaining <= Duration::from_secs(3));
    tokio::time::advance(remaining).await;
    tokio::time::timeout(
        Duration::from_secs(2),
        status.wait_for(|states| {
            states
                .get(&esi)
                .is_some_and(|s| s.recovery_deadline.is_none())
        }),
    )
    .await
    .expect("segment must finish DF wait after synchronized boot")
    .unwrap();
}

fn runtime_ip_vrf_ready_status(vrf: &rustbgpd_evpn::IpVrf) -> rustbgpd_evpn::IpVrfDataplaneStatus {
    rustbgpd_evpn::IpVrfDataplaneStatus {
        vrf_id: vrf.id,
        vrf_name: vrf.name.clone(),
        status: rustbgpd_evpn::ip_vrf::IpVrfStatus::Ready {
            vrf_ifindex: 60,
            l3vxlan_ifindex: 61,
            table_id: vrf.table_id,
            local_vtep_ip: vrf.local_vtep_ip,
            router_mac: vrf.router_mac,
        },
    }
}

fn runtime_local_ip_observation(
    id: rustbgpd_evpn::IpVrfId,
) -> rustbgpd_evpn::ip_vrf::LocalIpRouteObservation {
    rustbgpd_evpn::ip_vrf::LocalIpRouteObservation {
        vrf_id: id,
        prefix: rustbgpd_wire::EvpnIpPrefixValue::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(10, 6, 0, 0),
            24,
        )),
        source: rustbgpd_evpn::RouteSource::Static,
        via: None,
        metric: 0,
    }
}

async fn wait_for_recorded_evpn_key(
    records: &Arc<tokio::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
    message: &'static str,
) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !records.lock().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(message);
}

async fn wait_for_recorded_evpn_key_matching<F>(
    records: &Arc<tokio::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
    message: &'static str,
    matches_key: F,
) where
    F: Fn(&rustbgpd_wire::EvpnRouteKey) -> bool,
{
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if records.lock().await.iter().any(&matches_key) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(message);
}

#[tokio::test]
async fn managed_svd_api_checks_startup_devices_even_when_omitted() {
    use crate::test_support::tier_authorized_uds_test_config;
    let source = format!(
        "{}\nbridge = \"br100\"\nbridge_vlan = 10\n",
        l2vni_runtime_candidate_toml()
    );
    let startup = tier_authorized_uds_test_config(&format!(
        "{source}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\
         [[managed_netdevs.svd_vxlans]]\nname = \"vx-svd\"\nbridge = \"br100\"\n"
    ));
    let initial = Config::load_toml_with_diagnostics(&startup, "svd-start").unwrap();
    let coordinator = coordinator_from_config(&initial, &AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        initial,
    );
    let request = |toml: &str, validate_only| proto::ApplyEvpnRuntimeRequest {
        candidate_toml: tier_authorized_uds_test_config(toml),
        validate_only,
    };
    // Even a committed RT-only change cannot change the startup device set.
    let unchanged = source.replace(
        "route_targets = [\"65000:100\"]",
        "route_targets = [\"65001:100\"]",
    );
    for validate_only in [true, false] {
        apply
            .apply_request(&request(&unchanged, validate_only), None)
            .await
            .unwrap();
    }
    let generation = coordinator.lock().unwrap().model().generation();
    let add = format!(
        "{unchanged}\n[[evpn_instances]]\nvni = 200\nrd = \"65000:200\"\n\
         route_targets = [\"65000:200\"]\nlocal_vtep_ip = \"10.0.0.1\"\n\
         bridge = \"br100\"\nbridge_vlan = 20\n"
    );
    for (candidate, mapping) in [
        (add, "add VLAN 20 -> VNI 200"),
        (
            unchanged.replace("bridge_vlan = 10", "bridge_vlan = 20"),
            "add VLAN 20 -> VNI 100",
        ),
        (
            minimal_runtime_candidate_toml().to_string(),
            "remove VLAN 10 -> VNI 100",
        ),
    ] {
        for validate_only in [true, false] {
            let err = apply
                .apply_request(&request(&candidate, validate_only), None)
                .await
                .unwrap_err();
            assert!(
                matches!(&err,
                    GrpcEvpnRuntimeApplyError::FailedPrecondition(reason)
                    if reason.contains("vx-svd") && reason.contains(mapping)
                ),
                "{err:?}"
            );
            assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
        }
    }
}

#[tokio::test]
async fn binding_only_edit_is_reported_as_applied_and_validated_as_bindings() {
    let baseline_toml = l2vni_one_es_runtime_candidate_toml().replace(
        "originator_ip = \"10.0.0.1\"",
        "originator_ip = \"10.0.0.1\"\ninterface = \"bond0\"",
    );
    let candidate_toml = baseline_toml.replace("interface = \"bond0\"", "interface = \"bond1\"");
    let baseline = load_runtime_test_config(&baseline_toml, "binding-baseline");
    let coordinator = coordinator_from_config(&baseline, &AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let request = |validate_only| proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(&candidate_toml),
        validate_only,
    };

    let validated = apply.apply_request(&request(true), None).await.unwrap();
    assert_eq!(
        validated.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyValidated as i32
    );
    assert!(
        validated.message.contains("would be updated"),
        "{}",
        validated.message
    );
    assert!(
        validated.plan.as_ref().expect("plan").bindings_changed,
        "the plan records the binding change"
    );

    let applied = apply.apply_request(&request(false), None).await.unwrap();
    assert_eq!(
        applied.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32,
        "a binding-only edit is applied, not a no-op"
    );
    assert!(
        applied.message.contains("bindings") && applied.message.contains("updated"),
        "{}",
        applied.message
    );
    assert!(applied.plan.as_ref().expect("plan").bindings_changed);
}

struct FailSecondConverger {
    calls: std::sync::atomic::AtomicUsize,
}

impl DaemonEvpnRuntimeConverger for FailSecondConverger {
    fn converge<'a>(
        &'a self,
        _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if call == 0 {
                Ok(())
            } else {
                Err(DaemonEvpnRuntimeConvergeError::failed(
                    "second decomposed step failed",
                ))
            }
        })
    }
}

#[derive(Clone, Default)]
struct CapturedLog(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl CapturedLog {
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        crate::test_support::capture_logs(
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// Baseline with one L2VNI and one Ethernet Segment, extended with the
/// interface binding so the config passes full validation.
fn decomposer_baseline_toml() -> String {
    l2vni_one_es_runtime_candidate_toml().replace(
        "originator_ip = \"10.0.0.1\"",
        "originator_ip = \"10.0.0.1\"\ninterface = \"bond0\"",
    )
}

fn mixed_candidate_request() -> proto::ApplyEvpnRuntimeRequest {
    proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(
            decomposer_mixed_candidate_toml(),
        ),
        validate_only: false,
    }
}

/// Apply the mixed candidate over `baseline` through the API path with
/// `converger`, leaving the first decomposed step committed, and return the
/// same apply instance so the caller can inspect or repair the partial model.
async fn partial_decomposed_apply_with(
    coordinator: &Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
    baseline: &Config,
    converger: Arc<dyn DaemonEvpnRuntimeConverger>,
) -> EvpnRuntimeReloadApply {
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        converger,
        baseline.clone(),
    );
    assert!(
        apply
            .apply_request(&mixed_candidate_request(), None)
            .await
            .is_err(),
        "the second decomposed step must fail"
    );
    assert!(apply.needs_repair(), "the first step stays applied");
    apply
}

/// The ticket's case: the failed step was fully compensated, so the
/// coordinator is idle and its model is known.
async fn partial_decomposed_apply(
    coordinator: &Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
    baseline: &Config,
) -> EvpnRuntimeReloadApply {
    partial_decomposed_apply_with(
        coordinator,
        baseline,
        Arc::new(ShapeCheckingConverger::compensated_failing_on(2)),
    )
    .await
}

#[tokio::test]
async fn reload_of_the_original_file_repairs_a_partial_decomposed_apply() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let original = coordinator.lock().unwrap().model().clone();
    let apply = partial_decomposed_apply(&coordinator, &baseline).await;
    assert_ne!(
        coordinator.lock().unwrap().model(),
        &original,
        "the first step must have committed"
    );

    let attempt = apply
        .apply_config_if_changed(&baseline, |_, _| false, false, || {})
        .await;
    assert!(
        matches!(attempt.terminal, EvpnRuntimeReloadTerminal::Applied(_)),
        "reload of the original file must repair the partial model: {:?}",
        attempt.terminal
    );
    let repaired = coordinator.lock().unwrap().model().clone();
    assert_eq!(
        repaired.instances(),
        original.instances(),
        "the running model must match the file again"
    );
    assert_eq!(repaired.ip_vrfs(), original.ip_vrfs());
    assert_eq!(repaired.ethernet_segments(), original.ethernet_segments());
    assert!(!apply.needs_repair());

    let again = apply
        .apply_config_if_changed(&baseline, |_, _| false, false, || {})
        .await;
    assert!(
        matches!(again.terminal, EvpnRuntimeReloadTerminal::Unchanged),
        "the repaired reload must settle to no change: {:?}",
        again.terminal
    );
}

#[tokio::test]
async fn successful_api_apply_clears_a_partial_decomposed_repair() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let apply = partial_decomposed_apply(&coordinator, &baseline).await;

    let response = apply
        .apply_request(&mixed_candidate_request(), None)
        .await
        .expect("retrying the same candidate converges the remaining steps");
    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert!(
        !apply.needs_repair(),
        "a successful full apply matches the committed config again"
    );
}

#[tokio::test]
async fn a_failed_repair_stays_pending_for_the_next_reload() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let converger = Arc::new(FailSecondConverger {
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let apply = partial_decomposed_apply_with(&coordinator, &baseline, converger.clone()).await;

    let first = apply
        .apply_config_if_changed(&baseline, |_, _| false, false, || {})
        .await;
    assert!(
        !matches!(first.terminal, EvpnRuntimeReloadTerminal::Unchanged),
        "the pending repair must be attempted"
    );
    assert_eq!(converger.calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert!(apply.needs_repair(), "a failed repair stays pending");

    let second = apply
        .apply_config_if_changed(&baseline, |_, _| false, false, || {})
        .await;
    assert!(
        !matches!(second.terminal, EvpnRuntimeReloadTerminal::Unchanged),
        "the next reload must try the repair again"
    );
    assert_eq!(
        converger.calls.load(std::sync::atomic::Ordering::SeqCst),
        4,
        "both reloads reached the converger"
    );
}

#[tokio::test]
async fn validate_only_does_not_clear_a_pending_repair() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let apply = partial_decomposed_apply(&coordinator, &baseline).await;
    assert!(apply.needs_repair());

    let mut dry_run = mixed_candidate_request();
    dry_run.validate_only = true;
    let response = apply
        .apply_request(&dry_run, None)
        .await
        .expect("the mixed candidate validates against the partial model");
    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyValidated as i32
    );
    assert!(
        apply.needs_repair(),
        "a dry run must not clear the pending repair"
    );

    let attempt = apply
        .apply_config_if_changed(&baseline, |_, _| false, false, || {})
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Applied(_)
    ));
    assert!(!apply.needs_repair());
}

#[tokio::test]
async fn svd_pinned_reload_leaves_a_pending_evpn_repair() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let apply = partial_decomposed_apply(&coordinator, &baseline).await;
    let generation = coordinator.lock().unwrap().model().generation();

    let attempt = apply
        .apply_config_if_changed(&baseline, |_, _| false, true, || {})
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Unchanged
    ));
    assert!(
        apply.needs_repair(),
        "a pinned SVD binding change must leave the repair pending"
    );
    assert_eq!(
        coordinator.lock().unwrap().model().generation(),
        generation,
        "a pinned reload must not converge the repair"
    );
}

/// Startup resolves a ready `auto-lacp` bond's derived ESI before the
/// coordinator is built, so the seed must be the coordinator's generation
/// itself; a config-based comparison would see a phantom repair.
#[tokio::test]
async fn startup_with_ready_auto_lacp_needs_no_repair() {
    let config = load_runtime_test_config(
        &es_reclassify_toml("auto-lacp", &[100], &[100], 100),
        "startup",
    );
    let esis = crate::config::AutoLacpEsis::default();
    esis.replace(BTreeMap::from([(
        "bond0".to_string(),
        rustbgpd_wire::EthernetSegmentIdentifier::new([1, 2, 0x11, 0, 0, 0, 0, 1, 0xc1, 0]),
    )]));
    let apply = EvpnRuntimeReloadApply::new(
        coordinator_from_config(&config, &esis),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        config,
    )
    .with_auto_lacp_esis(esis);
    assert!(!apply.needs_repair(), "false repair at startup");
}

#[tokio::test]
async fn unrestored_evpn_failure_needs_a_restart_not_a_repair() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let apply = partial_decomposed_apply_with(
        &coordinator,
        &baseline,
        Arc::new(ShapeCheckingConverger::failing_on(2)),
    )
    .await;
    let model = coordinator.lock().unwrap().model().clone();
    assert_eq!(
        model.mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed
    );
    let generation = model.generation();

    let log = CapturedLog::default();
    let _guard = log.capture();
    let attempt = apply
        .apply_config_if_changed(&baseline, |_, _| false, false, || {})
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Unchanged
    ));
    assert!(apply.needs_repair(), "the failed change stays visible");
    let after = coordinator.lock().unwrap().model().clone();
    assert_eq!(
        after.mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed,
        "a restart-only repair must not clear the failed pin"
    );
    assert_eq!(
        after.generation(),
        generation,
        "no repair converge may run while the live state is unknown"
    );
    let text = log.text();
    assert_eq!(
        text.matches("Restart rustbgpd to return to a known model")
            .count(),
        1,
        "one restart warning, never reload advice: {text}"
    );
}

/// A first step that fails without being undone commits nothing, so the
/// generations still match; the failed state alone means the live state is
/// unknown and a reload must warn for a restart.
#[tokio::test]
async fn first_step_divergence_warns_for_a_restart() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(ShapeCheckingConverger::failing_on(1)),
        baseline.clone(),
    );
    apply
        .apply_request(&mixed_candidate_request(), None)
        .await
        .expect_err("step 1 diverges");
    let generation = coordinator.lock().unwrap().model().generation();
    assert_eq!(
        coordinator.lock().unwrap().model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed
    );
    assert_eq!(apply.repair_need(), EvpnRuntimeRepairNeed::Restart);
    assert!(apply.needs_repair());

    let log = CapturedLog::default();
    let _guard = log.capture();
    let attempt = apply
        .apply_config_if_changed(&baseline, |_, _| false, false, || {})
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Unchanged
    ));
    assert_eq!(
        coordinator.lock().unwrap().model().generation(),
        generation,
        "nothing may converge while the live state is unknown"
    );
    let text = log.text();
    assert_eq!(
        text.matches("Restart rustbgpd to return to a known model")
            .count(),
        1,
        "one restart warning even with matching generations: {text}"
    );
}

fn baseline_plus_vni_200_toml() -> String {
    format!(
        "{}\n[[evpn_instances]]\nvni = 200\nrd = \"65000:200\"\n\
         route_targets = [\"65000:200\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
        decomposer_baseline_toml()
    )
}

/// The failed state is visible even though the model matches no file: a
/// reload that changes the EVPN tables still warns for a restart, because
/// applying the file may not remove the failed step's effects.
#[tokio::test]
async fn restart_warning_survives_a_reload_that_changes_the_model() {
    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(ShapeCheckingConverger::failing_on(2)),
        baseline.clone(),
    );
    let added = load_runtime_test_config(&baseline_plus_vni_200_toml(), "added");
    apply.apply_config(&added).await.expect("the add commits");
    let redefined = load_runtime_test_config(
        &baseline_plus_vni_200_toml().replace("65000:200", "65000:201"),
        "redefined",
    );
    apply
        .apply_config(&redefined)
        .await
        .expect_err("the redefine is not restored");
    assert_eq!(
        coordinator.lock().unwrap().model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed
    );
    assert_eq!(apply.repair_need(), EvpnRuntimeRepairNeed::Restart);

    let log = CapturedLog::default();
    let _guard = log.capture();
    let attempt = apply
        .apply_config_if_changed(&baseline, evpn_runtime_changed_for_test, false, || {})
        .await;
    assert!(
        matches!(attempt.terminal, EvpnRuntimeReloadTerminal::Applied(_)),
        "the reload applies the model it describes: {:?}",
        attempt.terminal
    );
    assert_eq!(
        coordinator.lock().unwrap().model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle
    );
    assert!(!apply.needs_repair());
    let text = log.text();
    assert_eq!(
        text.matches("Restart rustbgpd to return to a known model")
            .count(),
        1,
        "one restart warning even when the reload changes the model: {text}"
    );
}

/// A dry run whose plan has row changes keeps the shape message instead of
/// replacing it with the binding sentence.
#[tokio::test]
async fn binding_change_beside_a_decomposed_plan_keeps_both_messages() {
    let baseline_toml = l2vni_one_es_runtime_candidate_toml().replace(
        "originator_ip = \"10.0.0.1\"",
        "originator_ip = \"10.0.0.1\"\ninterface = \"bond0\"",
    );
    // The #268 maintainer mixed edit: delete the ES and redefine/add its
    // member L2VNIs. The ES link is removed with it, so the bindings change
    // beside a plan that only the step decomposer accepts.
    let candidate_toml = decomposer_mixed_candidate_toml();
    let baseline = load_runtime_test_config(&baseline_toml, "multi-baseline");
    let coordinator = coordinator_from_config(&baseline, &AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let request = |validate_only| proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(candidate_toml),
        validate_only,
    };

    let validated = apply.apply_request(&request(true), None).await.unwrap();
    assert_eq!(
        validated.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyValidated as i32
    );
    assert!(
        validated
            .message
            .contains("would decompose it into 3 supported steps"),
        "the step list survives: {}",
        validated.message
    );
    assert!(validated.message.contains("would be updated"));
    assert!(validated.plan.as_ref().expect("plan").bindings_changed);

    let applied = apply.apply_request(&request(false), None).await.unwrap();
    assert_eq!(
        applied.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert!(
        applied.message.contains("3 decomposed steps"),
        "the real apply keeps the step message: {}",
        applied.message
    );
    assert!(applied.message.contains("settings updated"));
    assert!(applied.plan.as_ref().expect("plan").bindings_changed);
}

/// A dry run and an apply of an unchanged candidate stay the old no-op, and
/// the plan does not claim a binding change.
#[tokio::test]
async fn unchanged_candidate_keeps_the_noop_message_and_clears_the_binding_flag() {
    let toml = l2vni_one_es_runtime_candidate_toml().replace(
        "originator_ip = \"10.0.0.1\"",
        "originator_ip = \"10.0.0.1\"\ninterface = \"bond0\"",
    );
    let baseline = load_runtime_test_config(&toml, "unchanged-baseline");
    let coordinator = coordinator_from_config(&baseline, &AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let request = |validate_only| proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(&toml),
        validate_only,
    };

    let validated = apply.apply_request(&request(true), None).await.unwrap();
    assert!(
        validated
            .message
            .contains("no-op: matches the committed generation"),
        "{}",
        validated.message
    );
    assert!(!validated.plan.as_ref().expect("plan").bindings_changed);

    let applied = apply.apply_request(&request(false), None).await.unwrap();
    assert_eq!(
        applied.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyNoop as i32
    );
    assert!(
        applied
            .message
            .contains("matches the committed generation; no changes applied"),
        "{}",
        applied.message
    );
    assert!(!applied.plan.as_ref().expect("plan").bindings_changed);
}

/// A not-ready `auto-lacp` segment has no ESI, so it is absent from the
/// resolved bindings; its recovery delay must still count as a binding edit.
#[tokio::test]
async fn not_ready_auto_lacp_delay_edit_is_a_binding_change() {
    let baseline_toml = l2vni_auto_lacp_es_runtime_candidate_toml();
    let candidate_toml = baseline_toml.replace(
        "originator_ip = \"10.0.0.1\"",
        "originator_ip = \"10.0.0.1\"\nrecovery_delay_seconds = 60",
    );
    let baseline = load_runtime_test_config(baseline_toml, "delay-baseline");
    let coordinator = coordinator_from_config(&baseline, &AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let request = |validate_only| proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(&candidate_toml),
        validate_only,
    };

    let validated = apply.apply_request(&request(true), None).await.unwrap();
    assert_eq!(
        validated.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyValidated as i32
    );
    assert!(
        validated.message.contains("would be updated"),
        "{}",
        validated.message
    );
    assert!(validated.plan.as_ref().expect("plan").bindings_changed);

    let applied = apply.apply_request(&request(false), None).await.unwrap();
    assert_eq!(
        applied.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert!(applied.plan.as_ref().expect("plan").bindings_changed);
}

/// Writing the default delay out explicitly is not a binding change.
#[tokio::test]
async fn explicit_default_auto_lacp_delay_is_still_a_noop() {
    let baseline_toml = l2vni_auto_lacp_es_runtime_candidate_toml();
    let candidate_toml = baseline_toml.replace(
        "originator_ip = \"10.0.0.1\"",
        "originator_ip = \"10.0.0.1\"\nrecovery_delay_seconds = 30",
    );
    let baseline = load_runtime_test_config(baseline_toml, "default-delay-baseline");
    let coordinator = coordinator_from_config(&baseline, &AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );

    let applied = apply
        .apply_request(
            &proto::ApplyEvpnRuntimeRequest {
                candidate_toml: crate::test_support::tier_authorized_uds_test_config(
                    &candidate_toml,
                ),
                validate_only: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        applied.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyNoop as i32
    );
    assert!(!applied.plan.as_ref().expect("plan").bindings_changed);
}

/// ADR-0140: a core-isolation-only apply reports COMMITTED, records the
/// binding change, and does not advance the EVPN model generation.
#[tokio::test]
async fn core_isolation_only_apply_commits_with_the_plan_flag_and_no_generation_bump() {
    let baseline_toml = l2vni_one_es_runtime_candidate_toml().replace(
        "originator_ip = \"10.0.0.1\"",
        "originator_ip = \"10.0.0.1\"\ninterface = \"bond0\"",
    );
    let candidate_toml =
        format!("{baseline_toml}\n[evpn_core_isolation]\nenabled = true\nbackstop_seconds = 60\n");
    let baseline = load_runtime_test_config(&baseline_toml, "core-baseline");
    let coordinator = coordinator_from_config(&baseline, &AutoLacpEsis::default());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );

    let applied = apply
        .apply_request(
            &proto::ApplyEvpnRuntimeRequest {
                candidate_toml: crate::test_support::tier_authorized_uds_test_config(
                    &candidate_toml,
                ),
                validate_only: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        applied.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let plan = applied.plan.as_ref().expect("plan");
    assert!(plan.bindings_changed);
    assert_eq!(
        plan.current_generation,
        applied.runtime.as_ref().expect("runtime").generation,
        "the EVPN model generation does not advance"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_validate_only_plans_without_advancing() {
    let coordinator = empty_evpn_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: l2vni_runtime_candidate_toml().to_string(),
            validate_only: true,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyValidated as i32
    );
    let plan = response.plan.unwrap();
    assert_eq!(plan.current_generation, 1);
    assert_eq!(plan.proposed_generation, 2);
    assert_eq!(plan.evpn_instances.unwrap().added, vec!["100"]);
    assert_eq!(response.runtime.unwrap().generation, 1);
    assert_eq!(coordinator.lock().unwrap().model().generation().as_u64(), 1);
}

/// ADR-0092 amendment H: a runtime candidate whose first Ethernet Segment
/// names a `vlan_aware_bundle` row is rejected before commit, for a dry run
/// and a real apply alike. Written against the restart-only first-ES add of
/// today; the live first-ES add (LAN-2061) must keep resolving the full
/// candidate through `resolve_evpn_instances` for this to hold.
#[tokio::test]
async fn apply_evpn_runtime_rejects_first_segment_naming_a_bundle_row() {
    let current = runtime_candidate_from_toml(l2vni_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::failed("a bundle candidate must not converge");
    let candidate_toml = format!(
        r#"{}
[[evpn_instances]]
vni = 10010
rd = "65000:10010"
route_targets = ["65000:1000"]
local_vtep_ip = "10.0.0.1"
service_interface = "vlan_aware_bundle"
ethernet_tag = 10

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [10010]
originator_ip = "10.0.0.1"
"#,
        l2vni_runtime_candidate_toml()
    );
    for validate_only in [true, false] {
        let error = apply_evpn_runtime_request(
            &proto::ApplyEvpnRuntimeRequest {
                candidate_toml: candidate_toml.clone(),
                validate_only,
            },
            coordinator.as_ref(),
            &apply_lock,
            &converger,
        )
        .await
        .unwrap_err();
        let GrpcEvpnRuntimeApplyError::InvalidArgument(message) = error else {
            panic!("expected InvalidArgument, got: {error:?}");
        };
        assert!(
            message.contains(
                "vni 10010: ethernet segment esi \"00:00:00:00:00:00:00:00:00:01\" lists this \
                 vlan_aware_bundle row in member_vnis; multi-homing is not supported for \
                 bundle members yet"
            ),
            "{message}"
        );
        assert_eq!(coordinator.lock().unwrap().model().generation().as_u64(), 1);
    }
}

#[tokio::test]
async fn apply_evpn_runtime_validate_only_rejects_unsupported_shape() {
    // LAN-214 #9: a dry-run must reject what a real apply rejects. An
    // IP-VRF L3VNI (identity) redefine is restart-required by design; a
    // real apply fails it closed, so validate_only must too — not return
    // "validated". The converger is scripted to fail if converge is ever
    // called, proving the dry-run stays side-effect free.
    let current = runtime_candidate_from_toml(ip_vrf_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::failed("validate_only must not converge");

    let error = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: ip_vrf_redefined_l3vni_runtime_candidate_toml().to_string(),
            validate_only: true,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap_err();

    let GrpcEvpnRuntimeApplyError::FailedPrecondition(message) = error else {
        panic!("expected FailedPrecondition, got: {error:?}");
    };
    assert!(
        message.contains("rejected"),
        "dry-run must reject, not validate: {message}"
    );
    assert!(
        message.contains("restart-required by design"),
        "must carry the real shape rejection: {message}"
    );

    let guard = coordinator.lock().unwrap();
    assert_eq!(
        guard.model().generation().as_u64(),
        1,
        "a rejected dry-run must not advance the generation"
    );
    assert_eq!(
        guard.model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
        "a rejected dry-run must not pin/degrade the runtime"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_validate_only_agrees_with_commit_on_missing_actors() {
    // LAN-897: on an RR-only daemon no EVPN actors are spawned, so a
    // commit of an L2VNI add fails the dataplane-availability
    // precondition. The dry-run of the identical candidate must reject
    // with the same precondition — a validate_only verdict of
    // "Validated" that a commit then contradicts breaks the dry-run's
    // commit-predictability promise.
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };
    let apply_lock = tokio::sync::Mutex::new(());

    let commit_error = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: l2vni_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        empty_evpn_runtime_coordinator().as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .expect_err("commit without a dataplane actor must fail");
    let GrpcEvpnRuntimeApplyError::FailedPrecondition(commit_message) = commit_error else {
        panic!("expected FailedPrecondition from commit, got: {commit_error:?}");
    };
    assert!(
        commit_message.contains("requires an active EVPN dataplane actor"),
        "commit must fail on the missing dataplane actor: {commit_message}"
    );

    let coordinator = empty_evpn_runtime_coordinator();
    let dry_run_error = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: l2vni_runtime_candidate_toml().to_string(),
            validate_only: true,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .expect_err("dry-run must reject exactly what the commit rejects");
    let GrpcEvpnRuntimeApplyError::FailedPrecondition(dry_run_message) = dry_run_error else {
        panic!("expected FailedPrecondition from dry-run, got: {dry_run_error:?}");
    };
    assert!(
        dry_run_message.contains("requires an active EVPN dataplane actor"),
        "dry-run must carry the commit's availability precondition: {dry_run_message}"
    );

    let guard = coordinator.lock().unwrap();
    assert_eq!(
        guard.model().generation().as_u64(),
        1,
        "a rejected dry-run must not advance the generation"
    );
    assert_eq!(
        guard.model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
        "a rejected dry-run must not pin/degrade the runtime"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_validate_only_validates_when_required_actors_present() {
    // LAN-897 accept side: the availability gate must not reject a
    // dry-run whose routed converge would find its actors. An ES add
    // requires only the segment actor; with it spawned, validate_only
    // must still report Validated (and converge must not run — the
    // committed generation stays put).
    let current = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects);

    let instances = Arc::new(current.instances().clone());
    let segment_handle = evpn_segment::spawn(
        &instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_two_es_runtime_candidate_toml().to_string(),
            validate_only: true,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyValidated as i32
    );
    assert_eq!(coordinator.lock().unwrap().model().generation().as_u64(), 1);
    segment_handle.shutdown().await;
}

#[tokio::test]
async fn shape_gate_and_converge_reject_unsupported_shapes_identically() {
    // LAN-214 #8: both the shape gate and converge use the shared routed
    // validator. Asserting byte-identical messages keeps their rejection
    // behavior aligned for unsupported shapes.
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    // L2VNI add mixed with an IP-VRF identity redefine: undecomposable,
    // routes to the L2VNI-add branch which rejects the IP-VRF change.
    let mut mixed_candidate = ip_vrf_redefined_l3vni_runtime_candidate_toml().to_string();
    mixed_candidate.push_str(
        r#"
[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#,
    );

    let cases: Vec<(
        &str,
        rustbgpd_evpn::EvpnRuntimeModel,
        rustbgpd_evpn::EvpnRuntimeCandidate,
    )> = vec![
        (
            "ip_vrf identity (L3VNI) redefine",
            runtime_model_from_toml(ip_vrf_runtime_candidate_toml()),
            runtime_candidate_from_toml(ip_vrf_redefined_l3vni_runtime_candidate_toml()),
        ),
        (
            "l2vni add mixed with ip_vrf identity redefine",
            runtime_model_from_toml(ip_vrf_runtime_candidate_toml()),
            runtime_candidate_from_toml(&mixed_candidate),
        ),
    ];

    for (name, current, candidate) in &cases {
        let plan = current.plan_candidate(candidate);
        let gate_error = validate_supported_plan_shape(current, candidate, &plan)
            .expect_err(&format!("{name}: shape gate must reject"));
        let converge_error = converger
            .converge(current, candidate, &plan)
            .await
            .expect_err(&format!("{name}: converge dispatch must reject"));
        assert_eq!(
            gate_error.message(),
            converge_error.message(),
            "{name}: shape gate and converge dispatch must route to the identical rejection"
        );
    }
}

#[test]
fn converge_dispatch_consumes_one_routed_validation_result() {
    let source = include_str!("../evpn_runtime_converger.rs");
    let dispatch = source
        .split_once("impl DaemonEvpnRuntimeConverger for EvpnRuntimeActorConverger")
        .unwrap()
        .1
        .split_once("    fn validate_availability(")
        .unwrap()
        .0;

    assert_eq!(dispatch.matches("route_supported_plan_shape(").count(), 1);
    assert!(!dispatch.contains("validate_"));
}

#[test]
fn shape_gate_accepts_every_supported_converge_shape() {
    // LAN-214 #8 (accept side): the shape gate must accept exactly the
    // shapes the converge dispatch commits. Each shape below has a
    // dedicated committing test through the real converger (e.g.
    // `apply_evpn_runtime_ethernet_segment_add_commits_after_convergence`);
    // this asserts the gate agrees they are supported.
    let cases: [(&str, rustbgpd_evpn::EvpnRuntimeModel, &str); 3] = [
        (
            "single L2VNI add",
            runtime_model_from_toml(minimal_runtime_candidate_toml()),
            l2vni_runtime_candidate_toml(),
        ),
        (
            "single IP-VRF add",
            runtime_model_from_toml(minimal_runtime_candidate_toml()),
            ip_vrf_runtime_candidate_toml(),
        ),
        (
            "Ethernet Segment add",
            runtime_model_from_toml(two_l2vni_one_es_runtime_candidate_toml()),
            two_l2vni_two_es_runtime_candidate_toml(),
        ),
    ];
    for (name, current, candidate_toml) in &cases {
        let candidate = runtime_candidate_from_toml(candidate_toml);
        let plan = current.plan_candidate(&candidate);
        assert!(
            validate_supported_plan_shape(current, &candidate, &plan).is_ok(),
            "{name}: shape gate must accept a shape the converge dispatch commits"
        );
    }
}

#[tokio::test]
async fn apply_evpn_runtime_noop_succeeds_without_generation_advance() {
    let coordinator = empty_evpn_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::failed("noop should not converge");

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: minimal_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyNoop as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 1);
    assert_eq!(coordinator.lock().unwrap().model().generation().as_u64(), 1);
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_add_commits_after_convergence() {
    let coordinator = empty_evpn_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: l2vni_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let runtime = response.runtime.unwrap();
    assert_eq!(runtime.generation, 2);
    assert_eq!(
        runtime.mutation_state,
        proto::EvpnRuntimeMutationState::EvpnRuntimeMutationIdle as i32
    );
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().added, vec!["100"]);
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 2);
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .is_some()
    );
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_delete_commits_after_convergence() {
    let coordinator = two_l2vni_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: l2vni_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let runtime = response.runtime.unwrap();
    assert_eq!(runtime.generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().deleted, vec!["200"]);
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 2);
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_swap_commits_after_convergence() {
    let coordinator = two_l2vni_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: l2vni_swap_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let runtime = response.runtime.unwrap();
    assert_eq!(runtime.generation, 2);
    let plan = response.plan.unwrap();
    let instances = plan.evpn_instances.unwrap();
    assert_eq!(instances.added, vec!["300"]);
    assert_eq!(instances.deleted, vec!["200"]);
    let guard = coordinator.lock().unwrap();
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(300).unwrap())
            .is_some()
    );
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_batch_redefine_commits_after_convergence() {
    let coordinator = two_l2vni_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_both_redefined_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    let instances = response.plan.unwrap().evpn_instances.unwrap();
    assert_eq!(instances.redefined, vec!["100", "200"]);
    let guard = coordinator.lock().unwrap();
    assert_eq!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .expect("VNI 100")
            .rd
            .to_string(),
        "65000:111"
    );
    assert_eq!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
            .expect("VNI 200")
            .rd
            .to_string(),
        "65000:222"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_delete_commits_in_ip_vrf_deployment() {
    let current = runtime_candidate_from_toml(l2vni_linked_ip_vrf_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        Vec::new(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: ip_vrf_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().deleted, vec!["100"]);
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 2);
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .is_none()
    );
    assert!(guard.model().ip_vrfs().get("tenant-blue").is_some());
    assert!(!guard.model().ip_vrfs().is_referenced("tenant-blue"));
}

#[tokio::test]
async fn apply_evpn_runtime_ip_vrf_add_commits_after_convergence() {
    let coordinator = ip_vrf_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_ip_vrf_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let runtime = response.runtime.unwrap();
    assert_eq!(runtime.generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_ip_vrfs.unwrap().added, vec!["tenant-green"]);
    let guard = coordinator.lock().unwrap();
    assert!(guard.model().ip_vrfs().get("tenant-green").is_some());
}

#[tokio::test]
async fn apply_evpn_runtime_ip_vrf_delete_commits_after_convergence() {
    let coordinator = two_ip_vrf_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: ip_vrf_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let runtime = response.runtime.unwrap();
    assert_eq!(runtime.generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_ip_vrfs.unwrap().deleted, vec!["tenant-green"]);
    let guard = coordinator.lock().unwrap();
    assert!(guard.model().ip_vrfs().get("tenant-green").is_none());
    assert!(guard.model().ip_vrfs().get("tenant-blue").is_some());
}

#[tokio::test]
async fn apply_evpn_runtime_ip_vrf_redefine_commits_after_convergence() {
    let coordinator = ip_vrf_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: ip_vrf_redefined_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let runtime = response.runtime.unwrap();
    assert_eq!(runtime.generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_ip_vrfs.unwrap().redefined, vec!["tenant-blue"]);
    let guard = coordinator.lock().unwrap();
    let vrf = guard
        .model()
        .ip_vrfs()
        .get("tenant-blue")
        .expect("tenant-blue should still be committed");
    assert_eq!(guard.model().generation().as_u64(), 2);
    assert_eq!(vrf.id.as_u32(), 5000);
    assert_eq!(vrf.rd.to_string(), "65000:5555");
    assert_eq!(vrf.local_vtep_ip.to_string(), "10.0.0.101");
    assert_eq!(vrf.router_mac.to_string(), "02:00:00:00:00:11");
    assert_eq!(vrf.table_id, 5000);
    assert_eq!(vrf.vrf_device, "vrf-blue");
    assert_eq!(vrf.l3vxlan_device, "vni5000");
}

/// An applied `ApplyEvpnRuntime` candidate has no config file of its own and
/// is not the source authority: the next request still cannot read the
/// running config file from the policy directory.
#[tokio::test]
async fn applied_api_candidate_does_not_become_the_source_authority() {
    const SECRET: &str = "evpn-bearer-TOKEN-7f2e";
    let policy_dir = tempfile::tempdir().unwrap();
    let edge = policy_dir.path().join("edge.rpol");
    std::fs::write(&edge, "policy edge-in {\n    term rest { accept }\n}\n").unwrap();
    let running = policy_dir.path().join("rustbgpd.toml");
    std::fs::write(&running, format!("# {SECRET}\n")).unwrap();
    let with_rpol = |base: &str, rpol: &std::path::Path| {
        format!(
            "{base}\n[policy]\nrpol_files = [{:?}]\n",
            rpol.display().to_string()
        )
    };
    let mut baseline = load_runtime_test_config(
        &with_rpol(minimal_runtime_candidate_toml(), &edge),
        "test baseline",
    );
    baseline.file_path = Some(running.clone());
    let (_accepted_tx, accepted_rx) = watch::channel(
        crate::config::AcceptedConfigSnapshot::from_config_for_test(baseline.clone()),
    );
    let apply = EvpnRuntimeReloadApply::new(
        empty_evpn_runtime_coordinator(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    )
    .with_accepted_source(Some(accepted_rx));
    let request = |rpol: &std::path::Path, validate_only| proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(&with_rpol(
            l2vni_runtime_candidate_toml(),
            rpol,
        )),
        validate_only,
    };

    apply
        .apply_request(&request(&edge, false), None)
        .await
        .unwrap();
    assert_eq!(apply.committed_config_locked().evpn_instances.len(), 1);
    assert_eq!(apply.committed_config_locked().file_path, None);

    let Err(GrpcEvpnRuntimeApplyError::InvalidArgument(error)) =
        apply.apply_request(&request(&running, true), None).await
    else {
        panic!("the running config file must stay refused");
    };
    assert!(!error.contains(SECRET), "{error}");
    assert!(error.contains("is not a file under"), "{error}");
}

#[tokio::test]
async fn evpn_runtime_candidate_sources_follow_caller_tier() {
    use rustbgpd_api::authz::{AuthTier, CallerTier, PrincipalRole};
    let outside = tempfile::tempdir().unwrap();
    let edge = outside.path().join("edge.rpol");
    std::fs::write(&edge, "policy edge-in { term rest { accept } }\n").unwrap();
    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "baseline");
    let apply = EvpnRuntimeReloadApply::new(
        empty_evpn_runtime_coordinator(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let request = proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(&format!(
            "{}\n[policy]\nrpol_files = [{:?}]\n",
            minimal_runtime_candidate_toml(),
            edge.display().to_string()
        )),
        validate_only: true,
    };
    // Automation has a mutating ceiling; an operator capped by the listener
    // to that tier must remain confined too. Missing authority also fails closed.
    for tier in [
        None,
        Some(CallerTier(AuthTier::Mutating)),
        Some(CallerTier(PrincipalRole::Automation.max_tier())),
    ] {
        assert!(matches!(
            apply.apply_request(&request, tier).await,
            Err(GrpcEvpnRuntimeApplyError::InvalidArgument(_))
        ));
    }
    apply
        .apply_request(&request, Some(CallerTier(AuthTier::OperatorOnly)))
        .await
        .unwrap();
}

/// A reload whose EVPN model is unchanged still moves the source authority
/// to the reloaded on-disk config: a running config file it now names stays
/// refused to the next `ApplyEvpnRuntime` candidate.
#[tokio::test]
async fn unchanged_evpn_reload_still_refreshes_the_source_authority() {
    const SECRET: &str = "evpn-reload-TOKEN-91c4";
    let policy_dir = tempfile::tempdir().unwrap();
    let edge = policy_dir.path().join("edge.rpol");
    std::fs::write(&edge, "policy edge-in {\n    term rest { accept }\n}\n").unwrap();
    let running = policy_dir.path().join("rustbgpd.toml");
    std::fs::write(&running, format!("# {SECRET}\n")).unwrap();
    let toml = format!(
        "{}\n[policy]\nrpol_files = [{:?}]\n",
        minimal_runtime_candidate_toml(),
        edge.display().to_string()
    );
    let baseline = load_runtime_test_config(&toml, "test baseline");
    let mut reloaded = baseline.clone();
    reloaded.file_path = Some(running.clone());
    let apply = EvpnRuntimeReloadApply::new(
        empty_evpn_runtime_coordinator(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let attempt = apply
        .apply_config_if_changed(&reloaded, |_, _| false, false, || {})
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Unchanged
    ));

    let request = proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(&format!(
            "{}\n[policy]\nrpol_files = [{:?}]\n",
            minimal_runtime_candidate_toml(),
            running.display().to_string()
        )),
        validate_only: true,
    };
    let Err(GrpcEvpnRuntimeApplyError::InvalidArgument(error)) =
        apply.apply_request(&request, None).await
    else {
        panic!("the reloaded running config file must be refused");
    };
    assert!(!error.contains(SECRET), "{error}");
    assert!(error.contains("is not a file under"), "{error}");
}

/// At most `MAX_EVPN_CANDIDATE_LOADS` candidate loads run at once; another
/// is refused as unavailable until one finishes.
#[tokio::test]
async fn evpn_candidate_loads_are_admission_bounded() {
    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "test baseline");
    let apply = EvpnRuntimeReloadApply::new(
        empty_evpn_runtime_coordinator(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    let request = proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(
            minimal_runtime_candidate_toml(),
        ),
        validate_only: true,
    };
    let held = apply
        .candidate_loads
        .clone()
        .try_acquire_many_owned(u32::try_from(MAX_EVPN_CANDIDATE_LOADS).unwrap())
        .unwrap();
    assert!(matches!(
        apply.apply_request(&request, None).await,
        Err(GrpcEvpnRuntimeApplyError::Unavailable(_))
    ));
    drop(held);
    apply.apply_request(&request, None).await.unwrap();
}

/// ADR-0080: dropping the request future mid-converge (a disconnected
/// gRPC client) must not cancel the apply — the detached task finishes
/// the commit and advances the reload baseline on its own.
#[tokio::test]
async fn apply_request_dropped_mid_converge_still_commits_and_advances_baseline() {
    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "test baseline");
    let coordinator = empty_evpn_runtime_coordinator();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let converger = Arc::new(GatedRuntimeConverger {
        entered: entered.clone(),
        release: release.clone(),
    });
    let reload_apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        converger,
        baseline,
    );

    let request = proto::ApplyEvpnRuntimeRequest {
        candidate_toml: crate::test_support::tier_authorized_uds_test_config(
            l2vni_runtime_candidate_toml(),
        ),
        validate_only: false,
    };
    let mut caller = Box::pin(reload_apply.apply_request(&request, None));
    tokio::select! {
        _ = &mut caller => panic!("apply must still be blocked in converge"),
        () = entered.notified() => {}
    }
    // Simulate the client disconnect: tonic drops the request future.
    drop(caller);
    release.add_permits(1);

    let deadline = StdInstant::now() + Duration::from_secs(5);
    loop {
        if coordinator.lock().unwrap().model().generation().as_u64() == 2
            && reload_apply.committed_config_locked().evpn_instances.len() == 1
        {
            break;
        }
        assert!(
            StdInstant::now() < deadline,
            "dropped caller cancelled the apply: generation/baseline never advanced"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// ADR-0080, SIGHUP flavor: losing the outer reload waiter must not
/// cancel an EVPN converge already past planning.
#[tokio::test]
async fn reload_apply_dropped_mid_converge_still_commits_and_advances_baseline() {
    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "test baseline");
    let candidate = load_runtime_test_config(l2vni_runtime_candidate_toml(), "test candidate");
    let coordinator = empty_evpn_runtime_coordinator();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let converger = Arc::new(GatedRuntimeConverger {
        entered: entered.clone(),
        release: release.clone(),
    });
    let reload_apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        converger,
        baseline,
    );

    let mutation_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let apply = reload_apply.clone();
    let phase = mutation_started.clone();
    let mut caller = Box::pin(async move {
        apply
            .apply_config_if_changed(
                &candidate,
                |_, _| true,
                false,
                move || phase.store(true, std::sync::atomic::Ordering::SeqCst),
            )
            .await
    });
    tokio::select! {
        _ = &mut caller => panic!("reload apply must still be blocked in converge"),
        () = entered.notified() => {}
    }
    assert!(
        mutation_started.load(std::sync::atomic::Ordering::SeqCst),
        "blocked converge must observe the mutation phase"
    );
    // Simulate an outer reload waiter going away.
    drop(caller);
    release.add_permits(1);

    let deadline = StdInstant::now() + Duration::from_secs(5);
    loop {
        if coordinator.lock().unwrap().model().generation().as_u64() == 2
            && reload_apply.committed_config_locked().evpn_instances.len() == 1
        {
            break;
        }
        assert!(
            StdInstant::now() < deadline,
            "dropped reload waiter cancelled the apply: generation/baseline never advanced"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// ADR-0085: a binding-only `[[ethernet_segments]]` edit plans as
/// an EVPN runtime no-op (the binding lives outside the domain
/// type the planner diffs) but must still advance the committed
/// config AND republish the resolved bindings to the link-drain
/// coordinator's watch — both directions: bind and unbind.
#[tokio::test]
async fn committed_config_advance_republishes_es_link_bindings() {
    let baseline = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "test baseline");
    let bound_toml = format!(
        "{}interface = \"bond0\"\nrecovery_delay_seconds = 5\n",
        l2vni_one_es_runtime_candidate_toml()
    );
    let bound = load_runtime_test_config(&bound_toml, "test candidate");

    // Coordinator already holds the baseline model, so the
    // binding-only candidate is a planner no-op.
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        baseline.resolve_evpn_instances().unwrap(),
        baseline.resolve_evpn_ip_vrfs().unwrap(),
        baseline.resolve_ethernet_segments().unwrap(),
    )));
    let (bindings_tx, mut bindings_rx) = tokio::sync::watch::channel(Arc::new(
        baseline
            .resolve_es_link_bindings(&crate::config::AutoLacpEsis::default())
            .unwrap(),
    )
        as crate::evpn_es_link_drain::EsLinkBindings);
    let reload_apply = EvpnRuntimeReloadApply::new(
        coordinator,
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    )
    .with_es_link_bindings_publisher(Arc::new(bindings_tx));

    assert!(bindings_rx.borrow_and_update().is_empty());

    // Bind: SIGHUP-shaped apply commits the binding and republishes.
    let attempt = reload_apply
        .apply_config_if_changed(&bound, evpn_runtime_changed_for_test, false, || {
            panic!("planner no-op must remain preflight")
        })
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Applied(EvpnRuntimeReloadApplyResult {
            outcome: EvpnRuntimeReloadOutcome::Committed,
            ..
        })
    ));
    assert!(bindings_rx.has_changed().unwrap(), "binding add published");
    let published = bindings_rx.borrow_and_update().clone();
    let binding = published.values().next().expect("one binding");
    assert_eq!(binding.interface, "bond0");
    assert_eq!(binding.recovery_delay, Duration::from_secs(5));

    // Unbind: removing the keys republishes the empty map.
    let unbound = load_runtime_test_config(l2vni_one_es_runtime_candidate_toml(), "test candidate");
    let attempt = reload_apply
        .apply_config_if_changed(&unbound, evpn_runtime_changed_for_test, false, || {
            panic!("planner no-op must remain preflight")
        })
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Applied(_)
    ));
    assert!(
        bindings_rx.has_changed().unwrap(),
        "binding removal published"
    );
    assert!(bindings_rx.borrow_and_update().is_empty());
}

/// ADR-0140: an `[evpn_core_isolation]`-only edit commits as an EVPN
/// planner no-op and republishes the hold controller's snapshot.
#[tokio::test]
async fn committed_config_advance_republishes_core_isolation() {
    let bound_toml = format!(
        "{}interface = \"bond0\"\n",
        l2vni_one_es_runtime_candidate_toml()
    );
    let baseline = load_runtime_test_config(&bound_toml, "test baseline");
    let enabled = load_runtime_test_config(
        &format!("{bound_toml}\n[evpn_core_isolation]\nenabled = true\nbackstop_seconds = 60\n"),
        "test candidate",
    );
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        baseline.resolve_evpn_instances().unwrap(),
        baseline.resolve_evpn_ip_vrfs().unwrap(),
        baseline.resolve_ethernet_segments().unwrap(),
    )));
    let esis = crate::config::AutoLacpEsis::default();
    let (core_tx, mut core_rx) =
        tokio::sync::watch::channel(Arc::new(baseline.core_isolation_snapshot(&esis)));
    let reload_apply = EvpnRuntimeReloadApply::new(
        coordinator,
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    )
    .with_core_isolation_publisher(Arc::new(core_tx));
    assert!(core_rx.borrow_and_update().settings.is_none());

    let changed =
        |new: &Config, current: &Config| new.evpn_core_isolation != current.evpn_core_isolation;
    let attempt = reload_apply
        .apply_config_if_changed(&enabled, changed, false, || {
            panic!("planner no-op must remain preflight")
        })
        .await;
    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::Applied(EvpnRuntimeReloadApplyResult {
            outcome: EvpnRuntimeReloadOutcome::Committed,
            ..
        })
    ));
    assert!(core_rx.has_changed().unwrap(), "enabling is published");
    let published = core_rx.borrow_and_update().clone();
    let settings = published.settings.as_ref().expect("table published");
    assert!(settings.enabled);
    assert_eq!(settings.backstop_seconds, 60);
    assert!(published.bindings.contains_key("bond0"));
}

fn evpn_runtime_changed_for_test(new_config: &Config, current: &Config) -> bool {
    new_config.evpn_instances != current.evpn_instances
        || new_config.evpn_ip_vrfs != current.evpn_ip_vrfs
        || new_config.ethernet_segments != current.ethernet_segments
}

#[test]
fn validate_single_ip_vrf_redefine_accepts_one_redefined_vrf() {
    let current = runtime_model_from_candidate_toml(ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(ip_vrf_redefined_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let redefined = validate_single_ip_vrf_redefine(&current, &candidate, &plan).unwrap();
    assert_eq!(redefined, "tenant-blue");
}

#[test]
fn validate_single_ip_vrf_delete_rejects_linked_l2vni() {
    let current = runtime_model_from_candidate_toml(l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = rustbgpd_evpn::EvpnRuntimeCandidate::new(
        current.instances().clone(),
        rustbgpd_evpn::IpVrfTable::new(),
        Vec::new(),
    );
    let plan = current.plan_candidate(&candidate);

    let error = validate_single_ip_vrf_delete(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("referenced by an L2VNI"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_single_ip_vrf_redefine_rejects_mixed_l2vni_change() {
    let current = runtime_model_from_candidate_toml(ip_vrf_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(ip_vrf_redefined_plus_l2vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let error = validate_single_ip_vrf_redefine(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("L2VNI changes are absent"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_single_ip_vrf_redefine_rejects_multiple_redefined_vrfs() {
    let current = runtime_model_from_candidate_toml(two_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_ip_vrf_both_redefined_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let error = validate_single_ip_vrf_redefine(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("exactly one redefined IP-VRF"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_single_ip_vrf_redefine_rejects_l3vni_device_or_table_change() {
    let current = runtime_model_from_candidate_toml(ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(ip_vrf_redefined_l3vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let error = validate_single_ip_vrf_redefine(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("L3VNI"),
        "unexpected error message: {message}"
    );
}

#[test]
fn ip_vrf_relink_is_not_a_noop_and_classifies() {
    // A pure relink edits no IP-VRF / L2VNI / ES row, so without the
    // reference-delta signal the plan would read as a no-op and never
    // converge. Pin that the signal is set, the plan is non-noop, and the
    // relink classifier routes it.
    let current = runtime_model_from_candidate_toml(relink_blue_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(relink_green_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(
        !plan.evpn_instances.has_changes(),
        "L2VNI rows are identical"
    );
    assert!(!plan.ip_vrfs.has_changes(), "IP-VRF rows are identical");
    assert!(!plan.ethernet_segments.has_changes());
    assert!(plan.ip_vrf_references_changed, "the link reference moved");
    assert!(!plan.is_noop(), "a relink must not read as a no-op");
    assert!(is_ip_vrf_relink_plan(&plan));
    assert!(!is_tenant_teardown_plan(&plan, &current));
}

#[test]
fn validate_ip_vrf_relink_accepts_pure_relink() {
    let current = runtime_model_from_candidate_toml(relink_blue_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(relink_green_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    validate_ip_vrf_relink(&current, &candidate, &plan).unwrap();
}

#[test]
fn validate_ip_vrf_relink_rejects_row_changes() {
    // Dropping the L2VNI shifts references too, but it is a row delete — not
    // a pure relink — so the relink validator must fail closed.
    let current = runtime_model_from_candidate_toml(relink_blue_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(plan.evpn_instances.has_changes() || plan.ip_vrfs.has_changes());
    let error = validate_ip_vrf_relink(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("no L2VNI / IP-VRF / Ethernet Segment row changes"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_no_unexpected_relink_rejects_relink_outside_add_delete() {
    // A relinked VNI that is neither added nor deleted (the dispatcher only
    // reaches this guard for non-pure-relink, non-teardown plans) is a relink
    // mixed into another change — e.g. ES change + relink, which would
    // otherwise commit but never republish ip_vrfs and diverge the dataplane.
    let current = runtime_model_from_candidate_toml(relink_blue_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(relink_green_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    assert!(plan.ip_vrf_references_changed);
    assert!(plan.evpn_instances.added.is_empty() && plan.evpn_instances.deleted.is_empty());

    let error = validate_no_unexpected_relink(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("relink") && message.contains("separate request"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_no_unexpected_relink_allows_linked_l2vni_add() {
    // Adding an L2VNI that links an IP-VRF is the reference delta intrinsic to
    // that add (the VNI is in evpn_instances.added), so the guard must allow
    // it — otherwise building up a linked tenant would fail closed.
    let current = runtime_model_from_candidate_toml(ip_vrfs_blue_green_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(relink_blue_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    assert_eq!(plan.evpn_instances.added, vec![100]);
    assert!(plan.ip_vrf_references_changed);

    validate_no_unexpected_relink(&current, &candidate, &plan).unwrap();
}

#[test]
fn validate_no_unexpected_relink_noop_when_references_unchanged() {
    let current = runtime_model_from_candidate_toml(relink_blue_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(relink_blue_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    assert!(!plan.ip_vrf_references_changed);
    validate_no_unexpected_relink(&current, &candidate, &plan).unwrap();
}

#[tokio::test]
async fn apply_evpn_runtime_unsupported_non_noop_does_not_degrade_runtime() {
    let coordinator = empty_evpn_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::unsupported("unsupported test shape");

    let error = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: l2vni_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap_err();

    assert!(matches!(
        error,
        GrpcEvpnRuntimeApplyError::FailedPrecondition(_)
    ));
    // A non-noop apply with no convergence backend is a capability gap,
    // not an operational failure: the committed generation stays healthy
    // (Active/Idle) so `GetEvpnRuntime` never reports a misleading
    // degraded state from a fail-closed probe.
    let snapshot = coordinator.lock().unwrap().snapshot();
    assert_eq!(snapshot.generation.as_u64(), 1);
    assert_eq!(
        snapshot.lifecycle,
        rustbgpd_evpn::EvpnRuntimeLifecycle::Active
    );
    assert_eq!(
        snapshot.mutation_state,
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle
    );
}

#[tokio::test]
async fn apply_evpn_runtime_ethernet_segment_add_commits_after_convergence() {
    // Start with one committed ES over VNI 100 (so the segment actor
    // spawns), then add a second ES over VNI 200 — the single
    // supported ES mutation shape (one local ES per VNI).
    let current = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects);

    let instances = Arc::new(current.instances().clone());
    let segment_handle = evpn_segment::spawn(
        &instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_two_es_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    {
        let guard = coordinator.lock().unwrap();
        assert_eq!(guard.model().generation().as_u64(), 2);
        assert_eq!(guard.model().ethernet_segments().len(), 2);
    }
    segment_handle.shutdown().await;
}

#[tokio::test]
async fn apply_evpn_runtime_ethernet_segment_delete_commits_after_convergence() {
    // Committed model has two ES; the candidate drops one → delete,
    // the segment actor owns the Type 1/4 drain for the removed ES.
    let current = runtime_candidate_from_toml(two_l2vni_two_es_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects);

    let instances = Arc::new(current.instances().clone());
    let segment_handle = evpn_segment::spawn(
        &instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_one_es_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    {
        let guard = coordinator.lock().unwrap();
        assert_eq!(guard.model().generation().as_u64(), 2);
        assert_eq!(guard.model().ethernet_segments().len(), 1);
    }
    segment_handle.shutdown().await;
}

#[tokio::test]
async fn apply_evpn_runtime_ethernet_segment_redefine_commits_after_convergence() {
    // Committed model has one ES over VNI 100; the candidate redefines
    // that same ESI so it also covers VNI 200.
    let current = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects);

    let instances = Arc::new(current.instances().clone());
    let segment_handle = evpn_segment::spawn(
        &instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_redefined_es_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    {
        let guard = coordinator.lock().unwrap();
        assert_eq!(guard.model().generation().as_u64(), 2);
        assert_eq!(guard.model().ethernet_segments().len(), 1);
        assert_eq!(guard.model().ethernet_segments()[0].member_vnis.len(), 2);
    }
    segment_handle.shutdown().await;
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_redefine_commits_after_convergence() {
    let coordinator = two_l2vni_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_one_redefined_l2vni_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().redefined, vec!["100"]);

    let expected_rd =
        runtime_candidate_from_toml(two_l2vni_one_redefined_l2vni_runtime_candidate_toml())
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .rd;
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 2);
    assert_eq!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .rd,
        expected_rd,
        "committed model should carry the redefined RD for VNI 100"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_redefine_es_member_commits_after_convergence() {
    let coordinator = two_l2vni_one_es_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_one_es_redefined_member_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().redefined, vec!["100"]);

    let expected_rd =
        runtime_candidate_from_toml(two_l2vni_one_es_redefined_member_runtime_candidate_toml())
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .rd;
    let guard = coordinator.lock().unwrap();
    assert_eq!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .rd,
        expected_rd,
        "committed model should carry the redefined RD for ES-member VNI 100"
    );
    assert_eq!(guard.model().ethernet_segments().len(), 1);
    assert!(
        guard.model().ethernet_segments()[0]
            .member_vnis
            .contains(&rustbgpd_evpn::EvpnInstanceId::new(100).unwrap()),
        "ES membership should remain unchanged"
    );
}

#[test]
fn validate_single_l2vni_redefine_accepts_one_redefined_instance() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(two_l2vni_one_redefined_l2vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let redefined = validate_single_l2vni_redefine(&current, &candidate, &plan).unwrap();
    assert_eq!(redefined, rustbgpd_evpn::EvpnInstanceId::new(100).unwrap());
}

#[test]
fn validate_single_l2vni_redefine_accepts_es_member() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(two_l2vni_one_es_redefined_member_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let redefined = validate_single_l2vni_redefine(&current, &candidate, &plan).unwrap();
    assert_eq!(redefined, rustbgpd_evpn::EvpnInstanceId::new(100).unwrap());
}

#[test]
fn validate_single_l2vni_redefine_rejects_mixed_ip_vrf_change() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(two_l2vni_one_redefined_plus_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let error = validate_single_l2vni_redefine(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("IP-VRF changes are absent"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_single_l2vni_redefine_rejects_multiple_redefined() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_both_redefined_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let error = validate_single_l2vni_redefine(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("exactly one redefined L2VNI"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_single_ethernet_segment_add_accepts_committed_runtime_added_member_vni() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_two_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let added_esi = validate_single_ethernet_segment_add(&current, &candidate, &plan).unwrap();
    assert_eq!(
        added_esi,
        rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    );
}

#[test]
fn validate_single_ethernet_segment_add_rejects_unknown_member_vni() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let member_vnis =
        std::collections::BTreeSet::from([rustbgpd_evpn::EvpnInstanceId::new(300).unwrap()]);

    let error =
        validate_ethernet_segment_member_vnis_present(esi, &member_vnis, current.instances())
            .unwrap_err();
    let message = error.message();
    assert!(
        message.contains("unknown member VNI 300"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_single_ethernet_segment_redefine_accepts_one_redefined_segment() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let redefined_esi =
        validate_single_ethernet_segment_redefine(&current, &candidate, &plan).unwrap();
    assert_eq!(
        redefined_esi,
        rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    );
}

#[test]
fn validate_single_ethernet_segment_redefine_accepts_committed_runtime_added_member_vni() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let redefined_esi =
        validate_single_ethernet_segment_redefine(&current, &candidate, &plan).unwrap();
    assert_eq!(
        redefined_esi,
        rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    );
}

#[test]
fn validate_single_ethernet_segment_delete_accepts_one_removed_segment() {
    let current = runtime_model_from_candidate_toml(two_l2vni_two_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let deleted_esi = validate_single_ethernet_segment_delete(&current, &candidate, &plan).unwrap();
    assert_eq!(
        deleted_esi,
        rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    );
}

#[tokio::test]
async fn apply_evpn_runtime_compensated_failure_preserves_runtime_authority() {
    use rustbgpd_transport::LocalForwardingState;

    let baseline = load_runtime_test_config(minimal_runtime_candidate_toml(), "baseline");
    let state = Arc::new(crate::forwarding_state::ForwardingState::new(&baseline));
    let coordinator = empty_evpn_runtime_coordinator();
    let converger = TestRuntimeConverger::failed("RIB unavailable");

    let error = apply_evpn_runtime_candidate_locked(
        runtime_candidate_from_toml(l2vni_runtime_candidate_toml()),
        false,
        coordinator.as_ref(),
        &converger,
        &BTreeSet::new(),
        &BgpMetrics::new(),
        || {},
        Some(&state),
    )
    .await
    .unwrap_err();

    assert!(matches!(
        error,
        GrpcEvpnRuntimeApplyError::FailedPrecondition(_)
    ));
    assert_eq!(
        state.kernel_families(),
        Vec::<(rustbgpd_wire::Afi, rustbgpd_wire::Safi)>::new()
    );
    let snapshot = coordinator.lock().unwrap().snapshot();
    assert_eq!(snapshot.generation.as_u64(), 1);
    assert_eq!(
        snapshot.lifecycle,
        rustbgpd_evpn::EvpnRuntimeLifecycle::Active
    );
    assert_eq!(
        snapshot.mutation_state,
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle
    );
}

#[tokio::test]
async fn runtime_actor_converger_l2vni_add_publishes_imet_and_actor_models() {
    let current = runtime_model_from_candidate_toml(l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    assert!(evpn_instances_rx.borrow().get(added_vni).is_some());
    assert!(
        ip_vrfs_rx
            .borrow()
            .referenced_l2vnis("tenant-blue")
            .is_some_and(|vnis| vnis.contains(&added_vni)),
        "dataplane IP-VRF model should learn that the runtime-added L2VNI is linked to tenant-blue"
    );
    assert!(
        injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { .. })),
        "L2VNI add should originate an IMET route before generation commit"
    );
    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the additive L2VNI then Ethernet Segment scenario keeps its actor fixtures and ordering together"
)]
async fn runtime_actor_converger_l2vni_add_updates_segment_instance_view() {
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let l2_candidate = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let l2_plan = current.plan_candidate(&l2_candidate);
    let current_after_l2 =
        runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let es_candidate = runtime_candidate_from_toml(two_l2vni_two_es_runtime_candidate_toml());
    let es_plan = current_after_l2.plan_candidate(&es_candidate);
    let current_instances = Arc::new(current.instances().clone());

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(128);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws);

    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    complete_segment_df_wait(
        &segment_handle.runtime_control(),
        current.ethernet_segments()[0].esi,
    )
    .await;

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &l2_candidate, &l2_plan)
        .await
        .unwrap();
    converger
        .converge(&current_after_l2, &es_candidate, &es_plan)
        .await
        .unwrap();
    complete_segment_df_wait(
        &segment_handle.runtime_control(),
        es_candidate.ethernet_segments().last().unwrap().esi,
    )
    .await;

    // The Ethernet Tag is pinned to 0 (RFC 7432 §6.1); the
    // runtime-added VNI's EAD-per-EVI is identified by its RD.
    let added_rd = current_after_l2
        .instances()
        .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
        .expect("VNI 200 present after the L2 add")
        .rd;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let observed = injects.lock().await.clone();
        if observed.iter().any(|key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::EadPerEvi {
                    rd,
                    ..
                } if *rd == added_rd
            )
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for EAD-per-EVI over runtime-added VNI; observed {observed:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    segment_handle.shutdown().await;
    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_additive_build_up_rejects_missing_originator() {
    let current = runtime_model_from_candidate_toml(
        es_member_l2vni_linked_ip_vrf_svi_runtime_candidate_toml(),
    );
    let candidate = runtime_candidate_from_toml(two_tenant_additive_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances);
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let error = converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap_err();
    let message = error.message();
    assert!(
        message.contains("Type 2 originator"),
        "unexpected error message: {message}"
    );
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_additive_build_up_rejects_missing_segment_actor() {
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_two_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    assert!(is_additive_build_up_plan(&plan));

    let current_instances = Arc::new(current.instances().clone());
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let error = converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap_err();
    let message = error.message();
    assert!(
        message.contains("segment actor"),
        "unexpected error message: {message}"
    );
    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[test]
fn additive_build_failure_escalates_when_rollback_fails() {
    let restored = additive_build_failure(true, "EVPN segment publish failed");
    assert_eq!(restored.message(), "EVPN segment publish failed");

    assert!(matches!(
        restored,
        DaemonEvpnRuntimeConvergeError::Failed(_)
    ));

    let stranded = additive_build_failure(false, "EVPN segment publish failed");
    assert!(matches!(
        stranded,
        DaemonEvpnRuntimeConvergeError::KnownDivergence(_)
    ));
    assert!(stranded.message().contains("EVPN segment publish failed"));
    assert!(
        stranded
            .message()
            .contains("additive build-up was not restored to the committed model"),
        "unexpected message: {}",
        stranded.message()
    );
    assert!(stranded.message().contains("repair/restart"));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "rollback proof wires dataplane, IMET, Type 5, and segment actors"
)]
async fn runtime_actor_converger_additive_build_up_rollback_restores_imet_and_models() {
    let current = runtime_model_from_candidate_toml(
        es_member_l2vni_linked_ip_vrf_svi_runtime_candidate_toml(),
    );
    let candidate = runtime_candidate_from_toml(two_tenant_additive_runtime_candidate_toml());
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let candidate_instances = Arc::new(candidate.instances().clone());
    let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
    let candidate_segments = Arc::new(candidate.ethernet_segments().to_vec());
    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let added_instance = candidate.instances().get(added_vni).unwrap().clone();
    let added_rd = added_instance.rd;
    let added_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let type5_id = rustbgpd_evpn::IpVrfId::new(6000).unwrap();
    let expected_overlay_rd = candidate.ip_vrfs().get("tenant-green").unwrap().rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(128);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs.clone());
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(8);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };

    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");

    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    let (obs_tx, obs_rx) = watch::channel(Arc::new(std::collections::HashMap::<
        rustbgpd_evpn::IpVrfId,
        Vec<rustbgpd_evpn::ip_vrf::LocalIpRouteObservation>,
    >::new()));
    let (status_tx, status_rx) = watch::channel(Vec::<rustbgpd_evpn::IpVrfDataplaneStatus>::new());
    // Readiness and observations below come from the candidate tenant.
    let reported = watch::channel(candidate_ip_vrfs.clone()).1;
    let l3_handle = evpn_l3_originator::spawn_with_reports(
        evpn_l3_originator::SpawnConfig {
            ip_vrfs: current_ip_vrfs,
            rib_tx: rib_tx.clone(),
            route_observations_rx: obs_rx,
            ip_vrf_status_rx: status_rx,
            metrics: BgpMetrics::new(),
            originated_counts: evpn_l3_originator::OriginatedIpVrfRouteCounts::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        },
        reported,
    )
    .expect("Type 5 originator should spawn for a non-empty current IP-VRF table");
    status_tx.send_replace(vec![runtime_ip_vrf_ready_status(
        candidate.ip_vrfs().get("tenant-green").unwrap(),
    )]);
    let mut observations = std::collections::HashMap::new();
    observations.insert(type5_id, vec![runtime_local_ip_observation(type5_id)]);
    obs_tx.send_replace(Arc::new(observations));

    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let _ = imet_controller
        .originate_instance(added_instance.clone(), &rib_tx)
        .await;
    let imet_controller = Arc::new(tokio::sync::Mutex::new(imet_controller));
    let dataplane = dataplane_handle.runtime_control();
    let segment = segment_handle.runtime_control();
    let originator = originator_handle.runtime_control();
    let l3 = l3_handle.runtime_control();
    assert!(dataplane.replace_ip_vrfs(candidate_ip_vrfs.clone()));
    assert!(dataplane.replace_evpn_instances(candidate_instances.clone()));
    assert!(originator.replace_runtime_model(
        candidate_instances.clone(),
        evpn_vni_to_esi_map(candidate.ethernet_segments()),
        Arc::new(std::collections::BTreeSet::new()),
    ));
    assert!(segment.replace_instances(candidate_instances));
    assert!(segment.replace_segments(candidate_segments));
    assert!(l3.replace_ip_vrfs(candidate_ip_vrfs));

    wait_for_recorded_evpn_key_matching(
        &injects,
        "mid-build state should have originated added IMET",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == added_rd),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
        &injects,
        "mid-build state should have originated added ES",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == added_esi),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
            &injects,
            "mid-build state should have originated tenant-green Type 5",
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::IpPrefix { rd, .. } if *rd == expected_overlay_rd),
        )
        .await;

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller,
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: Some(l3_handle.runtime_control()),
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let restored = converger
        .rollback_additive_build_up(&current, &[added_instance])
        .await;
    assert!(restored, "rollback should restore all touched state");
    assert!(evpn_instances_rx.borrow().get(added_vni).is_none());
    assert!(
        !ip_vrfs_rx.borrow().is_referenced("tenant-green"),
        "rollback should restore the committed IP-VRF reference map"
    );
    wait_for_recorded_evpn_key_matching(
        &withdraws,
        "rollback should withdraw added IMET",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == added_rd),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
        &withdraws,
        "rollback should withdraw added ES state",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == added_esi),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
            &withdraws,
            "rollback should withdraw tenant-green Type 5 state",
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::IpPrefix { rd, .. } if *rd == expected_overlay_rd),
        )
        .await;

    l3_handle.shutdown().await;
    segment_handle.shutdown().await;
    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "wires every EVPN runtime actor to prove cross-domain additive convergence"
)]
async fn runtime_actor_converger_additive_build_up_publishes_all_actor_models() {
    let current = runtime_model_from_candidate_toml(
        es_member_l2vni_linked_ip_vrf_svi_runtime_candidate_toml(),
    );
    let candidate = runtime_candidate_from_toml(two_tenant_additive_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    assert!(is_additive_build_up_plan(&plan));

    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let added_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let added_rd = candidate.instances().get(added_vni).unwrap().rd;
    let expected_overlay_rd = candidate.ip_vrfs().get("tenant-green").unwrap().rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(128);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws);

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs.clone());
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(8);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };

    let (local_tx, local_rx) = mpsc::channel(16);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");

    let (svi_report_tx, svi_report_rx) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(8);
    let svi_handle = evpn_svi::spawn(
        &current_instances,
        rib_tx.clone(),
        svi_report_rx,
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("SVI actor should spawn when a committed instance advertises its SVI MAC");

    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    complete_segment_df_wait(
        &segment_handle.runtime_control(),
        current.ethernet_segments()[0].esi,
    )
    .await;

    let (obs_tx, obs_rx) = watch::channel(Arc::new(std::collections::HashMap::<
        rustbgpd_evpn::IpVrfId,
        Vec<rustbgpd_evpn::ip_vrf::LocalIpRouteObservation>,
    >::new()));
    let (status_tx, status_rx) = watch::channel(Vec::<rustbgpd_evpn::IpVrfDataplaneStatus>::new());
    // Readiness and observations below come from the candidate tenant.
    let reported = watch::channel(Arc::new(candidate.ip_vrfs().clone())).1;
    let l3_handle = evpn_l3_originator::spawn_with_reports(
        evpn_l3_originator::SpawnConfig {
            ip_vrfs: current_ip_vrfs,
            rib_tx: rib_tx.clone(),
            route_observations_rx: obs_rx,
            ip_vrf_status_rx: status_rx,
            metrics: BgpMetrics::new(),
            originated_counts: evpn_l3_originator::OriginatedIpVrfRouteCounts::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        },
        reported,
    )
    .expect("Type 5 originator should spawn for a non-empty current IP-VRF table");
    let type5_id = rustbgpd_evpn::IpVrfId::new(6000).unwrap();
    status_tx.send_replace(vec![runtime_ip_vrf_ready_status(
        candidate.ip_vrfs().get("tenant-green").unwrap(),
    )]);
    let mut observations = std::collections::HashMap::new();
    observations.insert(type5_id, vec![runtime_local_ip_observation(type5_id)]);
    obs_tx.send_replace(Arc::new(observations));

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: Some(svi_handle.runtime_control()),
        l3_originator: Some(l3_handle.runtime_control()),
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();
    complete_segment_df_wait(&segment_handle.runtime_control(), added_esi).await;

    assert!(evpn_instances_rx.borrow().get(added_vni).is_some());
    assert!(
        ip_vrfs_rx
            .borrow()
            .referenced_l2vnis("tenant-green")
            .is_some_and(|vnis| vnis.contains(&added_vni)),
        "dataplane IP-VRF model should learn the new tenant-green link"
    );

    wait_for_recorded_evpn_key_matching(
        &injects,
        "additive build-up should originate IMET for the added L2VNI",
        |key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::Imet {
                    rd,
                    ..
                } if *rd == added_rd
            )
        },
    )
    .await;
    wait_for_recorded_evpn_key_matching(
            &injects,
            "additive build-up should publish tenant-green Type 5 state",
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::IpPrefix { rd, .. } if *rd == expected_overlay_rd),
        )
        .await;
    wait_for_recorded_evpn_key_matching(
        &injects,
        "additive build-up should publish the added Ethernet Segment",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == added_esi),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
        &injects,
        "additive build-up should publish EAD-per-EVI for the added member VNI",
        // Ethernet Tag is pinned to 0 (RFC 7432 §6.1); the added
        // member VNI's EAD-per-EVI is identified by its RD.
        |key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::EadPerEvi {
                    esi,
                    rd,
                    ..
                } if *esi == added_esi && *rd == added_rd
            )
        },
    )
    .await;

    let local_mac = rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xab]);
    let local_mac_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        local_tx
            .send(rustbgpd_evpn::LocalMacObservation::Learned {
                vni: added_vni,
                mac: local_mac,
                ifindex: 20,
            })
            .await
            .unwrap();
        if injects.lock().await.iter().any(|key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::MacIp {
                    rd,
                    mac,
                    ..
                } if *rd == added_rd && *mac == local_mac
            )
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < local_mac_deadline,
            "Type 2 originator did not accept the added L2VNI"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let svi_mac = rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xcd]);
    let svi_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let _ = svi_report_tx.send(svi_dataplane_report(
            200,
            svi_mac,
            evpn_instances_rx.borrow().clone(),
        ));
        if injects.lock().await.iter().any(|key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::MacIp {
                    rd,
                    mac,
                    ..
                } if *rd == added_rd && *mac == svi_mac
            )
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < svi_deadline,
            "SVI actor did not accept the added L2VNI"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    l3_handle.shutdown().await;
    svi_handle.shutdown().await;
    segment_handle.shutdown().await;
    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "full dataplane-handle + segment-actor wiring per the sibling converger proofs"
)]
async fn runtime_actor_converger_additive_existing_es_member_expansion_publishes_models() {
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    assert!(is_additive_build_up_plan(&plan));
    let current_instances = Arc::new(current.instances().clone());
    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let added_rd = candidate.instances().get(added_vni).unwrap().rd;
    let expanded_esi =
        rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(128);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws);

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (local_tx, local_rx) = mpsc::channel(8);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    complete_segment_df_wait(&segment_handle.runtime_control(), expanded_esi).await;

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();
    complete_segment_df_wait(&segment_handle.runtime_control(), expanded_esi).await;

    assert!(evpn_instances_rx.borrow().get(added_vni).is_some());
    wait_for_recorded_evpn_key_matching(
        &injects,
        "additive ES member expansion should originate IMET for the added L2VNI",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == added_rd),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
        &injects,
        "additive ES member expansion should publish EAD-per-EVI for the added member",
        |key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::EadPerEvi {
                    esi,
                    rd,
                    ..
                } if *esi == expanded_esi && *rd == added_rd
            )
        },
    )
    .await;

    let local_mac = rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xee]);
    local_tx
        .send(rustbgpd_evpn::LocalMacObservation::Learned {
            vni: added_vni,
            mac: local_mac,
            ifindex: 20,
        })
        .await
        .unwrap();
    wait_for_recorded_evpn_key_matching(
        &injects,
        "Type 2 originator should accept local MACs on the newly ES-membered L2VNI",
        |key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::MacIp {
                    rd,
                    mac,
                    ..
                } if *rd == added_rd && *mac == local_mac
            )
        },
    )
    .await;

    segment_handle.shutdown().await;
    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "actor convergence regression sets up dataplane, IMET, and Type 2 controls end to end"
)]
async fn runtime_actor_converger_l2vni_delete_drains_imet_and_actor_models() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (local_tx, local_rx) = mpsc::channel(8);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 2);

    // Prove the originator has live local state on the deleted VNI,
    // so the delete convergence has a Type 2 drain to perform.
    local_tx
        .send(rustbgpd_evpn::LocalMacObservation::Learned {
            vni: deleted_vni,
            mac: rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xcc]),
            ifindex: 20,
        })
        .await
        .unwrap();
    let mac_inject_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < mac_inject_deadline,
            "originator did not originate the VNI 200 local MAC"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert!(evpn_instances_rx.borrow().get(deleted_vni).is_none());
    assert!(
        withdraws
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { .. })),
        "L2VNI delete should withdraw the removed VNI's IMET route before generation commit"
    );

    let mac_withdraw_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if withdraws
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < mac_withdraw_deadline,
            "L2VNI delete did not drain the removed VNI's local MAC"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_l2vni_swap_updates_models_and_imet() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_swap_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(300).unwrap();
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let added_rd = candidate.instances().get(added_vni).unwrap().rd;
    let deleted_rd = current.instances().get(deleted_vni).unwrap().rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 2);

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert!(evpn_instances_rx.borrow().get(added_vni).is_some());
    assert!(evpn_instances_rx.borrow().get(deleted_vni).is_none());

    let drained = withdraws.lock().await.clone();
    let injected = injects.lock().await.clone();
    assert!(
        drained.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == deleted_rd
        )),
        "swap should withdraw the deleted L2VNI's IMET route; drained {drained:?}"
    );
    assert!(
        injected.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == added_rd
        )),
        "swap should originate the added L2VNI's IMET route; injected {injected:?}"
    );

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the swap scenario keeps its actor fixtures and ordering together"
)]
async fn runtime_actor_converger_l2vni_swap_publishes_ip_vrf_metadata() {
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_swap_linked_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(300).unwrap();
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let added_rd = candidate.instances().get(added_vni).unwrap().rd;
    let deleted_rd = current.instances().get(deleted_vni).unwrap().rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 2);

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert!(evpn_instances_rx.borrow().get(added_vni).is_some());
    assert!(evpn_instances_rx.borrow().get(deleted_vni).is_none());
    assert!(
        ip_vrfs_rx
            .borrow()
            .referenced_l2vnis("tenant-blue")
            .is_some_and(|vnis| {
                vnis == &std::collections::BTreeSet::from([
                    rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
                    added_vni,
                ])
            }),
        "dataplane IP-VRF model should reference the added L2VNI and drop the deleted L2VNI"
    );

    let drained = withdraws.lock().await.clone();
    let injected = injects.lock().await.clone();
    assert!(
        drained.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == deleted_rd
        )),
        "linked swap should withdraw the deleted L2VNI's IMET route; drained {drained:?}"
    );
    assert!(
        injected.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == added_rd
        )),
        "linked swap should originate the added L2VNI's IMET route; injected {injected:?}"
    );

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "wires real dataplane/originator/IMET controls for the mixed L2VNI composer"
)]
async fn runtime_actor_converger_l2vni_mixed_redefine_swap_updates_models_and_imet() {
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(l2vni_mixed_redefine_linked_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let redefined_vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(300).unwrap();
    let old_redefined_rd = current.instances().get(redefined_vni).unwrap().rd;
    let deleted_rd = current.instances().get(deleted_vni).unwrap().rd;
    let new_redefined_rd = candidate.instances().get(redefined_vni).unwrap().rd;
    let added_rd = candidate.instances().get(added_vni).unwrap().rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 2);

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert_eq!(
        evpn_instances_rx
            .borrow()
            .get(redefined_vni)
            .expect("redefined VNI should remain present")
            .rd,
        new_redefined_rd
    );
    assert!(evpn_instances_rx.borrow().get(added_vni).is_some());
    assert!(evpn_instances_rx.borrow().get(deleted_vni).is_none());
    assert!(
        ip_vrfs_rx
            .borrow()
            .referenced_l2vnis("tenant-blue")
            .is_some_and(|vnis| {
                vnis == &std::collections::BTreeSet::from([redefined_vni, added_vni])
            }),
        "mixed composer should keep the redefined VNI linked and replace the deleted link with the added link"
    );

    let drained = withdraws.lock().await.clone();
    let injected = injects.lock().await.clone();
    assert!(
        drained.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == old_redefined_rd
        )),
        "mixed composer should withdraw the old-RD redefined IMET route; drained {drained:?}"
    );
    assert!(
        drained.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == deleted_rd
        )),
        "mixed composer should withdraw the deleted L2VNI's IMET route; drained {drained:?}"
    );
    assert!(
        injected.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == new_redefined_rd
        )),
        "mixed composer should originate the new-RD redefined IMET route; injected {injected:?}"
    );
    assert!(
        injected.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == added_rd
        )),
        "mixed composer should originate the added L2VNI's IMET route; injected {injected:?}"
    );

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_l2vni_batch_redefine_updates_models_and_imet() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_both_redefined_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let vni100 = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let vni200 = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let old_rd100 = current.instances().get(vni100).unwrap().rd;
    let old_rd200 = current.instances().get(vni200).unwrap().rd;
    let new_rd100 = candidate.instances().get(vni100).unwrap().rd;
    let new_rd200 = candidate.instances().get(vni200).unwrap().rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 2);

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    let published = evpn_instances_rx.borrow();
    assert_eq!(published.get(vni100).expect("VNI 100").rd, new_rd100);
    assert_eq!(published.get(vni200).expect("VNI 200").rd, new_rd200);
    drop(published);

    let drained = withdraws.lock().await.clone();
    let injected = injects.lock().await.clone();
    for rd in [old_rd100, old_rd200] {
        assert!(
            drained.iter().any(|key| matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::Imet { rd: seen, .. } if *seen == rd
            )),
            "batch redefine should withdraw old-RD IMET {rd}; drained {drained:?}"
        );
    }
    for rd in [new_rd100, new_rd200] {
        assert!(
            injected.iter().any(|key| matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::Imet { rd: seen, .. } if *seen == rd
            )),
            "batch redefine should originate new-RD IMET {rd}; injected {injected:?}"
        );
    }

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_l2vni_mixed_redefine_withdraw_failure_rolls_back_without_deadlock()
{
    // Regression: the redefine withdraw-failure path used to call
    // rollback_l2vni_mixed while still holding the imet_controller guard.
    // rollback re-locks the (non-reentrant) Mutex, so the converge task
    // deadlocked. Drive a mixed compose (add 300 + redefine 100 + delete
    // 200) where the redefined VNI's old-RD IMET withdraw is rejected while
    // an added VNI is already originated, and assert converge RETURNS an
    // error within a bound rather than hanging.
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(l2vni_mixed_redefine_linked_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let redefined_vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let old_redefined_rd = current.instances().get(redefined_vni).unwrap().rd;

    // RIB responder: accept injects and all withdraws EXCEPT the redefined
    // VNI's committed old-RD IMET, whose withdraw is rejected to force the
    // redefine rollback leg (with an already-originated added VNI present).
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::InjectEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    let reject = matches!(
                        key,
                        rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if rd == old_redefined_rd
                    );
                    let _ = reply.send(if reject {
                        Err(RibCommandError::internal("withdraw rejected"))
                    } else {
                        Ok(())
                    });
                }
                _ => {}
            }
        }
    });

    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let _ = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        converger.converge(&current, &candidate, &plan),
    )
    .await
    .expect("converge must return rather than deadlock on the redefine rollback leg");
    assert!(
        result.is_err(),
        "a rejected redefine IMET withdraw must surface as a converge error"
    );

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "wires the dataplane/originator/IMET actors to prove swap rollback restoration"
)]
async fn runtime_actor_converger_l2vni_swap_rollback_restores_imet_and_models() {
    // Drive the mixed L2VNI forward legs up to the rollback point (added
    // IMET originated, redefined IMET re-keyed, candidate models
    // published, deleted IMET withdrawn), then call rollback directly and
    // prove it restores the committed model and unwinds all speculative
    // IMET state.
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(l2vni_mixed_redefine_linked_ip_vrf_runtime_candidate_toml());
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let candidate_instances = Arc::new(candidate.instances().clone());
    let candidate_ip_vrfs = Arc::new(candidate.ip_vrfs().clone());
    let redefined_vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let added_vni = rustbgpd_evpn::EvpnInstanceId::new(300).unwrap();
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    let old_redefined_instance = current.instances().get(redefined_vni).unwrap().clone();
    let new_redefined_instance = candidate.instances().get(redefined_vni).unwrap().clone();
    let added_instance = candidate.instances().get(added_vni).unwrap().clone();
    let deleted_instance = current.instances().get(deleted_vni).unwrap().clone();
    let old_redefined_rd = old_redefined_instance.rd;
    let new_redefined_rd = new_redefined_instance.rd;
    let added_rd = added_instance.rd;
    let deleted_rd = deleted_instance.rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");

    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 2);
    // Forward leg 1: originate the added L2VNI's IMET.
    let _ = imet_controller
        .originate_instance(added_instance.clone(), &rib_tx)
        .await;
    // Forward leg 1b: re-key the redefined L2VNI's IMET.
    let _ = imet_controller
        .withdraw_instance(redefined_vni, &rib_tx)
        .await;
    let _ = imet_controller
        .originate_instance(new_redefined_instance, &rib_tx)
        .await;
    let imet_controller = Arc::new(tokio::sync::Mutex::new(imet_controller));

    // Forward leg 2: publish the candidate models to dataplane + originator.
    let dataplane = dataplane_handle.runtime_control();
    let originator = originator_handle.runtime_control();
    assert!(dataplane.replace_ip_vrfs(candidate_ip_vrfs));
    assert!(dataplane.replace_evpn_instances(candidate_instances.clone()));
    assert!(originator.replace_runtime_model(
        candidate_instances.clone(),
        evpn_vni_to_esi_map(candidate.ethernet_segments()),
        Arc::new(std::collections::BTreeSet::new()),
    ));
    // Forward leg 3: withdraw the deleted L2VNI's IMET.
    let _ = imet_controller
        .lock()
        .await
        .withdraw_instance(deleted_vni, &rib_tx)
        .await;

    // The forward legs above are all awaited (the recorder pushes before
    // replying), so the mid-swap RIB effects are fully recorded. Clear so
    // the rollback's effects are unambiguous.
    injects.lock().await.clear();
    withdraws.lock().await.clear();

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller,
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let restored = converger
        .rollback_l2vni_mixed(
            &current,
            &[added_instance],
            &[deleted_instance],
            &[old_redefined_instance],
            true,
        )
        .await;
    assert!(restored, "swap rollback should restore all touched state");

    // Committed L2/IP-VRF models restored: the deleted VNI is back, the
    // added VNI is gone, the redefined VNI has its old row, and the tenant
    // binding points back at the committed VNI set.
    assert!(
        evpn_instances_rx.borrow().get(deleted_vni).is_some(),
        "rollback should restore the deleted L2VNI to the committed model"
    );
    assert!(
        evpn_instances_rx.borrow().get(added_vni).is_none(),
        "rollback should drop the speculatively-added L2VNI"
    );
    assert_eq!(
        evpn_instances_rx
            .borrow()
            .get(redefined_vni)
            .expect("rollback should retain the redefined L2VNI")
            .rd,
        old_redefined_rd,
        "rollback should restore the redefined L2VNI's committed row"
    );
    assert!(
        ip_vrfs_rx
            .borrow()
            .referenced_l2vnis("tenant-blue")
            .is_some_and(|vnis| {
                vnis == &std::collections::BTreeSet::from([
                    rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
                    deleted_vni,
                ])
            }),
        "rollback should restore committed IP-VRF link metadata"
    );

    // Speculative added IMET withdrawn; deleted IMET re-originated.
    wait_for_recorded_evpn_key_matching(
        &withdraws,
        "rollback should withdraw the speculatively-added L2VNI IMET",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == added_rd),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
        &injects,
        "rollback should restore the deleted L2VNI IMET",
        |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == deleted_rd),
    )
    .await;
    wait_for_recorded_evpn_key_matching(
            &withdraws,
            "rollback should withdraw the redefined L2VNI's speculative new-RD IMET",
            |key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == new_redefined_rd)
            },
        )
        .await;
    wait_for_recorded_evpn_key_matching(
            &injects,
            "rollback should restore the redefined L2VNI's committed old-RD IMET",
            |key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == old_redefined_rd)
            },
        )
        .await;

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_l2vni_delete_publishes_ip_vrf_metadata() {
    let current = runtime_model_from_candidate_toml(l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 1);

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert!(evpn_instances_rx.borrow().get(deleted_vni).is_none());
    assert!(
        !ip_vrfs_rx.borrow().is_referenced("tenant-blue"),
        "dataplane IP-VRF model should drop the deleted L2VNI's tenant binding"
    );
    assert!(
        withdraws
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { .. })),
        "IP-VRF-linked L2VNI delete should still withdraw the removed VNI's IMET route"
    );

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[test]
fn validate_single_l2vni_delete_allows_unlinked_ip_vrf_table() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_one_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let deleted = validate_single_l2vni_delete(&current, &candidate, &plan).unwrap();
    assert_eq!(deleted.id, rustbgpd_evpn::EvpnInstanceId::new(200).unwrap());
}

#[test]
fn validate_single_l2vni_delete_allows_ip_vrf_link_metadata_update() {
    let current = runtime_model_from_candidate_toml(l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(
        !plan.ip_vrfs.has_changes(),
        "IP-VRF row changes should stay fail-closed; this case only changes link metadata"
    );
    assert_ne!(current.ip_vrfs(), candidate.ip_vrfs());
    let deleted = validate_single_l2vni_delete(&current, &candidate, &plan).unwrap();
    assert_eq!(deleted.id, rustbgpd_evpn::EvpnInstanceId::new(100).unwrap());
}

#[test]
fn validate_single_l2vni_delete_allows_remaining_ip_vrf_link_metadata() {
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_linked_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    let deleted = validate_single_l2vni_delete(&current, &candidate, &plan).unwrap();
    assert_eq!(deleted.id, rustbgpd_evpn::EvpnInstanceId::new(200).unwrap());
    assert!(
        candidate
            .ip_vrfs()
            .referenced_l2vnis("tenant-blue")
            .is_some_and(|vnis| {
                vnis == &std::collections::BTreeSet::from([
                    rustbgpd_evpn::EvpnInstanceId::new(100).unwrap()
                ])
            })
    );
}

#[test]
fn validate_l2vni_swap_accepts_standalone_add_delete() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_swap_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(is_l2vni_swap_plan(&plan));
    let (added, deleted) = validate_l2vni_swap(&current, &candidate, &plan).unwrap();
    assert_eq!(
        added
            .iter()
            .map(|instance| instance.id.as_u32())
            .collect::<Vec<_>>(),
        vec![300]
    );
    assert_eq!(
        deleted
            .iter()
            .map(|instance| instance.id.as_u32())
            .collect::<Vec<_>>(),
        vec![200]
    );
}

#[test]
fn validate_l2vni_swap_accepts_ip_vrf_link_metadata_change_for_swapped_vnis() {
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_swap_linked_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(is_l2vni_swap_plan(&plan));
    assert!(
        !plan.ip_vrfs.has_changes(),
        "IP-VRF row diffing intentionally ignores link metadata"
    );
    assert_ne!(current.ip_vrfs(), candidate.ip_vrfs());
    let (added, deleted) = validate_l2vni_swap(&current, &candidate, &plan).unwrap();
    assert_eq!(
        added
            .iter()
            .map(|instance| instance.id.as_u32())
            .collect::<Vec<_>>(),
        vec![300]
    );
    assert_eq!(
        deleted
            .iter()
            .map(|instance| instance.id.as_u32())
            .collect::<Vec<_>>(),
        vec![200]
    );
}

#[test]
fn validate_l2vni_mixed_accepts_redefine_swap_with_link_metadata() {
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(l2vni_mixed_redefine_linked_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.added, vec![300]);
    assert_eq!(plan.evpn_instances.deleted, vec![200]);
    assert_eq!(plan.evpn_instances.redefined, vec![100]);
    assert!(is_l2vni_mixed_plan(&plan));
    assert!(
        !plan.ip_vrfs.has_changes(),
        "IP-VRF row diffing intentionally ignores link metadata"
    );
    assert_ne!(current.ip_vrfs(), candidate.ip_vrfs());

    let changes = validate_l2vni_mixed(&current, &candidate, &plan).unwrap();
    let redefined_vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    assert_eq!(
        changes
            .added
            .iter()
            .map(|instance| instance.id.as_u32())
            .collect::<Vec<_>>(),
        vec![300]
    );
    assert_eq!(
        changes
            .deleted
            .iter()
            .map(|instance| instance.id.as_u32())
            .collect::<Vec<_>>(),
        vec![200]
    );
    assert_eq!(
        changes
            .redefined
            .iter()
            .map(|(old, new)| (old.id.as_u32(), old.rd, new.rd))
            .collect::<Vec<_>>(),
        vec![(
            100,
            current.instances().get(redefined_vni).unwrap().rd,
            candidate.instances().get(redefined_vni).unwrap().rd
        )]
    );
}

#[test]
fn validate_l2vni_mixed_accepts_batch_redefine_only() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_both_redefined_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.redefined, vec![100, 200]);
    assert_eq!(plan.evpn_instances.added.len(), 0);
    assert_eq!(plan.evpn_instances.deleted.len(), 0);
    assert!(is_l2vni_mixed_plan(&plan));

    let changes = validate_l2vni_mixed(&current, &candidate, &plan).unwrap();
    assert_eq!(changes.added.len(), 0);
    assert_eq!(changes.deleted.len(), 0);
    assert_eq!(
        changes
            .redefined
            .iter()
            .map(|(old, new)| (old.id.as_u32(), old.rd, new.rd))
            .collect::<Vec<_>>(),
        vec![
            (
                100,
                current
                    .instances()
                    .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
                    .unwrap()
                    .rd,
                candidate
                    .instances()
                    .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
                    .unwrap()
                    .rd
            ),
            (
                200,
                current
                    .instances()
                    .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
                    .unwrap()
                    .rd,
                candidate
                    .instances()
                    .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
                    .unwrap()
                    .rd
            )
        ]
    );
}

#[test]
fn validate_l2vni_mixed_rejects_redefined_vni_relink() {
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(l2vni_mixed_redefine_relink_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.added, vec![300]);
    assert_eq!(plan.evpn_instances.deleted, vec![200]);
    assert_eq!(plan.evpn_instances.redefined, vec![100]);
    assert!(is_l2vni_mixed_plan(&plan));
    let error = validate_l2vni_mixed(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("L2VNI 100 `ip_vrf` link change"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_l2vni_mixed_rejects_es_member_delete() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let base_candidate =
        runtime_candidate_from_toml(l2vni_mixed_redefine_delete_vni100_runtime_candidate_toml());
    let candidate = rustbgpd_evpn::EvpnRuntimeCandidate::new(
        base_candidate.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    );
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.added, vec![300]);
    assert_eq!(plan.evpn_instances.deleted, vec![100]);
    assert_eq!(plan.evpn_instances.redefined, vec![200]);
    assert!(is_l2vni_mixed_plan(&plan));
    let error = validate_l2vni_mixed(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("Ethernet Segment member"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_l2vni_swap_rejects_es_member_delete() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let base_candidate =
        runtime_candidate_from_toml(l2vni_swap_delete_vni100_runtime_candidate_toml());
    let candidate = rustbgpd_evpn::EvpnRuntimeCandidate::new(
        base_candidate.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    );
    let plan = current.plan_candidate(&candidate);

    assert!(is_l2vni_swap_plan(&plan));
    let error = validate_l2vni_swap(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("Ethernet Segment member"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_single_l2vni_delete_rejects_mixed_ip_vrf_link_metadata_update() {
    let current =
        runtime_model_from_candidate_toml(two_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_one_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.deleted, vec![200]);
    assert!(
        !plan.ip_vrfs.has_changes(),
        "IP-VRF row diffing intentionally ignores link metadata"
    );
    let error = validate_single_l2vni_delete(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("candidate IP-VRF link metadata for \"tenant-blue\""),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_tenant_teardown_accepts_full_tenant() {
    let current =
        runtime_model_from_candidate_toml(es_member_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(minimal_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    // A tenant teardown spans all three resource types in one delete-only plan.
    assert_eq!(plan.evpn_instances.deleted, vec![100]);
    assert_eq!(plan.ip_vrfs.deleted, vec!["tenant-blue".to_string()]);
    assert_eq!(plan.ethernet_segments.deleted.len(), 1);
    assert_eq!(plan.evpn_instances.added.len(), 0);
    assert!(is_tenant_teardown_plan(&plan, &current));

    let deleted = validate_tenant_teardown(&current, &candidate, &plan).unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(
        deleted[0].id,
        rustbgpd_evpn::EvpnInstanceId::new(100).unwrap()
    );
}

#[test]
fn validate_tenant_teardown_accepts_es_member_shrink() {
    // VNI 200 leaves; the ES it shared with VNI 100 shrinks its member set
    // to [100] in the same request (a member-shrink redefine, not a delete).
    let current =
        runtime_model_from_candidate_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(l2vni_one_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.deleted, vec![200]);
    assert_eq!(plan.ethernet_segments.redefined.len(), 1);
    assert_eq!(plan.ethernet_segments.deleted.len(), 0);
    assert!(is_tenant_teardown_plan(&plan, &current));

    let deleted = validate_tenant_teardown(&current, &candidate, &plan).unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(
        deleted[0].id,
        rustbgpd_evpn::EvpnInstanceId::new(200).unwrap()
    );
}

#[test]
fn validate_tenant_teardown_rejects_add() {
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.added, vec![200]);
    let error = validate_tenant_teardown(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("does not support adds"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_tenant_teardown_rejects_l2vni_redefine() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(two_l2vni_one_redefined_l2vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.redefined, vec![100]);
    let error = validate_tenant_teardown(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("does not support L2VNI redefine"),
        "unexpected error message: {message}"
    );
}

#[test]
fn m47_interop_configs_describe_a_tenant_teardown() {
    // Pin the M47 interop fixtures: the booted PE config and the gRPC
    // teardown candidate must parse through the real config loader and
    // diff to an atomic tenant teardown (L2VNI 100 + its Ethernet
    // Segment). Guards the smoke against drift in either the configs or
    // the teardown classifier.
    let current = pre_authorized_runtime_model_from_toml(&materialize_shared_test_only_grpc_token(
        include_str!("../../tests/interop/configs/rustbgpd-m47-pe1.toml"),
    ));
    let candidate =
        pre_authorized_runtime_candidate_from_toml(&materialize_shared_test_only_grpc_token(
            include_str!("../../tests/interop/configs/rustbgpd-m47-teardown.toml"),
        ));
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.deleted, vec![100]);
    assert_eq!(plan.ethernet_segments.deleted.len(), 1);
    assert!(is_tenant_teardown_plan(&plan, &current));

    let deleted = validate_tenant_teardown(&current, &candidate, &plan).unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(
        deleted[0].id,
        rustbgpd_evpn::EvpnInstanceId::new(100).unwrap()
    );
}

#[test]
fn m48_interop_configs_describe_a_linked_ip_vrf_teardown() {
    // Pin the M48 datapath interop fixtures: the booted PE config and the
    // gRPC teardown candidate must parse through the real config loader and
    // diff to an atomic tenant teardown of a linked L2VNI + IP-VRF (vrf1 is
    // referenced by L2VNI 10, so dropping both routes through the teardown
    // path rather than a standalone IP-VRF delete). Guards the smoke
    // against drift in either the configs or the teardown classifier.
    let current = pre_authorized_runtime_model_from_toml(&materialize_shared_test_only_grpc_token(
        include_str!("../../tests/interop/configs/rustbgpd-m48-pe1.toml"),
    ));
    let candidate =
        pre_authorized_runtime_candidate_from_toml(&materialize_shared_test_only_grpc_token(
            include_str!("../../tests/interop/configs/rustbgpd-m48-teardown.toml"),
        ));
    let plan = current.plan_candidate(&candidate);

    assert_eq!(plan.evpn_instances.deleted, vec![10]);
    assert_eq!(plan.ip_vrfs.deleted, vec!["vrf1".to_string()]);
    assert!(is_tenant_teardown_plan(&plan, &current));

    let deleted = validate_tenant_teardown(&current, &candidate, &plan).unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(
        deleted[0].id,
        rustbgpd_evpn::EvpnInstanceId::new(10).unwrap()
    );
}

#[test]
fn validate_additive_build_up_accepts_l2vni_ip_vrf_and_es() {
    let current = runtime_model_from_candidate_toml(
        es_member_l2vni_linked_ip_vrf_svi_runtime_candidate_toml(),
    );
    let candidate = runtime_candidate_from_toml(two_tenant_additive_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(is_additive_build_up_plan(&plan));
    let added = validate_additive_build_up(&current, &candidate, &plan).unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(
        added[0].id,
        rustbgpd_evpn::EvpnInstanceId::new(200).unwrap()
    );
}

#[test]
fn validate_additive_build_up_accepts_existing_es_member_expansion() {
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(is_additive_build_up_plan(&plan));
    assert_eq!(plan.evpn_instances.added, vec![200]);
    assert_eq!(plan.ethernet_segments.redefined.len(), 1);
    let added = validate_additive_build_up(&current, &candidate, &plan).unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(
        added[0].id,
        rustbgpd_evpn::EvpnInstanceId::new(200).unwrap()
    );
}

#[test]
fn validate_additive_build_up_rejects_existing_es_member_expansion_field_change() {
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let valid = runtime_candidate_from_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let mut bad_segment = valid.ethernet_segments()[0].clone();
    bad_segment.originator_ip = "10.0.0.2".parse().unwrap();
    let bad_candidate = rustbgpd_evpn::EvpnRuntimeCandidate::new(
        valid.instances().clone(),
        rustbgpd_evpn::IpVrfTable::new(),
        vec![bad_segment],
    );
    let plan = current.plan_candidate(&bad_candidate);

    assert!(is_additive_build_up_plan(&plan));
    let error = validate_additive_build_up(&current, &bad_candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("fields other than member_vnis"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_additive_build_up_rejects_existing_vni_es_member_expansion() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let bad_candidate = runtime_candidate_from_toml(
        three_l2vni_redefined_es_existing_member_runtime_candidate_toml(),
    );
    let plan = current.plan_candidate(&bad_candidate);

    assert!(is_additive_build_up_plan(&plan));
    assert_eq!(plan.evpn_instances.added, vec![300]);
    assert_eq!(plan.ethernet_segments.redefined.len(), 1);
    let error = validate_additive_build_up(&current, &bad_candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("newly planned L2VNIs"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_additive_build_up_rejects_add_with_redefine() {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(two_l2vni_one_redefined_plus_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert_ne!(plan.ip_vrfs.added.len(), 0);
    assert_ne!(plan.evpn_instances.redefined.len(), 0);
    assert!(!is_additive_build_up_plan(&plan));
    let error = validate_additive_build_up(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("add-only changes")
            && message.contains("only existing-ES member expansion allowed as a redefine"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_additive_build_up_rejects_existing_l2vni_relink() {
    let current = runtime_model_from_candidate_toml(relink_blue_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(relink_green_plus_l2vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);

    assert!(is_additive_build_up_plan(&plan));
    assert!(plan.ip_vrf_references_changed);
    let error = validate_additive_build_up(&current, &candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("L2VNI 100") && message.contains("relink"),
        "unexpected error message: {message}"
    );
}

#[test]
fn validate_additive_build_up_rejects_unknown_es_member() {
    let current = runtime_model_from_candidate_toml(minimal_runtime_candidate_toml());
    let valid = runtime_candidate_from_toml(l2vni_one_es_runtime_candidate_toml());
    let mut bad_segment = valid.ethernet_segments()[0].clone();
    bad_segment.member_vnis =
        std::collections::BTreeSet::from([rustbgpd_evpn::EvpnInstanceId::new(300).unwrap()]);
    let bad_candidate = rustbgpd_evpn::EvpnRuntimeCandidate::new(
        valid.instances().clone(),
        rustbgpd_evpn::IpVrfTable::new(),
        vec![bad_segment],
    );
    let plan = current.plan_candidate(&bad_candidate);

    assert!(is_additive_build_up_plan(&plan));
    let error = validate_additive_build_up(&current, &bad_candidate, &plan).unwrap_err();
    let message = error.message();
    assert!(
        message.contains("unknown member VNI 300"),
        "unexpected error message: {message}"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_tenant_teardown_commits() {
    let current =
        runtime_candidate_from_toml(es_member_l2vni_linked_ip_vrf_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: minimal_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().deleted, vec!["100"]);
    assert_eq!(plan.evpn_ip_vrfs.unwrap().deleted, vec!["tenant-blue"]);
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 2);
    assert!(guard.model().instances().is_empty());
    assert!(guard.model().ip_vrfs().get("tenant-blue").is_none());
    assert_eq!(guard.model().ethernet_segments().len(), 0);
}

#[tokio::test]
async fn apply_evpn_runtime_additive_build_up_commits() {
    let current =
        runtime_candidate_from_toml(es_member_l2vni_linked_ip_vrf_svi_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_tenant_additive_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().added, vec!["200"]);
    assert_eq!(plan.evpn_ip_vrfs.unwrap().added, vec!["tenant-green"]);
    assert_eq!(plan.ethernet_segments.unwrap().added.len(), 1);
    assert!(
        plan.ip_vrf_references_changed,
        "the added L2VNI links to the added IP-VRF"
    );

    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 2);
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
            .is_some()
    );
    assert!(guard.model().ip_vrfs().get("tenant-green").is_some());
    assert_eq!(guard.model().ethernet_segments().len(), 2);
}

#[tokio::test]
async fn apply_evpn_runtime_ip_vrf_relink_commits() {
    // The coordinator must commit a pure relink (not short-circuit to Noop):
    // the candidate edits no row, so this only works because the plan's
    // ip_vrf_references_changed signal makes is_noop() false.
    let current = runtime_candidate_from_toml(relink_blue_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: relink_green_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert_eq!(response.runtime.unwrap().generation, 2);
    let plan = response.plan.unwrap();
    assert!(
        plan.ip_vrf_references_changed,
        "the plan summary must surface the relink so it doesn't read as empty/COMMITTED"
    );
    assert_eq!(plan.evpn_instances.unwrap().redefined.len(), 0);
    assert_eq!(plan.evpn_ip_vrfs.unwrap().redefined.len(), 0);
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 2);
    let vni100 = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    assert!(
        guard
            .model()
            .ip_vrfs()
            .referenced_l2vnis("tenant-green")
            .is_some_and(|v| v.contains(&vni100))
    );
    assert!(!guard.model().ip_vrfs().is_referenced("tenant-blue"));
}

#[tokio::test]
async fn runtime_actor_converger_ip_vrf_add_publishes_dataplane_model() {
    let current = runtime_model_from_candidate_toml(ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(32);

    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances);
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs.clone());
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_obs_tx, obs_rx) = watch::channel(Arc::new(std::collections::HashMap::<
        rustbgpd_evpn::IpVrfId,
        Vec<rustbgpd_evpn::ip_vrf::LocalIpRouteObservation>,
    >::new()));
    let (_status_tx, status_rx) = watch::channel(Vec::<rustbgpd_evpn::IpVrfDataplaneStatus>::new());
    let l3_handle = evpn_l3_originator::spawn(evpn_l3_originator::SpawnConfig {
        ip_vrfs: current_ip_vrfs,
        rib_tx: rib_tx.clone(),
        route_observations_rx: obs_rx,
        ip_vrf_status_rx: status_rx,
        metrics: BgpMetrics::new(),
        originated_counts: evpn_l3_originator::OriginatedIpVrfRouteCounts::default(),
        shutdown: tokio_util::sync::CancellationToken::new(),
    })
    .expect("L3 originator should spawn for non-empty current model");
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: None,
        svi: None,
        l3_originator: Some(l3_handle.runtime_control()),
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert!(ip_vrfs_rx.borrow().get("tenant-green").is_some());
    l3_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_ip_vrf_relink_republishes_ip_vrfs() {
    // A relink is dataplane-only: republish the candidate IP-VRF table (now
    // carrying the moved link reference) to the dataplane watch. No IMET /
    // originator / SVI / segment / l3 work.
    let current = runtime_model_from_candidate_toml(relink_blue_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(relink_green_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let vni100 = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    assert!(
        current_ip_vrfs
            .referenced_l2vnis("tenant-blue")
            .is_some_and(|v| v.contains(&vni100)),
        "baseline links L2VNI 100 to tenant-blue"
    );

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances);
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    let published = ip_vrfs_rx.borrow();
    assert!(
        published
            .referenced_l2vnis("tenant-green")
            .is_some_and(|v| v.contains(&vni100)),
        "relink republishes ip_vrfs with L2VNI 100 now referencing tenant-green"
    );
    assert!(
        !published.is_referenced("tenant-blue"),
        "tenant-blue should no longer be referenced after the relink"
    );
    drop(published);
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn bundle_irb_reload_relinks_one_member_and_preserves_the_sibling() {
    let text = relink_blue_runtime_candidate_toml()
        .replacen(
            "[[evpn_instances]]",
            "[[evpn_instances]]\nservice_interface = \"vlan_aware_bundle\"\nethernet_tag = 10",
            1,
        )
        .replacen(
            "[[evpn_ip_vrfs]]",
            r#"
[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
service_interface = "vlan_aware_bundle"
ethernet_tag = 20
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]"#,
            1,
        );
    let baseline = load_runtime_test_config(&text, "bundle IRB baseline");
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let initial_vrfs = Arc::new(baseline.resolve_evpn_ip_vrfs().unwrap());
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let (dataplane, instances_rx, ip_vrfs_rx) = owned_dataplane(instances.clone());
    assert!(dataplane.runtime_control().replace_ip_vrfs(initial_vrfs));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
    let converger = Arc::new(EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane.runtime_control()),
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    });
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        converger,
        baseline.clone(),
    );
    let member = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let sibling = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
    for (offset, target) in [None, Some("tenant-green"), Some("tenant-blue")]
        .into_iter()
        .enumerate()
    {
        let mut candidate = baseline.clone();
        candidate.evpn_instances[0].ip_vrf = target.map(str::to_owned);
        apply.apply_config(&candidate).await.unwrap();
        let published = ip_vrfs_rx.borrow();
        for name in ["tenant-blue", "tenant-green"] {
            let links = published.referenced_l2vnis(name);
            assert_eq!(
                links.is_some_and(|links| links.contains(&member)),
                target == Some(name)
            );
            assert_eq!(
                links.is_some_and(|links| links.contains(&sibling)),
                name == "tenant-blue"
            );
        }
        assert_eq!(*instances_rx.borrow(), instances);
        assert_eq!(
            coordinator.lock().unwrap().model().generation().as_u64(),
            offset as u64 + 2
        );
    }
    // A mode outside the new gate must fail before the actor sees it.
    let before = ip_vrfs_rx.borrow().clone();
    let mut unsupported = baseline.clone();
    unsupported.evpn_ip_vrfs[0].overlay_index_mode =
        crate::config::OverlayIndexModeConfig::GatewayIp;
    assert!(apply.apply_config(&unsupported).await.is_err());
    assert_eq!(*ip_vrfs_rx.borrow(), before);
    assert_eq!(coordinator.lock().unwrap().model().generation().as_u64(), 4);
    assert!(
        rib_rx.try_recv().is_err(),
        "a relink must not withdraw sibling L2 routes"
    );
    // A lost dataplane receiver cannot turn a failed publication into a
    // committed relink or advance the reload baseline.
    drop(ip_vrfs_rx);
    let mut failed = baseline;
    failed.evpn_instances[0].ip_vrf = None;
    assert!(apply.apply_config(&failed).await.is_err());
    assert_eq!(coordinator.lock().unwrap().model().generation().as_u64(), 4);
    assert_eq!(
        apply.committed_config_locked().evpn_instances[0]
            .ip_vrf
            .as_deref(),
        Some("tenant-blue")
    );
    dataplane.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_ip_vrf_delete_publishes_dataplane_and_l3_model() {
    let current = runtime_model_from_candidate_toml(two_ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(ip_vrf_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances);
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs.clone());
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (obs_tx, obs_rx) = watch::channel(Arc::new(std::collections::HashMap::<
        rustbgpd_evpn::IpVrfId,
        Vec<rustbgpd_evpn::ip_vrf::LocalIpRouteObservation>,
    >::new()));
    let (status_tx, status_rx) = watch::channel(Vec::<rustbgpd_evpn::IpVrfDataplaneStatus>::new());
    let l3_handle = evpn_l3_originator::spawn(evpn_l3_originator::SpawnConfig {
        ip_vrfs: current_ip_vrfs,
        rib_tx: rib_tx.clone(),
        route_observations_rx: obs_rx,
        ip_vrf_status_rx: status_rx,
        metrics: BgpMetrics::new(),
        originated_counts: evpn_l3_originator::OriginatedIpVrfRouteCounts::default(),
        shutdown: tokio_util::sync::CancellationToken::new(),
    })
    .expect("L3 originator should spawn for non-empty current model");
    let green_id = rustbgpd_evpn::IpVrfId::new(6000).unwrap();
    status_tx.send_replace(vec![runtime_ip_vrf_ready_status(
        current.ip_vrfs().get("tenant-green").unwrap(),
    )]);
    let mut observations = std::collections::HashMap::new();
    observations.insert(green_id, vec![runtime_local_ip_observation(green_id)]);
    obs_tx.send_replace(Arc::new(observations));
    wait_for_recorded_evpn_key(
        &injects,
        "Type 5 originator should inject tenant-green before delete",
    )
    .await;

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: None,
        svi: None,
        l3_originator: Some(l3_handle.runtime_control()),
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert!(ip_vrfs_rx.borrow().get("tenant-green").is_none());
    assert!(ip_vrfs_rx.borrow().get("tenant-blue").is_some());
    wait_for_recorded_evpn_key(
        &withdraws,
        "Type 5 originator should withdraw tenant-green after delete",
    )
    .await;
    l3_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_ip_vrf_redefine_reoriginates_type5() {
    let current = runtime_model_from_candidate_toml(ip_vrf_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(ip_vrf_redefined_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances);
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(current_ip_vrfs.clone());
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (obs_tx, obs_rx) = watch::channel(Arc::new(std::collections::HashMap::new()));
    let (status_tx, status_rx) = watch::channel(Vec::new());
    let l3_handle = evpn_l3_originator::spawn(evpn_l3_originator::SpawnConfig {
        ip_vrfs: current_ip_vrfs,
        rib_tx: rib_tx.clone(),
        route_observations_rx: obs_rx,
        ip_vrf_status_rx: status_rx,
        metrics: BgpMetrics::new(),
        originated_counts: evpn_l3_originator::OriginatedIpVrfRouteCounts::default(),
        shutdown: tokio_util::sync::CancellationToken::new(),
    })
    .expect("L3 originator should spawn for non-empty current model");
    let blue_id = rustbgpd_evpn::IpVrfId::new(5000).unwrap();
    status_tx.send_replace(vec![runtime_ip_vrf_ready_status(
        current.ip_vrfs().get("tenant-blue").unwrap(),
    )]);
    obs_tx.send_replace(Arc::new(std::collections::HashMap::from([(
        blue_id,
        vec![runtime_local_ip_observation(blue_id)],
    )])));
    wait_for_recorded_evpn_key(&injects, "inject tenant-blue before redefine").await;
    let old_key = injects.lock().await[0];

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: None,
        svi: None,
        l3_originator: Some(l3_handle.runtime_control()),
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert_eq!(
        ip_vrfs_rx
            .borrow()
            .get("tenant-blue")
            .expect("redefined VRF should be published to dataplane")
            .rd
            .to_string(),
        "65000:5555"
    );
    // Redefining local_vtep_ip and router_mac withdraws the old Type 5 and
    // withholds re-origination until the dataplane reports Ready for the new
    // definition.
    wait_for_recorded_evpn_key_matching(
        &withdraws,
        "Type 5 withdraw after IP-VRF redefine",
        |key| *key == old_key,
    )
    .await;
    tokio::task::yield_now().await;
    assert_eq!(
        injects.lock().await.as_slice(),
        &[old_key],
        "redefined VRF must not re-originate under stale Ready before dataplane probes new local_vtep_ip/router_mac"
    );

    status_tx.send_replace(vec![runtime_ip_vrf_ready_status(
        candidate.ip_vrfs().get("tenant-blue").unwrap(),
    )]);
    wait_for_recorded_evpn_key_matching(&injects, "Type 5 re-inject after matching Ready", |key| {
        *key != old_key
    })
    .await;

    l3_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn runtime_actor_converger_ethernet_segment_add_publishes_es_routes() {
    // current = one ES over VNI 100 (actor spawned); candidate adds a
    // second ES over VNI 200 (one local ES per VNI).
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_two_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let instances = Arc::new(current.instances().clone());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_responder(rib_rx, injects.clone());

    let segment_handle = evpn_segment::spawn(
        &instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    complete_segment_df_wait(
        &segment_handle.runtime_control(),
        current.ethernet_segments()[0].esi,
    )
    .await;

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();
    complete_segment_df_wait(
        &segment_handle.runtime_control(),
        candidate.ethernet_segments().last().unwrap().esi,
    )
    .await;

    // The segment actor consumes the new ES snapshot asynchronously and
    // re-originates Type 4 ES + Type 1 EAD-per-ES + EAD-per-EVI for the
    // full set. Poll until at least two ES (Type 4) routes are seen,
    // proving the added ES drove origination past the single startup ES.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let observed = injects.lock().await.clone();
        let es = observed
            .iter()
            .filter(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { .. }))
            .count();
        let has_ead_es = observed
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEs { .. }));
        let has_ead_evi = observed
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEvi { .. }));
        if es >= 2 && has_ead_es && has_ead_evi {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for ES routes; observed {observed:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    segment_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_ethernet_segment_add_restamps_member_vni_local_macs() {
    // Adding an ES over VNI 200 must republish the Type 2 originator's
    // vni->esi map so its local MACs stop carrying ESI=0. The
    // originator drains the member VNI's stale local routes on the map
    // change — observe that drain (a MacIp withdraw) as proof the
    // originator model was republished by the ES-add converger.
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_two_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (local_tx, local_rx) = mpsc::channel(8);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    // Learn a local MAC on the to-be-segment-bound VNI 200; the
    // originator originates a MAC-only Type 2 (ESI 0 — VNI 200 has no
    // segment yet).
    local_tx
        .send(rustbgpd_evpn::LocalMacObservation::Learned {
            vni: rustbgpd_evpn::EvpnInstanceId::new(200).unwrap(),
            mac: rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xbb]),
            ifindex: 20,
        })
        .await
        .unwrap();
    let mac_inject_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < mac_inject_deadline,
            "originator did not originate the VNI 200 local MAC"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    // The originator must drain VNI 200's now-stale ESI=0 local MAC
    // (then re-originate under the segment's ESI). Seeing the MacIp
    // withdraw proves the ES-add converger republished the originator
    // runtime model — without that, the originator would keep
    // advertising the member VNI with ESI 0.
    let drain_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if withdraws
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < drain_deadline,
            "ES add did not republish the originator model (no local MAC drain observed)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    originator_handle.shutdown().await;
    segment_handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn runtime_actor_converger_ethernet_segment_redefine_rebuilds_es_routes() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let redefined_esi =
        rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    // Ethernet Tag is pinned to 0 (RFC 7432 §6.1); member VNIs'
    // EAD-per-EVI routes are told apart by their per-VNI RDs.
    let member_rd = |raw_vni: u32| {
        current
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(raw_vni).unwrap())
            .unwrap_or_else(|| panic!("VNI {raw_vni} present in the current model"))
            .rd
    };
    let old_member_rd = member_rd(100);
    let new_member_rd = member_rd(200);

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    complete_segment_df_wait(&segment_handle.runtime_control(), redefined_esi).await;

    let initial_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if injects.lock().await.iter().any(|key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::EadPerEvi {
                    esi,
                    rd,
                    ..
                } if *esi == redefined_esi && *rd == old_member_rd
            )
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < initial_deadline,
            "timed out waiting for initial ES EAD-per-EVI route"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();
    complete_segment_df_wait(&segment_handle.runtime_control(), redefined_esi).await;

    let redefine_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let drained = withdraws.lock().await.clone();
        let injected = injects.lock().await.clone();
        let drained_old_evi = drained.iter().any(|key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::EadPerEvi {
                    esi,
                    rd,
                    ..
                } if *esi == redefined_esi && *rd == old_member_rd
            )
        });
        let injected_new_evi = injected.iter().any(|key| {
            matches!(
                key,
                rustbgpd_wire::EvpnRouteKey::EadPerEvi {
                    esi,
                    rd,
                    ..
                } if *esi == redefined_esi && *rd == new_member_rd
            )
        });
        if drained_old_evi && injected_new_evi {
            break;
        }
        assert!(
            tokio::time::Instant::now() < redefine_deadline,
            "ES redefine did not drain/rebuild EAD-per-EVI routes; drained {drained:?}, injected {injected:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    segment_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_ethernet_segment_redefine_restamps_member_vni_local_macs() {
    let current = runtime_model_from_candidate_toml(two_l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_redefined_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (local_tx, local_rx) = mpsc::channel(8);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    local_tx
        .send(rustbgpd_evpn::LocalMacObservation::Learned {
            vni: rustbgpd_evpn::EvpnInstanceId::new(200).unwrap(),
            mac: rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xee]),
            ifindex: 20,
        })
        .await
        .unwrap();
    let mac_inject_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < mac_inject_deadline,
            "originator did not originate the VNI 200 local MAC"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    let drain_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if withdraws
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < drain_deadline,
            "ES redefine did not republish the originator model (no local MAC drain observed)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    originator_handle.shutdown().await;
    segment_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_l2vni_redefine_reoriginates_imet() {
    // Committed VNI 100 (RD 65000:100); candidate redefines it to RD
    // 65000:111. The redefine path must withdraw the committed Type 3 IMET
    // route and originate the new-RD one through the real converger.
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(two_l2vni_one_redefined_l2vni_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let vni100 = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let old_rd = current.instances().get(vni100).unwrap().rd;
    let new_rd = candidate.instances().get(vni100).unwrap().rd;

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    // Pre-originate the committed (old-RD) IMET so the redefine has a
    // Type 3 route to withdraw.
    let imet_controller = Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));
    {
        let old_inst = current.instances().get(vni100).unwrap().clone();
        let _ = imet_controller
            .lock()
            .await
            .originate_instance(old_inst, &rib_tx)
            .await;
    }

    // Dataplane + originator are required by the redefine converge path.
    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller,
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    // IMET withdraw/originate are awaited round-trips through the RIB
    // recorder, so both are recorded by the time `converge` returns.
    let drained = withdraws.lock().await.clone();
    let injected = injects.lock().await.clone();
    assert!(
        drained.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == old_rd
        )),
        "redefine should withdraw the committed (old-RD) IMET route; drained {drained:?}"
    );
    assert!(
        injected.iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::Imet { rd, .. } if *rd == new_rd
        )),
        "redefine should originate the new-RD IMET route; injected {injected:?}"
    );

    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn rollback_imet_redefine_reports_failure_when_withdraw_rejected() {
    // If the IMET withdraw of the new key fails, the controller keeps
    // tracking it, so a bare re-originate of the old instance would no-op
    // with AlreadyOriginated. rollback_imet_redefine must report failure
    // (false) rather than claiming the committed route was restored.
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let candidate =
        runtime_candidate_from_toml(two_l2vni_one_redefined_l2vni_runtime_candidate_toml());
    let vni100 = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let old_instance = current.instances().get(vni100).unwrap().clone();
    let new_instance = candidate.instances().get(vni100).unwrap().clone();

    // RIB responder that accepts injects but rejects every withdraw.
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(32);
    let _rib = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::InjectEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Err(RibCommandError::internal("withdraw rejected")));
                }
                _ => {}
            }
        }
    });

    // Pre-originate the new key so the controller tracks it (the state
    // after a successful redefine main path).
    let imet_controller = Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));
    {
        let _ = imet_controller
            .lock()
            .await
            .originate_instance(new_instance, &rib_tx)
            .await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller,
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let restored = converger.rollback_imet_redefine(vni100, old_instance).await;
    assert!(
        !restored,
        "rollback must report failure when the new IMET key could not be withdrawn"
    );
}

#[test]
fn l2vni_swap_failure_escalates_when_rollback_fails() {
    let error = l2vni_swap_failure(false, "EVPN dataplane runtime model publish failed");
    let DaemonEvpnRuntimeConvergeError::KnownDivergence(source) = error else {
        panic!("expected known divergence, got {error:?}");
    };
    assert!(
        source.message().contains("swap was not restored"),
        "unexpected error message: {}",
        source.message()
    );
}

#[tokio::test]
async fn restore_imet_reports_failure_when_origination_rejected() {
    // restore_imet must report whether the committed Type 3 was actually
    // re-originated, so the redefine originate-failure path can escalate
    // when even the restore fails.
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let old_instance = current
        .instances()
        .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
        .unwrap()
        .clone();

    // RIB responder that rejects every inject (origination).
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(32);
    let _rib = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            if let RibUpdate::InjectEvpn { reply, .. } = msg {
                let _ = reply.send(Err(RibCommandError::internal("inject rejected")));
            }
        }
    });

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    assert!(
        !converger.restore_imet(old_instance).await,
        "restore_imet must report failure when the RIB rejects the re-origination"
    );
}

#[tokio::test]
async fn restore_imet_reports_failure_when_origination_reply_dropped() {
    // A dropped reply leaves the re-origination unacknowledged, so the
    // committed Type 3 is not provably restored.
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let old_instance = current
        .instances()
        .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
        .unwrap()
        .clone();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let _rib = scripted_imet_rib(rib_rx, Box::new(|| None), ack());
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    assert!(
        !converger.restore_imet(old_instance).await,
        "restore_imet must not count a dropped reply as restored"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_l2vni_redefine_aliasing_toggle_commits() {
    // Toggling apply_aliasing_ecmp off is a redefine; it is now
    // runtime-drivable (the dataplane diff converges it via the
    // FdbNhg -> SingleDst transition). Confirm the committed model carries
    // the flag flip for VNI 100.
    let coordinator = two_l2vni_runtime_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = TestRuntimeConverger::ok();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: two_l2vni_aliasing_toggle_runtime_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let plan = response.plan.unwrap();
    assert_eq!(plan.evpn_instances.unwrap().redefined, vec!["100"]);
    let guard = coordinator.lock().unwrap();
    assert!(
        !guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .apply_aliasing_ecmp,
        "committed model should carry apply_aliasing_ecmp=false for VNI 100"
    );
}

#[tokio::test(start_paused = true)]
async fn runtime_actor_converger_ethernet_segment_delete_drains_es_routes() {
    let current = runtime_model_from_candidate_toml(two_l2vni_two_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let removed_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    complete_segment_df_wait(&segment_handle.runtime_control(), removed_esi).await;

    let initial_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let observed = injects.lock().await.clone();
        let has_es = observed.iter().any(
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi),
        );
        let has_ead_es = observed.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEs { esi, .. } if *esi == removed_esi)
            });
        let has_ead_evi = observed.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEvi { esi, .. } if *esi == removed_esi)
            });
        if has_es && has_ead_es && has_ead_evi {
            break;
        }
        assert!(
            tokio::time::Instant::now() < initial_deadline,
            "timed out waiting for initial removed-ES routes; observed {observed:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: None,
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let drained = withdraws.lock().await.clone();
        let has_es = drained.iter().any(
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi),
        );
        let has_ead_es = drained.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEs { esi, .. } if *esi == removed_esi)
            });
        let has_ead_evi = drained.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEvi { esi, .. } if *esi == removed_esi)
            });
        if has_es && has_ead_es && has_ead_evi {
            break;
        }
        assert!(
            tokio::time::Instant::now() < drain_deadline,
            "ES delete did not drain removed segment routes; drained {drained:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    segment_handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "tenant teardown exercises every actor at once"
)]
async fn runtime_actor_converger_tenant_teardown_drains_imet_and_es_routes() {
    // Tear down an ES-member L2VNI + its Ethernet Segment in one pass and
    // assert the multi-actor drain: Type 3 IMET withdraw, Type 1/4 segment
    // withdraws, and the dataplane instance model emptied.
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(minimal_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let removed_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    complete_segment_df_wait(&segment_handle.runtime_control(), removed_esi).await;
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    let imet_keys = imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;
    assert_eq!(imet_keys.len(), 1);

    let initial_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let observed = injects.lock().await.clone();
        let has_es = observed.iter().any(
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi),
        );
        let has_ead_es = observed.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEs { esi, .. } if *esi == removed_esi)
            });
        let has_ead_evi = observed.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEvi { esi, .. } if *esi == removed_esi)
            });
        if has_es && has_ead_es && has_ead_evi {
            break;
        }
        assert!(
            tokio::time::Instant::now() < initial_deadline,
            "timed out waiting for initial ES routes; observed {observed:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    assert!(
        evpn_instances_rx.borrow().get(deleted_vni).is_none(),
        "dataplane instance model should drop the torn-down L2VNI"
    );

    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let drained = withdraws.lock().await.clone();
        let has_imet = drained
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { .. }));
        let has_es = drained.iter().any(
            |key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi),
        );
        let has_ead_es = drained.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEs { esi, .. } if *esi == removed_esi)
            });
        let has_ead_evi = drained.iter().any(|key| {
                matches!(key, rustbgpd_wire::EvpnRouteKey::EadPerEvi { esi, .. } if *esi == removed_esi)
            });
        if has_imet && has_es && has_ead_es && has_ead_evi {
            break;
        }
        assert!(
            tokio::time::Instant::now() < drain_deadline,
            "tenant teardown did not drain IMET + segment routes; drained {drained:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    originator_handle.shutdown().await;
    segment_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

fn svi_dataplane_report(
    vni: u32,
    bridge_mac: rustbgpd_evpn::MacAddress,
    instance_definitions: Arc<rustbgpd_evpn::EvpnInstanceTable>,
) -> rustbgpd_evpn::DataplaneReport {
    rustbgpd_evpn::DataplaneReport {
        intent_generation: 0,
        reconcile_generation: 0,
        instance_status: vec![rustbgpd_evpn::InstanceDataplaneStatus {
            vni: rustbgpd_evpn::EvpnInstanceId::new(vni).unwrap(),
            state: rustbgpd_evpn::InstanceState::Ready,
            message: None,
            bridge_mac: Some(bridge_mac),
            current_apply_failure_count: 0,
            latest_permanent_apply_error: None,
        }],
        instance_definitions,
        applied: vec![],
        failed: vec![],
        current_apply_failures: std::collections::BTreeMap::new(),
        unscoped_apply_failures: rustbgpd_evpn::CurrentApplyFailureSummary::default(),
        bum_enforcement: vec![],
        ip_vrf_status: vec![],
        ip_vrf_definitions: std::sync::Arc::new(rustbgpd_evpn::ip_vrf::IpVrfTable::default()),
        ip_vrf_routes: Some(rustbgpd_evpn::ip_vrf::IpVrfRouteDump::default()),
        managed_netdevs: vec![],
        ip_vrf_installed_routes: std::collections::HashMap::new(),
        ip_vrf_install_drop_counts: std::collections::BTreeMap::new(),
        fdb_nexthops: rustbgpd_evpn::FdbNexthopDataplaneStatus::default(),
        fdb_nhg_drift_counters: rustbgpd_evpn::FdbNhgDriftCounters::default(),
        l3_adoption_counters: rustbgpd_evpn::L3AdoptionCounters::default(),
        single_active_counters: rustbgpd_evpn::SingleActiveCounters::default(),
        foreign_state_counters: rustbgpd_evpn::ForeignStateCounters::default(),
    }
}

#[test]
fn teardown_failure_escalates_when_imet_not_restored() {
    // When the rollback restored IMET, the error is the bare step message.
    let restored = teardown_failure(true, "EVPN segment publish failed");
    assert_eq!(restored.message(), "EVPN segment publish failed");

    assert!(matches!(
        restored,
        DaemonEvpnRuntimeConvergeError::Failed(_)
    ));

    // When the rollback could NOT restore the committed model, the converge
    // reports known divergence so an operator knows live state may need
    // repair/restart.
    let stranded = teardown_failure(false, "EVPN segment publish failed");
    assert!(matches!(
        stranded,
        DaemonEvpnRuntimeConvergeError::KnownDivergence(_)
    ));
    assert!(stranded.message().contains("EVPN segment publish failed"));
    assert!(
        stranded
            .message()
            .contains("tenant teardown was not restored to the committed model"),
        "unexpected message: {}",
        stranded.message()
    );
    assert!(stranded.message().contains("repair/restart"));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "rollback test wires every actor + simulates a mid-teardown state"
)]
async fn runtime_actor_converger_tenant_teardown_rollback_restores_imet_and_models() {
    // Drive the rollback ladder directly: seed a live tenant, simulate a
    // mid-teardown state (IMET withdrawn + segment routes drained), then
    // call rollback_tenant_teardown and assert it re-originates the Type 3
    // IMET and the Type 1/4 segment routes and reports full restoration.
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let deleted_vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
    let deleted_instances = vec![current.instances().get(deleted_vni).cloned().unwrap()];
    let removed_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;

    // Wait for the live tenant's initial origination (IMET + Type 1/4).
    let initial_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        let observed = injects.lock().await.clone();
        let imet = observed
            .iter()
            .filter(|k| matches!(k, rustbgpd_wire::EvpnRouteKey::Imet { .. }))
            .count();
        let es = observed.iter().any(
            |k| matches!(k, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi),
        );
        if imet >= 1 && es {
            break;
        }
        assert!(
            StdInstant::now() < initial_deadline,
            "no initial origination"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Simulate the mid-teardown state: IMET withdrawn + segment drained.
    imet_controller
        .withdraw_instance(deleted_vni, &rib_tx)
        .await;
    let empty_instances = Arc::new(rustbgpd_evpn::EvpnInstanceTable::new());
    let segment_control = segment_handle.runtime_control();
    assert!(segment_control.replace_instances(empty_instances.clone()));
    assert!(segment_control.replace_segments(Arc::new(Vec::new())));
    let drain_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        let drained = withdraws.lock().await.clone();
        let imet = drained
            .iter()
            .any(|k| matches!(k, rustbgpd_wire::EvpnRouteKey::Imet { .. }));
        let es = drained.iter().any(
            |k| matches!(k, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi),
        );
        if imet && es {
            break;
        }
        assert!(
            StdInstant::now() < drain_deadline,
            "mid-teardown drain stalled"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let imet_before = injects
        .lock()
        .await
        .iter()
        .filter(|k| matches!(k, rustbgpd_wire::EvpnRouteKey::Imet { .. }))
        .count();
    let es_before = injects
        .lock()
        .await
        .iter()
        .filter(|k| matches!(k, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi))
        .count();

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    let restored = converger
        .rollback_tenant_teardown(&current, &deleted_instances)
        .await;
    assert!(restored, "rollback should report full IMET restoration");

    // Rollback re-originates the IMET (synchronously) and republishes the
    // committed segment snapshot (which re-originates the Type 4 ES route).
    let restore_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        let observed = injects.lock().await.clone();
        let imet_now = observed
            .iter()
            .filter(|k| matches!(k, rustbgpd_wire::EvpnRouteKey::Imet { .. }))
            .count();
        let es_now = observed
            .iter()
            .filter(
                |k| matches!(k, rustbgpd_wire::EvpnRouteKey::Es { esi, .. } if *esi == removed_esi),
            )
            .count();
        if imet_now > imet_before && es_now > es_before {
            break;
        }
        assert!(
            StdInstant::now() < restore_deadline,
            "rollback did not re-originate IMET + ES (imet {imet_before}->{imet_now}, es {es_before}->{es_now})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    originator_handle.shutdown().await;
    segment_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "wires dataplane + originator + SVI actors and drives a report"
)]
async fn runtime_actor_converger_tenant_teardown_drains_svi_mac() {
    // A multi-element teardown that deletes an advertise_svi_mac L2VNI must
    // drain its SVI MAC (Type 2) through the SVI actor's instance-watch path.
    let current = runtime_model_from_candidate_toml(two_l2vni_one_svi_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(minimal_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let current_ip_vrfs = Arc::new(current.ip_vrfs().clone());
    let svi_mac = rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0x5b]);

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(current_ip_vrfs);
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let (svi_report_tx, svi_report_rx) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(8);
    let svi_handle = evpn_svi::spawn(
        &current_instances,
        rib_tx.clone(),
        svi_report_rx,
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("SVI actor should spawn when an instance advertises its SVI MAC");
    let mut imet_controller = evpn_imet::EvpnImetController::new();
    imet_controller
        .originate_all(current.instances().iter().cloned(), &rib_tx)
        .await;

    // Drive the SVI MAC origination via a Ready dataplane report, then
    // capture the originated Type 2 key.
    svi_report_tx
        .send(svi_dataplane_report(
            100,
            svi_mac,
            current_instances.clone(),
        ))
        .unwrap();
    let svi_deadline = StdInstant::now() + Duration::from_secs(2);
    let svi_key = loop {
        let observed = injects.lock().await.clone();
        if let Some(key) = observed
            .iter()
            .find(|k| matches!(k, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
            .copied()
        {
            break key;
        }
        assert!(
            StdInstant::now() < svi_deadline,
            "SVI actor never originated the SVI MAC; observed {observed:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(imet_controller)),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: Some(svi_handle.runtime_control()),
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    let drain_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if withdraws.lock().await.contains(&svi_key) {
            break;
        }
        assert!(
            StdInstant::now() < drain_deadline,
            "tenant teardown did not withdraw the SVI MAC"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    svi_handle.shutdown().await;
    originator_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

#[tokio::test]
async fn runtime_actor_converger_ethernet_segment_delete_restamps_member_vni_local_macs() {
    let current = runtime_model_from_candidate_toml(two_l2vni_two_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (local_tx, local_rx) = mpsc::channel(8);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    local_tx
        .send(rustbgpd_evpn::LocalMacObservation::Learned {
            vni: rustbgpd_evpn::EvpnInstanceId::new(200).unwrap(),
            mac: rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xdd]),
            ifindex: 20,
        })
        .await
        .unwrap();
    let mac_inject_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < mac_inject_deadline,
            "originator did not originate the VNI 200 segmented local MAC"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };

    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    let drain_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if withdraws
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < drain_deadline,
            "ES delete did not republish the originator model (no local MAC drain observed)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    originator_handle.shutdown().await;
    segment_handle.shutdown().await;
}

/// ADR-0084 decision 3 on the originator side, pinned at the
/// converger: every runtime-model publish carries the LIVE
/// coordinator drained set, so an unrelated runtime apply (here an
/// L2VNI add) committed while an Ethernet Segment is
/// operator-drained must not undrain it — neither the member
/// VNI's local Type 2 nor the segment's Type 1/4 routes may
/// re-originate from the apply.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "full two-actor + drain-primitive wiring per the sibling converger proofs"
)]
async fn runtime_apply_preserves_operator_drain_across_unrelated_l2vni_add() {
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let current_instances = Arc::new(current.instances().clone());
    let drained_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _rib = runtime_converger_rib_recorder(rib_rx, injects.clone(), withdraws.clone());

    let (local_tx, local_rx) = mpsc::channel(8);
    let originator_handle = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &current_instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        evpn_vni_to_esi_map(current.ethernet_segments()),
    )
    .expect("originator should spawn for non-empty current model");
    let segment_handle = evpn_segment::spawn(
        &current_instances,
        current.ethernet_segments().to_vec(),
        rib_tx.clone(),
        None,
        BgpMetrics::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .expect("segment actor should spawn for non-empty ES config");

    // A local MAC on the ES member VNI 100 originates a Type 2.
    local_tx
        .send(rustbgpd_evpn::LocalMacObservation::Learned {
            vni: rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
            mac: rustbgpd_evpn::MacAddress::new([0x02, 0, 0, 0, 0, 0xab]),
            ifindex: 10,
        })
        .await
        .unwrap();
    let mac_inject_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < mac_inject_deadline,
            "originator did not originate the VNI 100 local MAC"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Operator-drain the ES through the shared primitive against
    // the same drain state the converger will read.
    let es_drain = crate::evpn_es_drain::EvpnEsDrainState::default();
    let apply_lock = tokio::sync::Mutex::new(());
    let coordinator = Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::from_model(&current));
    let segment_control = segment_handle.runtime_control();
    let originator_control = originator_handle.runtime_control();
    let outcome = crate::evpn_es_drain::apply_ethernet_segment_drain(
        drained_esi,
        crate::evpn_es_drain::EsDrainReason::Operator,
        true,
        &apply_lock,
        &coordinator,
        &es_drain,
        Some(&segment_control),
        Some(&originator_control),
    )
    .await
    .expect("drain applies against the committed model");
    assert!(outcome.drained && outcome.changed);
    let drain_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        let drained = withdraws.lock().await.clone();
        let macip_withdrawn = drained
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. }));
        let es_withdrawn = drained
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Es { .. }));
        if macip_withdrawn && es_withdrawn {
            break;
        }
        assert!(
            StdInstant::now() < drain_deadline,
            "drain did not withdraw across both actors; withdrew {drained:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let inject_floor = injects.lock().await.len();

    // Unrelated runtime apply: add L2VNI 200. The converger
    // publishes the originator model with `es_drain.snapshot()`.
    let (evpn_instances_tx, _evpn_instances_rx) = watch::channel(current_instances.clone());
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(originator_handle.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: Some(segment_handle.runtime_control()),
        es_drain: es_drain.clone(),
    };
    converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap();

    // The add's IMET origination round-trips the publish.
    let imet_deadline = StdInstant::now() + Duration::from_secs(2);
    loop {
        if injects
            .lock()
            .await
            .iter()
            .any(|key| matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { .. }))
        {
            break;
        }
        assert!(
            StdInstant::now() < imet_deadline,
            "L2VNI add did not originate the new VNI's IMET"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(
        es_drain.snapshot().contains(&drained_esi),
        "the apply must not GC a still-configured drained ES"
    );
    let post = injects.lock().await.clone();
    assert!(
        !post[inject_floor..].iter().any(|key| matches!(
            key,
            rustbgpd_wire::EvpnRouteKey::MacIp { .. }
                | rustbgpd_wire::EvpnRouteKey::Es { .. }
                | rustbgpd_wire::EvpnRouteKey::EadPerEs { .. }
                | rustbgpd_wire::EvpnRouteKey::EadPerEvi { .. }
        )),
        "an unrelated L2VNI add must not undrain the ES (no Type 2 replay, \
             no Type 1/4 re-origination); injected {post:?}"
    );

    originator_handle.shutdown().await;
    segment_handle.shutdown().await;
    dataplane_handle.shutdown().await;
}

/// The drain-GC split-state fix (cross-actor seam audit follow-up to
/// ADR-0084): an ES-delete apply whose Type 2 originator publish
/// fails mid-converge must leave the coordinator's drain state
/// (the gauge / RPC drain-reason source) and the segment actor's
/// drained-set mirror AGREEING — both still drained — and a
/// subsequent bare operator undrain must be a real transition that
/// fans the undrained set out to the actor, not an idempotent no-op
/// against an entry the converge already GC'd.
#[tokio::test]
async fn failed_es_delete_publish_keeps_coordinator_and_actor_drain_agreeing() {
    let current = runtime_model_from_candidate_toml(two_l2vni_two_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(two_l2vni_one_es_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let removed_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let es_drain = crate::evpn_es_drain::EvpnEsDrainState::default();
    let apply_lock = tokio::sync::Mutex::new(());
    let coordinator = Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::from_model(&current));
    let mut probe = evpn_segment::EvpnSegmentControlProbe::new();

    // Operator-drain the ES the apply will delete, through the shared
    // primitive: coordinator state + the segment actor's mirror.
    let outcome = crate::evpn_es_drain::apply_ethernet_segment_drain(
        removed_esi,
        crate::evpn_es_drain::EsDrainReason::Operator,
        true,
        &apply_lock,
        &coordinator,
        &es_drain,
        Some(&probe.control),
        None,
    )
    .await
    .expect("drain applies against the committed model");
    assert!(outcome.drained && outcome.changed);
    assert!(probe.drained_rx.borrow_and_update().contains(&removed_esi));

    // ES delete whose originator publish fails mid-converge (the
    // actor exited) — after the segment actor already received the
    // candidate instance snapshot.
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: None,
        originator: Some(evpn_originator::EvpnOriginatorRuntimeControl::closed_for_test()),
        svi: None,
        l3_originator: None,
        segment: Some(probe.control.clone()),
        es_drain: es_drain.clone(),
    };
    let err = converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap_err();
    assert!(
        err.message()
            .contains("originator runtime control is closed"),
        "expected the originator publish failure; got {err:?}"
    );

    // The invariant: both sides still report the ES drained.
    assert!(
        es_drain.snapshot().contains(&removed_esi),
        "a failed converge must not GC the coordinator's drain entry"
    );
    assert_eq!(
        es_drain.reasons_for(removed_esi),
        std::collections::BTreeSet::from([crate::evpn_es_drain::EsDrainReason::Operator]),
        "the RPC drain-reason source must still report the operator drain"
    );
    assert!(
        probe.drained_rx.borrow_and_update().contains(&removed_esi),
        "the segment actor's drained mirror must still hold the ES"
    );

    // And a bare operator undrain is a real transition that fans out.
    let outcome = crate::evpn_es_drain::apply_ethernet_segment_drain(
        removed_esi,
        crate::evpn_es_drain::EsDrainReason::Operator,
        false,
        &apply_lock,
        &coordinator,
        &es_drain,
        Some(&probe.control),
        None,
    )
    .await
    .expect("undrain applies against the committed model");
    assert!(
        outcome.changed,
        "the undrain after the failed apply must not be an idempotent no-op"
    );
    assert!(!outcome.drained);
    assert!(
        !probe.drained_rx.borrow_and_update().contains(&removed_esi),
        "the undrain must fan the undrained set out to the segment actor"
    );
}

/// The same invariant on the tenant-teardown path: a teardown that
/// would delete a drained ES but fails before completing (here: the
/// Type 2 originator is gone) must leave the coordinator drain state
/// and the segment actor's mirror agreeing (both drained), with a
/// subsequent operator undrain fanning out.
#[tokio::test]
async fn failed_tenant_teardown_keeps_coordinator_and_actor_drain_agreeing() {
    let current = runtime_model_from_candidate_toml(l2vni_one_es_runtime_candidate_toml());
    let candidate = runtime_candidate_from_toml(minimal_runtime_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let drained_esi = rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let es_drain = crate::evpn_es_drain::EvpnEsDrainState::default();
    let apply_lock = tokio::sync::Mutex::new(());
    let coordinator = Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::from_model(&current));
    let mut probe = evpn_segment::EvpnSegmentControlProbe::new();

    let outcome = crate::evpn_es_drain::apply_ethernet_segment_drain(
        drained_esi,
        crate::evpn_es_drain::EsDrainReason::Operator,
        true,
        &apply_lock,
        &coordinator,
        &es_drain,
        Some(&probe.control),
        None,
    )
    .await
    .expect("drain applies against the committed model");
    assert!(outcome.drained && outcome.changed);

    // Open dataplane control so the teardown reaches the originator
    // requirement, which fails (the actor exited).
    let (evpn_instances_tx, _evpn_instances_rx) =
        watch::channel(Arc::new(current.instances().clone()));
    let (ip_vrfs_tx, _ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (bum_enforcement_tx, _bum_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new()));
    let (same_esi_bias_tx, _bias_rx) =
        watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let dataplane_handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: Some(dataplane_handle.runtime_control()),
        originator: Some(evpn_originator::EvpnOriginatorRuntimeControl::closed_for_test()),
        svi: None,
        l3_originator: None,
        segment: Some(probe.control.clone()),
        es_drain: es_drain.clone(),
    };
    let err = converger
        .converge(&current, &candidate, &plan)
        .await
        .unwrap_err();
    assert!(
        err.message()
            .contains("originator runtime control is closed"),
        "expected the originator failure; got {err:?}"
    );

    assert!(
        es_drain.snapshot().contains(&drained_esi),
        "a failed teardown must not GC the coordinator's drain entry"
    );
    assert!(
        probe.drained_rx.borrow_and_update().contains(&drained_esi),
        "the segment actor's drained mirror must still hold the ES"
    );

    let outcome = crate::evpn_es_drain::apply_ethernet_segment_drain(
        drained_esi,
        crate::evpn_es_drain::EsDrainReason::Operator,
        false,
        &apply_lock,
        &coordinator,
        &es_drain,
        Some(&probe.control),
        None,
    )
    .await
    .expect("undrain applies against the committed model");
    assert!(
        outcome.changed,
        "the undrain after the failed teardown must not be an idempotent no-op"
    );
    assert!(
        !probe.drained_rx.borrow_and_update().contains(&drained_esi),
        "the undrain must fan the undrained set out to the segment actor"
    );

    dataplane_handle.shutdown().await;
}

// ---- #268 mixed-candidate decomposition (apply-level) ----

/// Behaves like the real dispatch's validation without actor side
/// effects: accepts exactly the supported primitive shapes (via
/// `validate_supported_plan_shape`), rejects everything else as
/// `Unsupported`, records each accepted plan, and can be scripted to
/// fail the Nth accepted converge with a `Failed` error.
struct ShapeCheckingConverger {
    accepted_plans: Arc<std::sync::Mutex<Vec<rustbgpd_evpn::EvpnRuntimePlan>>>,
    fail_on_accepted_call: Option<usize>,
    /// Whether the injected failure restored the committed model.
    restored: bool,
}

impl ShapeCheckingConverger {
    fn new() -> Self {
        Self {
            accepted_plans: Arc::new(std::sync::Mutex::new(Vec::new())),
            fail_on_accepted_call: None,
            restored: false,
        }
    }

    /// Fail the Nth accepted converge with an unrestored effect.
    fn failing_on(call: usize) -> Self {
        Self {
            fail_on_accepted_call: Some(call),
            ..Self::new()
        }
    }

    /// Fail the Nth accepted converge with a fully compensated (no-effect)
    /// failure, leaving the coordinator idle and its model known.
    fn compensated_failing_on(call: usize) -> Self {
        Self {
            fail_on_accepted_call: Some(call),
            restored: true,
            ..Self::new()
        }
    }
}

impl DaemonEvpnRuntimeConverger for ShapeCheckingConverger {
    fn converge<'a>(
        &'a self,
        current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async move {
            validate_supported_plan_shape(current, candidate, plan)?;
            let call_number = {
                let mut accepted = self.accepted_plans.lock().unwrap();
                accepted.push(plan.clone());
                accepted.len()
            };
            if self.fail_on_accepted_call == Some(call_number) {
                return Err(DaemonEvpnRuntimeConvergeError::step_failure(
                    self.restored,
                    "injected decomposed-step failure",
                    "rollback was not acknowledged",
                ));
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn forwarding_state_evpn_decomposed_commit_survives_later_failure() {
    use rustbgpd_transport::LocalForwardingState;
    use rustbgpd_wire::{Afi, Safi};

    for (baseline_toml, first_toml) in [
        (
            minimal_runtime_candidate_toml(),
            l2vni_runtime_candidate_toml(),
        ),
        (
            l2vni_runtime_candidate_toml(),
            minimal_runtime_candidate_toml(),
        ),
    ] {
        let baseline = load_runtime_test_config(baseline_toml, "baseline");
        let state = Arc::new(crate::forwarding_state::ForwardingState::new(&baseline));
        let model = runtime_candidate_from_toml(baseline_toml);
        let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
            model.instances().clone(),
            model.ip_vrfs().clone(),
            model.ethernet_segments().to_vec(),
        )));
        let first = runtime_candidate_from_toml(first_toml);
        let first_installs = !first.instances().is_empty();
        let second = runtime_candidate_from_toml(two_l2vni_runtime_candidate_toml());
        let plan = coordinator.lock().unwrap().plan_candidate(&second);
        // Exercise two valid executor primitives directly: the first changes
        // the committed role; the second can have effects before failing.
        let steps = crate::evpn_plan_decomposer::DecomposedPlan::from_steps(vec![
            crate::evpn_plan_decomposer::DecomposedStep::new(
                "commit first role change".into(),
                first,
            ),
            crate::evpn_plan_decomposer::DecomposedStep::new(
                "attempt second role change".into(),
                second,
            ),
        ]);
        let converger = ShapeCheckingConverger::failing_on(2);
        let error = apply_decomposed_evpn_runtime_steps(
            steps,
            &plan,
            &coordinator,
            &converger,
            &BTreeSet::new(),
            &BgpMetrics::new(),
            Some(&state),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, GrpcEvpnRuntimeApplyError::Internal(ref message)
            if message.contains("step 2/2"))
        );
        let committed = coordinator.lock().unwrap();
        assert_eq!(committed.model().generation().as_u64(), 2);
        assert_eq!(!committed.model().instances().is_empty(), first_installs);
        assert_eq!(converger.accepted_plans.lock().unwrap().len(), 2);
        assert_eq!(
            state.kernel_families(),
            vec![(Afi::L2Vpn, Safi::Evpn)],
            "a committed removal cannot hide the failed re-add's possible effects"
        );
    }
}

// The #268 maintainer example candidate on top of the committed
// `l2vni_one_es_runtime_candidate_toml()` model: delete the ES,
// redefine its (surviving) member L2VNI 100, and add L2VNI 200.
fn decomposer_mixed_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:101"
route_targets = ["65000:101"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#
}

fn one_es_coordinator() -> Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>> {
    let current = runtime_candidate_from_toml(l2vni_one_es_runtime_candidate_toml());
    Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )))
}

#[tokio::test]
async fn apply_evpn_runtime_mixed_candidate_decomposes_across_generations() {
    let coordinator = one_es_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = ShapeCheckingConverger::new();

    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: decomposer_mixed_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap();

    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    assert!(
        response.message.contains("3 decomposed steps"),
        "message must surface the decomposition: {}",
        response.message
    );
    assert!(
        response.message.contains("generations 2..=4"),
        "message must name the N committed generations: {}",
        response.message
    );
    assert_eq!(response.runtime.unwrap().generation, 4);

    // The converger saw the mixed whole (rejected, not recorded) and
    // then exactly the ordered primitive steps: deletes, redefine, add.
    let accepted = converger.accepted_plans.lock().unwrap();
    assert_eq!(accepted.len(), 3, "three primitive converges expected");
    assert_eq!(accepted[0].ethernet_segments.deleted.len(), 1);
    assert!(!accepted[0].evpn_instances.has_changes());
    assert_eq!(accepted[1].evpn_instances.redefined, vec![100]);
    assert_eq!(accepted[1].evpn_instances.added.len(), 0);
    assert_eq!(accepted[2].evpn_instances.added, vec![200]);
    assert_eq!(accepted[2].evpn_instances.redefined.len(), 0);

    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 4);
    assert_eq!(
        guard.model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle
    );
    assert_eq!(guard.model().ethernet_segments().len(), 0);
    assert_eq!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .rd
            .to_string(),
        "65000:101"
    );
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
            .is_some()
    );
}

#[tokio::test]
async fn apply_evpn_runtime_ip_vrf_redefines_keeps_peak_live_candidates_constant() {
    use std::fmt::Write as _;

    let build_toml = |count: usize, rt_suffix: u32| {
        let mut toml = String::from(
            "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
             [global.telemetry]\nlog_format = \"json\"\n",
        );
        for i in 0..count {
            let vni = 5000 + i;
            let table = 100 + i;
            let _ = writeln!(
                toml,
                "\n[[evpn_ip_vrfs]]\n\
                 name = \"tenant-{i:04}\"\n\
                 vni = {vni}\n\
                 rd = \"65000:{vni}\"\n\
                 route_targets = [\"65000:{rt_suffix}\"]\n\
                 local_vtep_ip = \"10.0.0.1\"\n\
                 router_mac = \"02:00:00:00:{:02x}:{:02x}\"\n\
                 vrf_device = \"vrf-{i:04}\"\n\
                 l3vxlan_device = \"vxlan{vni}\"\n\
                 table_id = {table}",
                (i >> 8) & 0xff,
                i & 0xff
            );
        }
        toml
    };

    let run_scale = |count: usize| async move {
        let current = runtime_candidate_from_toml(&build_toml(count, 1));
        let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
            current.instances().clone(),
            current.ip_vrfs().clone(),
            current.ethernet_segments().to_vec(),
        )));
        let apply_lock = tokio::sync::Mutex::new(());
        let converger = ShapeCheckingConverger::new();

        crate::evpn_plan_decomposer::reset_peak_live_decomposed_steps();
        let response = apply_evpn_runtime_request(
            &proto::ApplyEvpnRuntimeRequest {
                candidate_toml: build_toml(count, 2),
                validate_only: false,
            },
            coordinator.as_ref(),
            &apply_lock,
            &converger,
        )
        .await
        .expect("bulk IP-VRF route-target redefines must commit");
        let peak = crate::evpn_plan_decomposer::peak_live_decomposed_steps();

        assert_eq!(
            response.outcome,
            proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
        );
        assert_eq!(
            converger.accepted_plans.lock().unwrap().len(),
            count,
            "all {count} primitive IP-VRF redefine steps must converge"
        );
        assert_eq!(
            response.runtime.unwrap().generation,
            (count as u64) + 1,
            "each decomposed step commits one runtime generation"
        );
        peak
    };

    let peak_16 = run_scale(16).await;
    let peak_64 = run_scale(64).await;
    assert!(
        (1..=2).contains(&peak_16),
        "16 IP-VRF redefines held {peak_16} live decomposed candidates simultaneously (expected 1..=2)"
    );
    assert!(
        (1..=2).contains(&peak_64),
        "64 IP-VRF redefines held {peak_64} live decomposed candidates simultaneously (expected 1..=2)"
    );
    assert_eq!(
        peak_64, peak_16,
        "peak live decomposed candidates must stay constant from 16 ({peak_16}) to 64 ({peak_64}) redefines"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_decomposed_mid_sequence_failure_is_fail_stop_and_recoverable() {
    let coordinator = one_es_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    // Accepted call 2 = decomposed step 2 (the L2VNI redefine).
    let converger = ShapeCheckingConverger::failing_on(2);

    let error = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: decomposer_mixed_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap_err();

    let GrpcEvpnRuntimeApplyError::Internal(message) = error else {
        panic!("expected Internal, got: {error:?}");
    };
    assert!(
        message.contains("decomposed step 2/3"),
        "must name the failed step: {message}"
    );
    assert!(
        message.contains("generations [2]"),
        "must name the generations committed by earlier steps: {message}"
    );
    assert!(
        message.contains("no cross-step rollback"),
        "must state fail-stop semantics: {message}"
    );
    assert!(
        message.contains("repair it or restart"),
        "must carry the recovery instruction: {message}"
    );

    {
        let guard = coordinator.lock().unwrap();
        // Step 1 (the ES delete) committed generation 2 and stays
        // committed; the failed step pins the model.
        assert_eq!(guard.model().generation().as_u64(), 2);
        assert_eq!(guard.model().ethernet_segments().len(), 0);
        assert_eq!(
            guard.model().mutation_state(),
            rustbgpd_evpn::EvpnRuntimeMutationState::Failed
        );
        assert_eq!(
            guard.model().lifecycle(),
            rustbgpd_evpn::EvpnRuntimeLifecycle::Degraded
        );
        // The redefine never published: VNI 100 keeps the committed RD.
        assert_eq!(
            guard
                .model()
                .instances()
                .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
                .unwrap()
                .rd
                .to_string(),
            "65000:100"
        );
    }

    // Recovery: re-apply the same candidate with a healthy converger —
    // the remainder replans from the committed model (redefine + add is
    // a supported L2VNI-mixed shape) and converges.
    let healthy = ShapeCheckingConverger::new();
    let response = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: decomposer_mixed_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &healthy,
    )
    .await
    .unwrap();
    assert_eq!(
        response.outcome,
        proto::EvpnRuntimeApplyOutcome::EvpnRuntimeApplyCommitted as i32
    );
    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 3);
    assert_eq!(
        guard.model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle
    );
    assert_eq!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .rd
            .to_string(),
        "65000:101"
    );
    assert!(
        guard
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
            .is_some()
    );
}

// LAN-215 #10: a mid-sequence decomposed fail-stop must bump the
// observability counter exactly once (it pins mutation_state=Failed).
#[tokio::test]
async fn apply_evpn_runtime_decomposed_fail_stop_increments_metric() {
    use prometheus::Encoder;

    let coordinator = one_es_coordinator();
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = ShapeCheckingConverger::failing_on(2);
    let metrics = BgpMetrics::new();

    let error = apply_evpn_runtime_request_with_metrics(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml: decomposer_mixed_candidate_toml().to_string(),
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
        &metrics,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, GrpcEvpnRuntimeApplyError::Internal(_)));

    let encoder = prometheus::TextEncoder::new();
    let mut buf = Vec::new();
    encoder
        .encode(&metrics.registry().gather(), &mut buf)
        .unwrap();
    let text = String::from_utf8(buf).unwrap();
    assert!(
        text.contains("evpn_runtime_decomposed_fail_stops_total 1"),
        "fail-stop must bump the counter exactly once: {text}"
    );
}

#[tokio::test]
async fn apply_evpn_runtime_undecomposable_mixed_fails_closed_without_commit() {
    // L2VNI add mixed with an IP-VRF identity (L3VNI) redefine: the
    // precondition must fail the whole candidate closed, naming the
    // offending step, with no generation advance and no pinning.
    let current = runtime_candidate_from_toml(ip_vrf_runtime_candidate_toml());
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        current.instances().clone(),
        current.ip_vrfs().clone(),
        current.ethernet_segments().to_vec(),
    )));
    let apply_lock = tokio::sync::Mutex::new(());
    let converger = ShapeCheckingConverger::new();

    let mut candidate_toml = ip_vrf_redefined_l3vni_runtime_candidate_toml().to_string();
    candidate_toml.push_str(
        r#"
[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#,
    );

    let error = apply_evpn_runtime_request(
        &proto::ApplyEvpnRuntimeRequest {
            candidate_toml,
            validate_only: false,
        },
        coordinator.as_ref(),
        &apply_lock,
        &converger,
    )
    .await
    .unwrap_err();

    let GrpcEvpnRuntimeApplyError::FailedPrecondition(message) = error else {
        panic!("expected FailedPrecondition, got: {error:?}");
    };
    assert!(
        message.contains("does not decompose"),
        "must fail as a decomposition precondition: {message}"
    );
    assert!(
        message.contains("restart-required by design"),
        "must carry today's identity-redefine error: {message}"
    );
    assert!(
        message.contains("generation 1 remains committed"),
        "nothing may commit: {message}"
    );

    let guard = coordinator.lock().unwrap();
    assert_eq!(guard.model().generation().as_u64(), 1);
    assert_eq!(
        guard.model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
        "an unsupported candidate must not pin/degrade the runtime"
    );
}

#[tokio::test]
async fn reload_undecomposable_candidate_stays_preflight() {
    let baseline = load_runtime_test_config(ip_vrf_runtime_candidate_toml(), "test baseline");
    let mut candidate_toml = ip_vrf_redefined_l3vni_runtime_candidate_toml().to_string();
    candidate_toml.push_str(
        r#"
[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#,
    );
    let candidate = load_runtime_test_config(&candidate_toml, "test candidate");
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        baseline.resolve_evpn_instances().unwrap(),
        baseline.resolve_evpn_ip_vrfs().unwrap(),
        baseline.resolve_ethernet_segments().unwrap(),
    )));
    let reload_apply = EvpnRuntimeReloadApply::new(
        coordinator,
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(ShapeCheckingConverger::new()),
        baseline,
    );
    let mutation_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let phase = mutation_started.clone();

    let attempt = reload_apply
        .apply_config_if_changed(
            &candidate,
            |_, _| true,
            false,
            move || phase.store(true, std::sync::atomic::Ordering::SeqCst),
        )
        .await;

    assert!(matches!(
        attempt.terminal,
        EvpnRuntimeReloadTerminal::RejectedNoEffect(_)
    ));
    assert!(
        !mutation_started.load(std::sync::atomic::Ordering::SeqCst),
        "rejected candidate must remain preflight"
    );
}

/// One Ethernet Segment over the given L2VNIs, keyed by `esi` (a literal or
/// `auto-lacp` on `bond0`), with an RFC 9785 preference.
fn es_reclassify_toml(esi: &str, vnis: &[u32], members: &[u32], df_preference: u32) -> String {
    use std::fmt::Write as _;
    let mut toml = "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
                    [global.telemetry]\nlog_format = \"json\"\n"
        .to_string();
    for vni in vnis {
        let _ = write!(
            toml,
            "\n[[evpn_instances]]\nvni = {vni}\nrd = \"65000:{vni}\"\n\
             route_targets = [\"65000:{vni}\"]\nlocal_vtep_ip = \"10.0.0.1\"\n"
        );
    }
    let _ = write!(
        toml,
        "\n[[ethernet_segments]]\nesi = \"{esi}\"\ninterface = \"bond0\"\n\
         member_vnis = {members:?}\noriginator_ip = \"10.0.0.1\"\n\
         df_algorithm = \"highest-preference\"\ndf_preference = {df_preference}\n"
    );
    toml
}

/// SIGHUP classification (`diff_config`, the `rustbgpd --diff` and
/// `DiffRuntimeConfig` view) must agree with the live apply for an edit to a
/// READY `auto-lacp` segment, as it does for the same edit to an explicit
/// ESI. Classification has no live readiness table; the live apply resolves
/// through the probe's table.
#[tokio::test]
async fn sighup_classification_matches_live_apply_for_ready_auto_lacp_segment() {
    // (edit, baseline (vnis, members, pref), candidate (vnis, members, pref))
    type Segment<'a> = (&'a [u32], &'a [u32], u32);
    let derived =
        rustbgpd_wire::EthernetSegmentIdentifier::new([1, 2, 0x11, 0, 0, 0, 0, 1, 0xc1, 0]);
    let cases: [(&str, Segment, Segment); 2] = [
        // A supported single-segment redefine.
        (
            "df_preference",
            (&[100], &[100], 100),
            (&[100], &[100], 200),
        ),
        // Membership moved onto a VNI the same reload adds: the redefine
        // step would leave the segment memberless, so it fails closed.
        (
            "members onto added VNI",
            (&[100], &[100], 100),
            (&[100, 300], &[300], 100),
        ),
    ];
    for (edit, (bv, bm, bp), (cv, cm, cp)) in cases {
        for esi in ["00:11:22:33:44:55:66:77:88:99", "auto-lacp"] {
            let baseline = load_runtime_test_config(&es_reclassify_toml(esi, bv, bm, bp), "base");
            let candidate = load_runtime_test_config(&es_reclassify_toml(esi, cv, cm, cp), "cand");
            let esis = crate::config::AutoLacpEsis::default();
            esis.replace(BTreeMap::from([("bond0".to_string(), derived)]));
            let segments = baseline.resolve_ethernet_segments_with(&esis).unwrap();
            assert_eq!(segments.len(), 1, "{edit}/{esi}: the segment is ready");
            let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
                baseline.resolve_evpn_instances().unwrap(),
                baseline.resolve_evpn_ip_vrfs().unwrap(),
                segments,
            )));
            let apply = EvpnRuntimeReloadApply::new(
                coordinator,
                Arc::new(tokio::sync::Mutex::new(())),
                Arc::new(TestRuntimeConverger::ok()),
                baseline.clone(),
            )
            .with_auto_lacp_esis(esis);
            let attempt = apply
                .apply_config_if_changed(&candidate, evpn_runtime_changed_for_test, false, || {})
                .await;
            let live_rejected = match attempt.terminal {
                EvpnRuntimeReloadTerminal::Applied(_) => false,
                EvpnRuntimeReloadTerminal::RejectedNoEffect(_) => true,
                other => panic!("{edit}/{esi}: unexpected live terminal {other:?}"),
            };
            let class = crate::config::diff_config(&baseline, &candidate).evpn_runtime_change_class;
            assert_eq!(
                class == crate::config::EvpnRuntimeChangeClass::RestartRequired,
                live_rejected,
                "{edit}/{esi}: classified {class:?} but the live apply rejected={live_rejected}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Converge failure classes (no effect, compensated, not restored) and the
// ApplyEvpnRuntime status each one maps to.
// ---------------------------------------------------------------------------

/// One scripted RIB reply; `None` drops the reply unanswered.
type RibScript = Box<dyn FnMut() -> Option<Result<(), RibCommandError>> + Send>;

/// RIB stand-in whose Type 3 inject / withdraw replies come from `inject` and
/// `withdraw`, so a test can reject or drop a step's reply, or close an actor
/// at that step.
fn scripted_imet_rib(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    mut inject: RibScript,
    mut withdraw: RibScript,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (events_tx, _) = broadcast::channel(16);
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                RibUpdate::QueryEvpnRoutes { reply, .. }
                | RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { reply, .. } => {
                    if let Some(result) = inject() {
                        let _ = reply.send(result);
                    }
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    if let Some(result) = withdraw() {
                        let _ = reply.send(result);
                    }
                }
                _ => {}
            }
        }
    })
}

fn ack() -> RibScript {
    Box::new(|| Some(Ok(())))
}

/// A dataplane control backed by watch channels the test owns, plus the
/// receiver for its instance snapshots: dropping it closes the actor.
fn owned_dataplane(
    instances: Arc<rustbgpd_evpn::EvpnInstanceTable>,
) -> (
    evpn_dataplane::EvpnDataplaneHandle,
    watch::Receiver<Arc<rustbgpd_evpn::EvpnInstanceTable>>,
    watch::Receiver<Arc<rustbgpd_evpn::IpVrfTable>>,
) {
    let (evpn_instances_tx, instances_rx) = watch::channel(instances);
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(rustbgpd_evpn::IpVrfTable::new()));
    let (report_tx, _) = broadcast::channel::<rustbgpd_evpn::DataplaneReport>(1);
    let handle = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: tokio_util::sync::CancellationToken::new(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx: watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new())).0,
        same_esi_bias_tx: watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new())).0,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    (handle, instances_rx, ip_vrfs_rx)
}

/// Apply `candidate_toml` over `baseline_toml` through the gRPC apply path
/// with a live Type 2 originator and the given dataplane, IMET controller
/// and RIB. Returns the apply error and the coordinator.
async fn apply_l2vni_class_case(
    baseline_toml: &str,
    candidate_toml: &str,
    rib_tx: mpsc::Sender<RibUpdate>,
    dataplane: &evpn_dataplane::EvpnDataplaneHandle,
    imet_controller: Arc<tokio::sync::Mutex<evpn_imet::EvpnImetController>>,
) -> (
    GrpcEvpnRuntimeApplyError,
    Arc<Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
) {
    let baseline = load_runtime_test_config(baseline_toml, "baseline");
    let candidate = load_runtime_test_config(candidate_toml, "candidate");
    let coordinator = coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
    let instances = Arc::new(baseline.resolve_evpn_instances().unwrap());
    let (_local_tx, local_rx) = mpsc::channel(1);
    let originator = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        tokio_util::sync::CancellationToken::new(),
        Arc::default(),
    )
    .expect("originator spawns for a non-empty instance table");
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller,
        dataplane: Some(dataplane.runtime_control()),
        originator: Some(originator.runtime_control()),
        svi: None,
        l3_originator: None,
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(converger),
        baseline,
    );
    let error = apply
        .apply_candidate_config(&candidate, false)
        .await
        .expect_err("the converge fails");
    originator.shutdown().await;
    (error, coordinator)
}

#[tokio::test]
async fn converge_failure_with_no_effect_is_failed_precondition() {
    // The first side effect of an L2VNI add is its Type 3 IMET; the RIB
    // rejects it, so nothing was published.
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = scripted_imet_rib(
        rib_rx,
        Box::new(|| Some(Err(RibCommandError::internal("inject rejected")))),
        ack(),
    );
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let committed = Arc::new(current.instances().clone());
    let (dataplane, instances_rx, _ip_vrfs_rx) = owned_dataplane(committed.clone());

    let (error, coordinator) = apply_l2vni_class_case(
        l2vni_runtime_candidate_toml(),
        two_l2vni_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
    )
    .await;

    let GrpcEvpnRuntimeApplyError::FailedPrecondition(message) = &error else {
        panic!("a no-effect failure is FAILED_PRECONDITION, got {error:?}");
    };
    assert!(message.contains("IMET origination failed"), "{message}");
    assert!(!message.contains("not restored"), "{message}");
    assert_eq!(**instances_rx.borrow(), *committed);
    assert_eq!(
        coordinator.lock().unwrap().model().generation(),
        current.generation()
    );
}

#[tokio::test]
async fn converge_failure_with_unacknowledged_first_step_is_internal() {
    // The IMET inject reply never arrives: the route may be installed, so
    // the failure cannot claim no effect.
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let held = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _rib = tokio::spawn({
        let held = held.clone();
        async move {
            let mut rib_rx = rib_rx;
            let (events_tx, _) = broadcast::channel(16);
            while let Some(msg) = rib_rx.recv().await {
                match msg {
                    RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                        let _ = reply.send(events_tx.subscribe());
                    }
                    RibUpdate::QueryEvpnRoutes { reply, .. }
                    | RibUpdate::QueryEvpnRemoteMacs { reply } => {
                        let _ = reply.send(vec![]);
                    }
                    // Hold the reply open past the acknowledgement timeout.
                    RibUpdate::InjectEvpn { reply, .. } => held.lock().unwrap().push(reply),
                    _ => {}
                }
            }
        }
    });
    tokio::time::pause();
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let (dataplane, _instances_rx, _ip_vrfs_rx) =
        owned_dataplane(Arc::new(current.instances().clone()));

    let (error, _) = apply_l2vni_class_case(
        l2vni_runtime_candidate_toml(),
        two_l2vni_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
    )
    .await;

    let GrpcEvpnRuntimeApplyError::Internal(message) = &error else {
        panic!("an unacknowledged step is known divergence, got {error:?}");
    };
    assert!(message.contains("not restored"), "{message}");
    assert_eq!(held.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn converge_rollback_withdraws_imet_applied_after_ack_timeout() {
    // A backlogged RIB applies the added VNI's Type 3 inject only after the
    // ack timed out. The add's rollback must withdraw that route; an untracked
    // timed-out inject left it installed after the VNI was rolled back.
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let installed = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    let _rib = tokio::spawn({
        let installed = installed.clone();
        async move {
            let mut rib_rx = rib_rx;
            let (events_tx, _) = broadcast::channel(16);
            while let Some(msg) = rib_rx.recv().await {
                match msg {
                    RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                        let _ = reply.send(events_tx.subscribe());
                    }
                    RibUpdate::QueryEvpnRoutes { reply, .. }
                    | RibUpdate::QueryEvpnRemoteMacs { reply } => {
                        let _ = reply.send(vec![]);
                    }
                    RibUpdate::InjectEvpn { route, reply, .. } => {
                        // Under paused time this resumes only after the
                        // caller's ack wait has expired.
                        tokio::time::sleep(
                            crate::evpn_ack::RIB_ACK_TIMEOUT + Duration::from_secs(1),
                        )
                        .await;
                        installed.lock().unwrap().insert(route.key());
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { key, reply, .. } => {
                        let result = if installed.lock().unwrap().remove(&key) {
                            Ok(())
                        } else {
                            Err(RibCommandError::not_found("EVPN route key not found"))
                        };
                        let _ = reply.send(result);
                    }
                    _ => {}
                }
            }
        }
    });
    tokio::time::pause();
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let (dataplane, _instances_rx, _ip_vrfs_rx) =
        owned_dataplane(Arc::new(current.instances().clone()));
    let imet = Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));

    let (error, _) = apply_l2vni_class_case(
        l2vni_runtime_candidate_toml(),
        two_l2vni_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        imet.clone(),
    )
    .await;

    let GrpcEvpnRuntimeApplyError::Internal(message) = &error else {
        panic!("an unacknowledged step is known divergence, got {error:?}");
    };
    assert!(message.contains("RibUnavailable"), "{message}");
    assert!(
        installed.lock().unwrap().is_empty(),
        "the rollback must withdraw the late-applied Type 3"
    );
    assert!(imet.lock().await.is_empty());
}

#[tokio::test]
async fn converge_failure_with_dropped_imet_reply_is_internal() {
    // The RIB drops the IMET inject reply: the route may or may not be
    // installed, so the add is known divergence, not a success. The rollback
    // withdraws the tracked key so a retry re-injects instead of
    // short-circuiting on `AlreadyOriginated`.
    let withdrawn = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = scripted_imet_rib(
        rib_rx,
        Box::new(|| None),
        Box::new({
            let withdrawn = withdrawn.clone();
            move || {
                withdrawn.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Ok(()))
            }
        }),
    );
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let committed = Arc::new(current.instances().clone());
    let (dataplane, instances_rx, _ip_vrfs_rx) = owned_dataplane(committed.clone());
    let imet = Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));

    let (error, coordinator) = apply_l2vni_class_case(
        l2vni_runtime_candidate_toml(),
        two_l2vni_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        imet.clone(),
    )
    .await;

    let GrpcEvpnRuntimeApplyError::Internal(message) = &error else {
        panic!("a dropped IMET reply is known divergence, got {error:?}");
    };
    assert!(message.contains("ReplyDropped"), "{message}");
    assert!(message.contains("not restored"), "{message}");
    assert_eq!(**instances_rx.borrow(), *committed);
    assert_eq!(
        withdrawn.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the rollback withdrew the unacknowledged IMET key"
    );
    assert_eq!(
        imet.lock()
            .await
            .originated_key(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap()),
        None
    );
    assert_eq!(
        coordinator.lock().unwrap().model().generation(),
        current.generation()
    );
}

#[tokio::test]
async fn converge_rollback_with_dropped_imet_reply_is_internal() {
    // A VNI 100 redefine withdraws the committed Type 3, the RIB rejects the
    // new one, and the rollback's re-origination of the committed route has
    // its reply dropped. That restore is unproven, so the failure is known
    // divergence rather than a compensated FAILED_PRECONDITION.
    let mut injects = 0_u32;
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = scripted_imet_rib(
        rib_rx,
        Box::new(move || {
            injects += 1;
            match injects {
                1 => Some(Ok(())),
                2 => Some(Err(RibCommandError::internal("inject rejected"))),
                _ => None,
            }
        }),
        ack(),
    );
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let (dataplane, _instances_rx, _ip_vrfs_rx) =
        owned_dataplane(Arc::new(current.instances().clone()));
    // VNI 100's committed Type 3 is live (first inject, acknowledged).
    let imet = Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));
    let committed_100 = current
        .instances()
        .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
        .unwrap()
        .clone();
    assert!(matches!(
        imet.lock()
            .await
            .originate_instance(committed_100, &rib_tx)
            .await,
        evpn_imet::ImetOriginateOutcome::Originated { .. }
    ));

    let (error, coordinator) = apply_l2vni_class_case(
        two_l2vni_runtime_candidate_toml(),
        two_l2vni_one_redefined_l2vni_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        imet,
    )
    .await;

    let GrpcEvpnRuntimeApplyError::Internal(message) = &error else {
        panic!("an unproven IMET restore is known divergence, got {error:?}");
    };
    assert!(
        message.contains("IMET origination failed for redefined L2VNI 100"),
        "{message}"
    );
    assert!(message.contains("was not restored"), "{message}");
    assert_eq!(
        coordinator.lock().unwrap().model().generation(),
        current.generation()
    );
}

#[tokio::test]
async fn converge_failure_fully_compensated_is_failed_precondition() {
    // The IMET inject succeeds, then the dataplane exits before its
    // publish. The rollback withdraws the IMET; the closed dataplane never
    // received the candidate, so the committed model holds everywhere.
    let current = runtime_model_from_candidate_toml(l2vni_runtime_candidate_toml());
    let committed = Arc::new(current.instances().clone());
    let (dataplane, instances_rx, _ip_vrfs_rx) = owned_dataplane(committed.clone());
    let mut closing = Some(instances_rx);
    let withdrawn = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = scripted_imet_rib(
        rib_rx,
        Box::new(move || {
            drop(closing.take());
            Some(Ok(()))
        }),
        Box::new({
            let withdrawn = withdrawn.clone();
            move || {
                withdrawn.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Ok(()))
            }
        }),
    );

    let (error, coordinator) = apply_l2vni_class_case(
        l2vni_runtime_candidate_toml(),
        two_l2vni_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
    )
    .await;

    let GrpcEvpnRuntimeApplyError::FailedPrecondition(message) = &error else {
        panic!("a fully compensated failure is FAILED_PRECONDITION, got {error:?}");
    };
    assert!(
        message.contains("EVPN dataplane runtime model publish failed"),
        "{message}"
    );
    assert!(!message.contains("not restored"), "{message}");
    assert_eq!(
        withdrawn.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the rollback withdrew the IMET it originated"
    );
    assert_eq!(
        coordinator.lock().unwrap().model().generation(),
        current.generation()
    );
}

#[tokio::test]
async fn converge_failure_not_restored_is_internal() {
    // An L2VNI delete publishes the candidate to the dataplane, then the
    // IMET withdraw is rejected and the dataplane exits holding the
    // candidate. The rollback cannot reach it, so the failure is known
    // divergence, not a no-effect refusal.
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let (dataplane, instances_rx, _ip_vrfs_rx) =
        owned_dataplane(Arc::new(current.instances().clone()));
    let mut closing = Some(instances_rx);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = scripted_imet_rib(
        rib_rx,
        ack(),
        Box::new(move || {
            drop(closing.take());
            Some(Err(RibCommandError::internal("withdraw rejected")))
        }),
    );
    // VNI 200's committed Type 3 is live, so the delete must withdraw it.
    let imet = Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));
    let deleted = current
        .instances()
        .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
        .unwrap()
        .clone();
    assert!(matches!(
        imet.lock().await.originate_instance(deleted, &rib_tx).await,
        evpn_imet::ImetOriginateOutcome::Originated { .. }
    ));

    let (error, coordinator) = apply_l2vni_class_case(
        two_l2vni_runtime_candidate_toml(),
        l2vni_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        imet,
    )
    .await;

    let GrpcEvpnRuntimeApplyError::Internal(message) = &error else {
        panic!("an unrestored failure is INTERNAL, got {error:?}");
    };
    assert!(message.contains("IMET withdrawal failed"), "{message}");
    assert!(
        message.contains("not restored to the committed model"),
        "{message}"
    );
    assert_eq!(
        coordinator.lock().unwrap().model().mutation_state(),
        rustbgpd_evpn::EvpnRuntimeMutationState::Failed
    );
}

/// Converger whose every converge leaves an effect it could not restore.
struct DivergentConverger;

impl DaemonEvpnRuntimeConverger for DivergentConverger {
    fn converge<'a>(
        &'a self,
        _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async {
            Err(DaemonEvpnRuntimeConvergeError::step_failure(
                false,
                "EVPN segment runtime model publish failed",
                "EVPN runtime state was not restored to the committed model",
            ))
        })
    }
}

#[tokio::test]
async fn divergent_decomposed_step_is_internal_without_config_fix_guidance() {
    let coordinator = one_es_coordinator();
    let current = coordinator.lock().unwrap().model().clone();
    let candidate = runtime_candidate_from_toml(decomposer_mixed_candidate_toml());
    let plan = current.plan_candidate(&candidate);
    let steps =
        crate::evpn_plan_decomposer::decompose_evpn_runtime_candidate(&current, &candidate, &plan)
            .expect("the mixed candidate decomposes");

    let error = apply_decomposed_evpn_runtime_steps(
        steps,
        &plan,
        &coordinator,
        &DivergentConverger,
        &BTreeSet::new(),
        &BgpMetrics::new(),
        None,
    )
    .await
    .unwrap_err();

    let GrpcEvpnRuntimeApplyError::Internal(message) = &error else {
        panic!("a divergent decomposed step is INTERNAL, got {error:?}");
    };
    assert!(message.contains("decomposed step 1/3"), "{message}");
    assert!(message.contains("not restored"), "{message}");
    assert!(message.contains("repair it or restart"), "{message}");
    assert!(!message.contains("re-SIGHUP"), "{message}");
}

/// Converger that fails every converge with `error` and records whether
/// the apply undid its link-drain seed.
struct SeedTrackingConverger {
    error: DaemonEvpnRuntimeConvergeError,
    restored: std::sync::atomic::AtomicBool,
}

impl DaemonEvpnRuntimeConverger for SeedTrackingConverger {
    fn converge<'a>(
        &'a self,
        _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        let error = self.error.clone();
        Box::pin(async move { Err(error) })
    }

    fn seed_link_drain(
        &self,
        esis: &BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>,
    ) -> Option<Arc<crate::evpn_es_drain::EsDrainReasonMap>> {
        (!esis.is_empty()).then(Arc::default)
    }

    fn restore_link_drain(&self, _prior: Arc<crate::evpn_es_drain::EsDrainReasonMap>) {
        self.restored
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test]
async fn link_drain_seed_is_undone_only_after_a_no_effect_failure() {
    // A bound segment add is seeded link-drained before the converge. A
    // compensated failure undoes the seed; a known divergence may have left
    // the candidate segment published, so it keeps the seed.
    let bound_toml = format!(
        "{}interface = \"bond0\"\n",
        two_l2vni_two_es_runtime_candidate_toml()
    );
    let cases = [
        (
            DaemonEvpnRuntimeConvergeError::failed("EVPN segment runtime model publish failed"),
            true,
        ),
        (
            DaemonEvpnRuntimeConvergeError::step_failure(
                false,
                "EVPN segment runtime model publish failed",
                "EVPN runtime state was not restored to the committed model",
            ),
            false,
        ),
    ];
    for (error, undone) in cases {
        let baseline =
            load_runtime_test_config(two_l2vni_one_es_runtime_candidate_toml(), "baseline");
        let candidate = load_runtime_test_config(&bound_toml, "candidate");
        let coordinator =
            coordinator_from_config(&baseline, &crate::config::AutoLacpEsis::default());
        let converger = Arc::new(SeedTrackingConverger {
            error: error.clone(),
            restored: std::sync::atomic::AtomicBool::new(false),
        });
        let (bindings_tx, _bindings_rx) =
            watch::channel(crate::evpn_es_link_drain::EsLinkBindings::default());
        let apply = EvpnRuntimeReloadApply::new(
            coordinator,
            Arc::new(tokio::sync::Mutex::new(())),
            converger.clone(),
            baseline,
        )
        .with_es_link_bindings_publisher(Arc::new(bindings_tx));

        apply
            .apply_candidate_config(&candidate, false)
            .await
            .expect_err("the converge fails");

        assert_eq!(
            converger.restored.load(std::sync::atomic::Ordering::SeqCst),
            undone,
            "{error:?}"
        );
    }
}

#[test]
fn restore_watch_counts_a_receiver_closing_during_the_rollback_as_unrestored() {
    let committed = Arc::new(1_u32);
    let candidate = Arc::new(2_u32);

    // The actor took the candidate, then exits while the rollback is
    // published: it cannot consume the committed value, so not restored.
    let (tx, rx) = watch::channel(committed.clone());
    tx.send_replace(candidate.clone());
    let mut closing = Some(rx);
    assert!(!restore_watch_with(&tx, committed.clone(), || drop(
        closing.take()
    )));

    // Still attached after the publish: it observes the committed value.
    let (tx, _rx) = watch::channel(candidate.clone());
    assert!(restore_watch(&tx, committed.clone()));

    // Closed before the rollback: restored only if the candidate never
    // replaced the committed value.
    let (tx, rx) = watch::channel(committed.clone());
    drop(rx);
    assert!(restore_watch(&tx, committed.clone()));
    let (tx, rx) = watch::channel(candidate);
    drop(rx);
    assert!(!restore_watch(&tx, committed));
}

fn two_l2vni_redefine_100_add_300_runtime_candidate_toml() -> &'static str {
    r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:101"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#
}

#[derive(Clone, Copy, Debug)]
enum FirstWithdraw {
    Reject,
    DropReply,
}

/// Mixed L2VNI update (add 300, redefine 100) whose redefine withdraw of the
/// committed VNI 100 route fails as `first_withdraw`. Returns the apply
/// error and the Type 3 injects and withdraws sent after setup.
async fn mixed_redefine_withdraw_failure(
    first_withdraw: FirstWithdraw,
) -> (GrpcEvpnRuntimeApplyError, usize, usize) {
    let current = runtime_model_from_candidate_toml(two_l2vni_runtime_candidate_toml());
    let (dataplane, _instances_rx, _ip_vrfs_rx) =
        owned_dataplane(Arc::new(current.instances().clone()));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let injects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let withdraws = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let _rib = tokio::spawn({
        let (armed, injects, withdraws) = (armed.clone(), injects.clone(), withdraws.clone());
        async move {
            let mut rib_rx = rib_rx;
            let (events_tx, _) = broadcast::channel(16);
            while let Some(msg) = rib_rx.recv().await {
                let counting = armed.load(std::sync::atomic::Ordering::SeqCst);
                match msg {
                    RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                        let _ = reply.send(events_tx.subscribe());
                    }
                    RibUpdate::QueryEvpnRoutes { reply, .. }
                    | RibUpdate::QueryEvpnRemoteMacs { reply } => {
                        let _ = reply.send(vec![]);
                    }
                    RibUpdate::InjectEvpn { reply, .. } => {
                        if counting {
                            injects.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { reply, .. } => {
                        let first = counting
                            && withdraws.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                        match (first, first_withdraw) {
                            (true, FirstWithdraw::Reject) => {
                                let _ =
                                    reply.send(Err(RibCommandError::internal("withdraw rejected")));
                            }
                            (true, FirstWithdraw::DropReply) => drop(reply),
                            (false, _) => {
                                let _ = reply.send(Ok(()));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    });
    // The committed Type 3 routes for VNI 100 and 200 are live.
    let imet = Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));
    for instance in current.instances().iter() {
        assert!(matches!(
            imet.lock()
                .await
                .originate_instance(instance.clone(), &rib_tx)
                .await,
            evpn_imet::ImetOriginateOutcome::Originated { .. }
        ));
    }
    armed.store(true, std::sync::atomic::Ordering::SeqCst);

    let (error, _) = apply_l2vni_class_case(
        two_l2vni_runtime_candidate_toml(),
        two_l2vni_redefine_100_add_300_runtime_candidate_toml(),
        rib_tx,
        &dataplane,
        imet,
    )
    .await;
    (
        error,
        injects.load(std::sync::atomic::Ordering::SeqCst),
        withdraws.load(std::sync::atomic::Ordering::SeqCst),
    )
}

#[tokio::test]
async fn mixed_redefine_rejected_withdraw_is_no_effect_without_a_route_flap() {
    // Rejected: the committed VNI 100 route never moved. The rollback only
    // withdraws the added VNI 300; re-keying VNI 100 again would withdraw
    // and re-add a route that was never touched.
    let (error, injects, withdraws) = mixed_redefine_withdraw_failure(FirstWithdraw::Reject).await;

    let GrpcEvpnRuntimeApplyError::FailedPrecondition(message) = &error else {
        panic!("a rejected redefine withdraw has no effect, got {error:?}");
    };
    assert!(
        message.contains("IMET withdrawal failed for redefined L2VNI 100"),
        "{message}"
    );
    assert_eq!(injects, 1, "only the added VNI 300 was originated");
    assert_eq!(
        withdraws, 2,
        "the rejected withdraw plus the VNI 300 rollback"
    );
}

#[tokio::test]
async fn mixed_redefine_unacknowledged_withdraw_is_internal_after_the_re_add() {
    // Unacknowledged: the committed route may be gone. The rollback puts it
    // back, but that compensating withdraw and re-add is an effect.
    let (error, injects, withdraws) =
        mixed_redefine_withdraw_failure(FirstWithdraw::DropReply).await;

    let GrpcEvpnRuntimeApplyError::Internal(message) = &error else {
        panic!("an unacknowledged redefine withdraw is known divergence, got {error:?}");
    };
    assert!(
        message.contains("IMET withdrawal failed for redefined L2VNI 100"),
        "{message}"
    );
    assert_eq!(injects, 2, "VNI 300 plus the committed VNI 100 re-add");
    assert_eq!(withdraws, 3, "the dropped withdraw plus both rollbacks");
}

// ---------------------------------------------------------------------------
// Repair with the real segment actor and link-drain coordinator: a repaired
// segment re-added under the same ESI must not stay link-drained.
// ---------------------------------------------------------------------------

/// Real actor converger, except that converge call 2 fails.
struct FailCall2 {
    inner: EvpnRuntimeActorConverger,
    calls: std::sync::atomic::AtomicUsize,
    plans: std::sync::Mutex<Vec<rustbgpd_evpn::EvpnRuntimePlan>>,
    restored: bool,
}

impl DaemonEvpnRuntimeConverger for FailCall2 {
    fn converge<'a>(
        &'a self,
        current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async move {
            validate_supported_plan_shape(current, candidate, plan)?;
            self.plans.lock().unwrap().push(plan.clone());
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if call == 2 {
                return Err(DaemonEvpnRuntimeConvergeError::step_failure(
                    self.restored,
                    "injected",
                    "not restored",
                ));
            }
            self.inner.converge(current, candidate, plan).await
        })
    }
    fn seed_link_drain(
        &self,
        esis: &BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>,
    ) -> Option<Arc<crate::evpn_es_drain::EsDrainReasonMap>> {
        self.inner.seed_link_drain(esis)
    }
    fn restore_link_drain(&self, prior: Arc<crate::evpn_es_drain::EsDrainReasonMap>) {
        self.inner.restore_link_drain(prior);
    }
    fn retain_drained_esis(&self, segments: &[rustbgpd_evpn::EthernetSegment]) {
        self.inner.retain_drained_esis(segments);
    }
}

async fn repair_with_real_link_drain(
    restored: bool,
) -> (BTreeSet<crate::evpn_es_drain::EsDrainReason>, String) {
    use crate::evpn_es_link_drain::{CarrierFeed, EsLinkDrainDeps};

    let baseline = load_runtime_test_config(&decomposer_baseline_toml(), "baseline");
    let none = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(&baseline, &none);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let drain = crate::evpn_es_drain::EvpnEsDrainState::default();
    let probe = evpn_segment::EvpnSegmentControlProbe::new();
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let converger = Arc::new(FailCall2 {
        inner: EvpnRuntimeActorConverger::new(
            rib_tx,
            Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
            None,
            None,
            None,
            None,
            Some(probe.control.clone()),
            drain.clone(),
        ),
        calls: std::sync::atomic::AtomicUsize::new(0),
        plans: std::sync::Mutex::new(Vec::new()),
        restored,
    });
    let bindings = baseline.resolve_es_link_bindings(&none).unwrap();
    assert_eq!(bindings.len(), 1);
    let esi = *bindings.keys().next().unwrap();
    let (bindings_tx, bindings_rx) = tokio::sync::watch::channel(Arc::new(bindings));
    let (_carrier_tx, carrier_rx) =
        tokio::sync::watch::channel(Arc::new(BTreeMap::from([("bond0".to_string(), (true, 0))])));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let _task = crate::evpn_es_link_drain::spawn(
        bindings_rx,
        CarrierFeed::Injected(carrier_rx),
        EsLinkDrainDeps {
            apply_lock: lock.clone(),
            coordinator: coordinator.clone(),
            drain_state: drain.clone(),
            segment: Some(probe.control.clone()),
            originator: None,
            metrics: BgpMetrics::new(),
        },
        shutdown.clone(),
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        drain.reasons_for(esi).is_empty(),
        "link is up, no drain at start"
    );
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        lock,
        converger.clone(),
        baseline.clone(),
    )
    .with_es_link_bindings_publisher(Arc::new(bindings_tx));
    apply
        .apply_request(&mixed_candidate_request(), None)
        .await
        .expect_err("step 2 fails");
    assert!(apply.needs_repair());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let attempt = apply
        .apply_config_if_changed(&baseline, evpn_runtime_changed_for_test, false, || {})
        .await;
    assert_eq!(
        matches!(attempt.terminal, EvpnRuntimeReloadTerminal::Applied(_)),
        restored,
        "restored={restored}: unexpected repair terminal {:?}",
        attempt.terminal
    );
    assert_eq!(
        !apply.needs_repair(),
        restored,
        "restored={restored}: wrong pending-repair state"
    );
    // An hour with the carrier up: far past any recovery hold-off.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let model = coordinator.lock().unwrap().model().clone();
    assert_eq!(
        model.ethernet_segments().len(),
        usize::from(restored),
        "restored={restored}: wrong segment count"
    );
    let repair = converger.plans.lock().unwrap().last().unwrap().clone();
    let reasons = drain.reasons_for(esi);
    shutdown.cancel();
    (
        reasons,
        format!(
            "mutation={:?} lifecycle={:?} instances={:?} es_added={:?}",
            model.mutation_state(),
            model.lifecycle(),
            repair.evpn_instances,
            repair.ethernet_segments.added
        ),
    )
}

#[tokio::test(start_paused = true)]
async fn repaired_segment_is_not_left_link_drained() {
    let (reasons, detail) = repair_with_real_link_drain(true).await;
    assert!(reasons.is_empty(), "stuck drain {reasons:?}; {detail}");
}

#[tokio::test(start_paused = true)]
async fn repair_after_an_unrestored_step_keeps_the_failed_pin() {
    let (_, detail) = repair_with_real_link_drain(false).await;
    assert!(detail.contains("mutation=Failed"), "{detail}");
}

// ---------------------------------------------------------------------------
// Multi-step link-drain seeding: a segment added by a later step keeps its
// fail-closed `Link` mark even when an earlier step's drain GC dropped it.
// ---------------------------------------------------------------------------

fn two_segment_esi_a() -> rustbgpd_wire::EthernetSegmentIdentifier {
    rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
}

fn two_segment_esi_b() -> rustbgpd_wire::EthernetSegmentIdentifier {
    rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
}

/// VNI 100 with segment A on `bond0`, plus standalone VNI 300. `with_b`
/// adds segment B over VNI 300 on `bond1`; `a_pref` is A's DF preference.
fn two_segment_toml(a_pref: u32, with_b: bool) -> String {
    let mut toml = format!(
        "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
         [global.telemetry]\nlog_format = \"json\"\n\n\
         [[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
         route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n\n\
         [[evpn_instances]]\nvni = 300\nrd = \"65000:300\"\n\
         route_targets = [\"65000:300\"]\nlocal_vtep_ip = \"10.0.0.1\"\n\n\
         [[ethernet_segments]]\nesi = \"00:00:00:00:00:00:00:00:00:01\"\n\
         interface = \"bond0\"\nmember_vnis = [100]\noriginator_ip = \"10.0.0.1\"\n\
         df_algorithm = \"highest-preference\"\ndf_preference = {a_pref}\n"
    );
    if with_b {
        toml.push_str(
            "\n[[ethernet_segments]]\nesi = \"00:00:00:00:00:00:00:00:00:02\"\n\
             interface = \"bond1\"\nmember_vnis = [300]\noriginator_ip = \"10.0.0.1\"\n",
        );
    }
    toml
}

/// The real segment-actor converger, recording whether segment B was
/// link-drained in the coordinator and in the actor's drained-set mirror at
/// the moment a converge adds it.
struct SegmentAddDrainProbe {
    inner: EvpnRuntimeActorConverger,
    target: rustbgpd_wire::EthernetSegmentIdentifier,
    drain: crate::evpn_es_drain::EvpnEsDrainState,
    actor_drained: watch::Receiver<Arc<BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>>>,
    observations: std::sync::Mutex<Vec<(bool, bool)>>,
    calls: std::sync::atomic::AtomicUsize,
    fail_at_call: Option<usize>,
    /// Report the next converge as a known divergence.
    diverge: std::sync::atomic::AtomicBool,
}

impl DaemonEvpnRuntimeConverger for SegmentAddDrainProbe {
    fn converge<'a>(
        &'a self,
        current: &'a rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
    ) -> DaemonEvpnRuntimeConvergeFuture<'a> {
        Box::pin(async move {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if self.fail_at_call == Some(call) {
                // Let the other actors see what the apply published so far.
                tokio::time::sleep(Duration::from_secs(1)).await;
                return Err(DaemonEvpnRuntimeConvergeError::failed(
                    "injected multi-step failure",
                ));
            }
            if self
                .diverge
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(DaemonEvpnRuntimeConvergeError::KnownDivergence(
                    rustbgpd_evpn::EvpnRuntimeConvergeError::new("injected divergence"),
                ));
            }
            let adds_target = candidate
                .ethernet_segments()
                .iter()
                .any(|segment| segment.esi == self.target)
                && !current
                    .ethernet_segments()
                    .iter()
                    .any(|segment| segment.esi == self.target);
            if adds_target {
                self.observations.lock().unwrap().push((
                    self.drain
                        .reasons_for(self.target)
                        .contains(&crate::evpn_es_drain::EsDrainReason::Link),
                    self.actor_drained.borrow().contains(&self.target),
                ));
            }
            self.inner.converge(current, candidate, plan).await?;
            if adds_target {
                // Give the link coordinator time: it must not undrain the
                // segment before the commit.
                tokio::time::sleep(Duration::from_secs(60)).await;
                assert!(self.actor_drained.borrow().contains(&self.target));
            }
            Ok(())
        })
    }

    fn validate_availability(
        &self,
        current: &rustbgpd_evpn::EvpnRuntimeModel,
        candidate: &rustbgpd_evpn::EvpnRuntimeCandidate,
        plan: &rustbgpd_evpn::EvpnRuntimePlan,
    ) -> Result<(), DaemonEvpnRuntimeConvergeError> {
        self.inner.validate_availability(current, candidate, plan)
    }

    fn segment_closed_for_shutdown(&self) -> bool {
        self.inner.segment_closed_for_shutdown()
    }

    fn seed_link_drain(
        &self,
        esis: &BTreeSet<rustbgpd_wire::EthernetSegmentIdentifier>,
    ) -> Option<Arc<crate::evpn_es_drain::EsDrainReasonMap>> {
        self.inner.seed_link_drain(esis)
    }

    fn restore_link_drain(&self, prior: Arc<crate::evpn_es_drain::EsDrainReasonMap>) {
        self.inner.restore_link_drain(prior);
    }

    fn retain_drained_esis(&self, segments: &[rustbgpd_evpn::EthernetSegment]) {
        self.inner.retain_drained_esis(segments);
    }
}

struct SegmentAddDrainRig {
    apply: EvpnRuntimeReloadApply,
    lock: Arc<tokio::sync::Mutex<()>>,
    drain: crate::evpn_es_drain::EvpnEsDrainState,
    converger: Arc<SegmentAddDrainProbe>,
    /// What the link coordinator sees.
    bindings: watch::Receiver<crate::evpn_es_link_drain::EsLinkBindings>,
    /// What the segment actor sees.
    segment_bindings: watch::Receiver<crate::evpn_es_link_drain::EsLinkBindings>,
    shutdown: tokio_util::sync::CancellationToken,
    _task: tokio::task::JoinHandle<()>,
    /// Keeps the control's instance/segment receivers alive so the segment
    /// actor control stays open (`is_open` checks the senders).
    _probe: evpn_segment::EvpnSegmentControlProbe,
    /// Keeps the injected carrier feed live; dropping it makes the link
    /// coordinator fail closed and drain every bound segment.
    carrier_tx:
        tokio::sync::watch::Sender<rustbgpd_evpn_linux::linux::link_carrier::LinkCarrierHistory>,
}

/// Run a link coordinator with segment A's carrier up and B's down over
/// `running`'s bindings. When `advance_to_running`, the coordinator is moved
/// to `running` after the apply object is built, simulating an earlier
/// change that committed its first step.
fn segment_add_drain_rig(
    running: &Config,
    committed: &Config,
    advance_to_running: bool,
    fail_at_call: Option<usize>,
) -> SegmentAddDrainRig {
    use crate::evpn_es_link_drain::{CarrierFeed, EsLinkDrainDeps};

    let none = crate::config::AutoLacpEsis::default();
    let coordinator = coordinator_from_config(committed, &none);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let drain = crate::evpn_es_drain::EvpnEsDrainState::default();
    let probe = evpn_segment::EvpnSegmentControlProbe::new();
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let converger = Arc::new(SegmentAddDrainProbe {
        inner: EvpnRuntimeActorConverger::new(
            rib_tx,
            Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
            None,
            None,
            None,
            None,
            Some(probe.control.clone()),
            drain.clone(),
        ),
        target: two_segment_esi_b(),
        drain: drain.clone(),
        actor_drained: probe.drained_rx.clone(),
        observations: std::sync::Mutex::new(Vec::new()),
        calls: std::sync::atomic::AtomicUsize::new(0),
        fail_at_call,
        diverge: std::sync::atomic::AtomicBool::new(false),
    });
    let bindings = running.resolve_es_link_bindings(&none).unwrap();
    let (bindings_tx, bindings_rx) = tokio::sync::watch::channel(Arc::new(bindings));
    let (segment_tx, segment_bindings) = watch::channel(bindings_rx.borrow().clone());
    let apply = EvpnRuntimeReloadApply::new(
        coordinator.clone(),
        lock.clone(),
        converger.clone(),
        committed.clone(),
    )
    .with_segment_link_bindings_publisher(segment_tx)
    .with_es_link_bindings_publisher(Arc::new(bindings_tx));
    if advance_to_running {
        coordinator
            .lock()
            .unwrap()
            .apply_candidate(
                rustbgpd_evpn::EvpnRuntimeCandidate::new(
                    running.resolve_evpn_instances().unwrap(),
                    running.resolve_evpn_ip_vrfs().unwrap(),
                    running.resolve_ethernet_segments().unwrap(),
                ),
                Ok(()),
            )
            .expect("the simulated partial commit advances the model");
    }
    let (carrier_tx, carrier_rx) = tokio::sync::watch::channel(Arc::new(BTreeMap::from([
        ("bond0".to_string(), (true, 0)),
        ("bond1".to_string(), (false, 0)),
    ])));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let task = crate::evpn_es_link_drain::spawn(
        bindings_rx.clone(),
        CarrierFeed::Injected(carrier_rx),
        EsLinkDrainDeps {
            apply_lock: lock.clone(),
            coordinator,
            drain_state: drain.clone(),
            segment: Some(probe.control.clone()),
            originator: None,
            metrics: BgpMetrics::new(),
        },
        shutdown.clone(),
    );
    SegmentAddDrainRig {
        apply,
        lock,
        drain,
        converger,
        bindings: bindings_rx,
        segment_bindings,
        shutdown,
        _task: task,
        _probe: probe,
        carrier_tx,
    }
}

fn assert_later_segment_stayed_drained(rig: &SegmentAddDrainRig) {
    let observations = rig.converger.observations.lock().unwrap().clone();
    assert_eq!(
        observations.len(),
        1,
        "exactly one step adds segment B: {observations:?}"
    );
    let (coordinator_drained, actor_drained) = observations[0];
    assert!(
        coordinator_drained && actor_drained,
        "segment B must be link-drained when its add step converges \
         (coordinator={coordinator_drained}, actor={actor_drained})"
    );
    assert!(
        rig.drain
            .reasons_for(two_segment_esi_b())
            .contains(&crate::evpn_es_drain::EsDrainReason::Link),
        "B's carrier is down, so it stays link-drained after the commit"
    );
    assert!(
        rig.drain.reasons_for(two_segment_esi_a()).is_empty(),
        "A's carrier is up, so it is not drained: {:?}",
        rig.drain.reasons_for(two_segment_esi_a())
    );
}

/// An ordinary apply that redefines segment A and adds segment B in later
/// steps must not announce B before the link coordinator checked its link.
/// This is already wrong without the repair feature.
#[tokio::test(start_paused = true)]
async fn multi_step_add_keeps_the_later_segment_link_drained() {
    let baseline = load_runtime_test_config(&two_segment_toml(100, false), "baseline");
    let candidate = load_runtime_test_config(&two_segment_toml(200, true), "candidate");
    let rig = segment_add_drain_rig(&baseline, &baseline, false, None);
    rig.apply
        .apply_config(&candidate)
        .await
        .expect("the mixed segment change commits");
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_later_segment_stayed_drained(&rig);
    rig.shutdown.cancel();
}

/// The repair after an earlier change committed "delete B" and "redefine A":
/// reverting A happens first and drops B's seed, then B is added. B must
/// still be link-drained at that add step.
#[tokio::test(start_paused = true)]
async fn repair_multi_step_add_keeps_the_later_segment_link_drained() {
    let committed = load_runtime_test_config(&two_segment_toml(100, true), "committed");
    let partial = load_runtime_test_config(&two_segment_toml(200, false), "partial");
    let rig = segment_add_drain_rig(&partial, &committed, true, None);
    assert!(rig.apply.needs_repair());
    let attempt = rig
        .apply
        .apply_config_if_changed(&committed, evpn_runtime_changed_for_test, false, || {})
        .await;
    assert!(
        matches!(attempt.terminal, EvpnRuntimeReloadTerminal::Applied(_)),
        "the repair must converge the original file: {:?}",
        attempt.terminal
    );
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_later_segment_stayed_drained(&rig);
    rig.shutdown.cancel();
}

/// The link coordinator probes an added segment whose link is up right after
/// the commit, also if an earlier attempt failed and withdrew the binding.
#[tokio::test(start_paused = true)]
async fn added_segment_with_its_link_up_is_undrained_after_the_commit() {
    for fail_at_call in [None, Some(1)] {
        let baseline = load_runtime_test_config(&two_segment_toml(100, false), "baseline");
        let candidate = load_runtime_test_config(&two_segment_toml(100, true), "candidate");
        let rig = segment_add_drain_rig(&baseline, &baseline, false, fail_at_call);
        rig.carrier_tx.send_modify(|carrier| {
            Arc::make_mut(carrier).insert("bond1".to_string(), (true, 0));
        });
        if fail_at_call.is_some() {
            rig.apply
                .apply_config(&candidate)
                .await
                .expect_err("the first converge fails");
            assert!(!rig.bindings.borrow().contains_key(&two_segment_esi_b()));
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        rig.apply.apply_config(&candidate).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.converger.observations.lock().unwrap().len(), 1);
        assert!(rig.bindings.borrow().contains_key(&two_segment_esi_b()));
        assert!(
            rig.drain.reasons_for(two_segment_esi_b()).is_empty(),
            "fail_at_call={fail_at_call:?}"
        );
        rig.shutdown.cancel();
    }
}

/// The link of an added segment goes down while its change converges. The
/// link coordinator must not release the seeded drain on the older state.
#[tokio::test(start_paused = true)]
async fn link_lost_during_the_converge_keeps_the_added_segment_drained() {
    let baseline = load_runtime_test_config(&two_segment_toml(100, false), "baseline");
    let candidate = load_runtime_test_config(&two_segment_toml(100, true), "candidate");
    let rig = segment_add_drain_rig(&baseline, &baseline, false, None);
    let set_bond1 = |up: bool| {
        rig.carrier_tx.send_modify(|carrier| {
            let (previous, losses) = Arc::make_mut(carrier).get_mut("bond1").unwrap();
            *losses += u64::from(*previous && !up);
            *previous = up;
        });
    };
    set_bond1(true);
    let apply = rig.apply.clone();
    let applying = tokio::spawn(async move { apply.apply_config(&candidate).await });
    tokio::time::sleep(Duration::from_secs(30)).await;
    set_bond1(false);
    // The lock is fair: whoever queued during the converge goes first.
    for _ in 0..3 {
        let guard = rig.lock.lock().await;
        assert_eq!(
            rig.drain.reasons_for(two_segment_esi_b()),
            BTreeSet::from([crate::evpn_es_drain::EsDrainReason::Link])
        );
        drop(guard);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    applying.await.unwrap().unwrap();
    rig.shutdown.cancel();
}

/// An `auto-lacp` segment left with its LACP partner. A change that would
/// put another segment on the same bond fails. The first segment's return
/// still waits for the recovery hold-off.
#[tokio::test(start_paused = true)]
async fn failed_add_on_a_bond_keeps_the_departed_segments_holdoff() {
    let auto = load_runtime_test_config(l2vni_auto_lacp_es_runtime_candidate_toml(), "baseline");
    let fixed = l2vni_auto_lacp_es_runtime_candidate_toml()
        .replace("\"auto-lacp\"", "\"00:00:00:00:00:00:00:00:00:02\"");
    let fixed = load_runtime_test_config(&fixed, "candidate");
    let rig = segment_add_drain_rig(&auto, &auto, false, Some(3));
    let apply = rig
        .apply
        .clone()
        .with_auto_lacp_esis(crate::config::AutoLacpEsis::default());
    let esi = drain_rig_esi(0xaa);
    let ready = || BTreeMap::from([("bond0".to_string(), esi)]);

    for round in [ready(), BTreeMap::new()] {
        apply
            .publish_auto_lacp_round(round, false, apply.auto_lacp_read_start().0)
            .await
            .result
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(rig.drain.reasons_for(esi).is_empty());
    }
    apply
        .apply_config(&fixed)
        .await
        .expect_err("the third converge fails");
    tokio::time::sleep(Duration::from_secs(1)).await;

    apply
        .publish_auto_lacp_round(ready(), false, apply.auto_lacp_read_start().0)
        .await
        .result
        .unwrap();
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert_eq!(
        rig.drain.reasons_for(esi),
        BTreeSet::from([crate::evpn_es_drain::EsDrainReason::Link])
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(rig.drain.reasons_for(esi).is_empty());
    rig.shutdown.cancel();
}

/// A decomposed change deletes segment B in its first step, and the second
/// fails. The link coordinator must stop watching B's interface, and the
/// segment actor must not apply it to a later B.
#[tokio::test(start_paused = true)]
async fn failed_step_after_a_committed_delete_retracts_the_deleted_binding() {
    let baseline = load_runtime_test_config(&two_segment_toml(100, true), "baseline");
    let candidate = load_runtime_test_config(&two_segment_toml(200, false), "candidate");
    let rig = segment_add_drain_rig(&baseline, &baseline, false, Some(2));
    rig.apply
        .apply_config(&candidate)
        .await
        .expect_err("the second step fails");
    for bindings in [&rig.bindings, &rig.segment_bindings] {
        let bound: Vec<_> = bindings.borrow().keys().copied().collect();
        assert_eq!(bound, [two_segment_esi_a()]);
    }
    rig.shutdown.cancel();
}

/// Link-drained segment A is replaced by segment B: A's deletion commits and
/// B's addition fails. A then returns without an interface, so nothing would
/// ever release a `Link` reason left over from its first life.
#[tokio::test(start_paused = true)]
async fn failed_replacement_does_not_leave_the_deleted_segment_link_drained() {
    let esi_a = two_segment_esi_a();
    let both = two_segment_toml(100, true);
    let (head, segments) = both.split_once("[[ethernet_segments]]").unwrap();
    let (_, segment_b) = segments.split_once("[[ethernet_segments]]").unwrap();
    let only_b = format!("{head}[[ethernet_segments]]{segment_b}");
    let only_a = two_segment_toml(100, false);
    let baseline = load_runtime_test_config(&only_a, "baseline");
    let replaced = load_runtime_test_config(&only_b, "replaced");
    let unbound =
        load_runtime_test_config(&only_a.replace("interface = \"bond0\"\n", ""), "unbound");
    let rig = segment_add_drain_rig(&baseline, &baseline, false, Some(2));
    rig.carrier_tx.send_modify(|carrier| {
        Arc::make_mut(carrier).insert("bond0".to_string(), (false, 1));
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        rig.drain.reasons_for(esi_a),
        BTreeSet::from([crate::evpn_es_drain::EsDrainReason::Link])
    );

    rig.apply
        .apply_config(&replaced)
        .await
        .expect_err("the add step fails");
    tokio::time::sleep(Duration::from_secs(1)).await;
    rig.apply.apply_config(&unbound).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(rig.drain.reasons_for(esi_a).is_empty());
    assert!(!rig.converger.actor_drained.borrow().contains(&esi_a));
    rig.shutdown.cancel();
}

/// A divergent apply left uncommitted segment B running. A later failure
/// without effect must keep B link-drained and its interface known.
#[tokio::test(start_paused = true)]
async fn failure_after_a_divergence_keeps_the_uncommitted_segment_drained() {
    let esi_b = two_segment_esi_b();
    let baseline = load_runtime_test_config(&two_segment_toml(100, false), "baseline");
    let divergent = load_runtime_test_config(&two_segment_toml(100, true), "divergent");
    let candidate = load_runtime_test_config(&two_segment_toml(200, false), "candidate");
    let rig = segment_add_drain_rig(&baseline, &baseline, false, Some(2));
    rig.converger
        .diverge
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for config in [&divergent, &candidate] {
        rig.apply.apply_config(config).await.expect_err("fails");
        assert!(
            rig.drain
                .reasons_for(esi_b)
                .contains(&crate::evpn_es_drain::EsDrainReason::Link)
        );
        assert!(rig.segment_bindings.borrow().contains_key(&esi_b));
        assert!(!rig.bindings.borrow().contains_key(&esi_b));
    }
    rig.shutdown.cancel();
}

/// A fully compensated failure runs the seed restore: a mark for segment B,
/// which no step added, must not linger.
#[tokio::test(start_paused = true)]
async fn failed_multi_step_add_restores_the_seed_marks() {
    let baseline = load_runtime_test_config(&two_segment_toml(100, false), "baseline");
    let candidate = load_runtime_test_config(&two_segment_toml(200, true), "candidate");
    let rig = segment_add_drain_rig(&baseline, &baseline, false, Some(1));
    let error = rig
        .apply
        .apply_config(&candidate)
        .await
        .expect_err("the first step fails without effect");
    assert!(matches!(
        error,
        GrpcEvpnRuntimeApplyError::FailedPrecondition(_)
    ));
    assert!(
        rig.drain.reasons_for(two_segment_esi_b()).is_empty(),
        "the restore must remove the seed for the never-added segment"
    );
    assert!(
        !rig.converger
            .actor_drained
            .borrow()
            .contains(&two_segment_esi_b()),
        "the actor's drained-set mirror must be restored too"
    );
    rig.shutdown.cancel();
}

/// A converger with the actors that a daemon starts for `config`.
/// The second value keeps the dataplane's inputs open.
fn converger_started_for(config: &Config) -> (EvpnRuntimeActorConverger, impl Sized) {
    let shutdown = tokio_util::sync::CancellationToken::new;
    let instances = Arc::new(config.resolve_evpn_instances().unwrap());
    let ip_vrfs = Arc::new(config.resolve_evpn_ip_vrfs().unwrap());
    let (rib_tx, _) = mpsc::channel(1);
    let (report_tx, reports) = broadcast::channel(1);
    let dataplane = evpn_dataplane::EvpnDataplaneHandle {
        supervisor_progress: WorkerProgress::default().subscribe(),
        reconciler_progress: WorkerProgress::default().subscribe(),
        shutdown: shutdown(),
        supervisor_join: tokio::spawn(async {}),
        actor_join: tokio::spawn(async {}),
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: None,
        svi_reports: None,
        bum_enforcement_tx: watch::channel(Arc::new(rustbgpd_evpn::BumEnforcementTable::new())).0,
        same_esi_bias_tx: watch::channel(Arc::new(rustbgpd_evpn::SameEsiBiasTable::new())).0,
        evpn_instances_tx: watch::channel(instances.clone()).0,
        ip_vrfs_tx: watch::channel(ip_vrfs.clone()).0,
        remote_prefix_drop_counts_rx: watch::channel(Arc::default()).1,
        l2_remote_route_drop_counts_rx: watch::channel(Arc::default()).1,
    };
    let inputs = (
        dataplane.evpn_instances_tx.subscribe(),
        dataplane.ip_vrfs_tx.subscribe(),
    );
    let (_, local_rx) = mpsc::channel(1);
    let originator = evpn_originator::spawn(
        evpn_originator::OriginatorConfig::default(),
        &instances,
        rib_tx.clone(),
        Some(local_rx),
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        shutdown(),
        Arc::default(),
    );
    let svi = evpn_svi::spawn(
        &instances,
        rib_tx.clone(),
        reports,
        BgpMetrics::new(),
        evpn_originator::OriginatedLocalMacCounts::default(),
        shutdown(),
    );
    let l3_originator = evpn_l3_originator::spawn(evpn_l3_originator::SpawnConfig {
        ip_vrfs: ip_vrfs.clone(),
        rib_tx: rib_tx.clone(),
        route_observations_rx: watch::channel(Arc::default()).1,
        ip_vrf_status_rx: watch::channel(Vec::new()).1,
        metrics: BgpMetrics::new(),
        originated_counts: evpn_l3_originator::OriginatedIpVrfRouteCounts::default(),
        shutdown: shutdown(),
    });
    let converger = EvpnRuntimeActorConverger {
        rib_tx,
        imet_controller: Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new())),
        dataplane: (!instances.is_empty() || !ip_vrfs.is_empty())
            .then(|| dataplane.runtime_control()),
        originator: originator.map(|handle| handle.runtime_control()),
        svi: svi.map(|handle| handle.runtime_control()),
        l3_originator: l3_originator.map(|handle| handle.runtime_control()),
        segment: None,
        es_drain: crate::evpn_es_drain::EvpnEsDrainState::default(),
    };
    (converger, inputs)
}

/// For every pair of these configs, the config diff calls the EVPN edit
/// reload-applied exactly when the coordinator of a daemon started with the
/// first one accepts the second one.
#[tokio::test]
async fn config_diff_agrees_with_the_coordinator_of_the_started_daemon() {
    let three_ip_vrfs = format!(
        "{}\n[[evpn_ip_vrfs]]\nname = \"tenant-third\"\nvni = 7000\nrd = \"65001:7000\"\n\
         route_targets = [\"65001:7000\"]\nlocal_vtep_ip = \"10.0.0.1\"\n\
         router_mac = \"02:00:00:00:00:07\"\nvrf_device = \"vrf-third\"\n\
         l3vxlan_device = \"vni7000\"\ntable_id = 7000\n",
        two_ip_vrf_runtime_candidate_toml()
    );
    let configs: Vec<Config> = [
        minimal_runtime_candidate_toml(),
        l2vni_runtime_candidate_toml(),
        two_l2vni_runtime_candidate_toml(),
        l2vni_swap_runtime_candidate_toml(),
        two_l2vni_one_svi_runtime_candidate_toml(),
        two_l2vni_one_redefined_l2vni_runtime_candidate_toml(),
        l2vni_one_ip_vrf_runtime_candidate_toml(),
        two_l2vni_one_ip_vrf_runtime_candidate_toml(),
        l2vni_linked_ip_vrf_runtime_candidate_toml(),
        two_l2vni_linked_ip_vrf_runtime_candidate_toml(),
        ip_vrf_runtime_candidate_toml(),
        ip_vrf_redefined_runtime_candidate_toml(),
        two_ip_vrf_runtime_candidate_toml(),
        three_ip_vrfs.as_str(),
    ]
    .into_iter()
    .map(|toml| load_runtime_test_config(toml, "started or candidate config"))
    .collect();
    let (mut applied, mut missing) = (0, 0);
    for (from, started) in configs.iter().enumerate() {
        let (converger, _inputs) = converger_started_for(started);
        let esis = crate::config::AutoLacpEsis::default();
        let model = evpn_runtime_candidate_from_config(started, &esis).unwrap();
        let coordinator = Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
            model.instances().clone(),
            model.ip_vrfs().clone(),
            model.ethernet_segments().to_vec(),
        ));
        for (to, candidate) in configs.iter().enumerate() {
            if from == to {
                continue;
            }
            let verdict = apply_evpn_runtime_candidate_locked(
                evpn_runtime_candidate_from_config(candidate, &esis).unwrap(),
                true,
                &coordinator,
                &converger,
                &BTreeSet::new(),
                &BgpMetrics::new(),
                || {},
                None,
            )
            .await;
            let diff = crate::config::diff_config(started, candidate);
            assert_eq!(
                diff.evpn_runtime_change_class.is_restart_required(),
                verdict.is_err(),
                "{from} -> {to}: {:?}, {verdict:?}",
                diff.evpn_runtime_change_class
            );
            applied += usize::from(verdict.is_ok());
            missing += usize::from(diff.evpn_actor_missing);
        }
    }
    assert!(applied > 20 && missing > 20, "{applied} {missing}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn evpn_apply_cannot_reuse_a_startup_vrf_table_omitted_from_the_request() {
    let plain = load_runtime_test_config(minimal_runtime_candidate_toml(), "plain");
    let baseline = load_runtime_test_config(
        &format!(
            "{}\n{}",
            minimal_runtime_candidate_toml(),
            r#"
[srv6]
source_address="fd00:1::1"
underlay_device="uplink"
[[srv6_locators]]
name="site"
prefix="fd00:2::/48"
[[vrfs]]
name="red"
device="red"
table_id=5000
rd="65001:10"
export_route_targets=["65001:10"]
locator="site"
"#
        ),
        "startup",
    );
    let apply = EvpnRuntimeReloadApply::new(
        empty_evpn_runtime_coordinator(),
        Arc::new(tokio::sync::Mutex::new(())),
        Arc::new(TestRuntimeConverger::ok()),
        baseline,
    );
    apply.set_committed_config(&plain);
    let candidate = load_runtime_test_config(ip_vrf_runtime_candidate_toml(), "colliding table");
    for validate_only in [true, false] {
        let err = apply
            .apply_candidate_config(&candidate, validate_only)
            .await
            .unwrap_err();
        assert!(
            matches!(err,GrpcEvpnRuntimeApplyError::FailedPrecondition(ref message) if message.contains("5000") && message.contains("red")),
            "{err:?}"
        );
    }
}
