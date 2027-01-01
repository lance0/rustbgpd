use super::*;

fn l2vni(vni: u32) -> String {
    format!(
        "\n[[evpn_instances]]\nvni = {vni}\nrd = \"65000:{vni}\"\n\
         route_targets = [\"65000:{vni}\"]\nlocal_vtep_ip = \"10.0.0.1\"\n"
    )
}

fn with_l2vnis(vnis: &[u32]) -> String {
    let mut toml = baseline_toml().to_string();
    for vni in vnis {
        toml.push_str(&l2vni(*vni));
    }
    toml
}

async fn reload_evpn_only(
    path: &std::path::Path,
    current: &Config,
    apply: Option<&crate::evpn_runtime_converger::EvpnRuntimeReloadApply>,
) -> (SighupReloadOutcome, SighupReloadTrace) {
    let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
    let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
    let outcome = reload_config_recorded(
        path.to_str().unwrap(),
        current,
        current.global.telemetry.grpc_tcp.as_ref(),
        current.global.telemetry.grpc_uds.as_ref(),
        &peer_mgr_tx,
        None,
        apply,
        Some(Arc::clone(&trace)),
    )
    .await;
    let trace = trace.lock().unwrap().clone();
    (outcome, trace)
}

async fn reload_generation_with_evpn(
    path: &std::path::Path,
    current: &Config,
    apply: Option<&crate::evpn_runtime_converger::EvpnRuntimeReloadApply>,
) -> (SighupReloadOutcome, SighupReloadTrace, Vec<GenerationCall>) {
    use rustbgpd_api::peer_types::{PeerKey, PeerReconcileEffect, PeerReconcileOutcome};

    let tags = Arc::new(Mutex::new(Vec::new()));
    let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
    let mock_tags = Arc::clone(&tags);
    let peer_mock = tokio::spawn(async move {
        while let Some(cmd) = peer_mgr_rx.recv().await {
            mock_tags.lock().unwrap().push(cmd_tag(&cmd));
            match cmd {
                PeerManagerCommand::OwnedCatalogMutation { reply, .. }
                | PeerManagerCommand::SequentialSetPeerGroup { reply, .. } => {
                    let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                }
                PeerManagerCommand::ReconcilePeers {
                    added,
                    removed,
                    changed,
                    reply,
                } => {
                    let effects = removed
                        .into_iter()
                        .map(PeerReconcileEffect::Removed)
                        .chain(added.into_iter().map(|peer| {
                            PeerReconcileEffect::Added(PeerKey::new(
                                peer.address,
                                peer.interface,
                                None,
                            ))
                        }))
                        .chain(changed.into_iter().map(|peer| {
                            PeerReconcileEffect::Replaced(PeerKey::new(
                                peer.address,
                                peer.interface,
                                None,
                            ))
                        }))
                        .collect();
                    let _ = reply.send(PeerReconcileOutcome {
                        effects,
                        ..PeerReconcileOutcome::default()
                    });
                }
                PeerManagerCommand::SyncExplainConfig { reply, .. } => {
                    let _ = reply.send(());
                }
                _ => {}
            }
        }
    });
    let (internal_tx, generation) =
        spawn_generation_mock(vec![GenerationReply::Applied], Some(Arc::clone(&tags)));
    let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
    let outcome = reload_config_recorded_with_internal(
        path.to_str().unwrap(),
        current,
        current.global.telemetry.grpc_tcp.as_ref(),
        current.global.telemetry.grpc_uds.as_ref(),
        &peer_mgr_tx,
        Some(&internal_tx),
        None,
        apply,
        Some(Arc::clone(&trace)),
        current.cluster_id(),
    )
    .await;
    drop(peer_mgr_tx);
    drop(internal_tx);
    peer_mock.await.unwrap();
    let calls = generation.await.unwrap();
    let trace = trace.lock().unwrap().clone();
    (outcome, trace, calls)
}

#[tokio::test]
async fn reload_without_evpn_actors_stages_restart_and_keeps_pending_intent() {
    use crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError;

    let path = unique_temp_path("evpn-missing-actors");
    let startup_toml = with_l2vnis(&[]);
    write_tier_test_config(&path, &startup_toml);
    let startup = load_tier_test_config(&path);
    let (apply, coordinator) = evpn_reload_apply(
        &startup,
        Err(DaemonEvpnRuntimeConvergeError::Unsupported(
            "missing actor must not reach the coordinator".to_string(),
        )),
    );
    let coordinator_generation = coordinator.lock().unwrap().model().generation().as_u64();
    let candidate_toml = with_l2vnis(&[100]);
    let candidate = load_config_from_toml("evpn-missing-actors-candidate", &candidate_toml);
    let preview = config::diff_config(&startup, &candidate);
    assert!(preview.evpn_actor_missing);
    assert_eq!(
        preview.evpn_runtime_change_class,
        config::EvpnRuntimeChangeClass::RestartRequired
    );
    assert_eq!(
        preview.sighup_route,
        config::SighupReloadRoute::Sequential {
            reasons: Vec::new()
        }
    );

    write_tier_test_config(&path, &candidate_toml);
    let (outcome, trace) = reload_evpn_only(&path, &startup, Some(&apply)).await;
    let authority = outcome.expect("missing actor must stage the restart, not reject it");
    assert!(matches!(authority.completion, SighupCompletion::Complete));
    assert_eq!(authority.runtime.evpn_instances, []);
    assert_eq!(authority.desired.evpn_instances, candidate.evpn_instances);
    assert!(
        trace
            .pending_restart_required_fields
            .contains("[[evpn_instances]]")
    );
    assert!(trace.planned.is_empty(), "{:?}", trace.planned);
    assert!(trace.applied.is_empty(), "{:?}", trace.applied);
    assert_eq!(
        coordinator.lock().unwrap().model().generation().as_u64(),
        coordinator_generation
    );

    // The same pending file is still a restart on the next reload.
    let (again, again_trace) = reload_evpn_only(&path, &authority.runtime, Some(&apply)).await;
    let again = again.expect("repeated pending EVPN edit stays a staged restart");
    assert!(matches!(again.completion, SighupCompletion::Complete));
    assert_eq!(again.runtime.evpn_instances, []);
    assert!(
        again_trace
            .pending_restart_required_fields
            .contains("[[evpn_instances]]")
    );
    assert!(again_trace.planned.is_empty(), "{:?}", again_trace.planned);
    assert!(again_trace.applied.is_empty(), "{:?}", again_trace.applied);
    assert_eq!(
        coordinator.lock().unwrap().model().generation().as_u64(),
        coordinator_generation
    );

    // Restoring the running file drops the pending restart.
    write_tier_test_config(&path, &startup_toml);
    let (reverted, reverted_trace) = reload_evpn_only(&path, &again.runtime, Some(&apply)).await;
    let reverted = reverted.expect("restoring the running file clears the pending edit");
    assert!(matches!(reverted.completion, SighupCompletion::Complete));
    assert!(reverted_trace.pending_restart_required_fields.is_empty());
    assert_eq!(
        coordinator.lock().unwrap().model().generation().as_u64(),
        coordinator_generation
    );
    std::fs::remove_file(path).ok();
}

#[tokio::test]
async fn reload_with_evpn_actors_hot_applies_and_preview_agrees() {
    let path = unique_temp_path("evpn-with-actors");
    let startup_toml = with_l2vnis(&[100]);
    write_tier_test_config(&path, &startup_toml);
    let startup = load_tier_test_config(&path);
    let apply = evpn_reload_apply(&startup, Ok(())).0;
    let candidate_toml = with_l2vnis(&[100, 200]);
    let candidate = load_config_from_toml("evpn-with-actors-candidate", &candidate_toml);
    let preview = config::diff_config_running(
        &startup,
        &candidate,
        config::EvpnActors::of(&startup),
        |_, _| false,
    );
    assert!(!preview.evpn_actor_missing);
    assert_eq!(
        preview.evpn_runtime_change_class,
        config::EvpnRuntimeChangeClass::ReloadApplied
    );
    assert_eq!(
        preview.sighup_route,
        config::SighupReloadRoute::Sequential {
            reasons: Vec::new()
        }
    );

    write_tier_test_config(&path, &candidate_toml);
    let (outcome, trace) = reload_evpn_only(&path, &startup, Some(&apply)).await;
    let authority = outcome.expect("running actors must hot-apply the EVPN edit");
    assert!(matches!(authority.completion, SighupCompletion::Complete));
    assert_eq!(authority.runtime.evpn_instances, candidate.evpn_instances);
    assert_eq!(authority.desired.evpn_instances, candidate.evpn_instances);
    assert!(trace.pending_restart_required_fields.is_empty());
    assert!(
        trace
            .applied
            .iter()
            .any(|effect| effect.bucket == "evpn_runtime.apply"),
        "{:?}",
        trace.applied
    );
    std::fs::remove_file(path).ok();
}

#[tokio::test]
async fn reload_after_removing_all_evpn_uses_startup_actor_inventory() {
    let path = unique_temp_path("evpn-actors-after-removal");
    let startup_toml = with_l2vnis(&[100]);
    write_tier_test_config(&path, &startup_toml);
    let startup = load_tier_test_config(&path);
    let (apply, coordinator) = evpn_reload_apply(&startup, Ok(()));
    let generation_before = coordinator.lock().unwrap().model().generation().as_u64();

    // Remove the last L2VNI: the actors keep running.
    let empty_toml = with_l2vnis(&[]);
    write_tier_test_config(&path, &empty_toml);
    let (removed, removed_trace) = reload_evpn_only(&path, &startup, Some(&apply)).await;
    let removed = removed.expect("removing the last L2VNI hot-applies while its actors run");
    assert!(matches!(removed.completion, SighupCompletion::Complete));
    assert_eq!(removed.runtime.evpn_instances, []);
    assert!(removed_trace.pending_restart_required_fields.is_empty());
    let generation_after_removal = coordinator.lock().unwrap().model().generation().as_u64();
    assert!(generation_after_removal > generation_before);

    // The running config now has no EVPN tables, but the startup inventory
    // still has the actors; a neighbor edit beside a reload-applied EVPN edit
    // is rejected exactly like before the removal.
    let mixed_toml = format!(
        "{}{}",
        empty_toml.replace("hold_time = 90", "hold_time = 45"),
        l2vni(200)
    );
    let mixed = load_config_from_toml("evpn-actors-after-removal-mixed", &mixed_toml);
    let mixed_preview = config::diff_config_running(
        &removed.runtime,
        &mixed,
        config::EvpnActors::of(&startup),
        |_, _| false,
    );
    assert!(matches!(
        &mixed_preview.sighup_route,
        config::SighupReloadRoute::Rejected { reasons }
            if reasons.iter().any(|reason| reason == "EVPN runtime tables")
    ));
    write_tier_test_config(&path, &mixed_toml);
    let (mixed_outcome, _) = reload_evpn_only(&path, &removed.runtime, Some(&apply)).await;
    let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = &mixed_outcome
    else {
        panic!("actors from startup must still block a mixed EVPN reload: {mixed_outcome:?}");
    };
    assert_eq!(failure.bucket, "reload.preflight");
    assert!(failure.error.to_string().contains("EVPN runtime tables"));
    assert_eq!(
        coordinator.lock().unwrap().model().generation().as_u64(),
        generation_after_removal
    );

    // Adding an L2VNI back from the empty running config is still hot: the
    // startup actors did not stop with the last L2VNI.
    let restored_toml = with_l2vnis(&[100]);
    let restored_config =
        load_config_from_toml("evpn-actors-after-removal-restored", &restored_toml);
    let restored_preview = config::diff_config_running(
        &removed.runtime,
        &restored_config,
        config::EvpnActors::of(&startup),
        |_, _| false,
    );
    assert_eq!(
        restored_preview.evpn_runtime_change_class,
        config::EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(!restored_preview.evpn_actor_missing);
    assert_eq!(
        config::diff_config(&removed.runtime, &restored_config).evpn_runtime_change_class,
        config::EvpnRuntimeChangeClass::RestartRequired,
        "deriving actors from the running config after removal would be wrong"
    );
    write_tier_test_config(&path, &restored_toml);
    let (restored_outcome, restored_trace) =
        reload_evpn_only(&path, &removed.runtime, Some(&apply)).await;
    let restored = restored_outcome.expect("startup actors must still apply the L2VNI addition");
    assert!(matches!(restored.completion, SighupCompletion::Complete));
    assert_eq!(
        restored.runtime.evpn_instances,
        restored_config.evpn_instances
    );
    assert!(restored_trace.pending_restart_required_fields.is_empty());
    assert!(
        restored_trace
            .applied
            .iter()
            .any(|effect| effect.bucket == "evpn_runtime.apply"),
        "{:?}",
        restored_trace.applied
    );
    assert!(
        coordinator
            .lock()
            .unwrap()
            .model()
            .instances()
            .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
            .is_some()
    );
    std::fs::remove_file(path).ok();
}

#[tokio::test]
async fn reload_without_evpn_actors_applies_independent_generation_and_stages_restart() {
    use crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError;

    let path = unique_temp_path("evpn-missing-actors-mixed");
    let initial_toml = baseline_toml().to_string();
    write_tier_test_config(&path, &initial_toml);
    let initial = load_tier_test_config(&path);
    let (apply, coordinator) = evpn_reload_apply(
        &initial,
        Err(DaemonEvpnRuntimeConvergeError::Unsupported(
            "missing actor must not reach the coordinator".to_string(),
        )),
    );
    let coordinator_generation = coordinator.lock().unwrap().model().generation().as_u64();
    let candidate_toml = format!(
        "{}{}",
        initial_toml.replace("hold_time = 90", "hold_time = 45"),
        l2vni(100)
    );
    let candidate = load_config_from_toml("evpn-missing-actors-mixed-candidate", &candidate_toml);
    let preview = config::diff_config(&initial, &candidate);
    assert!(preview.evpn_actor_missing);
    assert_eq!(preview.sighup_route, config::SighupReloadRoute::Generation);
    assert!(preview.has_reload_applied_changes());

    write_tier_test_config(&path, &candidate_toml);
    let (outcome, trace, calls) = reload_generation_with_evpn(&path, &initial, Some(&apply)).await;
    let authority = outcome.expect("the independent neighbor generation must still apply");
    assert!(matches!(authority.completion, SighupCompletion::Complete));
    assert_eq!(authority.runtime.neighbors[0].hold_time, Some(45));
    assert_eq!(authority.runtime.evpn_instances, []);
    assert_eq!(authority.desired.evpn_instances, candidate.evpn_instances);
    assert_eq!(authority.desired.neighbors[0].hold_time, Some(45));
    assert!(
        trace
            .pending_restart_required_fields
            .contains("[[evpn_instances]]")
    );
    assert!(
        trace
            .applied
            .iter()
            .any(|effect| effect.bucket == "generation.apply"),
        "{:?}",
        trace.applied
    );
    assert!(
        trace
            .applied
            .iter()
            .all(|effect| effect.bucket != "evpn_runtime.apply"),
        "{:?}",
        trace.applied
    );
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].candidate.evpn_instances.is_empty(),
        "the generation must not receive the EVPN tables that wait for a restart"
    );
    assert_eq!(
        coordinator.lock().unwrap().model().generation().as_u64(),
        coordinator_generation
    );
    std::fs::remove_file(path).ok();
}

#[tokio::test]
async fn reload_with_evpn_actors_rejects_evpn_beside_generation_like_preview() {
    let path = unique_temp_path("evpn-actors-mixed");
    let initial_toml = with_l2vnis(&[100]);
    write_tier_test_config(&path, &initial_toml);
    let initial = load_tier_test_config(&path);
    let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));
    let coordinator_generation = coordinator.lock().unwrap().model().generation().as_u64();
    let candidate_toml = format!(
        "{}{}",
        initial_toml.replace("hold_time = 90", "hold_time = 45"),
        l2vni(200)
    );
    let candidate = load_config_from_toml("evpn-actors-mixed-candidate", &candidate_toml);
    let preview = config::diff_config_running(
        &initial,
        &candidate,
        config::EvpnActors::of(&initial),
        |_, _| false,
    );
    assert!(matches!(
        &preview.sighup_route,
        config::SighupReloadRoute::Rejected { reasons }
            if reasons.iter().any(|reason| reason == "EVPN runtime tables")
    ));

    write_tier_test_config(&path, &candidate_toml);
    let (outcome, trace) = reload_evpn_only(&path, &initial, Some(&apply)).await;
    let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = &outcome else {
        panic!("runtime actors must keep rejecting the mixed candidate: {outcome:?}");
    };
    assert_eq!(failure.bucket, "reload.preflight");
    assert!(failure.error.to_string().contains("EVPN runtime tables"));
    assert!(trace.pending_restart_required_fields.is_empty());
    assert_eq!(
        coordinator.lock().unwrap().model().generation().as_u64(),
        coordinator_generation
    );
    std::fs::remove_file(path).ok();
}

/// `ApplyEvpnRuntime` changes only the running EVPN model. A neighbor edit
/// then still takes the generation route, as its preview says, and leaves that
/// model in place.
#[tokio::test]
async fn a_neighbor_reload_leaves_an_api_evpn_change_in_place() {
    let path = unique_temp_path("evpn-api-then-neighbor");
    let file = with_l2vnis(&[100]);
    write_tier_test_config(&path, &file);
    let startup = load_tier_test_config(&path);
    let (apply, coordinator) = evpn_reload_apply(&startup, Ok(()));
    let live = load_config_from_toml("evpn-api-live", &with_l2vnis(&[100, 200]));
    apply.apply_config(&live).await.unwrap();
    let generation = coordinator.lock().unwrap().model().generation();

    let edited = file.replace("hold_time = 90", "hold_time = 45");
    let preview = config::diff_config(&startup, &load_config_from_toml("evpn-api-edited", &edited));
    assert_eq!(preview.sighup_route, config::SighupReloadRoute::Generation);
    write_tier_test_config(&path, &edited);
    let (outcome, _, calls) = reload_generation_with_evpn(&path, &startup, Some(&apply)).await;
    let authority = outcome.expect("the file has no EVPN edit that could refuse the neighbor edit");
    assert_eq!(calls.len(), 1);
    assert_eq!(authority.runtime.neighbors[0].hold_time, Some(45));
    assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
    std::fs::remove_file(path).ok();
}

/// `ApplyEvpnRuntime` commits a change while a reload with an edit that waits
/// for a restart is under way. The reload must not take that change back.
#[tokio::test(start_paused = true)]
async fn a_staged_evpn_edit_does_not_replay_tables_older_than_a_concurrent_apply() {
    use crate::evpn_runtime_converger as converger;

    struct Gated(tokio::sync::Notify);
    impl converger::DaemonEvpnRuntimeConverger for Gated {
        fn converge<'a>(
            &'a self,
            _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
            _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
            _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
        ) -> converger::DaemonEvpnRuntimeConvergeFuture<'a> {
            Box::pin(async {
                self.0.notified().await;
                Ok(())
            })
        }
    }

    let path = unique_temp_path("evpn-staged-beside-apply");
    let file = with_l2vnis(&[100]);
    write_tier_test_config(&path, &file);
    let startup = load_tier_test_config(&path);
    let coordinator = Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
        startup.resolve_evpn_instances().unwrap(),
        startup.resolve_evpn_ip_vrfs().unwrap(),
        startup.resolve_ethernet_segments().unwrap(),
    )));
    let gate = Arc::new(Gated(tokio::sync::Notify::new()));
    let apply = converger::EvpnRuntimeReloadApply::new(
        Arc::clone(&coordinator),
        Arc::default(),
        Arc::clone(&gate) as _,
        startup.clone(),
    );
    let live = load_config_from_toml("evpn-concurrent-live", &with_l2vnis(&[100, 200]));
    let api = tokio::spawn({
        let (apply, live) = (apply.clone(), live.clone());
        async move { apply.apply_config(&live).await.map(drop) }
    });
    // Time moves only once every task waits: first the apply on its actors,
    // then the reload behind it.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    write_tier_test_config(&path, &(file + BLUE_IP_VRF));
    let reload = tokio::spawn({
        let (path, apply) = (path.clone(), apply.clone());
        async move { reload_evpn_only(&path, &startup, Some(&apply)).await }
    });
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(!reload.is_finished());
    gate.0.notify_one();
    api.await.unwrap().unwrap();
    // A second, wrong apply would finish too and show in the tables below, or
    // wait for the gate again.
    gate.0.notify_one();
    let (outcome, trace) = tokio::time::timeout(std::time::Duration::from_secs(60), reload)
        .await
        .expect("the reload changes no EVPN actor")
        .unwrap();
    let authority = outcome.expect("the first IP-VRF waits for a restart");
    assert_eq!(
        coordinator
            .lock()
            .unwrap()
            .model()
            .instances()
            .iter()
            .count(),
        2,
        "the reload took back the concurrent change"
    );
    assert_eq!(authority.runtime.evpn_instances, live.evpn_instances);
    assert!(
        trace
            .pending_restart_required_fields
            .contains("[[evpn_ip_vrfs]]")
    );
    std::fs::remove_file(path).ok();
}

/// Every running and new combination of two L2VNIs (one with an SVI MAC), two
/// IP-VRFs and a neighbor edit, on daemons that started without EVPN, with an
/// L2VNI and with the IP-VRFs: what the reload does is what the preview says,
/// and an edit that needs a missing actor is staged whole.
#[tokio::test]
async fn preview_and_reload_agree_on_every_evpn_actor_combination() {
    let file = |rows: u8, hold: u16| {
        let mut toml = baseline_toml().replace("hold_time = 90", &format!("hold_time = {hold}"));
        for (bit, row) in [
            l2vni(100),
            l2vni(200) + "bridge = \"br200\"\nadvertise_svi_mac = true\n",
            BLUE_IP_VRF.to_string(),
            BLUE_IP_VRF
                .replace("blue", "green")
                .replace("5000", "5001")
                .replace("00:01", "00:02"),
        ]
        .into_iter()
        .enumerate()
        {
            if rows & (1 << bit) != 0 {
                toml.push_str(&row);
            }
        }
        toml
    };
    let configs: Vec<[Config; 2]> = (0..16)
        .map(|rows| [90, 45].map(|hold| load_config_from_toml("evpn-grid", &file(rows, hold))))
        .collect();
    let path = unique_temp_path("evpn-actor-grid");
    let evpn = |config: &Config| (config.evpn_instances.clone(), config.evpn_ip_vrfs.clone());
    let mut seen = [0u32; 3];
    for start in [0b0000, 0b0001, 0b1100_usize] {
        let actors = config::EvpnActors::of(&configs[start][0]);
        for running in 0..16usize {
            let current = &configs[running][0];
            let reachable =
                config::diff_config_running(&configs[start][0], current, actors, |_, _| false);
            if reachable.evpn_actor_missing {
                continue;
            }
            for target in 0..16u8 {
                for (edited, hold) in [(false, 90), (true, 45)] {
                    let label = format!("{start:04b} {running:04b} {target:04b} {edited}");
                    let desired = &configs[usize::from(target)][usize::from(edited)];
                    let preview =
                        config::diff_config_running(current, desired, actors, |_, _| false);
                    let (apply, _) = evpn_reload_apply(&configs[start][0], Ok(()));
                    apply.apply_config(current).await.unwrap();
                    write_tier_test_config(&path, &file(target, hold));
                    let (outcome, trace, _) =
                        reload_generation_with_evpn(&path, current, Some(&apply)).await;
                    let pending = &trace.pending_restart_required_fields;
                    if matches!(
                        preview.sighup_route,
                        config::SighupReloadRoute::Rejected { .. }
                    ) {
                        seen[0] += 1;
                        assert!(
                            matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)),
                            "{label}: {outcome:?}"
                        );
                        assert!(trace.applied.is_empty(), "{label}");
                        assert!(edited && !preview.evpn_actor_missing, "{label}");
                        continue;
                    }
                    let authority = outcome.expect(&label);
                    assert!(
                        matches!(authority.completion, SighupCompletion::Complete),
                        "{label}"
                    );
                    assert_eq!(
                        evpn(authority.desired.config_ref()),
                        evpn(desired),
                        "{label}"
                    );
                    assert_eq!(
                        authority.runtime.neighbors[0].hold_time,
                        Some(hold),
                        "{label}"
                    );
                    let staged = preview.evpn_runtime_change_class.is_restart_required();
                    assert_eq!(staged, preview.evpn_actor_missing, "{label}");
                    seen[1 + usize::from(staged)] += 1;
                    let ran = if staged { current } else { desired };
                    assert_eq!(evpn(&authority.runtime), evpn(ran), "{label}");
                    for (field, changed) in [
                        ("[[evpn_instances]]", preview.evpn_instances_changed),
                        ("[[evpn_ip_vrfs]]", preview.evpn_ip_vrfs_changed),
                    ] {
                        assert_eq!(
                            pending.contains(field),
                            staged && changed,
                            "{label} {field}"
                        );
                    }
                }
            }
        }
    }
    assert!(seen.iter().all(|count| *count > 0), "{seen:?}");
    std::fs::remove_file(path).ok();
}
