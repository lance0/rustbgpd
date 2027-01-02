use super::*;

mod condition_rollback;
mod event_dependencies;
mod import_pairing_dynamic;
mod import_repair;
mod scoped_honor_identity;
pub(in crate::peer_manager) mod scoped_honor_work;
mod transaction;
use rustbgpd_rib::PeerId;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Weak;

use crate::config::{
    PreparedDatasetGeneration, ReloadPeerAction, ReloadPeerActionKind, plan_reload_peer_actions,
};
use crate::peer_manager::generation::{CompensatedGeneration, ReloadGenerationOutcome};
use rustbgpd_policy::PolicyAction;

type ExportInstallHook = Box<dyn FnOnce(Option<PolicyChain>) + Send>;

/// Per-session counters for the fake sessions a generation drives.
#[derive(Default)]
struct GenerationSessionCounters {
    import_installs: AtomicU32,
    /// Drop the reply to this many import-policy updates without installing.
    drop_import_replies: AtomicU32,
    /// Install this many import (export) policy updates but lose the replies.
    lost_import_acks: AtomicU32,
    lost_export_acks: AtomicU32,
    /// The chain this session last installed, as a session holds only its
    /// current chain; meaningful once the matching install counter is nonzero.
    installed_import: Mutex<Option<PolicyChain>>,
    import_install_bound: Mutex<Option<u32>>,
    installed_export: Mutex<Option<PolicyChain>>,
    export_installs: AtomicU32,
    /// Reject this many export-policy updates without installing them.
    reject_export_updates: AtomicU32,
    /// Runs once, with the chain of the first export-policy update this
    /// session installs, before that update is acknowledged.
    on_export_install: Mutex<Option<ExportInstallHook>>,
    /// Once this many export updates are installed (0: never), drop the rest
    /// without installing or answering them.
    drop_exports_after: AtomicU32,
    /// Refuse this many runtime-config updates before any change, as a
    /// session does that holds a message for a full RIB mailbox.
    refuse_runtime_updates: AtomicU32,
    /// Report every runtime-config update as timed out and withdrawn.
    time_out_runtime_updates: AtomicBool,
    runtime_config_updates: AtomicU32,
    runtime_knobs: Mutex<Vec<rustbgpd_transport::PeerRuntimeConfigUpdate>>,
    drop_runtime_reply: AtomicBool,
    /// Install every runtime-config update but answer only this many
    /// (0: all of them).
    answer_runtime_updates: AtomicU32,
    runtime_remove_private_as: Mutex<Option<rustbgpd_transport::RemovePrivateAs>>,
    route_refreshes: AtomicU32,
    /// This many Route Refresh requests find the session in one long turn,
    /// three times the wait for an answer. Requests queued behind one are
    /// taken together with it.
    long_turns: AtomicU32,
    /// Milliseconds: length of a long turn (0: the default) and of a second
    /// one that starts after the first command answered behind it.
    long_turn_ms: AtomicU32,
    second_turn_ms: AtomicU32,
    on_refresh: Mutex<Option<import_repair::RefreshHook>>,
    on_down_read: Mutex<Option<import_repair::DownHook>>,
    down_reads: AtomicU32,
    refresh_families: Mutex<Vec<(Afi, Safi)>>,
    refresh_failures: Mutex<std::collections::VecDeque<rustbgpd_transport::PeerCommandError>>,
    states: Mutex<std::collections::VecDeque<SessionState>>,
    no_route_refresh: AtomicBool,
    state_queries: AtomicU32,
    resume_state_query: Mutex<Option<oneshot::Receiver<()>>>,
    drop_state_after: AtomicU32,
    /// 1-based state queries whose reply arrives only after the ordinary
    /// per-peer probe deadline.
    late_state_queries: Mutex<BTreeSet<u32>>,
    /// Answer late the state query that follows this 1-based export-policy
    /// install (0: none).
    late_state_query_after_export: AtomicU32,
    export_owners: Mutex<Vec<PolicyOwners>>,
    stops: AtomicU32,
    /// Go on after a stop, as a real session does that an operator disables.
    outlives_stop: AtomicBool,
    starts: AtomicU32,
    bfd_downs: AtomicU32,
    link_checks: AtomicU32,
}

#[expect(
    clippy::too_many_lines,
    reason = "one fake session answers every command shape a generation drives"
)]
fn generation_session(addr: IpAddr) -> (PeerHandle, Arc<GenerationSessionCounters>) {
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let (publication, receiver) =
        tokio::sync::watch::channel(Some(installed_policy(1, Some(&PolicyChain::new(vec![])))));
    let counters = Arc::new(GenerationSessionCounters::default());
    let in_task = counters.clone();
    let task = tokio::spawn(async move {
        let mut queued = 0;
        let (mut turn_done, mut second_turn) = (false, false);
        while let Some(command) = session_rx.recv().await {
            if std::mem::take(&mut second_turn) {
                let ms = in_task.second_turn_ms.load(Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(ms.into())).await;
            }
            let command = crate::peer_manager::test_support::acknowledge_test_shutdown(command);
            queued = usize::saturating_sub(queued, 1);
            match command {
                PeerCommand::UpdateImportPolicy {
                    policy,
                    limits,
                    reply,
                    ..
                } => {
                    if in_task.drop_import_replies.load(Ordering::SeqCst) > 0 {
                        in_task.drop_import_replies.fetch_sub(1, Ordering::SeqCst);
                        drop(reply);
                        continue;
                    }
                    let generation = in_task.import_installs.fetch_add(1, Ordering::SeqCst) + 2;
                    publication.send_replace(Some(installed_policy(
                        u64::from(generation),
                        policy.as_deref(),
                    )));
                    *in_task.installed_import.lock().unwrap() = policy.as_deref().cloned();
                    *in_task.import_install_bound.lock().unwrap() =
                        limits.and_then(|l| l.max_prefixes);
                    answer_policy_update(&in_task.lost_import_acks, reply);
                }
                PeerCommand::UpdateExportPolicy { policy, reply, .. } => {
                    if in_task.reject_export_updates.load(Ordering::SeqCst) > 0 {
                        in_task.reject_export_updates.fetch_sub(1, Ordering::SeqCst);
                        let _ =
                            reply.send(Err(rustbgpd_transport::PeerCommandError::CommandFailed(
                                "injected export-policy apply failure".to_string(),
                            )));
                        continue;
                    }
                    let drop_after = in_task.drop_exports_after.load(Ordering::SeqCst);
                    if drop_after != 0
                        && in_task.export_installs.load(Ordering::SeqCst) >= drop_after
                    {
                        continue;
                    }
                    if let Some(owners) = policy.as_deref().and_then(PolicyOwners::observe) {
                        in_task.export_owners.lock().unwrap().push(owners);
                    }
                    let installs = in_task.export_installs.fetch_add(1, Ordering::SeqCst) + 1;
                    if installs == in_task.late_state_query_after_export.load(Ordering::SeqCst) {
                        let next = in_task.state_queries.load(Ordering::SeqCst) + 1;
                        in_task.late_state_queries.lock().unwrap().insert(next);
                    }
                    *in_task.installed_export.lock().unwrap() = policy.as_deref().cloned();
                    if let Some(hook) = in_task.on_export_install.lock().unwrap().take() {
                        hook(policy.as_deref().cloned());
                    }
                    answer_policy_update(&in_task.lost_export_acks, reply);
                }
                PeerCommand::UpdateRuntimeConfig { config, reply, .. } => {
                    if in_task.refuse_runtime_updates.load(Ordering::SeqCst) > 0 {
                        in_task
                            .refuse_runtime_updates
                            .fetch_sub(1, Ordering::SeqCst);
                        let _ = reply.send(Err(
                            rustbgpd_transport::PeerCommandError::PendingRibAdmission,
                        ));
                        continue;
                    }
                    if in_task.time_out_runtime_updates.load(Ordering::SeqCst) {
                        let _ = reply.send(Err(rustbgpd_transport::PeerCommandError::TimedOut {
                            operation: "update_runtime_config",
                            deadline: Duration::from_millis(500),
                        }));
                        continue;
                    }
                    *in_task.runtime_remove_private_as.lock().unwrap() =
                        Some(config.remove_private_as);
                    let updates = in_task
                        .runtime_config_updates
                        .fetch_add(1, Ordering::SeqCst)
                        + 1;
                    in_task.runtime_knobs.lock().unwrap().push(*config);
                    let answered = in_task.answer_runtime_updates.load(Ordering::SeqCst);
                    if !in_task.drop_runtime_reply.load(Ordering::SeqCst)
                        && (answered == 0 || updates <= answered)
                    {
                        let _ = reply.send(Ok(false));
                    }
                }
                PeerCommand::SendRouteRefresh {
                    afi,
                    safi,
                    ticket,
                    reply,
                    ..
                } => {
                    if queued == 0 && in_task.long_turns.load(Ordering::SeqCst) > 0 {
                        in_task.long_turns.fetch_sub(1, Ordering::SeqCst);
                        let ms = in_task.long_turn_ms.load(Ordering::SeqCst);
                        tokio::time::sleep(if ms == 0 {
                            PEER_LIFECYCLE_COMMAND_TIMEOUT * 3
                        } else {
                            Duration::from_millis(ms.into())
                        })
                        .await;
                        turn_done = true;
                        queued = session_rx.len() + 1;
                    }
                    in_task.refresh_families.lock().unwrap().push((afi, safi));
                    in_task.route_refreshes.fetch_add(1, Ordering::SeqCst);
                    if let Some(answer) = in_task.on_refresh.lock().unwrap().take() {
                        answer(reply);
                        continue;
                    }
                    if !ticket.claim() {
                        continue;
                    }
                    second_turn |= std::mem::take(&mut turn_done);
                    let outcome = in_task
                        .refresh_failures
                        .lock()
                        .unwrap()
                        .pop_front()
                        .map_or(Ok(rustbgpd_transport::RefreshAnswer::Requested), Err);
                    let _ = reply.send(outcome);
                }
                PeerCommand::QueryImportPolicyTermHits { reply } => {
                    let _ = reply.send(Some(rustbgpd_transport::ImportPolicyTermHits {
                        generation: 1,
                        evals: 0,
                        eval_errors: 0,
                        last_error: None,
                        terms: Vec::new(),
                    }));
                }
                PeerCommand::ConfirmDownImport { reply } => {
                    in_task.down_reads.fetch_add(1, Ordering::SeqCst);
                    if let Some(answer) = in_task.on_down_read.lock().unwrap().take() {
                        answer(reply);
                    }
                }
                PeerCommand::QueryState { reply } => {
                    second_turn |= std::mem::take(&mut turn_done);
                    let query = in_task.state_queries.fetch_add(1, Ordering::SeqCst) + 1;
                    let resume = in_task.resume_state_query.lock().unwrap().take();
                    if let Some(resume) = resume {
                        resume.await.unwrap();
                    }
                    let drop_after = in_task.drop_state_after.load(Ordering::SeqCst);
                    if drop_after != 0 && query >= drop_after {
                        drop(reply);
                        continue;
                    }
                    let fsm = {
                        let mut states = in_task.states.lock().unwrap();
                        if states.len() > 1 {
                            states.pop_front().unwrap()
                        } else {
                            states.front().copied().unwrap_or(SessionState::Established)
                        }
                    };
                    let mut state = policy_test_peer_state(addr, fsm);
                    state.negotiated_session = Some(test_negotiated_session(
                        !in_task.no_route_refresh.load(Ordering::SeqCst),
                    ));
                    if in_task.no_route_refresh.load(Ordering::SeqCst) {
                        state
                            .negotiated_session
                            .as_mut()
                            .unwrap()
                            .families
                            .push((Afi::Ipv6, Safi::Unicast));
                    }
                    state.four_octet_as = Some(true);
                    if in_task.late_state_queries.lock().unwrap().contains(&query) {
                        tokio::spawn(async move {
                            tokio::time::sleep(PEER_QUERY_TIMEOUT * 2).await;
                            let _ = reply.send(state);
                        });
                        continue;
                    }
                    let _ = reply.send(state);
                }
                PeerCommand::Stop { .. } if in_task.outlives_stop.load(Ordering::SeqCst) => {
                    in_task.stops.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } => {
                    in_task.stops.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::Start => {
                    in_task.starts.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::BfdDown => {
                    in_task.bfd_downs.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::CheckLinks => {
                    in_task.link_checks.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        drop(publication);
        Ok(())
    });
    (
        PeerHandle::from_parts_with_import_policy_counters(session_tx, task, receiver),
        counters,
    )
}

/// Acknowledge an installed policy update, or lose the reply while `lost` is
/// nonzero.
fn answer_policy_update(
    lost: &AtomicU32,
    reply: oneshot::Sender<Result<(), rustbgpd_transport::PeerCommandError>>,
) {
    if lost.load(Ordering::SeqCst) > 0 {
        lost.fetch_sub(1, Ordering::SeqCst);
    } else {
        let _ = reply.send(Ok(()));
    }
}

/// A RIB stub that acknowledges every export-policy transition shape the
/// policy snapshot and its rollback can issue.
fn spawn_generation_rib(
    drop_refresh_reply: bool,
) -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<()>) {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(256);
    let drainer = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            scoped_honor_work::rib_message(&update);
            match update {
                RibUpdate::SetExportReloadHolds { reply, .. } => {
                    let _ = reply.send(());
                }
                RibUpdate::ReplacePeerExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. } => {
                    let _ = reply.send(Ok(Vec::new()));
                }
                RibUpdate::RefreshPeerOutbound { reply, .. }
                | RibUpdate::ReevaluatePeerExportPolicies { reply, .. } => {
                    if !drop_refresh_reply {
                        let _ = reply.send(Ok(()));
                    }
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    let receipts = replacements
                        .iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect();
                    let _ = reply.send(Ok(receipts));
                }
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
                }
                RibUpdate::PublishDampeningOwners { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                    let _ = reply.send(0);
                }
                _ => {}
            }
        }
    });
    (rib_tx, drainer)
}

struct GenerationHarness {
    mgr: PeerManager,
    counters: BTreeMap<IpAddr, Arc<GenerationSessionCounters>>,
    rib: tokio::task::JoinHandle<()>,
}

impl GenerationHarness {
    /// A manager running `config` with one fake Established session per
    /// static neighbor, installed from the same resolution the reload
    /// planner compares against.
    fn new(config: &Config) -> Self {
        Self::new_at(config, None)
    }

    /// As [`Self::new`], started inside a planned restart's window as the
    /// daemon starts: the startup neighbors are the restart's roster.
    fn new_at(config: &Config, restart_until: Option<std::time::Instant>) -> Self {
        Self::with_sessions(config, restart_until, generation_session)
    }

    fn with_sessions(
        config: &Config,
        restart_until: Option<std::time::Instant>,
        session: impl Fn(IpAddr) -> (PeerHandle, Arc<GenerationSessionCounters>),
    ) -> Self {
        let (_tx, rx) = mpsc::channel(16);
        let (rib_tx, rib) = spawn_generation_rib(false);
        let mgr = PeerManager::new_with_config(
            rx,
            mpsc::channel(1).1,
            config.global.asn,
            config.global.router_id.parse().unwrap(),
            None,
            restart_until,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            config.clone(),
        )
        .with_planned_restart_peers(&config.resolved_neighbors().unwrap());
        let mut harness = Self {
            mgr,
            counters: BTreeMap::new(),
            rib,
        };
        for resolved in config.resolved_neighbors().unwrap() {
            let addr = resolved.transport_config.remote_addr.ip();
            harness.install_session(&key(addr), resolved, session(addr));
        }
        harness
    }

    /// One fake Established session for `resolved`, keyed `peer_key`.
    fn install(&mut self, peer_key: &PeerKey, resolved: crate::config::ResolvedNeighbor) {
        self.install_session(peer_key, resolved, generation_session(peer_key.address));
    }

    fn install_session(
        &mut self,
        peer_key: &PeerKey,
        resolved: crate::config::ResolvedNeighbor,
        (handle, counters): (PeerHandle, Arc<GenerationSessionCounters>),
    ) {
        self.counters.insert(peer_key.address, counters);
        let session_id = self.mgr.next_session_id.max(1);
        let tcp_ao_protected = resolved.transport_config.tcp_ao.is_some();
        self.mgr.peers.insert(
            peer_key.clone(),
            ManagedPeer::new(
                handle,
                session_id,
                ManagedPeerState {
                    admin_down: None,
                    policy_known_down: false,
                    import_install_unknown: false,
                    export_install_unknown: false,
                    remote_asn: resolved.transport_config.peer.remote_asn,
                    description: resolved.label,
                    peer_group: resolved.peer_group,
                    configured_local_address: None,
                    configured_local_asn: None,
                    configured_local_asn_mode: None,
                    enabled: true,
                    operator_disabled: false,
                    hold_time: Some(resolved.transport_config.peer.hold_time),
                    max_prefixes: resolved.transport_config.max_prefixes,
                    max_prefix_restart_seconds: resolved.max_prefix_restart_seconds,
                    transport_config: resolved.transport_config,
                    import_policy: resolved.import_policy,
                    export_policy: resolved.export_policy,
                    pending_inbound: None,
                    is_dynamic: false,
                    rfc8212_external: resolved.rfc8212_external,
                    tcp_ao_protected,
                    tcp_ao_rotation: TcpAoRotationStatus::default(),
                    accepted_dynamic_range: None,
                    next_dynamic_range: None,
                    pending_refresh: false,
                    pending_export_apply: false,
                    advertise_graceful_shutdown: false,
                },
            ),
        );
        self.mgr.register_session(session_id, peer_key);
        self.mgr.next_session_id = session_id + 1;
    }

    /// The peer an interface-only neighbor on `interface` bound to
    /// `address%ifindex`, installed as the unnumbered lifecycle installs it.
    fn add_bound_interface_only(
        &mut self,
        interface: &str,
        address: &str,
        ifindex: u32,
    ) -> PeerKey {
        let config = self.mgr.current_config.clone();
        let neighbor = config.neighbors.interface_only_on(interface).unwrap();
        let resolved = config
            .resolve_bound_interface_neighbor(neighbor, address.parse().unwrap(), ifindex)
            .unwrap();
        let peer_key = PeerKey::new(address.parse().unwrap(), Some(interface.to_owned()), None);
        self.install(&peer_key, resolved);
        #[cfg(target_os = "linux")]
        self.mgr.record_bound_port(interface, &peer_key);
        peer_key
    }

    fn add_dynamic(&mut self, address: &str, group: &str, enabled: bool) -> PeerKey {
        let address = address.parse().unwrap();
        let (handle, counters) = generation_session(address);
        self.counters.insert(address, counters);
        let session_id = self.mgr.next_session_id;
        self.mgr.next_session_id += 1;
        insert_test_dynamic_managed_peer(
            &mut self.mgr,
            address,
            session_id,
            handle,
            enabled,
            "10.9.0.0".parse().unwrap(),
            24,
            group,
        );
        let peer = key(address);
        let managed = self.mgr.peers.get_mut(&peer).unwrap();
        managed.rfc8212_external = true;
        let resolved = self
            .mgr
            .current_config
            .resolve_dynamic_neighbor(
                address,
                managed.remote_asn,
                &managed.description,
                &self.mgr.current_config.peer_groups[group],
                group,
                managed.rfc8212_external,
            )
            .unwrap();
        managed.import_policy = resolved.import_policy;
        managed.export_policy = resolved.export_policy;
        managed.max_prefixes = resolved.transport_config.max_prefixes;
        managed.max_prefix_restart_seconds = resolved.max_prefix_restart_seconds;
        self.mgr
            .peers
            .set_transport_config(&peer, resolved.transport_config);
        peer
    }

    fn session_id(&self, address: &str) -> u64 {
        self.mgr.peers[&key(address.parse().unwrap())].session_id()
    }

    fn export_installs(&self, address: &str) -> u32 {
        self.counters[&address.parse::<IpAddr>().unwrap()]
            .export_installs
            .load(Ordering::SeqCst)
    }

    fn runtime_config_updates(&self, address: &str) -> u32 {
        self.counters[&address.parse::<IpAddr>().unwrap()]
            .runtime_config_updates
            .load(Ordering::SeqCst)
    }

    fn export_med(&self, address: &str) -> Option<u32> {
        self.export_med_of(&key(address.parse().unwrap()))
    }

    fn export_med_of(&self, peer: &PeerKey) -> Option<u32> {
        let chain = self.mgr.peers[peer]
            .export_policy
            .as_ref()
            .expect("export chain installed");
        chain.evaluate(&sample_route()).modifications.set_med
    }

    async fn apply(&mut self, candidate: &Config) -> ReloadGenerationOutcome {
        let actions = plan_reload_peer_actions(&self.mgr.current_config, candidate).unwrap();
        Box::pin(self.mgr.apply_reload_generation(
            candidate.clone(),
            actions,
            PreparedDatasetGeneration::default(),
        ))
        .await
    }

    async fn shutdown(mut self) {
        for (_, managed) in self.mgr.peers.drain() {
            let _ = managed.into_parts().0.shutdown().await;
        }
    }
}

/// A reload enables a configured-down neighbor and is then undone. The record
/// of the rejected reload names the neighbor exactly when the undo's stop
/// found no room behind that start.
#[tokio::test(start_paused = true)]
async fn rejected_reload_record_names_a_stop_in_line() {
    use crate::reload;

    let current = load_test_config(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[neighbors]]\naddress = \"192.0.2.1\"\nremote_asn = 65002\nadmin_down = true\n\
         [[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65003\n",
    );
    let peer = key("192.0.2.1".parse().unwrap());
    let mut next = current.clone();
    next.neighbors[0].admin_down = None;
    next.neighbors[1].description = Some("edited".into());

    let mut listed = Vec::new();
    for room in [1, 2] {
        let mut h = GenerationHarness::new(&current);
        let managed = h.mgr.peers.get_mut(&peer).unwrap();
        managed.admin_down = Some(String::new());
        managed.enabled = false;
        let sid = h.mgr.peers[&peer].session_id();
        let (sender, mut commands) = mpsc::channel(room);
        let session = PeerHandle::from_parts(sender, tokio::spawn(std::future::pending()));
        h.mgr.peers.replace_handle(&peer, session, sid).unwrap();
        h.mgr
            .inject_hot_update_refusals
            .insert(key("192.0.2.2".parse().unwrap()));
        let (peers, rx) = mpsc::channel(16);
        let (internal, internal_rx) = mpsc::channel(4);
        h.mgr.rx = rx;
        h.mgr.internal_rx = Some(internal_rx);
        let running = tokio::spawn(h.mgr.run());
        let trace = reload::SighupReloadTraceHandle::default();
        let outcome = Box::pin(reload::reload_config_with_tcp_ao_recorded(
            reload::SighupReloadPlan {
                baseline_runtime: current.clone(),
                desired: crate::config::AcceptedConfigSnapshot::from_config_for_test(next.clone()),
                honor_redrive: reload::HonorRedrive::default(),
                running_cluster_id: None,
            },
            None,
            None,
            &peers,
            Some(&internal),
            None,
            None,
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        ))
        .await;
        let reload::SighupReloadOutcome::CleanNoEffect(error) = outcome else {
            panic!("{outcome:?}");
        };
        let started = std::time::SystemTime::now();
        let record = crate::last_sighup_record(started, &Ok(Err(error)), &trace.lock().unwrap());
        assert_eq!(record.outcome, "rejected_no_effect");
        assert_eq!(record.failure_bucket, "generation.apply");
        let stops = record.unapplied.into_iter();
        let stops = stops.filter(|effect| effect.bucket == "neighbors.stop");
        listed.push((room, stops.map(|effect| effect.target).collect()));

        // The stop is behind the start either way, listed or not.
        assert!(matches!(commands.recv().await, Some(PeerCommand::Start)));
        let stop = commands.recv().await;
        assert!(matches!(stop, Some(PeerCommand::Stop { .. })));
        running.abort();
        h.rib.abort();
    }
    assert_eq!(listed, [(1, vec![peer.to_string()]), (2, vec![])]);
}

/// No stop admission wait, even when every session queue is full.
#[tokio::test(start_paused = true)]
async fn admin_down_reload_does_not_wait_one_window_per_full_queue() {
    use super::command_fan_out::wedged_session;
    use std::fmt::Write as _;

    let mut elapsed = Vec::new();
    for count in [1, 8, 32] {
        let mut text = String::from(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"\n",
        );
        for n in 1..=count {
            writeln!(
                text,
                "[[neighbors]]\naddress = \"192.0.2.{n}\"\nremote_asn = 65002"
            )
            .unwrap();
        }
        let mut next = load_test_config(&text);
        let mut harness =
            GenerationHarness::with_sessions(&next, None, |_| (wedged_session(), Arc::default()));
        for neighbor in next.neighbors.all_mut() {
            neighbor.admin_down = Some(true);
        }
        let start = tokio::time::Instant::now();
        let outcome = harness.apply(&next).await;
        elapsed.push((count, start.elapsed()));
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(receipt.stops_pending.len(), count);
        for (peer, managed) in &harness.mgr.peers {
            assert!(!managed.enabled && receipt.stops_pending.contains(peer));
        }
        harness.rib.abort();
    }
    assert_eq!(
        elapsed,
        [
            (1, Duration::ZERO),
            (8, Duration::ZERO),
            (32, Duration::ZERO)
        ]
    );
}

/// Use the same emitted A/B policy files as the mixed dual-stack filtering
/// measurement, with three changed members and one stable member.
fn generated_filter_fixture() -> RsFixture {
    generated_scenario_fixture("4", "3", &[("GEN_FILTER_COUNT", "1")])
}

fn generated_scenario_fixture(peers: &str, changed: &str, env: &[(&str, &str)]) -> RsFixture {
    let dir = tempfile::tempdir().unwrap();
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/bench/scale/reloadstall/gen-scenario.py"
        ))
        .arg(peers)
        .arg(dir.path())
        .args(["1790", changed])
        .env("GEN_DUALSTACK", "1")
        .envs(env.iter().copied())
        .env_remove("GEN_IBGP_RR_ASN")
        .env_remove("GEN_TRIP_MAX_PREFIXES")
        .env_remove("GEN_TRIP_RESTART_SECONDS")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    RsFixture {
        config_path: dir.path().join("config.toml"),
        dir,
    }
}

type GenerationPolicyCommands = Arc<Mutex<Vec<(&'static str, Vec<IpAddr>)>>>;

fn record_generation_policy_commands(
    harness: &mut GenerationHarness,
) -> (GenerationPolicyCommands, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let commands = Arc::clone(&recorded);
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            let entry = match &command {
                RibUpdate::PrepareExportPolicyDestination { peer, .. } => {
                    Some(("prepare", vec![peer.addr()]))
                }
                RibUpdate::ReplacePeerExportPolicy { peer, .. } => {
                    Some(("replace", vec![peer.addr()]))
                }
                RibUpdate::ReplacePeerExportPolicies { replacements, .. }
                | RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. } => {
                    Some((
                        "replace",
                        replacements
                            .iter()
                            .map(|replacement| replacement.peer.addr())
                            .collect(),
                    ))
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => Some((
                    "restore",
                    replacements
                        .iter()
                        .map(|replacement| replacement.peer.addr())
                        .collect(),
                )),
                RibUpdate::RefreshPeerOutbound { peer, .. } => Some(("refresh", vec![peer.addr()])),
                RibUpdate::ReevaluatePeerExportPolicies { peers, .. } => {
                    Some(("reevaluate", peers.iter().map(|peer| peer.addr()).collect()))
                }
                _ => None,
            };
            if let Some(entry) = entry {
                commands.lock().unwrap().push(entry);
            }
            if downstream.send(command).await.is_err() {
                break;
            }
        }
    });
    (recorded, task)
}

type PolicyCounterPair = (
    Arc<rustbgpd_policy::PolicyHitCounters>,
    Arc<rustbgpd_policy::PolicyHitCounters>,
);

fn installed_policy_counters(harness: &GenerationHarness) -> BTreeMap<IpAddr, PolicyCounterPair> {
    harness
        .mgr
        .peers
        .iter()
        .map(|(peer, managed)| {
            let import = managed.import_policy.as_ref().unwrap();
            let export = managed.export_policy.as_ref().unwrap();
            let _ = import.evaluate(&sample_route());
            let _ = export.evaluate(&sample_route());
            (
                peer.address,
                (
                    Arc::clone(import.hit_counters()),
                    Arc::clone(export.hit_counters()),
                ),
            )
        })
        .collect()
}

#[tokio::test]
async fn generated_filter_generation_skips_unused_source_sets_and_keeps_installed_counters() {
    let fixture = generated_filter_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let counters = installed_policy_counters(&harness);
    let (rib_commands, relay) = record_generation_policy_commands(&mut harness);
    let stable: IpAddr = "127.1.0.4".parse().unwrap();
    for generation in ["b", "a", "b"] {
        std::fs::copy(
            fixture.dir.path().join(format!("gen-{generation}.rpol")),
            fixture.dir.path().join("member.rpol"),
        )
        .unwrap();
        let candidate = fixture.load();
        let before = harness.mgr.peers[&key(stable)]
            .export_policy
            .as_ref()
            .unwrap();
        let next = candidate.resolve_neighbor(&candidate.neighbors[3]).unwrap();
        if generation == "b" {
            assert_ne!(before, next.export_policy.as_ref().unwrap());
        }
        assert_eq!(
            before.compiled(),
            next.export_policy.as_ref().unwrap().compiled()
        );
        let outcome = harness.apply(&candidate).await;
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(receipt.policy_updated, 3);
        assert_eq!(
            harness.mgr.current_config, candidate,
            "candidate catalog adopted"
        );
        for (peer, managed) in &harness.mgr.peers {
            assert!(Arc::ptr_eq(
                managed.import_policy.as_ref().unwrap().hit_counters(),
                &counters[&peer.address].0
            ));
            assert!(counters[&peer.address].0.evals() > 0);
            assert_eq!(
                harness.counters[&peer.address]
                    .import_installs
                    .load(Ordering::SeqCst),
                0
            );
            assert_eq!(
                harness.counters[&peer.address]
                    .route_refreshes
                    .load(Ordering::SeqCst),
                0
            );
        }
        assert!(Arc::ptr_eq(
            harness.mgr.peers[&key(stable)]
                .export_policy
                .as_ref()
                .unwrap()
                .hit_counters(),
            &counters[&stable].1
        ));
        assert_eq!(harness.export_installs("127.1.0.4"), 0);
    }
    let commands = rib_commands.lock().unwrap().clone();
    assert_eq!(
        commands
            .iter()
            .filter(|(kind, _)| *kind == "replace")
            .count(),
        3
    );
    assert!(commands.iter().all(|(_, peers)| !peers.contains(&stable)));
    for peer in ["127.1.0.1", "127.1.0.2", "127.1.0.3"] {
        assert_eq!(harness.export_installs(peer), 3);
    }
    harness.shutdown().await;
    relay.await.unwrap();
}

#[tokio::test]
async fn generated_filter_noop_hot_update_and_late_rollback_preserve_installed_policies() {
    for compensate in [false, true] {
        let fixture = generated_filter_fixture();
        let prior = fixture.load();
        let mut harness = GenerationHarness::new(&prior);
        let counters = installed_policy_counters(&harness);
        let (rib_commands, relay) = record_generation_policy_commands(&mut harness);
        let stable: IpAddr = "127.1.0.4".parse().unwrap();
        std::fs::copy(
            fixture.dir.path().join("gen-b.rpol"),
            fixture.dir.path().join("member.rpol"),
        )
        .unwrap();
        let mut candidate = fixture.load();
        candidate.neighbors[3].max_prefixes = Some(1000);
        if compensate {
            candidate.neighbors[2].hold_time = Some(60);
            harness
                .mgr
                .inject_reconfigure_failures
                .insert(key("127.1.0.3".parse().unwrap()), 0);
        }
        let outcome = harness.apply(&candidate).await;
        if compensate {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
                "{outcome:?}"
            );
            assert_eq!(harness.mgr.current_config, prior);
            assert_eq!(
                harness.mgr.peers[&key(stable)].max_prefixes,
                prior.neighbors[3].max_prefixes
            );
        } else {
            let ReloadGenerationOutcome::Applied(receipt) = outcome else {
                panic!("{outcome:?}")
            };
            assert_eq!(receipt.policy_updated, 3);
            assert_eq!(receipt.hot_updated, 1);
            assert_eq!(harness.mgr.current_config, candidate);
            assert_eq!(harness.mgr.peers[&key(stable)].max_prefixes, Some(1000));
        }
        assert_eq!(
            harness.runtime_config_updates("127.1.0.4"),
            if compensate { 2 } else { 1 }
        );
        assert_eq!(harness.export_installs("127.1.0.4"), 0);
        assert_eq!(
            harness.counters[&stable]
                .import_installs
                .load(Ordering::SeqCst),
            0
        );
        assert_eq!(
            harness.counters[&stable]
                .route_refreshes
                .load(Ordering::SeqCst),
            0
        );
        let installed = &harness.mgr.peers[&key(stable)];
        assert!(Arc::ptr_eq(
            installed.import_policy.as_ref().unwrap().hit_counters(),
            &counters[&stable].0
        ));
        assert!(Arc::ptr_eq(
            installed.export_policy.as_ref().unwrap().hit_counters(),
            &counters[&stable].1
        ));
        assert!(
            rib_commands
                .lock()
                .unwrap()
                .iter()
                .all(|(_, peers)| !peers.contains(&stable))
        );
        for changed in ["127.1.0.1", "127.1.0.2"] {
            assert_eq!(
                harness.export_installs(changed),
                if compensate { 2 } else { 1 }
            );
        }
        assert_eq!(
            std::fs::read(fixture.dir.path().join("member.rpol")).unwrap(),
            std::fs::read(fixture.dir.path().join("gen-b.rpol")).unwrap()
        );
        harness.shutdown().await;
        relay.await.unwrap();
    }
}

/// Generation compensation re-applies the prior chains as a forward
/// snapshot, so it pays the same remainder walk. With the changed peers on
/// two export pairs, the pair the cohort did not take costs one RIB command
/// in each direction, not one per member, and the generation still ends
/// `FullyCompensated`.
#[tokio::test]
async fn compensated_generation_batches_the_remainder_pair_in_both_directions() {
    let fixture = generated_scenario_fixture("5", "4", &[("GEN_EXPORT_PAIRS", "2")]);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (rib_commands, relay) = record_generation_policy_commands(&mut harness);
    let remainder: Vec<IpAddr> = ["127.1.0.3", "127.1.0.4"]
        .map(|peer| peer.parse().unwrap())
        .to_vec();
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let mut candidate = fixture.load();
    // A session replacement that fails after the policy step forces the
    // compensating replay of every prior chain.
    candidate.neighbors[4].hold_time = Some(60);
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("127.1.0.5".parse().unwrap()), 0);
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    let replaces: Vec<Vec<IpAddr>> = rib_commands
        .lock()
        .unwrap()
        .iter()
        .filter(|(kind, _)| *kind == "replace")
        .map(|(_, peers)| peers.clone())
        .collect();
    assert_eq!(
        replaces
            .iter()
            .filter(|peers| peers.iter().any(|peer| remainder.contains(peer)))
            .collect::<Vec<_>>(),
        vec![&remainder, &remainder],
        "the remainder pair takes one RIB command forward and one in compensation: {replaces:?}"
    );
    for changed in ["127.1.0.1", "127.1.0.2", "127.1.0.3", "127.1.0.4"] {
        assert_eq!(harness.export_installs(changed), 2);
    }
    harness.shutdown().await;
    relay.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn transaction_projects_bound_interface_policy() {
    Box::pin(project_live_export(
        r#"[[neighbors]]
interface = "swp1"
remote_asn = 65030
families = ["ipv6_unicast"]
export_policy_chain = ["f"]"#,
        Afi::Ipv6,
        |h| h.add_bound_interface_only("swp1", "fe80::1", 7),
    ))
    .await;
}

#[tokio::test]
async fn transaction_projects_dynamic_member_policy() {
    Box::pin(project_live_export(
        r#"[peer_groups.edge]
families = ["ipv4_unicast"]
export_policy_chain = ["f"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "edge"
remote_asn = 65030"#,
        Afi::Ipv4,
        |h| h.add_dynamic("10.9.0.7", "edge", true),
    ))
    .await;
}

#[tokio::test]
async fn transaction_projects_dynamic_readmission_under_candidate_group() {
    let current = load_test_config(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.edge]
families = ["ipv4_unicast"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "edge"
"#,
    );
    let mut h = GenerationHarness::new(&current);
    let key = h.add_dynamic("10.9.0.7", "edge", true);
    h.mgr.peers.get_mut(&key).unwrap().remote_asn = 65001;
    let (id, _out) = register_plan_member(&mut h, &key, Afi::Ipv4).await;
    let mut restricted = current.clone();
    restricted
        .peer_groups
        .get_mut("edge")
        .unwrap()
        .remove_private_as = Some("all".into());
    // The local-AS session survives the restriction. Removing it makes
    // the same member eligible for a reset again.
    let mut transitions = Vec::new();
    for candidate in [restricted, current] {
        let text = toml::to_string_pretty(&candidate).unwrap();
        let plan = Box::pin(h.mgr.plan_config_transaction(&text, None, true))
            .await
            .unwrap();
        assert_eq!(
            plan.status,
            rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
        );
        let [row] = plan.update_group_impact.entries.as_slice() else {
            panic!("expected one registered dynamic member");
        };
        assert_eq!(row.peer, key.rib_endpoint());
        transitions.push(row.transition.clone());
        h.mgr.replace_current_config(candidate);
    }
    h.rib.abort();
    let _ = (&mut h.rib).await;
    h.shutdown().await;
    assert!(id.release());
    assert_eq!(transitions, ["no_op", "indeterminate"]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn transaction_projects_bound_conditional_attachment() {
    let config = |attached: bool, action: &str| {
        let names = if attached { "\"backup\"" } else { "" };
        load_test_config(&format!(
            r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.f]
default_action = "{action}"
[policy.definitions.routes]
default_action = "deny"
[policy.conditional_advertisements.backup]
advertise_policy = "routes"
advertise_if = "absent"
condition_prefixes = ["::/0"]
[peer_groups.edge]
conditional_advertisements = [{names}]
[[neighbors]]
interface = "swp1"
peer_group = "edge"
remote_asn = 65030
families = ["ipv6_unicast"]
export_policy_chain = ["f"]
"#
        ))
    };
    for (attached, expected) in [(false, "private_resync"), (true, "shared_migration")] {
        let mut h = GenerationHarness::new(&config(attached, "permit"));
        let key = h.add_bound_interface_only("swp1", "fe80::1", 7);
        let (id, _out) = register_plan_member(&mut h, &key, Afi::Ipv6).await;
        for action in ["permit", "deny"] {
            let candidate = toml::to_string_pretty(&config(!attached, action)).unwrap();
            let plan = Box::pin(h.mgr.plan_config_transaction(&candidate, None, true))
                .await
                .unwrap();
            let row = &plan.update_group_impact.entries[0];
            assert_eq!(row.peer, key.rib_endpoint());
            assert_eq!(row.transition, expected, "{action}: {row:?}");
            assert!(row.local_resync);
            assert_eq!(
                plan.update_group_impact.rollup.projected_private_views,
                u32::from(!attached)
            );
        }
        h.rib.abort();
        let _ = (&mut h.rib).await;
        h.shutdown().await;
        assert!(id.release());
    }
}

async fn register_plan_member(
    h: &mut GenerationHarness,
    key: &PeerKey,
    family: Afi,
) -> (PeerId, mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>) {
    let gates = h.mgr.conditional_set(&h.mgr.current_config).unwrap();
    let (tx, rx) = mpsc::channel(16);
    h.rib.abort();
    h.rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, mpsc::channel(1).1, None, None, h.mgr.metrics.clone())
            .with_conditional_advertisements(gates)
            .run(),
    );
    h.mgr.rib_tx = tx;
    let id = PeerId::allocate(key.rib_endpoint());
    let p = &h.mgr.peers[key];
    let (mut up, out) = generation_peer_up(id, p.session_id(), p.export_policy.clone());
    if let RibUpdate::PeerUp {
        peer_asn,
        is_ebgp,
        sendable_families,
        ..
    } = &mut up
    {
        *peer_asn = p.remote_asn;
        *is_ebgp = p.remote_asn != h.mgr.local_asn;
        *sendable_families = vec![(family, Safi::Unicast)];
    }
    h.mgr.rib_tx.send(up).await.unwrap();
    (id, out)
}

async fn project_live_export(
    member: &str,
    family: Afi,
    add: impl FnOnce(&mut GenerationHarness) -> PeerKey,
) {
    let current = load_test_config(&format!(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.f]
default_action = "permit"
{member}
"#
    ));
    let mut h = GenerationHarness::new(&current);
    let key = add(&mut h);
    let endpoint = key.rib_endpoint();
    let (id, _out) = register_plan_member(&mut h, &key, family).await;
    let prior = toml::to_string_pretty(&current).unwrap();
    let same = h
        .mgr
        .plan_config_transaction(&prior, None, true)
        .await
        .unwrap();
    let plan = h
        .mgr
        .plan_config_transaction(&prior.replace("permit", "deny"), None, true)
        .await
        .unwrap();
    h.rib.abort();
    let _ = (&mut h.rib).await;
    h.shutdown().await;
    assert!(id.release());
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    let impact = plan.update_group_impact;
    assert_eq!(impact.entries.len(), 1);
    let row = &impact.entries[0];
    assert_eq!(row.peer, endpoint);
    assert_eq!((row.afi, row.safi), (family as u16, 1));
    assert_eq!(row.transition, "regroup");
    assert!(row.local_resync && !row.remote_route_refresh);
    assert_eq!(impact.rollup.affected_peers, 1);
    assert_eq!(impact.rollup.local_resyncs, 1);
    assert_eq!(impact.rollup.projected_shared_groups, 1);
    assert_eq!(same.update_group_impact.rollup.no_op, 1);
}

/// One `PeerUp` for `peer` as its session registers it: on `export_policy`,
/// sending IPv4 unicast.
fn generation_peer_up(
    peer: PeerId,
    session_id: u64,
    export_policy: Option<PolicyChain>,
) -> (RibUpdate, mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>) {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    let update = RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy,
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
    };
    (update, outbound_rx)
}

#[tokio::test]
async fn transaction_rebuild_of_one_group_drops_only_its_negotiation() {
    let current = load_test_config(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.changing]
hold_time = 90
families = ["ipv4_unicast"]
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
peer_group = "changing"
[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
families = ["ipv4_unicast"]
"#,
    );
    let mut h = GenerationHarness::new(&current);
    h.rib.abort();
    let (tx, rx) = mpsc::channel(16);
    h.mgr.rib_tx = tx;
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, mpsc::channel(1).1, None, None, h.mgr.metrics.clone())
            .run(),
    );
    let mut outbound = Vec::new();
    for (key, member) in &h.mgr.peers {
        let (up, out) = generation_peer_up(
            h.mgr.rib_peer_of(key),
            member.session_id(),
            member.export_policy.clone(),
        );
        h.mgr.rib_tx.send(up).await.unwrap();
        outbound.push(out);
    }
    let mut next = current;
    next.peer_groups.get_mut("changing").unwrap().hold_time = Some(45);
    let plan = h
        .mgr
        .plan_config_transaction(&toml::to_string_pretty(&next).unwrap(), None, true)
        .await
        .unwrap();
    rib.abort();
    let _ = rib.await;
    h.shutdown().await;
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    let impact = plan.update_group_impact;
    assert_eq!(impact.entries.len(), 2);
    assert_eq!(
        impact.entries[0].reason,
        "indeterminate_session_negotiation"
    );
    assert_eq!(impact.entries[1].transition, "no_op");
    assert_eq!(impact.rollup.indeterminate, 1);
    assert_eq!(impact.rollup.local_resyncs, 0);
    assert_eq!(impact.capacity_class, "unknown");
}

/// The export chain the RIB has installed for `peer`'s outbound registration.
async fn rib_installed_export_chain(
    rib_tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> Option<Arc<rustbgpd_policy::ir::CompiledChain>> {
    let (reply, answer) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryInstalledExportChain { peer, reply })
        .await
        .unwrap();
    answer
        .await
        .unwrap()
        .expect("peer has an outbound registration")
        .chain
}

/// A remainder pair member can complete its outbound registration inside the
/// walk, after its session accepted the candidate chain and before its pair's
/// RIB batch is sent (a flap and re-establish, or a deferred `PeerUp`
/// registration released). That registration installs the chain the session
/// holds, the candidate. When a later target then fails, the rollback must
/// restore that member in the RIB as well as on its session, even though its
/// batch was never sent: otherwise the RIB keeps exporting under the rejected
/// chain while the reload reports full compensation.
///
/// The generation runs against a real RIB actor. The cohort takes the first
/// pair; `127.1.0.3` and `127.1.0.4` are the remainder pair, `127.1.0.3`
/// re-registers on its first export install, and `127.1.0.4` rejects its
/// session leg.
///
/// `127.1.0.4` is captured, so the rollback names it, but the RIB never
/// moved it: its installed chain is already the prior one. It must not be
/// handed a paced restore command, which for an ungrouped member (the
/// second arm: every export chain reads peer context) is a resync of its
/// whole table. `127.1.0.3` is restored in both arms.
#[tokio::test]
async fn rollback_restores_the_rib_chain_of_a_pair_member_that_registered_mid_walk() {
    Box::pin(rollback_restores_mid_walk_registration(&[(
        "GEN_EXPORT_PAIRS",
        "2",
    )]))
    .await;
    Box::pin(rollback_restores_mid_walk_registration(&[
        ("GEN_EXPORT_PAIRS", "2"),
        ("GEN_EXPORT_PEER_CONTEXT", "1"),
    ]))
    .await;
}

#[expect(
    clippy::too_many_lines,
    reason = "one fixture holds the real RIB, the recording relay, the mid-walk registration and the restore proof"
)]
async fn rollback_restores_mid_walk_registration(shape: &[(&str, &str)]) {
    let fixture = generated_scenario_fixture("5", "4", shape);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(256);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            harness.mgr.metrics.clone(),
        )
        .run(),
    );
    // The peer manager's commands pass through a relay that records which
    // members the rollback hands a paced restore command.
    let (relay_tx, mut relay_rx) = mpsc::channel::<RibUpdate>(256);
    let paced_restores = Arc::new(Mutex::new(Vec::new()));
    let relay = tokio::spawn({
        let (rib_tx, seen) = (rib_tx.clone(), Arc::clone(&paced_restores));
        async move {
            while let Some(update) = relay_rx.recv().await {
                if let RibUpdate::RestorePacedExportPolicies { replacements, .. } = &update {
                    seen.lock().unwrap().extend(
                        replacements
                            .iter()
                            .map(|replacement| replacement.peer.addr()),
                    );
                }
                if rib_tx.send(update).await.is_err() {
                    break;
                }
            }
        }
    });
    harness.mgr.rib_tx = relay_tx;
    harness.rib.abort();
    let mut outbound = Vec::new();
    let mut registered = BTreeMap::new();
    for (peer_key, managed) in &harness.mgr.peers {
        let peer = harness.mgr.rib_peer_of(peer_key);
        let (peer_up, outbound_rx) =
            generation_peer_up(peer, managed.session_id(), managed.export_policy.clone());
        rib_tx.try_send(peer_up).unwrap();
        outbound.push(outbound_rx);
        registered.insert(
            peer_key.address,
            (peer, managed.session_id(), managed.export_policy.clone()),
        );
    }
    let registering: IpAddr = "127.1.0.3".parse().unwrap();
    let failing: IpAddr = "127.1.0.4".parse().unwrap();
    let (peer, session_id, prior_chain) = registered[&registering].clone();
    let prior_compiled = prior_chain.as_ref().map(PolicyChain::compiled_shared);
    assert_eq!(
        rib_installed_export_chain(&rib_tx, peer).await,
        prior_compiled,
        "the member starts on its prior chain"
    );

    // The member flaps and re-establishes as its session accepts the
    // candidate chain: the new registration carries that chain and reaches
    // the RIB before the acknowledgement reaches the walk.
    let (flap_rx_tx, flap_rx) = std::sync::mpsc::channel();
    let flap_tx = rib_tx.clone();
    let installed_by_flap = Arc::new(Mutex::new(None));
    let flap_chain = Arc::clone(&installed_by_flap);
    *harness.counters[&registering]
        .on_export_install
        .lock()
        .unwrap() = Some(Box::new(move |candidate| {
        flap_tx
            .try_send(RibUpdate::PeerDown { peer, session_id })
            .unwrap();
        let (peer_up, outbound_rx) = generation_peer_up(peer, session_id, candidate.clone());
        flap_tx.try_send(peer_up).unwrap();
        flap_rx_tx.send(outbound_rx).unwrap();
        *flap_chain.lock().unwrap() = candidate;
    }));
    harness.counters[&failing]
        .reject_export_updates
        .store(1, Ordering::SeqCst);

    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let candidate = fixture.load();
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
            if error.contains("injected export-policy apply failure")),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    outbound.push(
        flap_rx
            .try_recv()
            .expect("the member re-registered during the walk"),
    );
    let candidate_chain = installed_by_flap.lock().unwrap().take();
    assert_ne!(
        candidate_chain, prior_chain,
        "the mid-walk registration installed the candidate chain"
    );
    assert_eq!(
        harness.mgr.peers[&key(registering)].export_policy,
        prior_chain,
        "the peer manager holds the prior chain again"
    );
    assert!(
        rib_installed_export_chain(&rib_tx, peer).await == prior_compiled,
        "the RIB must export to {registering} under its prior chain after the compensated \
         failure, not the rejected candidate"
    );
    for (address, (peer, _, chain)) in &registered {
        assert!(
            rib_installed_export_chain(&rib_tx, *peer).await
                == chain.as_ref().map(PolicyChain::compiled_shared),
            "{shape:?} {address}: the RIB is back on the prior chain"
        );
    }
    // LOAD-BEARING: without the installed-chain shortcut in the RIB's
    // restore, the untouched member is acknowledged `Deferred` and named in
    // a paced restore command.
    let paced_restores = paced_restores.lock().unwrap().clone();
    assert!(
        !paced_restores.contains(&failing),
        "{shape:?}: {failing} was never moved in the RIB, so its restore owes no paced          command: {paced_restores:?}"
    );
    harness.shutdown().await;
    drop(outbound);
    relay.abort();
    rib.abort();
}

/// The exact-generation controls retry OLD work against the original RIB
/// registration: use real registered writers rather than a peer-keyed mock ACK.
async fn registered_generation(
    prior: &Config,
) -> (
    GenerationHarness,
    Vec<mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>>,
) {
    let mut harness = GenerationHarness::new(prior);
    harness.rib.abort();
    let (tx, rx) = mpsc::channel(256);
    harness.rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(
            rx,
            mpsc::channel(1).1,
            None,
            None,
            harness.mgr.metrics.clone(),
        )
        .run(),
    );
    harness.mgr.rib_tx = tx;
    let mut writers = Vec::new();
    for (key, peer) in &harness.mgr.peers {
        let (up, client) = generation_peer_up(
            harness.mgr.rib_peer_of(key),
            peer.session_id(),
            peer.export_policy.clone(),
        );
        peer.handle()
            .rib_registration_state()
            .send_test_lifecycle(&harness.mgr.rib_tx, up)
            .await
            .unwrap();
        writers.push(client);
    }
    (harness, writers)
}

#[tokio::test]
async fn generated_filter_noop_keeps_pending_import_and_export_retry_work() {
    let fixture = generated_filter_fixture();
    let prior = fixture.load();
    let (mut harness, _clients) = registered_generation(&prior).await;
    let (rib_commands, relay) = record_generation_policy_commands(&mut harness);
    let stable: IpAddr = "127.1.0.4".parse().unwrap();
    let managed = harness.mgr.peers.get_mut(&key(stable)).unwrap();
    managed.pending_refresh = true;
    managed.pending_export_apply = true;
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let candidate = fixture.load();
    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(
        receipt.policy_updated, 4,
        "existing retry target is retained"
    );
    assert_eq!(harness.export_installs("127.1.0.4"), 0);
    assert_eq!(
        harness.counters[&stable]
            .import_installs
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        harness.counters[&stable]
            .route_refreshes
            .load(Ordering::SeqCst),
        2
    );
    assert_eq!(
        *harness.counters[&stable].refresh_families.lock().unwrap(),
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
    );
    assert!(
        rib_commands
            .lock()
            .unwrap()
            .iter()
            .any(|(kind, peers)| *kind == "replace" && peers.contains(&stable))
    );
    assert!(!harness.mgr.peers[&key(stable)].pending_refresh);
    assert!(!harness.mgr.peers[&key(stable)].pending_export_apply);
    harness.shutdown().await;
    relay.await.unwrap();
}

#[tokio::test]
async fn exact_equal_generation_retries_each_pending_direction() {
    for (pending_refresh, pending_export_apply) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let fixture = generated_filter_fixture();
        let prior = fixture.load();
        let (mut harness, _clients) = registered_generation(&prior).await;
        let (rib_commands, relay) = record_generation_policy_commands(&mut harness);
        let stable: IpAddr = "127.1.0.4".parse().unwrap();
        let managed = harness.mgr.peers.get_mut(&key(stable)).unwrap();
        managed.pending_refresh = pending_refresh;
        managed.pending_export_apply = pending_export_apply;
        let resolved = prior.resolve_neighbor(&prior.neighbors[3]).unwrap();
        assert_eq!(managed.import_policy, resolved.import_policy);
        assert_eq!(managed.export_policy, resolved.export_policy);

        let outcome = harness.apply(&prior).await;
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(
            receipt.policy_updated,
            usize::from(pending_refresh || pending_export_apply)
        );
        for (address, counters) in &harness.counters {
            assert_eq!(counters.import_installs.load(Ordering::SeqCst), 0);
            assert_eq!(counters.export_installs.load(Ordering::SeqCst), 0);
            let expected = if *address == stable && pending_refresh {
                vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
            } else {
                Vec::new()
            };
            assert_eq!(*counters.refresh_families.lock().unwrap(), expected);
        }
        let commands = rib_commands.lock().unwrap().clone();
        let replaced: Vec<_> = commands
            .iter()
            .filter(|(kind, _)| *kind == "replace")
            .flat_map(|(_, peers)| peers.iter().copied())
            .collect();
        assert_eq!(
            replaced,
            if pending_export_apply {
                vec![stable]
            } else {
                Vec::new()
            }
        );
        assert!(
            commands
                .iter()
                .all(|(_, peers)| peers.iter().all(|peer| *peer == stable))
        );
        assert!(!harness.mgr.peers[&key(stable)].pending_refresh);
        assert!(!harness.mgr.peers[&key(stable)].pending_export_apply);
        harness.shutdown().await;
        relay.await.unwrap();
    }
}

#[tokio::test]
async fn generation_policy_normalization_preserves_referenced_sets_and_loop_fallback() {
    let prefix_policy = "prefix-set selected { 20.0.0.0/24 }\npolicy members-out { term selected { if route.prefix in selected { accept } } term rest { reject } }";
    let loop_policy = "community-set selected { 65000:1 }\npolicy members-out { term all { for c in route.communities { if c in selected { reject } } accept } }";
    let paths = r#"as-path-set first { "^65001_" } as-path-set alias { "^65001_" }
        policy members-out {
            term one { if route.as-path in first && peer.asn == 1 { reject } }
            term two { if route.as-path in alias { reject } }
        }"#;
    for (before, after, compiled_equal) in [
        (
            prefix_policy,
            prefix_policy.replace("20.0.0.0/24", "20.0.1.0/24"),
            false,
        ),
        (
            prefix_policy,
            prefix_policy.replace("selected", "renamed"),
            false,
        ),
        (
            "asn-set selected { 65001 } policy members-out { term t { let x = route.origin-as; if x in selected { reject } accept } }",
            "asn-set selected { 65002 } policy members-out { term t { let x = route.origin-as; if x in selected { reject } accept } }".to_string(),
            false,
        ),
        (paths, paths.replace("65001", "65002"), false),
        // Sharing one matcher must not hide the second source name.
        (paths, paths.replace("alias", "renamed"), false),
        (
            // A constant community binding probes the set at runtime
            // (LAN-2794: a community literal, never a u32).
            "community-set selected { 65000:1 } policy members-out { term t { let x = 65000:1; if x in selected { reject } accept } }",
            "community-set selected { 65000:2 } policy members-out { term t { let x = 65000:1; if x in selected { reject } accept } }".to_string(),
            false,
        ),
        (
            // A `community` parameter's probe folds at instantiation, so
            // the edited member changes the folded verdict.
            "community-set selected { 65000:1 } policy probe(tag: community) { term t { if tag in selected { accept } } } policy members-out { term t { if apply(probe(65000:1)) { reject } accept } }",
            "community-set selected { 65000:2 } policy probe(tag: community) { term t { if tag in selected { accept } } } policy members-out { term t { if apply(probe(65000:1)) { reject } accept } }".to_string(),
            false,
        ),
        (RS_RPOL_MED_10, RS_RPOL_MED_20.to_string(), false),
        // Binding and loop set probes are spliced into the chain's set
        // tables, so the edited member compiles differently and is applied.
        (loop_policy, loop_policy.replace("65000:1", "65000:2"), false),
    ] {
        let fixture = RsFixture::new();
        let path = fixture.dir.path().join("members.rpol");
        std::fs::write(&path, before).unwrap();
        let prior = fixture.load();
        let mut harness = GenerationHarness::new(&prior);
        let (rib_commands, relay) = record_generation_policy_commands(&mut harness);
        std::fs::write(path, after).unwrap();
        let candidate = fixture.load();
        let old = prior
            .resolve_neighbor(&prior.neighbors[0])
            .unwrap()
            .export_policy
            .unwrap();
        let next = candidate
            .resolve_neighbor(&candidate.neighbors[0])
            .unwrap()
            .export_policy
            .unwrap();
        assert_ne!(old, next);
        assert_eq!(old.compiled() == next.compiled(), compiled_equal);
        let outcome = harness.apply(&candidate).await;
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(receipt.policy_updated, 3);
        assert!(
            harness
                .counters
                .values()
                .all(|counters| counters.export_installs.load(Ordering::SeqCst) == 1)
        );
        assert_eq!(
            rib_commands
                .lock()
                .unwrap()
                .iter()
                .filter(|(kind, _)| *kind == "replace")
                .flat_map(|(_, peers)| peers)
                .count(),
            3
        );
        harness.shutdown().await;
        relay.await.unwrap();
    }
}

#[tokio::test]
async fn generation_policy_normalization_keeps_collapsed_alias_names_across_sources() {
    for (kind, value, other_value, third_value, expression) in [
        (
            "prefix-set",
            "20.0.0.0/24",
            "20.0.1.0/24",
            "20.0.2.0/24",
            "route.prefix",
        ),
        (
            "community-set",
            "65000:1",
            "65000:2",
            "65000:3",
            "route.communities",
        ),
        ("asn-set", "65001", "65002", "65003", "route.origin-as"),
    ] {
        let fixture = RsFixture::new();
        let path = fixture.dir.path().join("members.rpol");
        let other = fixture.dir.path().join("other.rpol");
        let source = format!(
            "{kind} first {{ {value} }} {kind} alias {{ {value} }} \
             policy members-out {{ \
             term first {{ if {expression} in first {{ accept }} }} \
             term second {{ if {expression} in alias {{ reject }} }} }}"
        );
        std::fs::write(&path, &source).unwrap();
        // Same names survive in another source, but for different table Arcs.
        // A name-only lookup must not hide the first source's lost alias.
        std::fs::write(
            &other,
            format!(
                "{kind} alias {{ {other_value} }} {kind} renamed {{ {third_value} }} \
             policy other {{ term one {{ if {expression} in alias {{ accept }} }} \
             term two {{ if {expression} in renamed {{ reject }} }} }}"
            ),
        )
        .unwrap();
        fixture.write_toml(
            &fixture
                .base_toml()
                .replace(
                    &format!("rpol_files = [{:?}]", path.to_str().unwrap()),
                    &format!(
                        "rpol_files = [{:?}, {:?}]",
                        path.to_str().unwrap(),
                        other.to_str().unwrap()
                    ),
                )
                .replace("[\"members-out\"]", "[\"other\", \"members-out\"]"),
        );
        let prior = fixture.load();
        let mut harness = GenerationHarness::new(&prior);
        std::fs::write(&path, source.replace("alias", "renamed")).unwrap();
        let candidate = fixture.load();
        let old = prior
            .resolve_neighbor(&prior.neighbors[0])
            .unwrap()
            .export_policy
            .unwrap();
        let next = candidate
            .resolve_neighbor(&candidate.neighbors[0])
            .unwrap()
            .export_policy
            .unwrap();
        assert_ne!(old, next, "{kind}");
        assert_eq!(
            old.compiled(),
            next.compiled(),
            "{kind}: alias is collapsed"
        );
        let outcome = harness.apply(&candidate).await;
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(receipt.policy_updated, 3, "{kind}");
        assert!(
            harness
                .counters
                .values()
                .all(|counters| counters.export_installs.load(Ordering::SeqCst) == 1)
        );
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn generation_policy_normalization_keeps_defaults_asn_names_and_presence_distinct() {
    for difference in ["default", "local_asn", "name", "none", "toml"] {
        let fixture = RsFixture::new();
        let candidate = fixture.load();
        let mut harness = GenerationHarness::new(&candidate);
        for managed in harness.mgr.peers.values_mut() {
            let mut prior = managed.export_policy.take().unwrap().clone();
            match difference {
                "default" => {
                    let rpol = Arc::make_mut(prior.policies[0].rpol.as_mut().unwrap());
                    rpol.policies[0].default_action = match rpol.policies[0].default_action {
                        PolicyAction::Permit => PolicyAction::Deny,
                        PolicyAction::Deny => PolicyAction::Permit,
                    };
                }
                "local_asn" => {
                    Arc::make_mut(prior.policies[0].rpol.as_mut().unwrap()).local_asn = Some(65099);
                }
                "name" => prior.policies[0].name = Some("prior-name".into()),
                "none" => continue,
                "toml" => prior.policies[0].rpol = None,
                _ => unreachable!(),
            }
            managed.export_policy = Some(prior);
        }
        let outcome = harness.apply(&candidate).await;
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{difference}: {outcome:?}")
        };
        assert_eq!(receipt.policy_updated, 3, "{difference}");
        assert!(
            harness
                .counters
                .values()
                .all(|counters| counters.export_installs.load(Ordering::SeqCst) == 1),
            "{difference}"
        );
        harness.shutdown().await;
    }
}

fn sample_route() -> rustbgpd_policy::RouteContext<'static> {
    rustbgpd_policy::RouteContext {
        prefix: None,
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    }
}

/// A dual-stack route server: a source, two group members, and a bystander
/// outside the group that references the same real `.rpol` export policy
/// through its own chain, so an `.rpol` edit moves its policy without any
/// session change.
struct RsFixture {
    dir: tempfile::TempDir,
    config_path: PathBuf,
}

const RS_RPOL_MED_10: &str = "policy members-out { term all { set med 10; accept } }";
const RS_RPOL_MED_20: &str = "policy members-out { term all { set med 20; accept } }";

impl RsFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("members.rpol"), RS_RPOL_MED_10).unwrap();
        let config_path = dir.path().join("config.toml");
        let fixture = Self { dir, config_path };
        fixture.write_toml(&Self::base_toml(&fixture));
        fixture
    }

    fn base_toml(&self) -> String {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = [{rpol:?}]

[peer_groups.members]
hold_time = 90
max_prefixes = 1000
export_policy_chain = ["members-out"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "members"

[[neighbors]]
address = "2001:db8::3"
remote_asn = 65003
peer_group = "members"

[[neighbors]]
address = "10.0.0.9"
remote_asn = 65009
hold_time = 180
export_policy_chain = ["members-out"]
"#,
            rpol = self.dir.path().join("members.rpol").to_str().unwrap()
        )
    }

    fn write_toml(&self, toml: &str) {
        std::fs::write(&self.config_path, tier_authorized_uds_test_config(toml)).unwrap();
    }

    fn load(&self) -> Config {
        Config::load_with_diagnostics(self.config_path.to_str().unwrap()).unwrap()
    }

    /// The candidate: `.rpol` export MED 10 -> 20, group `hold_time` 90 -> 60
    /// (a session reshape for both members), and member 10.0.0.2 also edits
    /// its own session-bound `remote_asn`. The bystander's session is
    /// untouched; only its export chain moves.
    fn compound_candidate(&self) -> Config {
        std::fs::write(self.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
        self.write_toml(
            &self
                .base_toml()
                .replace("hold_time = 90", "hold_time = 60")
                .replace("remote_asn = 65002", "remote_asn = 65012"),
        );
        self.load()
    }
}

/// Hold real policy transaction messages while forwarding unrelated RIB work
/// to the existing stub. The rollback hold starts only after forward commit.
#[expect(
    clippy::too_many_lines,
    reason = "the held forward and rollback acknowledgements share one complete generation fixture"
)]
async fn assert_generation_operator_read_boundaries(
    compensate: bool,
    failed_hot_restore: bool,
    dataset: bool,
) {
    let fixture = if dataset {
        let fixture = dataset_generation_fixture();
        // The hot member reads no dataset, so its export settings can change
        // beside contents that are published in place.
        let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
        let chain = "hold_time = 180\nexport_policy_chain = [\"members-out\"]";
        assert!(toml.contains(chain));
        std::fs::write(&fixture.config_path, toml.replace(chain, "hold_time = 180")).unwrap();
        fixture
    } else {
        RsFixture::new()
    };
    let prior = Box::new(fixture.load());
    let mut harness = GenerationHarness::new(&prior);
    let (mut candidate, prepared) = if dataset {
        harness
            .mgr
            .inject_reconfigure_failures
            .insert(key("10.0.0.2".parse().unwrap()), 0);
        let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
        candidate.neighbors[0].remote_asn = 65012.into();
        (candidate, prepared)
    } else {
        (
            if compensate {
                harness
                    .mgr
                    .inject_reconfigure_failures
                    .insert(key("10.0.0.2".parse().unwrap()), 0);
                std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
                // Leave two policy-only members to exercise the cohort in both
                // directions; the sole replacement fails before any socket work.
                fixture.write_toml(
                    &fixture
                        .base_toml()
                        .replace("remote_asn = 65002", "remote_asn = 65012"),
                );
                fixture.load()
            } else {
                std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
                fixture.load()
            },
            PreparedDatasetGeneration::default(),
        )
    };
    let hot_member = Arc::clone(&harness.counters[&"10.0.0.9".parse::<IpAddr>().unwrap()]);
    if failed_hot_restore {
        candidate.neighbors[2].remove_private_as = Some("all".to_string());
        // The session installs its prior knobs on restore, but that
        // acknowledgement is lost, so manager bookkeeping cannot advance.
        hot_member.answer_runtime_updates.store(1, Ordering::SeqCst);
    }
    let (command_tx, command_rx) = mpsc::channel(16);
    harness.mgr.rx = command_rx;
    let (internal_tx, internal_rx) = mpsc::channel(1);
    harness.mgr.internal_rx = Some(internal_rx);
    let (operator_tx, operator_rx) = mpsc::channel(16);
    harness.mgr = harness.mgr.with_operator_queries(operator_rx);
    let import_roster = harness.mgr.import_roster();
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    harness.mgr = harness.mgr.with_readiness_queries(readiness_rx);
    let rib_tx = harness.mgr.rib_tx.clone();
    let (proxy_tx, mut proxy_rx) = mpsc::channel(16);
    harness.mgr.rib_tx = proxy_tx;
    let (held_tx, mut held_rx) = mpsc::channel(2);
    let forwarding_tx = rib_tx.clone();
    let proxy = tokio::spawn(async move {
        let mut saw_replace = false;
        let mut held_prepare = false;
        let mut held_replace = false;
        // RIB work after the hot member's failed restore.
        let restore_failed =
            || failed_hot_restore && hot_member.runtime_config_updates.load(Ordering::SeqCst) >= 2;
        while let Some(update) = proxy_rx.recv().await {
            let hold = match &update {
                RibUpdate::ReevaluatePeerExportPolicies { .. } if dataset && restore_failed() => {
                    true
                }
                RibUpdate::PrepareExportPolicyDestination { .. }
                    if !held_prepare
                        && ((!failed_hot_restore && (!compensate || saw_replace))
                            || restore_failed()) =>
                {
                    held_prepare = true;
                    true
                }
                RibUpdate::ReplacePeerExportPolicies { .. } => {
                    saw_replace = true;
                    let hold = !compensate && !held_replace;
                    held_replace = true;
                    hold
                }
                _ => false,
            };
            if hold {
                held_tx.send(update).await.unwrap();
            } else {
                forwarding_tx.send(update).await.unwrap();
            }
        }
    });
    let counters = harness.counters.clone();
    let driver = async {
        let prepare = held_rx.recv().await.expect("held destination prepare");
        assert!(if dataset {
            matches!(prepare, RibUpdate::ReevaluatePeerExportPolicies { .. })
        } else {
            matches!(prepare, RibUpdate::PrepareExportPolicyDestination { .. })
        });
        let mut prepare = Some(prepare);
        let (mutation_reply, mut mutation_response) = oneshot::channel();
        command_tx
            .send(PeerManagerCommand::EnablePeer {
                peer: key("10.0.0.2".parse().unwrap()),
                reply: mutation_reply,
            })
            .await
            .unwrap();
        if !compensate {
            let (reply, response) = oneshot::channel();
            operator_tx
                .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
                .await
                .unwrap();
            assert_eq!(response.await.unwrap().len(), 3);
            let (reply, response) = oneshot::channel();
            operator_tx
                .send(
                    PeerManagerOperatorQuery::GetPeerState {
                        peer: key("10.0.0.2".parse().unwrap()),
                        reply,
                    }
                    .into(),
                )
                .await
                .unwrap();
            assert!(response.await.unwrap().is_some());
            let (reply, response) = oneshot::channel();
            operator_tx
                .send(
                    PeerManagerOperatorQuery::HasPeerAddress {
                        address: "10.0.0.2".parse().unwrap(),
                        reply,
                    }
                    .into(),
                )
                .await
                .unwrap();
            assert!(response.await.unwrap());
            let (reply, response) = oneshot::channel();
            operator_tx
                .send(PeerManagerOperatorQuery::SubscribeSessionEvents { reply }.into())
                .await
                .unwrap();
            let _session_rx = response.await.unwrap();
            let (reply, response) = oneshot::channel();
            operator_tx
                .send(PeerManagerOperatorQuery::SubscribePolicyEvents { reply }.into())
                .await
                .unwrap();
            let _policy_rx = response.await.unwrap();
            // Dataset status reads the published roster, not a lane.
            assert!(import_roster.load().datasets().is_empty());
            assert!(matches!(
                mutation_response.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(
                counters
                    .values()
                    .all(|counter| counter.export_installs.load(Ordering::SeqCst) == 0)
            );
            rib_tx.send(prepare.take().unwrap()).await.unwrap();
        }
        let held = if compensate {
            prepare.take().unwrap()
        } else {
            let replace = held_rx.recv().await.expect("held cohort replacement");
            assert!(matches!(
                replace,
                RibUpdate::ReplacePeerExportPolicies { .. }
            ));
            replace
        };
        assert_eq!(
            counters
                .values()
                .filter(|counter| counter.export_installs.load(Ordering::SeqCst) >= 1)
                .count(),
            if dataset {
                1 // The retiring member took an independent dataset pin.
            } else if compensate {
                2
            } else {
                3
            },
        );
        if compensate {
            let retiring = &counters[&"10.0.0.2".parse::<IpAddr>().unwrap()];
            if dataset {
                let installed = retiring.installed_export.lock().unwrap();
                assert!(Arc::ptr_eq(
                    &installed.as_ref().unwrap().compiled().datasets[0].handle,
                    prior.policy.dataset_bindings.get("members").unwrap()
                ));
            } else {
                assert_eq!(retiring.export_installs.load(Ordering::SeqCst), 0);
            }
        }
        let (reply, mut response) = oneshot::channel();
        operator_tx
            .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
            .await
            .unwrap();
        let (reply, ping) = oneshot::channel();
        readiness_tx
            .send(PeerManagerReadinessQuery::Ping { reply })
            .await
            .unwrap();
        ping.await.unwrap();
        let queued_response = if failed_hot_restore {
            assert_eq!(
                *counters[&"10.0.0.9".parse::<IpAddr>().unwrap()]
                    .runtime_remove_private_as
                    .lock()
                    .unwrap(),
                Some(rustbgpd_transport::RemovePrivateAs::Disabled),
                "the session installed its prior knobs before that acknowledgement was lost"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut response)
                    .await
                    .is_err(),
                "earlier failed restoration must fence the misleading manager metadata"
            );
            Some(response)
        } else {
            // Forward and clean compensating owners admit live reads while
            // their actual RIB reply is held; queued mutations remain owned.
            let infos = tokio::time::timeout(Duration::from_secs(1), &mut response)
                .await
                .expect("operator reads are served while the cohort RIB reply is held")
                .unwrap();
            assert_eq!(infos.len(), 3);
            None
        };
        assert!(matches!(
            mutation_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        rib_tx.send(held).await.unwrap();
        (queued_response, mutation_response)
    };
    let (outcome, (operator_response, mutation_response)) =
        tokio::time::timeout(Duration::from_secs(5), async {
            let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
            tokio::join!(
                Box::pin(
                    harness
                        .mgr
                        .apply_reload_generation(candidate.clone(), actions, prepared)
                ),
                driver
            )
        })
        .await
        .expect("generation and held-stage driver must finish");
    if compensate {
        assert!(
            if failed_hot_restore {
                matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_))
            } else {
                matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_))
            },
            "{outcome:?}"
        );
        assert_eq!(harness.mgr.current_config, *prior);
    } else {
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        assert_eq!(harness.mgr.current_config, candidate);
    }
    if failed_hot_restore {
        let managed = &harness.mgr.peers[&key("10.0.0.9".parse().unwrap())];
        assert_eq!(
            managed.transport_config.remove_private_as,
            rustbgpd_transport::RemovePrivateAs::All,
            "manager metadata still names candidate knobs although the session installed its prior knobs"
        );
        let state = managed
            .handle()
            .query_state_timeout(PEER_QUERY_TIMEOUT)
            .await
            .unwrap();
        let snapshot = super::super::snapshot::build_peer_info(
            &key("10.0.0.9".parse().unwrap()),
            managed,
            Some(&state),
            true,
        );
        assert!(!snapshot.stale);
        assert_ne!(
            Some(snapshot.remove_private_as),
            *counters[&"10.0.0.9".parse::<IpAddr>().unwrap()]
                .runtime_remove_private_as
                .lock()
                .unwrap(),
            "serving this fresh-looking neighbor snapshot would misreport installed session knobs"
        );
        drop(operator_response);
        drop(mutation_response);
        for (_, managed) in harness.mgr.peers.drain() {
            let _ = managed.into_parts().0.shutdown().await;
        }
        drop(harness.mgr);
        drop(internal_tx);
        drop(rib_tx);
        proxy.await.unwrap();
        harness.rib.await.unwrap();
        return;
    }
    let manager = tokio::spawn(harness.mgr.run());
    tokio::time::timeout(Duration::from_secs(1), async {
        if let Some(operator_response) = operator_response {
            assert_eq!(operator_response.await.unwrap().len(), 3);
        }
        let _ = mutation_response.await.unwrap();
        command_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        manager.await.unwrap();
    })
    .await
    .expect("normal actor loop must release queued work");
    drop(internal_tx);
    drop(rib_tx);
    proxy.await.unwrap();
    harness.rib.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn forward_generation_services_operator_reads_through_the_cohort_transition() {
    assert_generation_operator_read_boundaries(false, false, false).await;
}

#[tokio::test(start_paused = true)]
async fn clean_compensated_generation_serves_operator_reads_during_rollback_prestage() {
    assert_generation_operator_read_boundaries(true, false, false).await;
}

#[tokio::test(start_paused = true)]
async fn failed_hot_restore_fences_inconsistent_metadata_during_policy_compensation() {
    assert_generation_operator_read_boundaries(true, true, false).await;
}

#[tokio::test(start_paused = true)]
async fn failed_hot_restore_fences_inconsistent_metadata_during_dataset_compensation() {
    assert_generation_operator_read_boundaries(true, true, true).await;
}

#[tokio::test]
async fn compound_reshape_and_member_edit_replace_each_peer_exactly_once() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let candidate = fixture.compound_candidate();
    let actions = plan_reload_peer_actions(&harness.mgr.current_config, &candidate).unwrap();
    assert_eq!(
        actions,
        vec![
            ReloadPeerAction {
                key: key("10.0.0.2".parse().unwrap()),
                kind: ReloadPeerActionKind::Replace
            },
            ReloadPeerAction {
                key: key("2001:db8::3".parse().unwrap()),
                kind: ReloadPeerActionKind::Replace
            },
        ],
        "one action per touched peer, none for the bystander"
    );
    let bystander_session = harness.session_id("10.0.0.9");
    let member_v4_session = harness.session_id("10.0.0.2");
    let member_v6_session = harness.session_id("2001:db8::3");
    let sessions_before = harness.mgr.next_session_id;

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.replaced, 2);
    assert_eq!(
        receipt.policy_updated, 1,
        "replaced peers get final policies on re-add; only the bystander's chain is a policy target"
    );
    assert_eq!(receipt.hot_updated, 0);

    // Exactly one new session per replaced peer: the legacy path rebuilt a
    // member touched by both a group reshape and its own edit twice.
    assert_eq!(harness.mgr.next_session_id, sessions_before + 2);
    assert_ne!(harness.session_id("10.0.0.2"), member_v4_session);
    assert_ne!(harness.session_id("2001:db8::3"), member_v6_session);
    assert_eq!(
        harness.session_id("10.0.0.9"),
        bystander_session,
        "bystander keeps its session"
    );
    assert_eq!(harness.export_installs("10.0.0.9"), 1);
    assert_eq!(harness.export_med("10.0.0.9"), Some(20));
    assert_eq!(harness.mgr.current_config, candidate);
    assert_eq!(
        harness.mgr.peers[&key("10.0.0.2".parse().unwrap())].remote_asn,
        65012
    );
    assert_eq!(
        harness.mgr.peers[&key("10.0.0.2".parse().unwrap())].hold_time,
        Some(60)
    );
    // The replacement received the final `.rpol` export rule directly.
    assert_eq!(harness.export_med("10.0.0.2"), Some(20));
    harness.shutdown().await;
}

/// RFC 4724 §3, §4.1: a static neighbor of the planned restart's roster stays a
/// selection-deferral waiter when a SIGHUP rebuilds it inside the window, so
/// the rebuilt session still advertises the Restart State bit. A neighbor the
/// reload adds, or one deleted and re-added, is not on the roster.
#[tokio::test]
async fn sighup_rebuilt_roster_neighbor_keeps_the_restart_state_in_the_window() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let restart_until = std::time::Instant::now() + Duration::from_secs(600);
    let mut harness = GenerationHarness::new_at(&prior, Some(restart_until));
    let restart_until_of = |harness: &GenerationHarness, address: &str| {
        harness.mgr.peers[&key(address.parse().unwrap())]
            .transport_config
            .gr_restart_until
    };
    let apply = async |harness: &mut GenerationHarness, toml: String| {
        fixture.write_toml(&toml);
        let candidate = fixture.load();
        let outcome = tokio::time::timeout(Duration::from_secs(30), harness.apply(&candidate))
            .await
            .expect("generation settles");
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{outcome:?}");
        };
        receipt
    };

    // The group hold-time edit rebuilds both members; one neighbor is added.
    let rebuilt = format!(
        "{}\n[[neighbors]]\naddress = \"10.0.0.20\"\nremote_asn = 65020\n",
        fixture
            .base_toml()
            .replace("hold_time = 90", "hold_time = 60")
    );
    let receipt = apply(&mut harness, rebuilt.clone()).await;
    assert_eq!((receipt.replaced, receipt.added), (2, 1), "{receipt}");
    for member in ["10.0.0.2", "2001:db8::3"] {
        // Mutation-red: rebuilding with a startup-only flag clears R.
        assert_eq!(
            restart_until_of(&harness, member),
            Some(restart_until),
            "rebuilt roster neighbor {member} keeps R=1"
        );
    }
    assert_eq!(
        restart_until_of(&harness, "10.0.0.20"),
        None,
        "a neighbor added after the restart sends R=0"
    );

    // Deleting a roster neighbor ends its waiter; its re-add sends R=0.
    let bystander = "\n[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\nhold_time = 180\nexport_policy_chain = [\"members-out\"]\n";
    assert!(rebuilt.contains(bystander));
    let receipt = apply(&mut harness, rebuilt.replace(bystander, "\n")).await;
    assert_eq!(receipt.removed, 1, "{receipt}");
    let receipt = apply(&mut harness, rebuilt).await;
    assert_eq!(receipt.added, 1, "{receipt}");
    assert_eq!(
        restart_until_of(&harness, "10.0.0.9"),
        None,
        "a deleted and re-added neighbor has left the roster"
    );
    harness.shutdown().await;
}

/// A bound interface-only peer has no addressed `[[neighbors]]` record; its
/// record is the interface-only neighbor with the learned address. Reloads
/// that leave it alone must still apply, and its policy must follow them in
/// place.
#[tokio::test]
async fn reload_keeps_a_bound_interface_only_peer_and_updates_its_policy_in_place() {
    let fixture = RsFixture::new();
    let with_swp1 = |toml: String| {
        format!(
            "{toml}\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
             export_policy_chain = [\"members-out\"]\n"
        )
    };
    fixture.write_toml(&with_swp1(fixture.base_toml()));
    let mut harness = GenerationHarness::new(&fixture.load());
    let bound = harness.add_bound_interface_only("swp1", "fe80::2", 7);
    let session = harness.mgr.peers[&bound].session_id();
    assert_eq!(harness.export_med_of(&bound), Some(10));

    // An unrelated numbered edit. Mutation-red: looking the bound peer up
    // among addressed records only rejects this generation outright.
    let edited = with_swp1(
        fixture
            .base_toml()
            .replace("hold_time = 180", "hold_time = 150"),
    );
    fixture.write_toml(&edited);
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );

    // A policy edit reaches the bound session without replacing it.
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    fixture.write_toml(&edited);
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.peers[&bound].session_id(), session, "no flap");
    assert_eq!(harness.export_med_of(&bound), Some(20));
    harness.shutdown().await;
}

#[tokio::test]
async fn mixed_group_reload_updates_only_the_binding_that_overrides_the_session_edit() {
    let fixture = RsFixture::new();
    let config = |hold| {
        fixture.write_toml(&format!(
            "{}\n[peer_groups.fabric]\nhold_time = {hold}\nexport_policy_chain = [\"members-out\"]\n\
             [[neighbors]]\ninterface = \"swp1\"\nremote_asn = 65002\npeer_group = \"fabric\"\n\
             [[neighbors]]\ninterface = \"swp2\"\nremote_asn = 65003\npeer_group = \"fabric\"\nhold_time = 90\n",
            fixture.base_toml()
        ));
        fixture.load()
    };
    let mut harness = GenerationHarness::new(&config(90));
    let inherited = harness.add_bound_interface_only("swp1", "fe80::2", 7);
    let pinned = harness.add_bound_interface_only("swp2", "fe80::3", 8);

    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let outcome = harness.apply(&config(60)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.export_med_of(&inherited), Some(10));
    assert_eq!(harness.export_installs("fe80::2"), 0);
    assert_eq!(harness.export_med_of(&pinned), Some(20));
    assert_eq!(harness.export_installs("fe80::3"), 1);
    harness.shutdown().await;
}

#[tokio::test]
async fn generation_dynamic_hot_group_updates_transport_and_preserves_identity() {
    let fixture = RsFixture::new();
    let mut prior = fixture.load();
    prior
        .peer_groups
        .insert("untouched".into(), prior.peer_groups["members"].clone());
    let mut harness = GenerationHarness::new(&prior);
    let dynamic = harness.add_dynamic("10.9.0.2", "members", true);
    let disabled = harness.add_dynamic("10.9.0.3", "members", false);
    let untouched = harness.add_dynamic("10.9.0.4", "untouched", true);
    // Preserve a concrete accepted interface, even though resolving a synthetic
    // dynamic neighbor produces no interface of its own.
    let (handle, session_id, mut managed) =
        harness.mgr.peers.remove(&dynamic).unwrap().into_parts();
    managed.transport_config.peer_interface = Some("accepted0".into());
    let dynamic = PeerKey::new(dynamic.address, Some("accepted0".into()), None);
    harness.mgr.register_session(session_id, &dynamic);
    harness.mgr.peers.insert(
        dynamic.clone(),
        ManagedPeer::new(handle, session_id, managed),
    );
    let identity: Vec<_> = [&dynamic, &disabled, &untouched]
        .into_iter()
        .map(|peer| {
            let managed = &harness.mgr.peers[peer];
            (
                managed.session_id(),
                managed.accepted_dynamic_range.clone(),
                managed.enabled,
            )
        })
        .collect();
    let count = harness.mgr.dynamic_peer_count;
    let external = PeerManager::removed_peer_config(&dynamic, &harness.mgr.peers[&dynamic]);
    assert!(matches!(
        harness.mgr.hot_update_peer_owned(external).await,
        rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome::RejectedNoEffect(_)
    ));
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let mut candidate = prior.clone();
    candidate.policy = fixture.load().policy;
    let group = candidate.peer_groups.get_mut("members").unwrap();
    group.gr_peer_restart_time_max = Some(1800);
    group.max_prefixes = Some(2000);
    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}")
    };
    for peer in [&dynamic, &disabled] {
        let counters = &harness.counters[&peer.address];
        let knobs = counters.runtime_knobs.lock().unwrap();
        assert_eq!(
            knobs.len(),
            1,
            "actual dynamic transport command must be sent"
        );
        assert_eq!(knobs[0].gr_peer_restart_time_max, 1800);
        assert_eq!(knobs[0].max_prefixes, Some(2000));
        let managed = &harness.mgr.peers[peer];
        assert_eq!(managed.transport_config.gr_peer_restart_time_max, 1800);
        assert_eq!(managed.max_prefixes, Some(2000));
        assert_eq!(
            managed
                .export_policy
                .as_ref()
                .unwrap()
                .evaluate(&sample_route())
                .modifications
                .set_med,
            Some(20)
        );
    }
    assert_eq!(
        receipt.hot_updated, 4,
        "two static and two accepted dynamic members"
    );
    assert_eq!(receipt.replaced, 0);
    assert_eq!(harness.runtime_config_updates("10.9.0.4"), 0);
    for (peer, before) in [&dynamic, &disabled, &untouched].into_iter().zip(identity) {
        let managed = &harness.mgr.peers[peer];
        assert_eq!(
            (
                managed.session_id(),
                managed.accepted_dynamic_range.clone(),
                managed.enabled
            ),
            before
        );
        assert!(managed.is_dynamic);
        assert!(managed.rfc8212_external);
        assert_eq!(managed.remote_asn, 65030);
        assert_eq!(managed.transport_config.peer_interface, peer.interface);
    }
    assert_eq!(harness.mgr.dynamic_peer_count, count);
    assert_eq!(harness.mgr.current_config, candidate);
    harness.shutdown().await;
}

#[tokio::test]
async fn dynamic_deferred_group_reshape_keeps_old_export_policy() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let peer = harness.add_dynamic("10.9.0.2", "members", true);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let mut candidate = fixture.load();
    let group = candidate.peer_groups.get_mut("members").unwrap();
    group.hold_time = Some(60);
    group.rs_control_communities = Some(true);
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    // The dynamic session keeps its old transport settings until reconnect.
    // Its export chain must stay paired with those settings, not move live.
    assert_eq!(harness.export_med_of(&peer), Some(10));
    assert_eq!(harness.export_installs("10.9.0.2"), 0);

    // The committed catalog already has the new settings. A subsequent
    // policy-only reload must still compare against the original transport.
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        RS_RPOL_MED_20.replace("med 20", "med 30"),
    )
    .unwrap();
    candidate.policy = fixture.load().policy;
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.export_med_of(&peer), Some(10));
    assert_eq!(harness.export_installs("10.9.0.2"), 0);
    harness.shutdown().await;
}

#[tokio::test]
async fn dynamic_policy_waits_for_deferred_export_knobs_after_hold_reverts() {
    use rustbgpd_transport::RemovePrivateAs;

    for private_as in [true, false] {
        let fixture = RsFixture::new();
        let base = fixture.base_toml();
        let (groups, _) = base.split_once("[[neighbors]]").unwrap();
        let config = |hold, cap, knob: &str| {
            fixture.write_toml(&format!(
                r#"{}{knob}
gr_peer_restart_time_max = {cap}
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030"#,
                groups.replace("hold_time = 90", &format!("hold_time = {hold}"))
            ));
            fixture.load()
        };
        let mut harness = GenerationHarness::new(&config(90, 120, ""));
        let peer = harness.add_dynamic("10.9.0.2", "members", true);
        std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
        let knob = if private_as {
            r#"remove_private_as = "all""#
        } else {
            r#"local_ipv6_nexthop = "2001:db8::1""#
        };

        // Both hold changes skip hot application. Only the final cap-only
        // edit actually installs the pending export setting on the session.
        for (hold, cap, med) in [(60, 120, 10), (90, 120, 10), (90, 180, 20)] {
            let outcome = harness.apply(&config(hold, cap, knob)).await;
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
            assert_eq!(
                harness.export_med_of(&peer),
                Some(med),
                "{knob}, hold={hold}"
            );
            let updates = harness.counters[&peer.address]
                .runtime_knobs
                .lock()
                .unwrap();
            if med == 10 {
                assert!(updates.is_empty());
                assert_eq!(harness.export_installs("10.9.0.2"), 0);
            } else {
                assert_eq!(updates.len(), 1);
                if private_as {
                    assert_eq!(updates[0].remove_private_as, RemovePrivateAs::All);
                } else {
                    assert_eq!(
                        updates[0].local_ipv6_nexthop,
                        Some("2001:db8::1".parse().unwrap())
                    );
                }
            }
        }
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn generation_dynamic_hot_group_keeps_mixed_reshape_deferred() {
    for reshape in [
        (|group| group.hold_time = Some(45)) as fn(&mut crate::config::PeerGroupConfig),
        |group| group.slow_peer_duration = Some(10),
    ] {
        let fixture = RsFixture::new();
        let prior = fixture.load();
        let mut harness = GenerationHarness::new(&prior);
        let peer = harness.add_dynamic("10.9.0.2", "members", true);
        let session = harness.mgr.peers[&peer].session_id();
        let cap = harness.mgr.peers[&peer]
            .transport_config
            .gr_peer_restart_time_max;
        let mut candidate = prior.clone();
        let group = candidate.peer_groups.get_mut("members").unwrap();
        group.gr_peer_restart_time_max = Some(1800);
        reshape(group);
        let outcome = harness.apply(&candidate).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        assert_eq!(harness.runtime_config_updates("10.9.0.2"), 0);
        assert_eq!(harness.mgr.peers[&peer].session_id(), session);
        assert_eq!(
            harness.mgr.peers[&peer]
                .transport_config
                .gr_peer_restart_time_max,
            cap
        );
        assert_eq!(harness.mgr.current_config, candidate);
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn generation_dynamic_hot_group_restores_transport_after_late_failure() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let peer = harness.add_dynamic("10.9.0.2", "members", true);
    let session = harness.mgr.peers[&peer].session_id();
    let cap = harness.mgr.peers[&peer]
        .transport_config
        .gr_peer_restart_time_max;
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let mut candidate = prior.clone();
    candidate.policy = fixture.load().policy;
    candidate
        .peer_groups
        .get_mut("members")
        .unwrap()
        .gr_peer_restart_time_max = Some(1800);
    candidate
        .neighbors
        .iter_mut()
        .find(|n| n.address == "10.0.0.9")
        .unwrap()
        .hold_time = Some(45);
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("10.0.0.9".parse().unwrap()), 0);
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    let observed: Vec<_> = harness.counters[&peer.address]
        .runtime_knobs
        .lock()
        .unwrap()
        .iter()
        .map(|knobs| knobs.gr_peer_restart_time_max)
        .collect();
    assert_eq!(
        observed,
        [1800, cap],
        "transport must observe candidate and restored prior"
    );
    assert_eq!(
        harness.mgr.peers[&peer]
            .transport_config
            .gr_peer_restart_time_max,
        cap
    );
    assert_eq!(harness.export_med("10.9.0.2"), Some(10));
    assert_eq!(harness.mgr.peers[&peer].session_id(), session);
    assert_eq!(harness.mgr.current_config, prior);
    harness.shutdown().await;
}

/// The session's knob acknowledgement is the commit point of a hot update.
/// Losing it is ambiguous; losing the RIB's reply to the forced refresh that
/// follows is not, because the refresher replays with whatever knobs the
/// session holds and no bookkeeping waits on it.
#[tokio::test]
async fn generation_dynamic_hot_group_ack_loss_is_classified_by_the_session_ack() {
    for drop_knob_reply in [false, true] {
        let fixture = RsFixture::new();
        let mut prior = fixture.load();
        prior
            .peer_groups
            .insert("dynamic".into(), prior.peer_groups["members"].clone());
        let mut harness = GenerationHarness::new(&prior);
        let peer = harness.add_dynamic("10.9.0.2", "dynamic", true);
        harness.counters[&peer.address]
            .drop_runtime_reply
            .store(drop_knob_reply, Ordering::SeqCst);
        if !drop_knob_reply {
            let (rib_tx, rib) = spawn_generation_rib(true);
            harness.mgr.rib_tx = rib_tx;
            harness.rib.abort();
            harness.rib = rib;
        }
        let mut candidate = prior.clone();
        candidate
            .peer_groups
            .get_mut("dynamic")
            .unwrap()
            .remove_private_as = Some("all".into());
        let outcome = harness.apply(&candidate).await;
        assert_eq!(harness.runtime_config_updates("10.9.0.2"), 1);
        if !drop_knob_reply {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
            assert_eq!(
                harness.mgr.peers[&peer].transport_config.remove_private_as,
                rustbgpd_transport::RemovePrivateAs::All
            );
            harness.shutdown().await;
            continue;
        }
        let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
            panic!("{outcome:?}")
        };
        assert!(
            error.contains("failed to hot-apply runtime knobs"),
            "{error}"
        );
        assert_eq!(
            *harness.counters[&peer.address]
                .runtime_remove_private_as
                .lock()
                .unwrap(),
            Some(rustbgpd_transport::RemovePrivateAs::All)
        );
        assert_eq!(
            harness.mgr.peers[&peer].transport_config.remove_private_as,
            rustbgpd_transport::RemovePrivateAs::Disabled
        );
        harness.shutdown().await;
    }
}

/// Keep the real run-loop poll below the reload chain on a reduced worker
/// stack. Calling the generation helper directly misses the dispatch frame
/// that used to exhaust the stack even though this path never recurses.
#[test]
fn run_loop_applies_reload_on_reduced_stack() {
    reload_on_reduced_stack(false);
}

/// The deepest path a walk's seam serves, under the same frames: the run
/// loop, the generation, its policy walk, a seam, and the replacement of a
/// static peer's session whose task ended.
///
/// LOAD-BEARING: with no seam the session is replaced only after the
/// generation, outside the frames this test pins.
#[test]
fn run_loop_replaces_a_crashed_session_inside_a_reload_walk_on_reduced_stack() {
    reload_on_reduced_stack(true);
}

fn reload_on_reduced_stack(crash_mid_walk: bool) {
    std::thread::Builder::new()
        .stack_size(1_572_864)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(async move {
                    let fixture = RsFixture::new();
                    let prior = fixture.load();
                    let mut harness = GenerationHarness::new(&prior);
                    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20)
                        .unwrap();
                    let candidate = fixture.load();
                    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
                    // Targets are walked in address order. The last one's
                    // install sees whether the first one's session task,
                    // reported ended at the second, is already gone.
                    let replaced_in_walk = Arc::new(AtomicBool::new(false));
                    let mut listener = None;
                    if crash_mid_walk {
                        let crashed: IpAddr = "10.0.0.2".parse().unwrap();
                        let trigger = "10.0.0.9".parse().unwrap();
                        let last: IpAddr = "2001:db8::3".parse().unwrap();
                        listener = Some(crash_at_walk_seam(&mut harness, crashed, trigger).await);
                        let session = Arc::downgrade(&harness.counters[&crashed]);
                        let seen = Arc::clone(&replaced_in_walk);
                        *harness.counters[&last].on_export_install.lock().unwrap() =
                            Some(Box::new(move |_| {
                                seen.store(session.strong_count() == 1, Ordering::SeqCst);
                            }));
                    }
                    let (commands, command_rx) = mpsc::channel(4);
                    let (internal, internal_rx) = mpsc::channel(4);
                    harness.mgr.rx = command_rx;
                    harness.mgr.internal_rx = Some(internal_rx);
                    let actor = tokio::spawn(Box::pin(harness.mgr.run()));
                    let (reply, response) = oneshot::channel();
                    internal
                        .send(InternalCommand::ApplyReloadGeneration {
                            operation_id: None,
                            candidate: Box::new(candidate),
                            actions,
                            datasets: PreparedDatasetGeneration::default(),
                            reply,
                        })
                        .await
                        .unwrap();
                    let outcome = tokio::time::timeout(Duration::from_secs(5), response)
                        .await
                        .expect("reload did not settle")
                        .unwrap();
                    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
                        panic!("{outcome:?}");
                    };
                    assert_eq!(receipt.policy_updated, 3);
                    assert_eq!(receipt.replaced, 0);
                    for counters in harness.counters.values() {
                        assert_eq!(counters.export_installs.load(Ordering::SeqCst), 1);
                    }
                    assert_eq!(replaced_in_walk.load(Ordering::SeqCst), crash_mid_walk);
                    let (reply, response) = oneshot::channel();
                    commands
                        .send(PeerManagerCommand::Ping { reply })
                        .await
                        .unwrap();
                    response.await.unwrap();
                    commands.send(PeerManagerCommand::Shutdown).await.unwrap();
                    actor.await.unwrap();
                    harness.rib.abort();
                    drop(listener);
                }));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[tokio::test]
async fn policy_only_and_hot_only_peers_keep_their_sessions() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    // Export MED 10 -> 20 through the `.rpol` file and the group's
    // hot-applied max_prefixes: no session-bound field moves.
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    fixture.write_toml(
        &fixture
            .base_toml()
            .replace("max_prefixes = 1000", "max_prefixes = 2000"),
    );
    let candidate = fixture.load();
    let sessions_before = harness.mgr.next_session_id;
    let ids: Vec<u64> = ["10.0.0.2", "2001:db8::3", "10.0.0.9"]
        .iter()
        .map(|address| harness.session_id(address))
        .collect();

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.replaced, 0);
    assert_eq!(receipt.hot_updated, 2);
    assert_eq!(
        receipt.policy_updated, 3,
        "both members' and the bystander's export chains moved"
    );
    assert_eq!(
        harness.mgr.next_session_id, sessions_before,
        "no session was rebuilt"
    );
    for (address, id) in ["10.0.0.2", "2001:db8::3", "10.0.0.9"].iter().zip(ids) {
        assert_eq!(harness.session_id(address), id, "{address}");
    }
    assert_eq!(harness.export_installs("10.0.0.2"), 1);
    assert_eq!(harness.export_installs("2001:db8::3"), 1);
    assert_eq!(harness.export_installs("10.0.0.9"), 1);
    assert_eq!(harness.runtime_config_updates("10.0.0.2"), 1);
    assert_eq!(harness.runtime_config_updates("10.0.0.9"), 0);
    assert_eq!(harness.export_med("10.0.0.2"), Some(20));
    assert_eq!(
        harness.mgr.peers[&key("10.0.0.2".parse().unwrap())]
            .transport_config
            .max_prefixes,
        Some(2000)
    );
    assert_eq!(harness.mgr.current_config, candidate);
    harness.shutdown().await;
}

/// The acceptance failure injection: a real `.rpol` export rule and a
/// group/member reshape in one generation, with the reshape of the second
/// member failing after the policy snapshot and the first member's
/// replacement already landed. The prior advertised result (export MED),
/// prior chains, prior session configs, and prior snapshot all return; the
/// candidate file stays on disk for the operator.
#[tokio::test]
async fn late_reshape_failure_restores_prior_policy_generation() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let candidate = fixture.compound_candidate();
    let candidate_bytes = std::fs::read(&fixture.config_path).unwrap();
    // Policy-only peer: the bystander references the same `.rpol` export
    // policy through its own chain, so the candidate moves its policy with
    // no session action; the unwind must restore it from the policy priors.
    let bystander_session = harness.session_id("10.0.0.9");
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("session replace"), "{error}");
    assert!(error.contains("prior generation restored"), "{error}");

    // Prior accepted generation: snapshot, chains, session configs.
    assert_eq!(harness.mgr.current_config, prior);
    for address in ["10.0.0.2", "2001:db8::3"] {
        let managed = &harness.mgr.peers[&key(address.parse().unwrap())];
        assert_eq!(managed.hold_time, Some(90), "{address}");
        assert_eq!(
            harness.export_med(address),
            Some(10),
            "{address} advertised result"
        );
    }
    assert_eq!(
        harness.mgr.peers[&key("10.0.0.2".parse().unwrap())].remote_asn,
        65002
    );
    assert_eq!(harness.session_id("10.0.0.9"), bystander_session);
    assert_eq!(
        harness.export_med("10.0.0.9"),
        Some(10),
        "policy-only bystander advertised result restored from the policy priors"
    );
    assert_eq!(
        harness.export_installs("10.0.0.9"),
        2,
        "forward install plus restoring install"
    );
    // The desired file is untouched; an identical retry re-derives the plan.
    assert_eq!(
        std::fs::read(&fixture.config_path).unwrap(),
        candidate_bytes
    );
    assert_eq!(
        std::fs::read_to_string(fixture.dir.path().join("members.rpol")).unwrap(),
        RS_RPOL_MED_20
    );
    let retry_actions = plan_reload_peer_actions(&harness.mgr.current_config, &candidate).unwrap();
    assert_eq!(retry_actions.len(), 2);

    harness.mgr.inject_reconfigure_failures.clear();
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, candidate);
    assert_eq!(harness.export_med("2001:db8::3"), Some(20));
    assert_eq!(harness.export_med("10.0.0.9"), Some(20));
    harness.shutdown().await;
}

#[tokio::test]
async fn hot_update_failure_fences_after_policy_effects() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    fixture.write_toml(
        &fixture
            .base_toml()
            .replace("max_prefixes = 1000", "max_prefixes = 2000"),
    );
    let candidate = fixture.load();
    harness
        .mgr
        .inject_hot_update_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
        "{outcome:?}"
    );
    // A failed hot primitive does not prove no effect: retain the candidate
    // and let the owner fence, rather than claiming the prior is restored.
    assert_eq!(harness.mgr.current_config, candidate);
    assert_eq!(harness.export_med("10.0.0.2"), Some(20));
    harness.shutdown().await;
}

/// A session takes the generation's policy, then its limit change times out
/// and is withdrawn. The unwind takes that same session's policy back.
#[tokio::test]
async fn a_timed_out_limit_after_the_policy_step_restores_the_policy() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let limited: IpAddr = "10.0.0.2".parse().unwrap();
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    fixture.write_toml(
        &fixture
            .base_toml()
            .replace("max_prefixes = 1000", "max_prefixes = 2000"),
    );
    let candidate = fixture.load();
    let med = harness.export_med("10.0.0.2");
    harness.counters[&limited]
        .time_out_runtime_updates
        .store(true, Ordering::SeqCst);
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.export_installs("10.0.0.2"), 2, "there and back");
    assert_eq!(harness.export_med("10.0.0.2"), med);
    assert_eq!(harness.mgr.current_config, prior);
    harness.shutdown().await;
}

/// Publishing into the installed chain would permit AS 64999 before the
/// session receives its new bound. A policy-only install would do the same.
#[tokio::test]
async fn import_dataset_widening_takes_the_lower_limit_with_it() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let addr: IpAddr = "10.0.0.2".parse().unwrap();
    let old = harness.mgr.peers[&key(addr)].import_policy.clone().unwrap();
    let mut route = sample_route();
    route.origin_asn = Some(64999);
    assert_eq!(old.evaluate(&route).action, PolicyAction::Deny);

    let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
    std::fs::write(
        &fixture.config_path,
        toml.replace("max_prefixes = 1000", "max_prefixes = 1"),
    )
    .unwrap();
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(old.evaluate(&route).action, PolicyAction::Deny);
    let session = &harness.counters[&addr];
    let installed = session.installed_import.lock().unwrap().clone().unwrap();
    assert_eq!(installed.evaluate(&route).action, PolicyAction::Permit);
    assert_eq!(*session.import_install_bound.lock().unwrap(), Some(1));
    harness.shutdown().await;
}

/// A generation has published a dataset and moved one peer's policy when
/// another peer's session, waiting on a full RIB mailbox, refuses its limit
/// change. That refusal had no effect, so the unwind decides the outcome: it
/// is exact if the moved peer takes its prior policy back, and fences if that
/// session never answers, since it may still run the candidate.
#[tokio::test]
async fn refused_limit_after_policy_effects_unwinds_or_fences() {
    let moved: IpAddr = "10.0.0.9".parse().unwrap();
    let refusing: IpAddr = "10.0.0.2".parse().unwrap();
    for restore_lost in [false, true] {
        let fixture = dataset_generation_fixture();
        std::fs::write(
            fixture.dir.path().join("members.rpol"),
            format!(
                "{DATASET_RPOL}\npolicy plain-out {{ term all {{ set med 10; accept }} }}\n\
                 policy plain-in {{ term all {{ accept }} }}\n\
                 policy other-out {{ term all {{ set med 20; accept }} }}"
            ),
        )
        .unwrap();
        // The bystander reads no dataset and the group only reads it on
        // export. Publication stays in place and the limit can be refused
        // independently of the bystander's policy.
        let toml = std::fs::read_to_string(&fixture.config_path)
            .unwrap()
            .replace(
                "import_policy_chain = [\"members-out\"]",
                "import_policy_chain = [\"plain-in\"]",
            )
            .replace(
                "hold_time = 180\nexport_policy_chain = [\"members-out\"]",
                "hold_time = 180\nexport_policy_chain = [\"plain-out\"]",
            );
        std::fs::write(&fixture.config_path, &toml).unwrap();
        let prior = fixture.load();
        let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
        let mut harness = GenerationHarness::new(&prior);
        let prior_export = harness.mgr.peers[&key(moved)].export_policy.clone();
        harness.counters[&refusing]
            .refuse_runtime_updates
            .store(1, Ordering::SeqCst);
        if restore_lost {
            harness.counters[&moved]
                .drop_exports_after
                .store(1, Ordering::SeqCst);
        }
        // Only the bystander's chain and the group's limit move.
        let edited = toml
            .replace("max_prefixes = 1000", "max_prefixes = 2000")
            .replace("plain-out", "other-out");
        std::fs::write(&fixture.config_path, edited).unwrap();
        let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
        let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();

        let outcome = Box::pin(
            harness
                .mgr
                .apply_reload_generation(candidate, actions, prepared),
        )
        .await;

        assert_eq!(live.pin().generation, 3, "published, then restored");
        assert_eq!(live.pin().data.records(), 1, "the prior contents");
        assert_eq!(harness.mgr.current_config, prior);
        let limited = &harness.mgr.peers[&key(refusing)];
        assert_eq!(limited.transport_config.max_prefixes, Some(1000));
        assert_eq!(harness.runtime_config_updates("10.0.0.2"), 0);
        let peer = &harness.mgr.peers[&key(moved)];
        let installed = harness.counters[&moved]
            .installed_export
            .lock()
            .unwrap()
            .clone();
        if restore_lost {
            let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
                panic!("{outcome:?}");
            };
            assert!(
                error.contains("restoring the prior generation failed"),
                "{error}"
            );
            assert_ne!(installed, prior_export, "the session runs the candidate");
            assert!(peer.export_install_unknown);
        } else {
            let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) =
                outcome
            else {
                panic!("{outcome:?}");
            };
            assert!(error.contains("pending RIB admission"), "{error}");
            assert!(error.contains("prior generation restored"), "{error}");
            assert_eq!(harness.export_installs("10.0.0.9"), 2, "there and back");
            assert_eq!(installed, prior_export);
            assert!(peer.policy_settled(None, prior_export.as_ref()));
        }
        harness.shutdown().await;
    }
}

/// A restored import policy resets the session of a peer that can no longer
/// send its routes again. The reload's error names that peer, also when a
/// later part of the rollback fails.
#[tokio::test]
async fn a_rollback_that_resets_a_session_names_it() {
    use rustbgpd_transport::PeerCommandError::{RouteRefreshUnsupported, SendFailed};
    const RESET: &str = "reset 1 session(s) that did not negotiate Route Refresh";
    for restore_fails in [false, true] {
        let fixture = dataset_generation_fixture();
        std::fs::write(
            fixture.dir.path().join("members.rpol"),
            format!("{DATASET_RPOL}\npolicy plain-in {{ term all {{ accept }} }}"),
        )
        .unwrap();
        // The neighbor that is reset reads no dataset, so the new contents are
        // published to the others in place.
        let toml = std::fs::read_to_string(&fixture.config_path)
            .unwrap()
            .replace(
                "hold_time = 180\nexport_policy_chain = [\"members-out\"]",
                "hold_time = 180\nexport_policy_chain = [\"plain-in\"]",
            );
        std::fs::write(&fixture.config_path, &toml).unwrap();
        let prior = fixture.load();
        let mut harness = GenerationHarness::new(&prior);
        let counters = Arc::clone(&harness.counters[&"10.0.0.9".parse::<IpAddr>().unwrap()]);
        let restore = Arc::clone(&counters);
        *counters.on_refresh.lock().unwrap() = Some(Box::new(move |reply| {
            let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
            let mut failures = restore.refresh_failures.lock().unwrap();
            failures.push_back(RouteRefreshUnsupported);
        }));
        // The refresh for the new dataset contents fails the reload. A second
        // failure is the refresh for the restored contents.
        harness.counters[&"10.0.0.2".parse::<IpAddr>().unwrap()]
            .refresh_failures
            .lock()
            .unwrap()
            .extend(vec![
                SendFailed("injected".to_string());
                1 + usize::from(restore_fails)
            ]);
        std::fs::write(
            &fixture.config_path,
            toml.replace(
                "hold_time = 180",
                "hold_time = 180\nimport_policy_chain = [\"plain-in\"]",
            ),
        )
        .unwrap();
        let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
        let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
        let outcome = Box::pin(
            harness
                .mgr
                .apply_reload_generation(candidate, actions, prepared),
        )
        .await;
        let error = match outcome {
            ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
                if !restore_fails =>
            {
                assert!(
                    error.contains("prior generation restored; reset"),
                    "{error}"
                );
                error
            }
            ReloadGenerationOutcome::CompensationAmbiguous(error) if restore_fails => {
                assert!(error.contains("restore dataset dependents"), "{error}");
                error
            }
            outcome => panic!("{outcome:?}"),
        };
        assert!(
            error.contains(RESET) && error.ends_with("10.0.0.9"),
            "{error}"
        );
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn hot_update_refresh_ack_loss_after_knob_ack_still_applies() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (rib_tx, rib) = spawn_generation_rib(true);
    harness.mgr.rib_tx = rib_tx;
    harness.rib.abort();
    harness.rib = rib;
    let mut candidate = prior.clone();
    candidate
        .peer_groups
        .get_mut("members")
        .unwrap()
        .remove_private_as = Some("all".to_string());
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "a lost refresh reply leaves no knob divergence: {outcome:?}"
    );
    assert_eq!(
        harness.runtime_config_updates("10.0.0.2"),
        1,
        "session acknowledged candidate knobs before reply loss"
    );
    assert_eq!(
        harness.mgr.peers[&key("10.0.0.2".parse().unwrap())]
            .transport_config
            .remove_private_as,
        rustbgpd_transport::RemovePrivateAs::All,
        "manager bookkeeping follows the session's acknowledgement"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn failed_bfd_generation_inner_reshape_restores_prior_nonstrict_start() {
    let fixture = RsFixture::new();
    let mut prior = fixture.load();
    prior.bfd_profiles.push(crate::config::BfdProfileConfig {
        name: "fast".into(),
        min_tx_interval: 300,
        min_rx_interval: 300,
        multiplier: 3,
    });
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    prior
        .neighbors
        .iter_mut()
        .find(|n| n.address == peer.to_string())
        .unwrap()
        .bfd = Some(crate::config::BfdConfig {
        profile: "fast".into(),
        enabled: true,
        strict: false,
        multihop: false,
    });
    let mut harness = GenerationHarness::new(&prior);
    let desired = crate::bfd_runtime::BfdRuntimeConfig::from_config(&prior).unwrap();
    let configured = desired
        .sessions
        .iter()
        .cloned()
        .map(|params| (params.peer, params))
        .collect();
    let (desired_tx, desired_rx) = tokio::sync::watch::channel(desired.clone());
    let (_states, states_rx) = crate::bfd_runtime::state_change_channel();
    harness.mgr = harness
        .mgr
        .with_bfd_coupling(desired_tx, states_rx, configured);
    let mut candidate = fixture.compound_candidate();
    candidate.bfd_profiles.clone_from(&prior.bfd_profiles);
    candidate
        .neighbors
        .iter_mut()
        .find(|n| n.address == peer.to_string())
        .unwrap()
        .bfd = Some(crate::config::BfdConfig {
        profile: "fast".into(),
        enabled: true,
        strict: true,
        multihop: false,
    });
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    assert!(!harness.mgr.bfd_withholding(&peer));
    assert_eq!(
        *desired_rx.borrow(),
        desired,
        "candidate BFD must not publish"
    );
    let state = harness.mgr.peers[&key(peer)]
        .handle()
        .query_state_timeout(PEER_QUERY_TIMEOUT)
        .await
        .unwrap();
    assert_ne!(
        state.fsm_state,
        SessionState::Idle,
        "inner compensation must Start the restored non-strict BGP session"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn failed_generation_rebuilds_with_prior_diagnostic_settings() {
    // With the bystander removed, outer compensation re-adds it. In both
    // cases the reshape helper first restores the already-replaced member.
    for remove_bystander in [false, true] {
        let fixture = RsFixture::new();
        let prior = fixture.load();
        let mut harness = GenerationHarness::new(&prior);
        let mut candidate = fixture.compound_candidate();
        candidate.policy.explain.enabled = !prior.policy.explain.enabled;
        candidate.policy.explain.cache_size += 1;
        candidate.policy.reject_retention.enabled = !prior.policy.reject_retention.enabled;
        candidate.policy.reject_retention.capacity += 1;
        let diagnostics = harness.mgr.diagnostics.subscribe();
        if remove_bystander {
            candidate
                .neighbors
                .retain(|peer| peer.address != "10.0.0.9");
        }
        harness
            .mgr
            .inject_reconfigure_failures
            .insert(key("2001:db8::3".parse().unwrap()), 0);
        let outcome = harness.apply(&candidate).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{outcome:?}"
        );
        assert_eq!(harness.mgr.current_config, prior);
        assert!(
            !diagnostics.has_changed().unwrap(),
            "a reconnect must never see the failed generation"
        );
        for address in ["10.0.0.2", "10.0.0.9"] {
            let transport = &harness.mgr.peers[&key(address.parse().unwrap())].transport_config;
            assert_eq!(
                transport.explain_enabled, prior.policy.explain.enabled,
                "{address}"
            );
            assert_eq!(
                transport.explain_cache_size, prior.policy.explain.cache_size,
                "{address}"
            );
            assert_eq!(
                transport.reject_retention_enabled, prior.policy.reject_retention.enabled,
                "{address}"
            );
            assert_eq!(
                transport.reject_retention_capacity, prior.policy.reject_retention.capacity,
                "{address}"
            );
        }
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn replacement_failure_re_adds_removed_peers() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    // Remove the bystander and reshape the group; the second member's
    // reshape fails, so the removed bystander must come back.
    fixture.write_toml(
        &fixture
            .base_toml()
            .replace("hold_time = 90", "hold_time = 60")
            .replace(
                "[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\nhold_time = 180\nexport_policy_chain = [\"members-out\"]\n",
                "",
            ),
    );
    let candidate = fixture.load();
    assert_eq!(candidate.neighbors.len(), 2);
    // A runtime-disabled bystander must come back disabled, with no session
    // started by the rollback.
    harness
        .mgr
        .peers
        .get_mut(&key("10.0.0.9".parse().unwrap()))
        .unwrap()
        .enabled = false;
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);

    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    let bystander = harness
        .mgr
        .peers
        .get(&key("10.0.0.9".parse().unwrap()))
        .expect("removed bystander re-added from its retained prior");
    assert!(!bystander.enabled);
    assert_eq!(bystander.hold_time, Some(180));
    assert_eq!(bystander.remote_asn, 65009);
    harness.shutdown().await;
}

#[tokio::test]
async fn inconsistent_actions_reject_before_any_effect() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let candidate = fixture.compound_candidate();
    let sessions_before = harness.mgr.next_session_id;

    // An addition for a peer that is already managed is a planner/manager
    // disagreement: nothing may move.
    let actions = vec![ReloadPeerAction {
        key: key("10.0.0.2".parse().unwrap()),
        kind: ReloadPeerActionKind::Add,
    }];
    let outcome = Box::pin(harness.mgr.apply_reload_generation(
        candidate.clone(),
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    assert_eq!(harness.mgr.next_session_id, sessions_before);
    assert_eq!(harness.export_installs("10.0.0.2"), 0);
    assert_eq!(harness.export_med("10.0.0.2"), Some(10));

    // A candidate that drops a managed static neighbor without a removal
    // action is rejected the same way.
    let actions = Vec::new();
    let mut orphaning = candidate.clone();
    orphaning
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.9");
    let outcome = Box::pin(harness.mgr.apply_reload_generation(
        orphaning,
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    harness.shutdown().await;
}

#[tokio::test]
async fn generation_counts_distinct_neighbors_per_catalog_edit() {
    let fixture = RsFixture::new();
    let config = |hold, limit, action: &str| {
        fixture.write_toml(&format!(
            r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy.definitions.shared]
default_action = "{action}"

[policy.definitions.solo]
default_action = "{action}"

[policy.definitions.unused]
default_action = "{action}"

[peer_groups.members]
hold_time = {hold}
max_prefixes = {limit}

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "members"
hold_time = 90

[[neighbors]]
address = "2001:db8::3"
remote_asn = 65003
peer_group = "members"
import_policy_chain = ["solo"]
export_policy_chain = ["shared"]

[[neighbors]]
address = "10.0.0.9"
remote_asn = 65009
peer_group = "members"
hold_time = 180
max_prefixes = 500
import_policy_chain = ["shared"]
export_policy_chain = ["shared"]
"#
        ));
        fixture.load()
    };
    let mut harness = GenerationHarness::new(&config(90, 1000, "permit"));
    let mut events = harness.mgr.policy_events_tx.subscribe();
    let mut candidate = config(60, 2000, "deny");
    candidate.neighbors[2].description = Some("independent hot edit".into());
    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(
        (
            receipt.hot_updated,
            receipt.replaced,
            receipt.policy_updated
        ),
        (2, 1, 1)
    );

    // .2 takes only the new limit; ::3 is replaced with its final policies.
    // .9's own hot edit masks both group knobs. It takes shared twice.
    let mut counts = Vec::new();
    while let Ok(event) = events.try_recv() {
        counts.push((event.target.clone(), event.affected_peer_count));
    }
    counts.sort_unstable();
    assert_eq!(
        counts,
        [
            ("members".to_owned(), 2),
            ("shared".to_owned(), 2),
            ("solo".to_owned(), 1),
            ("unused".to_owned(), 0),
        ]
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn generation_counts_effective_global_chains_and_neighbor_sets() {
    let fixture = RsFixture::new();
    let config = |name: &str, asn| {
        let base = fixture
            .base_toml()
            .replace(
                "[policy]",
                &format!("[policy]\nimport_chain = [\"{name}\"]"),
            )
            .replace(
                "remote_asn = 65009",
                "remote_asn = 65009\nimport_policy_chain = [\"other\"]",
            );
        fixture.write_toml(&format!(
            r#"{base}
[policy.neighbor_sets.live]
remote_asns = [{asn}]
[policy.neighbor_sets.unused]
remote_asns = [{asn}]
[policy.definitions.filtered]
[[policy.definitions.filtered.statements]]
action = "deny"
match_neighbor_set = "live"
[policy.definitions.other]
default_action = "permit"
"#
        ));
        fixture.load()
    };
    let mut harness = GenerationHarness::new(&config("other", 65002));
    let mut events = harness.mgr.policy_events_tx.subscribe();
    let outcome = harness.apply(&config("filtered", 65003)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let mut counts = BTreeMap::new();
    while let Ok(event) = events.try_recv() {
        counts.insert(event.target.clone(), event.affected_peer_count);
    }
    assert_eq!(counts["global"], 2);
    assert_eq!(counts["live"], 2);
    assert_eq!(counts["unused"], 0);
    harness.shutdown().await;
}
#[tokio::test]
async fn generation_publishes_the_catalog_events_it_contains() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    fixture.write_toml(&format!(
        "{}\n[policy.definitions.deny-all]\ndefault_action = \"deny\"\n\n[peer_groups.transit]\nhold_time = 30\n",
        fixture.base_toml()
    ));
    let candidate = fixture.load();
    let mut events = harness.mgr.policy_events_tx.subscribe();
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push((event.operation, event.target_type, event.target.clone()));
    }
    assert!(
        seen.contains(&("set", "policy", "deny-all".to_string())),
        "{seen:?}"
    );
    assert!(
        seen.contains(&("set", "peer_group", "transit".to_string())),
        "{seen:?}"
    );
    harness.shutdown().await;
}

#[test]
fn sample_route_is_permitted_by_the_fixture_export_rule() {
    let chain = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Permit,
    }]);
    assert_eq!(chain.evaluate(&sample_route()).action, PolicyAction::Permit);
}

/// Drive a policy-chain reload that the peer in `state` rejects before any
/// peer is modified.
async fn reject_policy_transition(state: SessionState) {
    let fixture = RsFixture::new();
    let mut prior = fixture.load();
    prior.global.ebgp_requires_policy = Some(true);
    prior.neighbors.truncate(1);
    let mut harness = GenerationHarness::new(&prior);
    let addr = prior.neighbors[0].address.parse().unwrap();
    let (session_tx, mut session_rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            let command = crate::peer_manager::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(addr, state));
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } => break,
                _ => panic!("rejected policy transition must not mutate the session"),
            }
        }
        Ok(())
    });
    let session_id = harness.mgr.peers[&key(addr)].session_id();
    let (previous, _) = harness
        .mgr
        .peers
        .replace_handle(
            &key(addr),
            PeerHandle::from_parts(session_tx, task),
            session_id,
        )
        .unwrap();
    previous.shutdown().await.unwrap().unwrap();
    let (rib_tx, rib_rx) = mpsc::channel(256);
    harness.mgr.rib_tx = rib_tx;
    harness.rib.abort();
    harness.rib = spawn_rfc8212_rib_stub(rib_rx, 3);

    let mut candidate = prior.clone();
    candidate.policy.import_chain = vec!["members-out".to_string()];
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    harness.shutdown().await;
}

#[tokio::test]
async fn generation_policy_rejection_preserves_structured_error_codes() {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Sibling tests may register this process-wide callsite without a
    // subscriber. Warm it inside this scope, then refresh its cached interest
    // before measuring the real rejections.
    Box::pin(reject_policy_transition(SessionState::Established)).await;
    tracing::callsite::rebuild_interest_cache();

    for (state, code) in [
        (SessionState::Established, "policy_preflight_rejected"),
        (SessionState::Idle, "policy_state_non_established"),
    ] {
        // Read only what this rejection appends to the shared log.
        let start = usize::try_from(std::fs::metadata(log.path()).unwrap().len()).unwrap();
        Box::pin(reject_policy_transition(state)).await;
        let output = std::fs::read_to_string(log.path())
            .unwrap()
            .split_off(start);
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["error"] == code)
            .unwrap_or_else(|| panic!("missing structured {code}: {output}"));
        assert_eq!(event["level"], "ERROR");
        assert!(
            event["fields"]["reason"]
                .as_str()
                .unwrap()
                .contains("no peer was modified")
        );
    }
}

/// Observe the installed compiled body and its interned prefix table separately:
/// the parsed file caches tables, and resolved chains can keep them alive too.
struct PolicyOwners {
    body: Weak<rustbgpd_policy::ir::CompiledChain>,
    prefix_sets: Vec<Weak<rustbgpd_policy::sets::PrefixSet>>,
}

impl PolicyOwners {
    fn observe(chain: &PolicyChain) -> Option<Self> {
        let body = chain
            .policies
            .iter()
            .find_map(|policy| policy.rpol.as_ref())?;
        Some(Self {
            body: Arc::downgrade(body),
            prefix_sets: body.prefix_sets.iter().map(Arc::downgrade).collect(),
        })
    }

    fn assert_alive(&self, alive: bool) {
        assert_eq!(self.body.upgrade().is_some(), alive, "compiled policy body");
        assert!(
            !self.prefix_sets.is_empty(),
            "observe real interned prefix data"
        );
        for table in &self.prefix_sets {
            assert_eq!(table.upgrade().is_some(), alive, "interned prefix table");
        }
    }
}

#[tokio::test]
async fn owned_sighup_releases_prior_owners_after_success() {
    assert_owned_sighup_lifetimes(false).await;
}

#[tokio::test]
async fn owned_sighup_releases_candidate_owners_after_late_compensation() {
    assert_owned_sighup_lifetimes(true).await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the controlled finalizer proof keeps snapshot, bridge and publication acknowledgements in explicit order"
)]
async fn sighup_outer_failure_never_publishes_and_lost_publication_fences() {
    use crate::config::AcceptedConfigSnapshot;
    use crate::reload::{
        AcceptedBridgeReplacement, SighupAuthority, SighupCompletion, SighupEffect,
        SighupReloadTrace, finalize_sighup_authority,
    };
    use rustbgpd_api::authz::AuthTier;
    use rustbgpd_api::gnmi_dialout::{DialoutManager, GnmiService};
    use rustbgpd_api::health_probe::DaemonGate;
    use rustbgpd_api::peer_types::{
        ConfiguredOwnerPublicationOperation, ConfiguredOwnerPublicationReceipt,
    };
    use rustbgpd_api::runtime_config_settlement::{
        OwnedRuntimeConfigOutcome, RuntimeConfigFenceReason, RuntimeConfigOperationKind,
        RuntimeConfigSettlementWatchdog,
    };
    use rustbgpd_api::server::RuntimeConfigCoordinator;
    use rustbgpd_transport::listener::ReloadDispatch;

    for (bridge_failure, finalizer_effects_staged) in [(true, true), (false, true), (false, false)]
    {
        let fixture = RsFixture::new();
        let accepted = Arc::new(AcceptedConfigSnapshot::load(&fixture.config_path, None).unwrap());
        let mut working = accepted.config();
        working
            .peer_groups
            .insert("retiring".into(), crate::config::PeerGroupConfig::default());
        let mut manager = GenerationHarness::new(&working);
        let mut events = manager.mgr.policy_events_tx.subscribe();
        let deleted = Box::pin(crate::reload::scoped_honor::delete_once(
            &mut working,
            crate::policy_admin::CatalogKind::Group,
            "retiring",
            async |input| Box::pin(manager.mgr.sequential_catalog_delete(input)).await,
        ))
        .await
        .unwrap();
        let authority = SighupAuthority {
            admission_hold: Arc::default(),
            runtime: working,
            desired: accepted,
            dialout_targets: Vec::new(),
            deletions: vec![deleted],
            completion: SighupCompletion::Complete,
        };
        let (pm_tx, mut pm_rx) = mpsc::channel(1);
        let (internal_tx, mut internal_rx) = mpsc::channel(1);
        let (bridge_tx, mut bridge_rx) = mpsc::channel::<AcceptedBridgeReplacement>(1);
        let publication = ConfiguredOwnerPublicationReceipt(7);
        let trace = Arc::new(Mutex::new(SighupReloadTrace {
            dynamic_replacement_pending: true,
            explain_snapshot_pending: true,
            reject_retention_snapshot_pending: true,
            dynamic_limit_snapshot_pending: finalizer_effects_staged,
            dialout_targets_pending: finalizer_effects_staged,
            planned: [
                SighupEffect {
                    bucket: "dynamic_neighbor_limit.apply",
                    target: "[global]".to_string(),
                },
                SighupEffect {
                    bucket: "gnmi_dialout.apply",
                    target: "[gnmi_dialout]".to_string(),
                },
            ]
            .into_iter()
            .collect(),
            ..SighupReloadTrace::default()
        }));
        let acknowledgements = tokio::spawn(async move {
            let Some(InternalCommand::ReplaceConfigSnapshot {
                config,
                deletions,
                ack: Some(ack),
            }) = internal_rx.recv().await
            else {
                panic!("expected runtime snapshot adoption");
            };
            assert!(
                manager
                    .mgr
                    .current_config
                    .peer_groups
                    .contains_key("retiring")
            );
            assert!(matches!(
                events.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            ));
            manager.mgr.adopt_sighup_catalog(*config, deletions);
            let event = events.try_recv().unwrap();
            assert_eq!(
                (event.target.as_str(), event.affected_peer_count),
                ("retiring", 0)
            );
            assert!(
                !manager
                    .mgr
                    .current_config
                    .peer_groups
                    .contains_key("retiring")
            );
            assert!(matches!(
                events.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            ));
            ack.send(Ok(())).unwrap();
            let adopted = bridge_rx.recv().await.unwrap().into_adoption_reply();
            assert!(
                pm_rx.try_recv().is_err(),
                "publication cannot precede bridge adoption"
            );
            if bridge_failure {
                adopted
                    .send(ReloadDispatch::NotAccepted("persister unavailable".into()))
                    .unwrap();
            } else {
                adopted.send(ReloadDispatch::Replied(())).unwrap();
                let Some(PeerManagerCommand::ConfiguredOwnerPublication { operation, reply }) =
                    pm_rx.recv().await
                else {
                    panic!("expected final owner publication");
                };
                assert_eq!(
                    operation,
                    ConfiguredOwnerPublicationOperation::Publish(publication)
                );
                drop(reply);
            }
            manager.shutdown().await;
            pm_rx
        });
        let dialout = Arc::new(tokio::sync::Mutex::new(DialoutManager::new(
            GnmiService::new(
                65001,
                "10.0.0.1".into(),
                AuthTier::OperatorOnly,
                pm_tx.clone(),
            ),
            BgpMetrics::new(),
        )));
        let coordinator = RuntimeConfigCoordinator::new();
        let (operation, guard) = RuntimeConfigSettlementWatchdog::new().register_owned(
            RuntimeConfigOperationKind::Sighup,
            coordinator.clone(),
            coordinator.acquire().await.unwrap(),
            DaemonGate::new(),
            None,
            None,
            Arc::new(AtomicBool::new(true)),
        );
        let outcome = finalize_sighup_authority(
            &operation,
            &pm_tx,
            publication,
            authority,
            &internal_tx,
            &bridge_tx,
            &dialout,
            Some(&trace),
        )
        .await;
        let applied = trace.lock().unwrap().applied.clone();
        assert!(applied.contains(&SighupEffect {
            bucket: "dynamic_neighbors.replace",
            target: "[[dynamic_neighbors]]".to_string(),
        }));
        assert!(applied.contains(&SighupEffect {
            bucket: "policy.explain.sync",
            target: "[policy.explain]".to_string(),
        }));
        assert!(applied.contains(&SighupEffect {
            bucket: "policy.explain.sync",
            target: "[policy.reject_retention]".to_string(),
        }));
        assert_eq!(
            applied.contains(&SighupEffect {
                bucket: "dynamic_neighbor_limit.apply",
                target: "[global]".to_string(),
            }),
            finalizer_effects_staged,
            "only a staged limit can be acknowledged by the snapshot"
        );
        assert_eq!(
            applied.contains(&SighupEffect {
                bucket: "gnmi_dialout.apply",
                target: "[gnmi_dialout]".to_string(),
            }),
            finalizer_effects_staged && !bridge_failure,
            "dial-out is applied only after bridge adoption"
        );
        // This is a direct finalizer test; disarm the production watchdog
        // before asserting its returned fencing decision.
        assert!(operation.try_settle());
        drop(guard);
        let OwnedRuntimeConfigOutcome::Fenced { error, reason } = outcome else {
            panic!("unacknowledged authority must fence");
        };
        assert_eq!(
            reason,
            if bridge_failure {
                RuntimeConfigFenceReason::KnownDivergence
            } else {
                RuntimeConfigFenceReason::AcknowledgementLost
            }
        );
        assert!(error.to_string().contains(if bridge_failure {
            "config_persister"
        } else {
            "configured_owner_publication"
        }));
        let mut pm_rx = acknowledgements.await.unwrap();
        assert!(
            pm_rx.try_recv().is_err(),
            "failed outer adoption must not publish; lost publication must not compensate"
        );
    }
}

// This proves generation/accepted-authority and manager-installed ownership.
// Fake session/RIB acknowledgements do not inventory real transport/RIB caches
// or measure peak allocation at an IRR-scale shape.
#[expect(
    clippy::too_many_lines,
    reason = "the lifetime proof keeps actor owners, owned settlement and release assertions in one lexical scope"
)]
async fn assert_owned_sighup_lifetimes(compensate: bool) {
    use crate::config::AcceptedConfigSnapshot;
    use crate::config_persister::ConfigPersister;
    use crate::reload::{
        SighupReloadOutcome, SighupReloadPlan, finalize_sighup_authority,
        reload_config_with_tcp_ao, run_config_bridge_accepted,
    };
    use rustbgpd_api::authz::AuthTier;
    use rustbgpd_api::gnmi_dialout::{DialoutManager, GnmiService};
    use rustbgpd_api::health_probe::DaemonGate;
    use rustbgpd_api::owner_publication::{
        OWNER_PUBLICATION_TIMEOUT, dispatch_configured_owner_publication,
    };
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation;
    use rustbgpd_api::runtime_config_settlement::{
        OwnedRuntimeConfigOutcome, OwnedRuntimeConfigRequestContext, RuntimeConfigOperationKind,
        RuntimeConfigSettlementWatchdog,
    };
    use rustbgpd_api::server::RuntimeConfigCoordinator;

    let fixture = RsFixture::new();
    let policy_source = |med| {
        format!(
            "prefix-set members {{ 192.0.{med}.0/24 }}\n\
         policy members-out {{\n\
           term prefix {{ if route.prefix in members {{ set med {med}; accept }} }}\n\
           term all {{ set med {med}; accept }}\n\
         }}"
        )
    };
    let rpol_path = fixture.dir.path().join("members.rpol");
    std::fs::write(&rpol_path, policy_source(10)).unwrap();
    let prior = Arc::new(AcceptedConfigSnapshot::load(&fixture.config_path, None).unwrap());
    let prior_snapshot = Arc::downgrade(&prior);
    let prior_file = Arc::downgrade(&prior.config_ref().policy.rpol.policies["members-out"].file);
    // This is the main loop's still-current Config, not a test observer clone.
    let mut current = prior.config();
    let mut harness = GenerationHarness::new(&current);
    let bystander = key("10.0.0.9".parse().unwrap());
    let prior_policy = PolicyOwners::observe(
        harness.mgr.peers[&bystander]
            .export_policy
            .as_ref()
            .unwrap(),
    )
    .expect("fixture installs a compiled rpol policy");
    prior_policy.assert_alive(true);
    let observations = harness.counters[&bystander.address].clone();
    if compensate {
        harness
            .mgr
            .inject_reconfigure_failures
            .insert(key("2001:db8::3".parse().unwrap()), 0);
    }
    let (pm_tx, pm_rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    harness.mgr.rx = pm_rx;
    harness.mgr.internal_rx = Some(internal_rx);
    let manager = tokio::spawn(harness.mgr.run());
    let (accepted_tx, accepted_rx) = tokio::sync::watch::channel(prior.clone());
    let (events_tx, events_rx) = mpsc::channel(16);
    let (bridge_tx, bridge_rx) = mpsc::channel(16);
    let (mutation_tx, mutation_rx) = mpsc::channel(16);
    let persister = tokio::spawn(
        ConfigPersister::new_accepted(mutation_rx, fixture.config_path.clone(), prior, None).run(
            crate::RuntimeConfigCoordinator::new()
                .try_acquire()
                .unwrap(),
        ),
    );
    let bridge = tokio::spawn(run_config_bridge_accepted(
        events_rx,
        bridge_rx,
        mutation_tx,
        accepted_tx,
    ));
    let dialout = Arc::new(tokio::sync::Mutex::new(DialoutManager::new(
        GnmiService::new(
            65001,
            "10.0.0.1".to_string(),
            AuthTier::OperatorOnly,
            pm_tx.clone(),
        ),
        BgpMetrics::new(),
    )));

    // Change actual source bytes, including the material table, so accepted
    // source reuse cannot make the two generations share an allocation.
    drop(fixture.compound_candidate());
    let candidate_rpol = policy_source(20);
    std::fs::write(&rpol_path, &candidate_rpol).unwrap();
    let candidate_bytes = std::fs::read(&fixture.config_path).unwrap();
    let candidate = Arc::new(
        AcceptedConfigSnapshot::load_for_reload(
            &fixture.config_path,
            &accepted_rx.borrow(),
            &current.policy.dataset_bindings,
        )
        .unwrap(),
    );
    let candidate_snapshot = Arc::downgrade(&candidate);
    let candidate_file =
        Arc::downgrade(&candidate.config_ref().policy.rpol.policies["members-out"].file);
    assert!(!Weak::ptr_eq(&prior_file, &candidate_file));
    let plan = SighupReloadPlan {
        running_cluster_id: None,
        baseline_runtime: current.clone(),
        desired: candidate,
        honor_redrive: crate::reload::HonorRedrive::default(),
    };
    let live_uds = current.global.telemetry.grpc_uds.clone();
    let operation_pm = pm_tx.clone();
    let operation_internal = internal_tx.clone();
    let operation_bridge = bridge_tx.clone();
    let operation_accepted = accepted_rx.clone();
    let watchdog = RuntimeConfigSettlementWatchdog::new();
    let metrics = BgpMetrics::new();
    watchdog.register_metrics(metrics.registry());
    let outcome = watchdog
        .execute_owned(
            RuntimeConfigOperationKind::Sighup,
            RuntimeConfigCoordinator::new(),
            DaemonGate::new(),
            OwnedRuntimeConfigRequestContext::detached().response_attached(),
            move |operation| async move {
                // main retains the accepted baseline throughout its owned body.
                let _prior_accepted = operation_accepted.borrow().clone();
                let publication = dispatch_configured_owner_publication(
                    &operation_pm,
                    OWNER_PUBLICATION_TIMEOUT,
                    Some(operation.pre_effect_deadline()),
                    ConfiguredOwnerPublicationOperation::Begin,
                )
                .await
                .begin_result()
                .unwrap();
                match Box::pin(reload_config_with_tcp_ao(
                    plan,
                    None,
                    live_uds.as_ref(),
                    &operation_pm,
                    Some(&operation_internal),
                    None,
                    None,
                    None,
                    None,
                    Some(&operation),
                ))
                .await
                {
                    SighupReloadOutcome::CleanNoEffect(error) => {
                        dispatch_configured_owner_publication(
                            &operation_pm,
                            OWNER_PUBLICATION_TIMEOUT,
                            None,
                            ConfiguredOwnerPublicationOperation::Discard(publication),
                        )
                        .await
                        .settlement_result()
                        .unwrap();
                        OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error))
                    }
                    SighupReloadOutcome::RecoveryFenced { error, reason } => {
                        panic!("unexpected fence: {error}, {reason:?}")
                    }
                    SighupReloadOutcome::Acknowledged(authority) => {
                        finalize_sighup_authority(
                            &operation,
                            &operation_pm,
                            publication,
                            authority,
                            &operation_internal,
                            &operation_bridge,
                            &dialout,
                            None,
                        )
                        .await
                    }
                }
            },
        )
        .await;

    assert!(
        metrics
            .registry()
            .gather()
            .iter()
            .all(|family| { !family.name().starts_with("bgp_runtime_config_settlement_") }),
        "settlement registration is idle after the owned task returns"
    );

    // The watchdog's owned task has returned; runtime actors are still alive.
    // Match main's authority handoff before testing the superseded Config.
    if compensate {
        let error = outcome.err().expect("late replacement failed").to_string();
        assert!(error.contains("session replace"), "{error}");
        assert!(error.contains("prior generation restored"), "{error}");
    } else {
        let authority = outcome.unwrap_or_else(|error| panic!("{error}"));
        assert!(
            prior_snapshot.upgrade().is_none(),
            "old accepted authority released"
        );
        assert!(
            prior_file.upgrade().is_some(),
            "main still owns its old Config"
        );
        current = authority.runtime;
    }
    assert_eq!(
        prior_snapshot.upgrade().is_some(),
        compensate,
        "prior accepted snapshot"
    );
    assert_eq!(
        prior_file.upgrade().is_some(),
        compensate,
        "prior parsed file"
    );
    assert_eq!(
        candidate_snapshot.upgrade().is_some(),
        !compensate,
        "candidate accepted snapshot"
    );
    assert_eq!(
        candidate_file.upgrade().is_some(),
        !compensate,
        "candidate parsed file"
    );
    prior_policy.assert_alive(compensate);
    {
        let installed = observations.export_owners.lock().unwrap();
        assert_eq!(
            installed.len(),
            if compensate { 2 } else { 1 },
            "candidate install then optional restore"
        );
        assert!(!Weak::ptr_eq(&prior_policy.body, &installed[0].body));
        assert!(!Weak::ptr_eq(
            &prior_policy.prefix_sets[0],
            &installed[0].prefix_sets[0]
        ));
        installed[0].assert_alive(!compensate);
        if compensate {
            assert!(
                Weak::ptr_eq(&prior_policy.body, &installed[1].body),
                "restore retained prior compiled body"
            );
            installed[1].assert_alive(true);
        }
    }
    assert_eq!(current, accepted_rx.borrow().config());
    assert_eq!(
        std::fs::read(&fixture.config_path).unwrap(),
        candidate_bytes
    );
    assert_eq!(std::fs::read_to_string(&rpol_path).unwrap(), candidate_rpol);

    pm_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager.await.unwrap();
    drop(events_tx);
    drop(bridge_tx);
    bridge.await.unwrap();
    persister.await.unwrap();
    harness.rib.abort();
    let _ = harness.rib.await;
}

/// The same bound handle feeds import, export, and the retained rollback pin.
const DATASET_RPOL: &str = r"
dataset asn-set members
policy members-out {
    term allowed { if route.origin-as in members { accept } }
    term rest { reject }
}";

/// One route-server member with its own two datasets, the shape a rendered
/// IXP member set produces per client.
const MEMBER_RPOL: &str = r"
dataset asn-set client-99-origins
dataset prefix-set client-99-prefixes
policy client-99 {
    term origins { if route.origin-as in client-99-origins { accept } }
    term prefixes { if route.prefix in client-99-prefixes { accept } }
    term rest { reject }
}";

const MEMBER_TOML: &str = "
[policy.datasets.client-99-origins]
path = \"client-99-origins.list\"

[policy.datasets.client-99-prefixes]
path = \"client-99-prefixes.list\"

[[neighbors]]
address = \"10.0.0.99\"
remote_asn = 65099
import_policy_chain = [\"client-99\"]
";

/// The dataset fixture's `.rpol` and TOML, with the group `hold_time` and
/// optionally the extra member and its datasets.
fn write_dataset_member_fixture(fixture: &RsFixture, member: bool, hold_time: u32) {
    let mut rpol = DATASET_RPOL.to_string();
    let mut toml = fixture
        .base_toml()
        .replace(
            "[peer_groups.members]",
            "[policy.datasets.members]\npath = \"members.list\"\n\n[peer_groups.members]",
        )
        .replace(
            "max_prefixes = 1000",
            "max_prefixes = 1000\nimport_policy_chain = [\"members-out\"]",
        )
        .replace("hold_time = 90", &format!("hold_time = {hold_time}"));
    if member {
        rpol.push_str(MEMBER_RPOL);
        toml.push_str(MEMBER_TOML);
    }
    std::fs::write(fixture.dir.path().join("members.rpol"), rpol).unwrap();
    fixture.write_toml(&toml);
}

fn dataset_generation_fixture() -> RsFixture {
    let fixture = RsFixture::new();
    std::fs::write(fixture.dir.path().join("members.list"), "64500\n").unwrap();
    std::fs::write(fixture.dir.path().join("client-99-origins.list"), "65099\n").unwrap();
    std::fs::write(
        fixture.dir.path().join("client-99-prefixes.list"),
        "203.0.113.0/24\n",
    )
    .unwrap();
    write_dataset_member_fixture(&fixture, false, 90);
    fixture
}

/// Load the fixture's current file as a reload candidate against `prior`'s
/// live bindings, with its staged dataset generation and session plan.
fn prepare_binding_candidate(
    fixture: &RsFixture,
    prior: &Config,
) -> (
    Config,
    Vec<ReloadPeerAction>,
    crate::config::PreparedDatasetGeneration,
) {
    let mut candidate = Config::load_with_diagnostics_and_staged_datasets(
        fixture.config_path.to_str().unwrap(),
        &prior.policy.dataset_bindings,
    )
    .unwrap();
    let staged = candidate.prepare_staged_datasets(&prior.policy.dataset_bindings);
    let prepared = staged.prepare_generation(prior, &candidate).unwrap();
    assert!(
        prepared.changed_names().is_empty(),
        "binding changes stage no content update"
    );
    let actions = plan_reload_peer_actions(prior, &candidate).unwrap();
    (candidate, actions, prepared)
}

/// A member join with its own datasets and a group reshape, with a member
/// replacement failing after the candidate config, and with it the new
/// binding set, was adopted: the prior binding set, dataset contents, and
/// sessions return, and the candidate file stays for an identical retry.
#[tokio::test]
async fn late_failure_after_dataset_binding_add_restores_prior_binding_set() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let bystander_session = harness.session_id("10.0.0.9");
    write_dataset_member_fixture(&fixture, true, 60);
    let candidate_bytes = std::fs::read(&fixture.config_path).unwrap();
    let (candidate, actions, prepared) = prepare_binding_candidate(&fixture, &prior);
    assert_eq!(candidate.policy.dataset_bindings.len(), 3);
    assert!(Arc::ptr_eq(
        candidate.policy.dataset_bindings.get("members").unwrap(),
        &live
    ));
    assert_eq!(actions.len(), 3, "{actions:?}");
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);

    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("prior generation restored"), "{error}");
    assert_eq!(harness.mgr.current_config, prior);
    let bindings = &harness.mgr.current_config.policy.dataset_bindings;
    assert_eq!(
        bindings.len(),
        1,
        "added bindings dropped with the candidate"
    );
    assert!(Arc::ptr_eq(bindings.get("members").unwrap(), &live));
    assert_eq!(live.pin().generation, 1);
    assert!(
        !harness
            .mgr
            .peers
            .contains_key(&key("10.0.0.99".parse().unwrap()))
    );
    for address in ["10.0.0.2", "2001:db8::3"] {
        let managed = &harness.mgr.peers[&key(address.parse().unwrap())];
        assert_eq!(managed.hold_time, Some(90), "{address}");
    }
    assert_eq!(harness.session_id("10.0.0.9"), bystander_session);
    assert_eq!(
        std::fs::read(&fixture.config_path).unwrap(),
        candidate_bytes
    );

    harness.mgr.inject_reconfigure_failures.clear();
    let (candidate, actions, prepared) =
        prepare_binding_candidate(&fixture, &harness.mgr.current_config);
    let outcome = Box::pin(harness.mgr.apply_reload_generation(
        candidate.clone(),
        actions,
        prepared,
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, candidate);
    assert_eq!(harness.mgr.current_config.policy.dataset_bindings.len(), 3);
    let member = &harness.mgr.peers[&key("10.0.0.99".parse().unwrap())];
    assert!(
        member
            .import_policy
            .as_ref()
            .unwrap()
            .references_dataset("client-99-origins")
    );
    harness.shutdown().await;
}

/// The symmetric leave: the member and its datasets are removed and a
/// later replacement fails. The removed handles, still referenced by the
/// retained prior config and the member's captured chain, return with it.
#[tokio::test]
async fn late_failure_after_dataset_binding_remove_reinstates_prior_binding_set() {
    let fixture = dataset_generation_fixture();
    write_dataset_member_fixture(&fixture, true, 90);
    let prior = fixture.load();
    let origins = Arc::clone(
        prior
            .policy
            .dataset_bindings
            .get("client-99-origins")
            .unwrap(),
    );
    let prefixes = Arc::clone(
        prior
            .policy
            .dataset_bindings
            .get("client-99-prefixes")
            .unwrap(),
    );
    let mut harness = GenerationHarness::new(&prior);
    assert_eq!(harness.mgr.peers.len(), 4);
    write_dataset_member_fixture(&fixture, false, 60);
    let (candidate, actions, prepared) = prepare_binding_candidate(&fixture, &prior);
    assert_eq!(candidate.policy.dataset_bindings.len(), 1);
    assert_eq!(actions.len(), 3, "{actions:?}");
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);

    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    let bindings = &harness.mgr.current_config.policy.dataset_bindings;
    assert_eq!(bindings.len(), 3);
    assert!(Arc::ptr_eq(
        bindings.get("client-99-origins").unwrap(),
        &origins
    ));
    assert!(Arc::ptr_eq(
        bindings.get("client-99-prefixes").unwrap(),
        &prefixes
    ));
    assert_eq!(origins.pin().generation, 1);
    let member = harness
        .mgr
        .peers
        .get(&key("10.0.0.99".parse().unwrap()))
        .expect("removed member re-added from its retained prior");
    assert!(member.enabled);
    assert_eq!(member.remote_asn, 65099);
    assert!(
        member
            .import_policy
            .as_ref()
            .unwrap()
            .references_dataset("client-99-origins")
    );

    harness.mgr.inject_reconfigure_failures.clear();
    let (candidate, actions, prepared) =
        prepare_binding_candidate(&fixture, &harness.mgr.current_config);
    let outcome = Box::pin(harness.mgr.apply_reload_generation(
        candidate.clone(),
        actions,
        prepared,
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, candidate);
    assert_eq!(harness.mgr.current_config.policy.dataset_bindings.len(), 1);
    assert!(
        !harness
            .mgr
            .peers
            .contains_key(&key("10.0.0.99".parse().unwrap()))
    );
    harness.shutdown().await;
}

/// Inbound authentication carried by the member in the listener tests.
#[derive(Clone, Copy, Debug)]
enum MemberAuth {
    Md5,
    Gtsm,
}

const AUTH_MEMBER: &str = "127.0.0.99";
const AUTH_MEMBER_SECRET: &str = "member-99-secret";

/// The dataset member fixture with the member on a loopback address that a
/// test client can bind, carrying its own MD5 password or GTSM selector.
fn write_authenticated_member_fixture(
    fixture: &RsFixture,
    member: bool,
    hold_time: u32,
    auth: MemberAuth,
) {
    write_dataset_member_fixture(fixture, member, hold_time);
    let line = match auth {
        MemberAuth::Md5 => format!("md5_password = \"{AUTH_MEMBER_SECRET}\""),
        MemberAuth::Gtsm => "ttl_security = true".to_string(),
    };
    let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
    let record = "address = \"10.0.0.99\"\nremote_asn = 65099";
    assert_eq!(toml.contains(record), member);
    let toml = toml.replace(
        record,
        &format!("address = \"{AUTH_MEMBER}\"\nremote_asn = 65099\n{line}"),
    );
    std::fs::write(&fixture.config_path, toml).unwrap();
}

/// Whether the listener enforces the member's inbound authentication right
/// now. MD5: a connection signed with the member's password completes; the
/// kernel drops a signed SYN when the listener holds no key for its source.
/// GTSM: the accepted child drops the member's default-TTL segments.
async fn listener_enforces_member_auth(
    listener_addr: std::net::SocketAddr,
    accept_rx: &mut mpsc::Receiver<rustbgpd_transport::AcceptedConnection>,
    auth: MemberAuth,
) -> bool {
    use std::io::Write as _;

    let connect = tokio::task::spawn_blocking(move || -> std::io::Result<std::net::TcpStream> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        if matches!(auth, MemberAuth::Md5) {
            rustbgpd_transport::set_tcp_md5sig(&socket, listener_addr, AUTH_MEMBER_SECRET)?;
        }
        socket.bind(&std::net::SocketAddr::new(AUTH_MEMBER.parse().unwrap(), 0).into())?;
        socket.connect_timeout(&listener_addr.into(), Duration::from_millis(1500))?;
        Ok(socket.into())
    })
    .await
    .unwrap();
    let Ok(mut client) = connect else {
        assert!(
            matches!(auth, MemberAuth::Md5),
            "plain connect failed: {connect:?}"
        );
        return false;
    };
    let mut accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("listener accepted the member connection")
        .expect("accept channel open");
    match auth {
        MemberAuth::Md5 => true,
        MemberAuth::Gtsm => {
            // Write only after the accept, which installs IP_MINTTL first.
            client.write_all(b"ping").unwrap();
            let mut buf = [0u8; 4];
            tokio::time::timeout(
                Duration::from_millis(500),
                accepted.stream.read_exact(&mut buf),
            )
            .await
            .is_err()
        }
    }
}

/// Listener state observed around one generation: before the manager applies
/// any session effect, and after it settles but before the reload coordinator
/// sees the result.
struct ListenerObservation {
    outcome: crate::reload::SighupReloadOutcome,
    manager: String,
    before_sessions: bool,
    after_sessions: bool,
}

/// A live BGP listener bound with a prior config's inbound inventory, and the
/// member authentication the probes use.
struct MemberListener {
    handle: rustbgpd_transport::TcpAoListenerHandle,
    addr: std::net::SocketAddr,
    accept_rx: mpsc::Receiver<rustbgpd_transport::AcceptedConnection>,
    task: tokio::task::JoinHandle<()>,
    auth: MemberAuth,
}

impl MemberListener {
    async fn bind(prior: &Config, auth: MemberAuth) -> Self {
        let (md5_keys, ttl_security) =
            crate::config::listener_inbound_auth_inventory(prior).unwrap();
        let (accept_tx, accept_rx) = mpsc::channel(4);
        let bound = rustbgpd_transport::BgpListener::bind_with_options(
            "127.0.0.1:0".parse().unwrap(),
            accept_tx,
            rustbgpd_transport::ListenerSocketOptions {
                md5_keys,
                ttl_security,
                ..rustbgpd_transport::ListenerSocketOptions::default()
            },
        )
        .await
        .unwrap();
        Self {
            handle: bound.tcp_ao_rotation_handle(),
            addr: bound.local_addr().unwrap(),
            task: tokio::spawn(bound.run()),
            accept_rx,
            auth,
        }
    }

    async fn enforces(&mut self) -> bool {
        listener_enforces_member_auth(self.addr, &mut self.accept_rx, self.auth).await
    }
}

/// One real SIGHUP reload of the fixture's current file against `prior`,
/// with a live listener and the harness manager serving the generation.
/// With `stop_listener`, the listener task is aborted after the manager
/// settles, so the coordinator's post-generation listener step cannot reach
/// the listener.
async fn reload_with_listener(
    harness: &mut GenerationHarness,
    fixture: &RsFixture,
    prior: &Arc<crate::config::AcceptedConfigSnapshot>,
    listener: &mut MemberListener,
    stop_listener: bool,
) -> ListenerObservation {
    use crate::reload::{SighupReloadPlan, reload_config_with_tcp_ao};

    let current = harness.mgr.current_config.clone();
    let desired = Arc::new(
        crate::config::AcceptedConfigSnapshot::load_for_reload(
            &fixture.config_path,
            prior,
            &current.policy.dataset_bindings,
        )
        .unwrap(),
    );
    let live_uds = current.global.telemetry.grpc_uds.clone();
    let (pm_tx, _pm_rx) = mpsc::channel(16);
    let (internal_tx, mut internal_rx) = mpsc::channel(16);
    let reload = reload_config_with_tcp_ao(
        SighupReloadPlan {
            running_cluster_id: None,
            baseline_runtime: current,
            desired,
            honor_redrive: crate::reload::HonorRedrive::default(),
        },
        None,
        live_uds.as_ref(),
        &pm_tx,
        Some(&internal_tx),
        None,
        None,
        None,
        Some(&listener.handle),
        None,
    );
    let serve = async {
        let Ok(Some(InternalCommand::ApplyReloadGeneration {
            candidate,
            actions,
            datasets,
            reply,
            ..
        })) = tokio::time::timeout(Duration::from_secs(10), internal_rx.recv()).await
        else {
            panic!("the reload did not dispatch a generation");
        };
        let before_sessions =
            listener_enforces_member_auth(listener.addr, &mut listener.accept_rx, listener.auth)
                .await;
        let outcome = Box::pin(
            harness
                .mgr
                .apply_reload_generation(*candidate, actions, datasets),
        )
        .await;
        let after_sessions =
            listener_enforces_member_auth(listener.addr, &mut listener.accept_rx, listener.auth)
                .await;
        let manager = format!("{outcome:?}");
        if stop_listener {
            listener.task.abort();
            while !listener.task.is_finished() {
                tokio::task::yield_now().await;
            }
        }
        reply.send(outcome).unwrap();
        (manager, before_sessions, after_sessions)
    };
    let (outcome, (manager, before_sessions, after_sessions)) =
        tokio::join!(Box::pin(reload), serve);
    ListenerObservation {
        outcome,
        manager,
        before_sessions,
        after_sessions,
    }
}

/// An authenticated member join and leave through a real SIGHUP reload with
/// a live listener. The member's MD5 key or GTSM selector is installed before
/// its session is added and withdrawn only after its session is removed. When
/// a later replacement fails, the prior member set, dataset bindings, and
/// listener inventory all return: a joining member's entry is withdrawn, and
/// a leaving member's entry stays installed for its re-added session.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "join, leave, their compensated failures, and the withdrawal failure share one live listener per authentication kind"
)]
async fn authenticated_member_generation_stages_and_restores_listener_inventory() {
    for auth in [MemberAuth::Md5, MemberAuth::Gtsm] {
        let member = key(AUTH_MEMBER.parse().unwrap());
        let replaced = key("2001:db8::3".parse().unwrap());
        let fixture = dataset_generation_fixture();
        write_authenticated_member_fixture(&fixture, false, 90, auth);
        let prior = Arc::new(
            crate::config::AcceptedConfigSnapshot::load(&fixture.config_path, None).unwrap(),
        );
        let prior_config = prior.config();
        let mut listener = MemberListener::bind(&prior_config, auth).await;
        assert!(!listener.enforces().await);
        let mut harness = GenerationHarness::new(&prior_config);

        // Join, failing on the group reshape after the member was added.
        write_authenticated_member_fixture(&fixture, true, 60, auth);
        harness
            .mgr
            .inject_reconfigure_failures
            .insert(replaced.clone(), 0);
        let join = reload_with_listener(&mut harness, &fixture, &prior, &mut listener, false).await;
        assert!(
            join.before_sessions,
            "{auth:?}: joining member's entry staged before its session"
        );
        assert!(
            join.manager.starts_with("FullyCompensated"),
            "{auth:?}: {}",
            join.manager
        );
        assert!(
            join.after_sessions,
            "{auth:?}: entry kept until the manager settled"
        );
        let crate::reload::SighupReloadOutcome::CleanNoEffect(error) = join.outcome else {
            panic!(
                "{auth:?}: compensated join must reject cleanly: {:?}",
                join.outcome
            );
        };
        let error = error.to_string();
        assert!(
            error.contains("prior generation restored"),
            "{auth:?}: {error}"
        );
        assert!(
            !listener.enforces().await,
            "{auth:?}: joining member's entry withdrawn with the restored inventory"
        );
        assert_eq!(harness.mgr.current_config, prior_config);
        assert_eq!(harness.mgr.current_config.policy.dataset_bindings.len(), 1);
        assert!(!harness.mgr.peers.contains_key(&member));

        // The identical join applies once the failure clears.
        harness.mgr.inject_reconfigure_failures.clear();
        let join = reload_with_listener(&mut harness, &fixture, &prior, &mut listener, false).await;
        assert!(join.before_sessions && join.after_sessions, "{auth:?}");
        let crate::reload::SighupReloadOutcome::Acknowledged(adopted) = join.outcome else {
            panic!("{auth:?}: join must apply: {:?}", join.outcome);
        };
        assert!(matches!(
            adopted.completion,
            crate::reload::SighupCompletion::Complete
        ));
        assert!(listener.enforces().await, "{auth:?}");
        assert_eq!(harness.mgr.current_config, adopted.runtime);
        assert!(harness.mgr.peers.contains_key(&member));
        assert_eq!(harness.mgr.current_config.policy.dataset_bindings.len(), 3);
        let joined = Arc::new(
            crate::config::AcceptedConfigSnapshot::load(&fixture.config_path, None).unwrap(),
        );

        // Leave, failing on the group reshape after the member was removed.
        write_authenticated_member_fixture(&fixture, false, 90, auth);
        harness
            .mgr
            .inject_reconfigure_failures
            .insert(replaced.clone(), 0);
        let leave =
            reload_with_listener(&mut harness, &fixture, &joined, &mut listener, false).await;
        assert!(
            leave.before_sessions,
            "{auth:?}: leaving member's entry kept before removal"
        );
        assert!(
            leave.manager.starts_with("FullyCompensated"),
            "{auth:?}: {}",
            leave.manager
        );
        assert!(
            leave.after_sessions,
            "{auth:?}: entry present for the re-added session"
        );
        assert!(
            matches!(
                leave.outcome,
                crate::reload::SighupReloadOutcome::CleanNoEffect(_)
            ),
            "{auth:?}: {:?}",
            leave.outcome
        );
        assert!(
            listener.enforces().await,
            "{auth:?}: leaving member's entry stays installed after compensation"
        );
        assert!(
            harness.mgr.peers.contains_key(&member),
            "{auth:?}: member re-added"
        );
        assert_eq!(harness.mgr.current_config.policy.dataset_bindings.len(), 3);

        // The identical leave withdraws the entry only after the session is gone.
        harness.mgr.inject_reconfigure_failures.clear();
        let leave =
            reload_with_listener(&mut harness, &fixture, &joined, &mut listener, false).await;
        assert!(
            leave.manager.starts_with("Applied"),
            "{auth:?}: {}",
            leave.manager
        );
        assert!(
            leave.after_sessions,
            "{auth:?}: entry outlives the removed session"
        );
        assert!(
            matches!(
                &leave.outcome,
                crate::reload::SighupReloadOutcome::Acknowledged(authority)
                    if matches!(authority.completion, crate::reload::SighupCompletion::Complete)
            ),
            "{auth:?}: leave must apply: {:?}",
            leave.outcome
        );
        assert!(!harness.mgr.peers.contains_key(&member));
        assert!(
            !listener.enforces().await,
            "{auth:?}: entry withdrawn after the generation"
        );

        // A leave whose withdrawal cannot reach the listener keeps the adopted
        // generation as a known partial: the member is gone, and only its
        // unconfigured address keeps a listener entry.
        write_authenticated_member_fixture(&fixture, true, 90, auth);
        let rejoin =
            reload_with_listener(&mut harness, &fixture, &prior, &mut listener, false).await;
        assert!(
            rejoin.manager.starts_with("Applied"),
            "{auth:?}: {}",
            rejoin.manager
        );
        write_authenticated_member_fixture(&fixture, false, 90, auth);
        let leave =
            reload_with_listener(&mut harness, &fixture, &joined, &mut listener, true).await;
        assert!(
            leave.manager.starts_with("Applied"),
            "{auth:?}: {}",
            leave.manager
        );
        let crate::reload::SighupReloadOutcome::Acknowledged(authority) = leave.outcome else {
            panic!(
                "{auth:?}: the applied leave is adopted: {:?}",
                leave.outcome
            );
        };
        let crate::reload::SighupCompletion::KnownPartial { failures } = &authority.completion
        else {
            panic!("{auth:?}: {:?}", authority.completion);
        };
        assert!(
            format!("{failures:?}").contains("listener_auth.withdraw"),
            "{auth:?}: {failures:?}"
        );
        assert_eq!(harness.mgr.current_config, authority.runtime);
        assert!(!harness.mgr.peers.contains_key(&member));

        harness.shutdown().await;
    }
}

fn prepare_dataset_candidate(
    fixture: &RsFixture,
    prior: &Config,
) -> (Config, crate::config::PreparedDatasetGeneration) {
    std::fs::write(fixture.dir.path().join("members.list"), "64500\n64999\n").unwrap();
    let mut candidate = Config::load_with_diagnostics_and_staged_datasets(
        fixture.config_path.to_str().unwrap(),
        &prior.policy.dataset_bindings,
    )
    .unwrap();
    let staged = candidate.prepare_staged_datasets(&prior.policy.dataset_bindings);
    let prepared = staged.prepare_generation(prior, &candidate).unwrap();
    (candidate, prepared)
}

#[tokio::test]
async fn generation_preserves_distinct_dataset_names_with_equal_contents() {
    let fixture = RsFixture::new();
    let path = fixture.dir.path().join("members.rpol");
    let source = "dataset asn-set left\ndataset asn-set right\n\
        policy members-out { term allowed { if route.origin-as in left { accept } } term rest { reject } }";
    std::fs::write(&path, source).unwrap();
    std::fs::write(fixture.dir.path().join("same.list"), "64500\n").unwrap();
    fixture.write_toml(&format!(
        "{}\n[policy.datasets.left]\npath = \"same.list\"\n\
         [policy.datasets.right]\npath = \"same.list\"\n",
        fixture.base_toml()
    ));
    let prior = fixture.load();
    let left = prior.policy.dataset_bindings.get("left").unwrap();
    let right = prior.policy.dataset_bindings.get("right").unwrap();
    assert_eq!(left.pin().data, right.pin().data);
    assert!(!Arc::ptr_eq(left, right));
    let mut harness = GenerationHarness::new(&prior);
    let (rib_commands, relay) = record_generation_policy_commands(&mut harness);
    std::fs::write(&path, source.replace("in left", "in right")).unwrap();
    let mut candidate = Config::load_with_diagnostics_and_staged_datasets(
        fixture.config_path.to_str().unwrap(),
        &prior.policy.dataset_bindings,
    )
    .unwrap();
    let staged = candidate.prepare_staged_datasets(&prior.policy.dataset_bindings);
    let prepared = staged.prepare_generation(&prior, &candidate).unwrap();
    assert_eq!(prepared.changed_names().len(), 0);
    let old = prior
        .resolve_neighbor(&prior.neighbors[0])
        .unwrap()
        .export_policy
        .unwrap();
    let next = candidate
        .resolve_neighbor(&candidate.neighbors[0])
        .unwrap()
        .export_policy
        .unwrap();
    assert_eq!(old.compiled().datasets[0].name.as_ref(), "left");
    assert_eq!(next.compiled().datasets[0].name.as_ref(), "right");
    assert_ne!(old.compiled(), next.compiled());
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(receipt.policy_updated, 3);
    assert!(harness.counters.values().all(|counters| {
        counters.export_installs.load(Ordering::SeqCst) == 1
            && counters.import_installs.load(Ordering::SeqCst) == 0
            && counters.route_refreshes.load(Ordering::SeqCst) == 0
    }));
    assert_eq!(
        rib_commands
            .lock()
            .unwrap()
            .iter()
            .filter(|(kind, _)| *kind == "replace")
            .flat_map(|(_, peers)| peers)
            .count(),
        3
    );
    harness.shutdown().await;
    relay.await.unwrap();
}

fn assert_dataset_binding_restored(
    counters: &GenerationSessionCounters,
    live: &Arc<rustbgpd_policy::datasets::DatasetHandle>,
) {
    for installed in [&counters.installed_import, &counters.installed_export] {
        let chain = installed.lock().unwrap();
        assert!(Arc::ptr_eq(
            &chain.as_ref().unwrap().compiled().datasets[0].handle,
            live
        ));
    }
}

#[tokio::test]
async fn dataset_generation_with_unused_set_changes_still_refreshes_and_compensates() {
    for compensate in [false, true] {
        let fixture = dataset_generation_fixture();
        let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
        std::fs::write(
            &fixture.config_path,
            toml.replace(
                "max_prefixes = 1000",
                "max_prefixes = 1000\nfamilies = [\"ipv4_unicast\", \"ipv6_unicast\"]",
            ),
        )
        .unwrap();
        let path = fixture.dir.path().join("members.rpol");
        let source = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!("prefix-set unused {{ 20.0.0.0/24 }}\n{source}"),
        )
        .unwrap();
        let prior = fixture.load();
        let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
        let prior_data = live.pin().data.clone();
        let mut harness = GenerationHarness::new(&prior);
        let (exports, relay) = intercept_dataset_rib(&mut harness, 0);
        std::fs::write(
            &path,
            format!("prefix-set unused {{ 20.0.1.0/24 }}\n{source}"),
        )
        .unwrap();
        let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
        if compensate {
            candidate.neighbors[1].hold_time = Some(60);
            harness
                .mgr
                .inject_reconfigure_failures
                .insert(key("2001:db8::3".parse().unwrap()), 0);
        }
        let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
        let outcome = Box::pin(harness.mgr.apply_reload_generation(
            candidate.clone(),
            actions,
            prepared,
        ))
        .await;
        if compensate {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
                "{outcome:?}"
            );
            assert_eq!(harness.mgr.current_config, prior);
            assert_eq!(live.pin().generation, 3);
            assert_eq!(live.pin().data, prior_data);
        } else {
            let ReloadGenerationOutcome::Applied(receipt) = outcome else {
                panic!("{outcome:?}")
            };
            assert_eq!(receipt.policy_updated, 0);
            assert_eq!(harness.mgr.current_config, candidate);
            assert_eq!(live.pin().generation, 2);
            assert_eq!(live.pin().data.records(), 2);
        }
        assert!(Arc::ptr_eq(
            harness
                .mgr
                .current_config
                .policy
                .dataset_bindings
                .get("members")
                .unwrap(),
            &live
        ));
        let calls = exports.lock().unwrap().clone();
        assert_eq!(calls.len(), if compensate { 2 } else { 1 });
        assert!(calls.iter().all(|peers| peers.len() == 3));
        for (address, counters) in &harness.counters {
            let retiring = compensate && *address == "2001:db8::3".parse::<IpAddr>().unwrap();
            if retiring {
                // Both pinning the retiring reader and restoring the live
                // binding change policy identity, unlike an unused set edit.
                assert_dataset_binding_restored(counters, &live);
            } else {
                assert_eq!(counters.import_installs.load(Ordering::SeqCst), 0);
                assert_eq!(counters.export_installs.load(Ordering::SeqCst), 0);
            }
            let passes = if *address == "10.0.0.9".parse::<IpAddr>().unwrap() {
                0
            } else if retiring {
                4
            } else if compensate {
                2
            } else {
                1
            };
            let expected = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)].repeat(passes);
            assert_eq!(*counters.refresh_families.lock().unwrap(), expected);
        }
        harness.shutdown().await;
        relay.await.unwrap();
    }
}

#[tokio::test]
async fn dataset_generation_refreshes_without_reinstalling_equal_chains() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let old = live.pin();
    let mut harness = GenerationHarness::new(&prior);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(live.pin().generation, 2);
    assert_eq!(live.pin().data.records(), 2);
    assert_eq!(
        Arc::strong_count(&old),
        1,
        "generation released its old snapshot pin"
    );
    for counters in harness.counters.values() {
        assert_eq!(counters.import_installs.load(Ordering::SeqCst), 0);
        assert_eq!(counters.export_installs.load(Ordering::SeqCst), 0);
    }
    assert!(
        harness.counters[&"10.0.0.2".parse::<IpAddr>().unwrap()]
            .route_refreshes
            .load(Ordering::SeqCst)
            > 0
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn dataset_generation_known_refresh_rejection_restores_contents_and_prior_error() {
    for detach in [false, true] {
        let fixture = dataset_generation_fixture();
        let toml = std::fs::read_to_string(&fixture.config_path)
            .unwrap()
            .replace("remote_asn = 65002", "remote_asn = 65012");
        if detach {
            // The file already contains the fixture's UDS authorization.
            std::fs::write(&fixture.config_path, attach_backup_toml(&toml)).unwrap();
        } else {
            std::fs::write(&fixture.config_path, &toml).unwrap();
        }
        let prior = fixture.load();
        std::fs::write(&fixture.config_path, toml).unwrap();
        let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
        live.record_error("prior loader failure".to_string());
        let mut harness = GenerationHarness::new(&prior);
        let (log, relay) = relay_conditional_to_real_rib(&mut harness);
        harness.counters[&"10.0.0.2".parse::<IpAddr>().unwrap()]
            .refresh_failures
            .lock()
            .unwrap()
            .push_back(rustbgpd_transport::PeerCommandError::SendFailed(
                "injected writer rejection".to_string(),
            ));
        let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
        std::fs::write(
            fixture.dir.path().join("members.list"),
            "invalid file after preparation",
        )
        .unwrap();
        let outcome = Box::pin(harness.mgr.apply_reload_generation(
            candidate,
            Vec::new(),
            prepared,
        ))
        .await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{outcome:?}"
        );
        // In place the contents are published and restored. Beside a gate change
        // the live handle is never touched.
        assert_eq!(live.pin().generation, if detach { 1 } else { 3 });
        assert_eq!(live.pin().data.records(), 1);
        assert_eq!(
            live.status().last_error.as_deref(),
            Some("prior loader failure")
        );
        let installs: &[&str] = if detach {
            &["install [10.0.0.2]", "restore"]
        } else {
            &[]
        };
        assert_eq!(conditional_log(&log), installs);
        assert_eq!(
            harness.mgr.conditional_advertisements,
            prior.conditional_advertisement_set().unwrap()
        );
        // The forward pass stopped at the first import failure. Compensation
        // still refreshes the second peer from the complete captured union.
        assert!(
            harness.counters[&"2001:db8::3".parse::<IpAddr>().unwrap()]
                .route_refreshes
                .load(Ordering::SeqCst)
                > 0
        );
        for managed in harness.mgr.peers.values() {
            assert!(!managed.pending_refresh);
            assert!(!managed.pending_export_apply);
        }
        harness.shutdown().await;
        relay.abort();
    }
}

#[tokio::test]
async fn dataset_generation_lost_import_ack_fences_with_required_debt() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let reader = live.pin();
    let old_snapshot = Arc::downgrade(&reader);
    let mut harness = GenerationHarness::new(&prior);
    let peer = key("10.0.0.2".parse().unwrap());
    // The request and its retry.
    harness.counters[&peer.address]
        .refresh_failures
        .lock()
        .unwrap()
        .extend(std::iter::repeat_n(
            rustbgpd_transport::PeerCommandError::ReplyDropped,
            2,
        ));
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
        "{outcome:?}"
    );
    assert_eq!(live.pin().generation, 2);
    assert!(harness.mgr.peers[&peer].pending_refresh);
    assert_eq!(reader.generation, 1);
    assert_eq!(
        reader.data.records(),
        1,
        "an evaluator keeps its own old view"
    );
    assert_eq!(
        Arc::strong_count(&reader),
        1,
        "terminal recovery outcome releases the operation pin"
    );
    drop(reader);
    assert!(
        old_snapshot.upgrade().is_none(),
        "no later compensation consumer retains the old snapshot"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn dataset_generation_clean_down_peer_does_not_block_content_refresh() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let addr = "10.0.0.2".parse::<IpAddr>().unwrap();
    harness.counters[&addr]
        .states
        .lock()
        .unwrap()
        .push_back(SessionState::Idle);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(
        harness.counters[&addr]
            .route_refreshes
            .load(Ordering::SeqCst),
        0
    );
    assert!(!harness.mgr.peers[&key(addr)].pending_refresh);
    harness.shutdown().await;
}

#[tokio::test]
async fn dataset_generation_down_to_established_race_requires_restoring_refresh() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let addr = "10.0.0.2".parse::<IpAddr>().unwrap();
    harness.counters[&addr].states.lock().unwrap().extend([
        SessionState::Idle,
        SessionState::Idle,
        SessionState::Established,
    ]);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(live.pin().generation, 3);
    assert!(
        harness.counters[&addr]
            .route_refreshes
            .load(Ordering::SeqCst)
            > 0
    );
    harness.shutdown().await;
}

type DatasetExportBatches = Arc<Mutex<Vec<Vec<IpAddr>>>>;

/// Intercept only dataset commands; all policy-generation commands still use
/// the existing generation RIB stub and its ownership receipts.
fn intercept_dataset_rib(
    harness: &mut GenerationHarness,
    retained: usize,
) -> (DatasetExportBatches, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let exports = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&exports);
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match command {
                RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                    let _ = reply.send(retained);
                }
                RibUpdate::ReevaluatePeerExportPolicies { peers, reply, .. } => {
                    recorded
                        .lock()
                        .unwrap()
                        .push(peers.iter().map(|peer| peer.addr()).collect());
                    // The RIB skips a target it has not registered, so a
                    // down dependent's re-evaluation settles like any other.
                    let _ = reply.send(Ok(()));
                }
                other => {
                    if downstream.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (exports, task)
}

/// The generation hands the RIB every published swap with the snapshot it
/// replaced, so the export side can bound re-evaluation to affected routes.
#[tokio::test]
async fn dataset_generation_sends_published_swaps_to_export_reevaluation() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let before = live.pin();
    let mut harness = GenerationHarness::new(&prior);
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&sent);
    let relay = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match command {
                RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                    let _ = reply.send(0);
                }
                RibUpdate::ReevaluatePeerExportPolicies { swaps, reply, .. } => {
                    recorded.lock().unwrap().push(swaps);
                    let _ = reply.send(Ok(()));
                }
                other => {
                    if downstream.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    // Drop the time that startup stamped.
    harness.mgr.metrics.reap_policy_dataset_series("members");
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let sent = sent.lock().unwrap().clone();
    let [Some(swaps)] = sent.as_slice() else {
        panic!("one bounded export batch expected: {sent:?}");
    };
    let [swap] = swaps.as_slice() else {
        panic!("one swapped dataset expected: {swaps:?}");
    };
    assert!(Arc::ptr_eq(&swap.handle, &live));
    assert!(Arc::ptr_eq(&swap.prior, &before));
    assert_eq!(live.pin().generation, before.generation + 1);
    assert!(
        super::policy::policy_metric_value(
            &harness.mgr.metrics,
            "bgp_policy_dataset_loaded_timestamp_seconds",
            Some("members"),
        )
        .is_some(),
        "an applied swap stamps the dataset's loaded time"
    );
    harness.shutdown().await;
    relay.await.unwrap();
}

#[tokio::test]
async fn dataset_generation_clean_down_missing_export_is_vacuous_only_for_that_peer() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let down = "10.0.0.2".parse::<IpAddr>().unwrap();
    harness.counters[&down]
        .states
        .lock()
        .unwrap()
        .push_back(SessionState::Idle);
    let (exports, relay) = intercept_dataset_rib(&mut harness, 0);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let calls = exports.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], vec![down]);
    assert_eq!(calls[1].len(), 2, "Established dependents remain one batch");
    assert!(!calls[1].contains(&down));
    harness.shutdown().await;
    relay.await.unwrap();
}

/// A dataset export re-evaluation may legitimately outlive the two-minute
/// retained-stale proof budget: only the settlement budget bounds it. A clean
/// down dependent's later qualification must still get its proof query
/// instead of failing the completed operation on a budget the export spent.
async fn assert_slow_export_keeps_down_dependent_proof(slow_singleton: bool) {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let down = "10.0.0.2".parse::<IpAddr>().unwrap();
    harness.counters[&down]
        .states
        .lock()
        .unwrap()
        .push_back(SessionState::Idle);
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let proofs = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&proofs);
    let relay = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match command {
                RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(0);
                }
                RibUpdate::ReevaluatePeerExportPolicies { peers, reply, .. } => {
                    if (peers == vec![PeerId::from_addr(down)]) == slow_singleton {
                        tokio::time::sleep(RIB_BATCH_REPLY_TIMEOUT + Duration::from_secs(60)).await;
                    }
                    let _ = reply.send(Ok(()));
                }
                other => {
                    if downstream.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(live.pin().generation, 2);
    // Preflight, initial, post-singleton and final qualification each prove
    // the RIB retains nothing for the down dependent.
    assert_eq!(proofs.load(Ordering::SeqCst), 4);
    assert!(
        harness
            .mgr
            .peers
            .values()
            .all(|managed| !managed.pending_export_apply && !managed.pending_refresh)
    );
    harness.shutdown().await;
    relay.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn dataset_generation_slow_batch_export_keeps_down_dependent_proof_budget() {
    Box::pin(assert_slow_export_keeps_down_dependent_proof(false)).await;
}

#[tokio::test(start_paused = true)]
async fn dataset_generation_slow_down_peer_export_keeps_its_proof_budget() {
    Box::pin(assert_slow_export_keeps_down_dependent_proof(true)).await;
}

#[tokio::test]
async fn dataset_generation_down_peer_with_gr_retention_rejects_before_publication() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let down = "10.0.0.2".parse::<IpAddr>().unwrap();
    harness.counters[&down]
        .states
        .lock()
        .unwrap()
        .push_back(SessionState::Idle);
    let (exports, relay) = intercept_dataset_rib(&mut harness, 3);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    let ReloadGenerationOutcome::RejectedNoEffect(error) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(error.contains("retains 3 stale routes"), "{error}");
    assert_eq!(live.pin().generation, 1);
    assert!(exports.lock().unwrap().is_empty());
    harness.shutdown().await;
    relay.await.unwrap();
}

#[tokio::test]
async fn dataset_generation_lost_export_ack_fences_before_import_refresh() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (tx, rib) = spawn_generation_rib(true);
    harness.mgr.rib_tx = tx;
    harness.rib.abort();
    harness.rib = rib;
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
        "{outcome:?}"
    );
    for counters in harness.counters.values() {
        assert_eq!(counters.route_refreshes.load(Ordering::SeqCst), 0);
    }
    assert!(
        harness
            .mgr
            .peers
            .values()
            .all(|managed| managed.pending_export_apply)
    );
    harness.shutdown().await;
}

/// Hold the first dataset export re-evaluation's reply for the test and
/// forward every other RIB command to the generation stub.
fn hold_first_dataset_export(
    harness: &mut GenerationHarness,
) -> (
    mpsc::Receiver<oneshot::Sender<Result<(), rustbgpd_rib::RibCommandError>>>,
    tokio::task::JoinHandle<()>,
) {
    let (proxy_tx, mut proxy_rx) = mpsc::channel::<RibUpdate>(16);
    let forwarding = std::mem::replace(&mut harness.mgr.rib_tx, proxy_tx);
    let (held_tx, held_rx) = mpsc::channel(1);
    let proxy = tokio::spawn(async move {
        let mut held = false;
        while let Some(update) = proxy_rx.recv().await {
            match update {
                RibUpdate::ReevaluatePeerExportPolicies { reply, .. } if !held => {
                    held = true;
                    let _ = held_tx.send(reply).await;
                }
                other => {
                    if forwarding.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (held_rx, proxy)
}

/// Full-table dataset re-evaluation is one uncancellable RIB command that
/// outlives `RIB_REPLY_TIMEOUT`. The generation keeps ownership, serves
/// readiness and operator reads, and commits once the RIB acknowledges the
/// completed work.
#[tokio::test(start_paused = true)]
async fn dataset_generation_awaits_export_completion_past_rib_reply_timeout() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    harness.mgr = harness
        .mgr
        .with_readiness_queries(readiness_rx)
        .with_operator_queries(operator_rx);
    let (mut held_rx, proxy) = hold_first_dataset_export(&mut harness);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let driver = async {
        let reply = held_rx
            .recv()
            .await
            .expect("export re-evaluation dispatched");
        assert_eq!(live.pin().generation, 2, "contents published before export");
        tokio::time::advance(RIB_REPLY_TIMEOUT + Duration::from_secs(1)).await;
        let (probe, answered) = oneshot::channel();
        readiness_tx
            .send(PeerManagerReadinessQuery::Ping { reply: probe })
            .await
            .unwrap();
        answered
            .await
            .expect("readiness is served while the RIB works");
        let (list, response) = oneshot::channel();
        operator_tx
            .send(PeerManagerOperatorQuery::ListPeers { reply: list }.into())
            .await
            .unwrap();
        assert_eq!(response.await.unwrap().len(), 3, "operator read is served");
        // Well past the old five-second reply deadline, inside the
        // settlement budget: still owned, never reported ambiguous.
        tokio::time::advance(Duration::from_mins(20)).await;
        reply.send(Ok(())).unwrap();
    };
    // An early outcome leaves the driver's served-read handshake unanswered;
    // the outer bound turns that into a failure instead of a hang.
    let (outcome, ()) = tokio::time::timeout(Duration::from_hours(1), async {
        tokio::join!(
            Box::pin(
                harness
                    .mgr
                    .apply_reload_generation(candidate, Vec::new(), prepared)
            ),
            driver
        )
    })
    .await
    .expect("the generation stays owned and serves reads until the RIB acknowledges");
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(live.pin().generation, 2);
    assert!(
        harness
            .mgr
            .peers
            .values()
            .all(|managed| !managed.pending_export_apply && !managed.pending_refresh),
        "completed export and import refreshes clear their debt"
    );
    harness.shutdown().await;
    proxy.await.unwrap();
}

/// A link change is served while a dataset reload waits for the RIB's
/// export re-evaluation, outside any policy walk: fast external failover
/// does not wait for the RIB to answer.
///
/// LOAD-BEARING: with link changes served only inside a policy walk, the
/// check is dispatched only after the reload has returned.
#[tokio::test(start_paused = true)]
async fn dataset_generation_serves_link_changes_while_the_rib_reevaluates() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (links, link_rx) =
        tokio::sync::watch::channel(Arc::new(rustbgpd_transport::LinkSnapshot::default()));
    harness.mgr = harness.mgr.with_link_failover(link_rx);
    for managed in harness.mgr.peers.values_mut() {
        managed.transport_config.fast_external_failover = true;
    }
    let checks: Vec<_> = harness.counters.values().cloned().collect();
    let (mut held_rx, proxy) = hold_first_dataset_export(&mut harness);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let driver = async {
        let reply = held_rx
            .recv()
            .await
            .expect("export re-evaluation dispatched");
        links
            .send(Arc::new(rustbgpd_transport::LinkSnapshot::default()))
            .unwrap();
        let mut served = false;
        for _ in 0..200 {
            served = checks
                .iter()
                .all(|counters| counters.link_checks.load(Ordering::SeqCst) == 1);
            if served {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        reply.send(Ok(())).unwrap();
        served
    };
    let (outcome, served) = tokio::join!(
        Box::pin(
            harness
                .mgr
                .apply_reload_generation(candidate, Vec::new(), prepared)
        ),
        driver
    );
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(
        served,
        "every session was asked to check its link before the RIB answered"
    );
    harness.shutdown().await;
    proxy.await.unwrap();
}

/// A RIB that never acknowledges does not resolve the generation by itself:
/// it stays owned with the export debt armed, so the settlement watchdog's
/// budget is the only terminal path (its `budget_expired` fence and exit 70
/// are pinned in `runtime_config_settlement`).
#[tokio::test(start_paused = true)]
async fn dataset_generation_unanswered_export_stays_owned_with_debt_armed() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (mut held_rx, proxy) = hold_first_dataset_export(&mut harness);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let generation = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    );
    // Just inside the default 30-minute settlement budget.
    let still_owned = tokio::time::timeout(Duration::from_mins(29), generation).await;
    assert!(
        still_owned.is_err(),
        "an unanswered export is not timed out into an outcome"
    );
    let reply = held_rx
        .recv()
        .await
        .expect("export re-evaluation dispatched");
    assert!(
        harness
            .mgr
            .peers
            .values()
            .all(|managed| managed.pending_export_apply),
        "the owed export stays armed"
    );
    drop(reply);
    harness.shutdown().await;
    proxy.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one generation fixture proves the replacement handle and its queued reads while compensation is held"
)]
async fn dataset_generation_late_reshape_compensates_fresh_clean_down_session() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let prior_session = harness.session_id("10.0.0.2");
    harness.mgr.dataset_generations_at_peer_construction = Some(Vec::new());
    let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    candidate.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let old_commands = harness.mgr.peers[&key("10.0.0.2".parse().unwrap())]
        .handle()
        .commands_sender();
    let old_counters = harness.counters[&"10.0.0.2".parse::<IpAddr>().unwrap()].clone();
    let (operator_tx, operator_rx) = mpsc::channel(4);
    harness.mgr = harness.mgr.with_operator_queries(operator_rx);
    let import_roster = harness.mgr.import_roster();
    let roster_version = import_roster.load().version();
    let (command_tx, command_rx) = mpsc::channel(4);
    harness.mgr.rx = command_rx;
    let (proxy_tx, mut proxy_rx) = mpsc::channel(16);
    let rib_tx = std::mem::replace(&mut harness.mgr.rib_tx, proxy_tx);
    let forwarding = rib_tx.clone();
    let restored = live.clone();
    let (held_tx, mut held_rx) = mpsc::channel(1);
    let proxy = tokio::spawn(async move {
        let mut held = false;
        while let Some(update) = proxy_rx.recv().await {
            if !held
                && restored.pin().generation == 3
                && matches!(update, RibUpdate::ReevaluatePeerExportPolicies { .. })
            {
                held = true;
                held_tx.send(update).await.unwrap();
            } else {
                forwarding.send(update).await.unwrap();
            }
        }
    });
    let driver = async {
        let held = held_rx
            .recv()
            .await
            .expect("hold the restored dataset's actual export acknowledgement");
        assert!(
            old_commands.is_closed(),
            "the replaced session cannot serve the admitted read"
        );
        let old_queries = old_counters.state_queries.load(Ordering::SeqCst);
        let (reply, mut mutation) = oneshot::channel();
        command_tx
            .send(PeerManagerCommand::EnablePeer {
                peer: key("10.0.0.2".parse().unwrap()),
                reply,
            })
            .await
            .unwrap();
        let (reply, response) = oneshot::channel();
        operator_tx
            .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
            .await
            .unwrap();
        let infos = tokio::time::timeout(Duration::from_secs(1), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(infos.len(), 3);
        let rebuilt = infos
            .iter()
            .find(|info| info.address == "10.0.0.2".parse::<IpAddr>().unwrap())
            .unwrap();
        assert!(
            !rebuilt.stale,
            "read resolves the replacement's current handle"
        );
        assert_ne!(rebuilt.state, SessionState::Established);
        assert_eq!(rebuilt.hold_time, Some(90));
        assert_eq!(
            old_counters.state_queries.load(Ordering::SeqCst),
            old_queries
        );
        // The generation is one roster operation (ADR-0136): mid-operation
        // the roster is still the one published before it, naming the
        // replaced session, so an import read reports that session gone
        // rather than a partial result.
        assert_eq!(import_roster.load().version(), roster_version);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), roster_import_rows(&import_roster))
                .await
                .unwrap()
                .unwrap_err(),
            rustbgpd_transport::handle::ImportPolicyStatsError::SessionGone
        );
        assert!(matches!(
            mutation.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        rib_tx.send(held).await.unwrap();
    };
    let (outcome, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            Box::pin(
                harness
                    .mgr
                    .apply_reload_generation(candidate, actions, prepared)
            ),
            driver
        )
    })
    .await
    .unwrap();
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    // The completed operation published once, naming the recreated session.
    assert_eq!(import_roster.load().version(), roster_version + 1);
    harness.mgr.assert_import_roster_projection();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), roster_import_rows(&import_roster))
            .await
            .unwrap()
            .is_ok()
    );
    assert_eq!(live.pin().generation, 3);
    assert_eq!(
        harness
            .mgr
            .dataset_generations_at_peer_construction
            .as_ref()
            .unwrap(),
        &vec![
            (key("10.0.0.2".parse().unwrap()), "members".to_string(), 2),
            (key("10.0.0.2".parse().unwrap()), "members".to_string(), 1),
        ],
        "the recreated session reads the prior contents before they are republished"
    );
    assert_eq!(live.pin().data.records(), 1);
    assert_ne!(
        harness.session_id("10.0.0.2"),
        prior_session,
        "compensation recreated the first member"
    );
    assert_eq!(harness.mgr.current_config, prior);
    assert!(!harness.mgr.peers[&key("10.0.0.2".parse().unwrap())].pending_refresh);
    harness.shutdown().await;
    drop(rib_tx);
    proxy.await.unwrap();
}

#[tokio::test]
async fn dataset_generation_unknown_state_rejects_before_publish_and_fences_after() {
    for drop_after in [1, 2] {
        let fixture = dataset_generation_fixture();
        let prior = fixture.load();
        let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
        let mut harness = GenerationHarness::new(&prior);
        let addr = "10.0.0.2".parse::<IpAddr>().unwrap();
        harness.counters[&addr]
            .drop_state_after
            .store(drop_after, Ordering::SeqCst);
        let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
        let outcome = Box::pin(harness.mgr.apply_reload_generation(
            candidate,
            Vec::new(),
            prepared,
        ))
        .await;
        if drop_after == 1 {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(_)),
                "{outcome:?}"
            );
            assert_eq!(live.pin().generation, 1);
        } else {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
                "{outcome:?}"
            );
            assert_eq!(live.pin().generation, 2);
            assert!(harness.mgr.peers[&key(addr)].pending_refresh);
            assert!(harness.mgr.peers[&key(addr)].pending_export_apply);
        }
        assert_eq!(
            harness.counters[&addr]
                .route_refreshes
                .load(Ordering::SeqCst),
            0
        );
        harness.shutdown().await;
    }
}

/// The contents change on their own, but a kept session's chain changes from
/// reading the dataset to not reading it. The old chain keeps the old
/// contents until it is replaced, so nothing is published or re-evaluated in
/// either direction, and the captured chains return to the live handle.
#[tokio::test]
async fn dataset_generation_rolls_back_new_handles_without_republishing() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let (exports, relay) = intercept_dataset_rib(&mut harness, 0);
    // The declaration and binding stay, but no candidate chain references it.
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        "dataset asn-set members\npolicy members-out { term all { accept } }",
    )
    .unwrap();
    let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    candidate.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!((live.pin().generation, live.pin().data.records()), (1, 1));
    assert!(exports.lock().unwrap().is_empty());
    for managed in harness.mgr.peers.values() {
        let chain = managed.export_policy.as_ref().unwrap();
        let slot = chain.compiled().referenced_datasets().next().unwrap();
        assert!(Arc::ptr_eq(&slot.handle, &live));
        assert!(!managed.pending_refresh && !managed.pending_export_apply);
    }
    assert!(Arc::ptr_eq(
        harness
            .mgr
            .current_config
            .policy
            .dataset_bindings
            .get("members")
            .unwrap(),
        &live
    ));
    harness.shutdown().await;
    relay.await.unwrap();
}

/// Chains that start reading the dataset in the reload that changes it are
/// installed with the new contents; the prior handle is never written.
#[tokio::test]
async fn dataset_generation_installs_new_readers_with_the_new_contents() {
    let fixture = dataset_generation_fixture();
    let rpol_path = fixture.dir.path().join("members.rpol");
    let referencing_policy = std::fs::read_to_string(&rpol_path).unwrap();
    std::fs::write(
        &rpol_path,
        "dataset asn-set members\npolicy members-out { term all { accept } }",
    )
    .unwrap();
    let prior = fixture.load();
    let old = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let (exports, relay) = intercept_dataset_rib(&mut harness, 0);
    std::fs::write(&rpol_path, referencing_policy).unwrap();
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, Vec::new(), prepared),
    )
    .await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.policy_updated, 3);
    let bound = receipt.datasets.expect("the reload bound a new handle");
    let next = bound.get("members").unwrap();
    assert_eq!((next.pin().generation, next.pin().data.records()), (2, 2));
    assert_eq!((old.pin().generation, old.pin().data.records()), (1, 1));
    assert!(
        exports.lock().unwrap().is_empty(),
        "installing the chains is the only export work"
    );
    for managed in harness.mgr.peers.values() {
        let export = managed.export_policy.as_ref().unwrap();
        let slot = export.compiled().referenced_datasets().next().unwrap();
        assert!(Arc::ptr_eq(&slot.handle, next));
        assert!(!managed.pending_refresh && !managed.pending_export_apply);
    }
    harness.shutdown().await;
    relay.await.unwrap();
}

/// A member added before a later failure runs the live handle, and a replaced
/// one is rebuilt on a copy of the prior contents. Both are settled before
/// the contents return, so neither runs its policy on the other contents.
#[tokio::test]
async fn dataset_generation_restores_contents_after_its_sessions() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    harness.mgr.dataset_generations_at_peer_construction = Some(Vec::new());
    let (exports, relay) = intercept_dataset_rib(&mut harness, 0);
    let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let replaced = "10.0.0.2".parse::<IpAddr>().unwrap();
    candidate
        .neighbors
        .iter_mut()
        .find(|neighbor| neighbor.address == "10.0.0.2")
        .unwrap()
        .hold_time = Some(60);
    let mut added = candidate.neighbors[0].clone();
    added.address = "10.0.0.50".into();
    added.hold_time = None;
    candidate.neighbors.push(added);
    harness.mgr.fail_next_peer_start = true;
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!((live.pin().generation, live.pin().data.records()), (3, 1));
    let seen = harness.mgr.dataset_generations_at_peer_construction.take();
    let seen = seen.unwrap();
    let rebuilt = (key(replaced), "members".to_string(), 1);
    assert_eq!(
        seen.last(),
        Some(&rebuilt),
        "the rebuilt session starts on the prior contents: {seen:?}"
    );
    assert!(
        seen[..seen.len() - 1]
            .iter()
            .all(|(_, _, generation)| *generation == 2)
    );
    let managed = &harness.mgr.peers[&key(replaced)];
    for chain in [&managed.import_policy, &managed.export_policy] {
        let compiled = chain.as_ref().unwrap().compiled();
        let slot = compiled.referenced_datasets().next().unwrap();
        assert!(
            Arc::ptr_eq(&slot.handle, &live),
            "the copy is retired again"
        );
    }
    // The rebuilt session is down, so its export is settled on its own.
    let mut refreshed = exports.lock().unwrap().clone();
    let forward = refreshed.remove(0);
    let mut restored = refreshed.concat();
    restored.sort_unstable();
    assert_eq!(forward.len(), 3);
    assert!(forward.iter().all(|peer| restored.contains(peer)));
    assert_eq!(harness.mgr.current_config, prior);
    harness.shutdown().await;
    relay.await.unwrap();
}

/// A replacement whose add fails is rebuilt on its captured chains, which the
/// generation pinned to the prior contents. The inner recovery publishes
/// nothing: the contents return when the whole generation unwinds.
#[tokio::test]
async fn dataset_generation_single_replacement_failure_rebuilds_on_prior_contents() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let addr: IpAddr = "fe80::1".parse().unwrap();
    let interface = "rustbgpd-test-missing0";
    let peer = scoped_key(addr, interface);
    let mut original = make_config(addr, 65002);
    original.interface = Some(interface.to_string());
    original.scope_id = Some(42);
    original.import_policy = harness.mgr.peers[&key("10.0.0.2".parse().unwrap())]
        .import_policy
        .clone();
    // The pin the generation installs on a session it will replace.
    let body = original.import_policy.as_mut().unwrap().policies[0]
        .rpol
        .as_mut()
        .unwrap();
    Arc::make_mut(body).datasets[0].handle = Arc::new(live.retirement_copy());
    harness.mgr.add_peer(original).await.unwrap();
    harness.mgr.disable_peer(peer.clone(), None).await.unwrap();
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let _published = prepared.publish();
    harness.mgr.replace_current_config(candidate);
    harness.mgr.dataset_generations_at_peer_construction = Some(Vec::new());
    let mut replacement = make_config(addr, 65002);
    replacement.interface = Some(interface.to_string());
    // Omitting the saved scope ID makes add fail after the old peer was
    // deleted: this synthetic interface cannot resolve through the OS.
    let outcome = harness
        .mgr
        .apply_peer_reshape_snapshot_classified(vec![replacement], Some(&prior), false, false)
        .await;
    assert!(
        matches!(
            outcome,
            crate::peer_manager::lifecycle::PeerReshapeSnapshotOutcome::FullyCompensated(_)
        ),
        "replacement add failure must restore the prior peer"
    );
    assert_eq!(live.pin().generation, 2);
    assert_eq!(
        harness
            .mgr
            .dataset_generations_at_peer_construction
            .as_ref()
            .unwrap(),
        &vec![(peer, "members".to_string(), 1)],
        "the restoring session never reads the failed generation's contents"
    );
    harness.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture re-keys a scoped peer through the peer table and then drives the hot update"
)]
async fn generation_hot_update_retains_missing_interface_scope_and_session() {
    let config: Config = toml::from_str(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.edge]
hold_time = 90
[[neighbors]]
address = "fe80::5"
interface = "lo"
remote_asn = 65005
peer_group = "edge"
"#,
    )
    .unwrap();
    let addr: IpAddr = "fe80::5".parse().unwrap();
    let mut harness = GenerationHarness::new(&config);
    let (handle, session_id, mut managed) =
        harness.mgr.peers.remove(&key(addr)).unwrap().into_parts();
    let peer = scoped_key(addr, "rbgp-missing");
    // Preserve a synthetic accepted index after the interface disappears.
    assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
    managed.transport_config.peer_interface = peer.interface.clone();
    managed.transport_config.peer_scope_id = Some(42);
    managed.transport_config.remote_addr = "[fe80::5%42]:179".parse().unwrap();
    harness.mgr.register_session(session_id, &peer);
    harness
        .mgr
        .peers
        .insert(peer.clone(), ManagedPeer::new(handle, session_id, managed));
    harness.mgr.current_config.neighbors[0].interface = peer.interface.clone();
    let mut candidate = harness.mgr.current_config.clone();
    candidate.neighbors[0].description = Some("updated description".into());
    let actions = plan_reload_peer_actions(&harness.mgr.current_config, &candidate).unwrap();
    assert_eq!(
        actions,
        vec![ReloadPeerAction {
            key: peer.clone(),
            kind: ReloadPeerActionKind::HotUpdate
        }]
    );
    let resolved = candidate
        .resolve_neighbor_for_hot_update(
            &candidate.neighbors[0],
            &harness.mgr.peers[&peer].transport_config,
        )
        .unwrap();
    assert_eq!(resolved.transport_config.peer_scope_id, Some(42));
    assert_eq!(
        resolved.transport_config.remote_addr,
        format!("[fe80::5%42]:{DIAL_PORT}").parse().unwrap()
    );
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let retained = &harness.mgr.peers[&peer];
    assert_eq!(
        retained.session_id(),
        session_id,
        "hot update cannot replace the session"
    );
    assert_eq!(retained.transport_config.peer_scope_id, Some(42));
    assert_eq!(retained.description, "updated description");
    let mut hot = PeerManager::peer_manager_config_from_resolved(
        candidate
            .resolve_neighbor_hot_fields(&candidate.neighbors[0])
            .unwrap(),
        false,
    );
    assert_eq!(
        hot.scope_id, None,
        "hot command cannot carry a comparison index"
    );
    hot.description = "sequential description".into();
    assert!(matches!(
        harness.mgr.hot_update_peer_owned(hot).await,
        rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome::Success { .. },
    ));
    assert_eq!(harness.mgr.peers[&peer].session_id(), session_id);
    assert_eq!(
        harness.mgr.peers[&peer].transport_config.peer_scope_id,
        Some(42)
    );
    assert_eq!(
        harness.mgr.peers[&peer].description,
        "sequential description"
    );
    harness
        .mgr
        .apply_peer_group_change(
            super::peer_groups::edge_group_max_prefixes_event(90, 5000),
            vec![peer.clone()],
        )
        .await
        .expect("inherited hot edit retains accepted scope");
    let retained = &harness.mgr.peers[&peer];
    assert_eq!(retained.session_id(), session_id);
    assert_eq!(retained.transport_config.peer_scope_id, Some(42));
    assert_eq!(retained.transport_config.max_prefixes, Some(5000));
    harness.shutdown().await;
}

/// Forward conditional-advertisement commands and route ingestion to a real
/// RIB actor and everything else to the generation stub, recording the
/// conditional commands and export-chain installs in order. The real RIB is
/// seeded with the manager's install, as `main` seeds it, and publishes into
/// the manager's metrics.
fn relay_conditional_to_real_rib(
    harness: &mut GenerationHarness,
) -> (Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let (log, _sets, task) = relay_conditional_sets_to_real_rib(harness);
    (log, task)
}

/// Installed conditional-advertisement sets, in order.
type InstalledSets = Arc<Mutex<Vec<rustbgpd_rib::ConditionalAdvertisementSet>>>;

/// [`relay_conditional_to_real_rib`], also keeping each installed set.
fn relay_conditional_sets_to_real_rib(
    harness: &mut GenerationHarness,
) -> (
    Arc<Mutex<Vec<String>>>,
    InstalledSets,
    tokio::task::JoinHandle<()>,
) {
    let sets = InstalledSets::default();
    let sink = Arc::clone(&sets);
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let (real_tx, real_rx) = mpsc::channel::<RibUpdate>(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let real =
        rustbgpd_rib::RibManager::new(real_rx, query_rx, None, None, harness.mgr.metrics.clone())
            .with_conditional_advertisements(harness.mgr.conditional_advertisements.clone());
    // Register this fixture's ingress once, before the relay can forward routes.
    let source = Ipv4Addr::new(10, 0, 0, 50);
    let (outbound_tx, _outbound_rx) = mpsc::channel(1);
    real_tx
        .try_send(RibUpdate::PeerUp {
            supersedes: None,
            peer: PeerId::from_addr(IpAddr::V4(source)),
            session_id: 0,
            peer_asn: 65050,
            peer_router_id: source,
            outbound_tx,
            export_policy: None,
            sendable_families: Vec::new(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: Vec::new(),
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        })
        .unwrap();
    let real = tokio::spawn(real.run());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&recorded);
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match command {
                RibUpdate::InstallConditionalAdvertisements { ref set, .. } => {
                    sink.lock().unwrap().push(set.clone());
                    log.lock().unwrap().push(format!(
                        "install [{}]",
                        set.attachments
                            .keys()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                    let _ = real_tx.send(command).await;
                }
                RibUpdate::RestoreConditionalAdvertisements { .. } => {
                    log.lock().unwrap().push("restore".to_string());
                    let _ = real_tx.send(command).await;
                }
                RibUpdate::ReobserveConditionalAdvertisements { ref datasets, .. } => {
                    // A request that names no dataset only takes the capture.
                    let kind = if datasets.is_empty() {
                        "capture"
                    } else {
                        "reobserve"
                    };
                    log.lock().unwrap().push(kind.to_string());
                    let _ = real_tx.send(command).await;
                }
                RibUpdate::SetExportReloadHolds { .. } | RibUpdate::RoutesReceived { .. } => {
                    let _ = real_tx.send(command).await;
                }
                other => {
                    if matches!(
                        other,
                        RibUpdate::ReplacePeerExportPolicy { .. }
                            | RibUpdate::ReplacePeerExportPolicies { .. }
                            | RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
                            | RibUpdate::RestorePeerExportPoliciesAuthoritatively { .. }
                    ) {
                        log.lock().unwrap().push("chains".to_string());
                    }
                    if downstream.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
        drop(real_tx);
        let _ = real.await;
    });
    (recorded, sets, task)
}

fn conditional_log(log: &Mutex<Vec<String>>) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|entry| *entry != "chains")
        .cloned()
        .collect()
}

fn attach_backup(fixture: &RsFixture, toml: &str) -> Config {
    fixture.write_toml(&attach_backup_toml(toml));
    fixture.load()
}

fn attach_backup_toml(toml: &str) -> String {
    toml.replacen(
        "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65012",
        "[policy.definitions.backup-routes]\ndefault_action = \"deny\"\n\n\
         [policy.conditional_advertisements.backup]\nadvertise_policy = \"backup-routes\"\n\
         advertise_if = \"absent\"\ncondition_prefixes = [\"0.0.0.0/0\"]\n\n\
         [[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65012\n\
         conditional_advertisements = [\"backup\"]",
        1,
    )
}

/// ADR-0137: a generation installs its conditional advertisements at the
/// config swap, ahead of every session replacement and addition, and a
/// failed generation restores the captured install.
#[tokio::test]
async fn generation_installs_conditional_advertisements_and_restores_on_failure() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let candidate = attach_backup(
        &fixture,
        &fixture
            .base_toml()
            .replace("hold_time = 90", "hold_time = 60")
            .replace("remote_asn = 65002", "remote_asn = 65012"),
    );
    assert_eq!(
        candidate.neighbors[0].conditional_advertisements,
        ["backup"],
        "fixture attaches the definition"
    );
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);

    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    // The install committed at the config swap, ahead of the session
    // replacements whose failure the unwind then compensated by restoring
    // the captured install (not by installing the prior config afresh).
    assert_eq!(
        conditional_log(&log),
        ["install [10.0.0.2]", "restore"],
        "one forward install, one restore"
    );
    assert_eq!(
        harness.mgr.conditional_advertisements,
        rustbgpd_rib::ConditionalAdvertisementSet::default(),
        "the manager's record follows the restored install"
    );

    // A clean retry commits the install and keeps it.
    harness.mgr.inject_reconfigure_failures.clear();
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(
        harness
            .mgr
            .conditional_advertisements
            .attachments
            .keys()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.2"]
    );
    assert_eq!(
        conditional_log(&log),
        ["install [10.0.0.2]", "restore", "install [10.0.0.2]"]
    );
    harness.shutdown().await;
    relay.abort();
}

#[tokio::test]
async fn generation_adopts_disabled_dampening_schema_without_session_effects() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let session = harness.session_id("10.0.0.2");
    let mut candidate = prior.clone();
    candidate.policy.route_flap_dampening =
        Some(crate::config::RouteFlapDampeningConfig::default());
    candidate.neighbors[0].route_flap_dampening = Some(false);
    candidate
        .peer_groups
        .get_mut("members")
        .unwrap()
        .route_flap_dampening = Some(false);
    candidate.validate().unwrap();
    assert_eq!(plan_reload_peer_actions(&prior, &candidate).unwrap(), []);
    assert!(matches!(
        harness.apply(&candidate).await,
        ReloadGenerationOutcome::Applied(_)
    ));
    assert_eq!(
        harness.mgr.current_config.policy.route_flap_dampening,
        candidate.policy.route_flap_dampening
    );
    assert_eq!(
        harness.mgr.current_config.neighbors[0].route_flap_dampening,
        Some(false)
    );
    assert_eq!(
        harness.mgr.current_config.peer_groups["members"].route_flap_dampening,
        Some(false)
    );
    assert_eq!(harness.session_id("10.0.0.2"), session);
    assert_eq!(harness.runtime_config_updates("10.0.0.2"), 0);
    harness.shutdown().await;
}

fn group_attachment(fixture: &RsFixture, list: &str) -> Config {
    fixture.write_toml(&fixture.base_toml().replacen(
        "[peer_groups.members]\n",
        &format!(
            "[policy.definitions.backup-routes]\ndefault_action = \"deny\"\n\n\
             [policy.conditional_advertisements.backup]\nadvertise_policy = \"backup-routes\"\n\
             advertise_if = \"absent\"\ncondition_prefixes = [\"0.0.0.0/0\"]\n\n\
             [policy.conditional_advertisements.core]\nadvertise_policy = \"backup-routes\"\n\
             advertise_if = \"present\"\ncondition_prefixes = [\"192.0.2.0/24\"]\n\n\
             [peer_groups.members]\n{list}"
        ),
        1,
    ));
    fixture.load()
}

fn transaction_gate(fixture: &RsFixture, name: &str) -> Config {
    group_attachment(
        fixture,
        &format!("conditional_advertisements = [\"{name}\"]\n"),
    )
}

async fn commit_gate_stage(mgr: &mut PeerManager) {
    let (reply, rx) = oneshot::channel();
    let _ = Box::pin(mgr.dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }))
        .await;
    rx.await.unwrap().unwrap();
    mgr.run_due_reconciles().await;
}

#[tokio::test]
async fn transaction_gate_commit_revert_and_superseding_abort_keep_the_original_capture() {
    let fixture = RsFixture::new();
    let original = transaction_gate(&fixture, "backup");
    let candidate = transaction_gate(&fixture, "core");
    let mut h = GenerationHarness::new(&original);
    let (log, _, relay) = relay_conditional_sets_to_real_rib(&mut h);
    let full = TransactionConfigScope::Full;
    for scope in [full, TransactionConfigScope::FibTablesOnly] {
        h.mgr
            .stage_transaction_config(original.clone(), scope)
            .await
            .unwrap();
        commit_gate_stage(&mut h.mgr).await;
        assert!(conditional_log(&log).is_empty(), "unchanged gate");
    }
    let first = h
        .mgr
        .stage_transaction_config(candidate.clone(), full)
        .await
        .unwrap();
    h.mgr.run_due_reconciles().await;
    let paired = h.mgr.conditional_advertisements.clone();
    assert!(paired.attachments.values().all(|names| names.len() == 2));
    assert!(
        paired
            .definitions
            .iter()
            .any(|d| d.retiring && d.name.starts_with("backup"))
    );
    let second = h
        .mgr
        .stage_transaction_config(group_attachment(&fixture, ""), full)
        .await
        .unwrap();
    drop(first);
    h.mgr.run_due_reconciles().await;
    assert_eq!(second.previous(), &original);
    let held = &h.mgr.conditional_advertisements;
    assert_eq!(held.attachments.len(), 2);
    for names in held.attachments.values() {
        assert_eq!(names.len(), 1);
        assert!(
            names[0].starts_with("backup"),
            "original, not superseded: {names:?}"
        );
    }
    h.mgr.restore_transaction_config(second).await.unwrap();
    h.mgr.run_due_reconciles().await;
    assert_eq!(
        h.mgr.conditional_advertisements,
        original.conditional_advertisement_set().unwrap()
    );
    assert_eq!(conditional_log(&log).last().unwrap(), "restore");

    // A committed candidate is alone in the confirmation window. Revert
    // stages in reverse, this time freezing core rather than backup.
    for (next, frozen) in [(&candidate, "backup"), (&original, "core")] {
        h.mgr
            .stage_transaction_config(next.clone(), full)
            .await
            .unwrap();
        h.mgr.run_due_reconciles().await;
        assert!(
            h.mgr
                .conditional_advertisements
                .definitions
                .iter()
                .any(|d| d.retiring && d.name.starts_with(frozen))
        );
        commit_gate_stage(&mut h.mgr).await;
        assert_eq!(
            h.mgr.conditional_advertisements,
            next.conditional_advertisement_set().unwrap()
        );
    }
    h.shutdown().await;
    relay.abort();
}

#[tokio::test]
async fn transaction_gate_failed_live_undo_keeps_the_pair_but_reload_can_supersede_a_stage() {
    for undo_failed in [false, true] {
        let fixture = RsFixture::new();
        let original = transaction_gate(&fixture, "backup");
        let candidate = transaction_gate(&fixture, "core");
        let mut h = GenerationHarness::new(&original);
        let (_log, relay) = relay_conditional_to_real_rib(&mut h);
        let token = h
            .mgr
            .stage_transaction_config(candidate.clone(), TransactionConfigScope::Full)
            .await
            .unwrap();
        let paired = h.mgr.conditional_advertisements.clone();
        if undo_failed {
            h.mgr
                .restore_transaction_config(token.after_live_restore(false))
                .await
                .unwrap();
            h.mgr.run_due_reconciles().await;
            assert_eq!(h.mgr.conditional_advertisements, paired);
            assert!(h.mgr.conditional_reconcile_fenced);
        } else {
            let outcome = h.apply(&candidate).await;
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
            h.mgr.run_due_reconciles().await;
            assert_eq!(
                h.mgr.conditional_advertisements,
                candidate.conditional_advertisement_set().unwrap()
            );
        }
        h.shutdown().await;
        relay.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn transaction_gate_admission_refusal_is_clean_and_only_ack_loss_fences() {
    for admitted in [false, true] {
        let fixture = RsFixture::new();
        let original = transaction_gate(&fixture, "backup");
        let mut h = GenerationHarness::new(&original);
        let (tx, mut rx) = mpsc::channel(1);
        h.mgr.rib_tx = tx;
        if !admitted {
            rx.close();
        }
        let install = h.mgr.stage_transaction_config(
            transaction_gate(&fixture, "core"),
            TransactionConfigScope::Full,
        );
        let (result, ()) = tokio::join!(install, async {
            if admitted {
                let command = rx.recv().await.unwrap();
                tokio::time::advance(RIB_REPLY_TIMEOUT * 2).await;
                drop(command);
            }
        });
        if admitted {
            assert!(matches!(
                result,
                Err(ConfigTransactionApplyError::RecoveryRequired { .. })
            ));
        } else {
            assert!(matches!(
                result,
                Err(ConfigTransactionApplyError::Unavailable(_))
            ));
        }
        assert_eq!(h.mgr.conditional_reconcile_fenced, admitted);
        assert_eq!(h.mgr.current_config, original);
        h.shutdown().await;
    }
}

#[tokio::test]
async fn transaction_gate_undelivered_token_unwinds_before_another_stage() {
    let fixture = RsFixture::new();
    let original = transaction_gate(&fixture, "backup");
    let mut h = GenerationHarness::new(&original);
    let (log, relay) = relay_conditional_to_real_rib(&mut h);
    let (tx, rx) = mpsc::channel(4);
    let (internal, commands) = mpsc::channel(4);
    h.mgr.rx = rx;
    h.mgr.internal_rx = Some(commands);
    let actor = tokio::spawn(h.mgr.run());
    let (reply, abandoned) = oneshot::channel();
    drop(abandoned);
    internal
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(transaction_gate(&fixture, "core")),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    let (reply, staged) = oneshot::channel();
    internal
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(original),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    staged.await.unwrap().unwrap();
    assert_eq!(
        conditional_log(&log),
        ["install [10.0.0.2, 2001:db8::3]", "restore"]
    );
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
    relay.abort();
}

#[tokio::test]
async fn transaction_gate_membership_installs_before_reshape_and_restores_on_refusal() {
    for attach in [true, false] {
        let fixture = RsFixture::new();
        let prior = transaction_gate(&fixture, "backup");
        let mut h = GenerationHarness::new(&prior);
        let (log, sets, relay) = relay_conditional_sets_to_real_rib(&mut h);
        let address = if attach { "10.0.0.9" } else { "10.0.0.2" }
            .parse()
            .unwrap();
        let event = if attach {
            ConfigEvent::SetNeighborPeerGroup {
                address,
                interface: None,
                peer_group: "members".into(),
                ack: None,
            }
        } else {
            ConfigEvent::ClearNeighborPeerGroup {
                address,
                interface: None,
                ack: None,
            }
        };
        h.mgr.inject_reconfigure_failures.insert(key(address), 0);
        let outcome = Box::pin(
            h.mgr
                .apply_peer_group_change_owned(event, vec![key(address)]),
        )
        .await;
        assert!(
            matches!(
                outcome,
                OwnedCatalogMutationOutcome::RejectedNoEffect(_)
                    | OwnedCatalogMutationOutcome::FullyCompensated(_)
            ),
            "{outcome:?}"
        );
        assert_eq!(
            conditional_log(&log).last().map(String::as_str),
            Some("restore"),
            "{outcome:?}"
        );
        {
            let sets = sets.lock().unwrap();
            let names = &sets[0].attachments[&key(address).rib_endpoint()];
            assert_eq!(names.len(), 1);
            assert_eq!(names[0].as_ref() == "backup", attach);
        }
        assert_eq!(
            h.mgr.conditional_advertisements,
            prior.conditional_advertisement_set().unwrap()
        );
        h.shutdown().await;
        relay.abort();
    }
}

fn installed_attachments(harness: &GenerationHarness) -> Vec<(String, Vec<String>)> {
    harness
        .mgr
        .conditional_advertisements
        .attachments
        .iter()
        .map(|(peer, names)| {
            (
                peer.to_string(),
                names.iter().map(ToString::to_string).collect(),
            )
        })
        .collect()
}

// Detach while changing the chain. A later refusal must leave the prior
// gate in force until every surviving session has its old chain back.
#[tokio::test]
async fn paired_gate_survives_chain_undo_at_each_late_refusal() {
    for failure in ["hot update", "session replace", "add"] {
        let fixture = RsFixture::new();
        let prior = group_attachment(&fixture, "conditional_advertisements = [\"backup\"]\n");
        let mut harness = GenerationHarness::new(&prior);
        let installed = harness.mgr.conditional_advertisements.clone();
        let (log, sets, relay) = relay_conditional_sets_to_real_rib(&mut harness);
        std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
        let mut next = fixture
            .base_toml()
            .replace("max_prefixes = 1000", "max_prefixes = 2000");
        match failure {
            "hot update" => {
                harness
                    .mgr
                    .inject_hot_update_refusals
                    .insert(key("2001:db8::3".parse().unwrap()));
            }
            "session replace" => {
                next = next.replace("remote_asn = 65009", "remote_asn = 65019");
                harness
                    .mgr
                    .inject_reconfigure_failures
                    .insert(key("10.0.0.9".parse().unwrap()), 0);
            }
            _ => {
                next.push_str("\n[[neighbors]]\naddress = \"10.0.0.90\"\nremote_asn = 65090\n");
                harness.mgr.fail_next_peer_start = true;
            }
        }
        fixture.write_toml(&next);
        let outcome = harness.apply(&fixture.load()).await;
        assert!(
            matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
            if error.contains(failure)),
            "{failure}: {outcome:?}"
        );
        assert_eq!(
            attachment_semantics(&sets.lock().unwrap()[0]),
            ["10.0.0.2=absent retiring", "2001:db8::3=absent retiring"]
        );
        assert_eq!(harness.export_med("10.0.0.2"), Some(10));
        assert_eq!(harness.export_installs("10.0.0.2"), 2);
        assert_eq!(harness.mgr.conditional_advertisements, installed);
        let order = log.lock().unwrap().clone();
        assert_eq!(order.last().unwrap(), "restore", "{order:?}");
        harness.shutdown().await;
        relay.abort();
    }
}

// An unwind that cannot put one chain back keeps both gates, but it
// also restored `current_config`, which asks for a reconcile. The owner loop
// runs that reconcile before the fail-stop.
#[tokio::test]
async fn failed_unwind_keeps_both_gates_through_the_next_loop_turn() {
    let fixture = RsFixture::new();
    let prior = group_attachment(&fixture, "conditional_advertisements = [\"backup\"]\n");
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let mut next = fixture.base_toml();
    next.push_str("\n[[neighbors]]\naddress = \"10.0.0.90\"\nremote_asn = 65090\n");
    harness.mgr.fail_next_peer_start = true;
    harness.counters[&"10.0.0.2".parse::<IpAddr>().unwrap()]
        .drop_exports_after
        .store(1, Ordering::SeqCst);
    fixture.write_toml(&next);
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
        "{outcome:?}"
    );
    let paired = harness.mgr.conditional_advertisements.clone();
    assert!(paired.definitions.iter().any(|d| d.retiring));
    assert!(!conditional_log(&log).iter().any(|entry| entry == "restore"));
    harness.mgr.run_due_reconciles().await;
    assert_eq!(harness.mgr.conditional_advertisements, paired);
    harness.shutdown().await;
    relay.abort();
}

// One session installs the edit, answers late and loses its undo. The
// snapshot cannot prove the old chain is back, regardless of walk order.
#[tokio::test(start_paused = true)]
async fn ambiguous_catalog_undo_does_not_restore_the_old_gate_alone() {
    let fixture = RsFixture::new();
    fixture.write_toml(&fixture.base_toml().replace(
        "[peer_groups.members]",
        "[policy.conditional_advertisements.backup]\nadvertise_policy = \"members-out\"\n\
         advertise_if = \"absent\"\ncondition_prefixes = [\"0.0.0.0/0\"]\n\n\
         [peer_groups.members]\nconditional_advertisements = [\"backup\"]",
    ));
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let first = "10.0.0.2".parse::<IpAddr>().unwrap();
    harness.counters[&first]
        .drop_exports_after
        .store(1, Ordering::SeqCst);
    harness.counters[&first]
        .lost_export_acks
        .store(1, Ordering::SeqCst);
    let result = Box::pin(
        harness
            .mgr
            .sync_rpol_policies_owned(fixture.load().policy.rpol_snapshot()),
    )
    .await;
    assert!(
        matches!(
            result,
            OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "{result:?}"
    );
    assert_eq!(harness.export_installs("10.0.0.2"), 1);
    harness.mgr.conditional_reconcile_pending = true;
    harness.mgr.run_due_reconciles().await;
    assert_eq!(conditional_log(&log), ["install [10.0.0.2, 2001:db8::3]"]);
    assert!(
        harness
            .mgr
            .conditional_advertisements
            .definitions
            .iter()
            .any(|d| d.retiring)
    );
    harness.shutdown().await;
    relay.abort();
}

/// ADR-0137 peer-group inheritance through reload: attaching, changing, and
/// detaching at the group settle every inheriting static member without
/// replacing a session.
#[tokio::test]
async fn generation_installs_peer_group_attachment_changes() {
    let fixture = RsFixture::new();
    let prior = group_attachment(&fixture, "");
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    let members = |name: &str| {
        vec![
            ("10.0.0.2".to_string(), vec![name.to_string()]),
            ("2001:db8::3".to_string(), vec![name.to_string()]),
        ]
    };
    for (label, list, expected) in [
        (
            "attach",
            "conditional_advertisements = [\"backup\"]\n",
            members("backup"),
        ),
        (
            "change",
            "conditional_advertisements = [\"core\"]\n",
            members("core"),
        ),
        ("detach", "", Vec::new()),
    ] {
        let candidate = group_attachment(&fixture, list);
        assert!(
            plan_reload_peer_actions(&harness.mgr.current_config, &candidate)
                .unwrap()
                .is_empty(),
            "{label}: a group attachment change moves no session"
        );
        let outcome = harness.apply(&candidate).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{label}: {outcome:?}"
        );
        harness.mgr.run_due_reconciles().await;
        assert_eq!(installed_attachments(&harness), expected, "{label}");
    }
    assert_eq!(conditional_log(&log).last().unwrap(), "install []");
    harness.shutdown().await;
    relay.abort();
}

/// ADR-0137 ordering: while the generation's conditional install is
/// unacknowledged, no session of that generation has been stopped or
/// replaced, so no replacement can register ahead of its gate. The install
/// is held at a handshake rather than raced with a sleep.
#[tokio::test]
async fn generation_holds_session_replacement_until_the_conditional_install_commits() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let (seen_tx, seen_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let relay = tokio::spawn(async move {
        let (real_tx, real_rx) = mpsc::channel::<RibUpdate>(64);
        let real = tokio::spawn(
            rustbgpd_rib::RibManager::new(
                real_rx,
                mpsc::channel(1).1,
                None,
                None,
                BgpMetrics::new(),
            )
            .run(),
        );
        let (mut seen_tx, mut release_rx) = (Some(seen_tx), Some(release_rx));
        while let Some(command) = rx.recv().await {
            if matches!(command, RibUpdate::InstallConditionalAdvertisements { .. }) {
                if let Some(seen) = seen_tx.take() {
                    let _ = seen.send(());
                }
                if let Some(release) = release_rx.take() {
                    let _ = release.await;
                }
                let _ = real_tx.send(command).await;
            } else if downstream.send(command).await.is_err() {
                break;
            }
        }
        drop(real_tx);
        let _ = real.await;
    });
    let replaced: Vec<_> = ["10.0.0.2", "2001:db8::3"]
        .iter()
        .map(|peer| Arc::clone(&harness.counters[&peer.parse::<IpAddr>().unwrap()]))
        .collect();
    let candidate = attach_backup(
        &fixture,
        &fixture
            .base_toml()
            .replace("hold_time = 90", "hold_time = 60")
            .replace("remote_asn = 65002", "remote_asn = 65012"),
    );
    let observe = async {
        seen_rx.await.expect("the generation sends its install");
        for counters in &replaced {
            assert_eq!(
                counters.stops.load(Ordering::SeqCst),
                0,
                "no session is replaced before the install commits"
            );
        }
        release_tx.send(()).unwrap();
    };
    let (outcome, ()) = tokio::join!(harness.apply(&candidate), observe);
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    for counters in &replaced {
        assert_eq!(
            counters.stops.load(Ordering::SeqCst),
            1,
            "both group members are replaced after the install"
        );
    }
    harness.shutdown().await;
    relay.abort();
}

/// A dispatched conditional install cannot be cancelled by the RIB, so the
/// generation waits for its acknowledgement past `RIB_REPLY_TIMEOUT`, bounded
/// only by the reload's settlement budget. A slow but live RIB applies the
/// reload instead of fencing it as ambiguous.
#[tokio::test(start_paused = true)]
async fn generation_conditional_install_waits_past_rib_reply_timeout() {
    let fixture = RsFixture::new();
    let prior = group_attachment(&fixture, "");
    let mut harness = GenerationHarness::new(&prior);
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let (seen_tx, seen_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let relay = tokio::spawn(async move {
        let (real_tx, real_rx) = mpsc::channel::<RibUpdate>(64);
        let real = tokio::spawn(
            rustbgpd_rib::RibManager::new(
                real_rx,
                mpsc::channel(1).1,
                None,
                None,
                BgpMetrics::new(),
            )
            .run(),
        );
        let (mut seen_tx, mut release_rx) = (Some(seen_tx), Some(release_rx));
        while let Some(command) = rx.recv().await {
            if matches!(command, RibUpdate::InstallConditionalAdvertisements { .. }) {
                if let Some(seen) = seen_tx.take() {
                    let _ = seen.send(());
                }
                if let Some(release) = release_rx.take() {
                    let _ = release.await;
                }
                let _ = real_tx.send(command).await;
            } else if downstream.send(command).await.is_err() {
                break;
            }
        }
        drop(real_tx);
        let _ = real.await;
    });
    let candidate = group_attachment(&fixture, "conditional_advertisements = [\"backup\"]\n");
    let driver = async {
        seen_rx.await.expect("the generation sends its install");
        tokio::time::advance(RIB_REPLY_TIMEOUT + Duration::from_millis(1)).await;
        release_tx.send(()).unwrap();
    };
    let (outcome, ()) = tokio::join!(harness.apply(&candidate), driver);
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(!harness.mgr.conditional_install_uncertain);
    assert_eq!(
        installed_attachments(&harness),
        [
            ("10.0.0.2".to_string(), vec!["backup".to_string()]),
            ("2001:db8::3".to_string(), vec!["backup".to_string()]),
        ]
    );
    harness.shutdown().await;
    relay.abort();
}

/// A conditional install that never leaves a full RIB mailbox reached
/// nothing: the generation rejects with no effect and the installed set
/// stays certain, instead of fencing the daemon as ambiguous.
#[tokio::test(start_paused = true)]
async fn generation_conditional_install_refused_before_dispatch_rejects_cleanly() {
    let fixture = RsFixture::new();
    let prior = group_attachment(&fixture, "");
    let mut harness = GenerationHarness::new(&prior);
    let (tx, _held_rx) = mpsc::channel::<RibUpdate>(1);
    tx.try_send(RibUpdate::PeerDeleted {
        peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 1).into()),
        label: None,
        keep_series: false,
    })
    .unwrap();
    harness.mgr.rib_tx = tx;
    let installed = harness.mgr.conditional_advertisements.clone();
    let candidate = group_attachment(&fixture, "conditional_advertisements = [\"backup\"]\n");
    let started = tokio::time::Instant::now();
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::RejectedNoEffect(message)
            if message.contains("before dispatch")),
        "{outcome:?}"
    );
    assert_eq!(started.elapsed(), RIB_REPLY_TIMEOUT, "admission deadline");
    assert!(!harness.mgr.conditional_install_uncertain);
    assert_eq!(harness.mgr.conditional_advertisements, installed);
    assert_eq!(harness.mgr.current_config, prior);
    harness.shutdown().await;
}

/// ADR-0137: a generation that removes a gated neighbor keeps the gate
/// installed until the neighbor's session is torn down, then prunes it.
/// Dropping it at the config swap would let the RIB export what the gate
/// suppresses to a session that is still registered.
#[tokio::test]
async fn generation_removing_a_gated_neighbor_keeps_its_gate_until_teardown() {
    let fixture = RsFixture::new();
    let attached = attach_backup(
        &fixture,
        &fixture
            .base_toml()
            .replace("remote_asn = 65002", "remote_asn = 65012"),
    );
    let mut harness = GenerationHarness::new(&attached);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    let gated = key("10.0.0.2".parse().unwrap());
    let mut removed = attached.clone();
    removed
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.2");

    let outcome = harness.apply(&removed).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    // The generation installs at its config swap, before its removal phase
    // deletes the peer. Mutation-red: that install drops the gate while the
    // session is still registered.
    assert!(
        conditional_log(&log)
            .iter()
            .all(|entry| entry == "install [10.0.0.2]"),
        "gate dropped before teardown: {:?}",
        conditional_log(&log)
    );
    assert!(!harness.mgr.peers.contains_key(&gated), "torn down");
    assert!(
        harness.mgr.conditional_reconcile_pending,
        "pruned after teardown"
    );
    harness.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(
        conditional_log(&log).last().map(String::as_str),
        Some("install []")
    );
    harness.shutdown().await;
    relay.abort();
}

/// Each attachment of `set`, by neighbor address, as `name=advertise_if`
/// with `(retiring)` copies marked by the RIB flag rather than the name.
fn attachment_semantics(set: &rustbgpd_rib::ConditionalAdvertisementSet) -> Vec<String> {
    set.attachments
        .iter()
        .flat_map(|(endpoint, names)| {
            names.iter().map(move |name| {
                let definition = set
                    .definitions
                    .iter()
                    .find(|definition| definition.name == *name)
                    .expect("every attached definition is installed");
                format!(
                    "{}={}{}",
                    endpoint.addr,
                    definition.advertise_if.label(),
                    if definition.retiring { " retiring" } else { "" }
                )
            })
        })
        .collect()
}

/// `attach_backup`'s definition edited from `absent` to `present`.
fn edit_backup_to_present(toml: &str) -> String {
    attach_backup_toml(toml).replace("advertise_if = \"absent\"", "advertise_if = \"present\"")
}

/// ADR-0137: a generation that removes one of two neighbors sharing a
/// definition and edits that definition gives the remaining neighbor the
/// edit at the config swap, and the removed neighbor, until its session is
/// torn down, a copy of the installed definition. Only the continuing
/// neighbor sees both definitions during the transition.
#[tokio::test]
async fn generation_shared_edit_gates_the_remaining_neighbor_by_its_candidate_definition() {
    let fixture = RsFixture::new();
    let base = fixture
        .base_toml()
        .replace("remote_asn = 65002", "remote_asn = 65012")
        .replace(
            "hold_time = 180\n",
            "hold_time = 180\nconditional_advertisements = [\"backup\"]\n",
        );
    let attached = attach_backup(&fixture, &base);
    let mut harness = GenerationHarness::new(&attached);
    let (_log, sets, relay) = relay_conditional_sets_to_real_rib(&mut harness);
    fixture.write_toml(&edit_backup_to_present(&base));
    let mut edited = fixture.load();
    edited
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.2");

    let outcome = harness.apply(&edited).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let during: Vec<_> = sets
        .lock()
        .unwrap()
        .iter()
        .map(attachment_semantics)
        .collect();
    // Mutation-red: keeping the installed definition under its own name
    // leaves 10.0.0.9 on `absent`; a name-only merge moves 10.0.0.2 to
    // `present` before its teardown.
    assert!(!during.is_empty(), "the config swap installed the edit");
    for semantics in &during {
        assert_eq!(
            semantics,
            &[
                "10.0.0.2=absent retiring",
                "10.0.0.9=present",
                "10.0.0.9=absent retiring"
            ],
            "{during:?}"
        );
    }
    assert!(
        !harness
            .mgr
            .peers
            .contains_key(&key("10.0.0.2".parse().unwrap()))
    );
    harness.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(
        attachment_semantics(&harness.mgr.conditional_advertisements),
        ["10.0.0.9=present"]
    );
    assert_eq!(
        harness.mgr.conditional_advertisements.definitions.len(),
        1,
        "the retiring copy is pruned with its peer"
    );
    harness.shutdown().await;
    relay.abort();
}

/// The same edit while the generation also adds a neighbor attached to the
/// edited definition: the new session is gated by the candidate
/// definition from its registration, never by the removed neighbor's
/// installed one.
#[tokio::test]
async fn generation_shared_edit_gates_an_added_neighbor_by_its_candidate_definition() {
    let fixture = RsFixture::new();
    let base = fixture
        .base_toml()
        .replace("remote_asn = 65002", "remote_asn = 65012");
    let attached = attach_backup(&fixture, &base);
    let mut harness = GenerationHarness::new(&attached);
    let (_log, sets, relay) = relay_conditional_sets_to_real_rib(&mut harness);
    fixture.write_toml(&format!(
        "{}\n[[neighbors]]\naddress = \"10.0.0.20\"\nremote_asn = 65020\n\
         conditional_advertisements = [\"backup\"]\n",
        edit_backup_to_present(&base)
    ));
    let mut edited = fixture.load();
    edited
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.2");

    let outcome = harness.apply(&edited).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(
        harness
            .mgr
            .peers
            .contains_key(&key("10.0.0.20".parse().unwrap())),
        "added"
    );
    let during: Vec<_> = sets
        .lock()
        .unwrap()
        .iter()
        .map(attachment_semantics)
        .collect();
    // Mutation-red: keeping the installed definition under its own name
    // registers 10.0.0.20 under `absent`, which its configuration does not
    // give it.
    assert!(!during.is_empty(), "the config swap installed the edit");
    for semantics in &during {
        assert_eq!(
            semantics,
            &["10.0.0.2=absent retiring", "10.0.0.20=present"],
            "{during:?}"
        );
    }
    harness.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(
        attachment_semantics(&harness.mgr.conditional_advertisements),
        ["10.0.0.20=present"]
    );
    harness.shutdown().await;
    relay.abort();
}

/// ADR-0137: a config replacement outside the generation, such as a
/// neighbor removal, is reconciled into the RIB install. The neighbor's
/// attachment, and its now-unattached definition, go once its session is
/// torn down: until then the gate still suppresses what it attaches.
#[tokio::test]
async fn neighbor_removal_reconcile_drops_its_attachment() {
    let fixture = RsFixture::new();
    let attached = attach_backup(
        &fixture,
        &fixture
            .base_toml()
            .replace("remote_asn = 65002", "remote_asn = 65012"),
    );
    let mut harness = GenerationHarness::new(&attached);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    // Construction records the set main seeded into the RIB; reconciling
    // an unchanged config sends nothing.
    harness.mgr.conditional_reconcile_pending = true;
    harness.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(conditional_log(&log), Vec::<String>::new());
    assert_eq!(harness.mgr.conditional_advertisements.attachments.len(), 1);

    let mut removed = attached.clone();
    removed
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.2");
    let _ = harness.mgr.replace_current_config(removed);
    assert!(harness.mgr.conditional_reconcile_pending);
    // Mutation-red: while its session is still registered, the removed
    // neighbor keeps its gate.
    harness.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(conditional_log(&log), Vec::<String>::new(), "kept");
    harness
        .mgr
        .delete_peer(key("10.0.0.2".parse().unwrap()), false)
        .await
        .unwrap();
    assert!(
        harness.mgr.conditional_reconcile_pending,
        "pruned after teardown"
    );
    harness.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(conditional_log(&log), ["install []"]);
    assert_eq!(
        harness.mgr.conditional_advertisements,
        rustbgpd_rib::ConditionalAdvertisementSet::default()
    );
    assert!(!harness.mgr.conditional_reconcile_pending);
    harness.shutdown().await;
    relay.abort();
}

/// ADR-0137: a reconcile the RIB never acknowledges is retried after a
/// backoff that runs inside the run loop's `select!`, not before every
/// command, so later commands are served without waiting out another
/// `RIB_REPLY_TIMEOUT` and the retries stay bounded.
#[tokio::test(start_paused = true)]
async fn failing_conditional_reconcile_backs_off_without_stalling_the_loop() {
    let fixture = RsFixture::new();
    let attached = attach_backup(
        &fixture,
        &fixture
            .base_toml()
            .replace("remote_asn = 65002", "remote_asn = 65012"),
    );
    let (_command_tx, command_rx) = mpsc::channel(4);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut mgr = PeerManager::new_with_config(
        command_rx,
        mpsc::channel(1).1,
        attached.global.asn,
        attached.global.router_id.parse().unwrap(),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        attached,
    )
    .with_readiness_queries(readiness_rx);
    // The RIB has not acknowledged the running config's install.
    mgr.conditional_advertisements = rustbgpd_rib::ConditionalAdvertisementSet::default();
    mgr.conditional_reconcile_pending = true;
    let installs = Arc::new(AtomicU32::new(0));
    let rib = tokio::spawn({
        let installs = Arc::clone(&installs);
        async move {
            acknowledge_initial_dampening_owners(&mut rib_rx).await;
            // Unresponsive: every install is held, never acknowledged.
            let mut held = Vec::new();
            while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
                if let RibUpdate::InstallConditionalAdvertisements { reply, .. } = update {
                    installs.fetch_add(1, Ordering::SeqCst);
                    held.push(reply);
                }
            }
        }
    });
    let manager = tokio::spawn(mgr.run());
    while installs.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    // The first attempt times out.
    tokio::time::sleep(RIB_REPLY_TIMEOUT + Duration::from_millis(1)).await;
    let (reply, ping) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::Ping { reply })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(100), ping)
        .await
        .expect("a command after the failed reconcile is not held behind a retry")
        .unwrap();

    tokio::time::sleep(Duration::from_secs(120)).await;
    let attempts = installs.load(Ordering::SeqCst);
    assert!(
        (3..=8).contains(&attempts),
        "retries continue under a bounded backoff: {attempts} attempts in ~125 s"
    );
    manager.abort();
    rib.abort();
}

/// ADR-0137: a generation that changes both an attached definition and the
/// neighbor's export chain commits the candidate gate before any candidate
/// chain reaches the RIB, so no candidate chain exports behind the prior
/// gate. The install acknowledgement is held at a handshake: while it is
/// held, no chain install has been sent.
#[tokio::test]
async fn generation_installs_the_candidate_gate_before_candidate_chains() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    // Hold the install between the manager and the relay.
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let relay_tx = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let (seen_tx, seen_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let hold = tokio::spawn(async move {
        let (mut seen_tx, mut release_rx) = (Some(seen_tx), Some(release_rx));
        while let Some(command) = rx.recv().await {
            if matches!(command, RibUpdate::InstallConditionalAdvertisements { .. })
                && let (Some(seen), Some(release)) = (seen_tx.take(), release_rx.take())
            {
                let _ = seen.send(());
                let _ = release.await;
            }
            if relay_tx.send(command).await.is_err() {
                break;
            }
        }
    });
    // The `.rpol` export MED changes for every member, and 10.0.0.2 gains
    // an attachment.
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let candidate = attach_backup(
        &fixture,
        &fixture
            .base_toml()
            .replace("remote_asn = 65002", "remote_asn = 65012"),
    );
    let observe = async {
        seen_rx.await.expect("the generation sends its install");
        assert!(
            !log.lock().unwrap().iter().any(|entry| entry == "chains"),
            "a candidate chain reached the RIB before the candidate gate: {:?}",
            log.lock().unwrap()
        );
        release_tx.send(()).unwrap();
    };
    let (outcome, ()) = tokio::join!(harness.apply(&candidate), observe);
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let order = log.lock().unwrap().clone();
    let install = order.iter().position(|entry| entry == "install [10.0.0.2]");
    let chains = order.iter().position(|entry| entry == "chains");
    assert!(
        install.is_some() && chains.is_some() && install < chains,
        "{order:?}"
    );
    assert_eq!(harness.export_med("10.0.0.2"), Some(20));
    harness.shutdown().await;
    hold.abort();
    relay.abort();
}

/// ADR-0137: the conditional install precedes the policy snapshot, so a
/// failed snapshot restores it. The generation then reports full
/// compensation, never "no effect", because the install committed.
#[tokio::test]
async fn failed_policy_snapshot_restores_the_conditional_install() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    // Every authoritative chain apply is refused before mutation.
    let (stub_tx, mut stub_rx) = mpsc::channel::<RibUpdate>(64);
    harness.mgr.rib_tx = stub_tx;
    harness.rib.abort();
    harness.rib = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut stub_rx).await {
            match update {
                RibUpdate::ReplacePeerExportPolicy { reply, .. } => {
                    let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                        "refused by the test",
                    )));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. } => {
                    let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                        "refused by the test",
                    )));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Ok(
                        rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { prepared_batch: None },
                    ));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    let receipts = replacements
                        .iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect();
                    let _ = reply.send(Ok(receipts));
                }
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
                }
                RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                    let _ = reply.send(0);
                }
                _ => {}
            }
        }
    });
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let candidate = attach_backup(
        &fixture,
        &fixture
            .base_toml()
            .replace("remote_asn = 65002", "remote_asn = 65012"),
    );
    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("policy snapshot"), "{error}");
    assert_eq!(conditional_log(&log), ["install [10.0.0.2]", "restore"]);
    assert_eq!(
        harness.mgr.conditional_advertisements,
        rustbgpd_rib::ConditionalAdvertisementSet::default()
    );
    assert_eq!(harness.mgr.current_config, prior);
    harness.shutdown().await;
    relay.abort();
}

/// `backup` reads its condition through the `primary` prefix-set dataset.
const CONDITION_DATASET_RPOL: &str = "policy members-out { term all { set med 10; accept } }
dataset prefix-set primary
policy primary-up { term t { if route.prefix in primary { accept } } term rest { reject } }";

/// The base fixture with `backup` attached to 10.0.0.2, its condition
/// candidates filtered through `primary-up`, `primary.list` holding
/// `primary`, and 10.0.0.9 at `remote_asn`.
fn write_condition_dataset_fixture(fixture: &RsFixture, primary: &str, remote_asn: u32) {
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        CONDITION_DATASET_RPOL,
    )
    .unwrap();
    std::fs::write(fixture.dir.path().join("primary.list"), primary).unwrap();
    fixture.write_toml(&format!(
        "{}\n[policy.datasets.primary]\npath = \"primary.list\"\n",
        fixture
            .base_toml()
            .replace(
                "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002",
                "[policy.definitions.backup-routes]\ndefault_action = \"deny\"\n\n\
                 [policy.conditional_advertisements.backup]\nadvertise_policy = \"backup-routes\"\n\
                 advertise_if = \"absent\"\ncondition_prefixes = [\"198.51.100.0/24\"]\n\
                 condition_policy = \"primary-up\"\n\n\
                 [[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n\
                 conditional_advertisements = [\"backup\"]",
            )
            .replace("remote_asn = 65009", &format!("remote_asn = {remote_asn}")),
    ));
}

/// Load the fixture's current file as a reload candidate against `prior`'s
/// live bindings, with its staged dataset generation and session plan.
fn prepare_condition_dataset_candidate(
    fixture: &RsFixture,
    prior: &Config,
) -> (Config, Vec<ReloadPeerAction>, PreparedDatasetGeneration) {
    let mut candidate = Config::load_with_diagnostics_and_staged_datasets(
        fixture.config_path.to_str().unwrap(),
        &prior.policy.dataset_bindings,
    )
    .unwrap();
    let staged = candidate.prepare_staged_datasets(&prior.policy.dataset_bindings);
    let prepared = staged.prepare_generation(prior, &candidate).unwrap();
    assert_eq!(prepared.changed_names(), ["primary"]);
    let actions = plan_reload_peer_actions(prior, &candidate).unwrap();
    (candidate, actions, prepared)
}

/// The observed state `backup`'s condition gauge reports.
fn condition_state(metrics: &BgpMetrics) -> Option<String> {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_conditional_advertisement_condition")?
        .get_metric()
        .iter()
        .find(|metric| metric.get_gauge().get_value() > 0.5)?
        .get_label()
        .iter()
        .find(|label| label.name() == "state")
        .map(|label| label.value().to_string())
}

fn condition_route_update() -> RibUpdate {
    let source = Ipv4Addr::new(10, 0, 0, 50);
    RibUpdate::RoutesReceived {
        peer: PeerId::from_addr(IpAddr::V4(source)),
        session_id: 0,
        announced: vec![rustbgpd_rib::Route {
            prefix: rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, 100, 0),
                24,
            )),
            next_hop: IpAddr::V4(source),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(source)),
            attributes: rustbgpd_rib::AttrSet::new(vec![rustbgpd_wire::PathAttribute::Origin(
                rustbgpd_wire::Origin::Igp,
            )]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: source,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// Feed `backup`'s condition route (198.51.100.0/24 from 10.0.0.50) into the
/// real RIB and wait until `primary-up` observes it present.
async fn inject_condition_route(harness: &GenerationHarness) {
    harness
        .mgr
        .rib_tx
        .send(condition_route_update())
        .await
        .unwrap();
    let metrics = harness.mgr.metrics.clone();
    tokio::time::timeout(Duration::from_secs(10), async {
        while condition_state(&metrics).as_deref() != Some("present") {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the condition route is ingested and passes primary-up");
}

/// ADR-0137: a forward re-observation the RIB never acknowledges fails the
/// generation as ambiguous: the RIB may have re-observed against the
/// candidate dataset.
#[tokio::test]
async fn unacknowledged_condition_reobservation_marks_the_generation_ambiguous() {
    let fixture = RsFixture::new();
    write_condition_dataset_fixture(&fixture, "198.51.100.0/24\n", 65009);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    // Drop the re-observation, but not the capture before it, between the
    // manager and the relay.
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let relay_tx = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let drop_reobserve = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            if matches!(
                &command,
                RibUpdate::ReobserveConditionalAdvertisements { datasets, .. }
                    if !datasets.is_empty()
            ) {
                continue;
            }
            if relay_tx.send(command).await.is_err() {
                break;
            }
        }
    });
    std::fs::write(fixture.dir.path().join("primary.list"), "203.0.113.0/24\n").unwrap();
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);

    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(
        error.contains("conditional advertisement re-observation"),
        "{error}"
    );
    assert_eq!(
        conditional_log(&log),
        ["capture"],
        "the content-only swap installs nothing"
    );
    harness.shutdown().await;
    drop_reobserve.abort();
    relay.abort();
}

/// ADR-0137: a step after a successful re-observation fails, and the unwind
/// rolls the dataset back. Conditions then match the restored dataset: the
/// unwind restores the capture taken before the publication, since the
/// content-only swap made the install a no-op with nothing of its own to
/// restore.
#[tokio::test]
async fn late_failure_after_condition_reobservation_restores_condition_state() {
    let fixture = RsFixture::new();
    write_condition_dataset_fixture(&fixture, "198.51.100.0/24\n", 65009);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    let metrics = harness.mgr.metrics.clone();
    inject_condition_route(&harness).await;

    // The candidate drops the condition prefix from `primary` and replaces
    // 10.0.0.9, whose replacement then fails.
    write_condition_dataset_fixture(&fixture, "203.0.113.0/24\n", 65019);
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("10.0.0.9".parse().unwrap()), 0);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("prior generation restored"), "{error}");
    assert_eq!(harness.mgr.current_config, prior);
    assert_eq!(conditional_log(&log), ["capture", "reobserve", "restore"]);
    // The restore was acknowledged, so the RIB has already applied it.
    assert_eq!(
        condition_state(&metrics).as_deref(),
        Some("present"),
        "the condition follows the restored dataset"
    );
    harness.shutdown().await;
    relay.abort();
}

/// Whether `backup`'s applied state advertises, from its permitted gauge.
fn condition_permitted(metrics: &BgpMetrics) -> Option<bool> {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_conditional_advertisement_permitted")?
        .get_metric()
        .first()
        .map(|metric| metric.get_gauge().get_value() > 0.5)
}

/// ADR-0137 Decision 6: one generation that both changes a definition and
/// swaps the dataset its `condition_policy` reads evaluates the changed
/// definition immediately against the candidate dataset. The install runs
/// before the dataset publish, so it must not leave a decision taken
/// against the prior dataset waiting out the new `settle_time`.
#[tokio::test]
async fn changed_definition_with_swapped_condition_dataset_applies_against_candidate_dataset() {
    let set_settle = |fixture: &RsFixture, seconds: u32| {
        let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
        std::fs::write(
            &fixture.config_path,
            toml.replacen(
                "condition_policy = \"primary-up\"\n",
                &format!("condition_policy = \"primary-up\"\nsettle_time = {seconds}\n"),
                1,
            ),
        )
        .unwrap();
    };
    let fixture = RsFixture::new();
    write_condition_dataset_fixture(&fixture, "198.51.100.0/24\n", 65009);
    set_settle(&fixture, 0);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    let metrics = harness.mgr.metrics.clone();
    inject_condition_route(&harness).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while condition_permitted(&metrics) != Some(false) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("advertise-if-absent suppresses while primary-up matches");

    // The candidate changes the definition (settle_time) and drops the
    // condition prefix from `primary`, so under the candidate the condition
    // is absent and `backup` advertises.
    write_condition_dataset_fixture(&fixture, "203.0.113.0/24\n", 65009);
    set_settle(&fixture, 600);
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    // The definition reads the new contents from its install on.
    assert_eq!(conditional_log(&log), ["install [10.0.0.2]"]);
    // The request was acknowledged, so the RIB has already applied it.
    assert_eq!(condition_state(&metrics).as_deref(), Some("absent"));
    assert_eq!(
        condition_permitted(&metrics),
        Some(true),
        "the changed definition applies against the candidate dataset at commit, \
         not after its 600 s settle_time"
    );
    harness.shutdown().await;
    relay.abort();
}

/// ADR-0137 Decision 6: a changed definition whose `condition_policy` reads
/// a dataset the same generation swaps is not applied against the prior
/// contents at the step-0 install. Prior: advertise-if-absent with the
/// condition prefix in `primary`, so `backup` suppresses. Candidate:
/// advertise-if-present with the prefix dropped from `primary`. Under the
/// prior contents the edited definition would advertise; under the
/// candidate contents it suppresses. The gate must read suppress throughout
/// the generation, whose steps can resync attached peers, and after commit.
#[tokio::test]
async fn changed_definition_is_not_applied_against_the_prior_condition_dataset() {
    let fixture = RsFixture::new();
    write_condition_dataset_fixture(&fixture, "198.51.100.0/24\n", 65009);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    let metrics = harness.mgr.metrics.clone();
    inject_condition_route(&harness).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while condition_permitted(&metrics) != Some(false) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("advertise-if-absent suppresses while primary-up matches");

    // Sample the gate before every command the generation sends.
    let samples = Arc::new(Mutex::new(Vec::new()));
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let relay_tx = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let sink = Arc::clone(&samples);
    let sample_metrics = metrics.clone();
    let interposer = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            let permitted = condition_permitted(&sample_metrics);
            sink.lock().unwrap().push(permitted);
            if relay_tx.send(command).await.is_err() {
                break;
            }
        }
    });

    write_condition_dataset_fixture(&fixture, "203.0.113.0/24\n", 65009);
    let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
    std::fs::write(
        &fixture.config_path,
        toml.replacen("advertise_if = \"absent\"", "advertise_if = \"present\"", 1),
    )
    .unwrap();
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(conditional_log(&log), ["install [10.0.0.2]"]);
    let samples = samples.lock().unwrap().clone();
    assert_ne!(samples, []);
    assert!(
        samples.iter().all(|permitted| *permitted == Some(false)),
        "the gate must not advertise on the prior dataset's contents: {samples:?}"
    );
    assert_eq!(condition_state(&metrics).as_deref(), Some("absent"));
    assert_eq!(condition_permitted(&metrics), Some(false));
    harness.shutdown().await;
    interposer.abort();
    relay.abort();
}

/// A compensated generation restores the admin state captured before it.
/// A runtime-disabled peer whose `admin_down` the candidate sets stays
/// disabled after a later step fails: rollback must not start its session.
#[tokio::test]
async fn failed_generation_keeps_a_runtime_disabled_peer_down() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let member = key("10.0.0.2".parse().unwrap());
    // Runtime `disable`, with the session stub kept alive so a wrong
    // restoring Start would be observed rather than lost.
    harness.mgr.peers.get_mut(&member).unwrap().enabled = false;
    fixture.write_toml(
        &fixture
            .base_toml()
            .replace(
                "remote_asn = 65002\npeer_group = \"members\"",
                "remote_asn = 65002\npeer_group = \"members\"\nadmin_down = true",
            )
            .replace("hold_time = 180", "hold_time = 120"),
    );
    let candidate = fixture.load();
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("10.0.0.9".parse().unwrap()), 0);

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("session replace"), "{error}");
    assert_eq!(harness.mgr.current_config, prior);
    let managed = &harness.mgr.peers[&member];
    assert!(!managed.enabled, "rollback must keep the runtime disable");
    assert_eq!(managed.admin_down, None);
    let counters = &harness.counters[&member.address];
    assert_eq!(
        counters.starts.load(Ordering::SeqCst),
        0,
        "no session start"
    );
    // Exactly the forward step's re-asserted disable reaches the idle session.
    // The stub records it asynchronously, so wait for it; it exits after that
    // Stop, so a restoring Stop could not enqueue and the generation would not
    // be FullyCompensated.
    wait_counter(&counters.stops, 1).await;
    assert_eq!(counters.stops.load(Ordering::SeqCst), 1);
    assert_eq!(counters.starts.load(Ordering::SeqCst), 0);
    harness.shutdown().await;
}

/// The clean-state retry window bounds state-query retries, not the export
/// and import legs between them. A settlement whose first qualification
/// retried a missed probe must still get its final-qualification retry after
/// an export wait longer than the whole window, instead of reporting a
/// completed refresh as ambiguous.
#[tokio::test(start_paused = true)]
async fn dataset_generation_long_export_keeps_clean_state_retry_window() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let slow = "10.0.0.9".parse::<IpAddr>().unwrap();
    // Query 1 is the preflight; 2 is the settlement's first qualification,
    // whose miss opens the shared window and is retried as query 3. Query 4
    // is the final qualification after the export; its miss needs a retry.
    harness.counters[&slow]
        .late_state_queries
        .lock()
        .unwrap()
        .extend([2, 4]);
    let (mut held_rx, proxy) = hold_first_dataset_export(&mut harness);
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let driver = async {
        let reply = held_rx
            .recv()
            .await
            .expect("export re-evaluation dispatched");
        assert_eq!(
            harness.counters[&slow].state_queries.load(Ordering::SeqCst),
            3,
            "the first qualification retried its missed probe before the export"
        );
        tokio::time::advance(CLEAN_STATE_QUERY_WINDOW + Duration::from_secs(1)).await;
        reply.send(Ok(())).unwrap();
    };
    let (outcome, ()) = tokio::join!(
        Box::pin(
            harness
                .mgr
                .apply_reload_generation(candidate, Vec::new(), prepared)
        ),
        driver
    );
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(
        harness.counters[&slow].state_queries.load(Ordering::SeqCst),
        5,
        "the final qualification retried its missed probe after the export"
    );
    assert!(
        harness
            .mgr
            .peers
            .values()
            .all(|managed| !managed.pending_export_apply && !managed.pending_refresh),
        "the settled refresh clears its debt"
    );
    harness.shutdown().await;
    proxy.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_hot_group_event_counts_bound_members_but_not_unbound_ports() {
    let fixture = RsFixture::new();
    fixture.write_toml(&format!(
        "{}\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = 65004\nmax_prefixes = 1000\npeer_group = \"members\"\n\
         [[neighbors]]\ninterface = \"swp2\"\nremote_asn = 65005\npeer_group = \"members\"\n\
         [[neighbors]]\naddress = \"10.0.0.4\"\nremote_asn = 65006\npeer_group = \"members\"\n\
         max_prefixes = 500\nexport_policy_chain = [\"members-out\"]\n\
         [policy.definitions.alt]\ndefault_action = \"permit\"\n\
         [[policy.definitions.alt.statements]]\naction = \"permit\"\n\
         match_as_path_length_ge = 0\nset_med = 30\n",
        fixture.base_toml()
    ));
    let mut harness = GenerationHarness::new(&fixture.load());
    let bound = harness.add_bound_interface_only("swp1", "fe80::4", 7);
    let mut group = crate::policy_admin::config_peer_group_to_api(
        &harness.mgr.current_config.peer_groups["members"],
    );
    group.max_prefixes = Some(2000);
    group.export_policy_chain = vec!["alt".to_owned()];
    let mut events = harness.mgr.policy_events_tx.subscribe();
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        harness
            .mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: rustbgpd_api::peer_types::OwnedCatalogMutation::SetPeerGroup {
                    name: "members".to_owned(),
                    definition: Box::new(group),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    for member in [
        key("10.0.0.2".parse().unwrap()),
        key("2001:db8::3".parse().unwrap()),
        bound,
    ] {
        assert_eq!(harness.export_med_of(&member), Some(30), "{member}");
    }
    assert_eq!(
        harness.export_med_of(&key("10.0.0.9".parse().unwrap())),
        Some(10)
    );
    let event = events.try_recv().unwrap();
    assert_eq!(
        (event.operation, event.target_type, event.target.as_str()),
        ("set", "peer_group", "members")
    );
    // Not 10.0.0.4, which sets both edited fields itself.
    assert_eq!(event.affected_peer_count, 3);
    harness.shutdown().await;
}

/// Runtime `SetPeerGroup` on a group a bound interface-only peer uses: a
/// policy-only edit reaches the bound session in place, and edits that
/// change its session settings are accepted; the port reconcile rebinds the
/// member (`a_peer_group_rpc_rebinds_only_the_changed_members`).
#[tokio::test]
async fn set_peer_group_accepts_session_edits_and_applies_policy_to_a_bound_peer() {
    let fixture = RsFixture::new();
    fixture.write_toml(&format!(
        "{}\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
         peer_group = \"members\"\n\n[policy.definitions.alt]\ndefault_action = \"permit\"\n\
         [[policy.definitions.alt.statements]]\naction = \"permit\"\n\
         match_as_path_length_ge = 0\nset_med = 30\n",
        fixture.base_toml()
    ));
    let mut harness = GenerationHarness::new(&fixture.load());
    let bound = harness.add_bound_interface_only("swp1", "fe80::2", 7);
    let session = harness.mgr.peers[&bound].session_id();
    let group = crate::policy_admin::config_peer_group_to_api(
        &harness.mgr.current_config.peer_groups["members"],
    );

    // Policy only: applies to the bound peer live, without a flap.
    let mut policy_only = group.clone();
    policy_only.export_policy_chain = vec!["alt".to_string()];
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        harness
            .mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: rustbgpd_api::peer_types::OwnedCatalogMutation::SetPeerGroup {
                    name: "members".to_string(),
                    definition: Box::new(policy_only.clone()),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
        ),
        "policy-only edit applies: {outcome:?}"
    );
    assert_eq!(harness.mgr.peers[&bound].session_id(), session, "no flap");
    assert_eq!(harness.export_med_of(&bound), Some(30));

    // A session knob. Mutation-red: with the old refusal it is rejected.
    let mut session_edit = policy_only.clone();
    session_edit.hold_time = Some(60);
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        harness
            .mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: rustbgpd_api::peer_types::OwnedCatalogMutation::SetPeerGroup {
                    name: "members".to_string(),
                    definition: Box::new(session_edit),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
        ),
        "session edit accepted: {outcome:?}"
    );
    assert_eq!(
        harness.mgr.current_config.peer_groups["members"].hold_time,
        Some(60)
    );

    let mut session_edit = policy_only;
    session_edit.hold_time = Some(45);
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        harness
            .mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: rustbgpd_api::peer_types::OwnedCatalogMutation::SetPeerGroup {
                    name: "members".to_string(),
                    definition: Box::new(session_edit),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    assert_eq!(
        harness.mgr.current_config.peer_groups["members"].hold_time,
        Some(45)
    );
    harness.shutdown().await;
}

/// A generation that removes neighbors whose sessions are parked on a full
/// RIB mailbox (ADR-0078) stops them all in one command window, not one per
/// removed neighbor, and serves readiness while it waits.
#[tokio::test(start_paused = true)]
async fn generation_removes_wedged_neighbors_in_one_window() {
    use super::command_fan_out::{WINDOW, one_readiness_serving_window, wedged_session};
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let removed: Vec<PeerKey> = harness.mgr.peers.keys().cloned().collect();
    assert_eq!(removed.len(), 3);
    for peer in &removed {
        let session_id = harness.mgr.peers[peer].session_id();
        let (previous, _) = harness
            .mgr
            .peers
            .replace_handle(peer, wedged_session(), session_id)
            .unwrap();
        previous.shutdown().await.unwrap().unwrap();
    }
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    harness.mgr = harness.mgr.with_readiness_queries(readiness_rx);
    let mut candidate = prior.clone();
    candidate.neighbors.retain(|_| false);

    let (outcome, harness) = Box::pin(one_readiness_serving_window(
        &readiness_tx,
        WINDOW,
        async move {
            let outcome = harness.apply(&candidate).await;
            (outcome, harness)
        },
    ))
    .await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(receipt.removed, removed.len());
    assert!(harness.mgr.peers.is_empty());
    harness.shutdown().await;
}

/// A removal that cannot detach fails the generation, but the removals
/// detached before it are still deleted and recorded, so the unwind re-adds
/// them. Removals after it are never reached.
#[tokio::test]
async fn generation_removal_failure_re_adds_the_neighbors_removed_before_it() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    // Removals run in peer order.
    let first = key("10.0.0.2".parse().unwrap());
    let protected = key("10.0.0.9".parse().unwrap());
    let last = key("2001:db8::3".parse().unwrap());
    // A TCP-AO owner's removal requires a restart, so its detach fails.
    harness
        .mgr
        .peers
        .get_mut(&protected)
        .unwrap()
        .transport_config
        .tcp_ao = Some(
        rustbgpd_transport::TcpAoConfig {
            key: "secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        }
        .into(),
    );
    let sessions: BTreeMap<PeerKey, u64> = [&first, &protected, &last]
        .into_iter()
        .map(|peer| (peer.clone(), harness.mgr.peers[peer].session_id()))
        .collect();
    let mut candidate = prior.clone();
    candidate.neighbors.retain(|_| false);

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = &outcome
    else {
        panic!("{outcome:?}")
    };
    assert!(error.contains("remove 10.0.0.9"), "{error}");
    assert_eq!(harness.mgr.current_config, prior);
    assert_ne!(
        harness.mgr.peers[&first].session_id(),
        sessions[&first],
        "the neighbor removed before the failure is deleted, then re-added"
    );
    assert_eq!(
        harness.counters[&first.address]
            .stops
            .load(Ordering::SeqCst),
        1
    );
    for peer in [&protected, &last] {
        assert_eq!(
            harness.mgr.peers[peer].session_id(),
            sessions[peer],
            "{peer} keeps its session"
        );
        assert_eq!(
            harness.counters[&peer.address].stops.load(Ordering::SeqCst),
            0
        );
    }
    harness.shutdown().await;
}

// ── Group export-knob edits hand member refreshes to the refresher ───────

type HeldRefresh = (
    PeerId,
    oneshot::Sender<Result<(), rustbgpd_rib::RibCommandError>>,
);

/// `members` static neighbors inheriting the `edge` group, which matches
/// `edge_group_definition(Some(90))`.
fn export_knob_group_config(members: u8) -> Config {
    use std::fmt::Write as _;

    let mut toml = String::from(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
         [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n\n\
         [peer_groups.edge]\nhold_time = 90\n",
    );
    for member in 1..=members {
        write!(
            toml,
            "\n[[neighbors]]\naddress = \"10.0.1.{member}\"\nremote_asn = {}\n\
             peer_group = \"edge\"\n",
            65_100 + u32::from(member)
        )
        .unwrap();
    }
    load_test_config(&toml)
}

/// The documented retry trigger for an honor-knob fan-out that left a peer on
/// its prior chains: the next generation-route reload re-resolves every live
/// peer and retargets the one whose installed chain lacks the honor tail, even
/// though the generation's own edit does not touch policy.
#[tokio::test]
async fn generation_retargets_a_peer_left_behind_by_an_honor_fan_out() {
    let prior = export_knob_group_config(2);
    let mut harness = GenerationHarness::new(&prior);
    let stale: IpAddr = "10.0.1.1".parse().unwrap();
    let applied: IpAddr = "10.0.1.2".parse().unwrap();
    let stale_chain = harness.mgr.peers[&key(stale)].import_policy.clone();
    harness.counters[&stale]
        .drop_import_replies
        .store(1, Ordering::SeqCst);

    let partial = harness
        .mgr
        .set_honor_blackhole(true, None)
        .await
        .expect_err("the dropped import reply leaves one peer behind");
    assert_eq!(partial.targeted, 2);
    assert_eq!(
        partial
            .failed
            .iter()
            .map(|(peer, _)| peer.clone())
            .collect::<Vec<_>>(),
        vec![key(stale)],
    );
    assert!(harness.mgr.current_config.global.honor_blackhole);
    assert_eq!(harness.mgr.peers[&key(stale)].import_policy, stale_chain);
    let honored = harness.mgr.peers[&key(applied)].import_policy.clone();
    assert_ne!(
        honored, stale_chain,
        "the honor tail reached the other peer"
    );

    let candidate = remove_private_as_candidate(&harness.mgr.current_config);
    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(
        receipt.policy_updated, 1,
        "only the stale peer is retargeted"
    );
    assert_eq!(harness.mgr.peers[&key(stale)].import_policy, honored);
    assert_eq!(
        harness.counters[&stale]
            .import_installs
            .load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        harness.counters[&applied]
            .import_installs
            .load(Ordering::SeqCst),
        1,
        "the peer the fan-out reached is not reinstalled"
    );
    harness.shutdown().await;
}

/// A peer that took the honored chain but did not get its Route Refresh is
/// named as left behind, and the next generation heals it through the
/// pending refresh alone: its installed chain already matches the config.
/// A closed writer after a missed probe defers the refresh. The same
/// rejection on a confirmed Established session fails the call.
#[tokio::test]
async fn honor_fan_out_names_and_generation_heals_a_peer_owing_route_refresh() {
    for lost_state_query in [false, true] {
        let prior = export_knob_group_config(2);
        let mut harness = GenerationHarness::new(&prior);
        let owed: IpAddr = "10.0.1.1".parse().unwrap();
        if lost_state_query {
            harness.counters[&owed]
                .drop_state_after
                .store(1, Ordering::SeqCst);
        }
        harness.counters[&owed]
            .refresh_failures
            .lock()
            .unwrap()
            .push_back(rustbgpd_transport::PeerCommandError::SendFailed(
                "injected writer rejection".to_string(),
            ));

        let partial = harness
            .mgr
            .set_honor_graceful_shutdown(true, None)
            .await
            .expect_err("a peer owing its Route Refresh is left behind");
        assert_eq!(
            partial
                .failed
                .iter()
                .map(|(peer, _)| peer.clone())
                .collect::<Vec<_>>(),
            vec![key(owed)],
            "lost_state_query={lost_state_query}"
        );
        if lost_state_query {
            assert_eq!(partial.failed[0].1, "route refresh owed");
        }
        let installed = harness.mgr.peers[&key(owed)].import_policy.clone();
        let resolved = harness
            .mgr
            .current_config
            .resolve_neighbor(&harness.mgr.current_config.neighbors[0])
            .unwrap()
            .import_policy;
        assert_eq!(installed, resolved, "the session took the honored chain");
        assert!(harness.mgr.peers[&key(owed)].pending_refresh);
        let refreshes = harness.counters[&owed]
            .route_refreshes
            .load(Ordering::SeqCst);

        harness.counters[&owed]
            .drop_state_after
            .store(0, Ordering::SeqCst);
        let candidate = remove_private_as_candidate(&harness.mgr.current_config);
        let outcome = harness.apply(&candidate).await;
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("lost_state_query={lost_state_query}: {outcome:?}");
        };
        assert_eq!(receipt.policy_updated, 1);
        assert!(!harness.mgr.peers[&key(owed)].pending_refresh);
        assert_eq!(
            harness.counters[&owed]
                .route_refreshes
                .load(Ordering::SeqCst),
            refreshes + 1,
            "the generation delivers the owed Route Refresh"
        );
        harness.shutdown().await;
    }
}

/// An import update whose acknowledgement is lost may still have installed. Bookkeeping keeps the prior chain, so a reload that reverts the
/// edit compares equal; it must still resend the prior chain instead of
/// refreshing under the chain the session actually holds.
#[tokio::test(start_paused = true)]
async fn reverting_an_unanswered_import_update_resends_the_prior_chain() {
    let prior = export_knob_group_config(1);
    let mut harness = GenerationHarness::new(&prior);
    let addr: IpAddr = "10.0.1.1".parse().unwrap();
    let peer = key(addr);
    let prior_chain = harness.mgr.peers[&peer].import_policy.clone();
    harness.counters[&addr]
        .lost_import_acks
        .store(1, Ordering::SeqCst);

    let partial = harness
        .mgr
        .set_honor_blackhole(true, None)
        .await
        .expect_err("the unanswered import update leaves the peer behind");
    assert_eq!(partial.failed.len(), 1);
    assert_eq!(harness.mgr.peers[&peer].import_policy, prior_chain);
    let installed = |harness: &GenerationHarness| {
        harness.counters[&addr]
            .installed_import
            .lock()
            .unwrap()
            .clone()
    };
    let installs = |harness: &GenerationHarness| {
        harness.counters[&addr]
            .import_installs
            .load(Ordering::SeqCst)
    };
    assert_eq!(installs(&harness), 1);
    assert_ne!(
        installed(&harness),
        prior_chain,
        "the session installed the honored chain"
    );

    harness
        .mgr
        .set_honor_blackhole(false, None)
        .await
        .expect("the revert reaches the peer");
    assert_eq!(installs(&harness), 2, "the revert resends the prior chain");
    assert_eq!(
        installed(&harness),
        prior_chain,
        "the session runs the reverted chain"
    );
    assert!(!harness.mgr.peers[&peer].pending_refresh);

    // The acknowledged resend settled the session's chain: an equal apply
    // sends nothing.
    let export = harness.mgr.peers[&peer].export_policy.clone();
    harness
        .mgr
        .update_runtime_policies(addr, prior_chain, export)
        .await
        .unwrap();
    assert_eq!(installs(&harness), 2);
    harness.shutdown().await;
}

/// The export counterpart: the session can install a new export chain (and
/// hand it to the RIB) although its acknowledgement was lost, so a reverting
/// apply must resend the prior export chain to the session.
#[tokio::test(start_paused = true)]
async fn reverting_an_unanswered_export_update_resends_the_prior_chain() {
    let prior = export_knob_group_config(1);
    let mut harness = GenerationHarness::new(&prior);
    let addr: IpAddr = "10.0.1.1".parse().unwrap();
    let peer = key(addr);
    let import = harness.mgr.peers[&peer].import_policy.clone();
    let prior_export = harness.mgr.peers[&peer].export_policy.clone();
    let edited = Some(deny_policy_chain());
    assert_ne!(edited, prior_export);
    harness.counters[&addr]
        .lost_export_acks
        .store(1, Ordering::SeqCst);

    harness
        .mgr
        .update_runtime_policies(addr, import.clone(), edited.clone())
        .await
        .expect_err("the export acknowledgement is lost");
    assert_eq!(harness.mgr.peers[&peer].export_policy, prior_export);
    let installed = |harness: &GenerationHarness| {
        harness.counters[&addr]
            .installed_export
            .lock()
            .unwrap()
            .clone()
    };
    let installs = |harness: &GenerationHarness| {
        harness.counters[&addr]
            .export_installs
            .load(Ordering::SeqCst)
    };
    assert_eq!(installs(&harness), 1);
    assert_eq!(installed(&harness), edited);

    harness
        .mgr
        .update_runtime_policies(addr, import.clone(), prior_export.clone())
        .await
        .expect("the revert reaches the peer");
    assert_eq!(installs(&harness), 2, "the revert resends the prior chain");
    assert_eq!(
        installed(&harness),
        prior_export,
        "the session runs the reverted export chain"
    );
    assert!(!harness.mgr.peers[&peer].pending_export_apply);

    harness
        .mgr
        .update_runtime_policies(addr, import, prior_export)
        .await
        .unwrap();
    assert_eq!(
        installs(&harness),
        2,
        "an equal apply after the acknowledged resend sends nothing"
    );
    harness.shutdown().await;
}

/// Leave `addr`'s session holding `chain` after its import update went unanswered,
/// with the owed Route Refresh already delivered: only the unknown installed
/// chain still distinguishes the peer from one that converged.
async fn unanswered_install_import(
    harness: &mut GenerationHarness,
    addr: IpAddr,
    chain: PolicyChain,
) {
    let peer = key(addr);
    let recorded = harness.mgr.peers[&peer].import_policy.clone();
    let export = harness.mgr.peers[&peer].export_policy.clone();
    harness.counters[&addr]
        .lost_import_acks
        .store(1, Ordering::SeqCst);
    harness
        .mgr
        .update_runtime_policies(addr, Some(chain), export)
        .await
        .expect_err("the import acknowledgement is lost");
    let managed = harness.mgr.peers.get_mut(&peer).unwrap();
    assert_eq!(managed.import_policy, recorded);
    managed.pending_refresh = false;
}

/// The reload-matrix retarget claim: a generation-route reload whose
/// candidate resolves to the recorded chain still reapplies a peer whose
/// session may hold another chain.
#[tokio::test(start_paused = true)]
async fn generation_reapplies_a_peer_whose_import_chain_is_unknown() {
    let prior = export_knob_group_config(1);
    let mut harness = GenerationHarness::new(&prior);
    let addr: IpAddr = "10.0.1.1".parse().unwrap();
    let recorded = harness.mgr.peers[&key(addr)].import_policy.clone();
    unanswered_install_import(&mut harness, addr, deny_policy_chain()).await;

    let candidate = remove_private_as_candidate(&harness.mgr.current_config);
    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.policy_updated, 1, "the unknown peer is reapplied");
    let counters = &harness.counters[&addr];
    assert_eq!(counters.import_installs.load(Ordering::SeqCst), 2);
    assert_eq!(*counters.installed_import.lock().unwrap(), recorded);
    harness.shutdown().await;
}

/// The SIGHUP re-drive sends the honor command again with the knob
/// unchanged. Only the peer still behind the snapshot is retargeted; the peer
/// the first fan-out reached gets no session command or state query. A
/// re-drive that fails again names the peer again, and once nothing is behind
/// a re-drive touches no peer and leaves the snapshot alone.
#[tokio::test]
async fn honor_redrive_retargets_only_the_peer_left_behind() {
    let prior = export_knob_group_config(2);
    let mut harness = GenerationHarness::new(&prior);
    let stale: IpAddr = "10.0.1.1".parse().unwrap();
    let applied: IpAddr = "10.0.1.2".parse().unwrap();
    let stale_chain = harness.mgr.peers[&key(stale)].import_policy.clone();
    harness.counters[&stale]
        .drop_import_replies
        .store(2, Ordering::SeqCst);
    let failed_peers = |partial: &rustbgpd_api::peer_types::HonorKnobPartial| {
        partial
            .failed
            .iter()
            .map(|(peer, _)| peer.clone())
            .collect::<Vec<_>>()
    };

    let partial = harness
        .mgr
        .set_honor_blackhole(true, None)
        .await
        .expect_err("the dropped import reply leaves one peer behind");
    assert_eq!(failed_peers(&partial), vec![key(stale)]);
    let honored = harness.mgr.peers[&key(applied)].import_policy.clone();
    assert_ne!(honored, stale_chain);
    let applied_queries = harness.counters[&applied]
        .state_queries
        .load(Ordering::SeqCst);

    let again = harness
        .mgr
        .set_honor_blackhole(true, None)
        .await
        .expect_err("a re-drive that fails again names the peer again");
    assert_eq!(failed_peers(&again), vec![key(stale)]);
    assert_eq!(harness.mgr.peers[&key(stale)].import_policy, stale_chain);

    harness
        .mgr
        .set_honor_blackhole(true, None)
        .await
        .expect("the re-drive heals the peer once its session answers");
    assert_eq!(harness.mgr.peers[&key(stale)].import_policy, honored);
    assert_eq!(
        harness.counters[&applied]
            .import_installs
            .load(Ordering::SeqCst),
        1,
        "the peer the first fan-out reached is not reinstalled"
    );
    assert_eq!(
        harness.counters[&applied]
            .state_queries
            .load(Ordering::SeqCst),
        applied_queries,
        "a settled peer gets no session round trip"
    );

    let snapshot = harness.mgr.current_config.clone();
    let stale_installs = harness.counters[&stale]
        .import_installs
        .load(Ordering::SeqCst);
    harness.mgr.set_honor_blackhole(true, None).await.unwrap();
    assert_eq!(
        harness.counters[&stale]
            .import_installs
            .load(Ordering::SeqCst),
        stale_installs
    );
    assert_eq!(harness.mgr.current_config, snapshot);
    harness.shutdown().await;
}

/// A peer left behind and then deleted, or whose config changed so a
/// generation already retargeted it, leaves nothing for the re-drive: it
/// succeeds and touches no peer.
#[tokio::test]
async fn honor_redrive_after_the_peer_is_deleted_or_reconfigured_is_clean() {
    for deleted in [true, false] {
        let prior = export_knob_group_config(2);
        let mut harness = GenerationHarness::new(&prior);
        let stale: IpAddr = "10.0.1.1".parse().unwrap();
        let applied: IpAddr = "10.0.1.2".parse().unwrap();
        harness.counters[&stale]
            .drop_import_replies
            .store(1, Ordering::SeqCst);
        harness
            .mgr
            .set_honor_graceful_shutdown(true, None)
            .await
            .expect_err("the dropped import reply leaves one peer behind");

        let mut candidate = remove_private_as_candidate(&harness.mgr.current_config);
        if deleted {
            candidate
                .neighbors
                .retain(|neighbor| neighbor.address != stale.to_string());
        }
        let outcome = harness.apply(&candidate).await;
        let ReloadGenerationOutcome::Applied(_) = outcome else {
            panic!("deleted={deleted}: {outcome:?}");
        };
        assert_eq!(harness.mgr.peers.contains_key(&key(stale)), !deleted);
        let installs: Vec<u32> = [stale, applied]
            .iter()
            .map(|peer| {
                harness.counters[peer]
                    .import_installs
                    .load(Ordering::SeqCst)
            })
            .collect();

        harness
            .mgr
            .set_honor_graceful_shutdown(true, None)
            .await
            .unwrap_or_else(|partial| panic!("deleted={deleted}: {partial}"));
        assert_eq!(
            [stale, applied]
                .iter()
                .map(|peer| harness.counters[peer]
                    .import_installs
                    .load(Ordering::SeqCst))
                .collect::<Vec<_>>(),
            installs,
            "deleted={deleted}"
        );
        harness.shutdown().await;
    }
}

/// A peer that took the honored chain but still owes its Route Refresh is
/// retargeted by the re-drive through the pending refresh alone: no chain is
/// reinstalled, and the owed refresh is delivered.
#[tokio::test]
async fn honor_redrive_delivers_an_owed_route_refresh() {
    let prior = export_knob_group_config(2);
    let mut harness = GenerationHarness::new(&prior);
    let owed: IpAddr = "10.0.1.1".parse().unwrap();
    harness.counters[&owed]
        .drop_state_after
        .store(1, Ordering::SeqCst);
    harness.counters[&owed]
        .refresh_failures
        .lock()
        .unwrap()
        .push_back(rustbgpd_transport::PeerCommandError::NotEstablished);
    let partial = harness
        .mgr
        .set_honor_graceful_shutdown(true, None)
        .await
        .expect_err("a peer that went down still owes the refresh");
    assert_eq!(partial.failed.len(), 1);
    assert_eq!(partial.failed[0].1, "route refresh owed");
    assert!(harness.mgr.peers[&key(owed)].pending_refresh);
    let installs = harness.counters[&owed]
        .import_installs
        .load(Ordering::SeqCst);
    let refreshes = harness.counters[&owed]
        .route_refreshes
        .load(Ordering::SeqCst);

    // The state read still gets no answer. Only the refresh reply proves
    // that the live session accepted the re-drive.
    harness
        .mgr
        .set_honor_graceful_shutdown(true, None)
        .await
        .expect("the re-drive delivers the owed refresh");
    assert!(!harness.mgr.peers[&key(owed)].pending_refresh);
    assert_eq!(
        harness.counters[&owed]
            .import_installs
            .load(Ordering::SeqCst),
        installs,
        "the installed chain already matches"
    );
    assert_eq!(
        harness.counters[&owed]
            .route_refreshes
            .load(Ordering::SeqCst),
        refreshes + 1
    );
    harness.shutdown().await;
}

/// The honor re-drive can finish an owed export on the registered RIB peer
/// without a state reply. It must issue the replacement, not just drop the flag.
#[tokio::test]
async fn honor_redrive_settles_owed_export_on_real_rib_ok_after_a_missed_probe() {
    let prior = export_knob_group_config(2);
    let (mut harness, _clients) = registered_generation(&prior).await;
    let (commands, recorder) = record_generation_policy_commands(&mut harness);
    let owed: IpAddr = "10.0.1.1".parse().unwrap();
    harness
        .mgr
        .peers
        .get_mut(&key(owed))
        .unwrap()
        .pending_export_apply = true;
    harness.counters[&owed]
        .drop_state_after
        .store(1, Ordering::SeqCst);

    let enabled = harness.mgr.current_config.global.honor_blackhole;
    harness
        .mgr
        .set_honor_blackhole(enabled, None)
        .await
        .expect("the RIB actually replaced the registered peer's export policy");
    assert_eq!(*commands.lock().unwrap(), vec![("replace", vec![owed])]);
    let managed = &harness.mgr.peers[&key(owed)];
    assert!(!managed.pending_export_apply);
    assert!(!managed.pending_refresh);
    assert!(!managed.policy_known_down);
    harness.shutdown().await;
    recorder.abort();
}

/// A stale `policy_known_down` (recorded before a reconnect) must not make a
/// live peer look down to the next policy apply: the apply re-derives the
/// classification from its own state query and still delivers the follow-up.
#[tokio::test]
async fn stale_policy_known_down_does_not_suppress_live_peer_follow_up() {
    let prior = export_knob_group_config(2);
    let (mut harness, _clients) = registered_generation(&prior).await;
    let (commands, recorder) = record_generation_policy_commands(&mut harness);
    let owed: IpAddr = "10.0.1.1".parse().unwrap();
    {
        let managed = harness.mgr.peers.get_mut(&key(owed)).unwrap();
        // Stale: recorded while the peer was down, never reset by the
        // reconnect. The test session is Established.
        managed.policy_known_down = true;
        managed.pending_export_apply = true;
        managed.pending_refresh = true;
    }
    let refreshes = harness.counters[&owed]
        .route_refreshes
        .load(Ordering::SeqCst);

    let enabled = harness.mgr.current_config.global.honor_blackhole;
    harness
        .mgr
        .set_honor_blackhole(enabled, None)
        .await
        .expect("a stale known-down value must not hide the owed work");

    assert_eq!(*commands.lock().unwrap(), vec![("replace", vec![owed])]);
    let managed = &harness.mgr.peers[&key(owed)];
    assert!(!managed.pending_export_apply);
    assert!(!managed.pending_refresh);
    assert!(
        !managed.policy_known_down,
        "the apply's own state query re-derives the classification"
    );
    assert!(
        harness.counters[&owed]
            .route_refreshes
            .load(Ordering::SeqCst)
            > refreshes,
        "the owed Route Refresh is delivered"
    );
    harness.shutdown().await;
    recorder.abort();
}

/// A generation keeps a member's installed RPOL chains when only unused
/// source sets moved. An owed re-drive normalizes the same way, so it leaves
/// those members untouched instead of reinstalling and refreshing them.
#[tokio::test]
async fn honor_redrive_keeps_chains_the_generation_retained() {
    let fixture = generated_filter_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let candidate = fixture.load();
    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::Applied(_) = outcome else {
        panic!("{outcome:?}");
    };
    let stable: IpAddr = "127.1.0.4".parse().unwrap();
    let managed = &harness.mgr.peers[&key(stable)];
    assert_ne!(managed.remote_asn, harness.mgr.local_asn, "an EBGP member");
    let resolved = candidate
        .resolve_neighbor(&candidate.neighbors[3])
        .unwrap()
        .export_policy;
    assert_ne!(
        managed.export_policy, resolved,
        "the generation retained a structurally different chain"
    );
    let counts = |harness: &GenerationHarness| -> Vec<(u32, u32, u32)> {
        harness
            .counters
            .values()
            .map(|counters| {
                (
                    counters.import_installs.load(Ordering::SeqCst),
                    counters.export_installs.load(Ordering::SeqCst),
                    counters.route_refreshes.load(Ordering::SeqCst),
                )
            })
            .collect()
    };
    let before = counts(&harness);

    let enabled = harness.mgr.current_config.global.honor_blackhole;
    harness
        .mgr
        .set_honor_blackhole(enabled, None)
        .await
        .expect("nothing is behind");
    assert_eq!(counts(&harness), before);
    harness.shutdown().await;
}

fn remove_private_as_candidate(prior: &Config) -> Config {
    let mut candidate = prior.clone();
    candidate
        .peer_groups
        .get_mut("edge")
        .unwrap()
        .remove_private_as = Some("all".into());
    candidate
}

/// Hand every `RefreshPeerOutbound` to the test, which holds its reply;
/// forward all other RIB work to the harness stub.
fn hold_outbound_refreshes(
    harness: &mut GenerationHarness,
) -> mpsc::UnboundedReceiver<HeldRefresh> {
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let (held_tx, held_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            if let RibUpdate::RefreshPeerOutbound { peer, reply, .. } = update {
                let _ = held_tx.send((peer, reply));
            } else if downstream.send(update).await.is_err() {
                break;
            }
        }
    });
    held_rx
}

/// Answer held refreshes in arrival order until none arrives for a second.
/// Each one must be the only refresh in flight.
async fn answer_refreshes(held: &mut mpsc::UnboundedReceiver<HeldRefresh>) -> Vec<PeerId> {
    let mut refreshed = Vec::new();
    while let Ok(Some((peer, reply))) =
        tokio::time::timeout(Duration::from_secs(1), held.recv()).await
    {
        assert!(
            held.try_recv().is_err(),
            "the refresher keeps one refresh in flight"
        );
        refreshed.push(peer);
        let _ = reply.send(Ok(()));
    }
    refreshed
}

/// Count what reached the RIB while the owner was still waiting, for the
/// failure message.
fn refreshes_sent(held: &mut mpsc::UnboundedReceiver<HeldRefresh>) -> usize {
    std::iter::from_fn(|| held.try_recv().ok()).count()
}

fn rib_peers(harness: &GenerationHarness, members: &[PeerKey]) -> BTreeSet<PeerId> {
    members
        .iter()
        .map(|peer| harness.mgr.rib_peer_of(peer))
        .collect()
}

fn session_remove_private_as(
    harness: &GenerationHarness,
    peer: &PeerKey,
) -> Option<rustbgpd_transport::RemovePrivateAs> {
    *harness.counters[&peer.address]
        .runtime_remove_private_as
        .lock()
        .unwrap()
}

/// A group `remove_private_as` edit used to hold the generation for one
/// forced full-table RIB replay per member, sent one at a time. With every
/// refresh reply held, the generation now applies before the RIB answers
/// any of them, for 8 and 32 members alike; the refresher then replays each
/// member once, one at a time.
#[tokio::test(start_paused = true)]
async fn group_export_knob_reload_does_not_wait_for_member_refreshes() {
    use rustbgpd_transport::RemovePrivateAs;

    let mut waiting = Vec::new();
    for members in [8_u8, 32] {
        let prior = export_knob_group_config(members);
        let mut harness = GenerationHarness::new(&prior);
        let mut held = hold_outbound_refreshes(&mut harness);
        let candidate = remove_private_as_candidate(&prior);
        let Ok(outcome) =
            tokio::time::timeout(Duration::from_secs(1), harness.apply(&candidate)).await
        else {
            waiting.push(format!(
                "{members} members: the generation still waits on the RIB after 1 s, \
                 with {} of {members} member refreshes sent",
                refreshes_sent(&mut held)
            ));
            continue;
        };
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        let peers: Vec<PeerKey> = harness.mgr.peers.keys().cloned().collect();
        assert_eq!(peers.len(), usize::from(members));
        for peer in &peers {
            assert_eq!(
                session_remove_private_as(&harness, peer),
                Some(RemovePrivateAs::All)
            );
            assert_eq!(
                harness.mgr.peers[peer].transport_config.remove_private_as,
                RemovePrivateAs::All
            );
        }
        let refreshed = answer_refreshes(&mut held).await;
        assert_eq!(
            refreshed.len(),
            usize::from(members),
            "one replay per member"
        );
        assert_eq!(
            refreshed.into_iter().collect::<BTreeSet<_>>(),
            rib_peers(&harness, &peers)
        );
        harness.shutdown().await;
    }
    assert!(waiting.is_empty(), "{waiting:#?}");
}

/// A member's refresh answered after the RIB reply deadline used to fail
/// the generation as known divergence (a fence) although the session had
/// acknowledged its knobs. The late answer now only delays that replay.
#[tokio::test(start_paused = true)]
async fn group_export_knob_reload_applies_when_a_refresh_answers_after_the_rib_deadline() {
    let prior = export_knob_group_config(8);
    let mut harness = GenerationHarness::new(&prior);
    let mut held = hold_outbound_refreshes(&mut harness);
    let candidate = remove_private_as_candidate(&prior);
    let rib = async {
        let (_, reply) = tokio::time::timeout(Duration::from_secs(30), held.recv())
            .await
            .expect("a member refresh reaches the RIB")
            .unwrap();
        tokio::time::sleep(RIB_REPLY_TIMEOUT + Duration::from_secs(1)).await;
        let _ = reply.send(Ok(()));
        answer_refreshes(&mut held).await.len() + 1
    };
    let (outcome, refreshed) = tokio::join!(harness.apply(&candidate), rib);
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(refreshed, 8);
    harness.shutdown().await;
}

/// The unwind restores the hot members' prior knobs through the same path:
/// a later step's failure compensates without waiting on any member's
/// replay, and each restored member is replayed after its restore.
#[tokio::test(start_paused = true)]
async fn group_export_knob_reload_unwind_does_not_wait_for_member_refreshes() {
    use rustbgpd_transport::RemovePrivateAs;

    let prior = export_knob_group_config(8);
    let mut harness = GenerationHarness::new(&prior);
    let mut held = hold_outbound_refreshes(&mut harness);
    let mut candidate = remove_private_as_candidate(&prior);
    // The last member also edits a session-bound field, so it is replaced
    // after the other seven hot-apply; that replacement fails.
    let replaced = key("10.0.1.8".parse().unwrap());
    candidate.neighbors[7].remote_asn = 65_200.into();
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(replaced.clone(), 0);
    let Ok(outcome) = tokio::time::timeout(Duration::from_secs(1), harness.apply(&candidate)).await
    else {
        panic!(
            "the generation still waits on the RIB after 1 s, with {} member refreshes sent",
            refreshes_sent(&mut held)
        );
    };
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    let hot: Vec<PeerKey> = harness
        .mgr
        .peers
        .keys()
        .filter(|peer| **peer != replaced)
        .cloned()
        .collect();
    assert_eq!(hot.len(), 7);
    for peer in &hot {
        assert_eq!(harness.runtime_config_updates(&peer.address.to_string()), 2);
        assert_eq!(
            session_remove_private_as(&harness, peer),
            Some(RemovePrivateAs::Disabled)
        );
        assert_eq!(
            harness.mgr.peers[peer].transport_config.remove_private_as,
            RemovePrivateAs::Disabled
        );
    }
    let refreshed = answer_refreshes(&mut held).await;
    // A replay already in flight when its member was restored runs again.
    assert!((7..=8).contains(&refreshed.len()), "{refreshed:?}");
    assert_eq!(
        refreshed.into_iter().collect::<BTreeSet<_>>(),
        rib_peers(&harness, &hot)
    );
    harness.shutdown().await;
}

/// Answer every `RefreshPeerOutbound` at once, logging in arrival order the
/// member it names and how many runtime-config updates that member's session
/// had installed when it arrived.
fn log_outbound_refreshes(harness: &mut GenerationHarness) -> Arc<Mutex<Vec<(IpAddr, u32)>>> {
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let counters = harness.counters.clone();
    let log = Arc::new(Mutex::new(Vec::new()));
    let in_task = Arc::clone(&log);
    tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            if let RibUpdate::RefreshPeerOutbound { peer, reply, .. } = update {
                let installs = counters[&peer.addr()]
                    .runtime_config_updates
                    .load(Ordering::SeqCst);
                in_task.lock().unwrap().push((peer.addr(), installs));
                let _ = reply.send(Ok(()));
            } else if downstream.send(update).await.is_err() {
                break;
            }
        }
    });
    log
}

/// A restore queues its own replay: with every refresh answered as it
/// arrives, the forward replays are long done when the unwind restores the
/// prior knobs, so each restored member's last replay must come after its
/// session installed the restore (its second runtime-config update).
#[tokio::test(start_paused = true)]
async fn group_export_knob_reload_unwind_replays_each_member_after_its_restore() {
    let prior = export_knob_group_config(8);
    let mut harness = GenerationHarness::new(&prior);
    let log = log_outbound_refreshes(&mut harness);
    let mut candidate = remove_private_as_candidate(&prior);
    let replaced = key("10.0.1.8".parse().unwrap());
    candidate.neighbors[7].remote_asn = 65_200.into();
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(replaced.clone(), 0);
    let outcome = tokio::time::timeout(Duration::from_secs(5), harness.apply(&candidate))
        .await
        .expect("the generation finishes");
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    // Let the refresher drain.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let log = log.lock().unwrap().clone();
    for peer in harness.mgr.peers.keys().filter(|peer| **peer != replaced) {
        assert_eq!(harness.runtime_config_updates(&peer.address.to_string()), 2);
        let last = log.iter().rev().find(|(addr, _)| *addr == peer.address);
        assert_eq!(
            last.map(|(_, installs)| *installs),
            Some(2),
            "{peer}: its last replay must follow its restore; log {log:?}"
        );
    }
    harness.shutdown().await;
}

/// `SetPeerGroup` takes the same in-place path: the edit and, after a
/// member fails, its rollback both finish before the RIB answers any
/// member's replay, for 8 and 32 members alike.
#[tokio::test(start_paused = true)]
async fn set_peer_group_export_knob_edit_and_rollback_do_not_wait_for_member_refreshes() {
    use rustbgpd_transport::RemovePrivateAs;

    let mut waiting = Vec::new();
    for (members, fail) in [(8_u8, false), (32, false), (8, true), (32, true)] {
        let prior = export_knob_group_config(members);
        let mut harness = GenerationHarness::new(&prior);
        let mut held = hold_outbound_refreshes(&mut harness);
        let peers: Vec<PeerKey> = harness.mgr.peers.keys().cloned().collect();
        let failing = key("10.0.1.4".parse().unwrap());
        if fail {
            harness
                .mgr
                .inject_hot_update_failures
                .insert(failing.clone(), 0);
        }
        let mut definition = super::peer_groups::edge_group_definition(Some(90));
        definition.remove_private_as = Some("all".into());
        let event = rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "edge".to_string(),
            definition,
            ack: None,
        };
        let Ok(result) = tokio::time::timeout(
            Duration::from_secs(1),
            harness.mgr.apply_peer_group_change(event, peers.clone()),
        )
        .await
        else {
            waiting.push(format!(
                "{members} members (failure: {fail}): SetPeerGroup still waits on the RIB \
                 after 1 s, with {} of {members} member refreshes sent",
                refreshes_sent(&mut held)
            ));
            continue;
        };
        let expected = if fail {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("prior peers restored"), "{error}");
            RemovePrivateAs::Disabled
        } else {
            result.unwrap();
            RemovePrivateAs::All
        };
        let mut moved = Vec::new();
        for peer in &peers {
            assert_eq!(
                harness.mgr.peers[peer].transport_config.remove_private_as,
                expected
            );
            if harness.runtime_config_updates(&peer.address.to_string()) > 0 {
                assert_eq!(session_remove_private_as(&harness, peer), Some(expected));
                moved.push(peer.clone());
            }
        }
        if fail {
            assert!(!moved.contains(&failing));
        } else {
            assert_eq!(moved.len(), peers.len());
        }
        let refreshed = answer_refreshes(&mut held).await;
        assert!(
            (moved.len()..=moved.len() + 1).contains(&refreshed.len()),
            "{refreshed:?}"
        );
        assert_eq!(
            refreshed.into_iter().collect::<BTreeSet<_>>(),
            rib_peers(&harness, &moved)
        );
        harness.shutdown().await;
    }
    assert!(waiting.is_empty(), "{waiting:#?}");
}

/// The route-server fixture with a non-strict BFD session to 10.0.0.2: the
/// harness, the sender the BFD actor would hold, and a candidate that moves
/// only the export chain the three neighbors share (one cohort).
fn bfd_walk_fixture() -> (
    RsFixture,
    GenerationHarness,
    crate::bfd_runtime::BfdStateChangeSender,
    Config,
    IpAddr,
) {
    bfd_walk_fixture_with(false, false)
}

/// [`bfd_walk_fixture`] with the session's strict mode chosen for the
/// running configuration and for the candidate.
fn bfd_walk_fixture_with(
    prior_strict: bool,
    candidate_strict: bool,
) -> (
    RsFixture,
    GenerationHarness,
    crate::bfd_runtime::BfdStateChangeSender,
    Config,
    IpAddr,
) {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let with_bfd = |mut config: Config, strict: bool| {
        config.bfd_profiles.push(crate::config::BfdProfileConfig {
            name: "fast".into(),
            min_tx_interval: 300,
            min_rx_interval: 300,
            multiplier: 3,
        });
        config
            .neighbors
            .iter_mut()
            .find(|neighbor| neighbor.address == peer.to_string())
            .unwrap()
            .bfd = Some(crate::config::BfdConfig {
            profile: "fast".into(),
            enabled: true,
            strict,
            multihop: false,
        });
        config
    };
    let fixture = RsFixture::new();
    let prior = with_bfd(fixture.load(), prior_strict);
    let mut harness = GenerationHarness::new(&prior);
    let desired = crate::bfd_runtime::BfdRuntimeConfig::from_config(&prior).unwrap();
    let configured = desired
        .sessions
        .iter()
        .cloned()
        .map(|params| (params.peer, params))
        .collect();
    let (desired_tx, _desired_rx) = tokio::sync::watch::channel(desired);
    let (states, states_rx) = crate::bfd_runtime::state_change_channel();
    harness.mgr = harness
        .mgr
        .with_bfd_coupling(desired_tx, states_rx, configured);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let candidate = with_bfd(fixture.load(), candidate_strict);
    (fixture, harness, states, candidate, peer)
}

/// A genuine transition of `peer`'s accepted BFD session.
fn bfd_transition(
    harness: &GenerationHarness,
    peer: IpAddr,
    state: rustbgpd_bfd::SessionState,
) -> crate::bfd_runtime::BfdStateChange {
    let mut change = if state == rustbgpd_bfd::SessionState::Up {
        up(peer)
    } else {
        down(peer)
    };
    change.revision = harness.mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
    change
}

/// E-1 and E-2, inside a SIGHUP generation: a BFD Down that arrives while
/// the generation's policy walk runs stops the BGP session at the walk's
/// next seam, before its next RIB command. A later unit then fails; the
/// generation ends `FullyCompensated`, the peer is still held, and the BFD
/// Up that follows sends its `Start`.
///
/// LOAD-BEARING: a walk that serves nothing never delivers `BfdDown` (the
/// generation's handler ignores the change); a hold that is not recorded as
/// a prior one is dropped by the abort, and the Up then owes no `Start` to a
/// session that was told `BfdDown`.
#[tokio::test]
async fn bfd_down_during_a_generation_is_served_and_survives_its_abort() {
    let (_fixture, mut harness, states, candidate, peer) = bfd_walk_fixture();
    let prior = harness.mgr.current_config.clone();
    // Targets are walked in address order: the trigger before the failure.
    let trigger: IpAddr = "10.0.0.9".parse().unwrap();
    let failing: IpAddr = "2001:db8::3".parse().unwrap();

    let injected = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let (seen, stopped) = (Arc::clone(&injected), Arc::clone(&harness.counters[&peer]));
    let relay = tokio::spawn(async move {
        let mut served_before_next_command = None;
        while let Some(update) = rx.recv().await {
            // The walk cannot pass a command this relay has not forwarded.
            if seen.load(Ordering::SeqCst) && served_before_next_command.is_none() {
                let mut served = false;
                for _ in 0..200 {
                    served = stopped.bfd_downs.load(Ordering::SeqCst) == 1;
                    if served {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                served_before_next_command = Some(served);
            }
            if downstream.send(update).await.is_err() {
                break;
            }
        }
        served_before_next_command
    });
    let change = bfd_transition(&harness, peer, rustbgpd_bfd::SessionState::Down);
    let hook_states = states.clone();
    *harness.counters[&trigger].on_export_install.lock().unwrap() = Some(Box::new(move |_| {
        hook_states.send(change);
        injected.store(true, Ordering::SeqCst);
    }));
    harness.counters[&failing]
        .reject_export_updates
        .store(1, Ordering::SeqCst);

    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    assert_eq!(harness.counters[&peer].bfd_downs.load(Ordering::SeqCst), 1);
    assert!(
        harness.mgr.bfd_withholding(&peer),
        "the aborted generation keeps the hold a real Down took"
    );
    assert_eq!(harness.counters[&peer].starts.load(Ordering::SeqCst), 0);

    states.send(bfd_transition(
        &harness,
        peer,
        rustbgpd_bfd::SessionState::Up,
    ));
    let change = PeerManager::receive_bfd_state_change(&mut harness.mgr.bfd_coupling).await;
    harness.mgr.handle_bfd_state_change(change).await;
    wait_counter(&harness.counters[&peer].starts, 1).await;
    assert!(!harness.mgr.bfd_withholding(&peer));

    harness.shutdown().await;
    assert_eq!(relay.await.unwrap(), Some(true));
}

/// E-2: a BFD Up that arrives during a generation waits for the generation
/// to end. The held session is not started inside it, the change stays
/// queued, and the run loop's handler releases the hold afterwards.
///
/// LOAD-BEARING: a seam that takes every queued change consumes the Up
/// inside the generation, whose handler ignores it, and the hold is never
/// released.
#[tokio::test]
async fn bfd_up_during_a_generation_waits_for_the_generation_to_end() {
    let (_fixture, mut harness, states, candidate, peer) = bfd_walk_fixture();
    // Targets are walked in address order: the trigger before the failure.
    let trigger: IpAddr = "10.0.0.9".parse().unwrap();
    let failing: IpAddr = "2001:db8::3".parse().unwrap();
    let down = bfd_transition(&harness, peer, rustbgpd_bfd::SessionState::Down);
    harness.mgr.handle_bfd_state_change(down).await;
    assert!(harness.mgr.bfd_withholding(&peer));

    let change = bfd_transition(&harness, peer, rustbgpd_bfd::SessionState::Up);
    let hook_states = states.clone();
    *harness.counters[&trigger].on_export_install.lock().unwrap() =
        Some(Box::new(move |_| hook_states.send(change)));
    harness.counters[&failing]
        .reject_export_updates
        .store(1, Ordering::SeqCst);
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert!(harness.mgr.bfd_withholding(&peer));

    let queued = tokio::time::timeout(
        Duration::from_secs(5),
        PeerManager::receive_bfd_state_change(&mut harness.mgr.bfd_coupling),
    )
    .await
    .expect("the Up is still queued after the generation");
    assert_eq!(queued.state, rustbgpd_bfd::SessionState::Up);
    assert_eq!(harness.counters[&peer].starts.load(Ordering::SeqCst), 0);
    harness.mgr.handle_bfd_state_change(queued).await;
    wait_counter(&harness.counters[&peer].starts, 1).await;
    assert!(!harness.mgr.bfd_withholding(&peer));
    harness.shutdown().await;
}

/// Point `peer`'s sessions at a local listener, so a `Start` shows as a
/// connection, and report its session task ended while `trigger`'s session
/// installs the walk's export chain: the notice is queued before that
/// install is acknowledged, so the walk's next seam replaces the session.
/// Returns the listener and the reported session.
async fn crash_at_walk_seam(
    harness: &mut GenerationHarness,
    peer: IpAddr,
    trigger: IpAddr,
) -> (TcpListener, u64) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let session_id = harness.mgr.peers[&key(peer)].session_id();
    let managed = harness.mgr.peers.get_mut(&key(peer)).unwrap();
    managed.transport_config.remote_addr = listener.local_addr().unwrap();
    let notices = harness.mgr.session_notify_tx.clone();
    *harness.counters[&trigger].on_export_install.lock().unwrap() = Some(Box::new(move |_| {
        notices
            .send(SessionNotification::TaskExited {
                session_id,
                role: rustbgpd_transport::SessionRole::Primary,
                peer_addr: peer,
                cause: "ended".into(),
            })
            .unwrap();
    }));
    (listener, session_id)
}

/// The state of `peer`'s session, read after every command sent before.
async fn session_state(harness: &GenerationHarness, peer: IpAddr) -> SessionState {
    harness.mgr.peers[&key(peer)]
        .handle()
        .query_state_timeout(Duration::from_secs(5))
        .await
        .expect("the session answers")
        .fsm_state
}

async fn dials(listener: &TcpListener) -> bool {
    tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .is_ok()
}

/// A static peer's session task ends during the walk of a generation whose
/// candidate makes the peer strict, so the replacement is withheld. A later
/// unit fails and the generation ends `FullyCompensated`. The running
/// configuration never held the peer: the abort sends the `Start` the hold
/// withheld. A peer the running configuration makes strict stays held, and
/// the BFD Up that follows sends its `Start`.
///
/// LOAD-BEARING: an abort that only drops the candidate's hold leaves the
/// peer enabled, not held and Idle, and no later BFD event starts it.
#[tokio::test]
async fn abort_starts_the_crash_replacement_its_candidate_withheld() {
    for prior_strict in [false, true] {
        let (_fixture, mut harness, states, candidate, peer) =
            bfd_walk_fixture_with(prior_strict, true);
        // Targets are walked in address order: the trigger before the failure.
        let trigger: IpAddr = "10.0.0.9".parse().unwrap();
        let failing: IpAddr = "2001:db8::3".parse().unwrap();
        let (listener, crashed) = crash_at_walk_seam(&mut harness, peer, trigger).await;
        harness.counters[&failing]
            .reject_export_updates
            .store(1, Ordering::SeqCst);

        let outcome = harness.apply(&candidate).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{outcome:?}"
        );
        assert_ne!(
            harness.mgr.peers[&key(peer)].session_id(),
            crashed,
            "the session was replaced inside the generation"
        );
        assert_eq!(harness.mgr.bfd_withholding(&peer), prior_strict);
        if prior_strict {
            assert_eq!(session_state(&harness, peer).await, SessionState::Idle);
            states.send(bfd_transition(
                &harness,
                peer,
                rustbgpd_bfd::SessionState::Up,
            ));
            let change = PeerManager::receive_bfd_state_change(&mut harness.mgr.bfd_coupling).await;
            harness.mgr.handle_bfd_state_change(change).await;
            assert!(!harness.mgr.bfd_withholding(&peer));
        }
        assert!(
            dials(&listener).await,
            "prior_strict={prior_strict}: the replacement was never started"
        );
        harness.shutdown().await;
    }
}

/// The commit of the same generation keeps the replacement held: it is not
/// started inside the generation, the commit's Down acknowledgement leaves
/// it Idle, and the BFD Up that follows sends its one `Start`.
///
/// LOAD-BEARING: a replacement started from the running configuration dials
/// inside the generation, and the commit then has to stop it again.
#[tokio::test]
async fn commit_keeps_the_crash_replacement_held_until_bfd_up() {
    let (_fixture, mut harness, states, candidate, peer) = bfd_walk_fixture_with(false, true);
    let trigger: IpAddr = "10.0.0.9".parse().unwrap();
    let (listener, crashed) = crash_at_walk_seam(&mut harness, peer, trigger).await;
    let listener = Arc::new(listener);
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    harness.mgr = harness.mgr.with_bfd_reload(reload_tx);
    let commit_listener = Arc::clone(&listener);
    let actor = tokio::spawn(async move {
        let mut dialed_before_commit = false;
        while let Some(command) = reload_rx.recv().await {
            // The generation is settled up to its BFD commit here.
            dialed_before_commit |=
                tokio::time::timeout(Duration::from_millis(200), commit_listener.accept())
                    .await
                    .is_ok();
            // Every desired session re-reports its level: Down.
            let acks = command
                .desired
                .sessions
                .iter()
                .map(|params| {
                    let mut ack = down(params.peer);
                    ack.revision = params.revision;
                    ack.previous = None;
                    ack
                })
                .collect();
            let _ = command.reply.send(acks);
        }
        dialed_before_commit
    });

    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_ne!(harness.mgr.peers[&key(peer)].session_id(), crashed);
    assert!(harness.mgr.bfd_should_withhold(&key(peer)));
    assert!(harness.mgr.bfd_withholding(&peer));
    assert_eq!(session_state(&harness, peer).await, SessionState::Idle);

    states.send(bfd_transition(
        &harness,
        peer,
        rustbgpd_bfd::SessionState::Up,
    ));
    let change = PeerManager::receive_bfd_state_change(&mut harness.mgr.bfd_coupling).await;
    harness.mgr.handle_bfd_state_change(change).await;
    assert!(!harness.mgr.bfd_withholding(&peer));
    assert!(dials(&listener).await, "the BFD Up starts the replacement");

    harness.shutdown().await;
    assert!(
        !actor.await.unwrap(),
        "the replacement was started inside the generation"
    );
}

mod dataset_export_marker;
mod export_holds;
mod native_batches;
mod scoped_honor_isolation;

/// The reload prior restore: a generation whose member replacement landed
/// and whose later addition fails replays the member's prior, and that puts
/// back the countdown the replacement canceled, with its original generation
/// and deadline.
#[tokio::test(start_paused = true)]
async fn failed_generation_restores_a_replaced_members_restart_countdown() {
    let fixture = RsFixture::new();
    let base = fixture.base_toml().replace(
        "max_prefixes = 1000\n",
        "max_prefixes = 1000\nmax_prefix_restart_seconds = 30\n",
    );
    fixture.write_toml(&base);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let member = key("10.0.0.2".parse().unwrap());
    harness.mgr.peers.get_mut(&member).unwrap().enabled = false;
    assert!(harness.mgr.install_max_prefix_latch(
        member.clone(),
        0,
        "max-prefix".to_string(),
        Some(30)
    ));
    let generation = harness.mgr.max_prefix_latches[&member].generation;
    let deadline = harness.mgr.max_prefix_latches[&member].deadline.unwrap();
    // The member's own session-bound edit replaces it (disabled, so it does
    // not start); the added neighbor's session then fails to start.
    fixture.write_toml(&format!(
        "{}\n[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n",
        base.replace("remote_asn = 65002", "remote_asn = 65012")
    ));
    let candidate = fixture.load();
    harness.mgr.fail_next_peer_start = true;

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("add 10.0.0.50"), "{error}");

    assert_eq!(harness.mgr.peers[&member].remote_asn, 65002);
    assert!(!harness.mgr.peers[&member].enabled);
    let latch = &harness.mgr.max_prefix_latches[&member];
    assert_eq!(latch.generation, generation, "{error}");
    assert_eq!(latch.deadline, Some(deadline), "{error}");
    tokio::time::advance(deadline - Duration::from_millis(1) - tokio::time::Instant::now()).await;
    harness.mgr.handle_due_max_prefix_restarts().await;
    assert!(
        !harness.mgr.peers[&member].enabled,
        "fired before its deadline"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    harness.mgr.handle_due_max_prefix_restarts().await;
    assert!(harness.mgr.peers[&member].enabled);
    assert!(!harness.mgr.max_prefix_latches.contains_key(&member));
    harness.shutdown().await;
}

/// Contents went in place and one replaced member's rollback fails, so its
/// session keeps the candidate chain until the daemon exits. The contents
/// stay with it: beside the prior ones it would accept a prefix that both
/// configurations deny. The member that did return keeps the prior contents.
#[tokio::test]
async fn a_failed_session_rollback_keeps_the_contents_its_chain_was_loaded_with() {
    const RPOL: &str = "dataset prefix-set primary
policy outside { term listed { if route.prefix in primary { reject } } term rest { accept } }
policy inside { term listed { if route.prefix in primary { accept } } term rest { reject } }";
    let fixture = RsFixture::new();
    std::fs::write(fixture.dir.path().join("members.rpol"), RPOL).unwrap();
    let write = |list: &str, chain: &str, added: &str| {
        std::fs::write(fixture.dir.path().join("primary.list"), list).unwrap();
        let toml = fixture
            .base_toml()
            .replace("export_policy_chain = [\"members-out\"]\n", "")
            .replace(
                "[peer_groups.members]\n",
                &format!(
                    "[policy.datasets.primary]\npath = \"primary.list\"\n\
                     [peer_groups.members]\nimport_policy_chain = [\"{chain}\"]\n"
                ),
            )
            .replace(
                "hold_time = 180\n",
                "hold_time = 180\nimport_policy_chain = [\"outside\"]\n",
            );
        fixture.write_toml(&format!("{toml}{added}"));
    };
    write("203.0.113.0/24", "outside", "");
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("primary").unwrap());
    let prior_contents = live.pin().data.clone();
    let mut harness = GenerationHarness::new(&prior);
    let [failed, restored, kept] =
        ["10.0.0.2", "2001:db8::3", "10.0.0.9"].map(|peer| key(peer.parse().unwrap()));
    // Disabled members are replaced without a start, so the start that fails
    // is the added neighbor's.
    for peer in [&failed, &restored] {
        harness.mgr.peers.get_mut(peer).unwrap().enabled = false;
    }
    harness.mgr.fail_next_peer_start = true;
    // Its replacement succeeds and putting it back does not.
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(failed.clone(), 1);
    write(
        "198.51.100.0/24",
        "inside",
        "[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n",
    );
    let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
    std::fs::write(
        &fixture.config_path,
        toml.replace("hold_time = 90", "hold_time = 60"),
    )
    .unwrap();
    let (candidate, actions, datasets) = prepare_condition_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, datasets),
    )
    .await;
    let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("add 10.0.0.50"), "{error}");
    assert!(error.contains("10.0.0.2"), "{error}");
    assert!(!error.contains("2001:db8::3"), "{error}");

    let mut route = sample_route();
    route.prefix = Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(203, 0, 113, 0),
        24,
    )));
    // Only the member whose policy did not change may accept the prefix.
    let action = |harness: &GenerationHarness, peer: &PeerKey| {
        let import = harness.mgr.peers[peer].import_policy.as_ref().unwrap();
        import.compiled().evaluate(&route).action
    };
    assert_eq!(live.pin().generation, 2, "published once, never restored");
    assert_eq!(action(&harness, &failed), PolicyAction::Deny);
    assert_eq!(action(&harness, &restored), PolicyAction::Deny);
    assert_eq!(action(&harness, &kept), PolicyAction::Permit);
    assert!(harness.mgr.conditional_reconcile_fenced);
    // What restoring them would have allowed.
    let _ = live.refresh(prior_contents);
    assert_eq!(action(&harness, &failed), PolicyAction::Permit);
    harness.shutdown().await;
}

/// The same without a dataset: the session left on the candidate's settings
/// keeps the candidate policy too, and so do the sessions still running it.
#[tokio::test]
async fn a_failed_session_rollback_keeps_the_candidate_policy() {
    let fixture = RsFixture::new();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let failed = key("10.0.0.2".parse().unwrap());
    let restored = key("2001:db8::3".parse().unwrap());
    for peer in [&failed, &restored] {
        harness.mgr.peers.get_mut(peer).unwrap().enabled = false;
    }
    harness.mgr.fail_next_peer_start = true;
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(failed.clone(), 1);
    fixture.compound_candidate();
    let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
    let added = "[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n";
    std::fs::write(&fixture.config_path, format!("{toml}{added}")).unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.peers[&failed].remote_asn, 65012);
    assert_eq!(harness.export_med("10.0.0.2"), Some(20));
    assert_eq!(harness.export_med("10.0.0.9"), Some(20));
    assert_eq!(harness.mgr.peers[&restored].hold_time, Some(90));
    assert_eq!(harness.export_med("2001:db8::3"), Some(10));
    harness.shutdown().await;
}

/// A failed generation that cleared a latched member's `admin_down` in place
/// replays the member's prior: the key comes back, and the max-prefix latch
/// (generation and deadline) and the crash record are as they were.
#[tokio::test(start_paused = true)]
async fn failed_generation_restores_a_held_members_admin_down_and_keeps_its_incidents() {
    use super::session_crash::{crash_primary, install_crashing_primary};

    let fixture = RsFixture::new();
    let base = fixture
        .base_toml()
        .replace(
            "max_prefixes = 1000\n",
            "max_prefixes = 1000\nmax_prefix_restart_seconds = 30\n",
        )
        .replace(
            "remote_asn = 65002\n",
            "remote_asn = 65002\nadmin_down = true\n",
        );
    fixture.write_toml(&base);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let member = key("10.0.0.2".parse().unwrap());
    // The harness installs sessions directly; record the configured key.
    harness.mgr.peers.get_mut(&member).unwrap().admin_down = Some(String::new());
    let trigger = install_crashing_primary(&mut harness.mgr, &member);
    crash_primary(&mut harness.mgr, trigger).await;
    let crash = harness
        .mgr
        .session_crash_error(&member)
        .map(|(error, latched)| (error.to_string(), latched));
    assert!(matches!(&crash, Some((_, false))), "{crash:?}");
    harness.mgr.peers.get_mut(&member).unwrap().enabled = false;
    assert!(harness.mgr.install_max_prefix_latch(
        member.clone(),
        0,
        "max-prefix".to_string(),
        Some(30)
    ));
    let generation = harness.mgr.max_prefix_latches[&member].generation;
    let deadline = harness.mgr.max_prefix_latches[&member].deadline.unwrap();
    // The clear is hot; the added neighbor's session then fails to start.
    fixture.write_toml(&format!(
        "{}\n[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n",
        base.replace("admin_down = true\n", "")
    ));
    let candidate = fixture.load();
    harness.mgr.fail_next_peer_start = true;

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("add 10.0.0.50"), "{error}");

    let managed = &harness.mgr.peers[&member];
    assert!(managed.admin_down.is_some(), "the key is restored");
    assert!(!managed.enabled);
    let latch = &harness.mgr.max_prefix_latches[&member];
    assert_eq!(latch.generation, generation, "{error}");
    assert_eq!(latch.deadline, Some(deadline), "{error}");
    assert_eq!(
        harness
            .mgr
            .session_crash_error(&member)
            .map(|(error, latched)| (error.to_string(), latched)),
        crash
    );
    harness.shutdown().await;
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end sequential TOML-to-rpol reload test keeps fixture, harness, and evaluation assertions together"
)]
async fn run_sequential_toml_to_rpol_migration(use_global_chain: bool) {
    use crate::config::AcceptedConfigSnapshot;
    use crate::reload::{
        HonorRedrive, SighupCompletion, SighupReloadOutcome, SighupReloadPlan,
        reload_config_with_tcp_ao,
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("config.toml");
    let rpol_path = dir.path().join("foo.rpol");

    let global_chain_line = if use_global_chain {
        "import_chain = [\"foo\", \"bar\"]\n"
    } else {
        ""
    };
    let group_chain_line = if use_global_chain {
        ""
    } else {
        "import_policy_chain = [\"foo\", \"bar\"]\n"
    };

    let prior_toml = format!(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
{global_chain_line}
[policy.neighbor_sets.old-set]
addresses = ["10.0.0.2"]

[policy.definitions.foo]
default_action = "permit"

[[policy.definitions.foo.statements]]
match_neighbor_set = "old-set"
action = "permit"
set_local_pref = 200

[policy.definitions.bar]
default_action = "permit"

[[policy.definitions.bar.statements]]
prefix = "192.0.2.0/24"
action = "permit"
set_med = 20

[peer_groups.G]
{group_chain_line}hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "G"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
admin_down = true
md5_password = "old-secret"
"#
    );
    std::fs::write(&config_path, &prior_toml).unwrap();
    let prior_snapshot = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
    let prior = prior_snapshot.config();

    std::fs::write(
        &rpol_path,
        "policy foo {\n  term set-lp { set local-pref 300; accept }\n}\n\
         policy bar {\n  term set-med { set med 30; accept }\n}\n",
    )
    .unwrap();
    let candidate_toml = format!(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["foo.rpol"]
{global_chain_line}
[peer_groups.G]
{group_chain_line}hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "G"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
admin_down = true
md5_password = "new-secret"
"#
    );
    std::fs::write(&config_path, &candidate_toml).unwrap();
    let candidate_snapshot = Arc::new(
        AcceptedConfigSnapshot::load_for_reload(
            &config_path,
            &prior_snapshot,
            &prior.policy.dataset_bindings,
        )
        .unwrap(),
    );
    let diff = crate::config::diff_config(&prior, candidate_snapshot.config_ref());
    assert!(
        matches!(
            diff.sighup_route,
            crate::config::SighupReloadRoute::Sequential { .. }
        ),
        "md5_password edit must select the sequential route, got {:?}",
        diff.sighup_route
    );

    let mut harness = GenerationHarness::new(&prior);
    let member_ip: IpAddr = "10.0.0.2".parse().unwrap();
    let sample_ctx = rustbgpd_policy::RouteContext {
        prefix: Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            "192.0.2.0".parse().unwrap(),
            24,
        ))),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: Some(member_ip),
        peer_asn: Some(65002),
        peer_group: Some("G"),
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    let initial_eval = harness.mgr.peers[&key(member_ip)]
        .import_policy
        .as_ref()
        .expect("member starts with TOML import policy")
        .evaluate(&sample_ctx);
    assert_eq!(initial_eval.modifications.set_local_pref, Some(200));
    assert_eq!(initial_eval.modifications.set_med, Some(20));

    let member_counters = Arc::clone(&harness.counters[&member_ip]);
    let (pm_tx, pm_rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    harness.mgr.rx = pm_rx;
    harness.mgr.internal_rx = Some(internal_rx);
    let rib_task = harness.rib;
    let manager_task = tokio::spawn(harness.mgr.run());

    let (accept_tx, _accept_rx) = mpsc::channel(1);
    let listener = rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
        .await
        .unwrap();
    let listener_handle = listener.tcp_ao_rotation_handle();
    let listener_task = tokio::spawn(listener.run());

    let outcome = Box::pin(reload_config_with_tcp_ao(
        SighupReloadPlan {
            baseline_runtime: prior.clone(),
            desired: candidate_snapshot,
            honor_redrive: HonorRedrive::default(),
            running_cluster_id: None,
        },
        None,
        None,
        &pm_tx,
        Some(&internal_tx),
        None,
        None,
        None,
        Some(&listener_handle),
        None,
    ))
    .await;

    listener_task.abort();
    manager_task.abort();
    rib_task.abort();

    let SighupReloadOutcome::Acknowledged(authority) = outcome else {
        panic!("expected Acknowledged reload, got {outcome:?}");
    };
    assert!(
        matches!(authority.completion, SighupCompletion::Complete),
        "sequential TOML->rpol migration must complete cleanly, got {:?}",
        authority.completion
    );
    for name in ["foo", "bar"] {
        assert!(
            !authority.runtime.policy.definitions.contains_key(name),
            "TOML policy {name} must be removed from adopted runtime config"
        );
        assert!(
            authority.runtime.policy.rpol.policies.contains_key(name),
            "rpol policy {name} must be present in adopted runtime config"
        );
    }
    assert!(
        !authority
            .runtime
            .policy
            .neighbor_sets
            .contains_key("old-set"),
        "retired neighbor set old-set must be removed from adopted runtime config"
    );

    let after_eval = member_counters
        .installed_import
        .lock()
        .unwrap()
        .as_ref()
        .expect("member retains an import policy after migration")
        .evaluate(&sample_ctx);
    assert_eq!(
        after_eval.modifications.set_local_pref,
        Some(300),
        "live member must evaluate the new .rpol foo policy, not the retired TOML definition"
    );
    assert_eq!(
        after_eval.modifications.set_med,
        Some(30),
        "live member must evaluate the new .rpol bar policy, not the retired TOML definition"
    );
}

#[tokio::test]
async fn sequential_reload_migrating_peer_group_policy_from_toml_to_rpol_completes_on_rpol() {
    run_sequential_toml_to_rpol_migration(false).await;
}

#[tokio::test]
async fn sequential_reload_migrating_global_chain_policy_from_toml_to_rpol_completes_on_rpol() {
    run_sequential_toml_to_rpol_migration(true).await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "ordered migration-delete-then-dynamic-accept test keeps fixture, step ack, and inbound check together"
)]
async fn dynamic_peer_accepted_between_migrated_delete_and_adoption_gets_rpol_policy() {
    use crate::config::AcceptedConfigSnapshot;
    use crate::policy_admin::CatalogKind;
    use crate::reload::scoped_honor::delete_once;

    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("config.toml");
    let rpol_path = dir.path().join("foo.rpol");

    let prior_toml = r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy.definitions.foo]
default_action = "permit"

[[policy.definitions.foo.statements]]
prefix = "192.0.2.0/24"
action = "permit"
set_local_pref = 200

[peer_groups.G]
import_policy_chain = ["foo"]
hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "G"

[[dynamic_neighbors]]
prefix = "10.1.0.0/24"
peer_group = "G"
remote_asn = 65010
"#;
    std::fs::write(&config_path, prior_toml).unwrap();
    let prior_snapshot = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
    let mut working = prior_snapshot.config();

    std::fs::write(
        &rpol_path,
        "policy foo {\n  term set-lp { set local-pref 300; accept }\n}\n",
    )
    .unwrap();
    let rpol_only_toml = format!(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [policy]\nrpol_files = [{:?}]\n",
        rpol_path.display().to_string()
    );
    let rpol_cfg =
        Config::load_toml_with_diagnostics_at(&rpol_only_toml, "rpol.toml", Some(dir.path()))
            .unwrap();

    let mut harness = GenerationHarness::new(&working);
    // Step 1 of the sequential reload: sync the .rpol policy set while the TOML
    // definition is still present.
    let sync_outcome = harness
        .mgr
        .sync_rpol_policies_owned(rpol_cfg.policy.rpol_snapshot())
        .await;
    assert!(
        matches!(sync_outcome, OwnedCatalogMutationOutcome::Success),
        "rpol sync must succeed: {sync_outcome:?}"
    );
    working.policy.adopt_rpol(rpol_cfg.policy.rpol_snapshot());

    // Step 7: acknowledge the TOML policy deletion, BEFORE adopt_sighup_catalog.
    let deleted = Box::pin(delete_once(
        &mut working,
        CatalogKind::Policy,
        "foo",
        async |input| Box::pin(harness.mgr.sequential_catalog_delete(input)).await,
    ))
    .await
    .expect("migrated TOML delete must be acknowledged");

    // Immediately after the delete ack and before adoption, accept a dynamic
    // peer in group G. It must resolve against the .rpol policy, not the
    // retired TOML definition.
    let dynamic_ip: IpAddr = "10.1.0.5".parse().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_fut = tokio::net::TcpStream::connect(addr);
    let accept_fut = listener.accept();
    let (_client, (server, _)) = tokio::try_join!(client_fut, accept_fut).unwrap();
    harness
        .mgr
        .handle_inbound(
            server,
            std::net::SocketAddr::new(dynamic_ip, 40000),
            None,
            None,
        )
        .await;

    let sample_ctx = rustbgpd_policy::RouteContext {
        prefix: Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            "192.0.2.0".parse().unwrap(),
            24,
        ))),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: Some(dynamic_ip),
        peer_asn: Some(65010),
        peer_group: Some("G"),
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    let dynamic_key = key(dynamic_ip);
    let eval = harness.mgr.peers[&dynamic_key]
        .import_policy
        .as_ref()
        .expect("dynamic peer must inherit group G's import policy")
        .evaluate(&sample_ctx);
    assert_eq!(
        eval.modifications.set_local_pref,
        Some(300),
        "dynamic peer accepted before final adoption must get the .rpol policy"
    );

    harness.mgr.adopt_sighup_catalog(working, vec![deleted]);
    harness.shutdown().await;
}

/// A dataset-only reload re-observes the conditions that read the swapped
/// dataset. With the RIB's queue full for longer than `RIB_REPLY_TIMEOUT`
/// at that step, the request waits for room: the reload applies instead of
/// ending as `CompensationAmbiguous`.
#[tokio::test(start_paused = true)]
async fn dataset_reload_reobserve_waits_over_a_full_rib_queue() {
    let fixture = RsFixture::new();
    write_condition_dataset_fixture(&fixture, "198.51.100.0/24\n", 65009);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    inject_condition_route(&harness).await;
    // Fill the sole slot before the capture, then again before allowing
    // re-observation to start. Both must wait for room.
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(1);
    let fill = |tx: &mpsc::Sender<RibUpdate>| {
        let (reply, _) = oneshot::channel();
        tx.try_send(RibUpdate::QueryConditionalAdvertisements { reply })
            .unwrap();
    };
    fill(&tx);
    let relay_tx = std::mem::replace(&mut harness.mgr.rib_tx, tx.clone());
    let interposer = tokio::spawn(async move {
        tokio::time::sleep(RIB_REPLY_TIMEOUT + Duration::from_secs(1)).await;
        relay_tx.send(rx.recv().await.unwrap()).await.unwrap();
        let capture = rx.recv().await.unwrap();
        assert!(
            matches!(&capture, RibUpdate::ReobserveConditionalAdvertisements { datasets, .. } if datasets.is_empty())
        );
        relay_tx.send(capture).await.unwrap();
        let invalidation = rx.recv().await.unwrap();
        assert!(
            matches!(&invalidation, RibUpdate::ReevaluatePeerExportPolicies { peers, .. } if peers.is_empty())
        );
        fill(&tx);
        drop(tx);
        relay_tx.send(invalidation).await.unwrap();
        tokio::time::sleep(RIB_REPLY_TIMEOUT + Duration::from_secs(1)).await;
        while let Some(command) = rx.recv().await {
            if relay_tx.send(command).await.is_err() {
                break;
            }
        }
    });
    write_condition_dataset_fixture(&fixture, "203.0.113.0/24\n", 65009);
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(
        conditional_log(&log).contains(&"reobserve".to_string()),
        "the re-observation reached the RIB: {:?}",
        conditional_log(&log)
    );
    interposer.abort();
    relay.abort();
}

/// A failed reload generation that removed a max-prefix-latched
/// neighbor (also holding a crash record) must restore both the latch (with
/// original generation, deadline, error, next deadline, and metric) and the
/// crash record, and fire exactly one automatic restart at the deadline.
#[tokio::test(start_paused = true)]
async fn failed_generation_restores_a_removed_members_max_prefix_latch_and_crash_record() {
    use super::session_crash::{crash_primary, install_crashing_primary};

    let fixture = RsFixture::new();
    let base = fixture.base_toml().replace(
        "max_prefixes = 1000\n",
        "max_prefixes = 1000\nmax_prefix_restart_seconds = 30\n",
    );
    fixture.write_toml(&base);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let member = key("10.0.0.2".parse().unwrap());
    let trigger = install_crashing_primary(&mut harness.mgr, &member);
    crash_primary(&mut harness.mgr, trigger).await;
    let crash = harness
        .mgr
        .session_crash_error(&member)
        .map(|(error, latched)| (error.to_string(), latched));
    assert!(matches!(&crash, Some((_, false))), "{crash:?}");
    harness.mgr.peers.get_mut(&member).unwrap().enabled = false;
    assert!(harness.mgr.install_max_prefix_latch(
        member.clone(),
        0,
        "max-prefix limit exceeded".to_string(),
        Some(30),
    ));
    let generation = harness.mgr.max_prefix_latches[&member].generation;
    let deadline = harness.mgr.max_prefix_latches[&member].deadline.unwrap();

    // Remove 10.0.0.2 and add 10.0.0.50 whose session fails to start.
    let without_member = base.replace(
        "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"members\"\n",
        "",
    );
    fixture.write_toml(&format!(
        "{without_member}\n[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n"
    ));
    let candidate = fixture.load();
    harness.mgr.fail_next_peer_start = true;

    let outcome = harness.apply(&candidate).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("add 10.0.0.50"), "{error}");

    assert!(!harness.mgr.peers[&member].enabled);
    let latch = harness
        .mgr
        .max_prefix_latches
        .get(&member)
        .expect("removed member's max-prefix latch must be restored on rollback");
    assert_eq!(latch.generation, generation);
    assert_eq!(latch.deadline, Some(deadline));
    assert_eq!(latch.error, "max-prefix limit exceeded");
    assert_eq!(harness.mgr.next_max_prefix_restart_deadline, Some(deadline));
    assert_eq!(
        peer_identity_gauge(
            &harness.mgr.metrics,
            "bgp_max_prefix_latched",
            "10.0.0.2",
            ""
        ),
        Some(1.0)
    );
    assert_eq!(
        harness
            .mgr
            .session_crash_error(&member)
            .map(|(error, latched)| (error.to_string(), latched)),
        crash,
        "removed member's crash record must be restored on rollback"
    );

    tokio::time::advance(deadline - Duration::from_millis(1) - tokio::time::Instant::now()).await;
    harness.mgr.handle_due_max_prefix_restarts().await;
    assert!(!harness.mgr.peers[&member].enabled, "fired before deadline");

    tokio::time::advance(Duration::from_millis(1)).await;
    harness.mgr.handle_due_max_prefix_restarts().await;
    assert!(harness.mgr.peers[&member].enabled);
    assert!(!harness.mgr.max_prefix_latches.contains_key(&member));
    assert_eq!(harness.mgr.next_max_prefix_restart_deadline, None);
    assert_eq!(
        peer_identity_gauge(
            &harness.mgr.metrics,
            "bgp_max_prefix_latched",
            "10.0.0.2",
            ""
        ),
        Some(0.0)
    );
    harness.shutdown().await;
}

/// A rolled-back removal keeps a crash-latched peer disabled with its crash
/// record and gauge; a later successful removal clears the latch, the crash
/// record, and the gauge.
#[tokio::test(start_paused = true)]
async fn failed_generation_restores_crash_latched_removed_member_and_commit_clears_it() {
    use super::session_crash::{SESSION_CRASH_LATCH, crash_primary, install_crashing_primary};

    let fixture = RsFixture::new();
    let base = fixture.base_toml().replace(
        "max_prefixes = 1000\n",
        "max_prefixes = 1000\nmax_prefix_restart_seconds = 30\n",
    );
    fixture.write_toml(&base);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let member = key("10.0.0.2".parse().unwrap());
    for _ in 0..SESSION_CRASH_LATCH {
        let trigger = install_crashing_primary(&mut harness.mgr, &member);
        crash_primary(&mut harness.mgr, trigger).await;
    }
    assert!(harness.mgr.session_crash_latched(&member));
    assert!(!harness.mgr.peers[&member].enabled);
    let crash = harness
        .mgr
        .session_crash_error(&member)
        .map(|(error, latched)| (error.to_string(), latched));
    assert!(matches!(&crash, Some((_, true))), "{crash:?}");

    let without_member = base.replace(
        "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"members\"\n",
        "",
    );
    fixture.write_toml(&format!(
        "{without_member}\n[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n"
    ));
    let failing = fixture.load();
    harness.mgr.fail_next_peer_start = true;

    let outcome = harness.apply(&failing).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert!(!harness.mgr.peers[&member].enabled);
    assert!(harness.mgr.session_crash_latched(&member));
    assert_eq!(
        harness
            .mgr
            .session_crash_error(&member)
            .map(|(error, latched)| (error.to_string(), latched)),
        crash
    );
    assert_eq!(
        peer_identity_gauge(
            &harness.mgr.metrics,
            "bgp_session_crash_latched",
            "10.0.0.2",
            ""
        ),
        Some(1.0)
    );

    // Also install a max-prefix latch and then commit the removal for good:
    // both incident maps and the latched gauges must be gone.
    assert!(harness.mgr.install_max_prefix_latch(
        member.clone(),
        0,
        "max-prefix".to_string(),
        Some(30),
    ));
    fixture.write_toml(&without_member);
    let committed = fixture.load();
    let outcome = harness.apply(&committed).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(!harness.mgr.peers.contains_key(&member));
    assert!(!harness.mgr.max_prefix_latches.contains_key(&member));
    assert!(!harness.mgr.session_crash_latched(&member));
    assert_eq!(harness.mgr.session_crash_error(&member), None);
    assert_eq!(harness.mgr.next_max_prefix_restart_deadline, None);
    assert_eq!(
        peer_identity_gauge(
            &harness.mgr.metrics,
            "bgp_max_prefix_latched",
            "10.0.0.2",
            ""
        ),
        None
    );
    assert_eq!(
        peer_identity_gauge(
            &harness.mgr.metrics,
            "bgp_session_crash_latched",
            "10.0.0.2",
            ""
        ),
        None
    );
    harness.shutdown().await;
}

/// Two edge cases of a reload rollback that re-adds a latched neighbor:
/// (a) when the restart deadline passes while the reload is still running,
/// rollback puts the overdue deadline back and the peer restarts once;
/// (b) when the rollback itself fails after re-adding the removed peer, the
/// generation reports `CompensationAmbiguous` (never `FullyCompensated`).
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "overdue-deadline and rollback-failure assertions share one paused-time reload harness"
)]
async fn failed_generation_handles_overdue_deadline_and_rollback_failure_honestly() {
    let fixture = RsFixture::new();
    let base = fixture.base_toml().replace(
        "max_prefixes = 1000\n",
        "max_prefixes = 1000\nmax_prefix_restart_seconds = 1\n",
    );
    fixture.write_toml(&base);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let member = key("10.0.0.2".parse().unwrap());
    let silent = key("10.0.0.9".parse().unwrap());
    // A second removed peer that never answers Stop makes the removal wait out
    // its 500 ms shutdown window, long enough to cross the restart deadline.
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let silent_task = tokio::spawn(async move {
        let _rx = &mut cmd_rx;
        std::future::pending::<Result<(), rustbgpd_transport::TransportError>>().await
    });
    let sid = harness.mgr.peers[&silent].session_id();
    let _old =
        harness
            .mgr
            .peers
            .replace_handle(&silent, PeerHandle::from_parts(cmd_tx, silent_task), sid);
    harness.mgr.peers.get_mut(&member).unwrap().enabled = false;
    assert!(harness.mgr.install_max_prefix_latch(
        member.clone(),
        0,
        "max-prefix".to_string(),
        Some(1),
    ));
    let deadline = harness.mgr.max_prefix_latches[&member].deadline.unwrap();
    // Start the reload 250 ms before the 1 s deadline, so that window crosses
    // it while the reload is in progress.
    tokio::time::advance(Duration::from_millis(750)).await;

    let without_both = base
        .replace(
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"members\"\n",
            "",
        )
        .replace(
            "[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\nhold_time = 180\nexport_policy_chain = [\"members-out\"]\n",
            "",
        );
    fixture.write_toml(&format!(
        "{without_both}\n[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n"
    ));
    let candidate = fixture.load();
    harness.mgr.fail_next_peer_start = true;

    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert!(
        tokio::time::Instant::now() > deadline,
        "deadline must have passed during the reload"
    );
    assert!(!harness.mgr.peers[&member].enabled);
    assert_eq!(harness.mgr.next_max_prefix_restart_deadline, Some(deadline));

    // Swap in a counting handle so we prove Start is sent exactly once.
    let counters = Arc::new(FakePeerCounters::default());
    let sid = harness.mgr.peers[&member].session_id();
    let _old = harness.mgr.peers.replace_handle(
        &member,
        fake_peer_handle(member.address, SessionState::Idle, None, counters.clone()),
        sid,
    );
    harness.mgr.handle_due_max_prefix_restarts().await;
    harness.mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    assert!(harness.mgr.peers[&member].enabled);
    assert!(!harness.mgr.max_prefix_latches.contains_key(&member));

    // Part B: when re-adding a removed peer succeeds for the latched member
    // (disabled, so it does not consume fail_next_peer_start) and then fails
    // on an enabled sibling's re-add, the rollback is CompensationAmbiguous.
    harness.mgr.peers.get_mut(&member).unwrap().enabled = false;
    assert!(harness.mgr.install_max_prefix_latch(
        member.clone(),
        0,
        "max-prefix".to_string(),
        Some(30),
    ));
    // Fail step 5 (replace 2001:db8::3) without consuming fail_next_peer_start,
    // then fail the rollback re-add of enabled 10.0.0.9 after 10.0.0.2 is back.
    fixture.write_toml(&without_both.replace("remote_asn = 65003", "remote_asn = 65013"));
    let candidate_replace_fail = fixture.load();
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key("2001:db8::3".parse().unwrap()), 0);
    harness.mgr.fail_next_peer_start = true;
    let outcome = harness.apply(&candidate_replace_fail).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
        "a failed rollback must never report FullyCompensated: {outcome:?}"
    );
    // And a failed re-add of a deleted peer carrying incidents leaves no orphan.
    harness.mgr.test_record_session_crashes(&member, 1);
    let mut bad_readd = harness
        .mgr
        .delete_peer(member.clone(), false)
        .await
        .unwrap();
    bad_readd.address = "10.0.0.77".parse().unwrap();
    bad_readd.interface = Some("eth0".to_string()); // invalid: IPv4 with interface
    let err = harness
        .mgr
        .add_peer(bad_readd)
        .await
        .expect_err("invalid IPv4-with-interface re-add must fail");
    assert!(
        matches!(
            err,
            rustbgpd_api::peer_types::PeerLifecycleError::Invalid(_)
        ),
        "{err}"
    );
    let bad_key = PeerKey::new("10.0.0.77".parse().unwrap(), Some("eth0".to_string()), None);
    assert!(!harness.mgr.max_prefix_latches.contains_key(&bad_key));
    assert_eq!(harness.mgr.session_crash_error(&bad_key), None);
    harness.shutdown().await;
}

/// A removed neighbor whose session crosses its limit while the reload is
/// stopping it: the late notice finds the neighbor out of the table, so the
/// latch it installs has no duration to read. The rollback must bring the
/// neighbor back with the countdown its configuration asks for.
#[tokio::test(start_paused = true)]
async fn failed_generation_arms_the_restart_of_a_breach_reported_while_removing() {
    let fixture = RsFixture::new();
    let base = fixture.base_toml().replace(
        "max_prefixes = 1000\n",
        "max_prefixes = 1000\nmax_prefix_restart_seconds = 30\n",
    );
    fixture.write_toml(&base);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let member = key("10.0.0.2".parse().unwrap());
    let session_id = harness.mgr.peers[&member].session_id();
    let breaching = max_prefix_on_command_peer_handle(
        member.address,
        session_id,
        rustbgpd_transport::SessionRole::Primary,
        MaxPrefixTrigger::Shutdown,
        harness.mgr.session_notify_tx.clone(),
        Arc::new(FakePeerCounters::default()),
    );
    let _old = harness
        .mgr
        .peers
        .replace_handle(&member, breaching, session_id);
    assert!(harness.mgr.peers[&member].enabled);

    let without_member = base.replace(
        "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"members\"\n",
        "",
    );
    fixture.write_toml(&format!(
        "{without_member}\n[[neighbors]]\naddress = \"10.0.0.50\"\nremote_asn = 65050\n"
    ));
    let candidate = fixture.load();
    harness.mgr.fail_next_peer_start = true;
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );

    assert!(!harness.mgr.peers[&member].enabled);
    assert!(harness.mgr.max_prefix_latches.contains_key(&member));
    let deadline = harness
        .mgr
        .next_max_prefix_restart_deadline
        .expect("the configured restart is armed");
    tokio::time::advance(deadline - tokio::time::Instant::now()).await;
    harness.mgr.handle_due_max_prefix_restarts().await;
    assert!(harness.mgr.peers[&member].enabled);
    harness.shutdown().await;
}

fn sequential_definition_config(referenced: bool) -> String {
    use std::fmt::Write as _;

    let chain = if referenced {
        "import_policy_chain = [\"d1\", \"d2\"]\n"
    } else {
        ""
    };
    let mut neighbors = String::new();
    for last in 2..=9 {
        let peer_chain = if last == 2 { chain } else { "" };
        writeln!(
            neighbors,
            "[[neighbors]]\naddress = \"10.0.0.{last}\"\nremote_asn = 65002\nhold_time = 90\n{peer_chain}"
        )
        .unwrap();
    }
    format!(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.auth]
md5_password = "old-secret"

[[dynamic_neighbors]]
prefix = "198.51.100.0/24"
peer_group = "auth"
remote_asn = 65100

[policy.definitions.d1]
default_action = "permit"

[policy.definitions.d2]
default_action = "permit"

[policy.definitions.d3]
default_action = "permit"

[policy.definitions.d4]
default_action = "permit"

{neighbors}"#
    )
}

async fn drive_sequential_reload_with(
    prior_toml: &str,
    candidate_toml: &str,
) -> BTreeMap<IpAddr, (u32, u32)> {
    use crate::config::AcceptedConfigSnapshot;
    use crate::reload::{
        HonorRedrive, SighupCompletion, SighupReloadOutcome, SighupReloadPlan,
        reload_config_with_tcp_ao,
    };

    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    std::fs::write(&config_path, prior_toml).unwrap();
    let prior_snapshot = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
    let prior = prior_snapshot.config().clone();
    std::fs::write(&config_path, candidate_toml).unwrap();
    let candidate = Arc::new(
        AcceptedConfigSnapshot::load_for_reload(
            &config_path,
            &prior_snapshot,
            &prior.policy.dataset_bindings,
        )
        .unwrap(),
    );
    let diff = crate::config::diff_config(&prior, candidate.config_ref());
    assert!(
        matches!(
            diff.sighup_route,
            crate::config::SighupReloadRoute::Sequential { .. }
        ),
        "listener auth plus policy definitions must stay sequential: {:?}",
        diff.sighup_route
    );

    let GenerationHarness {
        mut mgr,
        counters,
        rib,
    } = GenerationHarness::new(&prior);
    let (pm_tx, pm_rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    mgr.rx = pm_rx;
    mgr.internal_rx = Some(internal_rx);
    let manager_task = tokio::spawn(mgr.run());
    let outcome = Box::pin(reload_config_with_tcp_ao(
        SighupReloadPlan {
            baseline_runtime: prior,
            desired: candidate,
            honor_redrive: HonorRedrive::default(),
            running_cluster_id: None,
        },
        None,
        None,
        &pm_tx,
        Some(&internal_tx),
        None,
        None,
        None,
        None,
        None,
    ))
    .await;
    manager_task.abort();
    rib.abort();
    let SighupReloadOutcome::Acknowledged(authority) = outcome else {
        panic!("expected Acknowledged sequential reload, got {outcome:?}");
    };
    assert!(
        matches!(authority.completion, SighupCompletion::Complete),
        "sequential definition reload must complete: {:?}",
        authority.completion
    );
    counters
        .iter()
        .map(|(addr, counters)| {
            (
                *addr,
                (
                    counters.state_queries.load(Ordering::SeqCst),
                    counters.route_refreshes.load(Ordering::SeqCst),
                ),
            )
        })
        .collect()
}

async fn drive_sequential_definition_reload(referenced: bool) -> BTreeMap<IpAddr, (u32, u32)> {
    let prior_toml = sequential_definition_config(referenced);
    let candidate_toml = prior_toml
        .replace(
            "md5_password = \"old-secret\"",
            "md5_password = \"new-secret\"",
        )
        .replace("default_action = \"permit\"", "default_action = \"deny\"");
    drive_sequential_reload_with(&prior_toml, &candidate_toml).await
}

fn sequential_prepend_config(secret: &str, a_count: u8, b_count: u8) -> String {
    use std::fmt::Write as _;

    let mut chain = String::new();
    for _ in 0..20 {
        write!(chain, "\"a\", \"b\", ").unwrap();
    }
    chain.truncate(chain.trim_end_matches(", ").len());
    format!(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.auth]
md5_password = "{secret}"

[[dynamic_neighbors]]
prefix = "198.51.100.0/24"
peer_group = "auth"
remote_asn = 65100

[policy.definitions.a]
default_action = "permit"

[[policy.definitions.a.statements]]
action = "permit"
prefix = "0.0.0.0/0"

[policy.definitions.a.statements.set_as_path_prepend]
asn = 65001
count = {a_count}

[policy.definitions.b]
default_action = "permit"

[[policy.definitions.b.statements]]
action = "permit"
prefix = "0.0.0.0/0"

[policy.definitions.b.statements.set_as_path_prepend]
asn = 65001
count = {b_count}

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
import_policy_chain = [{chain}]"#
    )
}

#[tokio::test]
async fn sequential_batched_definition_reload_validates_the_final_chain_budget() {
    let prior_toml = sequential_prepend_config("old-secret", 1, 10);
    let candidate_toml = sequential_prepend_config("new-secret", 10, 1);
    let per_peer = drive_sequential_reload_with(&prior_toml, &candidate_toml).await;
    let target: IpAddr = "10.0.0.2".parse().unwrap();
    let &(state_queries, route_refreshes) = per_peer.get(&target).expect("target peer session");
    assert_eq!(route_refreshes, 1);
    assert_eq!(
        state_queries, 2,
        "the target peer is qualified and applied once"
    );
}

#[tokio::test]
async fn sequential_definition_changes_query_no_unreferenced_peers() {
    let per_peer = drive_sequential_definition_reload(false).await;
    assert_eq!(per_peer.len(), 8, "the fixture establishes eight peers");
    for (peer, (state_queries, route_refreshes)) in per_peer {
        assert_eq!(
            state_queries, 0,
            "unreferenced definitions must not probe peer {peer}"
        );
        assert_eq!(
            route_refreshes, 0,
            "unreferenced definitions must not refresh peer {peer}"
        );
    }
}

#[tokio::test]
async fn sequential_definition_changes_refresh_a_referencing_peer_once() {
    let per_peer = drive_sequential_definition_reload(true).await;
    assert_eq!(per_peer.len(), 8, "the fixture establishes eight peers");
    let target: IpAddr = "10.0.0.2".parse().unwrap();
    for (peer, (state_queries, route_refreshes)) in per_peer {
        if peer == target {
            assert_eq!(
                route_refreshes, 1,
                "the peer referencing two changed definitions gets one refresh"
            );
            assert_eq!(
                state_queries, 2,
                "the refreshed peer is qualified and applied once"
            );
        } else {
            assert_eq!(
                route_refreshes, 0,
                "a non-referencing peer {peer} must not be refreshed"
            );
            assert_eq!(
                state_queries, 0,
                "a non-referencing peer {peer} must not be probed"
            );
        }
    }
}

/// A commit-confirmed revert (abort or timer) stages the prior config. A RIB
/// queue that stays full past the admission timer must delay it, not refuse
/// it: the timer is one-shot, so a refusal leaves the candidate running.
#[tokio::test(start_paused = true)]
async fn transaction_gate_only_confirmed_revert_waits_for_a_busy_rib() {
    let fixture = RsFixture::new();
    let original = transaction_gate(&fixture, "backup");
    let candidate = transaction_gate(&fixture, "core");
    let mut h = GenerationHarness::new(&original);
    let (_log, relay) = relay_conditional_to_real_rib(&mut h);
    let full = TransactionConfigScope::Full;
    h.mgr
        .stage_transaction_config(candidate, full)
        .await
        .unwrap();
    commit_gate_stage(&mut h.mgr).await;
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(1);
    let (reply, _) = oneshot::channel();
    tx.try_send(RibUpdate::QueryConditionalAdvertisements { reply })
        .unwrap();
    let relay_tx = std::mem::replace(&mut h.mgr.rib_tx, tx);
    let drain = tokio::spawn(async move {
        // Hold the queue past both the fresh and the revert admission windows.
        tokio::time::sleep(RIB_REPLY_TIMEOUT * 2 + Duration::from_secs(1)).await;
        while let Some(command) = rx.recv().await {
            relay_tx.send(command).await.unwrap();
        }
    });
    let fresh = h.mgr.stage_transaction_config(original.clone(), full).await;
    assert!(
        matches!(fresh, Err(ConfigTransactionApplyError::Unavailable(_))),
        "{fresh:?}"
    );
    assert!(!h.mgr.config_snapshot_staged);
    assert!(!h.mgr.conditional_reconcile_fenced);
    h.mgr
        .stage_transaction_config(original.clone(), TransactionConfigScope::FullRestore)
        .await
        .unwrap();
    assert!(
        h.mgr
            .conditional_advertisements
            .definitions
            .iter()
            .any(|d| d.retiring && d.name.starts_with("core"))
    );
    commit_gate_stage(&mut h.mgr).await;
    assert_eq!(
        h.mgr.conditional_advertisements,
        original.conditional_advertisement_set().unwrap()
    );
    h.shutdown().await;
    drain.abort();
    relay.abort();
}

/// Stage A, stage B, then each way either token can settle.
#[tokio::test]
async fn transaction_gate_superseded_stage_settlement_matrix() {
    for case in [
        "commit B",
        "restore B",
        "late restore A",
        "late commit A, restore B",
        "A then B restore",
    ] {
        let fixture = RsFixture::new();
        let original = transaction_gate(&fixture, "backup");
        // Both candidates edit the same definition under the same name.
        let edit = |prefix: &str| {
            let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
            std::fs::write(&fixture.config_path, toml.replacen("0.0.0.0/0", prefix, 1)).unwrap();
            let next = fixture.load();
            std::fs::write(&fixture.config_path, toml).unwrap();
            assert_ne!(next, original);
            next
        };
        let (a, b) = (edit("192.0.2.0/24"), edit("198.51.100.0/24"));
        let mut h = GenerationHarness::new(&original);
        let (_log, relay) = relay_conditional_to_real_rib(&mut h);
        let full = TransactionConfigScope::Full;
        let first = h.mgr.stage_transaction_config(a, full).await.unwrap();
        let second = h
            .mgr
            .stage_transaction_config(b.clone(), full)
            .await
            .unwrap();
        let held = &h.mgr.conditional_advertisements;
        let old = original.conditional_advertisement_set().unwrap();
        assert_eq!(
            held.definitions.iter().filter(|d| d.retiring).count(),
            1,
            "{case}"
        );
        let frozen = held.definitions.iter().find(|d| d.retiring).unwrap();
        let was = old
            .definitions
            .iter()
            .find(|d| &*d.name == "backup")
            .unwrap();
        assert_eq!(frozen.condition_prefixes, was.condition_prefixes, "{case}");
        for names in held.attachments.values() {
            assert_eq!(names.len(), 2, "{case}: {names:?}");
        }
        let expected = match case {
            "commit B" => {
                commit_gate_stage(&mut h.mgr).await;
                &b
            }
            "restore B" => {
                h.mgr.restore_transaction_config(second).await.unwrap();
                &original
            }
            "late restore A" => {
                h.mgr.restore_transaction_config(first).await.unwrap();
                &original
            }
            "late commit A, restore B" => {
                commit_gate_stage(&mut h.mgr).await;
                h.mgr.restore_transaction_config(second).await.unwrap();
                &original
            }
            _ => {
                h.mgr.restore_transaction_config(first).await.unwrap();
                h.mgr.restore_transaction_config(second).await.unwrap();
                &original
            }
        };
        h.mgr.run_due_reconciles().await;
        assert_eq!(&h.mgr.current_config, expected, "{case}");
        assert_eq!(
            h.mgr.conditional_advertisements,
            expected.conditional_advertisement_set().unwrap(),
            "{case}"
        );
        assert!(!h.mgr.config_snapshot_staged, "{case}");
        assert!(h.mgr.staged_snapshot_prior.is_none(), "{case}");
        assert!(h.mgr.staged_conditional_prior.is_none(), "{case}");
        h.shutdown().await;
        relay.abort();
    }
}

/// A successful membership change closes its pair; one that touches no gate
/// sends the RIB no conditional request.
#[tokio::test]
async fn transaction_gate_membership_change_closes_its_pair_and_skips_ungated_installs() {
    for gated in [true, false] {
        let fixture = RsFixture::new();
        let prior = if gated {
            transaction_gate(&fixture, "backup")
        } else {
            group_attachment(&fixture, "")
        };
        let mut h = GenerationHarness::new(&prior);
        let (log, relay) = relay_conditional_to_real_rib(&mut h);
        let address: IpAddr = "10.0.0.2".parse().unwrap();
        let event = ConfigEvent::ClearNeighborPeerGroup {
            address,
            interface: None,
            ack: None,
        };
        let outcome = Box::pin(
            h.mgr
                .apply_peer_group_change_owned(event, vec![key(address)]),
        )
        .await;
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{outcome:?}"
        );
        let paired = h
            .mgr
            .conditional_advertisements
            .definitions
            .iter()
            .any(|d| d.retiring);
        assert_eq!(paired, gated);
        h.mgr.run_due_reconciles().await;
        assert_eq!(
            h.mgr.conditional_advertisements,
            h.mgr
                .current_config
                .conditional_advertisement_set()
                .unwrap()
        );
        assert_eq!(
            conditional_log(&log).len(),
            if gated { 2 } else { 0 },
            "{:?}",
            conditional_log(&log)
        );
        h.shutdown().await;
        relay.abort();
    }
}

/// A dynamic member can outlive its range. A sequential reload that edits both
/// its group's policy and its inbound settings would run the new policy with the
/// old settings on it, so it is refused.
#[tokio::test]
async fn a_member_without_a_range_keeps_policy_and_checks_together() {
    let toml = |action: &str, discard: &str, md5: &str| {
        format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [policy.definitions.members-in]\ndefault_action = \"{action}\"\n\
             [peer_groups.members]\nroute_server_client = true\nimport_policy_chain = [\"members-in\"]\n{discard}\
             [[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n{md5}"
        )
    };
    let old: Config = toml::from_str(&toml("permit", "", "")).unwrap();
    let new: Config = toml::from_str(&toml(
        "deny",
        "discard_path_attributes = [8]\n",
        "md5_password = \"secret\"\n",
    ))
    .unwrap();
    let mut h = GenerationHarness::new(&old);
    let member = h.add_dynamic("10.9.0.5", "members", true);
    let before = h.mgr.peers[&member].import_policy.clone();
    let definition = crate::policy_admin::named_policy_from_config(&new, "members-in").unwrap();
    let _ = h
        .mgr
        .apply_policy_changes_owned(vec![("members-in".into(), definition)])
        .await;
    let definition = crate::policy_admin::named_peer_group_from_config(&new, "members").unwrap();
    let affected = h.mgr.peer_group_member_keys("members");
    let _ = h
        .mgr
        .apply_peer_group_change_owned_with(
            ConfigEvent::SetPeerGroup {
                name: "members".into(),
                definition,
                ack: None,
            },
            affected,
            true,
        )
        .await;
    let managed = &h.mgr.peers[&member];
    let new_policy = managed.import_policy != before;
    let discard = &managed.transport_config.discard_path_attributes;
    let route = crate::config::diff_config(&old, &new).sighup_route;
    assert!(
        new_policy && discard.is_empty(),
        "the steps run the new policy with the old settings"
    );
    assert!(
        matches!(route, crate::config::SighupReloadRoute::Rejected { .. }),
        "{route:?}"
    );
}

fn drop_conditional_restore_replies(
    harness: &mut GenerationHarness,
) -> tokio::task::JoinHandle<()> {
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            if let RibUpdate::RestoreConditionalAdvertisements { reply, .. } = update {
                drop(reply);
                continue;
            }
            if downstream.send(update).await.is_err() {
                break;
            }
        }
    })
}

#[tokio::test]
async fn failed_policy_snapshot_with_lost_conditional_restore_is_ambiguous() {
    let fixture = RsFixture::new();
    fixture.write_toml(&fixture.base_toml().replace(
        "[peer_groups.members]\n",
        "[policy.conditional_advertisements.backup]\nadvertise_policy = \"members-out\"\n\
         advertise_if = \"absent\"\ncondition_prefixes = [\"0.0.0.0/0\"]\n\n\
         [peer_groups.members]\nconditional_advertisements = [\"backup\"]\n",
    ));
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (_log, relay) = relay_conditional_to_real_rib(&mut harness);
    let drop_restore = drop_conditional_restore_replies(&mut harness);
    harness.counters[&"10.0.0.2".parse::<IpAddr>().unwrap()]
        .reject_export_updates
        .store(1, Ordering::SeqCst);
    std::fs::write(fixture.dir.path().join("members.rpol"), RS_RPOL_MED_20).unwrap();
    let outcome = Box::pin(
        harness
            .mgr
            .sync_rpol_policies_owned(fixture.load().policy.rpol_snapshot()),
    )
    .await;
    let OwnedCatalogMutationOutcome::CompensationAmbiguous(error) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(
        error.to_string(),
        rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode::SessionApplyRejected
            .as_str()
    );
    assert!(harness.mgr.conditional_reconcile_fenced);
    assert!(harness.mgr.conditional_install_uncertain);
    assert_eq!(harness.mgr.current_config, prior);
    let installed = &harness.mgr.conditional_advertisements;
    assert!(
        installed
            .definitions
            .iter()
            .any(|definition| definition.retiring)
    );
    assert_ne!(*installed, prior.conditional_advertisement_set().unwrap());
    drop_restore.abort();
    relay.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn failed_group_reshape_with_lost_conditional_restore_is_ambiguous() {
    let fixture = RsFixture::new();
    let prior = group_attachment(&fixture, "conditional_advertisements = [\"backup\"]\n");
    let mut harness = GenerationHarness::new(&prior);
    let (_log, relay) = relay_conditional_to_real_rib(&mut harness);
    let drop_restore = drop_conditional_restore_replies(&mut harness);
    let address: IpAddr = "10.0.0.2".parse().unwrap();
    harness
        .mgr
        .inject_reconfigure_failures
        .insert(key(address), 0);
    let outcome = Box::pin(harness.mgr.apply_peer_group_change_owned(
        ConfigEvent::ClearNeighborPeerGroup {
            address,
            interface: None,
            ack: None,
        },
        vec![key(address)],
    ))
    .await;
    let OwnedCatalogMutationOutcome::CompensationAmbiguous(error) = outcome else {
        panic!("{outcome:?}");
    };
    let message = error.to_string();
    assert!(
        message.contains("restoring conditional advertisements")
            && message.contains("dropped conditional-advertisement acknowledgement"),
        "{message}"
    );
    assert!(harness.mgr.conditional_reconcile_fenced);
    assert_eq!(harness.mgr.current_config, prior);
    let installed = &harness.mgr.conditional_advertisements;
    assert!(
        installed
            .definitions
            .iter()
            .any(|definition| definition.retiring)
    );
    assert_ne!(*installed, prior.conditional_advertisement_set().unwrap());
    drop_restore.abort();
    relay.abort();
}

/// A retiring session keeps a private retiring copy of the dataset it read.
#[tokio::test]
async fn pins_retiring_dataset_reader() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
    let removed = "[[neighbors]]\naddress = \"10.0.0.2\"\n\
                   remote_asn = 65002\npeer_group = \"members\"\n";
    assert!(toml.contains(removed));
    // The fixture file already carries its authorized UDS/tier block.
    std::fs::write(&fixture.config_path, toml.replace(removed, "")).unwrap();
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let retired = key("10.0.0.2".parse().unwrap());
    assert!(!harness.mgr.peers.contains_key(&retired));
    let installed = harness.counters[&retired.address]
        .installed_export
        .lock()
        .unwrap()
        .clone()
        .expect("the retiring session installed the pinned chain");
    let slot = installed
        .compiled()
        .referenced_datasets()
        .next()
        .expect("the retiring chain reads the dataset");
    assert!(slot.handle.is_retiring());
    assert!(!Arc::ptr_eq(&slot.handle, &live));
    assert_eq!(
        (
            slot.handle.pin().generation,
            slot.handle.pin().data.records()
        ),
        (1, 1),
        "the retiring reader keeps the prior contents"
    );
    let live_now = harness
        .mgr
        .current_config
        .policy
        .dataset_bindings
        .get("members")
        .unwrap();
    assert_eq!(
        (live_now.pin().generation, live_now.pin().data.records()),
        (2, 2)
    );
    harness.shutdown().await;
}

fn local_address_compound_configs(sequential: bool, edit: &str) -> (Config, Config) {
    let current = load_test_config(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\nlisten_addresses = [\"127.0.0.2\"]\n[global.telemetry]\nlog_format = \"json\"\n[peer_groups.edge]\nlocal_address = \"127.0.0.2\"\n[peer_groups.other]\nlocal_address = \"127.0.0.3\"\n[[neighbors]]\naddress = \"127.0.0.10\"\nremote_asn = 65002\npeer_group = \"edge\"\n[[neighbors]]\naddress = \"127.0.0.11\"\nremote_asn = 65003\n",
    );
    let mut next = current.clone();
    let y = Some("127.0.0.3".to_owned());
    next.neighbors[0].local_address = y.clone();
    match edit {
        "removed" => {
            next.peer_groups.remove("edge");
            next.neighbors[0].peer_group = None;
        }
        "moved" => {
            next.neighbors[0].peer_group = Some("other".into());
            next.neighbors[0].local_address = None;
        }
        "fallback" => {
            next.peer_groups.get_mut("edge").unwrap().local_address = None;
            next.neighbors[0].local_address = None;
        }
        _ => next.peer_groups.get_mut("edge").unwrap().local_address = y,
    }
    if matches!(edit, "listener" | "fallback") {
        next.global.listen_addresses = Some(vec!["127.0.0.3".parse().unwrap()]);
    }
    if sequential {
        next.neighbors[1].md5_password = Some("example".into());
    }
    (current, next)
}

async fn run_local_address_compound_case(sequential: bool, edit: &str) {
    use crate::reload;
    let (current, next) = local_address_compound_configs(sequential, edit);
    let mut h = GenerationHarness::new(&current);
    let pk = key("127.0.0.10".parse().unwrap());
    let sid = h.session_id("127.0.0.10");
    h.mgr.peers.get_mut(&pk).unwrap().configured_local_address = Some("127.0.0.2".parse().unwrap());
    let (tx, rx) = mpsc::channel(16);
    let (itx, irx) = mpsc::channel(16);
    h.mgr.rx = rx;
    h.mgr.internal_rx = Some(irx);
    let (obs, mut observed) = mpsc::unbounded_channel();
    h.mgr.test_command_hook = Some(Arc::new(move |mgr, cmd| {
        if matches!(cmd, PeerManagerCommand::ListPeers { .. }) {
            let p = &mgr.peers[&pk];
            obs.send((
                p.session_id(),
                p.transport_config.local_address,
                p.configured_local_address,
            ))
            .unwrap();
        }
    }));
    let task = tokio::spawn(h.mgr.run());
    let trace = reload::SighupReloadTraceHandle::default();
    let outcome = Box::pin(reload::reload_config_with_tcp_ao_recorded(
        reload::SighupReloadPlan {
            baseline_runtime: current.clone(),
            desired: crate::config::AcceptedConfigSnapshot::from_config_for_test(next),
            honor_redrive: reload::HonorRedrive::default(),
            running_cluster_id: None,
        },
        None,
        None,
        &tx,
        Some(&itx),
        None,
        None,
        None,
        None,
        None,
        Some(Arc::clone(&trace)),
    ))
    .await;
    assert_eq!(
        trace.lock().unwrap().route,
        Some(if sequential {
            "sequential"
        } else {
            "generation"
        })
    );
    let reload::SighupReloadOutcome::Acknowledged(result) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(
        matches!(result.completion, reload::SighupCompletion::Complete),
        "{:?}",
        result.completion
    );
    assert_eq!(
        result.runtime.global.listen_addresses,
        current.global.listen_addresses
    );
    let (reply, _wait) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply })
        .await
        .unwrap();
    let (after, source, configured) = observed.recv().await.unwrap();
    let fallback = edit == "fallback";
    assert_eq!(after == sid, fallback);
    assert_eq!(
        source,
        Some(
            if fallback { "127.0.0.2" } else { "127.0.0.3" }
                .parse()
                .unwrap()
        )
    );
    assert_eq!(configured, if fallback { None } else { source });
    task.abort();
    h.rib.abort();
}

#[tokio::test]
async fn local_address_compound_reload_matrix() {
    for sequential in [false, true] {
        for edit in ["both", "removed", "moved", "listener", "fallback"] {
            Box::pin(run_local_address_compound_case(sequential, edit)).await;
        }
    }
}

#[tokio::test]
async fn deferred_dynamic_member_keeps_local_address_across_hot_edits() {
    let fixture = RsFixture::new();
    let mut prior = fixture.load();
    prior.peer_groups.get_mut("members").unwrap().local_address = Some("10.9.0.8".into());
    let mut h = GenerationHarness::new(&prior);
    let peer = h.add_dynamic("10.9.0.2", "members", true);
    let sid = h.mgr.peers[&peer].session_id();
    let x = Some("10.9.0.8".parse().unwrap());
    h.mgr.peers.get_mut(&peer).unwrap().configured_local_address = x;
    let mut next = prior.clone();
    next.peer_groups.get_mut("members").unwrap().local_address = Some("10.9.0.9".into());
    for hot in [false, true] {
        if hot {
            next.peer_groups
                .get_mut("members")
                .unwrap()
                .gr_peer_restart_time_max = Some(1800);
        }
        let result = h.apply(&next).await;
        assert!(
            matches!(result, ReloadGenerationOutcome::Applied(_)),
            "{result:?}"
        );
        let p = &h.mgr.peers[&peer];
        assert_eq!(p.session_id(), sid);
        assert_eq!(p.transport_config.local_address, x);
        let listed = h.mgr.list_peers().await;
        assert_eq!(
            listed
                .iter()
                .find(|p| p.address == peer.address)
                .unwrap()
                .local_address,
            x,
            "hot={hot}"
        );
    }
    h.shutdown().await;
}

#[tokio::test]
async fn deferred_dynamic_member_keeps_local_asn_across_hot_edits() {
    let fixture = RsFixture::new();
    let mut prior = fixture.load();
    prior.peer_groups.get_mut("members").unwrap().local_asn = Some(65100);
    let mut h = GenerationHarness::new(&prior);
    let peer = h.add_dynamic("10.9.0.2", "members", true);
    let sid = h.mgr.peers[&peer].session_id();
    h.mgr.peers.get_mut(&peer).unwrap().configured_local_asn = Some(65100);
    h.mgr.peers.get_mut(&peer).unwrap().transport_config.peer = h.mgr.peers[&peer]
        .transport_config
        .peer
        .clone()
        .with_local_asn(65100);
    let mut next = prior.clone();
    next.peer_groups.get_mut("members").unwrap().local_asn = Some(65101);
    for hot in [false, true] {
        if hot {
            next.peer_groups
                .get_mut("members")
                .unwrap()
                .gr_peer_restart_time_max = Some(1800);
        }
        let result = h.apply(&next).await;
        assert!(
            matches!(result, ReloadGenerationOutcome::Applied(_)),
            "{result:?}"
        );
        let p = &h.mgr.peers[&peer];
        assert_eq!(p.session_id(), sid);
        assert_eq!(p.transport_config.peer.local_asn, 65100);
        let listed = h.mgr.list_peers().await;
        assert_eq!(
            listed
                .iter()
                .find(|p| p.address == peer.address)
                .unwrap()
                .local_asn,
            Some(65100),
            "hot={hot}"
        );
    }
    h.shutdown().await;
}

/// A refresh that an unchanged neighbor owes from before belongs to it, not to
/// the failed generation. Undoing that one must not reset this session.
#[tokio::test]
async fn unrelated_dataset_failure_preserves_bystander_owed_refresh() {
    use rustbgpd_transport::PeerCommandError::{RouteRefreshUnsupported, SendFailed};
    let fixture = dataset_generation_fixture();
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        format!("{DATASET_RPOL}\npolicy plain-in {{ term all {{ accept }} }}"),
    )
    .unwrap();
    let toml = std::fs::read_to_string(&fixture.config_path).unwrap().replace(
        "hold_time = 180\nexport_policy_chain = [\"members-out\"]",
        "hold_time = 180\nimport_policy_chain = [\"plain-in\"]\nexport_policy_chain = [\"plain-in\"]",
    );
    std::fs::write(&fixture.config_path, toml).unwrap();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let addr: IpAddr = "10.0.0.9".parse().unwrap();
    let peer = key(addr);
    h.mgr.peers.get_mut(&peer).unwrap().pending_refresh = true;
    let bystander = &h.counters[&addr];
    bystander.no_route_refresh.store(true, Ordering::SeqCst);
    // Once for the change and once for its undoing.
    bystander
        .refresh_failures
        .lock()
        .unwrap()
        .extend([RouteRefreshUnsupported, RouteRefreshUnsupported]);
    h.counters[&"10.0.0.2".parse::<IpAddr>().unwrap()]
        .refresh_failures
        .lock()
        .unwrap()
        .push_back(SendFailed("injected writer rejection".to_string()));
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(h.mgr.apply_reload_generation(candidate, actions, prepared)).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{outcome:?}")
    };
    assert_eq!(bystander.import_installs.load(Ordering::SeqCst), 0);
    assert!(bystander.refresh_failures.lock().unwrap().is_empty());
    assert!(!error.contains("reset"), "{error}");
    assert!(h.mgr.peers[&peer].pending_refresh);
    h.shutdown().await;
}

/// The neighbor can't replay IPv4, but the session can still replay its kept
/// IPv6 input, and has to even if the refresh stays owed for IPv4.
#[tokio::test]
async fn unrelated_reload_still_replays_the_covered_family() {
    use rustbgpd_transport::PeerCommandError::RouteRefreshUnsupported;
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let addr: IpAddr = "10.0.0.9".parse().unwrap();
    let peer = key(addr);
    let managed = h.mgr.peers.get_mut(&peer).unwrap();
    managed.pending_refresh = true;
    managed.transport_config.retain_pre_policy = true;
    managed.transport_config.peer.families =
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let target = rustbgpd_api::peer_types::ResolvedPeerPolicy {
        address: addr,
        interface: None,
        vrf: None,
        import_policy: managed.import_policy.clone(),
        export_policy: managed.export_policy.clone(),
    };
    let bystander = &h.counters[&addr];
    bystander.no_route_refresh.store(true, Ordering::SeqCst);
    bystander
        .refresh_failures
        .lock()
        .unwrap()
        .push_back(RouteRefreshUnsupported);
    let result = h
        .mgr
        .apply_resolved_policy_snapshot_classified(vec![target], true)
        .await;
    assert!(h.mgr.peers[&peer].pending_refresh);
    assert!(
        bystander
            .refresh_families
            .lock()
            .unwrap()
            .contains(&(Afi::Ipv6, Safi::Unicast)),
        "{result:?}"
    );
    result.unwrap();
    h.shutdown().await;
}
