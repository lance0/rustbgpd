use super::*;

use bytes::BytesMut;

use rustbgpd_api::peer_types::{
    CatalogMutationError, DynamicRangeTarget, ImportValidationDependency, PeerKey,
    SessionLifecycleEventType,
};

use rustbgpd_fsm::SessionState;

use rustbgpd_transport::handle::MaxPrefixState;

use rustbgpd_transport::{
    PeerCommand, PeerSessionState, TcpAoRotationStatus, WarmCheckpointSessionState,
};

use rustbgpd_wire::{
    Capability, Message, OpenMessage, decode_message, encode_message, peek_message_length,
};

use std::collections::BTreeSet;

use std::net::Ipv6Addr;

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tokio::net::TcpListener;

use tokio::net::TcpStream;

use tokio::sync::{Notify, broadcast, mpsc, oneshot};

use crate::test_support::{assert_tier_authorized_test_config, tier_authorized_uds_test_config};

fn rpol_snapshot(
    rpol_files: Vec<String>,
    rpol: rustbgpd_policy::rpol::RpolPolicySet,
    dataset_bindings: rustbgpd_policy::datasets::DatasetBindings,
) -> rustbgpd_api::peer_types::RpolSnapshot {
    rustbgpd_api::peer_types::RpolSnapshot {
        rpol_files,
        rpol,
        dataset_bindings,
        ..crate::config::PolicyConfig::default().rpol_snapshot()
    }
}

fn keys(addrs: impl IntoIterator<Item = IpAddr>) -> Vec<PeerKey> {
    addrs.into_iter().map(key).collect()
}

fn key(addr: IpAddr) -> PeerKey {
    PeerKey::new(addr, None, None)
}

fn scoped_key(addr: IpAddr, interface: &str) -> PeerKey {
    PeerKey::new(addr, Some(interface.to_string()), None)
}

fn sock(addr: IpAddr) -> SocketAddr {
    SocketAddr::new(addr, 179)
}

async fn replay_outbound_result(
    manager: &mut PeerManager,
    peer: PeerKey,
) -> Result<(), rustbgpd_api::peer_types::OutboundRefreshError> {
    let (reply, response) = oneshot::channel();
    manager.replay_outbound(peer, reply).await;
    response.await.expect("replay scheduling reply")
}

impl PeerManager {
    pub(crate) async fn add_configured_peers_for_test(
        &mut self,
        configs: Vec<PeerManagerNeighborConfig>,
    ) {
        self.add_configured_peers(configs).await.unwrap();
    }

    pub(crate) fn test_install_max_prefix_latch(
        &mut self,
        peer: &PeerKey,
        error: String,
        restart_seconds: Option<u32>,
    ) -> (u64, Option<tokio::time::Instant>) {
        if let Some(managed) = self.peers.get_mut(peer) {
            managed.enabled = false;
        }
        assert!(self.install_max_prefix_latch(peer.clone(), 0, error, restart_seconds));
        let latch = &self.max_prefix_latches[peer];
        (latch.generation, latch.deadline)
    }

    /// Insert a dynamic peer of `10.30.0.0/16` in `group`, latched with an
    /// armed `restart_seconds` countdown.
    pub(crate) fn test_insert_latched_dynamic_peer(
        &mut self,
        peer: &PeerKey,
        group: &str,
        restart_seconds: u32,
    ) {
        insert_test_dynamic_managed_peer(
            self,
            peer.address,
            1,
            fake_peer_handle(
                peer.address,
                SessionState::Idle,
                None,
                Arc::new(FakePeerCounters::default()),
            ),
            false,
            IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
            16,
            group,
        );
        self.peers.get_mut(peer).unwrap().max_prefix_restart_seconds = Some(restart_seconds);
        self.test_install_max_prefix_latch(peer, "max-prefix".to_string(), Some(restart_seconds));
    }

    pub(crate) fn test_record_session_crashes(&mut self, peer: &PeerKey, count: usize) {
        let mut latched = false;
        for _ in 0..count {
            let (_, now_latched, _) = self.record_session_crash(peer, "injected session panic");
            latched |= now_latched;
        }
        if latched {
            if let Some(managed) = self.peers.get_mut(peer) {
                managed.enabled = false;
            }
            self.publish_session_crash_latched_metric(peer);
        }
    }
}

pub(super) fn make_config(addr: IpAddr, asn: u32) -> PeerManagerNeighborConfig {
    PeerManagerNeighborConfig {
        admin_down: None,
        restore_admin_enabled: None,
        restore_graceful_shutdown: false,
        restore_max_prefix_countdown: None,
        restore_deleted_incidents: None,
        min_hold_time: None,
        address: addr,
        interface: None,
        vrf: None,
        scope_id: None,
        remote_asn: asn,
        remote_asn_external: false,
        description: format!("test-peer-{addr}"),
        peer_group: None,
        hold_time: None,
        send_hold_time: None,
        slow_peer_threshold_pct: rustbgpd_transport::DEFAULT_SLOW_PEER_THRESHOLD_PCT,
        slow_peer_duration: rustbgpd_transport::DEFAULT_SLOW_PEER_DURATION_SECS,
        slow_peer_isolation: false,
        fast_external_failover: true,
        max_prefixes: None,
        max_prefixes_ipv4: None,
        max_prefixes_ipv6: None,
        max_prefixes_received_ipv4: None,
        max_prefixes_received_ipv6: None,
        max_prefixes_family: rustbgpd_transport::FamilyPrefixLimits::default(),
        max_prefix_action: rustbgpd_transport::MaxPrefixAction::Shutdown,
        max_prefix_warning_percent: None,
        max_prefix_restart_seconds: None,
        md5_password: None,
        tcp_ao: None,
        tcp_mss: None,
        ttl_security_hops: None,
        families: vec![(Afi::Ipv4, Safi::Unicast)],
        required_families: Vec::new(),
        graceful_restart: true,
        gr_restart_time: 120,
        gr_peer_restart_time_max: 4095,
        gr_stale_routes_time: 360,
        llgr_stale_time: 0,
        gr_restart_eligible: false,
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        local_ipv6_nexthop: None,
        route_reflector_client: false,
        orr_vantage: None,
        route_server_client: false,
        send_non_transitive_extended_communities: false,
        per_client_best: false,
        next_hop_ownership_strict_peer: false,
        interpret_rfc1997: true,
        accept_origin_validation_state: false,
        retain_pre_policy: false,
        rs_control_communities: false,
        remove_private_as: rustbgpd_transport::RemovePrivateAs::Disabled,
        discard_path_attributes: std::sync::Arc::from([]),
        add_path_receive: false,
        add_path_send: false,
        add_path_send_max: 0,
        paths_limit_receive_max: 0,
        local_role: None,
        strict_role: false,
        prefix_orf_receive: false,
        disable_ipv4_unicast: false,
        link_local_next_hop: false,
        import_policy: None,
        export_policy: None,
    }
}

async fn subscribe_session_events(
    tx: &mpsc::Sender<PeerManagerCommand>,
) -> broadcast::Receiver<Arc<SessionEvent>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::SubscribeSessionEvents { reply: reply_tx })
        .await
        .unwrap();
    reply_rx.await.unwrap()
}

/// The export-only cohort transaction opens with a best-effort destination
/// preparation; scripted RIB dialogues answer it with a skip so the cohort
/// proceeds on its ordinary staging path.
async fn skip_destination_prestage(rib_rx: &mut mpsc::Receiver<RibUpdate>) {
    let RibUpdate::PrepareExportPolicyDestination { reply, .. } = rib_rx.recv().await.unwrap()
    else {
        panic!("expected destination preparation to open the cohort dialogue");
    };
    let _ = reply.send(Err("test: prestage skipped".to_string()));
}

/// A neighbor snapshot that names no update group, so the walk sends its
/// members as one batch.
pub(super) fn ungrouped_snapshot_response(
    peers: Vec<rustbgpd_rib::PeerId>,
) -> rustbgpd_rib::NeighborRibSnapshotResponse {
    let snapshots = peers
        .into_iter()
        .map(|peer| rustbgpd_rib::NeighborRibSnapshot {
            peer,
            advertised_count: 0,
            advertised_families: Vec::new(),
            policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
            outbound: rustbgpd_rib::PeerOutboundState {
                rtc_memberships: None,
                update_group: String::new(),
                effective_distribution_mode: rustbgpd_rib::EffectiveDistributionMode::Unknown,
                selection_deferral: Vec::new(),
                outbound_prefix_limits: Vec::new(),
            },
            remote_asn: None,
            gr_retention: Vec::new(),
            outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
        })
        .collect();
    rustbgpd_rib::NeighborRibSnapshotResponse {
        snapshots,
        comparison: None,
        retained: Vec::new(),
        peer_scope: rustbgpd_rib::PeerScope::capture(),
    }
}

/// The next RIB command, after handing back a rollback's clean restore
/// ([`RibUpdate::RestorePeerExportPolicies`]) with no member moved: for a
/// mock written against the authoritative restore that then follows.
async fn recv_after_clean_restore_raw(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> Option<RibUpdate> {
    loop {
        let update = rib_rx.recv().await?;
        if let RibUpdate::RestorePeerExportPolicies { reply, .. } = update {
            let _ = reply.send(Ok(
                rustbgpd_rib::ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore,
            ));
            continue;
        }
        return Some(update);
    }
}

/// As [`recv_after_clean_restore_raw`], also answering the update-group query
/// before an authoritative batch.
async fn recv_after_clean_restore(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> Option<RibUpdate> {
    loop {
        let update = recv_after_clean_restore_raw(rib_rx).await?;
        if let RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. } = update {
            let _ = reply.send(ungrouped_snapshot_response(peers));
            continue;
        }
        return Some(update);
    }
}

async fn wait_for_session_event(
    rx: &mut broadcast::Receiver<Arc<SessionEvent>>,
    event_type: SessionLifecycleEventType,
) -> SessionLifecycleEvent {
    for _ in 0..20 {
        let event = tokio::time::timeout(Duration::from_millis(250), rx.recv())
            .await
            .expect("session event timeout")
            .expect("session event channel closed");
        if let SessionEvent::Lifecycle(event) = event.as_ref()
            && event.event_type == event_type
        {
            return event.clone();
        }
    }
    panic!("session event {event_type:?} did not arrive");
}

/// Settle startup authority before the fixture exercises actor commands.
async fn acknowledge_initial_dampening_owners(rib_rx: &mut mpsc::Receiver<RibUpdate>) {
    let Some(RibUpdate::PublishDampeningOwners { reply, .. }) = rib_rx.recv().await else {
        panic!("expected initial configured-owner publication");
    };
    reply.send(Ok(())).unwrap();
}

pub(super) fn test_peer_manager() -> PeerManager {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
}

async fn query_session_event_history(
    mgr: &PeerManager,
    peer: Option<IpAddr>,
    event_types: BTreeSet<SessionLifecycleEventType>,
    limit: usize,
) -> Vec<SessionLifecycleEvent> {
    let (reply_tx, reply_rx) = oneshot::channel();
    mgr.handle_query_session_event_history(
        peer.map(|peer| PeerKey::new(peer, None, None)).as_ref(),
        &event_types,
        limit,
        reply_tx,
    );
    reply_rx.await.unwrap().events
}

async fn query_policy_event_history(
    mgr: &PeerManager,
    peer: Option<IpAddr>,
    limit: usize,
) -> Vec<PolicyEvent> {
    let (reply_tx, reply_rx) = oneshot::channel();
    mgr.handle_query_policy_event_history(
        peer.map(|peer| PeerKey::new(peer, None, None)).as_ref(),
        limit,
        reply_tx,
    );
    reply_rx.await.unwrap()
}

fn make_dynamic_manager_config() -> Config {
    let mut peer_groups = HashMap::new();
    peer_groups.insert(
        "ix-members".to_string(),
        crate::config::PeerGroupConfig {
            families: vec!["ipv4_unicast".to_string()],
            ..Default::default()
        },
    );

    let config = Config {
        config_epoch: None,
        global: crate::config::Global {
            asn: 65001,
            router_id: "10.0.0.1".to_string(),
            listen_port: BGP_PORT,
            listen_addresses: None,
            cluster_id: None,
            runtime_state_dir: "/tmp/rustbgpd-tests".to_string(),
            unnumbered: None,
            next_hop_tracking: crate::config::NextHopTrackingConfig::default(),
            telemetry: crate::config::TelemetryConfig {
                prometheus_addr: Some("127.0.0.1:9179".to_string()),
                dataplane_readiness: false,
                log_format: crate::config::LogFormatConfig::Json,
                grpc_tcp: None,
                grpc_uds: Some(crate::config::GrpcUdsListenerConfig {
                    enabled: true,
                    path: Some("/tmp/rustbgpd-test.sock".to_string()),
                    mode: 0o600,
                    max_tier: None,
                    token_file: None,
                    principal: Some("rustbgpd://operator/test-only".to_string()),
                }),
            },
            dynamic_neighbor_limit: Some(100),
            worker_threads: None,
            honor_graceful_shutdown: false,
            honor_blackhole: false,
            multipath_relax: false,
            link_bandwidth_weighted: false,
            fast_external_failover: None,
            install_blackhole_discard: false,
            allow_blackhole_broad_prefixes: false,
            blackhole_discard_max_active: None,
            blackhole_discard_install_rate_per_minute: None,
            blackhole_discard_install_burst: None,
            ebgp_requires_policy: None,
            warm_cache_checkpoint_on_shutdown: false,
            max_as_path_length: rustbgpd_transport::DEFAULT_MAX_AS_PATH_LENGTH,
            gr_eor_replay_owners: Vec::new(),
        },
        security: crate::config::SecurityConfig {
            grpc: crate::config::GrpcSecurityConfig {
                enforcement: crate::config::GrpcEnforcementConfig::Tier,
                roles: HashMap::from([(
                    "rustbgpd://operator/test-only".to_string(),
                    crate::config::GrpcRoleConfig::Operator,
                )]),
            },
        },
        neighbors: Vec::new().into(),
        peer_groups,
        policy: crate::config::PolicyConfig::default(),
        dynamic_neighbors: vec![crate::config::DynamicNeighborConfig {
            prefix: "127.0.0.0/8".to_string(),
            peer_group: "ix-members".to_string(),
            remote_asn: 0,
            description: Some("ix-auto".to_string()),
            tcp_ao: None,
            bfd: None,
        }],
        flowspec: crate::config::FlowSpecConfig::default(),
        rpki: None,
        bmp: None,
        gnmi_dialout: None,
        mrt: None,
        file_path: None,
        source_file_target: None,
        evpn_instances: Vec::new(),
        ethernet_segments: Vec::new(),
        evpn_core_isolation: None,
        evpn_ip_vrfs: Vec::new(),
        managed_netdevs: crate::config::ManagedNetdevsConfig::default(),
        fib_tables: Vec::new(),
        vrfs: Vec::new(),
        srv6: None,
        srv6_locators: Vec::new(),
        networks: Vec::new(),
        bfd_profiles: Vec::new(),
        apply_bum_enforcement: false,
        inbound_admission: crate::config::InboundAdmissionConfig::default(),
    };
    assert_tier_authorized_test_config(&config);
    config
}

fn load_test_config(toml: &str) -> Config {
    Config::load_toml_with_diagnostics(&tier_authorized_uds_test_config(toml), "test config")
        .unwrap()
}

fn dynamic_test_manager() -> PeerManager {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        make_dynamic_manager_config(),
    )
}

fn test_tcp_ao() -> crate::config::TcpAoConfig {
    crate::config::TcpAoConfig {
        key: "secret".to_string(),
        send_id: 1,
        recv_id: 1,
        algorithm: "hmac(sha256)".to_string(),
        preferred: false,
        deprecated: false,
    }
}

fn deny_policy_chain() -> PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction};

    PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }])
}

fn named_deny_policy_chain(names: &[Option<&str>]) -> PolicyChain {
    use rustbgpd_policy::{NamedPolicy, Policy, PolicyAction};

    PolicyChain::from_named(
        names
            .iter()
            .map(|name| NamedPolicy {
                name: name.map(str::to_string),
                policy: Policy {
                    entries: Vec::new(),
                    default_action: PolicyAction::Deny,
                },
                rpol: None,
                honor_tail: false,
            })
            .collect(),
    )
}

fn policy_route_counter(
    metrics: &BgpMetrics,
    peer: &str,
    policy: &str,
    direction: &str,
    action: &str,
) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_policy_routes_total")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                let labels = metric.get_label();
                [
                    ("peer", peer),
                    ("policy", policy),
                    ("direction", direction),
                    ("action", action),
                ]
                .iter()
                .all(|(name, value)| {
                    labels
                        .iter()
                        .any(|label| label.name() == *name && label.value() == *value)
                })
                .then(|| metric.get_counter().get_value())
            })
        })
}

/// A deny chain padded to `depth + 1` copies of the deny policy —
/// content-distinct per depth. Per-peer distinct export targets keep a
/// snapshot off the import-tolerant export cohort (LAN-462 relaxed its
/// import-equality requirement, so a uniform import+export move now
/// partitions) and on the per-peer authoritative path these regressions pin.
fn distinct_deny_policy_chain(depth: usize) -> PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction};

    PolicyChain::new(
        (0..=depth)
            .map(|_| Policy {
                entries: Vec::new(),
                default_action: PolicyAction::Deny,
            })
            .collect(),
    )
}

fn validation_policy_chain(dependency: ImportValidationDependency) -> PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyStatement, RouteModifications};
    use rustbgpd_wire::{AspaValidation, RpkiValidation};

    let mut statement = PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Deny,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    };
    match dependency {
        ImportValidationDependency::Rpki => {
            statement.match_rpki_validation = Some(RpkiValidation::Invalid);
        }
        ImportValidationDependency::Aspa => {
            statement.match_aspa_validation = Some(AspaValidation::Invalid);
        }
    }

    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }])
}

fn insert_test_managed_peer(
    mgr: &mut PeerManager,
    addr: IpAddr,
    handle: PeerHandle,
    pending_refresh: bool,
) {
    insert_test_managed_peer_for_key(mgr, &key(addr), 65002, handle, pending_refresh);
}

fn insert_test_managed_peer_with_asn(
    mgr: &mut PeerManager,
    addr: IpAddr,
    remote_asn: u32,
    handle: PeerHandle,
    pending_refresh: bool,
) {
    insert_test_managed_peer_for_key(mgr, &key(addr), remote_asn, handle, pending_refresh);
}

fn insert_test_managed_peer_for_key(
    mgr: &mut PeerManager,
    peer_key: &PeerKey,
    remote_asn: u32,
    handle: PeerHandle,
    pending_refresh: bool,
) {
    let mut peer_config = make_config(peer_key.address, remote_asn);
    peer_config.interface.clone_from(&peer_key.interface);
    let transport = mgr.build_transport_config(&peer_config);
    let hold = transport.peer.hold_time;
    let session_id = u64::try_from(mgr.peers.len()).unwrap_or(u64::MAX - 1) + 1;
    mgr.peers.insert(
        peer_key.clone(),
        ManagedPeer::new(
            handle,
            session_id,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn,
                description: "test".to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: remote_asn != mgr.local_asn,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );
    mgr.register_session(session_id, peer_key);
    mgr.retain_neighbor_counters(peer_key);
}

/// Capture every managed peer's import counters from the published roster
/// under a fresh two-second deadline, as `GetPolicyStats` does.
pub(super) async fn roster_import_rows(
    roster: &rustbgpd_api::import_roster::ImportRosterReader,
) -> Result<
    Vec<(IpAddr, rustbgpd_transport::ImportPolicyTermHits)>,
    rustbgpd_transport::handle::ImportPolicyStatsError,
> {
    let roster = roster.load();
    rustbgpd_api::import_roster::capture_import(
        roster.peers(),
        tokio::time::Instant::now() + Duration::from_secs(2),
        &mut rustbgpd_api::import_roster::ImportCaptureProgress::default(),
    )
    .await
}

pub(super) fn installed_policy(
    generation: u64,
    chain: Option<&PolicyChain>,
) -> Arc<rustbgpd_transport::handle::InstalledImportPolicy> {
    Arc::new(rustbgpd_transport::handle::InstalledImportPolicy::new(
        rustbgpd_transport::SessionIdentity {
            id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
        },
        generation,
        chain,
    ))
}

fn stalled_policy_query_handle() -> PeerHandle {
    let (commands, mut command_rx) = mpsc::channel(4);
    let (publication, receiver) = tokio::sync::watch::channel(None);
    let task = tokio::spawn(async move {
        let mut held_queries = Vec::new();
        while let Some(command) = command_rx.recv().await {
            let command = super::test_support::acknowledge_test_shutdown(command);
            if matches!(command, rustbgpd_transport::PeerCommand::Shutdown) {
                break;
            }
            held_queries.push(command);
        }
        drop(publication);
        Ok(())
    });
    PeerHandle::from_parts_with_import_policy_counters(commands, task, receiver)
}

fn recording_runtime_config_handle() -> (PeerHandle, mpsc::UnboundedReceiver<u16>) {
    use rustbgpd_transport::PeerCommand;

    let (commands, mut command_rx) = mpsc::channel(16);
    let (seen_tx, seen_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            let command = super::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::UpdateRuntimeConfig { config, reply, .. } => {
                    let _ = seen_tx.send(config.gr_peer_restart_time_max);
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    (PeerHandle::from_parts(commands, task), seen_rx)
}

fn established_export_policy_test_session(
    addr: IpAddr,
    attempts: Arc<AtomicUsize>,
    fail_on_attempt: Option<usize>,
) -> PeerHandle {
    established_export_policy_test_session_with_queries(addr, attempts, fail_on_attempt).0
}

fn established_export_policy_test_session_with_queries(
    addr: IpAddr,
    attempts: Arc<AtomicUsize>,
    fail_on_attempt: Option<usize>,
) -> (PeerHandle, Arc<AtomicUsize>) {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let queries = Arc::new(AtomicUsize::new(0));
    let task_queries = Arc::clone(&queries);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            let command = super::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    let result = if fail_on_attempt == Some(attempt) {
                        Err(rustbgpd_transport::PeerCommandError::CommandFailed(
                            "injected export-policy apply failure".to_string(),
                        ))
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                PeerCommand::QueryState { reply } => {
                    task_queries.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Established,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: addr,
                        peer_asn: Some(65002),
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: Some(true),
                        remote_router_id: None,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 1,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    (PeerHandle::from_parts(session_tx, task), queries)
}

fn rollback_ordering_policy_session(
    addr: IpAddr,
    rib_tx: mpsc::Sender<RibUpdate>,
    fail_first_export: bool,
    rollback_export_delay: Option<Duration>,
) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        let mut export_attempts = 0;
        let mut refresh_attempts = 0;
        while let Some(command) = session_rx.recv().await {
            let command = super::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    export_attempts += 1;
                    let result = if fail_first_export && export_attempts == 1 {
                        Err(PeerCommandError::CommandFailed(
                            "injected final session failure".to_string(),
                        ))
                    } else {
                        if export_attempts > 1
                            && let Some(delay) = rollback_export_delay
                        {
                            tokio::time::sleep(delay).await;
                        }
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Established,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: addr,
                        peer_asn: Some(65002),
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: Some(true),
                        remote_router_id: None,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 1,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    refresh_attempts += 1;
                    if refresh_attempts > 1 {
                        let (marker_tx, marker_rx) = oneshot::channel();
                        let _ = rib_tx
                            .send(RibUpdate::QueryLocRibCount { reply: marker_tx })
                            .await;
                        let _ = marker_rx.await;
                    }
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

fn stalled_export_policy_test_session(
    addr: IpAddr,
) -> (
    PeerHandle,
    oneshot::Receiver<()>,
    Arc<tokio::sync::Notify>,
    Arc<AtomicUsize>,
) {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let (entered_tx, entered_rx) = oneshot::channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let task_release = Arc::clone(&release);
    let state_queries = Arc::new(AtomicUsize::new(0));
    let task_state_queries = Arc::clone(&state_queries);
    let task = tokio::spawn(async move {
        let mut entered_tx = Some(entered_tx);
        while let Some(command) = session_rx.recv().await {
            let command = super::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    if let Some(entered) = entered_tx.take() {
                        let _ = entered.send(());
                    }
                    task_release.notified().await;
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    task_state_queries.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Established,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: addr,
                        peer_asn: Some(65002),
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: Some(true),
                        remote_router_id: None,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 1,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    (
        PeerHandle::from_parts(session_tx, task),
        entered_rx,
        release,
        state_queries,
    )
}

fn insert_test_scoped_managed_peer(
    mgr: &mut PeerManager,
    addr: IpAddr,
    interface: &str,
    scope_id: u32,
    session_id: u64,
    handle: PeerHandle,
) {
    let mut peer_config = make_config(addr, 65002);
    peer_config.interface = Some(interface.to_string());
    peer_config.scope_id = Some(scope_id);
    let transport = mgr.build_transport_config(&peer_config);
    let hold = transport.peer.hold_time;
    let peer_key = scoped_key(addr, interface);
    mgr.peers.insert(
        peer_key.clone(),
        ManagedPeer::new(
            handle,
            session_id,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65002,
                description: interface.to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: true,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );
    mgr.register_session(session_id, &peer_key);
}

#[derive(Default)]
struct FakePeerCounters {
    start: AtomicU32,
    collision_dump: AtomicU32,
    query_state: AtomicU32,
    route_refresh: AtomicU32,
    activate_max_prefix_metrics: AtomicU32,
    shutdown: AtomicU32,
    stop: AtomicU32,
    stop_for_reconnect: AtomicU32,
    purge_reset: AtomicU32,
    administrative_reset: AtomicU32,
    /// The session establishes after reporting its state and before a
    /// conditional collision dump reaches it.
    established_before_dump: std::sync::atomic::AtomicBool,
    /// A conditional collision dump waits for `release_retirement` before the
    /// session reads it, as a session busy past the caller's deadline would.
    hold_retirement: std::sync::atomic::AtomicBool,
    release_retirement: tokio::sync::Notify,
    /// A held conditional collision dump reached the session and parked.
    retirement_started: tokio::sync::Notify,
    /// A held conditional collision dump claimed its ticket and replied.
    retirement_answered: tokio::sync::Notify,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MaxPrefixTrigger {
    Start,
    StartTwice,
    CollisionDump,
    Shutdown,
}

/// A session that is not Established takes a conditional collision dump as
/// an unconditional one.
fn unconditional_collision_dump(
    command: rustbgpd_transport::PeerCommand,
) -> rustbgpd_transport::PeerCommand {
    use rustbgpd_transport::PeerCommand;
    match command {
        PeerCommand::CollisionDumpUnlessEstablished { reply, .. } => {
            let _ = reply.send(Ok(true));
            PeerCommand::CollisionDump
        }
        other => other,
    }
}

fn max_prefix_on_command_peer_handle(
    peer_addr: IpAddr,
    session_id: u64,
    role: rustbgpd_transport::SessionRole,
    trigger: MaxPrefixTrigger,
    notify_tx: rustbgpd_transport::SessionNotificationSender,
    counters: Arc<FakePeerCounters>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut emitted = 0;
        while let Some(command) = session_rx.recv().await {
            let command = super::test_support::acknowledge_test_shutdown(command);
            let command = unconditional_collision_dump(command);
            let terminal = matches!(&command, PeerCommand::CollisionDump | PeerCommand::Shutdown);
            let should_emit = match command {
                PeerCommand::Start => {
                    counters.start.fetch_add(1, Ordering::SeqCst);
                    matches!(
                        trigger,
                        MaxPrefixTrigger::Start | MaxPrefixTrigger::StartTwice
                    )
                }
                PeerCommand::CollisionDump => {
                    counters.collision_dump.fetch_add(1, Ordering::SeqCst);
                    trigger == MaxPrefixTrigger::CollisionDump
                }
                PeerCommand::Shutdown => {
                    counters.shutdown.fetch_add(1, Ordering::SeqCst);
                    trigger == MaxPrefixTrigger::Shutdown
                }
                PeerCommand::Stop { .. } => {
                    counters.stop.fetch_add(1, Ordering::SeqCst);
                    false
                }
                PeerCommand::QueryState { reply } => {
                    // A CollisionDump target is one side of a detectable
                    // collision, so it must hold a connection (RFC 4271 §6.8).
                    let fsm_state = if trigger == MaxPrefixTrigger::CollisionDump {
                        SessionState::OpenConfirm
                    } else {
                        SessionState::Idle
                    };
                    let _ = reply.send(PeerSessionState {
                        peer_asn: Some(65002),
                        ..policy_test_peer_state(peer_addr, fsm_state)
                    });
                    false
                }
                _ => false,
            };
            let emission_limit = if trigger == MaxPrefixTrigger::StartTwice {
                2
            } else {
                1
            };
            if should_emit && emitted < emission_limit {
                emitted += 1;
                notify_tx
                    .send(SessionNotification::MaxPrefixExceeded {
                        session_id,
                        role,
                        peer_addr,
                        count: 501,
                        bound: 500,
                        family: None,
                        received: false,
                        path_limit: false,
                    })
                    .unwrap();
            }
            if terminal {
                break;
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

struct TaskDropCounter {
    dropped: Arc<AtomicU32>,
    notify: Option<Arc<Notify>>,
}

impl Drop for TaskDropCounter {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
        if let Some(notify) = &self.notify {
            notify.notify_one();
        }
    }
}

async fn stalled_shutdown_peer_handle(dropped: Arc<AtomicU32>) -> PeerHandle {
    stalled_shutdown_peer_handle_with_notify(dropped, None).await
}

async fn stalled_shutdown_peer_handle_with_notify(
    dropped: Arc<AtomicU32>,
    notify: Option<Arc<Notify>>,
) -> PeerHandle {
    let (commands, receiver) = mpsc::channel(1);
    commands
        .send(rustbgpd_transport::PeerCommand::Start)
        .await
        .expect("seed the deliberately full command channel");
    let task = tokio::spawn(async move {
        let _receiver = receiver;
        let _drop_counter = TaskDropCounter { dropped, notify };
        std::future::pending::<Result<(), rustbgpd_transport::TransportError>>().await
    });
    PeerHandle::from_parts(commands, task)
}

fn fake_peer_handle(
    peer_addr: IpAddr,
    state: SessionState,
    remote_router_id: Option<Ipv4Addr>,
    counters: Arc<FakePeerCounters>,
) -> PeerHandle {
    fake_peer_handle_with_route_refresh_reply(peer_addr, state, remote_router_id, counters, true)
}

#[expect(
    clippy::too_many_lines,
    reason = "the fake session answers every command the manager sends in one match"
)]
fn fake_peer_handle_with_route_refresh_reply(
    peer_addr: IpAddr,
    state: SessionState,
    remote_router_id: Option<Ipv4Addr>,
    counters: Arc<FakePeerCounters>,
    reply_to_route_refresh: bool,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut pending_route_refresh_replies = Vec::new();
        while let Some(cmd) = session_rx.recv().await {
            let cmd = crate::peer_manager::test_support::acknowledge_test_shutdown(cmd);
            match cmd {
                PeerCommand::Start => {
                    counters.start.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::QueryState { reply } => {
                    counters.query_state.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(PeerSessionState {
                        fsm_state: state,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: None,
                        remote_router_id,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 0,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    counters.route_refresh.fetch_add(1, Ordering::SeqCst);
                    if reply_to_route_refresh {
                        let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                    } else {
                        pending_route_refresh_replies.push(reply);
                    }
                }
                PeerCommand::ClaimCollisionPromotion { reply } => {
                    let _ = reply.send(true);
                }
                // A claimed candidate is synced from the managed record
                // before promotion (LAN-2512).
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::ActivateMaxPrefixMetrics { reply, .. } => {
                    counters
                        .activate_max_prefix_metrics
                        .fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(());
                }
                PeerCommand::CollisionDump => {
                    counters.collision_dump.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::CollisionDumpUnlessEstablished { reply, ticket } => {
                    let held = counters.hold_retirement.load(Ordering::SeqCst);
                    if held {
                        counters.retirement_started.notify_one();
                        counters.release_retirement.notified().await;
                    }
                    // As the session does: a withdrawn command is a no-op.
                    if !ticket.claim() {
                        continue;
                    }
                    let dumped = state != SessionState::Established
                        && !counters.established_before_dump.load(Ordering::SeqCst);
                    let _ = reply.send(Ok(dumped));
                    if held {
                        counters.retirement_answered.notify_one();
                    }
                    if dumped {
                        counters.collision_dump.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
                PeerCommand::ShutdownUnlessConnected { reply, .. } => {
                    let shut_down = !matches!(
                        state,
                        SessionState::Established
                            | SessionState::OpenSent
                            | SessionState::OpenConfirm
                    );
                    let _ = reply.send(Ok(shut_down));
                    if shut_down {
                        counters.shutdown.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
                PeerCommand::ShutdownUnlessEstablished { reply, .. } => {
                    let shut_down = state != SessionState::Established;
                    let _ = reply.send(Ok(shut_down));
                    if shut_down {
                        counters.shutdown.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
                PeerCommand::Shutdown => {
                    counters.shutdown.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::Stop { .. } => {
                    counters.stop.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::StopForReconnect { .. } => {
                    counters.stop_for_reconnect.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::PurgeReset => {
                    counters.purge_reset.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::AdministrativeReset { .. } => {
                    counters.administrative_reset.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

fn purge_back_to_idle_peer_handle(
    peer_addr: IpAddr,
    session_id: u64,
    role: rustbgpd_transport::SessionRole,
    notify_tx: rustbgpd_transport::SessionNotificationSender,
    counters: Arc<FakePeerCounters>,
) -> PeerHandle {
    let (commands, mut command_rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            let command = super::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::PurgeReset => {
                    notify_tx
                        .send(SessionNotification::BackToIdle {
                            session_id,
                            role,
                            peer_addr,
                        })
                        .unwrap();
                    counters.purge_reset.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::Shutdown => {
                    counters.shutdown.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

fn eligible_warm_checkpoint_state() -> WarmCheckpointSessionState {
    WarmCheckpointSessionState {
        fsm_state: SessionState::Established,
        peer_asn: Some(65002),
        peer_router_id: Some(Ipv4Addr::new(10, 0, 0, 2)),
        negotiated_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        peer_gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_gr_capable: true,
        peer_gr_restart_time: 120,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
    }
}

fn attach_test_pending_inbound(
    mgr: &mut PeerManager,
    peer_addr: IpAddr,
    handle: PeerHandle,
    session_id: u64,
) {
    mgr.peers
        .get_mut(&key(peer_addr))
        .expect("managed peer")
        .pending_inbound = Some(PendingInbound {
        recovery_reset: None,
        restart_reconnect: false,
        handle,
        session_id,
    });
    mgr.register_session(session_id, &key(peer_addr));
}

async fn wait_counter(counter: &AtomicU32, expected: u32) {
    for _ in 0..20 {
        if counter.load(Ordering::SeqCst) == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(counter.load(Ordering::SeqCst), expected);
}

fn config_neighbor(addr: IpAddr, remote_asn: u32) -> crate::config::Neighbor {
    crate::config::Neighbor {
        admin_down: None,
        admin_down_reason: None,
        tcp_mss: None,
        min_hold_time: None,
        address: addr.to_string(),
        interface: None,
        vrf: None,
        remote_asn: remote_asn.into(),
        description: None,
        peer_group: None,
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

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture mirrors ManagedPeer fields"
)]
fn insert_test_dynamic_managed_peer(
    mgr: &mut PeerManager,
    addr: IpAddr,
    session_id: u64,
    handle: PeerHandle,
    enabled: bool,
    range_addr: IpAddr,
    range_prefix_len: u8,
    range_peer_group: &str,
) {
    let peer_config = make_config(addr, 65030);
    let mut transport = mgr.build_transport_config(&peer_config);
    let accepted = AcceptedDynamicRange {
        addr: range_addr,
        prefix_len: range_prefix_len,
        peer_group: range_peer_group.to_string(),
    };
    transport.accepted_dynamic_range = Some(accepted.clone());
    let hold = transport.peer.hold_time;
    let peer_key = key(addr);
    mgr.peers.insert(
        peer_key.clone(),
        ManagedPeer::new(
            handle,
            session_id,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65030,
                description: format!("dynamic:{range_peer_group}"),
                peer_group: Some(range_peer_group.to_string()),
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: true,
                rfc8212_external: true,
                tcp_ao_protected: false,
                accepted_dynamic_range: Some(accepted),
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );
    mgr.register_session(session_id, &peer_key);
    mgr.dynamic_peer_count += 1;
    mgr.refresh_dynamic_neighbor_capacity_metrics();
}

/// Attribute a test-harness peer marked dynamic to a configured range, as
/// an accepted dynamic peer is: a dynamic peer no range admits cannot be
/// enabled (ADR-0086 amendment).
fn admit_test_dynamic_peer(mgr: &mut PeerManager, peer: &PeerKey) {
    let prefix_len = if peer.address.is_ipv4() { 32 } else { 128 };
    mgr.dynamic_ranges.push(dynamic::DynamicRange {
        addr: peer.address,
        prefix_len,
        peer_group: "test-dynamic".to_string(),
        remote_asn: 0,
        description: None,
        tcp_ao: None,
    });
    mgr.peers.get_mut(peer).unwrap().accepted_dynamic_range = Some(AcceptedDynamicRange {
        addr: peer.address,
        prefix_len,
        peer_group: "test-dynamic".to_string(),
    });
}

fn process_global_metric(metrics: &BgpMetrics, family_name: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == family_name)
        .map(|family| {
            assert_eq!(family.get_metric().len(), 1, "{family_name} series count");
            let metric = &family.get_metric()[0];
            assert!(
                metric.get_label().is_empty(),
                "{family_name} must remain label-free"
            );
            if family_name.ends_with("_total") {
                metric.get_counter().get_value()
            } else {
                metric.get_gauge().get_value()
            }
        })
}

fn assert_dynamic_neighbor_capacity(
    metrics: &BgpMetrics,
    used: f64,
    limit: f64,
    headroom: f64,
    rejections: f64,
) {
    assert_eq!(
        (
            process_global_metric(metrics, "bgp_dynamic_neighbor_slots_used"),
            process_global_metric(metrics, "bgp_dynamic_neighbor_slots_limit"),
            process_global_metric(metrics, "bgp_dynamic_neighbor_slots_headroom"),
            inbound_drop_metric(metrics, "dynamic_limit"),
        ),
        (Some(used), Some(limit), Some(headroom), Some(rejections))
    );
}

/// Every reason is exported at 0 from startup, so `Some(0.0)` means "never
/// dropped" and `None` means the series is missing.
fn bmp_identity_conflict_metric(metrics: &BgpMetrics, outcome: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_bmp_identity_conflicts_total")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "outcome" && label.value() == outcome)
                    .then(|| metric.get_counter().get_value())
            })
        })
}

fn inbound_drop_metric(metrics: &BgpMetrics, reason: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_inbound_connections_dropped_total")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "reason" && label.value() == reason)
                    .then(|| metric.get_counter().get_value())
            })
        })
}

fn peer_identity_gauge(
    metrics: &BgpMetrics,
    family_name: &str,
    peer: &str,
    interface: &str,
) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == family_name)
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                let has_peer = metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer);
                let has_interface = metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "interface" && label.value() == interface);
                (has_peer && has_interface).then(|| metric.get_gauge().get_value())
            })
        })
}

/// A session that answers as a real one does with or without Route Refresh:
/// its negotiated projection carries the capability, it refuses
/// `SendRouteRefresh` without it, it refuses an import change by the same
/// predicate the real session applies ([`ImportPolicyInstall::refused`]),
/// and it records every import chain it installs. An UPDATE that arrives
/// while the session holds a chain is judged under that chain, so a recorded
/// install is the window in which the session can accept routes under it.
///
/// The first `idle_queries` state queries report `Idle`; the session is
/// Established from then on, which is how a peer that comes up between a
/// caller's probe and its install is reproduced. With
/// `lose_route_refresh_on_install`, the first answered Route Refresh takes the
/// capability away: the peer reconnected without it after taking the chain.
/// Each administrative reset records how many chains the session had
/// installed when it arrived, in `resets`; the session stays up.
///
/// [`ImportPolicyInstall::refused`]: rustbgpd_transport::ImportPolicyInstall::refused
#[expect(
    clippy::too_many_arguments,
    reason = "one recording session stub; every argument is an independent axis a test sets"
)]
fn import_recording_handle(
    peer_addr: IpAddr,
    route_refresh: bool,
    idle_queries: usize,
    lose_route_refresh_on_install: bool,
    prior: Option<PolicyChain>,
    installed: InstalledImports,
    refreshes: Arc<AtomicUsize>,
    resets: ResetLog,
) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut route_refresh = route_refresh;
        let mut queries = 0usize;
        let mut current = prior;
        while let Some(cmd) = session_rx.recv().await {
            let cmd = crate::peer_manager::test_support::acknowledge_test_shutdown(cmd);
            match cmd {
                PeerCommand::QueryState { reply } => {
                    queries += 1;
                    let fsm_state = if queries <= idle_queries {
                        SessionState::Idle
                    } else {
                        SessionState::Established
                    };
                    let mut state = policy_test_peer_state(peer_addr, fsm_state);
                    state.negotiated_session = (fsm_state == SessionState::Established)
                        .then(|| test_negotiated_session(route_refresh));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy {
                    policy,
                    install,
                    reply,
                    ..
                } => {
                    let policy = policy.map(|chain| *chain);
                    if install.refused(queries >= idle_queries, route_refresh, policy != current) {
                        let _ = reply.send(Err(PeerCommandError::RouteRefreshUnsupported));
                    } else {
                        installed.lock().unwrap().push(policy.clone());
                        current = policy;
                        let _ = reply.send(Ok(()));
                    }
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    if route_refresh {
                        refreshes.fetch_add(1, Ordering::SeqCst);
                        // The peer reconnects without the capability once the
                        // change it took has been refreshed.
                        route_refresh &= !lose_route_refresh_on_install;
                        let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                    } else {
                        let _ = reply.send(Err(PeerCommandError::RouteRefreshUnsupported));
                    }
                }
                PeerCommand::AdministrativeReset { .. } => {
                    resets.lock().unwrap().push(installed.lock().unwrap().len());
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

type InstalledImports = Arc<std::sync::Mutex<Vec<Option<PolicyChain>>>>;

/// For each administrative reset a recording session received, how many
/// import chains it had installed when the reset arrived.
type ResetLog = Arc<std::sync::Mutex<Vec<usize>>>;

/// Return once `addr`'s session has handled every command queued before
/// this one. A reset is only admitted to the session's queue, so a test
/// reads the session's [`ResetLog`] after this handshake.
async fn session_drained(mgr: &PeerManager, addr: IpAddr) {
    PeerHandle::query_state_with(
        mgr.peers[&key(addr)].handle().commands_sender(),
        Duration::from_secs(5),
    )
    .await
    .expect("the session answers behind its queued commands");
}

/// Insert a peer at `peer_key` whose session is [`import_recording_handle`],
/// with `prior` as its running import chain.
fn install_import_recording_peer_at(
    mgr: &mut PeerManager,
    peer_key: &PeerKey,
    route_refresh: bool,
    idle_queries: usize,
    prior: Option<PolicyChain>,
) -> (InstalledImports, Arc<AtomicUsize>) {
    let (installed, refreshes, _resets) =
        install_reset_recording_peer_at(mgr, peer_key, route_refresh, idle_queries, prior);
    (installed, refreshes)
}

/// [`install_import_recording_peer_at`], also returning the session's
/// [`ResetLog`].
fn install_reset_recording_peer_at(
    mgr: &mut PeerManager,
    peer_key: &PeerKey,
    route_refresh: bool,
    idle_queries: usize,
    prior: Option<PolicyChain>,
) -> (InstalledImports, Arc<AtomicUsize>, ResetLog) {
    let installed = InstalledImports::default();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let resets = ResetLog::default();
    insert_test_managed_peer_for_key(
        mgr,
        peer_key,
        65002,
        import_recording_handle(
            peer_key.address,
            route_refresh,
            idle_queries,
            false,
            prior.clone(),
            Arc::clone(&installed),
            Arc::clone(&refreshes),
            Arc::clone(&resets),
        ),
        false,
    );
    mgr.peers.get_mut(peer_key).unwrap().import_policy = prior;
    (installed, refreshes, resets)
}

fn install_import_recording_peer(
    mgr: &mut PeerManager,
    addr: IpAddr,
    route_refresh: bool,
    prior: Option<PolicyChain>,
) -> (InstalledImports, Arc<AtomicUsize>) {
    install_import_recording_peer_at(mgr, &key(addr), route_refresh, 0, prior)
}

/// The Established-only negotiated projection a stub session reports.
///
/// Keep it coherent with how the same stub answers `SendRouteRefresh`: a
/// session that acks a refresh advertises the capability, and one that rejects
/// it does not. ADR-0112's import-presence gate reads exactly this field, so an
/// incoherent stub would let a test pass against a peer no real session could be.
fn test_negotiated_session(route_refresh: bool) -> rustbgpd_transport::NegotiatedSessionState {
    rustbgpd_transport::NegotiatedSessionState {
        prepared_restart: rustbgpd_transport::PreparedRestartClose::default(),
        restart_negotiated: false,
        bmp_peer_up_pending: false,
        ipv6_unicast_withheld: false,
        local_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        import_next_hop_self: rustbgpd_transport::PrePolicyNextHopSelf {
            ipv4: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ipv6: None,
        },
        hold_time: 90,
        keepalive_interval: 30,
        remote_router_id: Ipv4Addr::new(192, 0, 2, 1),
        four_octet_as: true,
        families: vec![(Afi::Ipv4, Safi::Unicast)],
        add_path_receive_families: Vec::new(),
        peer_route_refresh: route_refresh,
        import_replay_available: route_refresh,
        import_replay_awaits_end_of_rib: false,
        import_data_replay_available: route_refresh,
        peer_enhanced_route_refresh: false,
        peer_extended_message: false,
        outbound_max_message_bytes: rustbgpd_wire::MAX_MESSAGE_LEN,
        notification_graceful_restart: false,
        graceful_restart: None,
    }
}

/// Like `acking_policy_handle`, but counting `QueryState` and Route Refresh
/// sends so policy fan-out coverage can be asserted per peer.
fn acking_counted_policy_handle(peer_addr: IpAddr, counters: Arc<FakePeerCounters>) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            let cmd = crate::peer_manager::test_support::acknowledge_test_shutdown(cmd);
            match cmd {
                PeerCommand::QueryState { reply } => {
                    counters.query_state.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Established,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: None,
                        remote_router_id: None,
                        negotiated_session: Some(test_negotiated_session(true)),
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 0,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    counters.route_refresh.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// Minimal state snapshot shared by policy-command session models.
fn policy_test_peer_state(peer_addr: IpAddr, state: SessionState) -> PeerSessionState {
    PeerSessionState {
        fsm_state: state,
        connection_accepted: false,
        open_unanswered: false,
        peer_ip: peer_addr,
        peer_asn: None,
        prefix_count: 0,
        rejected_routes_retained: 0,
        policy_reject_counts: None,
        pre_policy_route_counts: None,
        max_prefix: MaxPrefixState::default(),
        four_octet_as: None,
        remote_router_id: None,
        negotiated_session: None,
        local_role: None,
        remote_role: None,
        role_negotiated: false,
        peer_paths_limits: Vec::new(),
        effective_add_path_send_limits: Vec::new(),
        updates_received: 0,
        updates_sent: 0,
        notifications_received: 0,
        notifications_sent: 0,
        messages_received: 0,
        messages_sent: 0,
        otc_routes_blocked: 0,
        import_policy_routes_permitted: 0,
        import_policy_routes_denied: 0,
        flap_count: 0,
        uptime_secs: 0,
        last_error: String::new(),
        last_error_unix_ms: 0,
        tcp_ao_info: None,
        tcp_ao_protected: false,
        slow_peer: false,
        reconnect_in_secs: 0,
        notification_idle_failures: 0,
    }
}

/// A peer handle that acknowledges policy hot-applies (and route refreshes), so
/// `update_runtime_policies_for_peer_key` succeeds and advances bookkeeping.
/// `fake_peer_handle`'s catch-all never replies to UpdateImport/ExportPolicy, so
/// it would time out — this one is for the resolved-policy-snapshot apply tests.
fn acking_policy_handle(peer_addr: IpAddr, state: SessionState) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            let cmd = crate::peer_manager::test_support::acknowledge_test_shutdown(cmd);
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: state,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: None,
                        remote_router_id: None,
                        negotiated_session: (state == SessionState::Established)
                            .then(|| test_negotiated_session(true)),
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 0,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// A peer handle whose session receiver is dropped, so every command send fails
/// — forces a per-peer policy hot-apply failure.
fn closed_peer_handle() -> PeerHandle {
    use rustbgpd_transport::PeerCommand;
    let (session_tx, session_rx) = mpsc::channel::<PeerCommand>(1);
    drop(session_rx);
    let task = tokio::spawn(async { Ok(()) });
    PeerHandle::from_parts(session_tx, task)
}

fn live_policy_test_manager() -> PeerManager {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    // Leak the RIB receiver so soft-reset / RIB sends during apply never fail.
    Box::leak(Box::new(rib_rx));
    PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
}

fn down(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        scope_permit: None,
        revision: 0,
        peer,
        state: rustbgpd_bfd::SessionState::Down,
        diagnostic: rustbgpd_bfd::Diagnostic::ControlDetectionTimeExpired,
        remote_admin_down: false,
        previous: Some(rustbgpd_bfd::SessionState::Up),
    }
}

/// A Down caused by the remote signaling `AdminDown` (RFC 5882 §4.1).
fn remote_admin_down(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        scope_permit: None,
        revision: 0,
        peer,
        state: rustbgpd_bfd::SessionState::Down,
        diagnostic: rustbgpd_bfd::Diagnostic::NeighborSignaledDown,
        remote_admin_down: true,
        previous: Some(rustbgpd_bfd::SessionState::Up),
    }
}

// A synthetic Up without a scripted retirement models a live actor.
fn live_scope_permit(peer: IpAddr) -> Option<rustbgpd_transport::link::BfdPermit> {
    static OWNER: std::sync::LazyLock<Arc<()>> = std::sync::LazyLock::new(|| Arc::new(()));
    matches!(peer, IpAddr::V6(ip) if ip.is_unicast_link_local())
        .then(|| rustbgpd_transport::link::BfdPermit::new(&OWNER))
}

fn up(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        scope_permit: live_scope_permit(peer),
        revision: 0,
        peer,
        state: rustbgpd_bfd::SessionState::Up,
        diagnostic: rustbgpd_bfd::Diagnostic::None,
        remote_admin_down: false,
        previous: Some(rustbgpd_bfd::SessionState::Init),
    }
}

/// ADR-0112 step 5 helper: a manager whose peers are governed by RFC 8212
/// enforcement, with the running config additionally claiming a global
/// explicit policy chain in both directions.
fn rfc8212_status_manager() -> (PeerManager, mpsc::Receiver<RibUpdate>) {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let mut config = make_dynamic_manager_config();
    config.global.ebgp_requires_policy = Some(true);
    // The running config says every neighbor inherits an explicit operator
    // chain. Nothing in the status derivation may consult it.
    config.policy.import_chain = vec!["operator-import".to_string()];
    config.policy.export_chain = vec!["operator-export".to_string()];
    mgr.replace_current_config(config);
    (mgr, rib_rx)
}

/// The one member of an authoritative export-policy batch. A snapshot walk
/// sends a peer alone in its export pair to the RIB as a batch of one.
fn sole_replacement(
    replacements: Vec<rustbgpd_rib::PeerExportPolicyReplacement>,
) -> rustbgpd_rib::PeerExportPolicyReplacement {
    assert_eq!(
        replacements.len(),
        1,
        "a peer alone in its export pair is a batch of one"
    );
    replacements.into_iter().next().unwrap()
}

/// Answer every RIB command the policy snapshot can emit, reporting a fixed
/// retained GR/LLGR stale count for `QueryPeerRetainedStale`.
fn spawn_rfc8212_rib_stub(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    retained_stale: usize,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::PublishDampeningOwners { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                    let _ = reply.send(retained_stale);
                }
                RibUpdate::ReplacePeerExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. } => {
                    let _ = reply.send(Ok(Vec::new()));
                }
                _ => {}
            }
        }
    })
}

mod admin_down;
mod bfd;
mod bfd_walk;
mod bmp_periodic;
mod bmp_switch;
mod candidate_sources;
mod cohort_budgets;
mod cohort_handoff;
mod collision;
mod command_fan_out;
mod config_mutation;
mod config_transaction;
mod configured_owners;
mod dampening_control;
mod dynamic_bfd;
mod dynamic_enable;
mod dynamic_ranges;
mod dynamic_retention;
mod events;
mod export_cohorts;
mod forwarding_state;
mod gr_static_reload;
mod gshut_late_toggle;
mod import_roster;
mod inbound_admission;
mod lifecycle;
mod link_failover;
mod local_address;
mod local_asn;
mod max_prefix;
mod metrics;
mod networks;
mod operator_read_wait;
mod outbound_limit_delete;
mod outbound_waits;
mod peer_groups;
mod persistence;
mod policy;
mod policy_apply;
mod policy_failures;
mod policy_stats;
mod queries;
mod recovery;
pub(super) mod reload_generation;
mod rfc8212;
mod session_crash;
mod session_options;
mod session_wait_rounds;
mod snapshots;
mod soft_reset;
mod staged_registration;
mod transport_config;
mod unnumbered;
mod vrf_ribs;
mod wait_sites;
mod walk_events;
