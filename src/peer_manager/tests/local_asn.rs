use super::*;
use rustbgpd_api::peer_types::{
    ConfigEvent, PeerGroupDefinition, PresenceAwareNeighborCreate, RemoteAsnMode,
};
use rustbgpd_wire::notification::open_subcode;
use rustbgpd_wire::{Afi, Capability, Message, NotificationCode, OpenMessage, Safi};

async fn connected_loopback_pair() -> (TcpStream, TcpStream, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst_addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(dst_addr), listener.accept());
    let client = client.unwrap();
    let (server, peer_addr) = server.unwrap();
    (client, server, peer_addr)
}

async fn read_bgp_message(stream: &mut TcpStream) -> Message {
    let mut header = [0u8; rustbgpd_wire::constants::HEADER_LEN];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut header))
        .await
        .expect("timed out reading BGP header")
        .unwrap();
    let total_len = usize::from(u16::from_be_bytes([header[16], header[17]]));
    let mut frame = vec![0u8; total_len];
    frame[..rustbgpd_wire::constants::HEADER_LEN].copy_from_slice(&header);
    tokio::time::timeout(
        Duration::from_secs(3),
        stream.read_exact(&mut frame[rustbgpd_wire::constants::HEADER_LEN..]),
    )
    .await
    .expect("timed out reading BGP body")
    .unwrap();
    let mut buf = bytes::Bytes::from(frame);
    rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::constants::MAX_MESSAGE_LEN)
        .expect("complete BGP frame")
}

async fn write_open(stream: &mut TcpStream, asn: u32, router_id: Ipv4Addr) {
    let open = OpenMessage {
        version: 4,
        my_as: u16::try_from(asn).unwrap_or(rustbgpd_wire::constants::AS_TRANS),
        hold_time: 90,
        bgp_identifier: router_id,
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn },
        ],
    };
    let mut buf = bytes::BytesMut::new();
    open.encode(&mut buf).unwrap();
    stream.write_all(&buf).await.unwrap();
}

fn new_test_manager_with_rib(
    local_asn: u32,
    router_id: Ipv4Addr,
) -> (PeerManager, mpsc::Receiver<rustbgpd_rib::RibUpdate>) {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let mgr = PeerManager::new(
        rx,
        local_asn,
        router_id,
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    (mgr, rib_rx)
}

fn new_test_manager(local_asn: u32, router_id: Ipv4Addr) -> PeerManager {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    PeerManager::new(
        rx,
        local_asn,
        router_id,
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
}

fn peer_group_def_with_local_asn(local_asn: Option<u32>) -> PeerGroupDefinition {
    PeerGroupDefinition {
        hold_time: None,
        min_hold_time: None,
        send_hold_time: None,
        max_prefixes: None,
        max_prefix_restart_seconds: None,
        md5_password: None,
        ttl_security: None,
        ttl_security_hops: None,
        families: Vec::new(),
        required_families: Vec::new(),
        graceful_restart: None,
        gr_restart_time: None,
        gr_peer_restart_time_max: None,
        gr_stale_routes_time: None,
        llgr_stale_time: None,
        local_address: None,
        local_asn,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        local_ipv6_nexthop: None,
        route_reflector_client: None,
        orr_vantage: None,
        route_server_client: None,
        per_client_best: None,
        remove_private_as: None,
        discard_path_attributes: Vec::new(),
        add_path: None,
        import_policy: Vec::new(),
        export_policy: Vec::new(),
        import_policy_chain: Vec::new(),
        export_policy_chain: Vec::new(),
    }
}

#[tokio::test]
async fn local_asn_sighup_reload_resets_only_changed_neighbor() {
    let base_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-asn-reload.sock"
principal = "local-admin"
[security.grpc.roles]
"local-admin" = "operator"
[[neighbors]]
address = "127.0.0.10"
remote_asn = 65002
local_asn = 65100
[[neighbors]]
address = "127.0.0.11"
remote_asn = 65003
"#;
    let updated_toml = base_toml.replace("local_asn = 65100", "local_asn = 65101");
    let initial =
        crate::config::Config::load_toml_with_diagnostics(base_toml, "test.toml").unwrap();
    let candidate =
        crate::config::Config::load_toml_with_diagnostics(&updated_toml, "test.toml").unwrap();

    let mut mgr = new_test_manager(65001, Ipv4Addr::new(10, 0, 0, 1));
    mgr.current_config = initial.clone();
    let peers: Vec<_> = initial
        .neighbors
        .iter()
        .map(|n| {
            PeerManager::peer_manager_config_from_resolved(
                initial.resolve_neighbor(n).unwrap(),
                false,
            )
        })
        .collect();
    mgr.add_configured_peers(peers).await.unwrap();

    let pk_changed = key("127.0.0.10".parse().unwrap());
    let pk_untouched = key("127.0.0.11".parse().unwrap());
    let sid_changed_before = mgr.peers[&pk_changed].session_id();
    let sid_untouched_before = mgr.peers[&pk_untouched].session_id();
    assert_eq!(
        mgr.peers[&pk_changed].transport_config.peer.local_asn,
        65100
    );
    assert_eq!(
        mgr.peers[&pk_changed].transport_config.peer.global_asn,
        65001
    );

    let actions = crate::config::plan_reload_peer_actions(&initial, &candidate).unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions[0].kind,
        crate::config::ReloadPeerActionKind::Replace
    );

    let outcome = Box::pin(mgr.apply_reload_generation(
        candidate,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(matches!(
        outcome,
        crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
    ));
    assert_ne!(mgr.peers[&pk_changed].session_id(), sid_changed_before);
    assert_eq!(
        mgr.peers[&pk_changed].transport_config.peer.local_asn,
        65101
    );
    assert_eq!(mgr.peers[&pk_untouched].session_id(), sid_untouched_before);
}

#[tokio::test]
async fn local_asn_dynamic_neighbor_inherits_and_open_rejects_global_and_local_asn() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-asn-dyn.sock"
principal = "local-admin"
[security.grpc.roles]
"local-admin" = "operator"
[peer_groups.migrated]
local_asn = 65100
[[dynamic_neighbors]]
prefix = "127.0.0.0/24"
peer_group = "migrated"
"#;
    let config = crate::config::Config::load_toml_with_diagnostics(toml_str, "test.toml").unwrap();

    for (forbidden_asn, rid) in [
        (65001u32, Ipv4Addr::new(10, 0, 0, 2)),
        (65100u32, Ipv4Addr::new(10, 0, 0, 3)),
    ] {
        let mut mgr = new_test_manager(65001, Ipv4Addr::new(10, 0, 0, 1));
        mgr.current_config = config.clone();
        mgr.add_dynamic_range("127.0.0.0/24".to_string(), "migrated".to_string(), 0, None)
            .unwrap();

        let (mut client, server, peer_addr) = connected_loopback_pair().await;
        mgr.accept_inbound(server, peer_addr, None, None, None)
            .await;
        let pk = key(peer_addr.ip());
        assert_eq!(mgr.peers[&pk].configured_local_asn, Some(65100));
        assert_eq!(mgr.peers[&pk].transport_config.peer.local_asn, 65100);
        assert_eq!(mgr.peers[&pk].transport_config.peer.global_asn, 65001);
        assert!(mgr.peers[&pk].transport_config.peer.remote_asn_external);

        let Message::Open(daemon_open) = read_bgp_message(&mut client).await else {
            panic!("expected daemon OPEN");
        };
        assert_eq!(daemon_open.my_as, 65100);

        write_open(&mut client, forbidden_asn, rid).await;
        let Message::Notification(notif) = read_bgp_message(&mut client).await else {
            panic!("expected NOTIFICATION Bad Peer AS for peer AS {forbidden_asn}");
        };
        assert_eq!(
            (notif.code, notif.subcode),
            (NotificationCode::OpenMessage, open_subcode::BAD_PEER_AS)
        );
    }
}

async fn run_equal_rid_collision_case(
    global_asn: u32,
    session_local_asn: u32,
    peer_asn: u32,
    expect_outbound_wins: bool,
) {
    let rid = Ipv4Addr::new(10, 0, 0, 2);
    let peer_addr = IpAddr::V4(rid);
    let mut mgr = new_test_manager(global_asn, rid);
    let primary = Arc::new(FakePeerCounters::default());
    let pending = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        peer_asn,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(rid),
            primary.clone(),
        ),
        false,
    );
    mgr.peers
        .get_mut(&key(peer_addr))
        .unwrap()
        .transport_config
        .peer = mgr.peers[&key(peer_addr)]
        .transport_config
        .peer
        .clone()
        .with_local_asn(session_local_asn);
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(rid),
            pending.clone(),
        ),
        2,
    );
    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: rid,
        peer_asn,
        graceful_restart: false,
    })
    .await;
    if expect_outbound_wins {
        wait_counter(&pending.collision_dump, 1).await;
        assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    } else {
        wait_counter(&primary.collision_dump, 1).await;
        assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn local_asn_collision_equal_router_id_compares_session_local_asn() {
    // global(65001) < peer(65050) < session_local(65100) => outbound wins
    run_equal_rid_collision_case(65001, 65100, 65050, true).await;
    // session_local(65010) < peer(65050) < global(65200) => inbound wins
    run_equal_rid_collision_case(65200, 65010, 65050, false).await;
}

fn load_rpol_local_asn_base_config() -> (tempfile::TempDir, crate::config::Config) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("policies")).expect("mkdir");
    std::fs::write(
        dir.path().join("policies/core.rpol"),
        "policy prepend-self { term pad-self { prepend as self 1; accept } }
         policy allow-all { term pass { accept } }
",
    )
    .expect("write rpol");
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-asn-api.sock"
principal = "local-admin"
[security.grpc.roles]
"local-admin" = "operator"
[policy]
rpol_files = ["policies/core.rpol"]
[peer_groups.migrated]
local_asn = 65100
[peer_groups.prepend_grp]
export_policy_chain = ["prepend-self"]
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65100
export_policy_chain = ["allow-all"]
"#;
    let cfg = crate::config::Config::load_toml_with_diagnostics_at(
        toml_str,
        "config.toml",
        Some(dir.path()),
    )
    .unwrap();
    (dir, cfg)
}

#[tokio::test]
async fn local_asn_runtime_api_mutations_refuse_export_prepend_as_self() {
    let (_dir, base) = load_rpol_local_asn_base_config();

    let mut cfg1 = base.clone();
    cfg1.neighbors[0].export_policy_chain = vec!["prepend-self".to_string()];
    assert!(cfg1.validate_structure().is_err());

    let mut cfg2 = base.clone();
    cfg2.policy.export_chain = vec!["prepend-self".to_string()];
    assert!(cfg2.validate_structure().is_ok());
    cfg2.neighbors[0].export_policy_chain.clear();
    assert!(cfg2.validate_structure().is_err());

    let mut cfg3 = base.clone();
    cfg3.neighbors[0].export_policy_chain.clear();
    cfg3.neighbors[0].peer_group = Some("prepend_grp".to_string());
    assert!(cfg3.validate_structure().is_err());

    let mut cfg4 = base.clone();
    cfg4.peer_groups.get_mut("prepend_grp").unwrap().local_asn = Some(65102);
    assert!(cfg4.validate_structure().is_err());

    let mut mgr = new_test_manager(65001, Ipv4Addr::new(10, 0, 0, 1));
    mgr.current_config = base;
    let peer_ip: IpAddr = "127.0.0.20".parse().unwrap();
    mgr.runtime_create_peer(Box::new(PresenceAwareNeighborCreate {
        address: Some(peer_ip),
        interface: None,
        remote_asn: 65009,
        remote_asn_mode: RemoteAsnMode::Numeric,
        description: Some("migrated-peer".to_string()),
        peer_group: Some("migrated".to_string()),
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        hold_time: None,
        min_hold_time: None,
        send_hold_time: None,
        max_prefixes: None,
        max_prefix_restart_seconds: None,
        remove_private_as: None,
        discard_path_attributes: None,
        local_role: None,
        families: None,
        required_families: None,
        route_server_client: None,
        per_client_best: None,
        strict_role: None,
        add_path: None,
    }))
    .await
    .unwrap();
    let pk = key(peer_ip);
    assert_eq!(mgr.peers[&pk].configured_local_asn, Some(65100));
    assert_eq!(mgr.peers[&pk].transport_config.peer.local_asn, 65100);
    assert_eq!(mgr.peers[&pk].transport_config.peer.global_asn, 65001);

    let sid_before = mgr.peers[&pk].session_id();
    mgr.apply_peer_group_change(
        ConfigEvent::SetPeerGroup {
            name: "migrated".to_string(),
            definition: peer_group_def_with_local_asn(Some(65105)),
            ack: None,
        },
        vec![pk.clone()],
    )
    .await
    .unwrap();
    assert_ne!(mgr.peers[&pk].session_id(), sid_before);
    assert_eq!(mgr.peers[&pk].configured_local_asn, Some(65105));
    assert_eq!(mgr.peers[&pk].transport_config.peer.local_asn, 65105);
}

/// Sequential reload removing `local_asn`, adding `prepend as self` to the
/// attached `.rpol` policy, and changing MD5 syncs `.rpol` before rebuilding
/// the neighbor. The running `local_asn` session must reject the interim
/// policy install with zero effect rather than advertising `[global.asn]` or
/// leaving the forbidden pairing behind if a later step fails.
/// Also verifies an accepted dynamic peer still running a deferred `local_asn`
/// refuses `prepend as self`, and verifies the reverse reload order (adding
/// `local_asn` while removing `prepend as self`, with an intermediate failure).
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end reload-order matrix covering forward, deferred-dynamic, direct add, and reverse paths"
)]
async fn local_asn_reload_order_never_pairs_running_local_asn_with_prepend_as_self() {
    let dir = tempfile::tempdir().expect("tempdir");
    let policies_dir = dir.path().join("policies");
    std::fs::create_dir_all(&policies_dir).expect("mkdir");
    let rpol_path = policies_dir.join("core.rpol");
    std::fs::write(&rpol_path, "policy p1 { term allow { accept } }\n").expect("write rpol");

    let base_toml = r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-asn-reload.sock"
principal = "local-admin"
[security.grpc.roles]
"local-admin" = "operator"
[policy]
rpol_files = ["policies/core.rpol"]
[peer_groups.migrated]
local_asn = 65100
export_policy_chain = ["p1"]
[[neighbors]]
address = "127.0.0.31"
remote_asn = 65002
local_asn = 65100
export_policy_chain = ["p1"]
md5_password = "old-secret"
"#;
    let base_cfg = crate::config::Config::load_toml_with_diagnostics_at(
        base_toml,
        "config.toml",
        Some(dir.path()),
    )
    .expect("base config");

    // Candidate removes local_asn, edits p1 to `prepend as self 1`, and changes MD5.
    std::fs::write(
        &rpol_path,
        "policy p1 { term allow { prepend as self 1; accept } }\n",
    )
    .expect("write updated rpol");
    let cand_toml = r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-asn-reload.sock"
principal = "local-admin"
[security.grpc.roles]
"local-admin" = "operator"
[policy]
rpol_files = ["policies/core.rpol"]
[peer_groups.migrated]
export_policy_chain = ["p1"]
[[neighbors]]
address = "127.0.0.31"
remote_asn = 65002
export_policy_chain = ["p1"]
md5_password = "new-secret"
"#;
    let cand_cfg = crate::config::Config::load_toml_with_diagnostics_at(
        cand_toml,
        "config.toml",
        Some(dir.path()),
    )
    .expect("candidate config must validate cleanly");

    // Start PeerManager with the running local_asn = 65100 session.
    let (mut mgr, mut rib_rx) = new_test_manager_with_rib(65001, Ipv4Addr::new(10, 0, 0, 1));
    mgr.current_config = base_cfg.clone();
    let peer_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let pk = key(peer_ip);
    let resolved0 = base_cfg.resolve_neighbor(&base_cfg.neighbors[0]).unwrap();
    let peer_cfg = PeerManager::peer_manager_config_from_resolved(resolved0.clone(), false);
    mgr.add_peer(peer_cfg).await.unwrap();
    while rib_rx.try_recv().is_ok() {}
    assert_eq!(mgr.peers[&pk].configured_local_asn, Some(65100));
    assert!(
        mgr.peers[&pk]
            .export_policy
            .as_ref()
            .and_then(rustbgpd_policy::PolicyChain::self_prepend_action)
            .is_none()
    );

    // Step 1 of sequential reload: SyncRpolPolicies with `prepend as self` MUST be rejected
    // with zero effect while 127.0.0.31 is still running local_asn = 65100.
    let outcome = mgr
        .sync_rpol_policies_owned(cand_cfg.policy.rpol_snapshot())
        .await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::RejectedNoEffect(_)),
        "SyncRpolPolicies must reject installing prepend as self onto running local_asn session, got: {outcome:?}"
    );
    assert!(
        mgr.peers[&pk]
            .export_policy
            .as_ref()
            .and_then(rustbgpd_policy::PolicyChain::self_prepend_action)
            .is_none(),
        "running local_asn session must keep its prior export policy"
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "rejected SyncRpolPolicies must send no policy update to the RIB"
    );

    // Direct policy snapshot install onto a running local_asn peer (e.g. an accepted
    // dynamic peer whose peer group removed local_asn, leaving configured_local_asn deferred)
    // is also rejected at the shared choke point.
    let cand_export = cand_cfg
        .resolve_neighbor(&cand_cfg.neighbors[0])
        .unwrap()
        .export_policy
        .clone();
    assert!(
        cand_export
            .as_ref()
            .and_then(rustbgpd_policy::PolicyChain::self_prepend_action)
            .is_some()
    );
    let snap_err = mgr
        .apply_resolved_policy_snapshot_classified(
            vec![rustbgpd_api::peer_types::ResolvedPeerPolicy {
                address: peer_ip,
                interface: None,
                vrf: None,
                import_policy: None,
                export_policy: cand_export.clone(),
            }],
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(
        snap_err.code,
        rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode::PreflightRejected
    );

    // Direct add_peer pairing local_asn with export prepend as self is also rejected.
    let mut bad_add = PeerManager::peer_manager_config_from_resolved(resolved0.clone(), false);
    bad_add.address = "127.0.0.32".parse().unwrap();
    bad_add.export_policy = cand_export;
    assert!(
        mgr.add_peer(bad_add).await.is_err(),
        "add_peer must refuse pairing local_asn with export prepend as self"
    );

    // Reverse order: running peer has NO local_asn and runs `prepend as self`;
    // candidate adds `local_asn = 65100` and removes `prepend as self` from p1.
    // Step 1 (SyncRpolPolicies removing `prepend as self`) succeeds; if a later step
    // fails before neighbor rebuild, the peer stays in a valid (no local_asn, no self-prepend) state.
    let (mut rev_mgr, rev_rib_rx) = new_test_manager_with_rib(65001, Ipv4Addr::new(10, 0, 0, 1));
    let (_rev_q_tx, rev_q_rx) = mpsc::channel(4);
    let rev_rib_actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rev_rib_rx, rev_q_rx, None, None, BgpMetrics::new())
            .with_local_as(65001)
            .run(),
    );
    rev_mgr.current_config = cand_cfg.clone();
    let rev_resolved = cand_cfg.resolve_neighbor(&cand_cfg.neighbors[0]).unwrap();
    rev_mgr
        .add_peer(PeerManager::peer_manager_config_from_resolved(
            rev_resolved,
            false,
        ))
        .await
        .unwrap();
    assert_eq!(rev_mgr.peers[&pk].configured_local_asn, None);
    assert!(
        rev_mgr.peers[&pk]
            .export_policy
            .as_ref()
            .and_then(rustbgpd_policy::PolicyChain::self_prepend_action)
            .is_some()
    );
    let rev_outcome = rev_mgr
        .sync_rpol_policies_owned(base_cfg.policy.rpol_snapshot())
        .await;
    assert!(
        matches!(rev_outcome, OwnedCatalogMutationOutcome::Success),
        "reverse order SyncRpolPolicies removing prepend as self must succeed: {rev_outcome:?}"
    );
    assert_eq!(rev_mgr.peers[&pk].configured_local_asn, None);
    assert!(
        rev_mgr.peers[&pk]
            .export_policy
            .as_ref()
            .and_then(rustbgpd_policy::PolicyChain::self_prepend_action)
            .is_none(),
        "after SyncRpolPolicies, peer has neither local_asn nor prepend as self even if later rebuild fails"
    );
    drop(rev_mgr);
    rev_rib_actor.await.unwrap();

    // Reverse order variant where SetPeerGroup adds local_asn while global export_chain
    // still carries `prepend as self` (before SetGlobalExportChain removes it):
    // SetPeerGroup rejects with zero effect.
    let mut pg_cfg = cand_cfg.clone();
    pg_cfg.policy.export_chain = vec!["p1".to_string()];
    pg_cfg
        .peer_groups
        .get_mut("migrated")
        .unwrap()
        .export_policy_chain
        .clear();
    pg_cfg.neighbors[0].peer_group = Some("migrated".to_string());
    pg_cfg.neighbors[0].export_policy_chain.clear();
    let (mut pg_mgr, _pg_rib) = new_test_manager_with_rib(65001, Ipv4Addr::new(10, 0, 0, 1));
    pg_mgr.current_config = pg_cfg;
    let pg_outcome = pg_mgr
        .apply_peer_group_change_owned(
            ConfigEvent::SetPeerGroup {
                name: "migrated".to_string(),
                definition: peer_group_def_with_local_asn(Some(65100)),
                ack: None,
            },
            vec![],
        )
        .await;
    assert!(
        matches!(pg_outcome, OwnedCatalogMutationOutcome::RejectedNoEffect(_)),
        "SetPeerGroup adding local_asn while global export_chain still has prepend as self must reject: {pg_outcome:?}"
    );
}

#[tokio::test]
async fn local_asn_mode_change_resets_only_affected_peer_and_reports_on_peer_info() {
    let (_dir, base) = load_rpol_local_asn_base_config();
    let mut mgr = new_test_manager(65001, Ipv4Addr::new(10, 0, 0, 1));
    mgr.current_config = base;

    let peer_a: IpAddr = "127.0.0.21".parse().unwrap();
    let peer_b: IpAddr = "127.0.0.22".parse().unwrap();
    mgr.runtime_create_peer(Box::new(PresenceAwareNeighborCreate {
        address: Some(peer_a),
        interface: None,
        remote_asn: 65009,
        remote_asn_mode: RemoteAsnMode::Numeric,
        description: Some("group-peer".to_string()),
        peer_group: Some("migrated".to_string()),
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        hold_time: None,
        min_hold_time: None,
        send_hold_time: None,
        max_prefixes: None,
        max_prefix_restart_seconds: None,
        remove_private_as: None,
        discard_path_attributes: None,
        local_role: None,
        families: None,
        required_families: None,
        route_server_client: None,
        per_client_best: None,
        strict_role: None,
        add_path: None,
    }))
    .await
    .unwrap();
    mgr.runtime_create_peer(Box::new(PresenceAwareNeighborCreate {
        address: Some(peer_b),
        interface: None,
        remote_asn: 65010,
        remote_asn_mode: RemoteAsnMode::Numeric,
        description: Some("direct-peer".to_string()),
        peer_group: None,
        local_address: None,
        local_asn: Some(65200),
        local_asn_mode: Some("prepend-both".to_string()),
        session_options: rustbgpd_transport::SessionOptions::default(),
        hold_time: None,
        min_hold_time: None,
        send_hold_time: None,
        max_prefixes: None,
        max_prefix_restart_seconds: None,
        remove_private_as: None,
        discard_path_attributes: None,
        local_role: None,
        families: None,
        required_families: None,
        route_server_client: None,
        per_client_best: None,
        strict_role: None,
        add_path: None,
    }))
    .await
    .unwrap();

    let pk_a = key(peer_a);
    let pk_b = key(peer_b);
    assert_eq!(
        mgr.peers[&pk_a].configured_local_asn_mode,
        Some(rustbgpd_fsm::LocalAsnMode::Replace)
    );
    assert_eq!(
        mgr.peers[&pk_b].configured_local_asn_mode,
        Some(rustbgpd_fsm::LocalAsnMode::PrependBoth)
    );
    assert_eq!(
        mgr.peers[&pk_b].transport_config.peer.local_asn_mode,
        rustbgpd_fsm::LocalAsnMode::PrependBoth
    );

    let group_sid_before = mgr.peers[&pk_a].session_id();
    let direct_sid_before = mgr.peers[&pk_b].session_id();
    let mut def = peer_group_def_with_local_asn(Some(65100));
    def.local_asn_mode = Some("keep-global".to_string());
    mgr.apply_peer_group_change(
        ConfigEvent::SetPeerGroup {
            name: "migrated".to_string(),
            definition: def,
            ack: None,
        },
        vec![pk_a.clone()],
    )
    .await
    .unwrap();
    assert_ne!(mgr.peers[&pk_a].session_id(), group_sid_before);
    assert_eq!(mgr.peers[&pk_b].session_id(), direct_sid_before);
    assert_eq!(
        mgr.peers[&pk_a].configured_local_asn_mode,
        Some(rustbgpd_fsm::LocalAsnMode::KeepGlobal)
    );
    assert_eq!(
        mgr.peers[&pk_a].transport_config.peer.local_asn_mode,
        rustbgpd_fsm::LocalAsnMode::KeepGlobal
    );
}

#[tokio::test]
async fn local_asn_review_collision_log_names_the_tiebreak_as() {
    let log = super::admin_down::CapturedLog::default();
    let writer = log.clone();
    let _guard = crate::test_support::capture_logs(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    run_equal_rid_collision_case(65001, 65100, 65050, true).await;
    let text = log.text();
    let line = text
        .lines()
        .find(|s| s.contains("collision: local wins"))
        .expect(&text);
    assert!(line.contains("65100"), "{line}");
}
