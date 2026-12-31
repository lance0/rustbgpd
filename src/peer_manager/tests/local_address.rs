use super::*;
use rustbgpd_api::peer_types::{
    ConfigEvent, PeerGroupDefinition, PresenceAwareNeighborCreate, RemoteAsnMode,
};
use rustbgpd_telemetry::reason_labels::InboundConnectionDropReason;

async fn connected_loopback_pair(dst_local: &str) -> (TcpStream, TcpStream, SocketAddr) {
    let listener = TcpListener::bind(format!("{dst_local}:0")).await.unwrap();
    let dst_addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(dst_addr), listener.accept());
    let client = client.unwrap();
    let (server, peer_addr) = server.unwrap();
    (client, server, peer_addr)
}

fn inbound_drops(metrics: &BgpMetrics, reason: InboundConnectionDropReason) -> f64 {
    inbound_drop_metric(metrics, reason.as_str()).unwrap_or(0.0)
}

fn empty_peer_group_definition() -> PeerGroupDefinition {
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
async fn static_neighbor_refuses_inbound_on_wrong_local_address_and_accepts_matching() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
    );

    // Peer address is 127.0.0.1 (what loopback client dials from by default);
    // expected local destination address is 127.0.0.2.
    let peer_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let expected_local: IpAddr = "127.0.0.2".parse().unwrap();
    let mut cfg = make_config(peer_ip, 65002);
    cfg.local_address = Some(expected_local);
    mgr.add_peer(cfg).await.unwrap();

    // Connection arriving on 127.0.0.3 (wrong local address) must be closed and counted.
    let (mut wrong_client, wrong_server, wrong_peer_addr) =
        connected_loopback_pair("127.0.0.3").await;
    assert_eq!(wrong_peer_addr.ip(), peer_ip);
    assert_eq!(
        wrong_server.local_addr().unwrap().ip(),
        "127.0.0.3".parse::<IpAddr>().unwrap()
    );

    mgr.accept_inbound(wrong_server, wrong_peer_addr, None, None)
        .await;

    assert_eq!(
        inbound_drops(&metrics, InboundConnectionDropReason::Unconfigured),
        1.0,
        "wrong local_address must increment inbound drop counter"
    );
    let mut byte = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), wrong_client.read(&mut byte))
        .await
        .expect("wrong local_address connection must be closed promptly")
        .unwrap();
    assert_eq!(n, 0, "expected EOF on refused wrong local_address stream");

    // Connection arriving on 127.0.0.2 (matching local address) must be accepted
    // and begin BGP OPEN exchange.
    let (mut ok_client, ok_server, ok_peer_addr) = connected_loopback_pair("127.0.0.2").await;
    assert_eq!(ok_peer_addr.ip(), peer_ip);
    mgr.accept_inbound(ok_server, ok_peer_addr, None, None)
        .await;

    assert_eq!(
        inbound_drops(&metrics, InboundConnectionDropReason::Unconfigured),
        1.0,
        "matching local_address must not increment drop counter"
    );
    let mut header = [0u8; 19];
    tokio::time::timeout(Duration::from_secs(2), ok_client.read_exact(&mut header))
        .await
        .expect("matching local_address connection must receive BGP OPEN")
        .unwrap();
    assert_eq!(
        header[18], 1,
        "expected BGP OPEN (type 1) on matching local_address"
    );
}

#[tokio::test]
async fn neighbor_without_local_address_accepts_inbound_on_any_local_address() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
    );

    let peer_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let cfg = make_config(peer_ip, 65002);
    assert_eq!(cfg.local_address, None);
    mgr.add_peer(cfg).await.unwrap();

    // Arriving on 127.0.0.3 works because local_address is unset.
    let (mut client, server, peer_addr) = connected_loopback_pair("127.0.0.3").await;
    mgr.accept_inbound(server, peer_addr, None, None).await;

    assert_eq!(
        inbound_drops(&metrics, InboundConnectionDropReason::Unconfigured),
        0.0
    );
    let mut header = [0u8; 19];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut header))
        .await
        .expect("neighbor without local_address must accept inbound on any local address")
        .unwrap();
    assert_eq!(header[18], 1);
}

#[tokio::test]
async fn dynamic_neighbor_inherits_peer_group_local_address_and_filters_inbound() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-addr-dyn.sock"
principal = "local-admin"

[security.grpc.roles]
"local-admin" = "operator"

[peer_groups.dyn_lo]
local_address = "127.0.0.2"

[[dynamic_neighbors]]
prefix = "127.0.0.0/24"
peer_group = "dyn_lo"
remote_asn = 65002
"#;
    let config = crate::config::Config::load_toml_with_diagnostics(toml_str, "test.toml").unwrap();
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
    );
    mgr.current_config = config.clone();
    mgr.add_dynamic_range(
        "127.0.0.0/24".to_string(),
        "dyn_lo".to_string(),
        65002,
        None,
    )
    .unwrap();

    // Wrong local address 127.0.0.3 -> dropped, no dynamic peer created.
    let (mut wrong_client, wrong_server, wrong_peer_addr) =
        connected_loopback_pair("127.0.0.3").await;
    mgr.accept_inbound(wrong_server, wrong_peer_addr, None, None)
        .await;
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert_eq!(
        inbound_drops(&metrics, InboundConnectionDropReason::Unconfigured),
        1.0
    );
    let mut byte = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), wrong_client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    // Matching local address 127.0.0.2 -> accepted, dynamic peer carries local_address.
    let (mut ok_client, ok_server, ok_peer_addr) = connected_loopback_pair("127.0.0.2").await;
    mgr.accept_inbound(ok_server, ok_peer_addr, None, None)
        .await;
    assert_eq!(mgr.dynamic_peer_count, 1);
    let key = key(ok_peer_addr.ip());
    let managed = mgr.peers.get(&key).expect("dynamic peer must exist");
    assert_eq!(
        managed.configured_local_address,
        Some("127.0.0.2".parse().unwrap())
    );
    assert_eq!(
        managed.transport_config.local_address,
        Some("127.0.0.2".parse().unwrap())
    );
    let mut header = [0u8; 19];
    tokio::time::timeout(Duration::from_secs(2), ok_client.read_exact(&mut header))
        .await
        .expect("dynamic peer on matching local_address must send BGP OPEN")
        .unwrap();
    assert_eq!(header[18], 1);

    // Changing the peer group's local_address classifies the live dynamic session
    // as Replace (effective next session) and refuses takeover under the old address.
    let mut updated = mgr.current_config.clone();
    updated.peer_groups.get_mut("dyn_lo").unwrap().local_address = Some("127.0.0.4".to_string());
    assert_eq!(
        mgr.peers[&key].dynamic_session_change(&updated, true),
        Some(crate::config::ReloadPeerActionKind::Replace)
    );
    mgr.current_config = updated;
    assert!(!mgr.dynamic_takeover_admitted(&key));
}

#[tokio::test]
async fn api_add_neighbor_and_peer_group_local_address_change_replace_session() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-addr-api.sock"
principal = "local-admin"

[security.grpc.roles]
"local-admin" = "operator"

[peer_groups.core]
local_address = "127.0.0.2"
"#;
    let config = crate::config::Config::load_toml_with_diagnostics(toml_str, "test.toml").unwrap();
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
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
    mgr.current_config = config;

    let peer_ip: IpAddr = "127.0.0.10".parse().unwrap();
    mgr.runtime_create_peer(Box::new(PresenceAwareNeighborCreate {
        address: Some(peer_ip),
        interface: None,
        remote_asn: 65001,
        remote_asn_mode: RemoteAsnMode::Numeric,
        description: Some("ibgp-peer".to_string()),
        peer_group: Some("core".to_string()),
        local_address: None,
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
    let initial_session_id = mgr.peers[&pk].session_id();
    assert_eq!(
        mgr.peers[&pk].transport_config.local_address,
        Some("127.0.0.2".parse().unwrap())
    );
    assert_eq!(
        mgr.peers[&pk].configured_local_address,
        Some("127.0.0.2".parse().unwrap())
    );

    // Update peer group's local_address via API -> replaces the session with a new session_id.
    let mut definition = empty_peer_group_definition();
    definition.local_address = Some("127.0.0.3".to_string());
    mgr.apply_peer_group_change(
        ConfigEvent::SetPeerGroup {
            name: "core".to_string(),
            definition,
            ack: None,
        },
        vec![pk.clone()],
    )
    .await
    .unwrap();

    assert_ne!(
        mgr.peers[&pk].session_id(),
        initial_session_id,
        "changing local_address through API must replace the session"
    );
    assert_eq!(
        mgr.peers[&pk].transport_config.local_address,
        Some("127.0.0.3".parse().unwrap())
    );
    assert_eq!(
        mgr.peers[&pk].configured_local_address,
        Some("127.0.0.3".parse().unwrap())
    );
}
