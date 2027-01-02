use super::*;
use rustbgpd_api::peer_types::{OwnedNeighborMutation, OwnedNeighborMutationOutcome};

/// Load-bearing producer-path proof: dropping the field at either
/// `ResolvedNeighbor` -> `PeerManagerConfig` or `PeerManagerConfig` -> `ManagedPeer`
/// makes the final assertion `None` while parsing/inheritance still passes.
#[tokio::test]
async fn inherited_max_prefix_restart_reaches_managed_peer() {
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[peer_groups.ix-members]
max_prefix_restart_seconds = 30

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "ix-members"
"#,
    );
    let resolved = config.resolved_neighbors().unwrap().pop().unwrap();
    let peer_config = PeerManager::peer_manager_config_from_resolved(resolved, false);
    assert_eq!(peer_config.max_prefix_restart_seconds, Some(30));

    let mut mgr = test_peer_manager();
    let peer = key(peer_config.address);
    mgr.add_peer(peer_config).await.unwrap();
    assert_eq!(
        mgr.peers[&peer].max_prefix_restart_seconds,
        Some(30),
        "manager must own the fully resolved restart policy"
    );
}

#[test]
fn add_dynamic_range_appends_and_is_matchable() {
    let mut mgr = dynamic_test_manager();
    let before = mgr.dynamic_ranges.len();
    let cfg_before = mgr.current_config.dynamic_neighbors.len();
    mgr.add_dynamic_range("10.0.0.0/24".into(), "ix-members".into(), 65002, None)
        .expect("add should succeed");
    assert_eq!(mgr.dynamic_ranges.len(), before + 1);
    assert_eq!(mgr.current_config.dynamic_neighbors.len(), cfg_before + 1);
    assert!(
        mgr.match_dynamic_range("10.0.0.5".parse().unwrap())
            .is_some(),
        "newly added range should match"
    );
}

#[test]
fn add_dynamic_range_refuses_ebgp_only_modes_before_mutation() {
    for fields in [
        "route_server_client = true",
        "role = \"peer\"",
        "remove_private_as = \"all\"",
    ] {
        let mut mgr = dynamic_test_manager();
        let group = toml::from_str(fields).unwrap();
        mgr.current_config
            .peer_groups
            .insert("external".into(), group);
        let before = mgr.current_config.dynamic_neighbors.clone();
        let prefix = "10.9.0.0/24";
        let err = mgr
            .add_dynamic_range(prefix.into(), "external".into(), 65001, None)
            .unwrap_err();
        assert!(
            matches!(err, rustbgpd_api::peer_types::DynamicRangeError::Invalid(ref reason) if reason.contains("eBGP")),
            "{err:?}"
        );
        assert_eq!(mgr.current_config.dynamic_neighbors, before);
        assert!(
            mgr.match_dynamic_range("10.9.0.1".parse().unwrap())
                .is_none()
        );
        mgr.add_dynamic_range(prefix.into(), "external".into(), 0, None)
            .unwrap();
    }
}

#[test]
fn add_dynamic_range_refuses_effective_dampening_before_mutation() {
    for global_default in [false, true] {
        let mut mgr = dynamic_test_manager();
        mgr.current_config.policy.route_flap_dampening =
            Some(crate::config::RouteFlapDampeningConfig {
                apply_to_ebgp: global_default,
                ..crate::config::RouteFlapDampeningConfig::default()
            });
        mgr.current_config
            .peer_groups
            .get_mut("ix-members")
            .unwrap()
            .route_flap_dampening = (!global_default).then_some(true);
        let before = mgr.dynamic_ranges.len();
        let cfg_before = mgr.current_config.dynamic_neighbors.len();
        for remote_asn in [0, 65002] {
            let error = mgr
                .add_dynamic_range("10.9.0.0/24".into(), "ix-members".into(), remote_asn, None)
                .unwrap_err();
            assert!(
                matches!(error, rustbgpd_api::peer_types::DynamicRangeError::Invalid(ref reason) if reason.contains("route_flap_dampening") && reason.contains("runtime integration is not implemented"))
            );
            assert_eq!(mgr.dynamic_ranges.len(), before);
            assert_eq!(mgr.current_config.dynamic_neighbors.len(), cfg_before);
            assert!(
                mgr.match_dynamic_range("10.9.0.1".parse().unwrap())
                    .is_none()
            );
        }
    }
}

#[test]
fn add_dynamic_range_rejects_empty_effective_families_before_mutation() {
    // Load-bearing: without the runtime family check, an IPv4 range under a
    // group whose only default family is disabled is persisted, and the next
    // config load rejects it.
    let mut mgr = dynamic_test_manager();
    mgr.current_config.peer_groups.insert(
        "no-v4".to_string(),
        crate::config::PeerGroupConfig {
            disable_ipv4_unicast: Some(true),
            ..Default::default()
        },
    );
    let before = mgr.dynamic_ranges.len();
    let cfg_before = mgr.current_config.dynamic_neighbors.len();
    let err = mgr
        .add_dynamic_range("10.9.0.0/24".into(), "no-v4".into(), 65002, None)
        .unwrap_err();
    assert!(
        matches!(
            &err,
            rustbgpd_api::peer_types::DynamicRangeError::Invalid(reason)
                if reason.contains("no-v4") && reason.contains("disable_ipv4_unicast")
        ),
        "{err}"
    );
    assert_eq!(mgr.dynamic_ranges.len(), before);
    assert_eq!(mgr.current_config.dynamic_neighbors.len(), cfg_before);

    mgr.add_dynamic_range("2001:db8:9::/64".into(), "no-v4".into(), 65002, None)
        .expect("the IPv6 range keeps its IPv6 default family");
    assert_eq!(mgr.dynamic_ranges.len(), before + 1);
    assert_eq!(mgr.current_config.dynamic_neighbors.len(), cfg_before + 1);
}

#[test]
fn add_dynamic_range_rejects_duplicate_effective_prefix() {
    let mut mgr = dynamic_test_manager();
    mgr.add_dynamic_range("10.0.0.0/24".into(), "ix-members".into(), 0, None)
        .unwrap();
    let count = mgr.dynamic_ranges.len();
    // 10.0.0.9/24 normalizes to the same 10.0.0.0/24 — must be rejected.
    let err = mgr
        .add_dynamic_range("10.0.0.9/24".into(), "ix-members".into(), 0, None)
        .expect_err("duplicate effective prefix should be rejected");
    assert!(
        matches!(
            err,
            rustbgpd_api::peer_types::DynamicRangeError::AlreadyExists(_)
        ),
        "{err}"
    );
    assert_eq!(
        mgr.dynamic_ranges.len(),
        count,
        "no range added on duplicate"
    );
}

#[test]
fn add_dynamic_range_rejects_unknown_peer_group() {
    let mut mgr = dynamic_test_manager();
    let err = mgr
        .add_dynamic_range("10.0.0.0/24".into(), "nonexistent".into(), 0, None)
        .expect_err("unknown peer group should be rejected");
    assert!(
        matches!(
            err,
            rustbgpd_api::peer_types::DynamicRangeError::NotFound(_)
        ),
        "{err}"
    );
}

#[test]
fn add_dynamic_range_rejects_listener_enforced_group_auth() {
    let mut mgr = dynamic_test_manager();
    // Listener MD5/GTSM inventories are startup/reload-pinned; a runtime
    // range referencing a group with either knob would report authentication
    // as configured while enforcing it on no socket.
    for (name, group) in [
        (
            "md5-members",
            crate::config::PeerGroupConfig {
                md5_password: Some("secret".to_string()),
                ..Default::default()
            },
        ),
        (
            "gtsm-members",
            crate::config::PeerGroupConfig {
                ttl_security: Some(true),
                ..Default::default()
            },
        ),
        (
            "mss-members",
            crate::config::PeerGroupConfig {
                tcp_mss: Some(1360),
                ..Default::default()
            },
        ),
    ] {
        mgr.current_config
            .peer_groups
            .insert(name.to_string(), group);
        let err = mgr
            .add_dynamic_range("10.9.0.0/24".into(), name.into(), 0, None)
            .expect_err("listener-enforced group auth must be rejected at runtime");
        assert!(
            matches!(
                &err,
                rustbgpd_api::peer_types::DynamicRangeError::Precondition(reason)
                    if reason.contains("reload it (SIGHUP)")
                        || reason.contains("static neighbors only")
            ),
            "{err}"
        );
    }
}

#[test]
fn add_dynamic_range_rejects_a_peer_group_that_enables_bfd() {
    let mut mgr = dynamic_test_manager();
    mgr.current_config.peer_groups.insert(
        "bfd-members".to_string(),
        crate::config::PeerGroupConfig {
            bfd: Some(crate::config::BfdConfig {
                profile: "default".to_string(),
                enabled: true,
                strict: false,
                multihop: false,
            }),
            ..Default::default()
        },
    );
    let error = mgr
        .add_dynamic_range("10.9.0.0/24".into(), "bfd-members".into(), 0, None)
        .expect_err("a range cannot inherit BFD at runtime");
    assert!(
        matches!(
            &error,
            rustbgpd_api::peer_types::DynamicRangeError::Precondition(reason)
                if reason.contains("enables BFD")
        ),
        "{error}"
    );
}

#[tokio::test]
async fn runtime_create_peer_rejects_listener_enforced_group_auth() {
    for (name, group) in [
        (
            "gtsm-members",
            crate::config::PeerGroupConfig {
                ttl_security: Some(true),
                ..Default::default()
            },
        ),
        (
            "mss-members",
            crate::config::PeerGroupConfig {
                tcp_mss: Some(1360),
                ..Default::default()
            },
        ),
    ] {
        let mut mgr = dynamic_test_manager();
        mgr.current_config
            .peer_groups
            .insert(name.to_string(), group);
        let err = mgr
            .runtime_create_peer(Box::new(
                rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                    address: Some("10.0.0.9".parse().unwrap()),
                    interface: None,
                    remote_asn: 65009,
                    remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
                    description: None,
                    peer_group: Some(name.to_string()),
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
                },
            ))
            .await
            .expect_err("runtime create resolving listener-enforced state must be rejected");
        assert!(
            matches!(
                &err,
                rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(reason)
                    if reason.contains("runtime peer CRUD")
            ),
            "{err}"
        );
        assert!(
            !mgr.current_config
                .neighbors
                .iter()
                .any(|neighbor| neighbor.address == "10.0.0.9"),
            "rejected create must not advance the config snapshot"
        );
    }
}

#[test]
fn add_dynamic_range_rejects_overlap_with_md5_protected_range() {
    let mut mgr = dynamic_test_manager();
    mgr.current_config.peer_groups.insert(
        "md5-members".to_string(),
        crate::config::PeerGroupConfig {
            md5_password: Some("secret".to_string()),
            ..Default::default()
        },
    );
    mgr.current_config
        .dynamic_neighbors
        .push(crate::config::DynamicNeighborConfig {
            prefix: "10.8.0.0/16".to_string(),
            peer_group: "md5-members".to_string(),
            remote_asn: 0,
            description: None,
            tcp_ao: None,
            bfd: None,
        });
    let err = mgr
        .add_dynamic_range("10.8.4.0/24".into(), "ix-members".into(), 0, None)
        .expect_err("overlap with an MD5-protected startup range must be rejected");
    assert!(
        matches!(
            &err,
            rustbgpd_api::peer_types::DynamicRangeError::Precondition(reason)
                if reason.contains("startup-pinned MD5-protected range")
        ),
        "{err}"
    );
}

/// LAN-910: the delete counterpart of the runtime-create fence. A protected
/// peer's inbound MD5 key / GTSM selector live on the startup/SIGHUP-pinned
/// listener; a runtime delete would leave the stale key installed and wedge
/// a delete-then-re-add. (`delete_peer_removes` keeps proving the unprotected
/// runtime delete path clean.)
#[tokio::test]
async fn delete_peer_rejects_listener_enforced_auth() {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let handle = tokio::spawn(mgr.run());

    let mut md5_config = make_config(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 65002);
    md5_config.md5_password = Some("secret".to_string().into());
    let mut gtsm_config = make_config(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 65003);
    gtsm_config.ttl_security_hops = Some(std::num::NonZeroU8::MIN);
    let mut mss_config = make_config(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)), 65004);
    mss_config.tcp_mss = Some(1360);

    for config in [md5_config, gtsm_config, mss_config] {
        let addr = config.address;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::AddPeer {
            config,
            reply: reply_tx,
        })
        .await
        .unwrap();
        assert!(reply_rx.await.unwrap().is_ok());

        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::DeletePeer {
            peer: key(addr),
            reply: reply_tx,
        })
        .await
        .unwrap();
        match reply_rx.await.unwrap() {
            Ok(_) => panic!("runtime delete of a listener-protected peer must be refused"),
            Err(err) => assert!(
                matches!(
                    &err,
                    rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(reason)
                        if reason.contains("runtime peer CRUD")
                ),
                "{err}"
            ),
        }
    }

    let (list_tx, list_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .unwrap();
    assert_eq!(
        list_rx.await.unwrap().len(),
        3,
        "refused deletes must leave the peers configured"
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// LAN-910: the delete counterpart of the runtime range-add fence. The
/// protected range models a startup-configured one (the add fence refuses to
/// create it at runtime). (`delete_dynamic_range_removes_and_stops_future_match`
/// keeps proving the unprotected runtime range delete clean.)
#[test]
fn delete_dynamic_range_rejects_listener_enforced_group_auth() {
    let mut mgr = dynamic_test_manager();
    for (name, group, prefix) in [
        (
            "md5-members",
            crate::config::PeerGroupConfig {
                md5_password: Some("secret".to_string()),
                ..Default::default()
            },
            "10.9.0.0/24",
        ),
        (
            "gtsm-members",
            crate::config::PeerGroupConfig {
                ttl_security: Some(true),
                ..Default::default()
            },
            "10.10.0.0/24",
        ),
        (
            "mss-members",
            crate::config::PeerGroupConfig {
                tcp_mss: Some(1360),
                ..Default::default()
            },
            "10.11.0.0/24",
        ),
    ] {
        mgr.current_config
            .peer_groups
            .insert(name.to_string(), group);
        mgr.current_config
            .dynamic_neighbors
            .push(crate::config::DynamicNeighborConfig {
                prefix: prefix.to_string(),
                peer_group: name.to_string(),
                remote_asn: 0,
                description: None,
                tcp_ao: None,
                bfd: None,
            });
        mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
        let err = mgr
            .delete_dynamic_range(prefix)
            .expect_err("runtime delete of a listener-protected range must be refused");
        assert!(
            matches!(
                &err,
                rustbgpd_api::peer_types::DynamicRangeError::Precondition(reason)
                    if reason.contains("runtime range CRUD")
            ),
            "{err}"
        );
        assert!(
            mgr.current_config
                .dynamic_neighbors
                .iter()
                .any(|range| range.prefix == prefix),
            "refused delete must keep the range configured"
        );
    }
}

/// LAN-910 Gap B verdict: `DeletePeerGroup` needs no `md5_password` /
/// `ttl_security` fence
/// of its own. A group's authentication reaches the listener only through
/// its members (static host keys, dynamic-range prefix keys), and any such
/// member already blocks the delete with `StillReferenced` — including
/// `[[dynamic_neighbors]]` ranges since LAN-906. An unreferenced group
/// contributes nothing to the listener inventory, so deleting it is safe.
#[tokio::test]
async fn delete_peer_group_referenced_by_md5_dynamic_range_is_refused() {
    let mut mgr = dynamic_test_manager();
    mgr.current_config.peer_groups.insert(
        "md5-members".to_string(),
        crate::config::PeerGroupConfig {
            md5_password: Some("secret".to_string()),
            ..Default::default()
        },
    );
    mgr.current_config
        .dynamic_neighbors
        .push(crate::config::DynamicNeighborConfig {
            prefix: "10.9.0.0/24".to_string(),
            peer_group: "md5-members".to_string(),
            remote_asn: 0,
            description: None,
            tcp_ao: None,
            bfd: None,
        });
    let err = mgr
        .apply_peer_group_change(
            rustbgpd_api::peer_types::ConfigEvent::DeletePeerGroup {
                name: "md5-members".to_string(),
                ack: None,
            },
            Vec::new(),
        )
        .await
        .expect_err("deleting a group still referenced by a dynamic range must be refused");
    assert!(
        matches!(&err, CatalogMutationError::StillReferenced { .. }),
        "{err:?}"
    );
    assert!(
        mgr.current_config.peer_groups.contains_key("md5-members"),
        "refused delete must keep the group"
    );
}

#[tokio::test]
async fn delete_unreferenced_tcp_mss_peer_group_requires_restart() {
    let mut mgr = dynamic_test_manager();
    mgr.current_config.peer_groups.insert(
        "mss-members".to_string(),
        crate::config::PeerGroupConfig {
            tcp_mss: Some(1360),
            ..Default::default()
        },
    );

    let error = mgr
        .apply_peer_group_change(
            rustbgpd_api::peer_types::ConfigEvent::DeletePeerGroup {
                name: "mss-members".to_string(),
                ack: None,
            },
            Vec::new(),
        )
        .await
        .expect_err("peer-group tcp_mss removal must be restart-required");
    assert!(
        matches!(error, CatalogMutationError::RestartRequired(_)),
        "{error}"
    );
    assert!(mgr.current_config.peer_groups.contains_key("mss-members"));
}

#[test]
fn runtime_dynamic_crud_rejects_startup_pinned_tcp_ao_ranges_and_overlaps() {
    let mut mgr = dynamic_test_manager();
    mgr.current_config.dynamic_neighbors[0].tcp_ao = Some(test_tcp_ao().into());

    let add_err = mgr
        .add_dynamic_range("127.0.1.0/24".into(), "ix-members".into(), 0, None)
        .expect_err("runtime add overlapping protected prefix must fail");
    assert!(
        matches!(
            &add_err,
            rustbgpd_api::peer_types::DynamicRangeError::Precondition(reason)
                if reason.contains("startup-pinned TCP-AO")
        ),
        "{add_err}"
    );

    let delete_err = mgr
        .delete_dynamic_range("127.0.0.0/8")
        .expect_err("runtime delete of protected prefix must fail");
    assert!(
        matches!(
            &delete_err,
            rustbgpd_api::peer_types::DynamicRangeError::Precondition(reason)
                if reason.contains("startup-pinned")
        ),
        "{delete_err}"
    );
}

#[test]
fn runtime_dynamic_add_rejects_static_tcp_ao_neighbor_coverage() {
    let mut mgr = dynamic_test_manager();
    let mut neighbor = config_neighbor("10.20.30.40".parse().unwrap(), 65002);
    neighbor.tcp_ao = Some(test_tcp_ao().into());
    mgr.current_config.neighbors.push(neighbor);

    let err = mgr
        .add_dynamic_range("10.0.0.0/8".into(), "ix-members".into(), 0, None)
        .expect_err("runtime range must not introduce plaintext over static TCP-AO");
    assert!(err.to_string().contains("static TCP-AO neighbor"), "{err}");
    assert!(
        mgr.dynamic_ranges
            .iter()
            .all(|range| range.addr != "10.0.0.0".parse::<IpAddr>().unwrap()),
        "rejected range must not mutate runtime state"
    );
}

#[tokio::test]
async fn dynamic_tcp_ao_snapshot_reports_protected_from_explicit_range_keyring() {
    let (tx, rx) = mpsc::channel(16);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut config = make_dynamic_manager_config();
    config.dynamic_neighbors[0].tcp_ao = Some(test_tcp_ao().into());
    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let client = client.unwrap();
    let (server, remote_addr) = accepted.unwrap();
    tx.send(PeerManagerCommand::AcceptInbound {
        stream: server,
        peer_addr: remote_addr,
        vrf: None,
        tcp_ao_info: Some(rustbgpd_transport::TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: true,
            ao_required: false,
            accept_icmps: false,
            current_key: 1,
            rnext_key: 1,
            pkt_good: 1,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: vec![rustbgpd_transport::TcpAoKeyState {
                peer: "127.0.0.0".parse().unwrap(),
                prefix_len: 8,
                send_id: 1,
                recv_id: 1,
                algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
                is_current: true,
                is_rnext: true,
                preferred: false,
                deprecated: false,
                vrf_ifindex: None,
                pkt_good: 1,
                pkt_bad: 0,
            }],
        }),
        tcp_ao_generation: Some(rustbgpd_transport::TcpAoRotationGeneration::STARTUP),
    })
    .await
    .unwrap();

    let (list_tx, list_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .unwrap();
    let peers = list_rx.await.unwrap();
    assert_eq!(peers.len(), 1);
    assert!(peers[0].is_dynamic);
    assert_eq!(peers[0].authentication, "tcp_ao");

    drop(client);
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[test]
fn delete_dynamic_range_removes_and_stops_future_match() {
    let mut mgr = dynamic_test_manager();
    mgr.add_dynamic_range("10.0.0.0/24".into(), "ix-members".into(), 0, None)
        .unwrap();
    let before = mgr.dynamic_ranges.len();
    assert!(
        mgr.match_dynamic_range("10.0.0.5".parse().unwrap())
            .is_some()
    );
    // Delete by a host-bit variant of the same network — effective-prefix match.
    let removed = mgr
        .delete_dynamic_range("10.0.0.7/24")
        .expect("delete by effective prefix should succeed");
    assert_eq!(mgr.dynamic_ranges.len(), before - 1);
    assert!(
        mgr.match_dynamic_range("10.0.0.5".parse().unwrap())
            .is_none(),
        "deleted range must no longer match (future accepts stop)"
    );
    assert_eq!(removed.prefix, "10.0.0.0/24");
    assert_eq!(removed.peer_group, "ix-members");
}

#[test]
fn delete_dynamic_range_unknown_returns_error() {
    let mut mgr = dynamic_test_manager();
    let err = mgr
        .delete_dynamic_range("192.0.2.0/24")
        .expect_err("deleting a missing range should error");
    assert!(
        matches!(
            err,
            rustbgpd_api::peer_types::DynamicRangeError::NotFound(_)
        ),
        "{err}"
    );
}

#[tokio::test]
async fn replace_config_snapshot_rebuilds_dynamic_range_matcher() {
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let config = make_dynamic_manager_config();
    let mut replacement = config.clone();
    replacement.dynamic_neighbors = vec![crate::config::DynamicNeighborConfig {
        prefix: "10.10.0.0/16".to_string(),
        peer_group: "ix-members".to_string(),
        remote_asn: 65010,
        description: Some("reload range".to_string()),
        tcp_ao: None,
        bfd: None,
    }];

    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    let (ack_tx, ack_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(replacement),
            deletions: Vec::new(),
            ack: Some(ack_tx),
        })
        .await
        .unwrap();
    ack_rx.await.unwrap().unwrap();

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListDynamicRanges { reply: reply_tx })
        .await
        .unwrap();
    let ranges = reply_rx.await.unwrap();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].prefix, "10.10.0.0/16");
    assert_eq!(ranges[0].peer_group, "ix-members");
    assert_eq!(ranges[0].remote_asn, 65010);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn replace_config_snapshot_updates_dynamic_neighbor_limit_and_metrics() {
    let mut config = make_dynamic_manager_config();
    config.global.dynamic_neighbor_limit = Some(100);
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let metrics = BgpMetrics::new();
    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
        None,
        config.clone(),
    );
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    assert_eq!(
        process_global_metric(&metrics, "bgp_dynamic_neighbor_slots_limit"),
        Some(100.0)
    );
    let mut replacement = config.clone();
    replacement.global.dynamic_neighbor_limit = Some(25);

    let (ack_tx, ack_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(replacement),
            deletions: Vec::new(),
            ack: Some(ack_tx),
        })
        .await
        .unwrap();
    ack_rx.await.unwrap().unwrap();

    assert_eq!(
        process_global_metric(&metrics, "bgp_dynamic_neighbor_slots_limit"),
        Some(25.0)
    );
    assert_eq!(
        process_global_metric(&metrics, "bgp_dynamic_neighbor_slots_headroom"),
        Some(25.0)
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// Load-bearing producer-path proof: `peer_address` must survive
/// `resolve_dynamic_neighbor` -> `peer_manager_config_from_resolved` ->
/// `build_transport_config`. Dropping it at any hop leaves the knob parsing
/// and validating while every session registers with no vantage at all.
#[test]
fn dynamic_peers_derive_distinct_orr_vantages_from_peer_address() {
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[peer_groups.rr-clients]
route_reflector_client = true
orr_vantage = "peer_address"

[[dynamic_neighbors]]
prefix = "10.0.8.0/24"
peer_group = "rr-clients"
remote_asn = 65001
"#,
    );
    let mgr = test_peer_manager();
    let group = &config.peer_groups["rr-clients"];

    for peer in ["10.0.8.42", "10.0.8.77"] {
        let addr: IpAddr = peer.parse().unwrap();
        let resolved = config
            .resolve_dynamic_neighbor(addr, 65001, "dynamic", group, "rr-clients", false)
            .unwrap();
        let peer_config = PeerManager::peer_manager_config_from_resolved(resolved, false);
        let transport = mgr.build_transport_config(&peer_config);
        assert_eq!(
            transport.orr_vantage,
            Some(addr),
            "dynamic peer {peer} must register its OWN address as its ORR vantage"
        );
    }
}

/// Proves that when `SessionNotification::OpenReceived` is processed on the lossless
/// coordination channel, `PeerManager` updates `managed.remote_asn`, `transport_config`,
/// and `bgp_peer_info` with the learned remote ASN, even if the lossy `StateChanged`
/// lifecycle notification was dropped due to channel overflow during a connection storm.
#[tokio::test]
async fn dynamic_peer_open_received_updates_remote_asn_and_metric_without_state_changed() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer = key(addr);

    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        addr,
        0,
        fake_peer_handle(addr, SessionState::OpenSent, None, counters),
        false,
    );
    mgr.peers.get_mut(&peer).unwrap().is_dynamic = true;

    // Simulate dynamic peer admission publishing the initial remote_asn="0" identity row.
    mgr.publish_peer_info_metric(&peer);

    let peer_info_remote_asn = |mgr: &PeerManager| -> Option<String> {
        mgr.metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_peer_info")
            .and_then(|family| {
                family.get_metric().iter().find_map(|metric| {
                    let has_peer = metric
                        .get_label()
                        .iter()
                        .any(|l| l.name() == "peer" && l.value() == "10.0.0.2");
                    if has_peer {
                        metric
                            .get_label()
                            .iter()
                            .find(|l| l.name() == "remote_asn")
                            .map(|l| l.value().to_string())
                    } else {
                        None
                    }
                })
            })
    };

    assert_eq!(peer_info_remote_asn(&mgr).as_deref(), Some("0"));

    let session_id = mgr.peers[&peer].session_id();

    // Session transitions to OpenConfirm, triggering OpenReceived on the lossless notify_tx.
    // Notice we deliberately DO NOT invoke handle_session_lifecycle_notification with
    // StateChanged, modeling a dropped StateChanged event on the bounded lossy channel.
    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65099,
        graceful_restart: false,
    })
    .await;

    // Peer state must reflect learned ASN immediately.
    let managed = mgr.peers.get(&peer).unwrap();
    assert_eq!(managed.remote_asn, 65099);
    assert_eq!(managed.transport_config.peer.remote_asn, 65099);

    // bgp_peer_info metric must report the learned ASN instead of 0.
    assert_eq!(peer_info_remote_asn(&mgr).as_deref(), Some("65099"));

    // Verify there are no duplicate bgp_peer_info rows for this peer.
    let peer_info_asns: Vec<String> = mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_peer_info")
        .map(|family| {
            family
                .get_metric()
                .iter()
                .filter(|m| {
                    m.get_label()
                        .iter()
                        .any(|l| l.name() == "peer" && l.value() == "10.0.0.2")
                })
                .filter_map(|m| {
                    m.get_label()
                        .iter()
                        .find(|l| l.name() == "remote_asn")
                        .map(|l| l.value().to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(peer_info_asns, vec!["65099".to_string()]);

    // If StateChanged arrives subsequently, it behaves idempotently.
    mgr.handle_session_lifecycle_notification(&SessionLifecycleNotification::StateChanged {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: addr,
        peer_asn: Some(65099),
        old: Some(SessionState::OpenConfirm),
        new: SessionState::Established,
        teardown_cause: None,
    });
    assert_eq!(mgr.peers[&peer].remote_asn, 65099);
    assert_eq!(peer_info_remote_asn(&mgr).as_deref(), Some("65099"));
}

/// ADR-0086 amendment (2026-11-06): removing a range releases its
/// admin-disabled members as well. Before, a disabled member kept its slot,
/// refused delete, and `enable` restarted it outside every range.
#[tokio::test]
async fn removing_a_range_releases_its_disabled_member() {
    assert_disabled_member_released(false).await;
}

/// A member still enabled when its range goes, then disabled, is released
/// too: the range change's own pass ran while it was enabled.
/// Mutation-red: without marking the disabled member for the idle-member
/// pass, it stays listed, holds its slot, and enable refuses it.
#[tokio::test]
async fn disabling_a_member_after_its_range_left_releases_it() {
    assert_disabled_member_released(true).await;
}

/// Accept one dynamic member in 127.0.0.0/8 through the real manager loop,
/// disable it and remove its range (in that order, or the reverse with
/// `remove_first`), then require it released.
async fn assert_disabled_member_released(remove_first: bool) {
    let (tx, rx) = mpsc::channel(16);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
        None,
        make_dynamic_manager_config(),
    );
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;
    // Unanswered RIB requests fail at once instead of waiting.
    let rib = tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    let bounded = Duration::from_secs(10);
    macro_rules! request {
        ($variant:ident { $($field:ident: $value:expr),* }) => {{
            let (reply, response) = oneshot::channel();
            tx.send(PeerManagerCommand::$variant { $($field: $value,)* reply })
                .await
                .unwrap();
            tokio::time::timeout(bounded, response)
                .await
                .expect("the manager answers")
                .unwrap()
        }};
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (client, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let (_client, (server, remote_addr)) = (client.unwrap(), accepted.unwrap());
    tx.send(PeerManagerCommand::AcceptInbound {
        stream: server,
        peer_addr: remote_addr,
        tcp_ao_info: None,
        tcp_ao_generation: None,
        vrf: None,
    })
    .await
    .unwrap();
    let peers = request!(ListPeers {});
    assert_eq!(peers.len(), 1);
    assert!(peers[0].is_dynamic);
    let peer = PeerKey::new(remote_addr.ip(), None, None);
    assert_eq!(
        process_global_metric(&metrics, "bgp_dynamic_neighbor_slots_used"),
        Some(1.0)
    );

    if !remove_first {
        request!(DisablePeer {
            peer: peer.clone(),
            reason: None
        })
        .unwrap();
    }
    let prefix = "127.0.0.0/8".to_string();
    let outcome = request!(OwnedNeighborMutation {
        mutation: OwnedNeighborMutation::DynamicDelete { prefix }
    });
    assert!(matches!(outcome, OwnedNeighborMutationOutcome::Success));
    if remove_first {
        // An enabled member keeps running until its session ends.
        assert_eq!(request!(ListPeers {}).len(), 1);
        request!(DisablePeer {
            peer: peer.clone(),
            reason: None
        })
        .unwrap();
    }

    // Mutation-red: without the release the disabled member stays listed,
    // holds its slot, refuses delete and enable restarts it.
    assert!(
        request!(ListPeers {}).is_empty(),
        "the disabled member is released"
    );
    assert_eq!(
        process_global_metric(&metrics, "bgp_dynamic_neighbor_slots_used"),
        Some(0.0)
    );
    assert!(matches!(
        request!(DeletePeer { peer: peer.clone() }),
        Err(rustbgpd_api::peer_types::PeerLifecycleError::NotFound(_))
    ));
    assert!(matches!(
        request!(EnablePeer { peer: peer.clone() }),
        Err(rustbgpd_api::peer_types::PeerLifecycleError::NotFound(_))
    ));

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    tokio::time::timeout(bounded, handle)
        .await
        .expect("the manager stops")
        .unwrap();
    rib.abort();
}

/// Backstop: while a disabled member no range admits is still present (the
/// range change not yet committed), `enable` refuses without effect. The
/// release then tears the member down with its RIB handle.
#[tokio::test]
async fn enable_refuses_a_dynamic_peer_no_range_admits() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new_with_config(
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
    );
    let address: IpAddr = "10.99.0.5".parse().unwrap();
    let (commands, mut receiver) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            if matches!(command, rustbgpd_transport::PeerCommand::Shutdown) {
                break;
            }
        }
        Ok(())
    });
    insert_test_dynamic_managed_peer(
        &mut mgr,
        address,
        1,
        PeerHandle::from_parts(commands, task),
        false,
        "10.99.0.0".parse().unwrap(),
        24,
        "ix-members",
    );
    // Mutation-red: without the coverage check enable starts the peer.
    let error = mgr.enable_peer(key(address)).await.unwrap_err();
    assert!(
        matches!(
            error,
            rustbgpd_api::peer_types::PeerLifecycleError::Precondition(_)
        ),
        "{error:?}"
    );
    assert!(!mgr.peers[&key(address)].enabled, "no mutation");

    let released = tokio::time::timeout(
        Duration::from_secs(10),
        mgr.release_unadmitted_idle_dynamic(),
    )
    .await
    .expect("the release settles");
    assert_eq!(released, 1);
    assert!(mgr.peers.is_empty());
    while let Ok(update) = rib_rx.try_recv() {
        if matches!(update, RibUpdate::PeerDeleted { .. }) {
            return;
        }
    }
    panic!("the released member's RIB state is deleted");
}

async fn create_inside_range(
    name: &str,
    group: crate::config::PeerGroupConfig,
) -> Result<(), rustbgpd_api::peer_types::PeerLifecycleError> {
    let mut mgr = dynamic_test_manager();
    mgr.current_config
        .peer_groups
        .insert(name.to_string(), group);
    mgr.current_config
        .dynamic_neighbors
        .push(crate::config::DynamicNeighborConfig {
            prefix: "10.0.0.0/24".to_string(),
            peer_group: name.to_string(),
            remote_asn: 0,
            description: None,
            tcp_ao: None,
            bfd: None,
        });
    let before = mgr.current_config.neighbors.clone();
    let outcome = mgr
        .runtime_create_peer(Box::new(
            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                address: Some("10.0.0.9".parse().unwrap()),
                interface: None,
                remote_asn: 65009,
                remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
                description: None,
                peer_group: None,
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
            },
        ))
        .await;
    assert_eq!(
        mgr.current_config.neighbors, before,
        "rejected create must not advance the config snapshot"
    );
    // The persisted snapshot still loads: the range and group are the
    // original file's, with no neighbor the next SIGHUP would reject.
    let rendered = toml::to_string(&mgr.current_config).unwrap();
    let reparsed: crate::config::Config = toml::from_str(&rendered).unwrap();
    reparsed.validate().unwrap();
    outcome
}

fn assert_restart_required(outcome: Result<(), rustbgpd_api::peer_types::PeerLifecycleError>) {
    let err = outcome.expect_err("a create inside an MD5/GTSM range must be refused");
    assert!(
        matches!(
            &err,
            rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(reason)
                if reason.contains("dynamic range")
        ),
        "{err}"
    );
}

/// A runtime-added neighbor that would derive a new RR mode needs a restart:
/// the RIB cannot start reflecting or stamp `CLUSTER_LIST` until then.
#[tokio::test]
async fn runtime_rr_client_add_with_a_derived_cluster_id_is_restart_required() {
    let mut mgr = dynamic_test_manager();
    mgr.current_config.peer_groups.insert(
        "rr-clients".to_string(),
        crate::config::PeerGroupConfig {
            route_reflector_client: Some(true),
            ..Default::default()
        },
    );
    let err = mgr
        .runtime_create_peer(Box::new(
            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                address: Some("10.0.0.9".parse().unwrap()),
                interface: None,
                remote_asn: 65001,
                remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
                description: None,
                peer_group: Some("rr-clients".to_string()),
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
            },
        ))
        .await
        .expect_err("deriving an RR mode at runtime needs a restart");
    assert!(
        matches!(
            &err,
            rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(reason)
                if reason.contains("cluster_id")
        ),
        "{err}"
    );
    assert!(
        !mgr.current_config
            .neighbors
            .iter()
            .any(|neighbor| neighbor.address == "10.0.0.9")
    );
}

#[tokio::test]
async fn runtime_neighbor_inside_md5_range_is_restart_required() {
    assert_restart_required(
        Box::pin(create_inside_range(
            "md5-members",
            crate::config::PeerGroupConfig {
                md5_password: Some("secret".to_string()),
                ..Default::default()
            },
        ))
        .await,
    );
}

#[tokio::test]
async fn runtime_neighbor_inside_gtsm_range_is_restart_required() {
    assert_restart_required(
        Box::pin(create_inside_range(
            "gtsm-members",
            crate::config::PeerGroupConfig {
                ttl_security: Some(true),
                ..Default::default()
            },
        ))
        .await,
    );
}

/// A dynamic range whose group makes accepted members RR clients derives a
/// cluster id the RIB never started with; refuse the range.
#[tokio::test]
async fn dynamic_rr_client_range_is_refused() {
    let mut mgr = dynamic_test_manager();
    mgr.current_config.peer_groups.insert(
        "rrdyn".to_string(),
        crate::config::PeerGroupConfig {
            route_reflector_client: Some(true),
            families: vec!["ipv4_unicast".to_string()],
            ..Default::default()
        },
    );
    assert_eq!(mgr.current_config.cluster_id(), None);
    let err = mgr
        .add_dynamic_range("192.0.2.0/24".to_string(), "rrdyn".to_string(), 65001, None)
        .expect_err("deriving RR mode through a dynamic range needs a restart");
    assert!(err.to_string().contains("route reflection"), "{err}");
    assert!(
        !mgr.current_config
            .dynamic_neighbors
            .iter()
            .any(|range| range.prefix == "192.0.2.0/24")
    );
}

/// A still-matched member whose group removed the restart duration keeps its
/// latch and loses the countdown, so it waits for an explicit enable.
#[tokio::test]
async fn dynamic_sweep_clears_a_removed_restart_duration() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 78));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        78,
        fake_peer_handle(addr, SessionState::Idle, None, counters),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    let peer = key(addr);
    mgr.peers.get_mut(&peer).unwrap().max_prefix_restart_seconds = Some(30);
    assert!(mgr.install_max_prefix_latch(peer.clone(), 78, "max-prefix".into(), Some(30)));
    assert!(
        mgr.current_config.peer_groups["ix-members"]
            .max_prefix_restart_seconds
            .is_none()
    );

    mgr.reconcile_stale_dynamic_max_prefix_restarts();
    assert_eq!(mgr.max_prefix_latches[&peer].deadline, None);
    assert_eq!(mgr.peers[&peer].max_prefix_restart_seconds, None);
    assert!(mgr.max_prefix_latches.contains_key(&peer));
}
