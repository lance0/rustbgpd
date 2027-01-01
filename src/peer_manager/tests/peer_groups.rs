use super::*;
use rustbgpd_api::peer_types::OwnedCatalogMutationOutcome;

pub(super) fn edge_group_definition(
    hold_time: Option<u16>,
) -> rustbgpd_api::peer_types::PeerGroupDefinition {
    rustbgpd_api::peer_types::PeerGroupDefinition {
        min_hold_time: None,
        hold_time,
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
        local_asn: None,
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

pub(super) fn set_edge_hold_time_event(hold_time: u16) -> rustbgpd_api::peer_types::ConfigEvent {
    rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
        name: "edge".to_string(),
        definition: edge_group_definition(Some(hold_time)),
        ack: None,
    }
}

fn peer_group_reshape_manager(config: Config) -> PeerManager {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    // Leak the RIB receiver so session sends during delete/re-add never fail.
    Box::leak(Box::new(rib_rx));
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
        config,
    )
}

#[tokio::test]
async fn dynamic_local_as_refuses_remove_private_as_group_edit() {
    let mut mgr = dynamic_test_manager();
    mgr.add_dynamic_range("10.9.0.0/24".into(), "ix-members".into(), 65001, None)
        .unwrap();
    let prior = mgr.current_config.clone();
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&prior.peer_groups["ix-members"]);
    definition.remove_private_as = Some("all".into());
    let error = mgr
        .apply_peer_group_change(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "ix-members".into(),
                definition,
                ack: None,
            },
            Vec::new(),
        )
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("remove_private_as requires eBGP"),
        "{error}"
    );
    assert_eq!(mgr.current_config, prior);
}

#[tokio::test]
async fn dynamic_hot_edit_leaves_private_as_removal_to_negotiated_export() {
    use rustbgpd_transport::RemovePrivateAs;
    let mut mgr = dynamic_test_manager();
    let addr = "127.0.0.91".parse().unwrap();
    let (handle, _caps) = recording_runtime_config_handle();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        91,
        handle,
        true,
        "127.0.0.0".parse().unwrap(),
        8,
        "ix-members",
    );
    let mut next = mgr.current_config.clone();
    next.peer_groups
        .get_mut("ix-members")
        .unwrap()
        .remove_private_as = Some("all".into());
    for asn in [0, 65001, 65002] {
        let live = mgr.peers.get_mut(&key(addr)).unwrap();
        live.remote_asn = asn;
        live.transport_config.peer.remote_asn = asn;
        live.rfc8212_external = true;
        let cohort = mgr.peer_group_hot_cohort(&next, "ix-members", &[]).unwrap();
        assert_eq!(
            cohort[0].0.remove_private_as,
            RemovePrivateAs::All,
            "learned AS {asn}"
        );
    }
}

#[tokio::test]
async fn targeted_required_family_edit_revalidates_dynamic_consumers() {
    // Load-bearing: skipping whole-config validation in SetPeerGroup commits
    // IPv6 as required even though the existing IPv4 dynamic range defaults
    // to IPv4 only. The static IPv6 member proves the group is referenced by
    // both consumer shapes without itself making the edit invalid.
    let config = load_test_config(&format!(
        "{}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"edge\"\n",
        EDGE_GROUP_TOML
            .replace("10.0.0.2", "2001:db8::2")
            .replace("10.0.0.3", "2001:db8::3")
            .replace("10.0.0.4", "2001:db8::4")
    ));
    let prior = config.clone();
    let mut mgr = peer_group_reshape_manager(config);
    let mut definition = edge_group_definition(Some(90));
    definition.required_families = vec!["ipv6_unicast".to_string()];
    let err = mgr
        .apply_peer_group_change(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys(["2001:db8::2".parse().unwrap()]),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("required family"), "{err}");
    assert_eq!(mgr.current_config, prior);
}

#[tokio::test]
async fn owned_peer_group_validation_rejection_is_typed_no_effect() {
    let config = load_test_config(&format!(
        "{}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"edge\"\n",
        EDGE_GROUP_TOML
            .replace("10.0.0.2", "2001:db8::2")
            .replace("10.0.0.3", "2001:db8::3")
            .replace("10.0.0.4", "2001:db8::4")
    ));
    let prior = config.clone();
    let mut mgr = peer_group_reshape_manager(config);
    let mut definition = edge_group_definition(Some(90));
    definition.required_families = vec!["ipv6_unicast".to_string()];

    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys(["2001:db8::2".parse().unwrap()]),
        )
        .await;
    assert!(matches!(
        outcome,
        rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::RejectedNoEffect(_)
    ));
    assert_eq!(mgr.current_config, prior);
}

#[tokio::test]
async fn peer_group_bfd_membership_edits_reject_before_effects() {
    use rustbgpd_api::peer_types::{ConfigEvent, OwnedCatalogMutationOutcome};
    let source = format!(
        "{EDGE_GROUP_TOML}\n[[bfd_profiles]]\nname = \"fast\"\n[peer_groups.protected]\nbfd = {{ profile = \"fast\", strict = true }}\n"
    );
    let address: IpAddr = "10.0.0.2".parse().unwrap();
    for owned in [false, true] {
        for attach in [false, true] {
            let mut prior = load_test_config(&source);
            if !attach {
                prior.neighbors[0].peer_group = Some("protected".into());
            }
            let mut mgr = peer_group_reshape_manager(prior.clone());
            let counters = Arc::new(FakePeerCounters::default());
            insert_test_managed_peer(
                &mut mgr,
                address,
                fake_peer_handle(address, SessionState::Established, None, counters.clone()),
                false,
            );
            let before = mgr.peers[&key(address)].session_id();
            let event = if attach {
                ConfigEvent::SetNeighborPeerGroup {
                    address,
                    interface: None,
                    peer_group: "protected".into(),
                    ack: None,
                }
            } else {
                ConfigEvent::ClearNeighborPeerGroup {
                    address,
                    interface: None,
                    ack: None,
                }
            };
            let error = if owned {
                let outcome = mgr
                    .apply_peer_group_change_owned(event, keys([address]))
                    .await;
                let OwnedCatalogMutationOutcome::RejectedNoEffect(error) = outcome else {
                    panic!("expected rejection before effects: {outcome:?}");
                };
                error
            } else {
                mgr.apply_peer_group_change(event, keys([address]))
                    .await
                    .unwrap_err()
            };
            assert!(error.to_string().contains("BFD membership"), "{error}");
            assert!(error.to_string().contains("SIGHUP"), "{error}");
            assert_eq!(mgr.current_config, prior);
            assert_eq!(mgr.peers[&key(address)].session_id(), before);
            assert_eq!(counters.shutdown.load(Ordering::SeqCst), 0);
            mgr.peers
                .remove(&key(address))
                .unwrap()
                .into_parts()
                .0
                .shutdown()
                .await
                .unwrap()
                .unwrap();
        }
    }
}

const EDGE_GROUP_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "edge"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "edge"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "edge"
"#;

#[tokio::test]
async fn peer_group_reshape_noop_update_does_not_bounce_or_publish() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let addresses = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
    ];
    let before: Vec<_> = addresses
        .iter()
        .map(|addr| {
            (
                *addr,
                mgr.peers
                    .get(&key(*addr))
                    .expect("managed peer")
                    .session_id(),
            )
        })
        .collect();
    let config_before = mgr.current_config.clone();

    mgr.apply_peer_group_change(
        set_edge_hold_time_event(90),
        keys(addresses.iter().copied()),
    )
    .await
    .unwrap();

    for (addr, session_id) in before {
        let managed = mgr.peers.get(&key(addr)).expect("managed peer");
        assert_eq!(
            managed.session_id(),
            session_id,
            "no-op peer-group set must not rebuild {addr}"
        );
        assert_eq!(managed.hold_time, Some(90));
    }
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .hold_time,
        Some(90),
        "no-op update must leave current_config unchanged"
    );
    assert_eq!(
        mgr.current_config, config_before,
        "no-op update must leave the full resolved config structurally unchanged"
    );
    assert!(
        query_policy_event_history(&mgr, None, 8).await.is_empty(),
        "no-op update must not publish a catalog policy event"
    );
}

/// ADR-0081 success path: a targeted `SetPeerGroup` reshapes every static
/// member through the captured-prior snapshot primitive, advances
/// `current_config`, and publishes the applied member count.
#[tokio::test]
async fn peer_group_reshape_applies_to_all_members_and_advances_config() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    let before: Vec<_> = [a1, a2, a3]
        .into_iter()
        .map(|addr| {
            (
                addr,
                mgr.peers
                    .get(&key(addr))
                    .expect("managed peer")
                    .session_id(),
            )
        })
        .collect();

    mgr.apply_peer_group_change(set_edge_hold_time_event(45), keys([a1, a2, a3]))
        .await
        .unwrap();

    for (addr, session_id) in before {
        let managed = mgr.peers.get(&key(addr)).expect("reshaped member");
        assert_eq!(managed.hold_time, Some(45));
        assert_ne!(
            managed.session_id(),
            session_id,
            "real peer-group reshape must rebuild {addr}"
        );
    }
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .hold_time,
        Some(45),
        "successful reshape must advance current_config"
    );
    let events = query_policy_event_history(&mgr, None, 8).await;
    let event = events
        .iter()
        .find(|event| event.target_type == "peer_group")
        .expect("peer-group policy event");
    assert_eq!(event.affected_peer_count, 3);
}

#[tokio::test]
async fn owned_peer_group_role_reshape_waits_for_owner_publication() {
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    mgr.rib_tx = rib_tx;
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let addresses: Vec<IpAddr> = ["10.0.0.2", "10.0.0.3", "10.0.0.4"]
        .into_iter()
        .map(|address| address.parse().unwrap())
        .collect();
    let prior: Vec<_> = addresses
        .iter()
        .map(|address| {
            let peer = &mgr.peers[&key(*address)];
            (
                peer.session_id(),
                peer.transport_config.dampening_admission.clone().unwrap(),
            )
        })
        .collect();
    let receipt = mgr
        .configured_owner_publication(Publication::Begin)
        .await
        .unwrap();
    let mut definition = edge_group_definition(Some(90));
    definition.route_server_client = Some(true);
    let outcome = mgr
        .apply_peer_group_change_owned(
            ConfigEvent::SetPeerGroup {
                name: "edge".into(),
                definition,
                ack: None,
            },
            keys(addresses.iter().copied()),
        )
        .await;
    assert!(matches!(
        outcome,
        rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
    ));
    let captures: Vec<_> = addresses
        .iter()
        .zip(&prior)
        .map(|(address, (session, original))| {
            let peer = &mgr.peers[&key(*address)];
            assert_ne!(
                peer.session_id(),
                *session,
                "inherited role edit must rebuild the session"
            );
            let admission = peer.transport_config.dampening_admission.clone().unwrap();
            assert_eq!(admission.owner, original.owner);
            assert!(original.is_published());
            assert!(
                !admission.is_published(),
                "rebuilt group member is provisional"
            );
            admission
        })
        .collect();
    let (published, ()) = tokio::join!(
        mgr.configured_owner_publication(Publication::Publish(receipt)),
        async {
            loop {
                match rib_rx.recv().await.unwrap() {
                    RibUpdate::PeerDown { .. } | RibUpdate::PeerDeleted { .. } => {}
                    RibUpdate::PublishDampeningOwners { owners, reply, .. } => {
                        assert_eq!(owners.len(), captures.len());
                        assert!(
                            captures.iter().all(|admission| !admission.is_published()),
                            "queue admission is not publication acknowledgement"
                        );
                        reply.send(Ok(())).unwrap();
                        break;
                    }
                    _ => panic!("unexpected RIB update during group reshape"),
                }
            }
        }
    );
    assert_eq!(published, Ok(receipt));
    assert!(
        captures
            .iter()
            .all(rustbgpd_rib::dampening::DampeningAdmission::is_published)
    );
}

#[tokio::test]
async fn peer_group_discard_change_purge_resets_every_static_inheritor() {
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
route_server_client = true

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "edge"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "edge"
"#,
    );
    let mut mgr = peer_group_reshape_manager(config);
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let c1 = Arc::new(FakePeerCounters::default());
    let c2 = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        a1,
        fake_peer_handle(a1, SessionState::Established, None, c1.clone()),
        false,
    );
    insert_test_managed_peer_with_asn(
        &mut mgr,
        a2,
        65003,
        fake_peer_handle(a2, SessionState::Established, None, c2.clone()),
        false,
    );

    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&mgr.current_config.peer_groups["edge"]);
    definition.discard_path_attributes = vec![4];
    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "edge".to_string(),
            definition,
            ack: None,
        },
        keys([a1, a2]),
    )
    .await
    .unwrap();

    assert_eq!(c1.purge_reset.load(Ordering::SeqCst), 1);
    assert_eq!(c2.purge_reset.load(Ordering::SeqCst), 1);
    for addr in [a1, a2] {
        assert_eq!(
            mgr.peers[&key(addr)]
                .transport_config
                .discard_path_attributes
                .as_ref(),
            &[4]
        );
    }
}

/// ADR-0081: a mid-fanout reconfigure failure on the targeted peer-group
/// path restores already-reshaped members from their captured priors, never
/// reaches later members, leaves the failing member in place, and does not
/// advance `current_config`.
///
/// Every config-shaped failure is rejected before any peer is touched
/// (event validation, phase-1 resolution, the primitive's preflight), so
/// the surviving mid-fanout failure class is a transient runtime fault —
/// induced here with the manager's test-only reconfigure injection.
#[tokio::test]
async fn peer_group_reshape_mid_fanout_failure_restores_prior_members() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)); // its reconfigure fails
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    mgr.inject_reconfigure_failures.insert(key(a2), 0);

    let result = mgr
        .apply_peer_group_change(
            set_edge_hold_time_event(45),
            // Explicit order so member 1 is reshaped before member 2 fails.
            keys([a1, a2, a3]),
        )
        .await;
    let Err(error) = result else {
        panic!("mid-fanout reconfigure failure must surface as Err");
    };
    assert!(
        matches!(error, CatalogMutationError::Internal(_)),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(message.contains("prior peers restored"), "{message}");
    assert!(message.contains("10.0.0.3"), "{message}");

    assert_eq!(
        mgr.peers
            .get(&key(a1))
            .expect("restored member 1")
            .hold_time,
        Some(90),
        "member reshaped before the failure must be back on its prior config"
    );
    assert_eq!(
        mgr.peers.get(&key(a2)).expect("failing member").hold_time,
        Some(90),
        "the failing member must still exist on its prior config, not be left deleted"
    );
    assert_eq!(
        mgr.peers
            .get(&key(a3))
            .expect("untouched member 3")
            .hold_time,
        Some(90),
        "member after the failure must never be touched"
    );
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .hold_time,
        Some(90),
        "failed reshape must not advance current_config"
    );
}

#[tokio::test]
async fn owned_peer_group_reshape_reports_fully_compensated_failure() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let original = mgr.peers[&key(a1)]
        .transport_config
        .dampening_admission
        .clone()
        .unwrap();
    let publication = mgr
        .configured_owner_publication(
            rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation::Begin,
        )
        .await
        .unwrap();
    mgr.inject_reconfigure_failures.insert(key(a2), 0);

    let outcome = mgr
        .apply_peer_group_change_owned(set_edge_hold_time_event(45), keys([a1, a2]))
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::FullyCompensated(_)
        ),
        "a restored fan-out must carry typed full-compensation proof"
    );
    assert_eq!(mgr.current_config, config);
    assert_eq!(mgr.peers[&key(a1)].hold_time, Some(90));
    assert_eq!(mgr.peers[&key(a2)].hold_time, Some(90));
    let restored = mgr.peers[&key(a1)]
        .transport_config
        .dampening_admission
        .clone()
        .unwrap();
    assert_eq!(restored.owner, original.owner);
    assert!(original.is_published());
    assert!(
        !restored.is_published(),
        "compensated member still awaits outer settlement"
    );
    mgr.configured_owner_publication(
        rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation::Discard(publication),
    )
    .await
    .unwrap();
    assert!(restored.is_published());
}

/// ADR-0081: rollback of the captured priors is best-effort — a failed
/// restore must not short-circuit the reverse sweep, so every earlier
/// member is still attempted, and the compound error names exactly which
/// members were left in the reshaped state (members it does not name were
/// restored).
#[tokio::test]
async fn peer_group_reshape_rollback_failure_still_restores_other_priors() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)); // its rollback fails
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)); // its apply fails
    // a3 fails on its first reconfigure (the apply), triggering rollback of
    // the captured priors [a1, a2] in reverse order; a2's first reconfigure
    // (the apply) succeeds and its second (the rollback) fails.
    mgr.inject_reconfigure_failures.insert(key(a3), 0);
    mgr.inject_reconfigure_failures.insert(key(a2), 1);

    let result = mgr
        .apply_peer_group_change(
            set_edge_hold_time_event(45),
            // Explicit order so members 1 and 2 are reshaped before member 3
            // fails.
            keys([a1, a2, a3]),
        )
        .await;
    let Err(error) = result else {
        panic!("apply failure with a partial rollback failure must surface as Err");
    };
    assert!(
        matches!(error, CatalogMutationError::Internal(_)),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(
        message.contains("10.0.0.4"),
        "compound error must carry the original apply failure: {message}"
    );
    assert!(
        message.contains("10.0.0.3"),
        "compound error must name the member left reshaped: {message}"
    );
    assert!(
        !message.contains("10.0.0.2"),
        "compound error must not claim the restored member failed: {message}"
    );

    assert_eq!(
        mgr.peers
            .get(&key(a1))
            .expect("restored member 1")
            .hold_time,
        Some(90),
        "member 1's rollback must still be attempted after member 2's fails"
    );
    assert_eq!(
        mgr.peers
            .get(&key(a2))
            .expect("rollback-failed member 2")
            .hold_time,
        Some(45),
        "member 2 stays in the reshaped state its failed rollback left it in"
    );
    assert_eq!(
        mgr.peers
            .get(&key(a3))
            .expect("apply-failed member 3")
            .hold_time,
        Some(90),
        "member 3's apply failed up front, leaving its prior config in place"
    );
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .hold_time,
        Some(90),
        "failed reshape must not advance current_config"
    );
}

#[tokio::test]
async fn owned_peer_group_reshape_reports_ambiguous_rollback_failure() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    mgr.inject_reconfigure_failures.insert(key(a3), 0);
    mgr.inject_reconfigure_failures.insert(key(a2), 1);

    let outcome = mgr
        .apply_peer_group_change_owned(set_edge_hold_time_event(45), keys([a1, a2, a3]))
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "a failed restore must carry typed ambiguity"
    );
    assert!(
        mgr.conditional_reconcile_fenced,
        "the owner loop must not reconcile gates over unknown sessions"
    );
    assert_eq!(mgr.current_config, config);
    assert_eq!(mgr.peers[&key(a1)].hold_time, Some(90));
    assert_eq!(mgr.peers[&key(a2)].hold_time, Some(45));
}

#[tokio::test]
async fn sequential_group_reshape_keeps_the_just_rotated_keyring() {
    use rustbgpd_transport::{TcpAoListenerKey, TcpAoListenerOwnerKind, TcpAoRotationOperation};
    let mut old = load_test_config(EDGE_GROUP_TOML);
    old.neighbors.truncate(1);
    let first = crate::config::TcpAoConfig {
        key: "first".into(),
        send_id: 7,
        recv_id: 9,
        algorithm: "hmac(sha256)".into(),
        preferred: true,
        deprecated: false,
    };
    old.neighbors[0].tcp_ao = Some(first.clone().into());
    old.validate().unwrap();
    let mut next = old.clone();
    next.neighbors[0]
        .tcp_ao
        .as_mut()
        .unwrap()
        .0
        .push(crate::config::TcpAoConfig {
            key: "second".into(),
            send_id: 8,
            recv_id: 10,
            preferred: false,
            ..first
        });
    next.peer_groups.get_mut("edge").unwrap().hold_time = Some(120);
    next.validate().unwrap();
    assert!(crate::reload::tcp_ao_live_rotation_candidate(&old, &next));
    let addr = "10.0.0.2".parse::<IpAddr>().unwrap();
    let peer = key(addr);
    let ring = |cfg: &Config| {
        crate::config::transport_tcp_ao_keyring(cfg.neighbors[0].tcp_ao.as_ref().unwrap())
    };
    let listener = |cfg: &Config| TcpAoListenerKey {
        owner: TcpAoListenerOwnerKind::Static,
        peer: addr,
        prefix_len: 32,
        config: ring(cfg),
    };
    let mut mgr = peer_group_reshape_manager(old.clone());
    let resolved = old
        .resolved_neighbors()
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    mgr.add_peer_with_admin_state(
        PeerManager::peer_manager_config_from_resolved(resolved, false),
        false,
    )
    .await
    .unwrap();
    let before = mgr.peers[&peer].session_id();
    let generation = mgr.tcp_ao_generation.next().unwrap();
    let (reply, rx) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::ApplyTcpAoRotation {
            generation,
            operation: TcpAoRotationOperation::AddOnly,
            current_listener_keys: vec![listener(&old)],
            listener_keys: vec![listener(&next)],
            current_static_keyrings: vec![(peer.clone(), ring(&old))],
            static_keyrings: vec![(peer.clone(), ring(&next))],
            reply,
        }),
    )
    .await;
    rx.await.unwrap().unwrap();
    assert_eq!(mgr.peers[&peer].transport_config.tcp_ao, Some(ring(&next)));
    // Before the final snapshot, only the keyring has changed.
    assert_eq!(mgr.current_config.peer_groups["edge"].hold_time, Some(90));
    let (reply, rx) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::SequentialSetPeerGroup {
            name: "edge".into(),
            definition: Box::new(edge_group_definition(Some(120))),
            reply,
        }),
    )
    .await;
    let outcome = rx.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    let after = &mgr.peers[&peer];
    assert_ne!(after.session_id(), before);
    assert_eq!(after.hold_time, Some(120));
    assert_eq!(after.transport_config.tcp_ao, Some(ring(&next)));
    assert_eq!(after.tcp_ao_rotation.applied, generation);
}

/// ADR-0081 decision 2: a member whose resolved next config changes TCP-AO
/// is rejected by the primitive's preflight with `RestartRequired` BEFORE
/// any session is bounced — no delete/re-add, no partial apply.
#[tokio::test]
async fn peer_group_reshape_rejects_tcp_ao_delta_before_any_bounce() {
    let config = load_test_config(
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

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "edge"
tcp_ao = { key = "secret", send_id = 7, recv_id = 9, algorithm = "hmac(sha256)" }
"#,
    );
    let mut mgr = peer_group_reshape_manager(config);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    // The running peer carries NO TCP-AO key, so the resolved next config
    // (tcp_ao set) is a restart-required delta.
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
    );

    let Err(error) = mgr
        .apply_peer_group_change(set_edge_hold_time_event(45), keys([addr]))
        .await
    else {
        panic!("TCP-AO delta must be rejected up front");
    };
    assert!(
        matches!(error, CatalogMutationError::RestartRequired(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("changes tcp_ao"), "{error}");

    assert_eq!(
        counters.shutdown.load(Ordering::SeqCst),
        0,
        "preflight rejection must not bounce any session"
    );
    let managed = mgr.peers.get(&key(addr)).expect("untouched peer");
    assert_eq!(managed.hold_time, Some(90));
    assert_eq!(managed.session_id(), 1, "peer generation unchanged");
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .hold_time,
        Some(90)
    );
}

/// ADR-0081 decision 3: rollback re-reads live admin state, so a member
/// that was admin-disabled before the failed fan-out is still disabled
/// after its prior config is restored.
#[tokio::test]
async fn peer_group_reshape_rollback_preserves_admin_disabled_state() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    mgr.disable_peer(key(a1), None).await.unwrap();
    // Member 2 fails after member 1 was reshaped, forcing member 1's
    // rollback while it is admin-disabled.
    mgr.inject_reconfigure_failures.insert(key(a2), 0);

    let result = mgr
        .apply_peer_group_change(set_edge_hold_time_event(45), keys([a1, a2]))
        .await;
    assert!(result.is_err(), "{result:?}");

    let managed = mgr.peers.get(&key(a1)).expect("restored member");
    assert_eq!(managed.hold_time, Some(90));
    assert!(
        !managed.enabled,
        "rollback must preserve the member's admin-disabled state"
    );
}

/// ADR-0081 decision 4: a dynamic peer at an affected address is never
/// bounced by a targeted peer-group reshape — its running session keeps its
/// config until it reconnects. The definition edit itself still commits.
#[tokio::test]
async fn peer_group_reshape_skips_dynamic_peers_without_bouncing() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Established, None, counters.clone()),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().is_dynamic = true;

    mgr.apply_peer_group_change(set_edge_hold_time_event(45), keys([addr]))
        .await
        .unwrap();

    assert_eq!(
        counters.shutdown.load(Ordering::SeqCst),
        0,
        "dynamic peer must not be bounced by a peer-group reshape"
    );
    let managed = mgr.peers.get(&key(addr)).expect("dynamic peer");
    assert!(managed.is_dynamic);
    assert_eq!(managed.hold_time, Some(90), "running config unchanged");
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .hold_time,
        Some(45),
        "the definition edit itself still commits"
    );
}

#[tokio::test]
async fn peer_group_discard_change_purges_dynamic_member_and_reaccepts_new_effective_list() {
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-members]
route_server_client = true

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix-members"
remote_asn = 65030
"#,
    );
    let mut mgr = peer_group_reshape_manager(config);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        11,
        fake_peer_handle(addr, SessionState::Established, None, counters.clone()),
        true,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );

    let mut definition = crate::policy_admin::config_peer_group_to_api(
        &mgr.current_config.peer_groups["ix-members"],
    );
    definition.discard_path_attributes = vec![4];
    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "ix-members".to_string(),
            definition,
            ack: None,
        },
        keys([addr]),
    )
    .await
    .unwrap();

    wait_counter(&counters.purge_reset, 1).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0);
    let reconnect = mgr
        .current_config
        .resolve_dynamic_neighbor(
            addr,
            65030,
            "reconnect",
            &mgr.current_config.peer_groups["ix-members"],
            "ix-members",
            false,
        )
        .unwrap();
    assert_eq!(
        reconnect.transport_config.discard_path_attributes.as_ref(),
        &[4]
    );
}

// ── peer-group edits partitioned by `ConfigFieldImpact` ───────────────

pub(super) fn edge_group_max_prefixes_event(
    hold_time: u16,
    max_prefixes: u32,
) -> rustbgpd_api::peer_types::ConfigEvent {
    let mut definition = edge_group_definition(Some(hold_time));
    definition.max_prefixes = Some(max_prefixes);
    rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
        name: "edge".to_string(),
        definition,
        ack: None,
    }
}

/// Boxed: the manager it holds across awaits is past clippy's future-size
/// ceiling.
fn edge_group_manager_with_members()
-> std::pin::Pin<Box<impl std::future::Future<Output = PeerManager>>> {
    Box::pin(async {
        let config = load_test_config(EDGE_GROUP_TOML);
        let mut mgr = peer_group_reshape_manager(config.clone());
        for resolved in config.resolved_neighbors().unwrap() {
            mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
                resolved, false,
            ))
            .await
            .unwrap();
        }
        mgr
    })
}

/// Load-bearing: a peer-group edit whose every changed field is
/// reload-matrix `live` must apply to the inheriting members in place.
/// Both halves fail without the impact partition — before it,
/// `apply_peer_group_change` reshaped for *any* group change, so every
/// member's session id changed (a `peer deleted` + re-add on the wire)
/// even though the identical neighbor-level edit hot-applies.
#[tokio::test]
async fn peer_group_hot_field_edit_applies_in_place_without_session_reset() {
    let mut mgr = edge_group_manager_with_members().await;
    let addresses = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
    ];
    let before: Vec<_> = addresses
        .iter()
        .map(|addr| {
            let managed = mgr.peers.get(&key(*addr)).expect("managed peer");
            assert_eq!(managed.transport_config.max_prefixes, None);
            (*addr, managed.session_id())
        })
        .collect();

    mgr.apply_peer_group_change(
        edge_group_max_prefixes_event(90, 5_000),
        keys(addresses.iter().copied()),
    )
    .await
    .unwrap();

    for (addr, session_id) in before {
        let managed = mgr.peers.get(&key(addr)).expect("hot-applied member");
        assert_eq!(
            managed.session_id(),
            session_id,
            "a pure-hot peer-group edit must not tear down {addr}'s session"
        );
        // Skipping the reshape is only correct if the member's *effective*
        // state actually moved; a path that updated the stored group
        // definition alone would leave both of these stale.
        assert_eq!(
            managed.max_prefixes,
            Some(5_000),
            "{addr} must inherit the new group maximum"
        );
        assert_eq!(managed.transport_config.max_prefixes, Some(5_000));
    }
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .max_prefixes,
        Some(5_000)
    );
}

/// The other half of the partition: a change set that mixes a hot field
/// with a session-reset one keeps the ADR-0081 reshape path, because the
/// session-reset field can only take effect on a renegotiated session.
#[tokio::test]
async fn peer_group_mixed_impact_edit_still_reshapes_members() {
    let mut mgr = edge_group_manager_with_members().await;
    let addresses = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
    ];
    let before: Vec<_> = addresses
        .iter()
        .map(|addr| {
            (
                *addr,
                mgr.peers.get(&key(*addr)).expect("peer").session_id(),
            )
        })
        .collect();

    // `hold_time` is OPEN-negotiated (session reset) and `max_prefixes` is
    // hot; a mixed set must not take the in-place path.
    mgr.apply_peer_group_change(
        edge_group_max_prefixes_event(45, 5_000),
        keys(addresses.iter().copied()),
    )
    .await
    .unwrap();

    for (addr, session_id) in before {
        let managed = mgr.peers.get(&key(addr)).expect("reshaped member");
        assert_ne!(
            managed.session_id(),
            session_id,
            "a mixed-impact peer-group edit must still reshape {addr}"
        );
        assert_eq!(managed.hold_time, Some(45));
        assert_eq!(managed.max_prefixes, Some(5_000));
    }
}

/// A member that overrides the edited fields is left alone, whether it is up,
/// disabled or latched off with a restart pending. One that inherits them is
/// rebuilt, also after the override is gone.
#[tokio::test]
async fn peer_group_edit_leaves_members_that_override_it_alone() {
    let mut mgr = edge_group_manager_with_members().await;
    let [up, disabled, latched] =
        [2, 3, 4].map(|last| key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))));
    for member in &mut mgr.current_config.neighbors {
        member.hold_time = Some(90);
    }
    mgr.disable_peer(disabled.clone(), None).await.unwrap();
    assert!(mgr.install_max_prefix_latch(latched.clone(), 1, "max-prefix".to_string(), Some(30)));
    let deadline = mgr.max_prefix_latches[&latched].deadline;
    let members = [up.clone(), disabled.clone(), latched.clone()];
    let sessions = |mgr: &PeerManager| {
        let session = |peer: &PeerKey| mgr.peers[peer].session_id();
        members.iter().map(session).collect::<Vec<_>>()
    };
    let before = sessions(&mgr);

    let edit = |hold_time| (set_edge_hold_time_event(hold_time), members.to_vec());
    let (event, affected) = edit(60);
    mgr.apply_peer_group_change(event, affected).await.unwrap();
    assert_eq!(sessions(&mgr), before);
    assert_eq!(mgr.current_config.peer_groups["edge"].hold_time, Some(60));
    assert!(!mgr.peers[&disabled].enabled);
    assert_eq!(mgr.max_prefix_latches[&latched].deadline, deadline);

    mgr.current_config.neighbors[0].hold_time = None;
    let (event, affected) = edit(45);
    mgr.apply_peer_group_change(event, affected).await.unwrap();
    let after = sessions(&mgr);
    assert_ne!(after[0], before[0]);
    assert_eq!(after[1..], before[1..]);
    assert_eq!(mgr.peers[&up].hold_time, Some(45));
}

/// ADR-0081 for the in-place path: a mid-cohort failure restores the
/// members applied before it from their captured live priors, and
/// `current_config` — so also the stored group definition — never
/// advances.
#[tokio::test]
async fn peer_group_hot_apply_mid_cohort_failure_restores_prior_members() {
    let mut mgr = edge_group_manager_with_members().await;
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)); // its hot apply fails
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    mgr.inject_hot_update_failures.insert(key(a2), 0);
    let sessions: Vec<_> = [a1, a2, a3]
        .into_iter()
        .map(|addr| (addr, mgr.peers.get(&key(addr)).expect("peer").session_id()))
        .collect();

    let Err(error) = mgr
        .apply_peer_group_change(edge_group_max_prefixes_event(90, 5_000), keys([a1, a2, a3]))
        .await
    else {
        panic!("mid-cohort hot-apply failure must surface as Err");
    };
    assert!(
        matches!(error, CatalogMutationError::Internal(_)),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(message.contains("prior peers restored"), "{message}");
    assert!(message.contains("10.0.0.3"), "{message}");

    for (addr, session_id) in sessions {
        let managed = mgr.peers.get(&key(addr)).expect("member");
        assert_eq!(
            managed.max_prefixes, None,
            "{addr} must be back on (or never moved off) its prior value"
        );
        assert_eq!(managed.transport_config.max_prefixes, None);
        assert_eq!(
            managed.session_id(),
            session_id,
            "rollback of an in-place apply must not bounce {addr} either"
        );
    }
    assert!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .max_prefixes
            .is_none(),
        "a failed hot apply must leave the group definition unchanged"
    );
}

/// Every edge member is back on (or never left) its prior value and kept its
/// session, and the stored group definition did not advance.
fn assert_edge_members_unchanged(mgr: &PeerManager, sessions: &[(IpAddr, u64)]) {
    for (addr, session_id) in sessions {
        let managed = mgr.peers.get(&key(*addr)).expect("member");
        assert_eq!(managed.max_prefixes, None, "{addr}");
        assert_eq!(managed.transport_config.max_prefixes, None, "{addr}");
        assert_eq!(managed.session_id(), *session_id, "{addr}");
    }
    assert!(
        mgr.current_config.peer_groups["edge"]
            .max_prefixes
            .is_none(),
        "a refused hot apply must leave the group definition unchanged"
    );
}

fn edge_member_sessions(mgr: &PeerManager, addrs: [IpAddr; 3]) -> Vec<(IpAddr, u64)> {
    addrs
        .into_iter()
        .map(|addr| (addr, mgr.peers[&key(addr)].session_id()))
        .collect()
}

/// A first member whose policy step refuses had no effect and no member was
/// applied before it, so the edit is rejected without effect
/// (`FAILED_PRECONDITION`, no fence), not known divergence.
#[tokio::test]
async fn peer_group_hot_apply_first_member_refusal_is_rejected_without_effect() {
    let mut mgr = edge_group_manager_with_members().await;
    let addrs = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
    ];
    mgr.inject_hot_update_refusals.insert(key(addrs[0]));
    let sessions = edge_member_sessions(&mgr, addrs);

    let outcome = mgr
        .apply_peer_group_change_owned(edge_group_max_prefixes_event(90, 5_000), keys(addrs))
        .await;
    let OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::FailedPrecondition(
        message,
    )) = outcome
    else {
        panic!("a first-member refusal must be rejected without effect: {outcome:?}");
    };
    assert!(message.contains("10.0.0.2"), "{message}");
    assert_edge_members_unchanged(&mgr, &sessions);
}

/// A later member's refusal after every earlier member was restored is
/// fully compensated: the original code with the compensated marker, not
/// known divergence.
#[tokio::test]
async fn peer_group_hot_apply_later_member_refusal_is_fully_compensated() {
    let mut mgr = edge_group_manager_with_members().await;
    let addrs = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
    ];
    mgr.inject_hot_update_refusals.insert(key(addrs[1]));
    let sessions = edge_member_sessions(&mgr, addrs);

    let outcome = mgr
        .apply_peer_group_change_owned(edge_group_max_prefixes_event(90, 5_000), keys(addrs))
        .await;
    let OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::FailedPrecondition(
        message,
    )) = outcome
    else {
        panic!("a restored later-member refusal must be fully compensated: {outcome:?}");
    };
    assert!(message.contains("prior peers restored"), "{message}");
    assert_edge_members_unchanged(&mgr, &sessions);
}

/// A refusal whose rollback cannot restore an earlier member leaves that
/// member's state unknown, so the edit stays ambiguous and fences.
#[tokio::test]
async fn peer_group_hot_apply_failed_restore_stays_ambiguous() {
    let mut mgr = edge_group_manager_with_members().await;
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)); // applies, then its restore fails
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)); // refuses
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    mgr.inject_hot_update_failures.insert(key(a1), 1);
    mgr.inject_hot_update_refusals.insert(key(a2));

    let outcome = mgr
        .apply_peer_group_change_owned(edge_group_max_prefixes_event(90, 5_000), keys([a1, a2, a3]))
        .await;
    let OwnedCatalogMutationOutcome::CompensationAmbiguous(CatalogMutationError::Internal(message)) =
        outcome
    else {
        panic!("a failed restore must stay ambiguous: {outcome:?}");
    };
    assert!(message.contains("rollback failed for 1 of 1"), "{message}");
    assert!(message.contains("10.0.0.2"), "{message}");
    assert_eq!(
        mgr.current_config.peer_groups["edge"].max_prefixes, None,
        "an ambiguous hot apply must leave the group definition unchanged"
    );
}

/// A timed-out knob-only update withdraws its `CommandTicket`, so the session
/// never applies the change: a first-member timeout rejects without effect,
/// and a later-member timeout after restoring earlier peers is fully
/// compensated (not ambiguous).
#[tokio::test(start_paused = true)]
async fn peer_group_hot_apply_knob_timeout_withdraws_and_compensates_cleanly() {
    use rustbgpd_transport::PeerCommand;

    for fail_index in [0usize, 1usize] {
        let mut mgr = edge_group_manager_with_members().await;
        let addrs = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
        ];
        // Replace the failing member's session with a silent stub whose inbox
        // we inspect after the timeout to prove the ticket was withdrawn.
        let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
        let task = tokio::spawn(std::future::pending());
        let target_key = key(addrs[fail_index]);
        let (_old_handle, session_id, state) =
            mgr.peers.remove(&target_key).expect("member").into_parts();
        mgr.peers.insert(
            target_key,
            ManagedPeer::new(
                rustbgpd_transport::PeerHandle::from_parts(tx, task),
                session_id,
                state,
            ),
        );
        let sessions = edge_member_sessions(&mgr, addrs);

        let outcome = mgr
            .apply_peer_group_change_owned(edge_group_max_prefixes_event(90, 5_000), keys(addrs))
            .await;
        let queued = rx
            .try_recv()
            .expect("timed-out UpdateRuntimeConfig reached the stub channel");
        let PeerCommand::UpdateRuntimeConfig { ticket, .. } = queued else {
            panic!("expected UpdateRuntimeConfig, got {queued:?}");
        };
        assert!(
            !ticket.claim(),
            "caller must withdraw the CommandTicket on timeout"
        );
        if fail_index == 0 {
            assert!(
                matches!(
                    outcome,
                    OwnedCatalogMutationOutcome::RejectedNoEffect(
                        CatalogMutationError::Unavailable(_)
                    )
                ),
                "first-member knob timeout must be RejectedNoEffect: {outcome:?}"
            );
        } else {
            assert!(
                matches!(
                    outcome,
                    OwnedCatalogMutationOutcome::FullyCompensated(
                        CatalogMutationError::Unavailable(_)
                    )
                ),
                "later-member knob timeout must be FullyCompensated: {outcome:?}"
            );
        }
        assert_edge_members_unchanged(&mgr, &sessions);
    }
}

/// A restore puts back an earlier member's max-prefix countdown exactly.
///
/// Load-bearing: re-applying the prior restart duration alone cannot. The
/// forward apply removed the duration and cancelled the countdown, which a
/// reschedule never re-arms, so the member stayed latched with no automatic
/// restart while the edit reported full compensation.
#[tokio::test]
async fn peer_group_hot_compensation_restores_an_armed_max_prefix_countdown() {
    let config = load_test_config(&EDGE_GROUP_TOML.replace(
        "hold_time = 90\n",
        "hold_time = 90\nmax_prefixes = 100\nmax_prefix_restart_seconds = 30\n",
    ));
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let latched = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let refusing = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    assert!(mgr.install_max_prefix_latch(key(latched), 1, "max-prefix".to_string(), Some(30)));
    let before = mgr.max_prefix_latches[&key(latched)].clone();
    assert!(before.deadline.is_some());
    mgr.inject_hot_update_refusals.insert(key(refusing));

    let mut definition = edge_group_definition(Some(90));
    definition.max_prefixes = Some(100);
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys([latched, refusing]),
        )
        .await;

    let OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::FailedPrecondition(
        message,
    )) = outcome
    else {
        panic!("a restored later-member refusal must be fully compensated: {outcome:?}");
    };
    let after = &mgr.max_prefix_latches[&key(latched)];
    assert_eq!(after.deadline, before.deadline, "{message}");
    assert_eq!(after.generation, before.generation, "{message}");
    assert_eq!(mgr.next_max_prefix_restart_deadline, before.deadline);
    assert_eq!(
        mgr.peers[&key(latched)].max_prefix_restart_seconds,
        Some(30)
    );
    assert_eq!(
        mgr.current_config.peer_groups["edge"]
            .max_prefix_restart_seconds
            .map(std::num::NonZero::get),
        Some(30)
    );
}

/// Dynamic inheritors are part of the hot cohort: ADR-0081 decision 4
/// defers *reshaping* an accepted dynamic peer, but a hot knob swap needs
/// no reconnect, so the new inherited value reaches the live session
/// without a bounce.
#[tokio::test]
async fn peer_group_hot_field_edit_reaches_live_dynamic_members() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 91));
    let (handle, mut applied_caps) = recording_runtime_config_handle();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        91,
        handle,
        true,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    let session_id = mgr.peers[&key(addr)].session_id();
    let cap_before = mgr.peers[&key(addr)]
        .transport_config
        .gr_peer_restart_time_max;
    assert_ne!(cap_before, 1_800);

    let mut definition = crate::policy_admin::config_peer_group_to_api(
        &mgr.current_config.peer_groups["ix-members"],
    );
    definition.gr_peer_restart_time_max = Some(1_800);
    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "ix-members".to_string(),
            definition,
            ack: None,
        },
        Vec::new(),
    )
    .await
    .unwrap();

    assert_eq!(
        applied_caps.try_recv(),
        Ok(1_800),
        "the live dynamic session must receive the new inherited cap"
    );
    let managed = &mgr.peers[&key(addr)];
    assert_eq!(managed.transport_config.gr_peer_restart_time_max, 1_800);
    assert_eq!(
        managed.session_id(),
        session_id,
        "a hot peer-group edit must not bounce the dynamic member"
    );
    assert!(managed.is_dynamic);
}

#[tokio::test]
async fn required_family_group_reconcile_waits_for_dynamic_reconnect() {
    // Load-bearing: this shared SIGHUP/targeted-group reconcile primitive must
    // not reconfigure an accepted dynamic peer in place, while the committed
    // group must advance what its next connection resolves.
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Established, None, counters.clone()),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().is_dynamic = true;
    assert_eq!(
        mgr.peers[&key(addr)]
            .transport_config
            .peer
            .required_families
            .len(),
        0
    );

    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&mgr.current_config.peer_groups["edge"]);
    definition.required_families = vec!["ipv4_unicast".to_string()];
    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "edge".to_string(),
            definition,
            ack: None,
        },
        keys([addr]),
    )
    .await
    .unwrap();

    assert_eq!(counters.shutdown.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers[&key(addr)]
            .transport_config
            .peer
            .required_families
            .is_empty(),
        "accepted dynamic session must retain its running OPEN contract"
    );
    let reconnect = mgr
        .current_config
        .resolve_dynamic_neighbor(
            addr,
            65002,
            "reconnect",
            &mgr.current_config.peer_groups["edge"],
            "edge",
            false,
        )
        .unwrap();
    assert_eq!(
        reconnect.transport_config.peer.required_families,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
}

/// Regression for the old per-member loop's `None` arm, which DELETED a
/// managed static peer whose neighbor record could not be found in the next
/// config. Peer-group events never remove records, so that state is a
/// snapshot/managed-peer inconsistency: refuse with zero peers touched.
#[tokio::test]
async fn peer_group_reshape_rejects_member_missing_from_next_config() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    // Managed under a scoped key, so the interface-qualified record lookup
    // finds no `[[neighbors]]` entry for it.
    insert_test_scoped_managed_peer(
        &mut mgr,
        addr,
        "rustbgpd-test-missing0",
        7,
        42,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
    );

    let Err(error) = mgr
        .apply_peer_group_change(
            set_edge_hold_time_event(45),
            vec![scoped_key(addr, "rustbgpd-test-missing0")],
        )
        .await
    else {
        panic!("member missing from next_config must be rejected");
    };
    assert!(
        matches!(error, CatalogMutationError::Internal(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("no neighbor record"), "{error}");

    assert!(
        mgr.peers
            .contains_key(&scoped_key(addr, "rustbgpd-test-missing0")),
        "the member must NOT be deleted (the old loop's None arm did)"
    );
    assert_eq!(counters.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(
        mgr.current_config
            .peer_groups
            .get("edge")
            .expect("group definition")
            .hold_time,
        Some(90),
        "rejected reshape must not advance current_config"
    );
}

/// `SetPeerGroup` replaces only the fields its definition expresses. A
/// read-modify-write edit of an unrelated field must leave config-file-only
/// session fields on the stored group and on every reshaped member.
#[tokio::test]
async fn set_peer_group_preserves_config_file_only_session_fields() {
    let config = load_test_config(&EDGE_GROUP_TOML.replace(
        "[peer_groups.edge]\nhold_time = 90\n",
        "[peer_groups.edge]\nhold_time = 90\nfamilies = [\"ipv4_unicast\", \"ipv6_unicast\"]\n\
         role = \"provider\"\nstrict_role = true\nprefix_orf_receive = true\n\
         disable_ipv4_unicast = true\n",
    ));
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let addresses = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
    ];
    let group = config.peer_groups["edge"].clone();
    let mut definition = crate::policy_admin::config_peer_group_to_api(&group);

    // A policy-only edit keeps the policy fast path instead of reading the
    // unexpressed fields as changed.
    definition.export_policy_chain = vec!["any".to_string()];
    assert!(mgr.peer_group_policy_only_update("edge", &definition));
    definition.export_policy_chain.clear();

    definition.hold_time = Some(45);
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys(addresses.iter().copied()),
        )
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
        ),
        "{outcome:?}"
    );

    let mut expected = group;
    expected.hold_time = Some(45);
    assert_eq!(mgr.current_config.peer_groups["edge"], expected);
    for addr in addresses {
        let peer = &mgr
            .peers
            .get(&key(addr))
            .expect("member")
            .transport_config
            .peer;
        assert_eq!(
            peer.local_role,
            Some(rustbgpd_wire::BgpRole::Provider),
            "{addr}"
        );
        assert!(peer.strict_role, "{addr}");
        assert!(peer.prefix_orf_receive, "{addr}");
        assert!(peer.disable_ipv4_unicast, "{addr}");
    }
}

/// Changing one same-address neighbor's peer group reshapes that neighbor
/// only: its link-local sibling keeps its session, so its routes stay.
#[tokio::test]
async fn neighbor_peer_group_change_leaves_same_address_sibling_session() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};

    assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 30
max_prefixes = 1000

[[neighbors]]
address = "fe80::5"
interface = "lo"
remote_asn = 65002
peer_group = "edge"

[[neighbors]]
address = "fe80::5"
interface = "rbgp-missing"
remote_asn = 65002
peer_group = "edge"
"#,
    );
    let mut mgr = peer_group_reshape_manager(config);
    let address: IpAddr = "fe80::5".parse().unwrap();
    let sibling_counters = Arc::new(FakePeerCounters::default());
    for (interface, scope_id, session_id, counters) in [
        ("lo", 1, 7, Arc::new(FakePeerCounters::default())),
        ("rbgp-missing", 42, 8, sibling_counters.clone()),
    ] {
        insert_test_scoped_managed_peer(
            &mut mgr,
            address,
            interface,
            scope_id,
            session_id,
            fake_peer_handle(address, SessionState::Established, None, counters),
        );
    }
    let sibling = scoped_key(address, "rbgp-missing");
    let mut before = mgr.peers[&scoped_key(address, "lo")].session_id();

    for mutation in [
        OwnedCatalogMutation::ClearNeighborPeerGroup {
            address,
            interface: Some("lo".to_string()),
        },
        OwnedCatalogMutation::SetNeighborPeerGroup {
            address,
            interface: Some("lo".to_string()),
            peer_group: "edge".to_string(),
        },
    ] {
        let (reply, response) = oneshot::channel();
        let _ = Box::pin(
            mgr.dispatch_command(PeerManagerCommand::OwnedCatalogMutation { mutation, reply }),
        )
        .await;
        let outcome = response.await.unwrap();
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{outcome:?}"
        );
        let changed = scoped_key(address, "lo");
        assert_ne!(
            mgr.peers[&changed].session_id(),
            before,
            "the selected neighbor is reshaped"
        );
        before = mgr.peers[&changed].session_id();
        assert_eq!(mgr.peers[&sibling].session_id(), 8);
        assert_eq!(sibling_counters.shutdown.load(Ordering::SeqCst), 0);
    }
    let groups = mgr
        .current_config
        .neighbors
        .iter()
        .map(|neighbor| neighbor.peer_group.as_deref())
        .collect::<Vec<_>>();
    assert_eq!(groups, [Some("edge"), Some("edge")]);
}

/// A combined policy and field peer-group edit takes the in-place path, which
/// has no import preflight. A member that did not negotiate Route Refresh
/// refuses the import change in its session, so it is never left on the
/// candidate chain while the running config keeps the prior one; the member
/// applied before it is restored and the group definition does not move.
///
/// Load-bearing: without the session's refusal the failing member installs
/// the candidate, its refresh fails, and only the earlier member is restored.
#[tokio::test]
async fn peer_group_hot_import_edit_leaves_a_member_without_route_refresh_untouched() {
    let config = load_test_config(&format!(
        "{EDGE_GROUP_TOML}\n[policy.definitions.deny-import]\ndefault_action = \"deny\"\n"
    ));
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let capable = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let incapable = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let mut logs = Vec::new();
    for (addr, route_refresh) in [(capable, true), (incapable, false)] {
        let installed = InstalledImports::default();
        let session_id = mgr.peers[&key(addr)].session_id();
        let _replaced = mgr.peers.replace_handle(
            &key(addr),
            import_recording_handle(
                addr,
                route_refresh,
                0,
                false,
                None,
                Arc::clone(&installed),
                Arc::new(AtomicUsize::new(0)),
                ResetLog::default(),
            ),
            session_id,
        );
        logs.push(installed);
    }

    let mut definition = edge_group_definition(Some(90));
    definition.max_prefixes = Some(5_000);
    definition.import_policy_chain = vec!["deny-import".to_string()];
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys([capable, incapable]),
        )
        .await;
    let OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::FailedPrecondition(
        message,
    )) = outcome
    else {
        panic!("the incapable member's refusal must be fully compensated: {outcome:?}");
    };
    assert_eq!(
        logs[1].lock().unwrap().len(),
        0,
        "the incapable member must never hold the candidate chain: {message}"
    );
    assert!(message.contains("prior peers restored"), "{message}");
    let capable_installs = logs[0].lock().unwrap().clone();
    assert_eq!(capable_installs.len(), 2, "applied, then restored");
    assert_eq!(capable_installs[1], None, "restored to the prior chain");
    for addr in [capable, incapable] {
        let managed = &mgr.peers[&key(addr)];
        assert_eq!(managed.import_policy, None, "{addr} keeps its prior chain");
        assert_eq!(managed.max_prefixes, None, "{addr} keeps its prior knobs");
    }
    let group = &mgr.current_config.peer_groups["edge"];
    assert!(group.import_policy_chain.is_empty() && group.max_prefixes.is_none());
}

/// Peer-group compensation restores, it does not change: an earlier member
/// that took the candidate and then reconnected without Route Refresh gets
/// its prior chain back when a later member fails, and its session is reset
/// so it resends its routes under that chain.
///
/// Load-bearing: compensating through a forward change is refused by that
/// member's session, which leaves it on the candidate chain.
#[tokio::test]
async fn peer_group_hot_compensation_restores_a_member_that_lost_route_refresh() {
    let config = load_test_config(&format!(
        "{EDGE_GROUP_TOML}\n[policy.definitions.deny-import]\ndefault_action = \"deny\"\n"
    ));
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let earlier = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let failing = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let mut logs = Vec::new();
    // The earlier member has Route Refresh for its forward apply and loses it
    // with that install; the later member never has it.
    for (addr, lose_on_install) in [(earlier, true), (failing, false)] {
        let installed = InstalledImports::default();
        let resets = ResetLog::default();
        let session_id = mgr.peers[&key(addr)].session_id();
        let _replaced = mgr.peers.replace_handle(
            &key(addr),
            import_recording_handle(
                addr,
                lose_on_install,
                0,
                lose_on_install,
                None,
                Arc::clone(&installed),
                Arc::new(AtomicUsize::new(0)),
                Arc::clone(&resets),
            ),
            session_id,
        );
        logs.push((installed, resets));
    }

    let mut definition = edge_group_definition(Some(90));
    definition.max_prefixes = Some(5_000);
    definition.import_policy_chain = vec!["deny-import".to_string()];
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys([earlier, failing]),
        )
        .await;
    // The later member's session refused the change, so with the earlier
    // member restored the edit is fully compensated, not ambiguous.
    let OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::FailedPrecondition(
        error,
    )) = outcome
    else {
        panic!("the later member's refusal must be fully compensated: {outcome:?}");
    };
    session_drained(&mgr, earlier).await;

    let earlier_installs = logs[0].0.lock().unwrap().clone();
    assert_eq!(
        earlier_installs.last(),
        Some(&None),
        "the earlier member is restored to its prior chain: {earlier_installs:?} ({error})"
    );
    // It cannot be asked to resend its routes under that chain, so its
    // session is reset once the chain is installed, and the compensation is
    // complete.
    assert_eq!(
        *logs[0].1.lock().unwrap(),
        vec![earlier_installs.len()],
        "{error}"
    );
    assert!(error.contains("prior peers restored"), "{error}");
    assert_eq!(mgr.peers[&key(earlier)].import_policy, None);
    assert!(!mgr.peers[&key(earlier)].pending_refresh, "{error}");
    assert_eq!(logs[1].0.lock().unwrap().len(), 0);
    assert!(logs[1].1.lock().unwrap().is_empty(), "{error}");
}

/// One group edit has one refresh retry allowance. A member that answers late
/// spends part of it, and a silent member after it gets only the rest.
#[tokio::test(start_paused = true)]
async fn peer_group_hot_members_share_one_refresh_retry_allowance() {
    use super::policy_failures::{ImportProbe, RefreshAnswer, import_probe_handle};

    let config = load_test_config(&format!(
        "{EDGE_GROUP_TOML}\n[policy.definitions.deny-import]\ndefault_action = \"deny\"\n"
    ));
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let late = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let silent = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    for (addr, answer) in [
        (
            late,
            RefreshAnswer::AfterStall(Duration::from_millis(1_800)),
        ),
        (silent, RefreshAnswer::Silent),
    ] {
        let probe = ImportProbe::default();
        probe.miss.store(true, Ordering::Relaxed);
        let session_id = mgr.peers[&key(addr)].session_id();
        let _replaced = mgr.peers.replace_handle(
            &key(addr),
            import_probe_handle(addr, answer, probe),
            session_id,
        );
    }

    let mut definition = edge_group_definition(Some(90));
    definition.max_prefixes = Some(5_000);
    definition.import_policy_chain = vec!["deny-import".to_string()];
    let start = tokio::time::Instant::now();
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys([late, silent]),
        )
        .await;
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "{outcome:?}"
    );
    assert_eq!(
        start.elapsed(),
        (PEER_QUERY_TIMEOUT + PEER_LIFECYCLE_COMMAND_TIMEOUT) * 2 + CLEAN_STATE_QUERY_WINDOW
    );
}

/// A SIGHUP owns the listener replacement that precedes a group key edit, so
/// the sequential arm must reshape a live static member whose inherited MD5 or
/// GTSM changed instead of stopping at the reshape preflight.
#[tokio::test]
async fn sequential_group_md5_change_reshapes_live_static_members() {
    use rustbgpd_api::peer_types::{ConfigEvent, OwnedCatalogMutationOutcome};
    let prior = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(prior.clone());
    let address: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        address,
        fake_peer_handle(address, SessionState::Established, None, counters.clone()),
        false,
    );
    let mut definition = edge_group_definition(Some(90));
    definition.md5_password = Some("new-secret".into());
    let outcome = mgr
        .apply_peer_group_change_owned_with(
            ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys([address]),
            true,
        )
        .await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "the sequential arm must reshape live members after the listener converged: {outcome:?}"
    );
    assert_eq!(
        mgr.current_config.peer_groups["edge"]
            .md5_password
            .as_deref(),
        Some("new-secret")
    );

    // The RPC path keeps refusing the same edit before any effect.
    let mut definition = edge_group_definition(Some(90));
    definition.md5_password = Some("other-secret".into());
    let outcome = mgr
        .apply_peer_group_change_owned(
            ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys([address]),
        )
        .await;
    assert!(matches!(
        outcome,
        OwnedCatalogMutationOutcome::RejectedNoEffect(_)
    ));
}

const RR_GROUP_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[peer_groups.rrclients]
route_reflector_client = true
families = ["ipv4_unicast"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
peer_group = "edge"
"#;

fn rr_peer_manager(config: Config) -> PeerManager {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    Box::leak(Box::new(rib_rx));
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
        config,
    )
}

fn assert_rr_refused(outcome: OwnedCatalogMutationOutcome) {
    let OwnedCatalogMutationOutcome::RejectedNoEffect(error) = outcome else {
        panic!("an edit that enables derived route reflection must be refused: {outcome:?}");
    };
    assert!(error.to_string().contains("route reflection"), "{error}");
}

/// A group edit that makes its members RR clients would derive a cluster id
/// the RIB never started with; refuse it like the `AddNeighbor` path.
#[tokio::test]
async fn set_peer_group_enabling_derived_rr_mode_is_refused() {
    let mut mgr = rr_peer_manager(load_test_config(RR_GROUP_TOML));
    assert_eq!(mgr.current_config.cluster_id(), None);
    let mut definition = edge_group_definition(Some(90));
    definition.route_reflector_client = Some(true);
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            Vec::new(),
        )
        .await;
    assert_rr_refused(outcome);
    assert_eq!(mgr.current_config.cluster_id(), None);
}

/// Assigning a neighbor to an RR-client group is the same derivation.
#[tokio::test]
async fn set_neighbor_peer_group_enabling_derived_rr_mode_is_refused() {
    let mut mgr = rr_peer_manager(load_test_config(RR_GROUP_TOML));
    let address: IpAddr = "10.0.0.2".parse().unwrap();
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetNeighborPeerGroup {
                address,
                interface: None,
                peer_group: "rrclients".to_string(),
                ack: None,
            },
            vec![key(address)],
        )
        .await;
    assert_rr_refused(outcome);
    assert_eq!(mgr.current_config.cluster_id(), None);
}

/// An interface-only create through an RR-client group is the same derivation.
#[tokio::test]
async fn interface_only_add_enabling_derived_rr_mode_is_refused() {
    let mut mgr = rr_peer_manager(load_test_config(RR_GROUP_TOML));
    let mut create = Box::new(rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
        address: None,
        interface: Some("eth0".into()),
        remote_asn: 65001,
        remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Internal,
        description: None,
        peer_group: Some("rrclients".to_string()),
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
        families: Some(vec![(
            rustbgpd_wire::Afi::Ipv4,
            rustbgpd_wire::Safi::Unicast,
        )]),
        required_families: None,
        route_server_client: None,
        per_client_best: None,
        strict_role: None,
        add_path: None,
    });
    create.peer_group = Some("rrclients".to_string());
    let err = mgr
        .runtime_create_peer(create)
        .await
        .expect_err("deriving RR mode through an interface-only add needs a restart");
    assert!(
        matches!(
            &err,
            rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(reason)
                if reason.contains("route reflection")
        ),
        "{err}"
    );
}

/// The same edit on the reload route (listener already converged, the reload
/// reports the pending restart) applies, so a SIGHUP is not blocked.
#[tokio::test]
async fn sequential_group_enabling_derived_rr_mode_is_applied() {
    let mut mgr = rr_peer_manager(load_test_config(RR_GROUP_TOML));
    let mut definition = edge_group_definition(Some(90));
    definition.route_reflector_client = Some(true);
    let address: IpAddr = "10.0.0.2".parse().unwrap();
    let event = rustbgpd_api::peer_types::ConfigEvent::SetNeighborPeerGroup {
        address,
        interface: None,
        peer_group: "rrclients".to_string(),
        ack: None,
    };
    let outcome = mgr
        .apply_peer_group_change_owned_with(event, vec![key(address)], true)
        .await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "the reload route reports rather than refuses: {outcome:?}"
    );
    assert!(mgr.current_config.cluster_id().is_some());
    // Keep the definition used so the fixture documents the group form too.
    let _ = definition;
}

/// Startup had an RR client (the RIB reflects). Delete it at runtime, then add
/// another RR client: the running mode is already on, so the add is allowed.
#[tokio::test]
async fn readd_rr_client_after_runtime_delete_is_allowed() {
    let config = load_test_config(&RR_GROUP_TOML.replace(
        "hold_time = 90",
        "hold_time = 90\nroute_reflector_client = true",
    ));
    let startup_cluster = config.cluster_id();
    assert_eq!(startup_cluster, Some(Ipv4Addr::new(10, 0, 0, 1)));
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    Box::leak(Box::new(rib_rx));
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        startup_cluster,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config.clone(),
    );
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    mgr.delete_peer_runtime(key("10.0.0.2".parse().unwrap()), true)
        .await
        .unwrap();
    let result = mgr
        .runtime_create_peer(Box::new(
            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                address: Some("10.0.0.9".parse().unwrap()),
                interface: None,
                remote_asn: 65001,
                remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
                description: None,
                peer_group: Some("edge".to_string()),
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
    assert!(result.is_ok(), "the RIB still reflects: {result:?}");

    // The full-config add resolves the neighbor again, without a cluster id.
    let mut neighbor = config.neighbors[0].clone();
    neighbor.address = "10.0.0.10".to_string();
    let resolved = config.resolve_neighbor(&neighbor).unwrap();
    mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
        resolved, false,
    ))
    .await
    .unwrap();
    for address in ["10.0.0.9", "10.0.0.10"] {
        assert_eq!(
            mgr.peers[&key(address.parse().unwrap())]
                .transport_config
                .cluster_id,
            startup_cluster,
            "{address} prepends the running cluster id"
        );
    }
}

/// After a SIGHUP added the first RR client, the snapshot already derives the
/// mode. An unrelated eBGP add must not be refused by the pending restart.
#[tokio::test]
async fn unrelated_ebgp_add_after_a_pending_sighup_is_allowed() {
    let config = load_test_config(&RR_GROUP_TOML.replace(
        "hold_time = 90",
        "hold_time = 90\nroute_reflector_client = true",
    ));
    // The peer manager started without RR mode, as before the SIGHUP.
    let mut mgr = rr_peer_manager(config);
    assert_eq!(
        mgr.current_config.cluster_id(),
        Some(Ipv4Addr::new(10, 0, 0, 1))
    );
    let result = mgr
        .runtime_create_peer(Box::new(
            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                address: Some("10.0.0.9".parse().unwrap()),
                interface: None,
                remote_asn: 65002,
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
    assert!(
        result.is_ok(),
        "unrelated add after a pending SIGHUP: {result:?}"
    );
}

/// A rolled-back peer-group hot change that clears `admin_down` and removes
/// `max_prefix_restart_seconds` on a max-prefix-latched member keeps the
/// latch's original generation and deadline, and the member restarts once at
/// that deadline.
#[tokio::test(start_paused = true)]
async fn peer_group_hot_rollback_preserves_latched_members_countdown_across_admin_down_change() {
    let config = load_test_config(&format!(
        "{}\n[policy.definitions.deny-import]\ndefault_action = \"deny\"\n",
        EDGE_GROUP_TOML.replace(
            "hold_time = 90",
            "hold_time = 90\nmax_prefixes = 1000\nmax_prefix_restart_seconds = 30\nadmin_down = true"
        )
    ));
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let earlier = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let failing = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    for (addr, route_refresh) in [(earlier, true), (failing, false)] {
        let session_id = mgr.peers[&key(addr)].session_id();
        let _replaced = mgr.peers.replace_handle(
            &key(addr),
            import_recording_handle(
                addr,
                route_refresh,
                0,
                false,
                None,
                InstalledImports::default(),
                Arc::new(AtomicUsize::new(0)),
                ResetLog::default(),
            ),
            session_id,
        );
    }
    let (generation, deadline) = mgr.test_install_max_prefix_latch(
        &key(earlier),
        "max-prefix limit exceeded".to_string(),
        Some(30),
    );
    let deadline = deadline.expect("restart_seconds = 30 arms deadline");

    // Remove max_prefix_restart_seconds (canceling the countdown) while adding
    // a policy that the second member refuses -> FullyCompensated.
    let mut definition = edge_group_definition(Some(90));
    definition.max_prefixes = Some(1_000);
    definition.max_prefix_restart_seconds = None;
    definition.import_policy_chain = vec!["deny-import".to_string()];
    let outcome = mgr
        .apply_peer_group_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "edge".to_string(),
                definition,
                ack: None,
            },
            keys([earlier, failing]),
        )
        .await;
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::FullyCompensated(
                CatalogMutationError::FailedPrecondition(_)
            )
        ),
        "{outcome:?}"
    );

    let managed = &mgr.peers[&key(earlier)];
    assert!(managed.admin_down.is_some());
    assert!(!managed.enabled);
    let latch = &mgr.max_prefix_latches[&key(earlier)];
    assert_eq!(latch.generation, generation);
    assert_eq!(latch.deadline, Some(deadline));
    assert_eq!(mgr.next_max_prefix_restart_deadline, Some(deadline));

    tokio::time::advance(deadline - Duration::from_millis(1) - tokio::time::Instant::now()).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(earlier)].enabled, "fired before deadline");
    tokio::time::advance(Duration::from_millis(1)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(mgr.peers[&key(earlier)].enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(earlier)));
}

#[tokio::test(start_paused = true)]
async fn restore_uncaptured_latch_clears_countdown_for_a_disabled_restore() {
    let config = load_test_config(EDGE_GROUP_TOML);
    let mut mgr = peer_group_reshape_manager(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer = key(addr);
    let (_, deadline) =
        mgr.test_install_max_prefix_latch(&peer, "max-prefix limit exceeded".to_string(), Some(30));
    assert!(deadline.is_some());
    mgr.restore_max_prefix_latch(&peer, None, true);
    assert!(mgr.max_prefix_latches[&peer].deadline.is_none());
    assert!(mgr.next_max_prefix_restart_deadline.is_none());
}

/// A neighbor that a failed transaction puts back can be up before the prior
/// config is back. It must not start with the refused diagnostic settings.
#[tokio::test]
async fn a_neighbor_put_back_by_an_undo_has_the_committed_diagnostic_settings() {
    let mut mgr = edge_group_manager_with_members().await;
    let member = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let committed = mgr.current_config.policy.reject_retention.enabled;
    let mut candidate = mgr.current_config.clone();
    candidate.policy.reject_retention.enabled = !committed;
    let edited = candidate.neighbors[0].clone();
    let edited = PeerManager::peer_manager_config_from_resolved(
        candidate.resolve_neighbor(&edited).unwrap(),
        false,
    );
    let scope = crate::peer_manager::TransactionConfigScope::Full;
    mgr.stage_transaction_config(candidate, scope)
        .await
        .unwrap();
    let retains = |mgr: &PeerManager| mgr.peers[&member].transport_config.reject_retention_enabled;

    let prior = mgr.reconfigure_peer_runtime(edited).await.unwrap();
    assert_eq!(retains(&mgr), !committed);
    mgr.reconfigure_peer_runtime(prior).await.unwrap();
    assert_eq!(retains(&mgr), committed);
}
