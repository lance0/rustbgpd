use super::*;
use rustbgpd_rib::PeerId;

#[test]
fn runtime_neighbor_add_does_not_read_unchanged_credentials() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let token = directory.path().join("token");
    std::fs::write(&token, "operator-token\n").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (events, observed) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let mut manager = test_peer_manager();
                manager.replace_current_config(load_test_config(
                    "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"\n",
                ));
                manager
                    .current_config
                    .global
                    .telemetry
                    .grpc_uds
                    .as_mut()
                    .unwrap()
                    .token_file = Some(token.display().to_string());
                manager.current_config.validate().unwrap();
                crate::config::credential_read_probe::arm(token, events.clone(), held);

                let (commands, incoming) = mpsc::channel(4);
                manager.rx = incoming;
                let running = tokio::spawn(manager.run());
                let (reply, result) = oneshot::channel();
                commands
                    .send(PeerManagerCommand::OwnedNeighborMutation {
                        mutation: rustbgpd_api::peer_types::OwnedNeighborMutation::Add(Box::new(
                            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                                address: Some("192.0.2.2".parse().unwrap()),
                                interface: None,
                                remote_asn: 65002,
                                remote_asn_mode:
                                    rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
                                description: Some("test-peer".to_string()),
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
                        )),
                        reply,
                    })
                    .await
                    .unwrap();
                let result = tokio::time::timeout(Duration::from_secs(5), result).await.unwrap().unwrap();
                events.send("neighbor_added").unwrap();
                commands.send(PeerManagerCommand::Shutdown).await.unwrap();
                running.await.unwrap();
                assert!(
                    matches!(
                        result,
                        rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
                    ),
                    "runtime create must succeed: {result:?}"
                );
            });
    });
    // Both events are sent by the same runtime thread: a credential read
    // reaches its hold before the actor can acknowledge the add.
    let first = observed.recv_timeout(Duration::from_secs(10));
    if first
        .as_ref()
        .is_ok_and(|event| *event == "credential_read")
    {
        release.send(()).unwrap();
        assert_eq!(
            observed.recv_timeout(Duration::from_secs(10)).unwrap(),
            "neighbor_added"
        );
    } else {
        drop(release);
    }
    thread.join().unwrap();
    assert_eq!(first.unwrap(), "neighbor_added");
}

/// A credential file that does not answer must not stop the peer manager. Each
/// request compares the running config with a new one on the actor's task.
#[test]
fn config_comparisons_do_not_read_credentials_on_the_actor() {
    use std::os::unix::fs::PermissionsExt as _;

    // An abort and an automatic revert plan with the same command.
    let cases = ["peer-group edit", "diff", "apply", "revert"];
    let mut first = Vec::new();
    for case in cases {
        let directory = tempfile::tempdir().unwrap();
        let token = directory.path().join("token");
        std::fs::write(&token, "operator-token\n").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (events, observed) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(compare_with_held_credential(case, token, events, held));
        });
        // The actor's thread sends both events: a credential read reaches its
        // hold before the actor can answer.
        first.push((case, observed.recv_timeout(Duration::from_secs(10))));
        let _ = release.send(());
        thread.join().unwrap();
    }
    assert_eq!(first, cases.map(|case| (case, Ok("answered"))));
}

async fn compare_with_held_credential(
    case: &str,
    token: std::path::PathBuf,
    events: std::sync::mpsc::Sender<&'static str>,
    held: std::sync::mpsc::Receiver<()>,
) {
    let mut running = load_test_config(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"\n[peer_groups.members]\nhold_time = 90\n",
    );
    let listener = running.global.telemetry.grpc_uds.as_mut().unwrap();
    listener.token_file = Some(token.display().to_string());
    running.validate().unwrap();
    let mut candidate = running.clone();
    candidate.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
    candidate.validate().unwrap();

    let mut manager = test_peer_manager();
    manager.replace_current_config(running);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    manager.rib_tx = rib_tx;
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryUpdateGroupSnapshot { reply } = update {
                let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot::default());
            }
        }
    });
    let (commands, incoming) = mpsc::channel(4);
    let (internal, internal_rx) = mpsc::channel(4);
    manager.rx = incoming;
    manager.internal_rx = Some(internal_rx);
    // The snapshot of a revert was made when its config was accepted.
    let accepted = crate::config::AcceptedConfigSnapshot::from_config_for_test(candidate.clone());
    crate::config::credential_read_probe::arm(token, events.clone(), held);
    if case == "diff" {
        // The part of a `config diff` that follows the load off the actor.
        let diff = manager.prepare_runtime_diff(candidate)().unwrap();
        assert!(diff.has_actionable_changes, "{diff:?}");
        events.send("answered").unwrap();
        return;
    }
    let actor = tokio::spawn(manager.run());
    if case == "peer-group edit" {
        let (reply, result) = oneshot::channel();
        commands
            .send(PeerManagerCommand::SequentialSetPeerGroup {
                name: "members".to_string(),
                definition: Box::new(super::peer_groups::edge_group_definition(Some(60))),
                reply,
            })
            .await
            .unwrap();
        let result = result.await.unwrap();
        assert!(
            matches!(
                result,
                rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
            ),
            "{result:?}"
        );
    } else {
        let (reply, planned) = oneshot::channel();
        let command = if case == "apply" {
            InternalCommand::PlanTransactionConfig {
                candidate: Box::new(candidate),
                expected_runtime_snapshot_token: None,
                reply,
            }
        } else {
            InternalCommand::PlanAcceptedTransactionConfig {
                snapshot: accepted,
                expected_runtime_snapshot_token: None,
                read_coordinator: None,
                restore: true,
                reply,
            }
        };
        internal.send(command).await.unwrap();
        let planned = planned.await.unwrap().unwrap();
        assert_eq!(
            planned.plan.status,
            rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
        );
    }
    let (reply, ping) = oneshot::channel();
    commands
        .send(PeerManagerCommand::Ping { reply })
        .await
        .unwrap();
    ping.await.unwrap();
    events.send("answered").unwrap();
    commands.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

#[tokio::test]
async fn runtime_create_rejects_an_omitted_listen_family_before_mutation() {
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
    mgr.current_config.global.listen_addresses =
        Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))]);
    let before = mgr.current_config.neighbors.clone();
    let spec = rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
        address: Some("2001:db8::2".parse().unwrap()),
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
    };

    let error = mgr.runtime_create_peer(Box::new(spec)).await.unwrap_err();
    assert!(
        error.to_string().contains("omitted address family"),
        "{error}"
    );
    assert!(mgr.peers.is_empty(), "session must not be created");
    assert_eq!(
        mgr.current_config.neighbors, before,
        "config must not mutate"
    );
}

/// A runtime create carries `remote_asn = "external"` / `"internal"` into
/// the configuration and the session check, and reads report the mode.
#[tokio::test]
async fn runtime_create_keeps_the_remote_asn_mode() {
    use rustbgpd_api::peer_types::RemoteAsnMode;
    for (mode, expected) in [
        (RemoteAsnMode::External, crate::config::RemoteAsn::External),
        (RemoteAsnMode::Internal, crate::config::RemoteAsn::Internal),
    ] {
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
        let spec = rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
            address: Some("10.0.0.9".parse().unwrap()),
            interface: None,
            remote_asn: 0,
            remote_asn_mode: mode,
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
        };
        mgr.runtime_create_peer(Box::new(spec)).await.unwrap();
        // Mutation-red: `raw.remote_asn.into()` stores the numeric 0.
        let neighbor = &mgr.current_config.neighbors[0];
        assert_eq!(neighbor.remote_asn, expected, "{mode:?}");
        let peer = key("10.0.0.9".parse().unwrap());
        assert_eq!(
            mgr.peers[&peer].transport_config.peer.remote_asn_external,
            mode == RemoteAsnMode::External
        );
        let info = mgr.get_peer_info(&peer).await.unwrap();
        assert_eq!(info.remote_asn_mode, mode);
        for (_, managed) in mgr.peers.drain() {
            let _ = managed.into_parts().0.shutdown().await;
        }
    }
}

#[tokio::test]
async fn add_peer_and_list() {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let handle = tokio::spawn(mgr.run());

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config: make_config(addr, 65002),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: reply_tx })
        .await
        .unwrap();
    let peers = reply_rx.await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address, addr);
    assert_eq!(peers[0].remote_asn, 65002);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// Load-bearing full-reconfigure proof: removing the pre-delete invalidation
/// lets an old incident's timer restart the replacement peer after 30 seconds.
#[tokio::test(start_paused = true)]
async fn reconfigure_peer_preserves_disabled_state_and_cancels_old_restart() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut initial = make_config(addr, 65002);
    initial.max_prefix_restart_seconds = Some(30);
    mgr.add_peer(initial).await.unwrap();
    mgr.disable_peer(key(addr), None).await.unwrap();
    mgr.install_max_prefix_latch(
        key(addr),
        0,
        "max-prefix limit exceeded: 501 accepted, bound 500".to_string(),
        Some(30),
    );
    let original_generation = mgr.max_prefix_latches[&key(addr)].generation;

    let mut replacement = make_config(addr, 65002);
    replacement.hold_time = Some(45);
    replacement.max_prefix_restart_seconds = Some(30);
    let previous = mgr.reconfigure_peer(replacement).await.unwrap();

    assert_eq!(previous.hold_time, Some(90));
    let managed = mgr.peers.get(&key(addr)).expect("reconfigured peer");
    assert_eq!(managed.hold_time, Some(45));
    assert!(!managed.enabled);
    assert!(
        mgr.max_prefix_latches.contains_key(&key(addr)),
        "reconfigure's non-reap delete/re-add must preserve the latch"
    );
    let latch = &mgr.max_prefix_latches[&key(addr)];
    assert!(
        latch.deadline.is_none(),
        "replacement must cancel the old timer"
    );
    assert_ne!(
        latch.generation, original_generation,
        "replacement must fence the old latch generation"
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(addr)].enabled);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
}

/// A change to the effective ingress-discard contract must retire the old
/// generation with an authoritative purge before the replacement generation
/// can be installed. The transport-side `PurgeReset` tests pin the resulting
/// `PeerDown`; this manager proof pins the ordering at the reconfigure seam.
#[tokio::test]
async fn discard_change_purge_resets_old_generation_before_replacement() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 23));
    let old = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Established, None, old.clone()),
        false,
    );

    let mut replacement = make_config(addr, 65002);
    replacement.route_server_client = true;
    replacement.discard_path_attributes = Arc::from([4_u8]);
    let previous = mgr.reconfigure_peer(replacement).await.unwrap();

    assert!(previous.discard_path_attributes.is_empty());
    assert_eq!(old.purge_reset.load(Ordering::SeqCst), 1);
    assert_eq!(old.shutdown.load(Ordering::SeqCst), 0);
    let managed = mgr.peers.get(&key(addr)).expect("replacement peer");
    assert_eq!(
        managed.transport_config.discard_path_attributes.as_ref(),
        &[4]
    );
}

/// Load-bearing reconcile recovery proof: if a changed peer's re-add failed,
/// the next reconcile classifies it as Added. Removing the centralized latch
/// check in `add_peer_with_admin_state` starts it despite the retained shutdown.
#[tokio::test]
async fn classified_add_honors_retained_max_prefix_latch() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 22));
    mgr.install_max_prefix_latch(
        key(addr),
        0,
        "max-prefix limit exceeded: 501 accepted, bound 500".to_string(),
        None,
    );

    mgr.add_peer(make_config(addr, 65002)).await.unwrap();

    assert!(
        !mgr.peers.get(&key(addr)).unwrap().enabled,
        "a retained latch must keep a later classified Add disabled"
    );
    mgr.delete_peer(key(addr), false).await.unwrap();
    assert!(
        !mgr.max_prefix_latches.contains_key(&key(addr)),
        "authoritative peer deletion must clear the retained latch"
    );
}

#[tokio::test]
async fn reconfigure_peer_preserves_graceful_shutdown_intent() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::RefreshPeerOutbound { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    });
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    mgr.peers
        .get_mut(&key(addr))
        .expect("managed peer")
        .advertise_graceful_shutdown = true;

    let mut replacement = make_config(addr, 65002);
    replacement.description = "modified".to_string();
    mgr.reconfigure_peer(replacement).await.unwrap();

    let managed = mgr.peers.get(&key(addr)).expect("reconfigured peer");
    assert_eq!(managed.description, "modified");
    assert!(managed.advertise_graceful_shutdown);
}

/// A config transaction rolls a static-neighbor delete back by re-adding
/// the prior the delete returned. A drained peer must come back drained, or
/// the compensated transaction would silently end its graceful shutdown.
#[tokio::test]
async fn delete_rollback_prior_restores_graceful_shutdown_intent() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::RefreshPeerOutbound { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    });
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
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    mgr.peers
        .get_mut(&key(addr))
        .expect("managed peer")
        .advertise_graceful_shutdown = true;

    let prior = mgr.delete_peer_runtime(key(addr), false).await.unwrap();
    assert!(prior.restore_graceful_shutdown);
    mgr.add_peer(prior).await.unwrap();

    assert!(
        mgr.peers
            .get(&key(addr))
            .expect("re-added peer")
            .advertise_graceful_shutdown,
        "the re-added peer keeps its graceful-shutdown intent"
    );
}

// ── LAN-341: hot-applicable-only edits apply in place ─────────────────

#[tokio::test]
async fn hot_update_peer_applies_in_place_without_session_rebuild() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    let session_id_before = mgr.peers.get(&key(addr)).expect("peer").session_id();

    let mut updated = make_config(addr, 65002);
    updated.description = "hot-updated".to_string();
    updated.max_prefixes = Some(500);
    updated.gr_stale_routes_time = 300;
    mgr.hot_update_peer(updated).await.unwrap();

    let managed = mgr.peers.get(&key(addr)).expect("hot-updated peer");
    // The load-bearing pin: the session task was NOT delete/re-added.
    // Every rebuild path (`reconfigure_peer`, `reconcile_peers` changed)
    // allocates a fresh session id; hot update must keep the same one.
    assert_eq!(managed.session_id(), session_id_before);
    assert_eq!(managed.description, "hot-updated");
    assert_eq!(managed.max_prefixes, Some(500));
    assert_eq!(managed.transport_config.max_prefixes, Some(500));
    assert_eq!(managed.transport_config.gr_stale_routes_time, 300);
}

#[tokio::test]
async fn hot_update_peer_forwards_and_records_gr_peer_restart_cap() {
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
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 82));
    let (handle, mut seen_rx) = recording_runtime_config_handle();
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let session_id = mgr.peers[&key(addr)].session_id();

    let mut updated = make_config(addr, 65002);
    updated.gr_peer_restart_time_max = 300;
    mgr.hot_update_peer(updated).await.unwrap();

    // Load-bearing end-to-end proof for the manager seam:
    // - removing the comparison sends no command;
    // - forwarding the old/default cap observes 4095 instead of 300;
    // - removing the manager-side copy leaves the stored value at 4095.
    assert_eq!(seen_rx.try_recv().unwrap(), 300);
    assert!(seen_rx.try_recv().is_err(), "cap-only edit sent twice");
    let managed = &mgr.peers[&key(addr)];
    assert_eq!(managed.session_id(), session_id);
    assert_eq!(managed.transport_config.gr_peer_restart_time_max, 300);
}

/// Mutant: dropping `max_prefixes_family` from the hot-knob comparison sends
/// no runtime command; forwarding the old value, or skipping the manager-side
/// copy, leaves the session or the stored transport config unbounded.
#[tokio::test]
async fn hot_update_peer_forwards_and_records_family_max_prefix_limits() {
    use rustbgpd_transport::{FamilyPrefixLimits, PeerCommand, PrefixLimitFamily};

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
    let (commands, mut command_rx) = mpsc::channel(16);
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            match command {
                PeerCommand::UpdateRuntimeConfig { config, reply, .. } => {
                    let _ = seen_tx.send(config.max_prefixes_family);
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 83));
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(commands, task),
        false,
    );

    let mut limits = FamilyPrefixLimits::default();
    limits.0[PrefixLimitFamily::L3vpnIpv4 as usize] = Some(500);
    limits.0[PrefixLimitFamily::L2vpnEvpn as usize] = Some(300);
    let mut updated = make_config(addr, 65002);
    updated.max_prefixes_family = limits;
    mgr.hot_update_peer(updated).await.unwrap();

    assert_eq!(seen_rx.try_recv().unwrap(), limits);
    assert!(seen_rx.try_recv().is_err(), "one runtime command");
    assert_eq!(
        mgr.peers[&key(addr)].transport_config.max_prefixes_family,
        limits
    );
}

/// Load-bearing hot-update boundary proof: an unrelated accepted edit keeps
/// the exact armed incident, while a successful restart-duration change
/// reschedules it to now + new under a fresh generation. Removing the
/// conditional re-arm leaves the old deadline and makes the rescheduling
/// assertions red; making it unconditional makes the identity assertions red.
#[tokio::test(start_paused = true)]
async fn hot_update_peer_rearms_restart_when_duration_changes() {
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
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 75));
    let mut initial = make_config(addr, 65002);
    initial.max_prefix_restart_seconds = Some(30);
    mgr.add_peer(initial).await.unwrap();
    mgr.disable_peer(key(addr), None).await.unwrap();

    mgr.install_max_prefix_latch(key(addr), 1, "original".to_string(), Some(30));
    let original_generation = mgr.max_prefix_latches[&key(addr)].generation;
    let original_deadline = mgr.max_prefix_latches[&key(addr)].deadline;
    let mut description_edit = make_config(addr, 65002);
    description_edit.max_prefix_restart_seconds = Some(30);
    description_edit.description = "updated".to_string();
    mgr.hot_update_peer(description_edit).await.unwrap();
    assert_eq!(
        mgr.max_prefix_latches[&key(addr)].generation,
        original_generation
    );
    assert_eq!(
        mgr.max_prefix_latches[&key(addr)].deadline,
        original_deadline
    );

    tokio::time::advance(Duration::from_secs(10)).await;
    let mut duration_edit = make_config(addr, 65002);
    duration_edit.max_prefix_restart_seconds = Some(60);
    duration_edit.description = "updated".to_string();
    mgr.hot_update_peer(duration_edit).await.unwrap();
    let latch = &mgr.max_prefix_latches[&key(addr)];
    assert_ne!(latch.generation, original_generation);
    assert_eq!(
        latch.deadline.unwrap() - tokio::time::Instant::now(),
        Duration::from_mins(1),
        "an accepted duration edit must reschedule the countdown to now + new"
    );
    assert_eq!(
        mgr.next_max_prefix_restart_deadline, latch.deadline,
        "the cached earliest wake must track the rescheduled deadline"
    );
}

/// Load-bearing fence proof for the re-arm: after a duration edit the
/// superseded deadline can never fire — past it (but before the new one) no
/// Start is issued; past the new one the single attempt fires exactly once
/// and is not repeated.
#[tokio::test(start_paused = true)]
async fn rearmed_restart_ignores_superseded_deadline_and_fires_once() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 78));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
    );
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 1, "max-prefix".to_string(), Some(30));

    tokio::time::advance(Duration::from_secs(10)).await;
    let mut edit = make_config(addr, 65002);
    edit.max_prefix_restart_seconds = Some(60);
    mgr.hot_update_peer(edit).await.unwrap();

    // Past the superseded t+30 deadline but before the re-armed t+70 one.
    tokio::time::advance(Duration::from_secs(40)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    assert!(!mgr.peers[&key(addr)].enabled);

    tokio::time::advance(Duration::from_secs(20)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    assert!(mgr.peers[&key(addr)].enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr)));

    tokio::time::advance(Duration::from_mins(2)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
}

/// Load-bearing exactly-once proof: once the single automatic attempt is
/// consumed (here by a failed Start), a later duration edit must not grant a
/// second one — the peer stays latched until an explicit enable.
#[tokio::test(start_paused = true)]
async fn duration_edit_does_not_rearm_consumed_restart_attempt() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 79));
    let (commands, receiver) = mpsc::channel(1);
    drop(receiver);
    let task = tokio::spawn(async { Ok(()) });
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(commands, task),
        false,
    );
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(1);
    mgr.install_max_prefix_latch(key(addr), 1, "max-prefix".to_string(), Some(1));

    tokio::time::advance(Duration::from_secs(1)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(mgr.max_prefix_latches[&key(addr)].deadline.is_none());

    let mut edit = make_config(addr, 65002);
    edit.max_prefix_restart_seconds = Some(60);
    mgr.hot_update_peer(edit).await.unwrap();
    assert!(
        mgr.max_prefix_latches[&key(addr)].deadline.is_none(),
        "a consumed attempt must not be re-armed by a duration edit"
    );
    tokio::time::advance(Duration::from_mins(2)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(addr)].enabled);
}

/// Removing the restart duration during an armed hold-down cancels the
/// countdown; the peer stays fail-closed latched until an explicit enable.
#[tokio::test(start_paused = true)]
async fn removing_restart_duration_cancels_armed_countdown() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 84));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
    );
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 1, "max-prefix".to_string(), Some(30));

    let edit = make_config(addr, 65002);
    mgr.hot_update_peer(edit).await.unwrap();
    assert!(mgr.max_prefix_latches[&key(addr)].deadline.is_none());
    tokio::time::advance(Duration::from_secs(31)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    assert!(!mgr.peers[&key(addr)].enabled);
}

/// Adding a restart duration to an already indefinitely-latched peer must not
/// retroactively arm a countdown — that peer may be intentionally held down;
/// explicit enable remains the recovery path.
#[tokio::test(start_paused = true)]
async fn adding_restart_duration_does_not_arm_indefinite_latch() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 85));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().enabled = false;
    mgr.install_max_prefix_latch(key(addr), 1, "max-prefix".to_string(), None);

    let mut edit = make_config(addr, 65002);
    edit.max_prefix_restart_seconds = Some(30);
    mgr.hot_update_peer(edit).await.unwrap();
    assert!(mgr.max_prefix_latches[&key(addr)].deadline.is_none());
    tokio::time::advance(Duration::from_mins(1)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    assert!(!mgr.peers[&key(addr)].enabled);
}

/// A session whose runtime-config apply fails (e.g. closed RIB channel during
/// an IPv6 unlock), exercising post-precheck failure handling in `hot_update_peer`.
fn failing_runtime_config_handle() -> PeerHandle {
    let (commands, mut command_rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            if let PeerCommand::UpdateRuntimeConfig { reply, .. } = command {
                let _ = reply.send(Err(rustbgpd_transport::PeerCommandError::CommandFailed(
                    "RIB channel closed while unlocking IPv6 unicast".to_string(),
                )));
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

/// Load-bearing rejected-replacement proof: moving countdown invalidation
/// ahead of the fallible runtime-config apply cancels the armed timer even
/// though the hot update returns `Err`, making both identity assertions red.
#[tokio::test(start_paused = true)]
async fn rejected_hot_update_preserves_old_restart_countdown() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(1);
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
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 77));
    insert_test_managed_peer(&mut mgr, addr, failing_runtime_config_handle(), false);
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 1, "original".to_string(), Some(30));
    let original_generation = mgr.max_prefix_latches[&key(addr)].generation;
    let original_deadline = mgr.max_prefix_latches[&key(addr)].deadline;

    let mut rejected = make_config(addr, 65002);
    rejected.max_prefix_restart_seconds = Some(60);
    rejected.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    assert!(mgr.hot_update_peer(rejected).await.is_err());
    assert_eq!(
        mgr.max_prefix_latches[&key(addr)].generation,
        original_generation
    );
    assert_eq!(
        mgr.max_prefix_latches[&key(addr)].deadline,
        original_deadline
    );
    assert_eq!(mgr.peers[&key(addr)].max_prefix_restart_seconds, Some(30));
}

#[tokio::test]
async fn owned_hot_update_classifies_precheck_and_post_effect_failure() {
    use rustbgpd_api::peer_types::{OwnedHotUpdatePeerOutcome, PeerLifecycleError};

    let mut mgr = test_peer_manager();
    let missing = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 88));
    assert!(matches!(
        mgr.hot_update_peer_owned(make_config(missing, 65002)).await,
        OwnedHotUpdatePeerOutcome::RejectedNoEffect(PeerLifecycleError::NotFound(_))
    ));

    // A non-refusal runtime-config failure (e.g. closed RIB channel during an
    // IPv6 unlock) is classified as KnownDivergence rather than RejectedNoEffect.
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 89));
    insert_test_managed_peer(&mut mgr, addr, failing_runtime_config_handle(), false);
    let mut update = make_config(addr, 65002);
    update.local_ipv6_nexthop = Some("2001:db8::89".parse().unwrap());
    assert!(matches!(
        mgr.hot_update_peer_owned(update).await,
        OwnedHotUpdatePeerOutcome::KnownDivergence(_)
    ));
}

#[tokio::test]
async fn hot_update_peer_refreshes_outbound_for_export_affecting_knobs() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    // Mirror the gshut-toggle precedent: record every forced outbound
    // refresh the RIB would receive, then reply so the apply completes.
    let (seen_tx, mut seen_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::RefreshPeerOutbound { peer, reply, .. } = update {
                seen_tx.send(peer).await.unwrap();
                let _ = reply.send(Ok(()));
            }
        }
    });
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    mgr.add_peer(make_config(addr.addr(), 65002)).await.unwrap();

    // `local_ipv6_nexthop` decides the exact-export preflight's
    // `MissingIpv6NextHop` suppression: remediating it must re-probe
    // the peer's suppressed routes without waiting for unrelated churn.
    let mut updated = make_config(addr.addr(), 65002);
    updated.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    mgr.hot_update_peer(updated).await.unwrap();
    // The neighbor's allocated RIB handle, not one derived from its address.
    // The refresher sends it after the apply returned.
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .unwrap()
            .expect("hot-applying local_ipv6_nexthop must force an outbound refresh"),
        mgr.rib_peer_of(&PeerKey::new(addr.addr(), None, None))
    );

    // `remove_private_as` changes already-advertised AS_PATHs.
    let mut updated = make_config(addr.addr(), 65002);
    updated.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    updated.remove_private_as = rustbgpd_transport::RemovePrivateAs::All;
    mgr.hot_update_peer(updated).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .unwrap()
            .expect("hot-applying remove_private_as must force an outbound refresh"),
        mgr.rib_peer_of(&PeerKey::new(addr.addr(), None, None))
    );
}

/// The forced replay is queued only after the session acknowledged its new
/// knobs: a replay that reached the RIB first could encode the old `AS_PATH`
/// treatment and still count as refreshed.
#[tokio::test(start_paused = true)]
async fn hot_update_queues_outbound_refresh_only_after_the_knob_ack() {
    let mut mgr = test_peer_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    mgr.rib_tx = rib_tx;
    let (refreshes_tx, mut refreshes) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::RefreshPeerOutbound { peer, reply, .. } = update {
                let _ = refreshes_tx.send(peer);
                let _ = reply.send(Ok(()));
            }
        }
    });
    let (commands, mut command_rx) = mpsc::channel(8);
    let (acks_tx, mut acks) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            if let PeerCommand::UpdateRuntimeConfig { reply, .. } = command {
                let _ = acks_tx.send(reply);
            }
        }
        Ok(())
    });
    let addr: IpAddr = "10.0.0.92".parse().unwrap();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(commands, task),
        false,
    );
    let mut updated = make_config(addr, 65002);
    updated.remove_private_as = rustbgpd_transport::RemovePrivateAs::All;
    let apply = tokio::spawn(async move {
        let result = mgr.hot_update_peer(updated).await;
        (result, mgr)
    });
    let ack = acks.recv().await.expect("knob update reaches the session");
    // Well inside the session command's 500 ms bound.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        refreshes.try_recv().is_err(),
        "a replay reached the RIB before the session acknowledged its knobs"
    );
    let _ = ack.send(Ok(false));
    let (result, _mgr) = apply.await.unwrap();
    result.unwrap();
    let next = Duration::from_secs(1);
    let first = tokio::time::timeout(next, refreshes.recv()).await.unwrap();
    assert!(first.is_some(), "the acknowledged knobs are replayed");
    let again = tokio::time::timeout(next, refreshes.recv()).await;
    assert!(again.is_err(), "exactly one replay");
}

#[tokio::test]
async fn ipv6_unlock_queues_one_table_walk_unless_other_export_knobs_change() {
    for (already_sendable, unlocked, remove_private_as, expected) in [
        (false, true, false, [1, 0]),
        (true, false, false, [0, 1]),
        (false, true, true, [1, 1]),
    ] {
        let mut mgr = test_peer_manager();
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        mgr.rib_tx = rib_tx.clone();
        let (events_tx, mut events_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::PeerFamilySendable { .. } => {
                        events_tx.send("unlock").await.unwrap();
                    }
                    RibUpdate::RefreshPeerOutbound { reply, .. } => {
                        events_tx.send("refresh").await.unwrap();
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        });
        let (commands, mut command_rx) = mpsc::channel(8);
        let addr: IpAddr = "10.0.0.90".parse().unwrap();
        let peer = PeerId::from_addr(addr);
        let session_rib_tx = rib_tx.clone();
        let task = tokio::spawn(async move {
            while let Some(command) = command_rx.recv().await {
                if let PeerCommand::UpdateRuntimeConfig { reply, .. } = command {
                    if unlocked {
                        session_rib_tx
                            .send(RibUpdate::PeerFamilySendable {
                                peer,
                                session_id: 1,
                                family: (Afi::Ipv6, Safi::Unicast),
                                add_path_send_limit: None,
                            })
                            .await
                            .unwrap();
                    }
                    let _ = reply.send(Ok(unlocked));
                }
            }
            Ok(())
        });
        insert_test_managed_peer(
            &mut mgr,
            addr,
            PeerHandle::from_parts(commands, task),
            false,
        );
        if already_sendable {
            mgr.peers
                .get_mut(&key(addr))
                .unwrap()
                .transport_config
                .local_ipv6_nexthop = Some("2001:db8::2".parse().unwrap());
        }
        let mut updated = make_config(addr, 65002);
        updated.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
        if remove_private_as {
            updated.remove_private_as = rustbgpd_transport::RemovePrivateAs::All;
        }
        mgr.hot_update_peer(updated).await.unwrap();
        let mut counts = [0, 0];
        // A forced refresh comes from the refresher, after the apply returned.
        let next = Duration::from_secs(5);
        for _ in 0..expected.iter().sum::<usize>() {
            let event = tokio::time::timeout(next, events_rx.recv()).await.unwrap();
            let event = event.expect("RIB work request");
            match event {
                "unlock" => counts[0] += 1,
                "refresh" => counts[1] += 1,
                other => panic!("unexpected RIB work request: {other}"),
            }
        }
        assert_eq!(counts, expected);
        let quiet = tokio::time::timeout(Duration::from_millis(50), events_rx.recv()).await;
        assert!(quiet.is_err(), "unexpected second table walk");
    }
}

#[tokio::test]
async fn hot_update_peer_skips_outbound_refresh_when_export_knobs_unchanged() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();

    // Export-inert knob changes and a full no-op must not replay the
    // peer's outbound table.
    let mut updated = make_config(addr, 65002);
    updated.description = "hot-updated".to_string();
    updated.max_prefixes = Some(500);
    updated.gr_stale_routes_time = 300;
    mgr.hot_update_peer(updated.clone()).await.unwrap();
    mgr.hot_update_peer(updated).await.unwrap();

    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, RibUpdate::RefreshPeerOutbound { .. }),
            "an export-inert hot apply must not force an outbound refresh"
        );
    }
}

#[tokio::test]
async fn hot_update_peer_applies_policy_chains_in_place() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    let session_id_before = mgr.peers.get(&key(addr)).expect("peer").session_id();

    let mut updated = make_config(addr, 65002);
    let chain = deny_policy_chain();
    updated.import_policy = Some(chain.clone());
    mgr.hot_update_peer(updated).await.unwrap();

    let managed = mgr.peers.get(&key(addr)).expect("hot-updated peer");
    assert_eq!(managed.session_id(), session_id_before);
    assert_eq!(managed.import_policy, Some(chain));
}

#[tokio::test]
async fn hot_update_peer_unknown_peer_returns_not_found() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
    let result = mgr.hot_update_peer(make_config(addr, 65002)).await;
    assert!(matches!(
        result,
        Err(rustbgpd_api::peer_types::PeerLifecycleError::NotFound(_))
    ));
}

#[tokio::test]
async fn reconcile_changed_peer_still_rebuilds_session_task() {
    // The contrast pin for LAN-341: a session-reset-class change routed
    // through `ReconcilePeers.changed` (the reload rebuild path) must
    // still delete/re-add the session task — observable as a fresh
    // session id.
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    let session_id_before = mgr.peers.get(&key(addr)).expect("peer").session_id();

    let mut changed = make_config(addr, 65002);
    changed.hold_time = Some(30);
    let result = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![changed])
        .await;
    assert!(result.failures.is_empty(), "{:?}", result.failures);
    assert_eq!(
        result.authority,
        rustbgpd_api::peer_types::PeerReconcileAuthority::Known
    );
    assert_eq!(
        result.effects,
        vec![rustbgpd_api::peer_types::PeerReconcileEffect::Replaced(
            key(addr)
        )]
    );

    let managed = mgr.peers.get(&key(addr)).expect("rebuilt peer");
    assert_ne!(managed.session_id(), session_id_before);
    assert_eq!(managed.hold_time, Some(30));
}

#[tokio::test]
async fn reconfigure_peer_restores_previous_peer_when_replacement_add_fails() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let interface = "rustbgpd-test-missing0";
    let mut original = make_config(addr, 65002);
    original.interface = Some(interface.to_string());
    original.scope_id = Some(42);
    mgr.add_peer(original).await.unwrap();
    mgr.disable_peer(scoped_key(addr, interface), None)
        .await
        .unwrap();

    let mut replacement = make_config(addr, 65002);
    replacement.interface = Some(interface.to_string());
    replacement.description = "should not survive failed add".to_string();
    let prior_config = mgr.current_config.clone();
    let mut candidate = prior_config.clone();
    candidate.policy.explain.enabled = !prior_config.policy.explain.enabled;
    candidate.policy.reject_retention.capacity += 1;
    mgr.replace_current_config(candidate.clone());
    let outcome = mgr
        .apply_peer_reshape_snapshot_classified(
            vec![replacement],
            Some(&prior_config),
            false,
            false,
        )
        .await;
    let crate::peer_manager::lifecycle::PeerReshapeSnapshotOutcome::FullyCompensated(error) =
        outcome
    else {
        panic!("invalid replacement should fail after internal restore");
    };
    assert_eq!(
        mgr.current_config, candidate,
        "inner restore returns ownership to the enclosing generation"
    );

    assert!(
        error.to_string().contains("previous peer restored"),
        "{error}"
    );
    let managed = mgr
        .peers
        .get(&scoped_key(addr, interface))
        .expect("restored peer");
    assert_eq!(managed.description, format!("test-peer-{addr}"));
    assert_eq!(managed.remote_asn, 65002);
    assert_eq!(managed.hold_time, Some(90));
    assert!(!managed.enabled);
    assert_eq!(
        managed.transport_config.explain_enabled,
        prior_config.policy.explain.enabled
    );
    assert_eq!(
        managed.transport_config.reject_retention_capacity,
        prior_config.policy.reject_retention.capacity
    );
}

#[tokio::test]
async fn apply_peer_reshape_snapshot_returns_priors_and_can_replay_them() {
    let mut mgr = test_peer_manager();
    let addr1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let addr2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    mgr.add_peer(make_config(addr1, 65002)).await.unwrap();
    mgr.add_peer(make_config(addr2, 65003)).await.unwrap();
    mgr.disable_peer(key(addr2), None).await.unwrap();

    let mut replacement1 = make_config(addr1, 65002);
    replacement1.hold_time = Some(45);
    let mut replacement2 = make_config(addr2, 65003);
    replacement2.hold_time = Some(30);

    let priors = mgr
        .apply_peer_reshape_snapshot(vec![replacement1, replacement2])
        .await
        .unwrap();

    assert_eq!(priors.len(), 2);
    assert_eq!(priors[0].hold_time, Some(90));
    assert_eq!(priors[1].hold_time, Some(90));
    assert_eq!(
        mgr.peers.get(&key(addr1)).expect("peer 1").hold_time,
        Some(45)
    );
    let peer2 = mgr.peers.get(&key(addr2)).expect("peer 2");
    assert_eq!(peer2.hold_time, Some(30));
    assert!(!peer2.enabled);

    let rollback_priors = mgr.apply_peer_reshape_snapshot(priors).await.unwrap();
    assert_eq!(rollback_priors.len(), 2);
    assert_eq!(
        mgr.peers.get(&key(addr1)).expect("peer 1").hold_time,
        Some(90)
    );
    let peer2 = mgr.peers.get(&key(addr2)).expect("peer 2");
    assert_eq!(peer2.hold_time, Some(90));
    assert!(!peer2.enabled);
}

#[tokio::test]
async fn apply_peer_reshape_snapshot_rejects_duplicate_targets_without_mutation() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();

    let mut replacement = make_config(addr, 65002);
    replacement.hold_time = Some(45);
    let mut duplicate = replacement.clone();
    duplicate.description = "duplicate target".to_string();

    let Err(error) = mgr
        .apply_peer_reshape_snapshot(vec![replacement, duplicate])
        .await
    else {
        panic!("duplicate targets must be rejected before mutation");
    };

    assert!(
        error.to_string().contains("appears more than once"),
        "{error}"
    );
    let managed = mgr.peers.get(&key(addr)).expect("unchanged peer");
    assert_eq!(managed.hold_time, Some(90));
    assert_eq!(managed.description, format!("test-peer-{addr}"));
}

#[tokio::test]
async fn apply_peer_reshape_snapshot_rejects_tcp_ao_delta_without_mutation() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();

    let mut replacement = make_config(addr, 65002);
    replacement.hold_time = Some(45);
    replacement.tcp_ao = Some(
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

    let Err(error) = mgr.apply_peer_reshape_snapshot(vec![replacement]).await else {
        panic!("TCP-AO deltas must be rejected before mutation");
    };

    assert!(error.to_string().contains("changes tcp_ao"), "{error}");
    let managed = mgr.peers.get(&key(addr)).expect("unchanged peer");
    assert_eq!(managed.hold_time, Some(90));
    assert!(managed.transport_config.tcp_ao.is_none());
}

#[tokio::test]
async fn reconfigure_and_reshape_reject_tcp_mss_delta_without_mutation() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    let mut mgr = test_peer_manager();
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    let mut replacement = make_config(addr, 65002);
    replacement.hold_time = Some(45);
    replacement.tcp_mss = Some(1360);
    let Err(error) = mgr.reconfigure_peer_runtime(replacement).await else {
        panic!("tcp_mss reconfigure must be restart-required");
    };
    assert!(matches!(
        error,
        rustbgpd_api::peer_types::PeerReconfigureError::NoEffect(
            rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(_)
        )
    ));
    let managed = mgr.peers.get(&key(addr)).expect("unchanged peer");
    assert_eq!(managed.hold_time, Some(90));
    assert_eq!(managed.transport_config.tcp_mss, None);

    let mut replacement = make_config(addr, 65002);
    replacement.hold_time = Some(45);
    replacement.tcp_mss = Some(1360);
    let Err(error) = mgr.apply_peer_reshape_snapshot(vec![replacement]).await else {
        panic!("tcp_mss reshape must be restart-required");
    };
    assert!(matches!(
        error,
        rustbgpd_api::peer_types::PeerReconfigureError::NoEffect(
            rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(_)
        )
    ));
    let managed = mgr.peers.get(&key(addr)).expect("unchanged peer");
    assert_eq!(managed.hold_time, Some(90));
    assert_eq!(managed.transport_config.tcp_mss, None);
}

#[tokio::test]
async fn apply_peer_reshape_snapshot_rolls_back_prior_peers_on_later_failure() {
    let mut mgr = test_peer_manager();
    let addr1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr1, 65002)).await.unwrap();

    let addr2 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
    let interface = "rustbgpd-test-missing0";
    let mut original2 = make_config(addr2, 65003);
    original2.interface = Some(interface.to_string());
    original2.scope_id = Some(42);
    mgr.add_peer(original2).await.unwrap();

    let mut replacement1 = make_config(addr1, 65002);
    replacement1.hold_time = Some(45);
    let mut invalid_replacement2 = make_config(addr2, 65003);
    invalid_replacement2.interface = Some(interface.to_string());
    invalid_replacement2.description = "should not survive failed reshape".to_string();

    let Err(error) = mgr
        .apply_peer_reshape_snapshot(vec![replacement1, invalid_replacement2])
        .await
    else {
        panic!("later invalid target must fail and roll back earlier peers");
    };

    assert!(
        matches!(
            &error,
            rustbgpd_api::peer_types::PeerReconfigureError::FullyCompensated(_)
        ),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("prior peers restored"),
        "{error}"
    );
    let peer1 = mgr.peers.get(&key(addr1)).expect("restored peer 1");
    assert_eq!(peer1.hold_time, Some(90));
    let peer2 = mgr
        .peers
        .get(&scoped_key(addr2, interface))
        .expect("restored peer 2");
    assert_eq!(peer2.description, format!("test-peer-{addr2}"));
    assert_eq!(peer2.hold_time, Some(90));
}

#[tokio::test]
async fn idle_dynamic_release_preserves_dynamic_peer_accepted_by_wildcard_asn_range() {
    let mut mgr = dynamic_test_manager();
    let peer_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        peer_addr,
        77,
        fake_peer_handle(
            peer_addr,
            SessionState::Idle,
            Some(Ipv4Addr::new(192, 0, 2, 42)),
            counters,
        ),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );

    assert_eq!(mgr.dynamic_ranges[0].remote_asn, 0);
    assert_eq!(
        mgr.peers.get(&key(peer_addr)).unwrap().remote_asn,
        65030,
        "fixture simulates a wildcard-accepted peer after the real ASN is known"
    );

    let removed = mgr.release_unadmitted_idle_dynamic().await;
    assert_eq!(removed, 0);
    assert!(
        mgr.peers.contains_key(&key(peer_addr)),
        "wildcard dynamic ranges must keep disabled peers whose learned ASN is nonzero"
    );
    assert_eq!(mgr.dynamic_peer_count, 1);
}

#[tokio::test]
async fn idle_dynamic_release_keeps_dynamic_peer_for_host_bit_range_prefix() {
    // Regression: a `[[dynamic_neighbors]]` prefix configured with host bits
    // set (`127.0.0.9/24`) parses into a RAW `DynamicRange`, but an accepted
    // peer's attribution is MASKED (`127.0.0.0/24`, via `accepted_attribution`).
    // The admission predicate must normalize the range side through
    // `effective_prefix` or idle release removes a disabled dynamic peer whose
    // unchanged range still matches it.
    let mut mgr = dynamic_test_manager();
    let mut config = make_dynamic_manager_config();
    config.dynamic_neighbors = vec![crate::config::DynamicNeighborConfig {
        prefix: "127.0.0.9/24".to_string(),
        peer_group: "ix-members".to_string(),
        remote_asn: 0,
        description: Some("host-bit range".to_string()),
        tcp_ao: None,
        bfd: None,
    }];
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&config);
    assert_eq!(
        mgr.dynamic_ranges[0].addr,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)),
        "the range is stored raw/unmasked, with host bits intact"
    );
    assert_eq!(mgr.dynamic_ranges[0].prefix_len, 24);

    let peer_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        peer_addr,
        88,
        fake_peer_handle(
            peer_addr,
            SessionState::Idle,
            Some(Ipv4Addr::new(192, 0, 2, 42)),
            counters,
        ),
        false,
        // The masked attribution, exactly what `accepted_attribution()` stores
        // when this peer is accepted by the host-bit range above.
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        24,
        "ix-members",
    );

    let removed = mgr.release_unadmitted_idle_dynamic().await;
    assert_eq!(
        removed, 0,
        "a host-bit range prefix must not release the peer whose masked attribution still matches it"
    );
    assert!(
        mgr.peers.contains_key(&key(peer_addr)),
        "a disabled dynamic peer must survive when its (host-bit) range is still configured"
    );
    assert_eq!(mgr.dynamic_peer_count, 1);
}

/// Load-bearing dynamic lifecycle proof: removing the latch cleanup from the
/// idle dynamic release leaves a stale error keyed to the address, so a
/// future dynamic accept at that address can inherit state from a dead peer.
/// Removing the capacity refresh leaves the process-global used gauge
/// pinned at one after the same release.
#[tokio::test]
async fn idle_dynamic_release_clears_dynamic_max_prefix_latch() {
    let mut mgr = dynamic_test_manager();
    mgr.dynamic_ranges.clear();
    let peer_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 43));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        peer_addr,
        89,
        fake_peer_handle(
            peer_addr,
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr.install_max_prefix_latch(
        key(peer_addr),
        0,
        "max-prefix limit exceeded: 501 accepted, bound 500".to_string(),
        None,
    );
    assert_dynamic_neighbor_capacity(&mgr.metrics, 1.0, 100.0, 99.0, 0.0);

    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    assert!(!mgr.peers.contains_key(&key(peer_addr)));
    assert!(
        !mgr.max_prefix_latches.contains_key(&key(peer_addr)),
        "idle dynamic removal must reap its manager-owned latch"
    );
    assert_dynamic_neighbor_capacity(&mgr.metrics, 0.0, 100.0, 100.0, 0.0);
}

/// The dynamic test manager with these ranges of `ix-members` configured.
fn manager_with_ranges(prefixes: &[&str]) -> PeerManager {
    let mut mgr = dynamic_test_manager();
    let range = mgr.current_config.dynamic_neighbors.remove(0);
    mgr.current_config.dynamic_neighbors = (prefixes.iter())
        .map(|prefix| crate::config::DynamicNeighborConfig {
            prefix: (*prefix).to_string(),
            ..range.clone()
        })
        .collect();
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    mgr
}

/// Load-bearing transaction-bounce proof: removing the pre-filter policy sync
/// leaves the matching disabled dynamic peer on `None` instead of 30 seconds.
#[tokio::test]
async fn bounce_dynamic_peers_signals_only_matching_enabled_dynamic_sessions() {
    let mut mgr = manager_with_ranges(&["10.30.0.0/16", "10.40.0.0/16"]);
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .max_prefix_restart_seconds = std::num::NonZeroU32::new(30);

    let static_counters = Arc::new(FakePeerCounters::default());
    let static_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    insert_test_managed_peer(
        &mut mgr,
        static_addr,
        fake_peer_handle(
            static_addr,
            SessionState::Established,
            None,
            static_counters.clone(),
        ),
        false,
    );

    let matched_counters = Arc::new(FakePeerCounters::default());
    let matched_addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        matched_addr,
        11,
        fake_peer_handle(
            matched_addr,
            SessionState::Established,
            None,
            matched_counters.clone(),
        ),
        true,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );

    let other_range_counters = Arc::new(FakePeerCounters::default());
    let other_addr = IpAddr::V4(Ipv4Addr::new(10, 40, 0, 5));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        other_addr,
        12,
        fake_peer_handle(
            other_addr,
            SessionState::Established,
            None,
            other_range_counters.clone(),
        ),
        true,
        IpAddr::V4(Ipv4Addr::new(10, 40, 0, 0)),
        16,
        "ix-members",
    );

    let disabled_counters = Arc::new(FakePeerCounters::default());
    let disabled_addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 6));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        disabled_addr,
        13,
        fake_peer_handle(
            disabled_addr,
            SessionState::Idle,
            None,
            disabled_counters.clone(),
        ),
        false,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );

    let dynamic_count_before = mgr.dynamic_peer_count;
    let outcome = mgr
        .bounce_dynamic_peers_for_ranges(
            &[DynamicRangeTarget {
                addr: IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
                prefix_len: 16,
                peer_group: "ix-members".to_string(),
            }],
            &[],
            u64::MAX,
        )
        .await;

    assert_eq!(outcome.signaled, 1, "{outcome:?}");
    assert!(outcome.failures.is_empty(), "{outcome:?}");
    // Its own range accepts it, and is not one of those that changed.
    assert_eq!(mgr.members_left_running(|_| true), [] as [String; 0]);
    wait_counter(&matched_counters.stop_for_reconnect, 1).await;
    for counters in [&static_counters, &other_range_counters, &disabled_counters] {
        assert_eq!(counters.stop_for_reconnect.load(Ordering::SeqCst), 0);
    }
    assert_eq!(
        mgr.peers[&key(disabled_addr)].max_prefix_restart_seconds,
        Some(30)
    );

    // The bounce only signals: ManagedPeer removal, the
    // `dynamic_peer_count` slot decrement, and metric reaping stay owned by
    // the normal BackToIdle reap path, and the peer's admin state is
    // untouched so that reap actually runs.
    assert_eq!(mgr.dynamic_peer_count, dynamic_count_before);
    let managed = mgr
        .peers
        .get(&key(matched_addr))
        .expect("signaled peer must remain managed until BackToIdle reaps it");
    assert!(managed.enabled);
    assert!(managed.is_dynamic);
}

/// A purge takes the members the ranges in force accept, whatever range
/// accepted them, and nothing else at their addresses.
#[tokio::test]
async fn dynamic_purge_follows_the_ranges_in_force() {
    let mut mgr = manager_with_ranges(&["10.30.0.0/25"]);
    let accepted = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0));
    let mut members = Vec::new();
    for (session_id, octet) in (11..).zip([5, 6, 7, 200]) {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, octet));
        let counters = Arc::new(FakePeerCounters::default());
        let handle = fake_peer_handle(addr, SessionState::Established, None, counters.clone());
        insert_test_dynamic_managed_peer(
            &mut mgr,
            addr,
            session_id,
            handle,
            true,
            accepted,
            24,
            "ix-members",
        );
        members.push((addr, counters));
    }
    mgr.peers.get_mut(&key(members[1].0)).unwrap().enabled = false;
    // An interface-only neighbor is bound to its interface, not to a range.
    let discovered = mgr.peers.get_mut(&key(members[2].0)).unwrap();
    discovered.is_dynamic = false;
    discovered.accepted_dynamic_range = None;
    discovered.transport_config.interface_only = true;

    let signaled = mgr.purge_dynamic_group_inheritors("ix-members").await;

    assert_eq!(
        signaled.unwrap(),
        std::collections::BTreeSet::from([key(members[0].0)])
    );
    wait_counter(&members[0].1.purge_reset, 1).await;
    for (addr, counters) in &members {
        let purged = u32::from(*addr == members[0].0);
        assert_eq!(
            counters.purge_reset.load(Ordering::SeqCst),
            purged,
            "{addr}"
        );
        assert_eq!(counters.stop_for_reconnect.load(Ordering::SeqCst), 0);
        assert!(mgr.peers.contains_key(&key(*addr)));
    }
}

/// A range that takes any AS takes only external ones into a group that
/// requires eBGP. A member of the local AS could not come back.
#[tokio::test]
async fn dynamic_purge_keeps_a_member_whose_as_its_group_no_longer_accepts() {
    let mut mgr = manager_with_ranges(&["10.30.0.0/16"]);
    let group = mgr.current_config.peer_groups.get_mut("ix-members");
    group.unwrap().route_server_client = Some(true);
    let mut members = Vec::new();
    // The last has not sent its OPEN yet, and will refuse one from the local AS.
    for (session_id, asn) in (11..).zip([65030, 65001, 0]) {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, u8::try_from(session_id).unwrap()));
        let counters = Arc::new(FakePeerCounters::default());
        let handle = fake_peer_handle(addr, SessionState::Established, None, counters.clone());
        insert_test_dynamic_managed_peer(
            &mut mgr,
            addr,
            session_id,
            handle,
            true,
            IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
            16,
            "ix-members",
        );
        let member = mgr.peers.get_mut(&key(addr)).unwrap();
        member.remote_asn = asn;
        member.transport_config.peer.remote_asn_external = asn == 0;
        members.push(counters);
    }

    let signaled = mgr.purge_dynamic_group_inheritors("ix-members").await;

    assert_eq!(signaled.unwrap().len(), 2);
    wait_counter(&members[0].purge_reset, 1).await;
    wait_counter(&members[2].purge_reset, 1).await;
    assert_eq!(members[1].purge_reset.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bounce_dynamic_peers_reports_signaling_failures_per_peer() {
    let mut mgr = manager_with_ranges(&["10.30.0.0/16"]);

    // A handle whose session task is already gone: the stop signal fails.
    let (dead_tx, dead_rx) = mpsc::channel(1);
    drop(dead_rx);
    let dead_handle = PeerHandle::from_parts(dead_tx, tokio::spawn(async { Ok(()) }));
    let dead_addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        dead_addr,
        11,
        dead_handle,
        true,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );

    let live_counters = Arc::new(FakePeerCounters::default());
    let live_addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 6));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        live_addr,
        12,
        fake_peer_handle(
            live_addr,
            SessionState::Established,
            None,
            live_counters.clone(),
        ),
        true,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );

    let outcome = mgr
        .bounce_dynamic_peers_for_ranges(
            &[DynamicRangeTarget {
                addr: IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
                prefix_len: 16,
                peer_group: "ix-members".to_string(),
            }],
            &[],
            u64::MAX,
        )
        .await;

    // One failure reported by peer, and the failure does not stop the sweep:
    // the live peer is still signaled.
    assert_eq!(outcome.signaled, 1, "{outcome:?}");
    assert_eq!(outcome.failures.len(), 1, "{outcome:?}");
    assert!(
        outcome.failures[0].contains("10.30.0.5"),
        "{:?}",
        outcome.failures
    );
    wait_counter(&live_counters.stop_for_reconnect, 1).await;
    // The unsignalable peer stays managed; it keeps its running config until
    // it reconnects (or its session-task exit drives BackToIdle).
    assert!(mgr.peers.contains_key(&key(dead_addr)));
}

#[tokio::test]
async fn purge_dynamic_peers_signals_primary_and_pending_collision_generations() {
    let mut mgr = manager_with_ranges(&["10.30.0.0/16"]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));
    let primary = Arc::new(FakePeerCounters::default());
    let pending = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        11,
        fake_peer_handle(addr, SessionState::Established, None, primary.clone()),
        true,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );
    attach_test_pending_inbound(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Established, None, pending.clone()),
        12,
    );
    let range = DynamicRangeTarget {
        addr: IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        prefix_len: 16,
        peer_group: "ix-members".to_string(),
    };

    let outcome = mgr
        .bounce_dynamic_peers_for_ranges(
            std::slice::from_ref(&range),
            std::slice::from_ref(&range),
            u64::MAX,
        )
        .await;

    assert_eq!(outcome.signaled, 1, "{outcome:?}");
    assert!(outcome.failures.is_empty(), "{outcome:?}");
    wait_counter(&primary.purge_reset, 1).await;
    wait_counter(&pending.purge_reset, 1).await;
    assert_eq!(primary.stop.load(Ordering::SeqCst), 0);
    assert_eq!(pending.stop.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dynamic_purge_pending_admission_failure_leaves_primary_untouched() {
    let mut mgr = manager_with_ranges(&["10.30.0.0/16"]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        11,
        fake_peer_handle(addr, SessionState::Established, None, primary.clone()),
        true,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );
    let (dead_tx, dead_rx) = mpsc::channel(1);
    drop(dead_rx);
    attach_test_pending_inbound(
        &mut mgr,
        addr,
        PeerHandle::from_parts(dead_tx, tokio::spawn(async { Ok(()) })),
        12,
    );
    let range = DynamicRangeTarget {
        addr: IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        prefix_len: 16,
        peer_group: "ix-members".to_string(),
    };

    let outcome = mgr
        .bounce_dynamic_peers_for_ranges(
            std::slice::from_ref(&range),
            std::slice::from_ref(&range),
            u64::MAX,
        )
        .await;

    assert_eq!(outcome.signaled, 0, "{outcome:?}");
    assert_eq!(outcome.failures.len(), 1, "{outcome:?}");
    assert!(outcome.failures[0].contains("pending session"));
    assert_eq!(primary.purge_reset.load(Ordering::SeqCst), 0);
    let managed = mgr.peers.get(&key(addr)).expect("primary remains owned");
    assert_eq!(managed.session_id(), 11);
    assert_eq!(managed.pending_inbound.as_ref().unwrap().session_id, 12);
}

#[tokio::test]
async fn dynamic_purge_primary_admission_failure_retires_purged_pending_generation() {
    let mut mgr = manager_with_ranges(&["10.30.0.0/16"]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));
    let (dead_tx, dead_rx) = mpsc::channel(1);
    drop(dead_rx);
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        11,
        PeerHandle::from_parts(dead_tx, tokio::spawn(async { Ok(()) })),
        true,
        IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        16,
        "ix-members",
    );
    let pending = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    attach_test_pending_inbound(
        &mut mgr,
        addr,
        purge_back_to_idle_peer_handle(
            addr,
            12,
            rustbgpd_transport::SessionRole::InboundCandidate,
            notify_tx,
            pending.clone(),
        ),
        12,
    );
    let range = DynamicRangeTarget {
        addr: IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        prefix_len: 16,
        peer_group: "ix-members".to_string(),
    };

    let outcome = mgr
        .bounce_dynamic_peers_for_ranges(
            std::slice::from_ref(&range),
            std::slice::from_ref(&range),
            u64::MAX,
        )
        .await;

    assert_eq!(outcome.signaled, 0, "{outcome:?}");
    assert_eq!(outcome.failures.len(), 1, "{outcome:?}");
    assert!(outcome.failures[0].contains("primary session"));
    wait_counter(&pending.purge_reset, 1).await;
    mgr.drain_ready_session_notifications(None).await;
    let managed = mgr
        .peers
        .get(&key(addr))
        .expect("old primary remains owned");
    assert_eq!(managed.session_id(), 11);
    assert!(
        managed.pending_inbound.is_none(),
        "purged candidate BackToIdle must settle instead of being promoted"
    );
    assert_eq!(mgr.dynamic_peer_count, 1);
}

#[tokio::test]
async fn reconcile_changed_peer_preserves_disabled_state() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    mgr.disable_peer(key(addr), None).await.unwrap();

    let mut replacement = make_config(addr, 65002);
    replacement.description = "reloaded description".to_string();
    replacement.hold_time = Some(45);
    let result = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![replacement])
        .await;

    assert!(result.failures.is_empty(), "{:?}", result.failures);
    assert_eq!(
        result.authority,
        rustbgpd_api::peer_types::PeerReconcileAuthority::Known
    );
    assert_eq!(
        result.effects,
        vec![rustbgpd_api::peer_types::PeerReconcileEffect::Replaced(
            key(addr)
        )]
    );
    let managed = mgr.peers.get(&key(addr)).expect("reconciled peer");
    assert_eq!(managed.description, "reloaded description");
    assert_eq!(managed.hold_time, Some(45));
    assert!(!managed.enabled);
}

#[tokio::test]
async fn peer_group_change_preserves_disabled_state() {
    // Mutation-red for min_hold_time: deleting DTO/config/runtime projection
    // breaks the exact managed-peer or API readback assertion below.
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
"#,
    );
    let (_tx, rx) = mpsc::channel(16);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        config.clone(),
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let initial = PeerManager::peer_manager_config_from_resolved(
        config
            .resolved_neighbors()
            .unwrap()
            .into_iter()
            .next()
            .expect("one neighbor"),
        false,
    );
    mgr.add_peer(initial).await.unwrap();
    mgr.disable_peer(key(addr), None).await.unwrap();

    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "edge".to_string(),
            definition: rustbgpd_api::peer_types::PeerGroupDefinition {
                min_hold_time: Some(30),
                hold_time: Some(45),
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
            },
            ack: None,
        },
        keys([addr]),
    )
    .await
    .unwrap();

    let managed = mgr.peers.get(&key(addr)).expect("reconfigured peer");
    assert_eq!(managed.hold_time, Some(45));
    assert_eq!(managed.transport_config.peer.min_hold_time, Some(30));
    assert_eq!(
        crate::policy_admin::named_peer_group_from_config(&mgr.current_config, "edge")
            .unwrap()
            .min_hold_time,
        Some(30)
    );
    assert!(!managed.enabled);
}

/// A per-neighbor catalog mutation keyed by address keeps the selector's
/// scope to the owning actor. The API parsed `fe80::2%eth0`; by the time the
/// mutation applies, the neighbor on that address is configured on `eth1`,
/// so the mutation is `NOT_FOUND` and never reaches the `eth1` neighbor.
/// Red proof: dropping the scope check applies the chain to `eth1`'s
/// address and reports success.
#[tokio::test]
async fn neighbor_mutation_with_a_stale_scope_is_not_found() {
    use rustbgpd_api::peer_types::{CatalogMutationError, OwnedCatalogMutation};

    let mut mgr = test_peer_manager();
    let peer = IpAddr::V6("fe80::2".parse().unwrap());
    insert_test_scoped_managed_peer(
        &mut mgr,
        peer,
        "eth1",
        11,
        1,
        fake_peer_handle(
            peer,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.interface = Some("eth1".to_string());
    mgr.current_config.neighbors.push(neighbor);
    let before = mgr.current_config.neighbors.clone();
    let stale = Some("eth0".to_string());
    for mutation in [
        OwnedCatalogMutation::SetNeighborImportChain {
            address: peer,
            interface: stale.clone(),
            policy_names: vec!["edge".to_string()],
        },
        OwnedCatalogMutation::ClearNeighborExportChain {
            address: peer,
            interface: stale.clone(),
        },
        OwnedCatalogMutation::SetNeighborPeerGroup {
            address: peer,
            interface: stale.clone(),
            peer_group: "edge".to_string(),
        },
    ] {
        let (reply, response) = oneshot::channel();
        let _ = Box::pin(
            mgr.dispatch_command(PeerManagerCommand::OwnedCatalogMutation { mutation, reply }),
        )
        .await;
        match response.await.unwrap() {
            OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::NotFound(
                message,
            )) => assert_eq!(message, "neighbor fe80::2%eth0 not found"),
            other => panic!("stale scope must be NOT_FOUND, got {other:?}"),
        }
    }
    assert_eq!(mgr.current_config.neighbors, before);
}

/// The policy reads that resolve a neighbor in the peer manager keep the
/// selector's scope to the owning actor, as mutations do. The API parsed
/// `fe80::2%eth0`; by the time the read is served the neighbor on that
/// address is configured on `eth1`, so each read answers `None` (`NOT_FOUND`)
/// instead of eth1's chains, import decisions or rejected routes. The
/// current scope and a numbered address still resolve.
/// Red proof: matching by address alone returns eth1's chains, and dropping
/// the stale-scope check reports no session instead of `NOT_FOUND`.
#[tokio::test]
async fn neighbor_policy_reads_with_a_stale_scope_are_not_found() {
    use rustbgpd_wire::{Afi, Ipv4Prefix, Prefix, Safi};

    let mut mgr = test_peer_manager();
    let peer = IpAddr::V6("fe80::2".parse().unwrap());
    insert_test_scoped_managed_peer(
        &mut mgr,
        peer,
        "eth1",
        11,
        1,
        fake_peer_handle(
            peer,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.interface = Some("eth1".to_string());
    neighbor.import_policy_chain = vec!["edge".to_string()];
    mgr.current_config.neighbors.push(neighbor);
    let numbered = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    mgr.current_config
        .neighbors
        .push(config_neighbor(numbered, 65003));

    for (key, configured) in [
        (PeerKey::new(peer, Some("eth0".to_string()), None), false),
        (PeerKey::new(peer, Some("eth1".to_string()), None), true),
        (PeerKey::new(numbered, None, None), true),
    ] {
        let (reply, response) = oneshot::channel();
        let _ = Box::pin(
            mgr.dispatch_command(PeerManagerCommand::GetNeighborPolicyChains {
                peer: key.clone(),
                reply,
            }),
        )
        .await;
        assert_eq!(response.await.unwrap().is_some(), configured, "{key}");
    }

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    for (key, managed) in [
        (PeerKey::new(peer, Some("eth0".to_string()), None), false),
        (PeerKey::new(peer, Some("eth1".to_string()), None), true),
    ] {
        let (reply, response) = oneshot::channel();
        let _ = Box::pin(
            mgr.dispatch_command(PeerManagerCommand::ExplainImportPolicy {
                peer: key.clone(),
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                prefix,
                path_id: None,
                reply,
            }),
        )
        .await;
        assert_eq!(response.await.unwrap().is_some(), managed, "{key}");

        let (reply, response) = oneshot::channel();
        let _ = Box::pin(
            mgr.dispatch_command(PeerManagerCommand::ListRejectedRoutes {
                peer: key.clone(),
                after: None,
                page_size: None,
                reply,
            }),
        )
        .await;
        assert_eq!(response.await.unwrap().is_some(), managed, "{key}");

        let (reply, response) = oneshot::channel();
        let _ = Box::pin(
            mgr.dispatch_command(PeerManagerCommand::GetPrePolicyReader {
                peer: key.clone(),
                reply,
            }),
        )
        .await;
        assert_eq!(response.await.unwrap().is_some(), managed, "{key}");
    }
}

/// Acceptance (peer manager side of the generational `PeerId`): a configured
/// neighbor's sessions use an allocated handle, not one derived from its
/// address; a reconfigure keeps it; a deletion releases it through the RIB,
/// so the RIB drops anything that still names it, and a re-add gets a new one.
#[tokio::test]
async fn a_neighbor_keeps_its_rib_identity_across_reconfigure_and_loses_it_on_delete() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 77));
    let peer = key(addr);
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    let first = mgr.rib_peer_of(&peer);
    assert_ne!(first, PeerId::from_addr(addr), "an allocated handle");
    assert_eq!(first.addr(), addr);
    assert_eq!(
        mgr.peers[&peer].transport_config.rib_peer.get(),
        Some(first)
    );

    let mut changed = make_config(addr, 65002);
    changed.hold_time = Some(30);
    mgr.reconfigure_peer(changed).await.unwrap();
    assert_eq!(mgr.rib_peer_of(&peer), first, "stable across a reconfigure");

    mgr.delete_peer(peer.clone(), false).await.unwrap();
    // A RIB round trip: the release is processed in the RIB's order.
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    response.await.unwrap();
    assert!(!first.is_live(), "deletion released the handle");

    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    let second = mgr.rib_peer_of(&peer);
    assert_ne!(second, first, "a re-added neighbor gets a new handle");
    assert!(second.is_live());

    mgr.delete_peer(peer, false).await.unwrap();
    drop(mgr);
    drop(rib_tx);
    rib.await.unwrap();
}

/// A manager with a disabled peer at `addr`, max-prefix latched with an armed
/// 30 s restart countdown. Returns the latch's generation and deadline.
async fn latched_peer_with_countdown(
    mgr: &mut PeerManager,
    addr: IpAddr,
) -> (u64, tokio::time::Instant) {
    let mut initial = make_config(addr, 65002);
    initial.max_prefix_restart_seconds = Some(30);
    mgr.add_peer(initial).await.unwrap();
    mgr.disable_peer(key(addr), None).await.unwrap();
    assert!(mgr.install_max_prefix_latch(key(addr), 0, "max-prefix".to_string(), Some(30)));
    let latch = &mgr.max_prefix_latches[&key(addr)];
    (latch.generation, latch.deadline.unwrap())
}

fn countdown_manager() -> (PeerManager, mpsc::Receiver<RibUpdate>) {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(64);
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
    (mgr, rib_rx)
}

fn reshaped(addr: IpAddr) -> PeerManagerNeighborConfig {
    let mut target = make_config(addr, 65002);
    target.hold_time = Some(45);
    target.max_prefix_restart_seconds = Some(30);
    target
}

/// The restart fires exactly at `deadline`, not 1 ms before.
async fn assert_restart_fires_at(
    mgr: &mut PeerManager,
    addr: IpAddr,
    deadline: tokio::time::Instant,
) {
    tokio::time::advance(deadline - Duration::from_millis(1) - tokio::time::Instant::now()).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(addr)].enabled, "fired before its deadline");
    tokio::time::advance(Duration::from_millis(1)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(
        mgr.peers[&key(addr)].enabled,
        "the restored countdown did not fire"
    );
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr)));
}

/// The config-transaction rollback replays a reshape's priors as a second
/// reshape. The forward replacement cancels the latched peer's countdown;
/// replaying the prior puts it back with its original generation and
/// deadline, and the automatic restart fires at that deadline.
#[tokio::test(start_paused = true)]
async fn reshape_rollback_restores_the_canceled_restart_countdown() {
    let (mut mgr, _rib_rx) = countdown_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 91));
    let (generation, deadline) = latched_peer_with_countdown(&mut mgr, addr).await;

    let priors = mgr
        .apply_peer_reshape_snapshot(vec![reshaped(addr)])
        .await
        .unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(mgr.max_prefix_latches[&key(addr)].deadline, None);
    mgr.apply_peer_reshape_snapshot(priors)
        .await
        .unwrap_or_else(|error| panic!("{error:?}"));

    assert_eq!(mgr.peers[&key(addr)].hold_time, Some(90));
    let latch = &mgr.max_prefix_latches[&key(addr)];
    assert_eq!(latch.generation, generation);
    assert_eq!(latch.deadline, Some(deadline));
    assert_eq!(mgr.next_max_prefix_restart_deadline, Some(deadline));
    assert_restart_fires_at(&mut mgr, addr, deadline).await;
}

/// An operator disable between the replacement and the rollback moves the
/// latch on, so replaying the prior does not put the countdown back: an
/// automatic restart must never overtake an explicit disable.
#[tokio::test(start_paused = true)]
async fn reshape_rollback_after_a_disable_keeps_the_countdown_canceled() {
    let (mut mgr, _rib_rx) = countdown_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 92));
    let (_, deadline) = latched_peer_with_countdown(&mut mgr, addr).await;

    let priors = mgr
        .apply_peer_reshape_snapshot(vec![reshaped(addr)])
        .await
        .unwrap_or_else(|error| panic!("{error:?}"));
    mgr.disable_peer(key(addr), None).await.unwrap();
    mgr.apply_peer_reshape_snapshot(priors)
        .await
        .unwrap_or_else(|error| panic!("{error:?}"));

    assert_eq!(mgr.max_prefix_latches[&key(addr)].deadline, None);
    tokio::time::advance(deadline + Duration::from_secs(1) - tokio::time::Instant::now()).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(addr)].enabled);
}

/// A new incident between the replacement and the rollback wins: replaying
/// the prior neither restores the old countdown nor cancels the new one.
#[tokio::test(start_paused = true)]
async fn reshape_rollback_keeps_a_newer_incidents_countdown() {
    let (mut mgr, _rib_rx) = countdown_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 96));
    let _ = latched_peer_with_countdown(&mut mgr, addr).await;

    let priors = mgr
        .apply_peer_reshape_snapshot(vec![reshaped(addr)])
        .await
        .unwrap_or_else(|error| panic!("{error:?}"));
    mgr.enable_peer(key(addr)).await.unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    mgr.peers.get_mut(&key(addr)).unwrap().enabled = false;
    assert!(mgr.install_max_prefix_latch(key(addr), 0, "newer".to_string(), Some(30)));
    let newer = &mgr.max_prefix_latches[&key(addr)];
    let (generation, deadline) = (newer.generation, newer.deadline.unwrap());
    mgr.apply_peer_reshape_snapshot(priors)
        .await
        .unwrap_or_else(|error| panic!("{error:?}"));

    let latch = &mgr.max_prefix_latches[&key(addr)];
    assert_eq!(latch.generation, generation);
    assert_eq!(latch.deadline, Some(deadline));
    assert_restart_fires_at(&mut mgr, addr, deadline).await;
}

/// A rollback reshape that restores the first target's countdown and then
/// fails on the second undoes its own restore: the first target is back on
/// its replacement config, and so is its countdown, canceled.
#[tokio::test(start_paused = true)]
async fn failed_rollback_reshape_cancels_the_countdown_it_restored() {
    use rustbgpd_api::peer_types::PeerReconfigureError;
    let (mut mgr, _rib_rx) = countdown_manager();
    let first = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 97));
    let second = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 98));
    let (_, deadline) = latched_peer_with_countdown(&mut mgr, first).await;
    mgr.add_peer(make_config(second, 65002)).await.unwrap();
    // The forward reshape passes the second target; its rollback fails there.
    mgr.inject_reconfigure_failures.insert(key(second), 1);

    let priors = mgr
        .apply_peer_reshape_snapshot(vec![reshaped(first), reshaped(second)])
        .await
        .unwrap_or_else(|error| panic!("{error:?}"));
    let canceled = mgr.max_prefix_latches[&key(first)].generation;
    let error = mgr
        .apply_peer_reshape_snapshot(priors)
        .await
        .err()
        .expect("the rollback fails on its second target");

    assert!(
        matches!(error, PeerReconfigureError::FullyCompensated(_)),
        "{error:?}"
    );
    assert_eq!(mgr.peers[&key(first)].hold_time, Some(45));
    let latch = &mgr.max_prefix_latches[&key(first)];
    assert_eq!(latch.generation, canceled);
    assert_eq!(latch.deadline, None);
    tokio::time::advance(deadline + Duration::from_secs(1) - tokio::time::Instant::now()).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(first)].enabled);
}

/// A reshape whose second target fails restores the first through its prior
/// in the same command; that restore puts the first target's countdown back.
#[tokio::test(start_paused = true)]
async fn failed_cohort_reshape_restores_an_earlier_targets_countdown() {
    use rustbgpd_api::peer_types::PeerReconfigureError;
    let (mut mgr, _rib_rx) = countdown_manager();
    let first = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 93));
    let second = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 94));
    let (generation, deadline) = latched_peer_with_countdown(&mut mgr, first).await;
    mgr.add_peer(make_config(second, 65002)).await.unwrap();
    mgr.inject_reconfigure_failures.insert(key(second), 0);

    let error = mgr
        .apply_peer_reshape_snapshot(vec![reshaped(first), reshaped(second)])
        .await
        .err()
        .expect("the second target's reconfigure fails");

    assert!(
        matches!(error, PeerReconfigureError::FullyCompensated(_)),
        "{error:?}"
    );
    let latch = &mgr.max_prefix_latches[&key(first)];
    assert_eq!(latch.generation, generation);
    assert_eq!(latch.deadline, Some(deadline));
    assert_restart_fires_at(&mut mgr, first, deadline).await;
}

/// Reload's changed-peer replacement follows the runtime reconfigure rule:
/// the replacement does not inherit the old incident's countdown.
#[tokio::test(start_paused = true)]
async fn reload_replacement_cancels_the_restart_countdown() {
    let (mut mgr, _rib_rx) = countdown_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 95));
    let (generation, deadline) = latched_peer_with_countdown(&mut mgr, addr).await;

    let outcome = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![reshaped(addr)])
        .await;

    assert_eq!(
        outcome.effects,
        vec![rustbgpd_api::peer_types::PeerReconcileEffect::Replaced(
            key(addr)
        )],
        "{:?}",
        outcome.failures
    );
    let latch = &mgr.max_prefix_latches[&key(addr)];
    assert_eq!(latch.deadline, None);
    assert_ne!(latch.generation, generation);
    tokio::time::advance(deadline + Duration::from_secs(1) - tokio::time::Instant::now()).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(addr)].enabled);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
}
