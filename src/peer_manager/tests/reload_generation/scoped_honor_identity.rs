use super::*;
use crate::reload::scoped_honor_rows_for_test;
use rustbgpd_api::peer_types::{HonorKnobPartial, HonorPolicyRows, SequentialHonor};

const PEER: &str = "10.9.0.4";

fn marker_fixture() -> Config {
    use std::fmt::Write as _;

    let mut text = String::from(
        "[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n[global.telemetry]\nlog_format='json'\n",
    );
    for (group, offset) in [("first", 10), ("second", 20)] {
        writeln!(text, "[peer_groups.{group}]\nimport_policy_chain=['{group}-in']\nexport_policy_chain=['{group}-out']").unwrap();
        for (direction, med) in [("in", offset + 1), ("out", offset + 2)] {
            writeln!(text, "[policy.definitions.{group}-{direction}]\ndefault_action='permit'\n[[policy.definitions.{group}-{direction}.statements]]\naction='permit'\nmatch_as_path_length_ge=0\nset_med={med}").unwrap();
        }
    }
    writeln!(
        text,
        "[[neighbors]]\naddress='{PEER}'\nremote_asn=65004\npeer_group='first'"
    )
    .unwrap();
    load_test_config(&text)
}

async fn honor_command(
    harness: &mut GenerationHarness,
    graceful: bool,
    rows: HonorPolicyRows,
) -> Result<(), HonorKnobPartial> {
    let (reply, received) = oneshot::channel();
    let setting = if graceful {
        SequentialHonor::GracefulShutdown(true)
    } else {
        SequentialHonor::Blackhole(true)
    };
    let command = PeerManagerCommand::SequentialHonor {
        setting,
        rows: Box::new(rows),
        reply,
    };
    let _ = Box::pin(harness.mgr.dispatch_command(command)).await;
    received.await.unwrap()
}

fn assert_permitted_med(chain: &PolicyChain, marker: u32) {
    let decision = chain.evaluate(&sample_route());
    assert_eq!(decision.action, PolicyAction::Permit);
    assert_eq!(decision.modifications.set_med, Some(marker));
}

#[tokio::test]
async fn scoped_honor_applies_acknowledged_policy_to_session_rib_and_receiver() {
    for graceful in [false, true] {
        Box::pin(apply_and_inspect(graceful)).await;
    }
}

fn assert_installed_policies(harness: &GenerationHarness, target: &PeerKey) {
    let managed = &harness.mgr.peers[target];
    assert_permitted_med(managed.import_policy.as_ref().unwrap(), 21);
    assert_permitted_med(managed.export_policy.as_ref().unwrap(), 22);
    let session = &harness.counters[&target.address];
    assert_permitted_med(
        session.installed_import.lock().unwrap().as_ref().unwrap(),
        21,
    );
    assert_permitted_med(
        session.installed_export.lock().unwrap().as_ref().unwrap(),
        22,
    );
}

async fn apply_and_inspect(graceful: bool) {
    let prior = marker_fixture();
    let mut current = prior.clone();
    current.neighbors[0].peer_group = Some("second".into());
    let mut harness = GenerationHarness::new(&prior);
    let target = key(PEER.parse().unwrap());
    let peer = harness.mgr.rib_peer_of(&target);
    let (rib_tx, rib_rx) = mpsc::channel(128);
    let (queries, queries_rx) = mpsc::channel(1);
    let real = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, queries_rx, None, None, harness.mgr.metrics.clone())
            .run(),
    );
    harness.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: harness.mgr.peers[&target].session_id(),
            encoder: Arc::new(crate::test_support::AnyExport),
        })
        .await
        .unwrap();
    let (registration, mut receiver) = generation_peer_up(
        peer,
        harness.mgr.peers[&target].session_id(),
        harness.mgr.peers[&target].export_policy.clone(),
    );
    rib_tx.send(registration).await.unwrap();
    let source = PeerId::from_addr("10.0.0.50".parse().unwrap());
    let (mut registration, source_outbound) = generation_peer_up(source, 0, None);
    if let RibUpdate::PeerUp {
        peer_asn,
        peer_router_id,
        ..
    } = &mut registration
    {
        *peer_asn = 65050;
        *peer_router_id = Ipv4Addr::new(10, 0, 0, 50);
    }
    rib_tx.send(registration).await.unwrap();
    assert_eq!(harness.export_med_of(&target), Some(12));
    honor_command(&mut harness, graceful, scoped_honor_rows_for_test(&current))
        .await
        .unwrap();
    assert_installed_policies(&harness, &target);
    let rib = rib_installed_export_chain(&rib_tx, peer).await.unwrap();
    assert_eq!(
        rib.evaluate(&sample_route()).modifications.set_med,
        Some(22)
    );
    rib_tx.send(condition_route_update()).await.unwrap();
    let (reply, best_rows) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryBestRoutes {
            deadline: tokio::time::Instant::now() + Duration::from_secs(3),
            reply,
        })
        .await
        .unwrap();
    let best = best_rows.await.unwrap();
    assert_eq!(
        best.len(),
        1,
        "test ingress must contribute the permitted route"
    );
    let delivered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let update = receiver
                .recv()
                .await
                .expect("registered receiver remains live");
            if let Some(route) = update.announce.first() {
                break (route.prefix, route.med());
            }
        }
    })
    .await
    .expect("one permitted sample route reaches its receiver");
    assert_eq!(
        delivered,
        (
            rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, 100, 0),
                24
            )),
            22
        )
    );
    assert_eq!(harness.mgr.current_config.neighbors, prior.neighbors);
    drop((queries, rib_tx, source_outbound, receiver));
    harness.shutdown().await;
    real.await.unwrap();
}

#[tokio::test]
async fn scoped_honor_dynamic_component_uses_the_current_owner_in_both_directions() {
    for graceful in [true, false] {
        let config = marker_fixture();
        // Establish a dynamic component first; then supply a same-key catalog
        // entry with different permitted markers. Ownership reachability is
        // established separately from this component identity control.
        let mut only_groups = config.clone();
        only_groups.neighbors.clear();
        let mut harness = GenerationHarness::new(&only_groups);
        let target = harness.add_dynamic(PEER, "second", true);
        let running_asn = harness.mgr.peers[&target].remote_asn;
        assert!(harness.mgr.peers[&target].rfc8212_external);
        harness.mgr.replace_current_config(config.clone());
        honor_command(&mut harness, graceful, scoped_honor_rows_for_test(&config))
            .await
            .unwrap();
        assert_eq!(
            harness.counters[&target.address]
                .import_installs
                .load(Ordering::SeqCst),
            1,
            "the active dynamic session acknowledged this honor change"
        );
        let owner = &harness.mgr.peers[&target];
        let expected_knob = if graceful {
            rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN
        } else {
            rustbgpd_wire::COMMUNITY_BLACKHOLE
        };
        let mut route = sample_route();
        let values = [expected_knob];
        route.communities = &values;
        let applied = owner.import_policy.as_ref().unwrap().evaluate(&route);
        assert_eq!(applied.action, PolicyAction::Permit);
        if graceful {
            assert_eq!(applied.modifications.set_local_pref, Some(0));
        } else {
            assert!(
                applied
                    .modifications
                    .communities_add
                    .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
            );
        }
        assert_eq!(owner.peer_group.as_deref(), Some("second"));
        assert_eq!(owner.remote_asn, running_asn);
        assert!(owner.rfc8212_external);
        assert_permitted_med(owner.import_policy.as_ref().unwrap(), 21);
        assert_permitted_med(owner.export_policy.as_ref().unwrap(), 22);
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn scoped_honor_missing_static_record_is_named_and_a_supplied_row_settles_it() {
    let config = marker_fixture();
    let mut harness = GenerationHarness::new(&config);
    let mut incomplete = config.clone();
    incomplete.neighbors.clear();
    let target = key(PEER.parse().unwrap());
    for graceful in [false, true] {
        let partial = honor_command(
            &mut harness,
            graceful,
            scoped_honor_rows_for_test(&incomplete),
        )
        .await
        .unwrap_err();
        assert_eq!(partial.targeted, 1);
        assert_eq!(
            partial.failed,
            vec![(
                target.clone(),
                "no applied policy record for static peer".into()
            )]
        );
        honor_command(&mut harness, graceful, scoped_honor_rows_for_test(&config))
            .await
            .unwrap();
        assert_permitted_med(
            harness.mgr.peers[&target].export_policy.as_ref().unwrap(),
            12,
        );
    }
    harness.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn scoped_honor_reports_an_eligible_peer_with_an_unsettled_export() {
    let config = marker_fixture();
    let mut harness = GenerationHarness::new(&config);
    // No outbound object exists. A real NotFound cannot consume the retry
    // this peer carried into the re-drive, even though its install is known.
    harness.rib.abort();
    let (tx, rx) = mpsc::channel(32);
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
    let target = key(PEER.parse().unwrap());
    harness
        .mgr
        .peers
        .get_mut(&target)
        .unwrap()
        .pending_export_apply = true;
    harness.counters[&target.address]
        .drop_state_after
        .store(1, Ordering::SeqCst);
    let partial = honor_command(&mut harness, false, scoped_honor_rows_for_test(&config))
        .await
        .expect_err("the peer still owes export application");
    assert_eq!(partial.failed.len(), 1);
    assert_eq!(partial.failed[0].0, target);
    assert!(harness.mgr.peers[&target].pending_export_apply);
    harness.shutdown().await;
}

#[tokio::test]
async fn scoped_honor_selects_fresh_and_rebuilt_static_rows_and_preserves_asn_modes() {
    let prior = marker_fixture();
    let mut applied = prior.clone();
    let target = key(PEER.parse().unwrap());
    let mut harness = GenerationHarness::new(&prior);
    let old_id = harness.mgr.peers[&target].session_id();
    let old = harness.mgr.peers.remove(&target).unwrap();
    old.into_parts().0.shutdown().await.unwrap().unwrap();
    let mut new_row = applied.neighbors[0].clone();
    new_row.address = "10.9.0.5".into();
    applied.neighbors.push(new_row);
    for row in &mut applied.neighbors {
        row.peer_group = Some("second".into());
    }
    for peer in applied.resolved_neighbors().unwrap() {
        harness.install(&key(peer.transport_config.remote_addr.ip()), peer);
    }
    assert_ne!(old_id, harness.mgr.peers[&target].session_id());
    assert_eq!(harness.mgr.current_config.neighbors.len(), 1);
    for graceful in [true, false] {
        honor_command(&mut harness, graceful, scoped_honor_rows_for_test(&applied))
            .await
            .unwrap();
        for managed in harness.mgr.peers.values() {
            assert_permitted_med(managed.import_policy.as_ref().unwrap(), 21);
            assert_permitted_med(managed.export_policy.as_ref().unwrap(), 22);
        }
    }
    for mode in [
        crate::config::RemoteAsn::Internal,
        crate::config::RemoteAsn::External,
        crate::config::RemoteAsn::Asn(65004),
    ] {
        applied.neighbors[0].remote_asn = mode;
        let mut rows = scoped_honor_rows_for_test(&applied);
        let snapshot = harness.mgr.current_config.clone();
        let neighbor = harness
            .mgr
            .honor_neighbor(
                &snapshot,
                &target,
                &harness.mgr.peers[&target],
                Some(&mut rows),
            )
            .unwrap();
        assert_eq!(neighbor.remote_asn, mode);
        assert_eq!(snapshot, harness.mgr.current_config);
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn scoped_honor_resolves_dataset_names_from_the_installed_catalog() {
    let fixture = dataset_generation_fixture();
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        "dataset asn-set members\npolicy members-out { term member { if route.origin-as in members { set med 41; accept } } term other { set med 42; accept } }",
    ).unwrap();
    let installed = fixture.load();
    std::fs::write(fixture.dir.path().join("members.list"), "64496\n").unwrap();
    let requested = fixture.load();
    let mut harness = GenerationHarness::new(&installed);
    let target = key("10.0.0.2".parse().unwrap());
    let mut route = sample_route();
    route.origin_asn = Some(64500);
    let requested_policy = requested
        .effective_policy_for_neighbor(&requested.neighbors[0], true)
        .unwrap();
    assert_eq!(
        requested_policy
            .export
            .as_ref()
            .unwrap()
            .evaluate(&route)
            .modifications
            .set_med,
        Some(42)
    );
    for graceful in [false, true] {
        honor_command(
            &mut harness,
            graceful,
            scoped_honor_rows_for_test(&requested),
        )
        .await
        .unwrap();
        let owner = &harness.mgr.peers[&target];
        for chain in [&owner.import_policy, &owner.export_policy] {
            let selected = chain.as_ref().unwrap().evaluate(&route);
            assert_eq!(selected.action, PolicyAction::Permit);
            assert_eq!(selected.modifications.set_med, Some(41));
        }
    }
    harness.shutdown().await;
}

/// The honor loop resolves a client of an accept-any range by its learned AS
/// and the external class it was accepted with. It does not install the
/// reserved deny that the client already runs again.
#[tokio::test]
async fn scoped_honor_resolves_a_same_as_client_by_its_accepted_class() {
    let mut config = marker_fixture();
    config.neighbors.clear();
    config.global.ebgp_requires_policy = Some(true);
    config
        .peer_groups
        .get_mut("second")
        .unwrap()
        .import_policy_chain
        .clear();
    let mut harness = GenerationHarness::new(&config);
    let target = harness.add_dynamic(PEER, "second", true);
    let managed = harness.mgr.peers.get_mut(&target).unwrap();
    managed.remote_asn = config.global.asn;
    managed.transport_config.peer.remote_asn_external = false;
    assert!(managed.rfc8212_external);
    let neighbor = harness
        .mgr
        .honor_neighbor(
            &config,
            &target,
            &harness.mgr.peers[&target],
            Some(&mut scoped_honor_rows_for_test(&harness.mgr.current_config)),
        )
        .unwrap();
    assert_eq!(
        neighbor.remote_asn.resolve(config.global.asn),
        config.global.asn
    );
    assert_eq!(neighbor.peer_group.as_deref(), Some("second"));
    let resolved = config
        .effective_policy_for_neighbor(&neighbor, harness.mgr.peers[&target].rfc8212_external)
        .unwrap();
    let import = resolved.import.unwrap();
    assert_eq!(
        import.policies[0].name.as_deref(),
        Some(rustbgpd_policy::RFC8212_MISSING_IMPORT_POLICY)
    );
    assert_permitted_med(resolved.export.as_ref().unwrap(), 22);
    for graceful in [false, true] {
        honor_command(&mut harness, graceful, scoped_honor_rows_for_test(&config))
            .await
            .unwrap();
        assert_eq!(
            harness.counters[&target.address]
                .import_installs
                .load(Ordering::SeqCst),
            0
        );
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn scoped_honor_follow_up_distinguishes_a_down_owner_from_a_missing_owner() {
    let config = marker_fixture();
    let mut harness = GenerationHarness::new(&config);
    let target = key(PEER.parse().unwrap());
    let managed = harness.mgr.peers.get_mut(&target).unwrap();
    managed.policy_known_down = true;
    managed.pending_export_apply = true;
    assert_eq!(harness.mgr.honor_follow_up_owed(&target, true), None);
    let old = harness.mgr.peers.remove(&target).unwrap();
    old.into_parts().0.shutdown().await.unwrap().unwrap();
    assert_eq!(
        harness.mgr.honor_follow_up_owed(&target, true),
        Some("peer disappeared before policy settlement")
    );
    assert_eq!(harness.mgr.honor_follow_up_owed(&target, false), None);
    harness.shutdown().await;
}
