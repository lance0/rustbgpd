use super::*;
use rustbgpd_rib::PeerId;

use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

fn assert_catalog_success(outcome: &OwnedCatalogMutationOutcome) {
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
}

fn prepend_definition(count: u8) -> rustbgpd_api::peer_types::NamedPolicyDefinition {
    use rustbgpd_api::peer_types::{
        NamedPolicyDefinition, PolicyAsPathPrependConfig, PolicyStatementDefinition,
    };
    NamedPolicyDefinition {
        default_action: "permit".to_string(),
        statements: vec![PolicyStatementDefinition {
            action: "permit".to_string(),
            prefix: Some("0.0.0.0/0".to_string()),
            ge: None,
            le: None,
            match_community: Vec::new(),
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            set_local_pref: None,
            set_med: None,
            set_next_hop: None,
            set_community_add: Vec::new(),
            set_community_remove: Vec::new(),
            set_as_path_prepend: Some(PolicyAsPathPrependConfig { asn: 65001, count }),
        }],
    }
}

fn policy_batch_manager(config: Config) -> (PeerManager, tokio::task::JoinHandle<()>) {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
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
    mgr.replace_current_config(config);
    (mgr, drainer)
}

#[tokio::test]
async fn set_neighbor_set_refuses_link_local_before_catalog_publication() {
    use rustbgpd_api::peer_types::NeighborSetDefinition;
    let mut mgr = test_peer_manager();
    let mut neighbor = config_neighbor("fe80::1".parse().unwrap(), 65002);
    neighbor.interface = Some("eth0".to_string());
    *mgr.current_config.neighbors = vec![neighbor];
    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetNeighborSet {
                name: "uplink".to_string(),
                definition: NeighborSetDefinition {
                    addresses: vec!["192.0.2.1".to_string(), "fe80::1".to_string()],
                    remote_asns: vec![],
                    peer_groups: vec![],
                },
                ack: None,
            },
            None,
        )
        .await;
    assert!(
        matches!(
            &outcome,
            OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::Invalid(message))
                if ["uplink", "fe80::1", "peer_groups", "remote_asns"].iter().all(|s| message.contains(s))
        ),
        "{outcome:?}"
    );
    assert!(
        !mgr.current_config
            .policy
            .neighbor_sets
            .contains_key("uplink")
    );
}

#[tokio::test]
async fn dataset_refresh_distinguishes_partial_delivery_from_lost_acknowledgement() {
    use crate::peer_manager::lifecycle::Unanswered;
    for (accepted_first, drop_reply, report_timeout) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let mut manager = test_peer_manager();
        let peer: IpAddr = "10.0.0.9".parse().unwrap();
        let (commands, mut receiver) = mpsc::channel(8);
        let session = tokio::spawn(async move {
            let mut calls = 0;
            while let Some(command) = receiver.recv().await {
                if let PeerCommand::SendRouteRefresh { reply, .. } = command {
                    calls += 1;
                    if accepted_first && calls == 1 {
                        let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                    } else if !drop_reply {
                        let error = if report_timeout {
                            rustbgpd_transport::PeerCommandError::TimedOut {
                                operation: "route refresh",
                                deadline: Duration::from_millis(1),
                            }
                        } else {
                            rustbgpd_transport::PeerCommandError::RouteRefreshUnsupported
                        };
                        let _ = reply.send(Err(error));
                    }
                }
            }
            Ok(())
        });
        insert_test_managed_peer(
            &mut manager,
            peer,
            PeerHandle::from_parts(commands, session),
            false,
        );
        let failure = manager
            .soft_reset_in_reporting_delivery(
                key(peer),
                vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
                true,
            )
            .await
            .expect_err("scripted refresh failure");
        assert_eq!(
            failure.unanswered,
            if report_timeout {
                Some(Unanswered::Withdrawn)
            } else {
                drop_reply.then_some(Unanswered::ReplyLost)
            }
        );
        assert_eq!(
            failure.delivery_began,
            accepted_first || drop_reply || report_timeout
        );
    }
}

/// A peer without Route Refresh whose session kept all of IPv6 but not all of
/// IPv4: the family that cannot be re-evaluated does not cost the other one its
/// re-evaluation, and the failure still names what was left out.
#[tokio::test]
async fn a_refused_family_does_not_stop_the_refresh_of_the_next() {
    use rustbgpd_transport::PeerCommandError;
    let ipv4 = (Afi::Ipv4, Safi::Unicast);
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    for (refused, ends, keeps_input) in [
        (vec![ipv4], false, true),
        (vec![ipv4, ipv6], false, true),
        (vec![ipv4], true, true),
        (vec![ipv4, ipv6], false, false),
    ] {
        let mut manager = test_peer_manager();
        let peer: IpAddr = "10.0.0.9".parse().unwrap();
        let (commands, mut receiver) = mpsc::channel(8);
        let (asked, mut requests) = mpsc::unbounded_channel();
        let scripted = refused.clone();
        let session = tokio::spawn(async move {
            while let Some(command) = receiver.recv().await {
                if let PeerCommand::SendRouteRefresh {
                    afi, safi, reply, ..
                } = command
                {
                    asked.send((afi, safi)).unwrap();
                    let _ = reply.send(if ends {
                        Err(PeerCommandError::NotEstablished)
                    } else if scripted.contains(&(afi, safi)) {
                        Err(PeerCommandError::RouteRefreshUnsupported)
                    } else {
                        Ok(rustbgpd_transport::RefreshAnswer::Requested)
                    });
                }
            }
            Ok(())
        });
        insert_test_managed_peer(
            &mut manager,
            peer,
            PeerHandle::from_parts(commands, session),
            false,
        );
        let configured = &mut manager.peers.get_mut(&key(peer)).unwrap().transport_config;
        configured.retain_pre_policy = keeps_input;
        let failure = manager
            .soft_reset_in_reporting_delivery(key(peer), vec![ipv4, ipv6], true)
            .await
            .expect_err("one family was refused");
        let mut requested = Vec::new();
        while let Ok(family) = requests.try_recv() {
            requested.push(family);
        }
        if ends || !keeps_input {
            assert_eq!(requested, vec![ipv4], "one answer stands for both");
            continue;
        }
        assert_eq!(requested, vec![ipv4, ipv6]);
        assert!(failure.refused && failure.unanswered.is_none());
        assert_eq!(failure.delivery_began, refused.len() == 1);
        let error = failure.error.to_string();
        for (family, name) in [(ipv4, "Ipv4"), (ipv6, "Ipv6")] {
            assert_eq!(error.contains(name), refused.contains(&family), "{error}");
        }
    }
}

async fn subscribe_policy_events(
    tx: &mpsc::Sender<PeerManagerCommand>,
) -> broadcast::Receiver<Arc<PolicyEvent>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::SubscribePolicyEvents { reply: reply_tx })
        .await
        .unwrap();
    reply_rx.await.unwrap()
}

fn validation_import_refresh_metric(mgr: &PeerManager, dependency: &str, outcome: &str) -> f64 {
    mgr.metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_validation_import_refreshes_total")
        .and_then(|family| {
            family.get_metric().iter().find(|metric| {
                let label_value = |name| {
                    metric
                        .get_label()
                        .iter()
                        .find(|label| label.name() == name)
                        .map(prometheus::proto::LabelPair::value)
                };
                label_value("dependency") == Some(dependency)
                    && label_value("outcome") == Some(outcome)
            })
        })
        .map_or(0.0, |metric| metric.get_counter().get_value())
}

fn assert_validation_import_refresh_metric(
    mgr: &PeerManager,
    dependency: &str,
    outcome: &str,
    expected: f64,
) {
    let actual = validation_import_refresh_metric(mgr, dependency, outcome);
    assert!(
        (actual - expected).abs() < f64::EPSILON,
        "metric dependency={dependency} outcome={outcome}: got {actual}, expected {expected}"
    );
}

#[tokio::test]
async fn policy_history_and_live_broadcast_share_arc_but_queries_are_owned() {
    let mut manager = test_peer_manager();
    let mut live = manager.policy_events_tx.subscribe();
    manager.publish_policy_event(PolicyEvent {
        operation: "set",
        target_type: "policy",
        target: "shared".to_string(),
        peer: None,
        peer_label: None,
        affected_peer_count: 0,
        timestamp_unix_ms: 1_000,
        reason: "original".to_string(),
    });

    let broadcast = live.try_recv().unwrap();
    assert!(Arc::ptr_eq(
        manager.policy_event_history.back().unwrap(),
        &broadcast
    ));

    let (reply, result) = oneshot::channel();
    manager.handle_query_policy_event_history(None, 0, reply);
    let mut owned = result.await.unwrap();
    owned[0].reason = "caller mutation".to_string();
    assert_eq!(
        manager.policy_event_history.back().unwrap().reason,
        "original"
    );
}

#[tokio::test]
async fn policy_events_publish_successful_policy_mutations() {
    use rustbgpd_api::peer_types::{NamedPolicyDefinition, PolicyStatementDefinition};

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
    let mut events = subscribe_policy_events(&tx).await;

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedCatalogMutation {
        mutation: OwnedCatalogMutation::SetPolicy {
            name: "audit-policy".to_string(),
            definition: Box::new(NamedPolicyDefinition {
                default_action: "permit".to_string(),
                statements: Vec::<PolicyStatementDefinition>::new(),
            }),
        },
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(matches!(
        reply_rx.await.unwrap(),
        OwnedCatalogMutationOutcome::Success
    ));

    let event = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("policy event timeout")
        .expect("policy event channel closed");
    assert_eq!(event.operation, "set");
    assert_eq!(event.target_type, "policy");
    assert_eq!(event.target, "audit-policy");
    assert_eq!(event.peer, None);
    assert_eq!(event.affected_peer_count, 0);
    assert_eq!(event.reason, "policy set policy audit-policy");

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn apply_policy_change_fans_out_to_scoped_peers() {
    use rustbgpd_api::peer_types::NeighborSetDefinition;

    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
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
    // Distinct link-local addresses per interface: v1 config requires link-local
    // addresses to be unique across neighbors (ADR-0069), but the scoped PeerKey
    // still keys each peer by (address, interface), so this exercises policy
    // fan-out across two separately-keyed scoped peers.
    let peer0 = IpAddr::V6("fe80::2".parse().unwrap());
    let peer1 = IpAddr::V6("fe80::3".parse().unwrap());
    let eth0 = Arc::new(FakePeerCounters::default());
    let eth1 = Arc::new(FakePeerCounters::default());

    insert_test_scoped_managed_peer(
        &mut mgr,
        peer0,
        "eth0",
        10,
        1,
        fake_peer_handle(peer0, SessionState::Established, None, eth0.clone()),
    );
    insert_test_scoped_managed_peer(
        &mut mgr,
        peer1,
        "eth1",
        11,
        2,
        fake_peer_handle(peer1, SessionState::Established, None, eth1.clone()),
    );

    let mut n0 = config_neighbor(peer0, 65002);
    n0.interface = Some("eth0".to_string());
    let mut n1 = config_neighbor(peer1, 65002);
    n1.interface = Some("eth1".to_string());
    *mgr.current_config.neighbors = vec![n0, n1];

    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetNeighborSet {
                name: "unused".to_string(),
                definition: NeighborSetDefinition {
                    addresses: vec!["192.0.2.1".to_string()],
                    remote_asns: vec![],
                    peer_groups: vec![],
                },
                ack: None,
            },
            None,
        )
        .await;
    assert_catalog_success(&outcome);

    assert_eq!(eth0.query_state.load(Ordering::SeqCst), 1);
    assert_eq!(eth1.query_state.load(Ordering::SeqCst), 1);
    drop(mgr);
    rib_drainer.await.unwrap();
}

/// ADR-0096: `sync_rpol_policies_owned` adopts the new compiled registry,
/// re-resolves live chains through it (Route Refresh for the material
/// import change), and `SetPolicy` cannot shadow an rpol-defined name.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one registry adoption drives live-chain replay and the shadowing refusal"
)]
async fn sync_rpol_policies_reresolves_chains_and_rejects_shadowing() {
    use rustbgpd_api::peer_types::NamedPolicyDefinition;
    use rustbgpd_policy::rpol::{RpolFile, RpolPolicyEntry, RpolPolicySet};

    fn registry(source: &str) -> RpolPolicySet {
        let file = std::sync::Arc::new(RpolFile::parse(source).expect("clean rpol"));
        let mut set = RpolPolicySet::default();
        set.policies.insert(
            "edge-in".to_string(),
            RpolPolicyEntry {
                file,
                params: 0,
                path: "policies/core.rpol".to_string(),
            },
        );
        set
    }

    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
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
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer,
        acking_counted_policy_handle(peer, counters.clone()),
        false,
    );
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.import_policy_chain = vec!["edge-in".to_string()];
    *mgr.current_config.neighbors = vec![neighbor];
    mgr.current_config.policy.rpol =
        registry("policy edge-in { term all { set local-pref 150; accept } }");

    // New registry content: chains re-resolve and the peer's import
    // policy now carries the edited compiled body.
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["policies/core.rpol".to_string()],
            registry("policy edge-in { term all { set local-pref 250; accept } }"),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
        .await;
    assert_catalog_success(&outcome);
    let managed = mgr.peers.values().next().expect("peer present");
    let chain = managed.import_policy.as_ref().expect("import chain set");
    assert!(chain.policies[0].rpol.is_some());
    let ctx = rustbgpd_policy::RouteContext {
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
    };
    assert_eq!(chain.evaluate(&ctx).modifications.set_local_pref, Some(250));

    // The rpol name cannot be shadowed by a TOML SetPolicy.
    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-in".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "permit".to_string(),
                    statements: vec![],
                },
                ack: None,
            },
            None,
        )
        .await;
    assert!(
        matches!(
            &outcome,
            OwnedCatalogMutationOutcome::RejectedNoEffect(
                CatalogMutationError::FailedPrecondition(message)
            ) if message.contains("rpol")
        ),
        "{outcome:?}"
    );

    drop(mgr);
    rib_drainer.await.unwrap();
}

/// LAN-284: a rejected `sync_rpol_policies_owned` (mid-apply chain resolution
/// failure) must leave BOTH policy surfaces on the old registry — the
/// live peer's chain (existing sessions) and `current_config` (what a
/// session created afterwards resolves against). Asserted at decision
/// level: the live chain still evaluates the OLD local-pref.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the extra dataset-bindings argument pushed this linear scenario over the line cap"
)]
async fn sync_rpol_policies_rejection_keeps_old_registry_for_live_and_new_sessions() {
    use rustbgpd_policy::rpol::{RpolFile, RpolPolicyEntry, RpolPolicySet};

    fn registry(name: &str, source: &str) -> RpolPolicySet {
        let file = std::sync::Arc::new(RpolFile::parse(source).expect("clean rpol"));
        let mut set = RpolPolicySet::default();
        set.policies.insert(
            name.to_string(),
            RpolPolicyEntry {
                file,
                params: 0,
                path: "policies/core.rpol".to_string(),
            },
        );
        set
    }

    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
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
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer,
        acking_counted_policy_handle(peer, counters.clone()),
        false,
    );
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.import_policy_chain = vec!["edge-in".to_string()];
    *mgr.current_config.neighbors = vec![neighbor];
    mgr.current_config.policy.rpol = registry(
        "edge-in",
        "policy edge-in { term all { set local-pref 150; accept } }",
    );
    // Materialize the live chain from the OLD registry.
    let mut accepted = rpol_snapshot(
        vec!["policies/core.rpol".to_string()],
        registry(
            "edge-in",
            "policy edge-in { term all { set local-pref 150; accept } }",
        ),
        rustbgpd_policy::datasets::DatasetBindings::default(),
    );
    accepted.rpol_roots = vec!["policies/lib".into()];
    accepted.rpol_max_graph_bytes = 2 << 20;
    accepted.require_passing_tests = true;
    let outcome = mgr.sync_rpol_policies_owned(accepted).await;
    assert_catalog_success(&outcome);
    let prior = mgr.current_config.policy.clone();
    assert_eq!(prior.rpol_roots, ["policies/lib"]);
    assert_eq!(prior.rpol_max_graph_bytes, 2 << 20);
    assert!(prior.require_passing_tests);

    // Candidate registry renames the policy, so the static peer's
    // `import_policy_chain = ["edge-in"]` no longer resolves: the sync
    // is rejected mid-apply with zero peers touched.
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["policies/core.rpol".to_string()],
            registry(
                "edge-in-renamed",
                "policy edge-in-renamed { term all { set local-pref 250; accept } }",
            ),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
        .await;
    assert_eq!(mgr.current_config.policy, prior);
    let rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::RejectedNoEffect(error) = outcome
    else {
        panic!("unresolvable static rpol chain must be rejected before mutation")
    };
    assert!(matches!(
        error,
        CatalogMutationError::NotFound(ref message)
            if message == RuntimeConfigPolicyFailureCode::PreflightRejected.as_str()
                && !message.contains("edge-in")
    ));

    // Existing session: the live chain still evaluates the OLD decision.
    let managed = mgr.peers.values().next().expect("peer present");
    let chain = managed.import_policy.as_ref().expect("import chain set");
    let ctx = rustbgpd_policy::RouteContext {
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
    };
    assert_eq!(chain.evaluate(&ctx).modifications.set_local_pref, Some(150));

    // New session source: chains for a session created AFTER the
    // rejection resolve from `current_config`, which must still carry
    // the old registry — and evaluate the OLD decision.
    let neighbor = mgr.current_config.neighbors[0].clone();
    let (import, _export) = mgr
        .current_config
        .effective_policy_chains_for_neighbor(&neighbor)
        .expect("new-session chains resolve against the old registry");
    let chain = import.expect("import chain configured");
    assert_eq!(chain.evaluate(&ctx).modifications.set_local_pref, Some(150));

    drop(mgr);
    rib_drainer.await.unwrap();
}

/// Read one policy-freshness metric from the gathered exposition:
/// the unlabeled family value, or the child whose `dataset` label
/// matches. `None` when the family/series is absent.
#[expect(
    clippy::cast_possible_truncation,
    reason = "unix-seconds gauges and small test counters fit i64"
)]
pub(super) fn policy_metric_value(
    metrics: &BgpMetrics,
    family: &str,
    dataset: Option<&str>,
) -> Option<i64> {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|f| f.name() == family)?
        .get_metric()
        .iter()
        .find(|m| match dataset {
            Some(dataset) => m
                .get_label()
                .iter()
                .any(|l| l.name() == "dataset" && l.value() == dataset),
            None => true,
        })
        .map(|m| {
            // Counter families follow the `_total` naming convention;
            // everything read here otherwise is a gauge.
            if family.ends_with("_total") {
                m.get_counter().get_value() as i64
            } else {
                m.get_gauge().get_value() as i64
            }
        })
}

/// Block until the wall clock has advanced past `after` (unix
/// seconds), so a subsequent timestamp stamp is distinguishable
/// from one taken at `after`.
async fn wait_for_unix_second_after(after: i64) {
    loop {
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_secs(),
        )
        .expect("unix seconds fit i64");
        if now > after {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// ADR-0110 load-bearing staleness assertion: a rejected rpol sync
/// keeps the old generation live AND freezes
/// `bgp_policy_generation_loaded_timestamp_seconds` — the timestamp
/// must NOT advance on a failed swap, otherwise `time() - <gauge>`
/// alerting can never see a stuck pipeline. A subsequent successful
/// sync advances it.
#[tokio::test]
async fn rejected_rpol_sync_freezes_policy_generation_timestamp() {
    use rustbgpd_policy::rpol::{RpolFile, RpolPolicyEntry, RpolPolicySet};

    fn registry(name: &str, source: &str) -> RpolPolicySet {
        let file = std::sync::Arc::new(RpolFile::parse(source).expect("clean rpol"));
        let mut set = RpolPolicySet::default();
        set.policies.insert(
            name.to_string(),
            RpolPolicyEntry {
                file,
                params: 0,
                path: "policies/core.rpol".to_string(),
            },
        );
        set
    }

    const FAMILY: &str = "bgp_policy_generation_loaded_timestamp_seconds";
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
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
    // Initial load: constructing the manager stamped the generation.
    let initial = policy_metric_value(&mgr.metrics, FAMILY, None).expect("stamped at construction");
    assert!(initial > 0);

    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer,
        acking_counted_policy_handle(peer, counters.clone()),
        false,
    );
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.import_policy_chain = vec!["edge-in".to_string()];
    *mgr.current_config.neighbors = vec![neighbor];
    mgr.current_config.policy.rpol = registry(
        "edge-in",
        "policy edge-in { term all { set local-pref 150; accept } }",
    );

    // Let the wall clock tick so a (buggy) stamp on the failed swap
    // below would be distinguishable from the construction stamp.
    wait_for_unix_second_after(initial).await;

    // Candidate registry renames the policy, so the static peer's
    // chain no longer resolves: the sync is rejected — and the
    // timestamp must stay frozen at the last ACCEPTED apply.
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["policies/core.rpol".to_string()],
            registry(
                "edge-in-renamed",
                "policy edge-in-renamed { term all { set local-pref 250; accept } }",
            ),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
        .await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert_eq!(
        policy_metric_value(&mgr.metrics, FAMILY, None),
        Some(initial),
        "a rejected swap must not advance the loaded timestamp"
    );

    // A successful sync IS an accept: the timestamp advances.
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["policies/core.rpol".to_string()],
            registry(
                "edge-in",
                "policy edge-in { term all { set local-pref 250; accept } }",
            ),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
        .await;
    assert_catalog_success(&outcome);
    let advanced = policy_metric_value(&mgr.metrics, FAMILY, None).expect("still present");
    assert!(
        advanced > initial,
        "successful swap must stamp a newer time"
    );

    drop(mgr);
    rib_drainer.await.unwrap();
}

/// ADR-0137: an attached `advertise_policy` that reads a changed dataset puts
/// its peer in the export re-evaluation batch.
#[tokio::test]
async fn dataset_change_reevaluates_peers_with_an_attached_advertise_policy() {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::{AsnSet, SetStore};

    let dataset_chain = |name: &str| {
        let mut bindings = DatasetBindings::new();
        bindings.insert(Arc::new(DatasetHandle::new(
            name,
            DatasetKind::Asn,
            DatasetData::Asn(AsnSet::new([64500])),
        )));
        let compiled = RpolFile::parse(&format!(
            "dataset asn-set {name}\npolicy p {{ term t {{ if route.origin-as in {name} {{ accept }} reject }} }}"
        ))
        .unwrap()
        .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
        .unwrap()
        .unwrap();
        PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
            "p".to_string(),
            Arc::new(compiled),
        )])
    };
    let mut mgr = test_peer_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    mgr.rib_tx = rib_tx;
    let rib = tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(command) = rib_rx.recv().await {
            let RibUpdate::ReevaluatePeerExportPolicies { peers, reply, .. } = command else {
                panic!("unexpected RIB command");
            };
            seen.push(peers.iter().map(|peer| peer.addr()).collect::<Vec<_>>());
            reply.send(Ok(())).unwrap();
        }
        seen
    });
    let attached: IpAddr = Ipv4Addr::new(10, 0, 0, 1).into();
    let unattached: IpAddr = Ipv4Addr::new(10, 0, 0, 2).into();
    for peer in [attached, unattached] {
        insert_test_managed_peer(
            &mut mgr,
            peer,
            acking_policy_handle(peer, SessionState::Established),
            false,
        );
    }
    mgr.conditional_advertisements = rustbgpd_rib::ConditionalAdvertisementSet {
        definitions: vec![rustbgpd_rib::ConditionalAdvertisement {
            name: Arc::from("backup"),
            advertise_policy: dataset_chain("controlled"),
            advertise_if: rustbgpd_rib::ConditionalAdvertiseIf::Absent,
            condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(
                rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
            )],
            condition_policy: Some(dataset_chain("primary")),
            settle_time: Duration::from_secs(5),
            retiring: false,
        }],
        attachments: [(attached.into(), vec![Arc::from("backup")])]
            .into_iter()
            .collect(),
    };
    // The candidate keeps the neighbor and drops the attachment, so only the
    // installed one names the dataset.
    *mgr.current_config.neighbors = vec![config_neighbor(attached, 65002)];
    for dataset in ["controlled", "primary", "unrelated"] {
        let changed = [dataset.to_string()];
        let candidate = mgr.current_config.clone();
        let dependents = mgr
            .prepare_dataset_dependents(&candidate, &changed, &mut Vec::new())
            .await
            .unwrap();
        mgr.refresh_dataset_generation_dependents(&dependents, None, OperatorReadAdmission::Served)
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    drop(mgr);
    // The condition-only and unrelated swaps invalidate memberless tables
    // without re-evaluating any registered peer.
    assert_eq!(rib.await.unwrap(), [vec![attached], vec![], vec![]]);
}

/// ADR-0110 reap discipline: a dataset removed from config on a
/// successful rpol sync drops BOTH its per-dataset series (loaded
/// timestamp and failure counter); a dataset introduced by the sync
/// gets its initial stamp.
#[tokio::test]
async fn rpol_sync_reaps_removed_dataset_series() {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use rustbgpd_policy::rpol::RpolPolicySet;
    use rustbgpd_policy::sets::AsnSet;

    const LOADED: &str = "bgp_policy_dataset_loaded_timestamp_seconds";
    const FAILURES: &str = "bgp_policy_dataset_refresh_errors_total";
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

    // Sync #1 introduces the dataset: its series appears.
    let mut bindings = DatasetBindings::default();
    bindings.insert(std::sync::Arc::new(DatasetHandle::new(
        "customers",
        DatasetKind::Asn,
        DatasetData::Asn(AsnSet::new(std::iter::once(64500))),
    )));
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            Vec::new(),
            RpolPolicySet::default(),
            bindings,
        ))
        .await;
    assert_catalog_success(&outcome);
    assert!(policy_metric_value(&mgr.metrics, LOADED, Some("customers")).is_some());
    mgr.metrics.record_policy_dataset_refresh_error("customers");
    assert_eq!(
        policy_metric_value(&mgr.metrics, FAILURES, Some("customers")),
        Some(1)
    );

    // Sync #2 removes it from config: both series are reaped.
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            Vec::new(),
            RpolPolicySet::default(),
            DatasetBindings::default(),
        ))
        .await;
    assert_catalog_success(&outcome);
    assert_eq!(
        policy_metric_value(&mgr.metrics, LOADED, Some("customers")),
        None,
        "removed dataset must not keep advertising freshness"
    );
    assert_eq!(
        policy_metric_value(&mgr.metrics, FAILURES, Some("customers")),
        None
    );
}

/// Regression: catalog policy mutations (`SetPolicy` / neighbor sets / global
/// chains, gRPC and SIGHUP alike) must hot-apply resolved chains to live
/// DYNAMIC peers. Dynamic peers have no `[[neighbors]]` record, and the
/// per-peer loop previously skipped them entirely — a policy edit on a route
/// server never reached established dynamic sessions until they flapped,
/// running split-brain policy between sessions accepted before and after
/// the edit.
#[tokio::test]
async fn apply_policy_change_reaches_live_dynamic_peers() {
    use rustbgpd_api::peer_types::{NamedPolicyDefinition, PolicyStatementDefinition};

    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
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

    // Config: the dynamic peers' group resolves an import chain that
    // references the named policy being edited.
    let mut config = make_dynamic_manager_config();
    if let Some(group) = config.peer_groups.get_mut("ix-members") {
        group.import_policy_chain = vec!["ix-import".to_string()];
    }
    mgr.replace_current_config(config);

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let counters = Arc::new(FakePeerCounters::default());
    let handle = acking_counted_policy_handle(addr, counters.clone());
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.is_dynamic = true;
    managed.peer_group = Some("ix-members".to_string());

    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "ix-import".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".to_string(),
                    statements: Vec::<PolicyStatementDefinition>::new(),
                },
                ack: None,
            },
            None,
        )
        .await;
    assert_catalog_success(&outcome);

    // The dynamic peer must have been processed: chains resolved against the
    // synthetic peer-group-backed neighbor, hot-applied to the session, and
    // the import change refreshed. Two state queries: the import change's
    // Route Refresh qualification, then the apply's own probe.
    assert_eq!(
        counters.query_state.load(Ordering::SeqCst),
        2,
        "dynamic peer must not be skipped by catalog policy mutations"
    );
    assert_eq!(
        counters.route_refresh.load(Ordering::SeqCst),
        1,
        "import-chain change on a dynamic peer must trigger Route Refresh"
    );
    assert!(
        mgr.peers.get(&key(addr)).unwrap().import_policy.is_some(),
        "resolved import chain must be recorded on the dynamic peer"
    );

    drop(mgr);
    rib_drainer.await.unwrap();
}

#[tokio::test]
async fn set_peer_group_policy_only_change_reaches_live_dynamic_peers() {
    use crate::config::NamedPolicyConfig;

    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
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

    let mut config = make_dynamic_manager_config();
    config.policy.definitions.insert(
        "deny-import".to_string(),
        NamedPolicyConfig {
            default_action: "deny".to_string(),
            statements: Vec::new(),
        },
    );
    if let Some(group) = config.peer_groups.get_mut("ix-members") {
        group.import_policy_chain = vec!["ix-import".to_string()];
    }
    let mut next_group = crate::policy_admin::config_peer_group_to_api(
        config.peer_groups.get("ix-members").unwrap(),
    );
    next_group.import_policy_chain = vec!["deny-import".to_string()];
    mgr.replace_current_config(config);

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let counters = Arc::new(FakePeerCounters::default());
    let handle = acking_counted_policy_handle(addr, counters.clone());
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.is_dynamic = true;
    managed.peer_group = Some("ix-members".to_string());

    let manager_task = tokio::spawn(mgr.run());
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedCatalogMutation {
        mutation: OwnedCatalogMutation::SetPeerGroup {
            name: "ix-members".to_string(),
            definition: Box::new(next_group),
        },
        reply: reply_tx,
    })
    .await
    .unwrap();
    let outcome = reply_rx.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );

    assert_eq!(
        counters.query_state.load(Ordering::SeqCst),
        2,
        "SetPeerGroup policy-only edits must not skip live dynamic peers"
    );
    assert_eq!(
        counters.route_refresh.load(Ordering::SeqCst),
        1,
        "dynamic import policy-chain movement must trigger Route Refresh"
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager_task.await.unwrap();
    rib_drainer.abort();
}

/// The gRPC boundary forwards `orr_vantage` unvalidated by design
/// (`crates/api::peer_group_service::proto_definition_to_input` cannot reach
/// `parse_orr_vantage`, and an `IpAddr` parse there would reject the
/// `"peer_address"` sentinel). That is only safe because this apply path
/// re-runs `Config::validate` before touching anything — pin it: an
/// unparseable vantage is rejected as `Invalid` and the stored group keeps
/// its previous value.
#[tokio::test]
async fn set_peer_group_rejects_an_unparseable_orr_vantage_on_apply() {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let rib_drainer = tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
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
    mgr.replace_current_config(make_dynamic_manager_config());
    let mut definition = crate::policy_admin::config_peer_group_to_api(
        mgr.current_config.peer_groups.get("ix-members").unwrap(),
    );
    definition.orr_vantage = Some("bogus".to_string());

    let manager_task = tokio::spawn(mgr.run());
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedCatalogMutation {
        mutation: OwnedCatalogMutation::SetPeerGroup {
            name: "ix-members".to_string(),
            definition: Box::new(definition),
        },
        reply: reply_tx,
    })
    .await
    .unwrap();
    let OwnedCatalogMutationOutcome::RejectedNoEffect(error) = reply_rx.await.unwrap() else {
        panic!("an unparseable orr_vantage must not apply");
    };
    let message = format!("{error:?}");
    assert!(
        matches!(error, CatalogMutationError::Invalid(_)),
        "expected Invalid (gRPC InvalidArgument), got {message}"
    );
    assert!(
        message.contains("orr_vantage") && message.contains("bogus"),
        "the rejection names the field and the offending value: {message}"
    );

    let (get_tx, get_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::GetPeerGroup {
        name: "ix-members".to_string(),
        reply: get_tx,
    })
    .await
    .unwrap();
    let stored = get_rx.await.unwrap().expect("the group still exists");
    assert_eq!(
        stored.orr_vantage, None,
        "a rejected apply must leave the stored group untouched"
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager_task.await.unwrap();
    rib_drainer.abort();
}

/// Load-bearing dynamic inheritance proof: dropping the post-commit sync in
/// `apply_peer_group_change` leaves an accepted dynamic peer on the duration
/// it inherited at accept time. The None -> 30 assertion and the 30 -> 60
/// countdown rescheduling each fail independently without that sync.
#[tokio::test(start_paused = true)]
async fn set_peer_group_restart_policy_updates_live_dynamic_peer() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 76));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        76,
        fake_peer_handle(
            addr,
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    assert_eq!(mgr.peers[&key(addr)].max_prefix_restart_seconds, None);

    let mut group = crate::policy_admin::config_peer_group_to_api(
        &mgr.current_config.peer_groups["ix-members"],
    );
    group.max_prefix_restart_seconds = Some(30);
    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "ix-members".to_string(),
            definition: group,
            ack: None,
        },
        Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(mgr.peers[&key(addr)].max_prefix_restart_seconds, Some(30));

    mgr.install_max_prefix_latch(key(addr), 76, "first policy".to_string(), Some(30));
    tokio::time::advance(Duration::from_secs(10)).await;
    let mut group = crate::policy_admin::config_peer_group_to_api(
        &mgr.current_config.peer_groups["ix-members"],
    );
    group.max_prefix_restart_seconds = Some(60);
    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "ix-members".to_string(),
            definition: group,
            ack: None,
        },
        Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(mgr.peers[&key(addr)].max_prefix_restart_seconds, Some(60));
    assert_eq!(
        mgr.max_prefix_latches[&key(addr)].deadline.unwrap() - tokio::time::Instant::now(),
        Duration::from_mins(1),
        "a group duration edit must reschedule the armed countdown to now + new"
    );
}

/// Load-bearing reload-sweep re-arm proof: a config swap that edits a group's
/// restart duration reschedules a still-matched dynamic member's armed
/// countdown to now + new and syncs the managed copy so the due-time policy
/// check passes — the superseded deadline never fires, the re-armed one fires
/// exactly once.
#[tokio::test(start_paused = true)]
async fn reconcile_sweep_rearms_dynamic_peer_on_group_duration_edit() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 78));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        78,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .max_prefix_restart_seconds = std::num::NonZeroU32::new(30);
    mgr.peers
        .get_mut(&key(addr))
        .unwrap()
        .max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 78, "max-prefix".to_string(), Some(30));

    tokio::time::advance(Duration::from_secs(10)).await;
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .max_prefix_restart_seconds = std::num::NonZeroU32::new(60);
    mgr.reconcile_stale_dynamic_max_prefix_restarts();
    assert_eq!(
        mgr.max_prefix_latches[&key(addr)].deadline.unwrap() - tokio::time::Instant::now(),
        Duration::from_mins(1)
    );
    assert_eq!(mgr.peers[&key(addr)].max_prefix_restart_seconds, Some(60));

    // Past the superseded t+30 deadline but before the re-armed t+70 one.
    tokio::time::advance(Duration::from_secs(25)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    assert!(!mgr.peers[&key(addr)].enabled);

    tokio::time::advance(Duration::from_secs(35)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    assert!(mgr.peers[&key(addr)].enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr)));
}

/// The owned actor restores peers it can prove, leaves the candidate snapshot
/// unadopted, and reports ambiguity when the failing session cannot acknowledge
/// restoration of its own possibly accepted update.
#[tokio::test]
async fn owned_policy_change_fences_when_failing_peer_cannot_restore() {
    use rustbgpd_api::peer_types::{NamedPolicyDefinition, PolicyStatementDefinition};

    let mut mgr = live_policy_test_manager();
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)); // its apply fails
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    insert_test_managed_peer(
        &mut mgr,
        a1,
        acking_policy_handle(a1, SessionState::Established),
        false,
    );
    insert_test_managed_peer(&mut mgr, a2, closed_peer_handle(), false);
    insert_test_managed_peer(
        &mut mgr,
        a3,
        acking_policy_handle(a3, SessionState::Idle),
        false,
    );
    // Static records whose import chain references the policy being set.
    mgr.current_config.neighbors = [a1, a2, a3]
        .into_iter()
        .map(|addr| {
            let mut neighbor = config_neighbor(addr, 65002);
            neighbor.import_policy_chain = vec!["edge-import".to_string()];
            neighbor
        })
        .collect();
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    for a in [a1, a2, a3] {
        mgr.peers.get_mut(&key(a)).unwrap().import_policy = Some(prior.clone());
    }

    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-import".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".to_string(),
                    statements: Vec::<PolicyStatementDefinition>::new(),
                },
                ack: None,
            },
            // Explicit order so peer 1 is applied before peer 2 fails.
            Some(keys([a1, a2, a3])),
        )
        .await;
    assert!(
        matches!(
            &outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "unexpected outcome: {outcome:?}"
    );
    let rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::CompensationAmbiguous(error) =
        &outcome
    else {
        unreachable!();
    };
    assert_eq!(
        error.to_string(),
        RuntimeConfigPolicyFailureCode::RollbackSessionRejected.as_str()
    );

    let expect_prior = format!("{:?}", Some(prior));
    assert_eq!(
        format!("{:?}", mgr.peers.get(&key(a1)).unwrap().import_policy),
        expect_prior,
        "peer 1 must be restored to its prior chain after the self-heal"
    );
    assert_eq!(
        format!("{:?}", mgr.peers.get(&key(a3)).unwrap().import_policy),
        expect_prior,
        "peer 3 was never reached and must keep its prior chain"
    );
    assert!(
        !mgr.current_config
            .policy
            .definitions
            .contains_key("edge-import"),
        "a failed catalog mutation must not advance current_config"
    );
}

#[tokio::test]
async fn owned_rpol_sync_reports_ambiguous_failed_session() {
    use rustbgpd_policy::rpol::{RpolFile, RpolPolicyEntry, RpolPolicySet};

    let mut mgr = live_policy_test_manager();
    let peer: IpAddr = "10.0.0.9".parse().unwrap();
    insert_test_managed_peer(&mut mgr, peer, closed_peer_handle(), false);
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.import_policy_chain = vec!["edge-in".to_string()];
    *mgr.current_config.neighbors = vec![neighbor];

    let file =
        Arc::new(RpolFile::parse("policy edge-in { term all { accept } }").expect("clean rpol"));
    let mut rpol = RpolPolicySet::default();
    rpol.policies.insert(
        "edge-in".to_string(),
        RpolPolicyEntry {
            file,
            params: 0,
            path: "policies/core.rpol".to_string(),
        },
    );
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["policies/core.rpol".to_string()],
            rpol,
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
        .await;
    let rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::CompensationAmbiguous(error) =
        outcome
    else {
        panic!("owned rpol sync must report ambiguous compensation");
    };
    assert_eq!(
        error.to_string(),
        RuntimeConfigPolicyFailureCode::RollbackSessionRejected.as_str(),
        "SIGHUP rpol sync and catalog edits share one closed settlement classification"
    );
}

#[tokio::test]
async fn owned_policy_failure_diagnostic_never_carries_session_secret_text() {
    use rustbgpd_api::peer_types::{NamedPolicyDefinition, PolicyStatementDefinition};

    const SECRET: &str = "super-secret-policy-token";
    let mut mgr = live_policy_test_manager();
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        let mut import_attempts = 0;
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    import_attempts += 1;
                    let result = if import_attempts == 1 {
                        Err(rustbgpd_transport::PeerCommandError::CommandFailed(
                            SECRET.to_string(),
                        ))
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(peer, SessionState::Established));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut mgr,
        peer,
        PeerHandle::from_parts(session_tx, task),
        false,
    );
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.import_policy_chain = vec!["edge-import".to_string()];
    *mgr.current_config.neighbors = vec![neighbor];

    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-import".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".to_string(),
                    statements: Vec::<PolicyStatementDefinition>::new(),
                },
                ack: None,
            },
            Some(keys([peer])),
        )
        .await;
    let rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::FullyCompensated(error) = outcome
    else {
        panic!("failed session apply with exact repair must be fully compensated");
    };
    let diagnostic = error.to_string();
    assert_eq!(
        diagnostic,
        RuntimeConfigPolicyFailureCode::SessionApplyRejected.as_str()
    );
    assert!(!diagnostic.contains(SECRET));
}

#[tokio::test]
async fn owned_policy_failure_diagnostic_never_carries_rib_secret_text() {
    use rustbgpd_api::peer_types::{NamedPolicyDefinition, PolicyStatementDefinition};

    const SECRET: &str = "super-secret-rib-token";
    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11)));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut mgr = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    insert_test_managed_peer(
        &mut mgr,
        peer.addr(),
        acking_policy_handle(peer.addr(), SessionState::Established),
        false,
    );
    let mut neighbor = config_neighbor(peer.addr(), 65002);
    neighbor.export_policy_chain = vec!["edge-export".to_string()];
    *mgr.current_config.neighbors = vec![neighbor];

    let apply = mgr.apply_policy_change_owned(
        ConfigEvent::SetPolicy {
            name: "edge-export".to_string(),
            definition: NamedPolicyDefinition {
                default_action: "deny".to_string(),
                statements: Vec::<PolicyStatementDefinition>::new(),
            },
            ack: None,
        },
        Some(keys([peer.addr()])),
    );
    let rib = async {
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = rib_rx.recv().await.unwrap()
        else {
            panic!("expected forward authoritative RIB apply");
        };
        assert_eq!(sole_replacement(replacements).peer, peer);
        reply
            .send(Err(rustbgpd_rib::RibCommandError::internal(SECRET)))
            .unwrap();
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected exact rollback RIB batch");
        };
        reply
            .send(Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer,
                },
            ]))
            .unwrap();
    };
    let (outcome, ()) = tokio::join!(apply, rib);
    let rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::FullyCompensated(error) = outcome
    else {
        panic!("failed RIB apply with exact repair must be fully compensated");
    };
    let diagnostic = error.to_string();
    assert_eq!(
        diagnostic,
        RuntimeConfigPolicyFailureCode::RibApplyRejected.as_str()
    );
    assert!(!diagnostic.contains(SECRET));
}

#[tokio::test]
async fn validation_cache_refresh_targets_matching_established_import_policies() {
    let mut mgr = test_peer_manager();
    let rpki_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11));
    let aspa_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12));
    let no_validation_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 13));
    let idle_rpki_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 14));

    let rpki = Arc::new(FakePeerCounters::default());
    let aspa = Arc::new(FakePeerCounters::default());
    let no_validation = Arc::new(FakePeerCounters::default());
    let idle_rpki = Arc::new(FakePeerCounters::default());

    insert_test_managed_peer(
        &mut mgr,
        rpki_peer,
        fake_peer_handle(rpki_peer, SessionState::Established, None, rpki.clone()),
        false,
    );
    insert_test_managed_peer(
        &mut mgr,
        aspa_peer,
        fake_peer_handle(aspa_peer, SessionState::Established, None, aspa.clone()),
        false,
    );
    insert_test_managed_peer(
        &mut mgr,
        no_validation_peer,
        fake_peer_handle(
            no_validation_peer,
            SessionState::Established,
            None,
            no_validation.clone(),
        ),
        false,
    );
    insert_test_managed_peer(
        &mut mgr,
        idle_rpki_peer,
        fake_peer_handle(idle_rpki_peer, SessionState::Idle, None, idle_rpki.clone()),
        false,
    );

    mgr.peers.get_mut(&key(rpki_peer)).unwrap().import_policy =
        Some(validation_policy_chain(ImportValidationDependency::Rpki));
    mgr.peers.get_mut(&key(aspa_peer)).unwrap().import_policy =
        Some(validation_policy_chain(ImportValidationDependency::Aspa));
    mgr.peers
        .get_mut(&key(no_validation_peer))
        .unwrap()
        .import_policy = Some(deny_policy_chain());
    mgr.peers
        .get_mut(&key(idle_rpki_peer))
        .unwrap()
        .import_policy = Some(validation_policy_chain(ImportValidationDependency::Rpki));

    mgr.soft_reset_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(None))
        .await
        .unwrap();

    assert_eq!(rpki.query_state.load(Ordering::SeqCst), 1);
    assert_eq!(rpki.route_refresh.load(Ordering::SeqCst), 1);
    assert_eq!(
        idle_rpki.query_state.load(Ordering::SeqCst),
        1,
        "RPKI-dependent idle peers are considered but not refreshed"
    );
    assert_eq!(idle_rpki.route_refresh.load(Ordering::SeqCst), 0);
    assert!(
        takes_owed_refresh(&mgr, idle_rpki_peer).is_none()
            && takes_owed_refresh(&mgr, rpki_peer).is_none(),
        "an answer leaves nothing to do later"
    );
    assert_eq!(
        aspa.query_state.load(Ordering::SeqCst),
        0,
        "ASPA-only peers must not be touched by an RPKI cache update"
    );
    assert_eq!(aspa.route_refresh.load(Ordering::SeqCst), 0);
    assert_eq!(
        no_validation.query_state.load(Ordering::SeqCst),
        0,
        "peers without validation-state import predicates are not queried"
    );

    mgr.soft_reset_import_validation_dependents(rustbgpd_transport::ValidationDelta::Aspa(None))
        .await
        .unwrap();

    assert_eq!(aspa.query_state.load(Ordering::SeqCst), 1);
    assert_eq!(aspa.route_refresh.load(Ordering::SeqCst), 1);
    assert_eq!(
        rpki.route_refresh.load(Ordering::SeqCst),
        1,
        "RPKI peer must not receive a second refresh from an ASPA-only update"
    );

    assert_validation_import_refresh_metric(&mgr, "rpki", "eligible", 2.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "refreshed", 1.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "skipped_not_established", 1.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "failed", 0.0);
    assert_validation_import_refresh_metric(&mgr, "aspa", "eligible", 1.0);
    assert_validation_import_refresh_metric(&mgr, "aspa", "refreshed", 1.0);
}

/// Import policy always sees ASPA `unknown` on iBGP routes, so new ASPA data
/// cannot change a result there. RPKI data can.
#[tokio::test]
async fn aspa_changes_leave_ibgp_peers_alone() {
    let mut mgr = test_peer_manager();
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer,
        65001,
        fake_peer_handle(peer, SessionState::Established, None, counters.clone()),
        false,
    );
    assert_eq!(mgr.local_asn, 65001);
    // An unknown installed chain may read either cache, but still sees only
    // `unknown` for ASPA.
    for (dependency, install_unknown, refreshes) in [
        (ImportValidationDependency::Aspa, false, 0),
        (ImportValidationDependency::Aspa, true, 0),
        (ImportValidationDependency::Rpki, false, 1),
        (ImportValidationDependency::Rpki, true, 2),
    ] {
        let managed = mgr.peers.get_mut(&key(peer)).unwrap();
        managed.import_policy = (!install_unknown).then(|| validation_policy_chain(dependency));
        managed.import_install_unknown = install_unknown;
        mgr.soft_reset_import_validation_dependents(match dependency {
            ImportValidationDependency::Rpki => rustbgpd_transport::ValidationDelta::Rpki(None),
            ImportValidationDependency::Aspa => rustbgpd_transport::ValidationDelta::Aspa(None),
        })
        .await
        .unwrap();
        assert_eq!(
            counters.route_refresh.load(Ordering::SeqCst),
            refreshes,
            "{dependency:?}, install unknown: {install_unknown}"
        );
    }
}

#[tokio::test]
async fn validation_cache_refresh_times_out_unresponsive_route_refresh() {
    let mut mgr = test_peer_manager();
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15));
    let counters = Arc::new(FakePeerCounters::default());

    insert_test_managed_peer(
        &mut mgr,
        peer,
        fake_peer_handle_with_route_refresh_reply(
            peer,
            SessionState::Established,
            None,
            counters.clone(),
            false,
        ),
        false,
    );
    mgr.peers.get_mut(&key(peer)).unwrap().import_policy =
        Some(validation_policy_chain(ImportValidationDependency::Rpki));

    let result = tokio::time::timeout(
        PEER_POLICY_UPDATE_TIMEOUT * 3,
        mgr.soft_reset_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(
            None,
        )),
    )
    .await
    .expect("outer timeout: cache refresh helper should return after its per-peer timeout");

    let error = result.expect_err("unresponsive route-refresh reply should be reported");
    assert!(
        error.contains("timed out"),
        "timeout failure should be visible in the aggregate error: {error}"
    );
    assert_eq!(counters.query_state.load(Ordering::SeqCst), 1);
    assert_eq!(counters.route_refresh.load(Ordering::SeqCst), 1);
    assert_validation_import_refresh_metric(&mgr, "rpki", "eligible", 1.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "refreshed", 0.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "failed", 1.0);
}

/// Whether the session of `peer` was left a refresh to do when it has a turn,
/// and if so whether a local re-evaluation alone does not settle it. Empties
/// the slot.
fn takes_owed_refresh(mgr: &PeerManager, peer: IpAddr) -> Option<bool> {
    mgr.peers[&key(peer)].handle().owed_import_refresh().take()
}

/// Nothing repeats a validation refresh before the cache changes again, so a
/// session too busy to take part in the pass is left one refresh to do later,
/// whatever it had no time for and however many changes find it busy. The
/// commands the pass sent are withdrawn. A refresh that a policy change owes
/// makes it one for every family, and stays owed.
#[tokio::test(start_paused = true)]
async fn a_busy_session_owes_one_validation_refresh() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Busy {
        /// Its command queue has no room.
        Full,
        /// It reads no command.
        Silent,
        /// It answers the first question and not the refresh request.
        AfterTheAnswer,
    }
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 17));
    let tail = PEER_POLICY_UPDATE_TIMEOUT;
    for (local, busy, wait) in [
        (false, Busy::Full, PEER_QUERY_TIMEOUT),
        (false, Busy::Silent, PEER_QUERY_TIMEOUT),
        (false, Busy::AfterTheAnswer, tail),
        (true, Busy::Full, tail),
        (true, Busy::Silent, tail),
        (true, Busy::AfterTheAnswer, tail),
    ] {
        for policy_refresh_owed in [false, true] {
            let case = format!("local={local} {busy:?} policy_refresh_owed={policy_refresh_owed}");
            let mut mgr = test_peer_manager();
            let (commands, mut receiver) = mpsc::channel(8);
            let (held, mut requests) = mpsc::unbounded_channel();
            if busy == Busy::Full {
                while commands.try_send(PeerCommand::CheckLinks).is_ok() {}
            }
            let session = tokio::spawn(async move {
                if busy != Busy::AfterTheAnswer {
                    return std::future::pending().await;
                }
                while let Some(command) = receiver.recv().await {
                    match command {
                        PeerCommand::QueryState { reply } => {
                            let _ =
                                reply.send(policy_test_peer_state(addr, SessionState::Established));
                        }
                        PeerCommand::RevalidateImport { reply, .. } => {
                            let _ = reply.send(rustbgpd_transport::ImportRevalidation::Incomplete);
                        }
                        PeerCommand::SendRouteRefresh { ticket, reply, .. } => {
                            held.send((ticket, reply)).unwrap();
                        }
                        _ => {}
                    }
                }
                Ok(())
            });
            insert_test_managed_peer(
                &mut mgr,
                addr,
                PeerHandle::from_parts(commands, session),
                false,
            );
            let managed = mgr.peers.get_mut(&key(addr)).unwrap();
            managed.import_policy = Some(validation_policy_chain(ImportValidationDependency::Rpki));
            managed.transport_config.peer.families =
                vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
            managed.pending_refresh = policy_refresh_owed;
            for _ in 0..2 {
                let started = tokio::time::Instant::now();
                let result = if local {
                    mgr.revalidate_import_validation_dependents(
                        rustbgpd_transport::ValidationDelta::Rpki(None),
                    )
                    .await
                } else {
                    mgr.soft_reset_import_validation_dependents(
                        rustbgpd_transport::ValidationDelta::Rpki(None),
                    )
                    .await
                };
                assert!(result.unwrap_err().contains("timed out"), "{case}");
                assert_eq!(started.elapsed(), wait, "{case}");
            }
            // A request for every family that got no answer stays one.
            let every_family = policy_refresh_owed || busy == Busy::AfterTheAnswer;
            assert_eq!(takes_owed_refresh(&mgr, addr), Some(every_family), "{case}");
            assert_eq!(
                takes_owed_refresh(&mgr, addr),
                None,
                "{case}: one is enough"
            );
            while let Ok((ticket, _reply)) = requests.try_recv() {
                assert!(!ticket.claim(), "{case}: the request was withdrawn");
            }
            assert_eq!(
                mgr.peers[&key(addr)].pending_refresh,
                policy_refresh_owed,
                "{case}"
            );
        }
    }
}

/// The caller may be polled only long after its wait ended. The session is
/// still left the refresh.
#[tokio::test(start_paused = true)]
async fn a_late_poll_leaves_the_session_the_validation_refresh() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 17));
    let mut mgr = test_peer_manager();
    let (commands, _requests) = mpsc::channel(8);
    let session = tokio::spawn(std::future::pending());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(commands, session),
        false,
    );
    let peer = key(addr);
    let target = mgr.soft_reset_target(&peer).ok().unwrap();
    let owed = mgr.peers[&peer].handle().owed_import_refresh();
    let mut refresh = std::pin::pin!(super::super::policy::refresh_validation_dependent(
        &peer,
        target,
        &owed,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        ImportValidationDependency::Rpki,
    ));
    assert!(futures::poll!(refresh.as_mut()).is_pending());
    tokio::time::advance(PEER_POLICY_UPDATE_TIMEOUT * 10).await;
    let std::task::Poll::Ready(Err(error)) = futures::poll!(refresh.as_mut()) else {
        panic!("the wait is over");
    };
    assert!(error.contains("timed out"), "{error}");
    assert!(takes_owed_refresh(&mgr, addr).is_some());
}

#[tokio::test(start_paused = true)]
async fn validation_cache_state_timeout_fails_and_is_counted() {
    let mut mgr = test_peer_manager();
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 16));
    let handle = stalled_shutdown_peer_handle(Arc::new(AtomicU32::new(0))).await;
    insert_test_managed_peer(&mut mgr, peer, handle, false);
    mgr.peers.get_mut(&key(peer)).unwrap().import_policy =
        Some(validation_policy_chain(ImportValidationDependency::Rpki));

    let refresh = mgr
        .soft_reset_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(None));
    let advance = async {
        tokio::time::advance(PEER_QUERY_TIMEOUT + Duration::from_millis(1)).await;
    };
    let (result, ()) = tokio::join!(refresh, advance);

    let error = result.expect_err("an unknown session state must fail the refresh");
    assert!(error.contains("state query timed out"), "{error}");
    assert!(takes_owed_refresh(&mgr, peer).is_some());
    assert_validation_import_refresh_metric(&mgr, "rpki", "skipped_state_unknown", 1.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "failed", 1.0);
}

/// Regression: when a policy mutation actually changes the
/// effective import policy for an Idle peer (so
/// `import_changed` flips true inside
/// `update_runtime_policies`), the route-refresh trigger must
/// be gated on Established and the mutation must still return
/// Ok. Without the gate, `send_route_refresh` returns "session
/// not Established" for any peer mid-reconnect, which would
/// propagate through `apply_policy_change_owned` and fail the gRPC
/// call. Operators with even one peer mid-reconnect would see
/// every `SetPolicy` / `SetGlobalImportChain` fail.
///
/// The test deliberately wires up a chain reference to the
/// policy so `import_changed` actually fires. Earlier shape
/// (`SetPolicy` with no chain reference) didn't exercise the
/// gate at all — `import_changed` stayed false and the test
/// would pass even with the gate removed.
///
/// Companion (Established-side) coverage — that the auto-refresh
/// actually fires when a peer IS Established — is M34 in the
/// interop suite (needs a real FRR session).
#[tokio::test]
async fn set_policy_does_not_error_on_idle_peers_when_import_changes() {
    use rustbgpd_api::peer_types::{NamedPolicyDefinition, PolicyStatementDefinition};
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

    // A runtime create updates PM's current_config with the new neighbor.
    // Otherwise apply_policy_change_owned's per-peer loop skips it (the
    // neighbor wouldn't be present in next_config) and
    // update_runtime_policies never runs — making the gate untestable.
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedNeighborMutation {
        mutation: rustbgpd_api::peer_types::OwnedNeighborMutation::Add(Box::new(
            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                address: Some(addr),
                interface: None,
                remote_asn: 65002,
                remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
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
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(
        matches!(
            reply_rx.await.unwrap(),
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
        ),
        "runtime create must succeed"
    );

    // Step 1: install a named policy that the peer's resolved
    // chain will pick up once we attach it via the global
    // import_chain. This call alone doesn't move
    // `import_changed` (no chain references the new policy
    // yet); it's just setup.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedCatalogMutation {
        mutation: OwnedCatalogMutation::SetPolicy {
            name: "test-policy".to_string(),
            definition: Box::new(NamedPolicyDefinition {
                default_action: "deny".to_string(),
                statements: Vec::<PolicyStatementDefinition>::new(),
            }),
        },
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(
        matches!(
            reply_rx.await.unwrap(),
            OwnedCatalogMutationOutcome::Success
        ),
        "SetPolicy setup step must succeed"
    );

    // Step 2: this is the call that actually flips
    // `import_changed = true`. Setting the global chain to
    // ["test-policy"] makes the peer's resolved import chain
    // move from "empty / inline" to "single-policy chain
    // (deny-default)" — `update_runtime_policies` sees the
    // change and tries to fire `soft_reset_in`. The peer is
    // Idle (unreachable address, no session), so without the
    // Established gate the route-refresh would error and the
    // reply would be Err.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedCatalogMutation {
        mutation: OwnedCatalogMutation::SetGlobalImportChain {
            policy_names: vec!["test-policy".to_string()],
        },
        reply: reply_tx,
    })
    .await
    .unwrap();
    let result = reply_rx.await.unwrap();
    assert!(
        matches!(result, OwnedCatalogMutationOutcome::Success),
        "SetGlobalImportChain with import-changing chain must succeed when the only \
         affected peer is Idle — the auto Route Refresh trigger must be gated on \
         Established or operator gRPC calls would fail every time a peer is mid-reconnect. \
         Got: {result:?}",
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn missing_policy_catalog_references_return_not_found_errors() {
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

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedCatalogMutation {
        mutation: OwnedCatalogMutation::SetGlobalImportChain {
            policy_names: vec!["missing-policy".to_string()],
        },
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(matches!(
        reply_rx.await.unwrap(),
        OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::NotFound(message)) if message.contains("missing-policy")
    ));

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedNeighborMutation {
        mutation: rustbgpd_api::peer_types::OwnedNeighborMutation::Add(Box::new(
            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                address: Some(addr),
                interface: None,
                remote_asn: 65002,
                remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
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
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(
        matches!(
            reply_rx.await.unwrap(),
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
        ),
        "runtime create must succeed"
    );

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::OwnedCatalogMutation {
        mutation: OwnedCatalogMutation::SetNeighborPeerGroup {
            address: addr,
            interface: None,
            peer_group: "missing-group".to_string(),
        },
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(matches!(
        reply_rx.await.unwrap(),
        OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::NotFound(message))
            if message.contains("missing-group")
    ));

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// Auto-retry semantics for `pending_refresh`: if a prior call set
/// the flag (because an Established refresh send failed), the next
/// call to `update_runtime_policies` must drain it. When the peer
/// still isn't Established at the time of the next call, the flag
/// must be re-armed so a future call retries — without this, a
/// transient send failure would silently leave the new policy
/// applied to *future* UPDATEs while routes already in `AdjRibIn`
/// keep flowing under the prior policy.
///
/// Construct `ManagedPeer` directly with `pending_refresh = true`
/// to simulate inheriting the flag. Driving the natural failure
/// path (Established → `send_route_refresh` Err) requires a real
/// session, which is what M34 (interop) covers; the unit test
/// focuses on the in-process drain/re-arm bookkeeping.
#[tokio::test]
async fn pending_refresh_re_arms_when_peer_still_not_established() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx.clone(),
        None,
    );

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer_config = make_config(addr, 65002);
    let transport = mgr.build_transport_config(&peer_config);
    // Spawn a peer session handle but never call `start()` — the
    // session stays in Idle, so QueryState returns Some(Idle) and
    // is_established == false inside update_runtime_policies.
    let handle = rustbgpd_transport::PeerHandle::spawn(
        transport.clone(),
        metrics,
        rib_tx.clone(),
        None,
        None,
        None,
        None,
        None,
        false,
    );
    let hold = transport.peer.hold_time;
    mgr.peers.insert(
        key(addr),
        ManagedPeer::new(
            handle,
            1,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65002,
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
                rfc8212_external: false,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: true,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );

    // Same (None) policies — `import_changed = false` here. The
    // refresh intent is carried only by `pending_refresh`; if the
    // drain logic forgot to honor the flag, this call would no-op
    // and pending_refresh would clear silently.
    let result = mgr.update_runtime_policies(addr, None, None).await;
    assert!(
        result.is_ok(),
        "update_runtime_policies on Idle peer must return Ok even when retrying a \
         pending refresh — refresh is gated on Established, so 'not Established yet' \
         is not an error condition. Got: {result:?}"
    );

    let pending = mgr.peers.get(&key(addr)).unwrap().pending_refresh;
    assert!(
        pending,
        "pending_refresh must be re-armed after an update where the peer is still \
         not Established. Without this, a transient Err on the original Established \
         refresh would leave routes in AdjRibIn flowing under the prior policy until \
         an operator manually reissues SetPolicy."
    );
}

#[tokio::test]
async fn channel_full_policy_update_is_refused_without_effect() {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, session_rx) = mpsc::channel::<PeerCommand>(1);
    let (queued_reply, _queued_rx) = oneshot::channel();
    assert!(
        session_tx
            .try_send(PeerCommand::QueryState {
                reply: queued_reply,
            })
            .is_ok(),
        "pre-fill the session command channel so policy hot-apply send blocks"
    );
    let (finish_tx, finish_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _session_rx = session_rx;
        let _ = finish_rx.await;
        Ok(())
    });
    let handle = PeerHandle::from_parts(session_tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(&mut mgr, addr, handle, false);

    let result = mgr
        .update_runtime_policies(addr, Some(deny_policy_chain()), None)
        .await;

    assert!(
        result.is_err(),
        "full session command channel must surface as a failed hot-apply, not a \
         silent policy success. Got: {result:?}"
    );
    let err = result.unwrap_err();
    assert!(
        err.contains("timed out") && err.contains("did not take the policy"),
        "error should say that the session did not take the policy: {err}"
    );
    let managed = mgr.peers.get(&key(addr)).expect("peer remains managed");
    assert!(
        !managed.pending_refresh && !managed.import_install_unknown,
        "the session never took the chain, so nothing is owed or unknown"
    );
    assert!(
        managed.import_policy.is_none(),
        "daemon bookkeeping must not advance when the session command never accepted \
         the import-policy update"
    );

    let _ = finish_tx.send(());
}

#[tokio::test]
async fn channel_full_soft_reset_in_returns_timeout_instead_of_wedging_manager() {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, session_rx) = mpsc::channel::<PeerCommand>(1);
    assert!(
        session_tx.try_send(PeerCommand::Start).is_ok(),
        "pre-fill the session command channel so route-refresh send blocks"
    );
    let (finish_tx, finish_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _session_rx = session_rx;
        let _ = finish_rx.await;
        Ok(())
    });
    let handle = PeerHandle::from_parts(session_tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(&mut mgr, addr, handle, false);

    let result = tokio::time::timeout(
        Duration::from_secs(2),
        mgr.soft_reset_in(key(addr), vec![(Afi::Ipv4, Safi::Unicast)]),
    )
    .await
    .expect("soft_reset_in should return under the lifecycle command deadline");

    assert!(
        result.is_err(),
        "full session command channel must surface as a failed soft reset, not a silent success"
    );
    let err = format!("{}", result.unwrap_err());
    assert!(
        err.contains("timed out") && err.contains("route refresh"),
        "error should preserve the channel-full route-refresh timeout detail: {err}"
    );

    let _ = finish_tx.send(());
}

#[tokio::test]
async fn channel_full_disable_peer_returns_timeout_instead_of_wedging_manager() {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, session_rx) = mpsc::channel::<PeerCommand>(1);
    assert!(
        session_tx.try_send(PeerCommand::Start).is_ok(),
        "pre-fill the session command channel so stop send blocks"
    );
    let (finish_tx, finish_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _session_rx = session_rx;
        let _ = finish_rx.await;
        Ok(())
    });
    let handle = PeerHandle::from_parts(session_tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(&mut mgr, addr, handle, false);

    let result = tokio::time::timeout(Duration::from_secs(2), mgr.disable_peer(key(addr), None))
        .await
        .expect("disable_peer should return under the lifecycle command deadline");

    assert!(
        result.is_err(),
        "full session command channel must surface as a failed disable, not a silent success"
    );
    let err = result.unwrap_err();
    assert!(
        matches!(
            err,
            rustbgpd_api::peer_types::PeerLifecycleError::DeadlineExceeded(_)
        ),
        "the peer is disabled and its session has not stopped: {err:?}"
    );
    assert!(
        !mgr.peers
            .get(&key(addr))
            .expect("peer remains managed")
            .enabled,
        "disable marks desired admin state before signaling the stuck session"
    );

    let _ = finish_tx.send(());
}

#[tokio::test]
async fn owned_neighbor_chain_validation_rejects_before_runtime_effect() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(4);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(4);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let outcome = mgr
        .apply_policy_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::SetNeighborImportChain {
                address,
                interface: None,
                policy_names: Vec::new(),
                ack: None,
            },
            Some(keys([address])),
        )
        .await;
    assert!(matches!(
        outcome,
        rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::RejectedNoEffect(_)
    ));
}

#[tokio::test]
async fn owned_policy_noop_is_typed_success_without_convergence_debt() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(4);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(4);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let outcome = mgr
        .apply_policy_change_owned(
            rustbgpd_api::peer_types::ConfigEvent::ClearGlobalImportChain { ack: None },
            None,
        )
        .await;
    assert!(matches!(
        outcome,
        rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
    ));
}

fn chain_budget_registry(source: &str) -> rustbgpd_policy::rpol::RpolPolicySet {
    use rustbgpd_policy::rpol::{RpolFile, RpolPolicyEntry, RpolPolicySet};
    let file = Arc::new(RpolFile::parse(source).unwrap());
    RpolPolicySet {
        policies: file
            .policies()
            .map(|(name, params)| {
                (
                    name.to_string(),
                    RpolPolicyEntry {
                        file: file.clone(),
                        params,
                        path: "policy.rpol".to_string(),
                    },
                )
            })
            .collect(),
    }
}

#[tokio::test]
async fn chain_node_budget_rejects_api_and_reload_without_effect() {
    use rustbgpd_api::peer_types::{ConfigEvent, OwnedCatalogMutationOutcome};
    use std::fmt::Write as _;

    let mut body = String::new();
    for i in 0..3333 {
        writeln!(body, "term t{i} {{ if route.med >= {i} {{ accept }} }}").unwrap();
    }
    let (_tx, rx) = mpsc::channel(4);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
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
    mgr.replace_current_config(make_dynamic_manager_config());
    mgr.current_config.global.honor_graceful_shutdown = true;
    mgr.current_config.policy.rpol =
        chain_budget_registry(&format!("policy small {{}} policy bulk {{ {body} }}"));
    let peer: IpAddr = "192.0.2.9".parse().unwrap();
    let mut neighbor = config_neighbor(peer, 65002);
    neighbor.import_policy_chain = vec!["small".to_string(); 100];
    *mgr.current_config.neighbors = vec![neighbor];
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer,
        acking_counted_policy_handle(peer, counters.clone()),
        false,
    );
    let (installed, _) = mgr
        .current_config
        .effective_policy_chains_for_neighbor(&mgr.current_config.neighbors[0])
        .unwrap();
    mgr.peers.get_mut(&key(peer)).unwrap().import_policy = installed.clone();
    let before = mgr.current_config.clone();

    // The named chain fits exactly; its implicit tail crosses the cap.
    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetNeighborImportChain {
                address: peer,
                interface: None,
                policy_names: vec!["bulk".to_string(); 100],
                ack: None,
            },
            Some(keys([peer])),
        )
        .await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::Invalid(ref message)) if message.contains("MAX_CHAIN_NODES"))
    );
    assert_eq!(mgr.current_config, before);
    assert_eq!(mgr.peers[&key(peer)].import_policy, installed);

    // Both configured static peers and retained orphaned dynamic peers reject
    // before registry adoption. The orphan has no range to preflight against.
    for dynamic in [false, true] {
        if dynamic {
            mgr.current_config.neighbors.clear();
            mgr.current_config.dynamic_neighbors.clear();
            mgr.current_config
                .peer_groups
                .get_mut("ix-members")
                .unwrap()
                .import_policy_chain = vec!["small".to_string(); 100];
            let managed = mgr.peers.get_mut(&key(peer)).unwrap();
            managed.is_dynamic = true;
            managed.peer_group = Some("ix-members".to_string());
        }
        let before = mgr.current_config.clone();
        let outcome = mgr
            .sync_rpol_policies_owned(rpol_snapshot(
                vec!["policy.rpol".to_string()],
                chain_budget_registry(&format!(
                    "policy small {{ {body} }} policy bulk {{ {body} }}"
                )),
                rustbgpd_policy::datasets::DatasetBindings::default(),
            ))
            .await;
        assert!(
            matches!(
                outcome,
                OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::Invalid(_))
            ),
            "dynamic={dynamic}: {outcome:?}"
        );
        assert_eq!(mgr.current_config, before);
        assert_eq!(mgr.peers[&key(peer)].import_policy, installed);
    }
    assert!(matches!(
        rib_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(counters.query_state.load(Ordering::SeqCst), 0);
    assert_eq!(counters.route_refresh.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn batch_policy_definitions_validate_only_the_final_chain_budget() {
    use std::fmt::Write as _;

    let mut chain = String::new();
    for _ in 0..20 {
        write!(chain, "\"a\", \"b\", ").unwrap();
    }
    chain.truncate(chain.trim_end_matches(", ").len());
    let toml = format!(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy.definitions.a]
default_action = "permit"

[[policy.definitions.a.statements]]
action = "permit"
prefix = "0.0.0.0/0"

[policy.definitions.a.statements.set_as_path_prepend]
asn = 65001
count = 1

[policy.definitions.b]
default_action = "permit"

[[policy.definitions.b.statements]]
action = "permit"
prefix = "0.0.0.0/0"

[policy.definitions.b.statements.set_as_path_prepend]
asn = 65001
count = 10

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = [{chain}]
"#
    );
    let (mut mgr, drainer) = policy_batch_manager(load_test_config(&toml));
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        acking_counted_policy_handle(addr, counters),
        false,
    );
    let mut events = mgr.policy_events_tx.subscribe();
    let outcome = mgr
        .apply_policy_changes_owned(vec![
            ("a".to_string(), prepend_definition(10)),
            ("b".to_string(), prepend_definition(1)),
        ])
        .await;
    assert_catalog_success(&outcome);
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push((event.target.clone(), event.affected_peer_count));
    }
    assert_eq!(
        seen,
        vec![("a".to_string(), 1), ("b".to_string(), 1)],
        "each changed definition reports the applied peer once"
    );
    drop(mgr);
    drainer.await.unwrap();
}

async fn measure_policy_definition_work(
    live_peers: usize,
    configured_neighbors: usize,
    changed_definitions: usize,
) -> usize {
    use std::fmt::Write as _;

    let mut neighbors = String::new();
    for index in 1..=configured_neighbors {
        writeln!(
            neighbors,
            "[[neighbors]]\naddress = \"10.0.0.{index}\"\nremote_asn = 65002"
        )
        .unwrap();
    }
    let toml = format!(
        r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
import_chain = ["stable"]

[policy.definitions.stable]
default_action = "permit"

{neighbors}"#
    );
    let (mut mgr, drainer) = policy_batch_manager(load_test_config(&toml));
    for index in 1..=live_peers {
        let addr: IpAddr = format!("10.0.0.{index}").parse().unwrap();
        insert_test_managed_peer(
            &mut mgr,
            addr,
            acking_counted_policy_handle(addr, Arc::new(FakePeerCounters::default())),
            false,
        );
    }
    let definitions = (0..changed_definitions)
        .map(|index| (format!("extra-{index}"), prepend_definition(1)))
        .collect();
    crate::peer_manager::policy::definition_work::begin();
    let outcome = mgr.apply_policy_changes_owned(definitions).await;
    let work = crate::peer_manager::policy::definition_work::take();
    assert_catalog_success(&outcome);
    drop(mgr);
    drainer.await.unwrap();
    work
}

#[tokio::test]
async fn policy_definition_dependency_work_is_flat_in_definitions_and_configured_neighbors() {
    let base = measure_policy_definition_work(4, 8, 1).await;
    assert_eq!(
        base,
        8 + 2 * 4,
        "one indexed pass over eight configured neighbors and four live peers"
    );
    assert_eq!(
        measure_policy_definition_work(4, 8, 8).await,
        base,
        "unreferenced changed definitions must not rescan the roster"
    );
    assert_eq!(
        measure_policy_definition_work(8, 8, 1).await,
        8 + 2 * 8,
        "live peers add only their own lookup and chain scan"
    );
    assert_eq!(
        measure_policy_definition_work(4, 32, 1).await,
        32 + 2 * 4,
        "configured neighbors are indexed once, not scanned per peer"
    );
}

#[tokio::test]
async fn batch_policy_counts_ignore_a_retained_dynamic_peer_without_its_group() {
    let toml = r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
import_chain = ["d1"]

[policy.definitions.d1]
default_action = "permit"
"#;
    let (mut mgr, drainer) = policy_batch_manager(load_test_config(toml));
    let addr: IpAddr = "192.0.2.5".parse().unwrap();
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        acking_counted_policy_handle(addr, counters),
        false,
    );
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.is_dynamic = true;
    managed.peer_group = Some("deleted-group".to_string());
    let mut events = mgr.policy_events_tx.subscribe();
    let outcome = mgr
        .apply_policy_changes_owned(vec![("d1".to_string(), prepend_definition(2))])
        .await;
    assert_catalog_success(&outcome);
    let event = events.try_recv().expect("one policy event");
    assert_eq!(event.target, "d1");
    assert_eq!(
        event.affected_peer_count, 0,
        "a retained dynamic peer whose chains cannot resolve keeps its prior chains"
    );
    assert!(mgr.peers[&key(addr)].import_policy.is_none());
    drop(mgr);
    drainer.await.unwrap();
}

#[tokio::test]
async fn chain_node_budget_dynamic_reload_intermediate_rejects_without_adoption() {
    use rustbgpd_api::peer_types::OwnedCatalogMutationOutcome;
    use std::fmt::Write as _;

    let (_tx, rx) = mpsc::channel(4);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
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
    mgr.replace_current_config(make_dynamic_manager_config());
    mgr.current_config.global.honor_graceful_shutdown = true;
    mgr.current_config.policy.rpol = chain_budget_registry("policy p {}");
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .import_policy_chain = vec!["p".to_string(); 100];
    mgr.current_config.validate().unwrap();
    let before = mgr.current_config.clone();
    let mut source = String::from("policy p { ");
    for i in 0..3333 {
        writeln!(source, "term t{i} {{ if route.med >= {i} {{ accept }} }}").unwrap();
    }
    source.push('}');
    let next_registry = chain_budget_registry(&source);
    let mut desired = before.clone();
    desired.policy.rpol = next_registry.clone();
    desired
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .import_policy_chain
        .pop();
    desired.validate().unwrap();

    // Reload installs the registry before shrinking the group's chain. That
    // intermediate candidate must reject even with no active dynamic session.
    let outcome = mgr
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["policy.rpol".to_string()],
            next_registry,
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
        .await;
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::Invalid(_))
        ),
        "{outcome:?}"
    );
    assert_eq!(mgr.current_config, before);
    assert!(matches!(
        rib_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    // Existing mixed-reload tolerance remains: a later chain edit can repair
    // renamed or newly parameterized references after the registry is adopted.
    for source in ["policy renamed {}", "policy p(x: u32) {}"] {
        let candidate = chain_budget_registry(source);
        let outcome = mgr
            .sync_rpol_policies_owned(rpol_snapshot(
                vec!["policy.rpol".to_string()],
                candidate,
                rustbgpd_policy::datasets::DatasetBindings::default(),
            ))
            .await;
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{outcome:?}"
        );
    }
}

#[tokio::test]
async fn chain_node_budget_generation_rejects_late_tail_on_idle_dynamic_range() {
    use crate::config::PreparedDatasetGeneration;
    use crate::peer_manager::generation::ReloadGenerationOutcome;
    use std::fmt::Write as _;

    let (_tx, rx) = mpsc::channel(4);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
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
    let mut source = String::from("policy bulk { ");
    for i in 0..3333 {
        writeln!(source, "term t{i} {{ if route.med >= {i} {{ accept }} }}").unwrap();
    }
    source.push('}');
    mgr.replace_current_config(make_dynamic_manager_config());
    mgr.current_config.policy.rpol = chain_budget_registry(&source);
    // The group chain fits exactly, and no dynamic session is connected.
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .import_policy_chain = vec!["bulk".to_string(); 100];
    mgr.current_config.validate().unwrap();
    let before = mgr.current_config.clone();

    // A reload pin applied after the coordinator's validation can turn on an
    // implicit import tail. The generation preflight must still reject it.
    let mut candidate = before.clone();
    candidate.global.honor_graceful_shutdown = true;
    let outcome = Box::pin(mgr.apply_reload_generation(
        candidate,
        Vec::new(),
        PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(
            outcome,
            ReloadGenerationOutcome::RejectedNoEffect(ref message)
                if message.contains("effective import chain") && message.contains("MAX_CHAIN_NODES")
        ),
        "{outcome:?}"
    );
    assert_eq!(mgr.current_config, before);
    assert!(matches!(
        rib_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

/// ADR-0137: for a retrying caller, mailbox admission and the
/// acknowledgement of a conditional install share one absolute deadline. A send that waits most of the
/// budget for mailbox space leaves only the remainder for the reply, so the
/// request fails at `RIB_REPLY_TIMEOUT`, not up to twice that.
#[tokio::test(start_paused = true)]
async fn conditional_install_shares_one_deadline_across_send_and_reply() {
    let mut mgr = test_peer_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    // Fill the mailbox so the install waits for admission.
    rib_tx
        .send(RibUpdate::PeerDeleted {
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 1).into()),
            label: None,
            keep_series: false,
        })
        .await
        .unwrap();
    mgr.rib_tx = rib_tx;
    let admit_after = super::super::RIB_REPLY_TIMEOUT * 3 / 4;
    let rib = tokio::spawn(async move {
        tokio::time::sleep(admit_after).await;
        let _queued = rib_rx.recv().await;
        // Accept the install and hold its reply unanswered.
        let held = rib_rx.recv().await;
        std::future::pending::<()>().await;
        drop(held);
    });
    let mut set = rustbgpd_rib::ConditionalAdvertisementSet::default();
    set.attachments.insert(
        std::net::IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)).into(),
        vec![Arc::from("backup")],
    );
    let started = tokio::time::Instant::now();
    let error = mgr
        .install_conditional_advertisements(
            set,
            &[],
            super::super::conditional::ConditionalReplyWait::Retrying,
        )
        .await
        .err()
        .expect("an unanswered install fails");
    assert!(
        matches!(
            error,
            super::super::conditional::ConditionalRequestError::Unacknowledged(_)
        ),
        "{error}"
    );
    assert!(error.to_string().contains("acknowledgement timed out"));
    assert_eq!(
        started.elapsed(),
        super::super::RIB_REPLY_TIMEOUT,
        "admission and acknowledgement share one deadline"
    );
    assert!(
        mgr.conditional_install_uncertain,
        "a dispatched install without an acknowledgement may have committed"
    );
    rib.abort();
}

/// A retrying caller's install that never leaves a full RIB mailbox reached
/// nothing: the reconcile backs off and retries, and the installed set stays
/// certain, so an unchanged set is not resent once the retry succeeds.
#[tokio::test(start_paused = true)]
async fn conditional_reconcile_refused_before_dispatch_keeps_certainty() {
    let mut mgr = test_peer_manager();
    let (rib_tx, _held_rx) = mpsc::channel(1);
    rib_tx
        .try_send(RibUpdate::PeerDeleted {
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 1).into()),
            label: None,
            keep_series: false,
        })
        .unwrap();
    mgr.rib_tx = rib_tx;
    // The RIB holds a gate the current config no longer attaches.
    mgr.conditional_advertisements.attachments.insert(
        std::net::IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)).into(),
        vec![Arc::from("backup")],
    );
    let installed = mgr.conditional_advertisements.clone();
    let started = tokio::time::Instant::now();
    mgr.reconcile_conditional_advertisements().await;
    assert_eq!(started.elapsed(), super::super::RIB_REPLY_TIMEOUT);
    assert!(
        !mgr.conditional_install_uncertain,
        "an install refused before dispatch changed nothing"
    );
    assert_eq!(mgr.conditional_advertisements, installed);
    assert!(mgr.conditional_reconcile_retry.is_some(), "retry armed");
}

/// A catalog change whose conditional install never leaves a full RIB
/// mailbox reached nothing: nothing precedes the install, so the owned
/// mutation is rejected with no effect instead of fenced as ambiguous.
#[tokio::test(start_paused = true)]
async fn catalog_conditional_install_refused_before_dispatch_rejects_cleanly() {
    use rustbgpd_api::peer_types::{
        ConfigEvent, NamedPolicyDefinition, OwnedCatalogMutationOutcome,
    };

    let mut mgr = test_peer_manager();
    let (rib_tx, _held_rx) = mpsc::channel(1);
    rib_tx
        .try_send(RibUpdate::PeerDeleted {
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 1).into()),
            label: None,
            keep_series: false,
        })
        .unwrap();
    mgr.rib_tx = rib_tx;
    // The RIB holds a gate the candidate no longer attaches, so the
    // catalog change installs.
    mgr.conditional_advertisements.attachments.insert(
        std::net::IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)).into(),
        vec![Arc::from("backup")],
    );
    let installed = mgr.conditional_advertisements.clone();
    let before = mgr.current_config.clone();
    let outcome = mgr
        .apply_peer_group_change_owned(super::peer_groups::set_edge_hold_time_event(45), Vec::new())
        .await;
    assert!(
        matches!(
            &outcome,
            OwnedCatalogMutationOutcome::RejectedNoEffect(
                rustbgpd_api::peer_types::CatalogMutationError::Unavailable(error)
            ) if error.contains("rib_apply_rejected")
        ),
        "{outcome:?}"
    );
    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-in".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "permit".to_string(),
                    statements: vec![],
                },
                ack: None,
            },
            None,
        )
        .await;
    assert!(
        matches!(
            &outcome,
            OwnedCatalogMutationOutcome::RejectedNoEffect(error)
                if error.to_string().contains("rib_apply_rejected")
        ),
        "{outcome:?}"
    );
    // The same refusal of an added neighbor is a retry too.
    let added = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 77)));
    let refused = mgr.install_created_peer_gates(&added, &before).await;
    assert!(matches!(
        refused,
        Err((
            rustbgpd_api::peer_types::PeerLifecycleError::Unavailable(_),
            _
        ))
    ));
    assert!(!mgr.conditional_install_uncertain);
    assert_eq!(mgr.conditional_advertisements, installed);
    assert_eq!(mgr.current_config, before);
}

/// A catalog change whose conditional install loses its acknowledgement may
/// have taken effect: the owner loop must not reconcile over it.
#[tokio::test]
async fn catalog_conditional_install_without_acknowledgement_stays_fenced() {
    use rustbgpd_api::peer_types::{
        ConfigEvent, NamedPolicyDefinition, OwnedCatalogMutationOutcome,
    };

    let mut mgr = test_peer_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    mgr.rib_tx = rib_tx;
    mgr.conditional_advertisements.attachments.insert(
        std::net::IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)).into(),
        vec![Arc::from("backup")],
    );
    let installed = mgr.conditional_advertisements.clone();
    let rib = tokio::spawn(async move {
        let mut installs = 0;
        while let Some(command) = rib_rx.recv().await {
            installs += usize::from(matches!(
                command,
                RibUpdate::InstallConditionalAdvertisements { .. }
            ));
        }
        installs
    });
    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-in".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "permit".to_string(),
                    statements: vec![],
                },
                ack: None,
            },
            None,
        )
        .await;
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "{outcome:?}"
    );
    mgr.conditional_reconcile_pending = true;
    mgr.run_due_reconciles().await;
    assert_eq!(mgr.conditional_advertisements, installed);
    drop(mgr);
    assert_eq!(rib.await.unwrap(), 1, "no reconcile follows the lost reply");
}

/// A fenced manager ignores an expired conditional retry, and so does one with
/// a staged config. Waking for it would keep the owner loop busy, since only a
/// reconcile clears it.
#[tokio::test(start_paused = true)]
async fn an_expired_conditional_retry_does_not_spin_a_fenced_or_staged_owner_loop() {
    struct Woken(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    for staged in [false, true] {
        let mut mgr = test_peer_manager();
        let (_commands, rx) = mpsc::channel(1);
        mgr.rx = rx;
        mgr.conditional_reconcile_fenced = !staged;
        mgr.config_snapshot_staged = staged;
        mgr.conditional_reconcile_retry =
            Some((tokio::time::Instant::now(), Duration::from_secs(1)));
        tokio::time::advance(Duration::from_secs(1)).await;
        let woken = Arc::new(Woken(std::sync::atomic::AtomicBool::new(true)));
        let waker = std::task::Waker::from(Arc::clone(&woken));
        let mut owner = std::pin::pin!(mgr.run());
        let mut idle = false;
        for _ in 0..100 {
            idle = !woken.0.swap(false, std::sync::atomic::Ordering::Relaxed);
            if idle {
                break;
            }
            let polled = owner
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker));
            assert!(polled.is_pending(), "the owner loop ended");
            tokio::task::yield_now().await;
        }
        assert!(idle, "the owner loop never went idle (staged: {staged})");
    }
}

/// A session that answers RFC 9324 re-evaluation requests with `answer` and
/// counts every request and ROUTE-REFRESH it receives.
fn revalidating_peer_handle(
    answer: rustbgpd_transport::ImportRevalidation,
    revalidate: Arc<AtomicU32>,
    route_refresh: Arc<std::sync::Mutex<Vec<(Afi, Safi)>>>,
) -> PeerHandle {
    let (commands, mut receiver) = mpsc::channel(8);
    let session = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::RevalidateImport { reply, .. } => {
                    revalidate.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(answer.clone());
                }
                PeerCommand::SendRouteRefresh {
                    afi, safi, reply, ..
                } => {
                    route_refresh.lock().unwrap().push((afi, safi));
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, session)
}

#[tokio::test]
async fn local_revalidation_refreshes_only_incomplete_sessions() {
    use rustbgpd_transport::ImportRevalidation;

    let mut mgr = test_peer_manager();
    mgr.current_config.rpki = Some(crate::config::RpkiConfig {
        cache_servers: Vec::new(),
        local_revalidation: true,
        rank_by_validation: false,
        max_records_per_cache: None,
        max_records_total: None,
    });
    assert!(mgr.local_revalidation());
    let cases = [
        (
            "10.0.0.31",
            ImportRevalidation::Local {
                refresh_families: Vec::new(),
            },
        ),
        ("10.0.0.32", ImportRevalidation::Incomplete),
        ("10.0.0.33", ImportRevalidation::NotEstablished),
        (
            "10.0.0.34",
            ImportRevalidation::Local {
                refresh_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
            },
        ),
    ];
    let mut observed = Vec::new();
    for (addr, answer) in cases {
        let peer: IpAddr = addr.parse().unwrap();
        let revalidate = Arc::new(AtomicU32::new(0));
        let refresh = Arc::new(std::sync::Mutex::new(Vec::new()));
        insert_test_managed_peer(
            &mut mgr,
            peer,
            revalidating_peer_handle(answer, revalidate.clone(), refresh.clone()),
            false,
        );
        mgr.peers.get_mut(&key(peer)).unwrap().import_policy =
            Some(validation_policy_chain(ImportValidationDependency::Rpki));
        observed.push((revalidate, refresh));
    }

    mgr.revalidate_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(None))
        .await
        .unwrap();

    let refreshes: Vec<Vec<(Afi, Safi)>> = observed
        .iter()
        .map(|(revalidate, refresh)| {
            assert_eq!(revalidate.load(Ordering::SeqCst), 1);
            refresh.lock().unwrap().clone()
        })
        .collect();
    assert_eq!(
        refreshes,
        vec![
            vec![],
            mgr.peers[&key("10.0.0.32".parse().unwrap())]
                .transport_config
                .peer
                .families
                .clone(),
            vec![],
            vec![(Afi::Ipv4, Safi::FlowSpec)],
        ],
        "only the incomplete session (and a non-retained family) is refreshed"
    );
    assert_validation_import_refresh_metric(&mgr, "rpki", "eligible", 4.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "revalidated_locally", 2.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "fallback_refresh", 1.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "refreshed", 2.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "skipped_not_established", 1.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "failed", 0.0);
}

/// An import change whose Route Refresh failed leaves `pending_refresh` set:
/// routes already received were never re-evaluated under the new chain, so
/// the session's retained input is not authoritative for it. A later cache
/// delta must fall back to Route Refresh instead of answering locally. That
/// full refresh discharges the unfired one, so the next delta is local again.
#[tokio::test]
async fn local_revalidation_refreshes_a_peer_with_an_unfired_policy_refresh() {
    use rustbgpd_transport::{ImportRevalidation, PeerCommandError};

    let addr: IpAddr = "10.0.0.41".parse().unwrap();
    let refresh_attempts = Arc::new(AtomicU32::new(0));
    let refreshed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (attempts, sent) = (refresh_attempts.clone(), refreshed.clone());
    let (commands, mut receiver) = mpsc::channel(8);
    let session = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(addr, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh {
                    afi, safi, reply, ..
                } => {
                    // The policy-change refresh fails; later ones are sent.
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        let _ = reply.send(Err(PeerCommandError::NotEstablished));
                    } else {
                        sent.lock().unwrap().push((afi, safi));
                        let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                    }
                }
                PeerCommand::RevalidateImport { reply, .. } => {
                    let _ = reply.send(ImportRevalidation::Local {
                        refresh_families: Vec::new(),
                    });
                }
                _ => {}
            }
        }
        Ok(())
    });
    let mut mgr = live_policy_test_manager();
    mgr.current_config.rpki = Some(crate::config::RpkiConfig {
        cache_servers: Vec::new(),
        local_revalidation: true,
        rank_by_validation: false,
        max_records_per_cache: None,
        max_records_total: None,
    });
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(commands, session),
        false,
    );

    let failed = mgr
        .update_runtime_policies(
            addr,
            Some(validation_policy_chain(ImportValidationDependency::Rpki)),
            None,
        )
        .await;
    assert!(failed.is_err(), "the policy refresh fails: {failed:?}");
    assert!(mgr.peers[&key(addr)].pending_refresh);
    assert!(refreshed.lock().unwrap().is_empty());

    mgr.revalidate_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(None))
        .await
        .unwrap();

    assert_eq!(
        *refreshed.lock().unwrap(),
        mgr.peers[&key(addr)].transport_config.peer.families,
        "the delta falls back to Route Refresh for every family"
    );
    assert_validation_import_refresh_metric(&mgr, "rpki", "revalidated_locally", 0.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "fallback_refresh", 1.0);
    assert!(!mgr.peers[&key(addr)].pending_refresh);

    mgr.revalidate_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(None))
        .await
        .unwrap();

    assert_eq!(
        *refreshed.lock().unwrap(),
        mgr.peers[&key(addr)].transport_config.peer.families,
        "the second delta sends no ROUTE-REFRESH"
    );
    assert_validation_import_refresh_metric(&mgr, "rpki", "revalidated_locally", 1.0);
    assert_validation_import_refresh_metric(&mgr, "rpki", "fallback_refresh", 1.0);
}

#[tokio::test]
async fn validation_changes_use_kept_input_even_without_local_revalidation() {
    use rustbgpd_transport::{ImportRevalidation, ValidationDelta};

    for delta in [ValidationDelta::Rpki(None), ValidationDelta::Aspa(None)] {
        let mut mgr = test_peer_manager();
        assert!(!mgr.local_revalidation());
        let retained = "10.0.0.61".parse().unwrap();
        let normal = "10.0.0.62".parse().unwrap();
        let local = Arc::new(AtomicU32::new(0));
        let refresh = Arc::new(std::sync::Mutex::new(Vec::new()));
        let remote = Arc::new(FakePeerCounters::default());
        insert_test_managed_peer(
            &mut mgr,
            retained,
            revalidating_peer_handle(
                ImportRevalidation::Local {
                    refresh_families: vec![],
                },
                local.clone(),
                refresh.clone(),
            ),
            false,
        );
        insert_test_managed_peer(
            &mut mgr,
            normal,
            fake_peer_handle(normal, SessionState::Established, None, remote.clone()),
            false,
        );
        let dependency = match delta {
            ValidationDelta::Rpki(_) => ImportValidationDependency::Rpki,
            ValidationDelta::Aspa(_) => ImportValidationDependency::Aspa,
        };
        for addr in [retained, normal] {
            let managed = mgr.peers.get_mut(&key(addr)).unwrap();
            managed.import_policy = Some(validation_policy_chain(dependency));
            managed.transport_config.peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
            managed.transport_config.retain_pre_policy = addr == retained;
        }
        let (reply, response) = oneshot::channel();
        let _ = Box::pin(mgr.dispatch_command(
            PeerManagerCommand::SoftResetImportValidationDependents { delta, reply },
        ))
        .await;
        response.await.unwrap().unwrap();
        assert_eq!(local.load(Ordering::SeqCst), 1, "{dependency:?}");
        assert!(refresh.lock().unwrap().is_empty());
        assert_eq!(remote.query_state.load(Ordering::SeqCst), 1);
        assert_eq!(remote.route_refresh.load(Ordering::SeqCst), 1);
    }
}

/// A chain edit for one of two neighbors that share a link-local address
/// re-evaluates that neighbor only: the sibling's pending refresh is left
/// for its own next policy call.
#[tokio::test]
async fn neighbor_chain_edit_leaves_same_address_sibling_untouched() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};

    let mut mgr = test_peer_manager();
    mgr.current_config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.f]
default_action = "permit"

[[neighbors]]
address = "fe80::5"
interface = "lo"
remote_asn = 65002

[[neighbors]]
address = "fe80::5"
interface = "rbgp-missing"
remote_asn = 65002
"#,
    );
    let address: IpAddr = "fe80::5".parse().unwrap();
    for (interface, scope_id, session_id) in [("lo", 1, 7), ("rbgp-missing", 42, 8)] {
        insert_test_scoped_managed_peer(
            &mut mgr,
            address,
            interface,
            scope_id,
            session_id,
            acking_policy_handle(address, SessionState::Established),
        );
    }
    let sibling = scoped_key(address, "rbgp-missing");
    mgr.peers.get_mut(&sibling).unwrap().pending_refresh = true;

    let (reply, response) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
            mutation: OwnedCatalogMutation::SetNeighborImportChain {
                address,
                interface: Some("lo".to_string()),
                policy_names: vec!["f".to_string()],
            },
            reply,
        }),
    )
    .await;
    let outcome = response.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    assert!(
        mgr.peers[&scoped_key(address, "lo")]
            .import_policy
            .is_some(),
        "the selected neighbor installs the chain"
    );
    assert!(mgr.peers[&sibling].import_policy.is_none());
    assert!(
        mgr.peers[&sibling].pending_refresh,
        "the sibling is not re-evaluated"
    );
}

#[test]
fn split_policy_batch_groups_follow_first_member_and_ungrouped_last() {
    use crate::peer_manager::PeerManager;

    let labels = vec![
        "group:2".to_string(),
        "group:1".to_string(),
        "group:2".to_string(),
        "policy_peer_context".to_string(),
        "group:1".to_string(),
        String::new(),
    ];
    assert_eq!(
        PeerManager::planned_update_group_batches(6, Some(&labels)),
        vec![vec![0, 2], vec![1, 4], vec![3, 5]]
    );
    assert_eq!(
        PeerManager::planned_update_group_batches(3, None),
        vec![vec![0, 1, 2]]
    );
    assert_eq!(
        PeerManager::planned_update_group_batches(3, Some(&labels[..2])),
        vec![vec![0, 1, 2]]
    );
}

#[tokio::test]
async fn rfc8212_presence_change_rejects_retained_stale_routes() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
    for gone in [true, false] {
        let (mut mgr, rib_rx) = rfc8212_status_manager();
        let rib = spawn_rfc8212_rib_stub(rib_rx, 3);
        let handle = if gone {
            closed_peer_handle()
        } else {
            acking_policy_handle(addr, SessionState::Idle)
        };
        insert_test_managed_peer(&mut mgr, addr, handle, false);
        let failure = mgr
            .qualify_rfc8212_import_transition(
                &key(addr),
                None,
                OperatorReadAdmission::Served,
                None,
            )
            .await
            .expect_err("retained stale routes block the presence change");
        let message = failure.to_string();
        // Retention can last for days, so only the ending session is a retry.
        assert_eq!(
            matches!(
                failure.into_refusal(),
                rustbgpd_api::peer_types::PeerLifecycleError::Unavailable(_)
            ),
            gone
        );
        if gone {
            assert!(
                message.contains("session is gone while the RIB retains 3 stale route(s)"),
                "{message}"
            );
        } else {
            assert!(
                message.contains("still retains 3 graceful-restart or long-lived-graceful-restart"),
                "{message}"
            );
        }
        drop(mgr);
        rib.await.unwrap();
    }
}

#[tokio::test]
async fn a_policy_named_like_an_rpol_policy_is_refused_without_effect() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;
    let (mut mgr, drainer) = policy_batch_manager(load_test_config(toml));
    mgr.current_config.policy.rpol = chain_budget_registry("policy p {}");
    let before = mgr.current_config.clone();

    let collision = mgr
        .apply_policy_changes_owned(vec![("p".to_string(), prepend_definition(1))])
        .await;
    assert!(
        matches!(
            &collision,
            OwnedCatalogMutationOutcome::RejectedNoEffect(
                CatalogMutationError::FailedPrecondition(message)
            ) if message.contains("share one namespace")
        ),
        "{collision:?}"
    );
    assert_eq!(mgr.current_config, before);
    drop(mgr);
    drainer.await.unwrap();
}
