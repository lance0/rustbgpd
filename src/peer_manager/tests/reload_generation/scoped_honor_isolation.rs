use super::*;
use rustbgpd_api::peer_types::{
    CatalogMutationError, OwnedCatalogMutation, OwnedCatalogMutationOutcome, PolicyChainAssignment,
};

const FIRST: &str = "10.0.0.2";
const SECOND: &str = "10.0.0.3";

fn baseline() -> Config {
    use std::fmt::Write as _;

    let mut text = String::from(
        "[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\nhonor_blackhole=false\n[global.telemetry]\nlog_format='json'\n",
    );
    for (name, med) in [
        ("committed", 10),
        ("working", 30),
        ("unchanged", 22),
        ("inbound", 11),
        ("spare", 40),
    ] {
        writeln!(text, "[policy.definitions.{name}]\ndefault_action='permit'\n[[policy.definitions.{name}.statements]]\naction='permit'\nmatch_as_path_length_ge=0\nset_med={med}").unwrap();
    }
    writeln!(text, "[policy.conditional_advertisements.backup]\nadvertise_policy='unchanged'\nadvertise_if='absent'\ncondition_prefixes=['0.0.0.0/0']").unwrap();
    for (ip, export, extras) in [
        (FIRST, "committed", "conditional_advertisements=['backup']"),
        (SECOND, "unchanged", ""),
    ] {
        writeln!(text, "[[neighbors]]\naddress='{ip}'\nremote_asn=65002\nimport_policy_chain=['inbound']\nexport_policy_chain=['{export}']\n{extras}").unwrap();
    }
    load_test_config(&text)
}

async fn neighbor_assignment(mgr: &mut PeerManager, ip: &str) -> PolicyChainAssignment {
    let (reply, received) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::GetNeighborPolicyChains {
            peer: key(ip.parse().unwrap()),
            reply,
        }),
    )
    .await;
    received.await.unwrap().unwrap()
}

async fn delete_policy(mgr: &mut PeerManager, name: &str) -> OwnedCatalogMutationOutcome {
    let (reply, received) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
            mutation: OwnedCatalogMutation::DeletePolicy { name: name.into() },
            reply,
        }),
    )
    .await;
    received.await.unwrap()
}

fn assert_installed(harness: &GenerationHarness, first_export: u32) {
    assert_eq!(harness.mgr.peers.len(), 2);
    for (ip, export) in [(FIRST, first_export), (SECOND, 22)] {
        let peer = &harness.mgr.peers[&key(ip.parse().unwrap())];
        for (chain, med) in [(&peer.import_policy, 11), (&peer.export_policy, export)] {
            let result = chain.as_ref().unwrap().evaluate(&sample_route());
            assert_eq!(result.action, PolicyAction::Permit);
            assert_eq!(result.modifications.set_med, Some(med));
        }
    }
}

async fn check_catalog(harness: &mut GenerationHarness) {
    let prior = harness.mgr.current_config.clone();
    let mut events = harness.mgr.policy_events_tx.subscribe();
    assert_installed(harness, 10);
    assert_eq!(
        attachment_semantics(&harness.mgr.conditional_advertisements),
        ["10.0.0.2=absent"]
    );
    let blocked = delete_policy(&mut harness.mgr, "committed").await;
    let OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::StillReferenced {
        kind,
        name,
        references,
    }) = blocked
    else {
        panic!("expected the committed neighbor reference, got {blocked:?}");
    };
    assert_eq!(kind, "policy");
    assert_eq!(name, "committed");
    assert_eq!(references, ["neighbor 10.0.0.2 export_policy_chain"]);
    assert_eq!(harness.mgr.current_config, prior);
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    let mut projected = prior;
    projected.policy.definitions.remove("spare").unwrap();
    let deleted = delete_policy(&mut harness.mgr, "spare").await;
    assert!(
        matches!(deleted, OwnedCatalogMutationOutcome::Success),
        "{deleted:?}"
    );
    let event = events
        .try_recv()
        .expect("committed catalog mutation emits an event");
    assert_eq!(event.operation, "delete");
    assert_eq!(event.target_type, "policy");
    assert_eq!(event.target, "spare");
    assert_eq!(event.affected_peer_count, 0, "spare has no users");
    assert_eq!(harness.mgr.current_config, projected);
    assert_installed(harness, 10);
    for (ip, expected) in [(FIRST, "committed"), (SECOND, "unchanged")] {
        let assignment = neighbor_assignment(&mut harness.mgr, ip).await;
        assert_eq!(assignment.import_policy_names, ["inbound"]);
        assert_eq!(assignment.export_policy_names, [expected]);
    }
    assert_eq!(
        attachment_semantics(&harness.mgr.conditional_advertisements),
        ["10.0.0.2=absent"]
    );
}

#[tokio::test]
async fn unused_catalog_deletion_preserves_hot_permit_identity() {
    use crate::policy_admin::CatalogKind;
    use crate::reload::scoped_honor::delete_once;
    use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;

    let mut working = baseline();
    let mut harness = GenerationHarness::new(&working);
    assert_installed(&harness, 10);
    working.neighbors[0].export_policy_chain = vec!["working".into()];
    let row = working
        .resolve_neighbor_hot_fields(&working.neighbors[0])
        .unwrap();
    let config = PeerManager::peer_manager_config_from_resolved(row, false);
    let (reply, rx) = oneshot::channel();
    let _ = Box::pin(
        harness
            .mgr
            .dispatch_command(PeerManagerCommand::HotUpdatePeer { config, reply }),
    )
    .await;
    let result = rx.await.unwrap();
    assert!(
        matches!(result, OwnedHotUpdatePeerOutcome::Success { .. }),
        "{result:?}"
    );
    assert_installed(&harness, 30);

    // Step 7, unlike ordinary name-only CRUD, carries the acknowledged rows.
    let mut events = harness.mgr.policy_events_tx.subscribe();
    let deleted = Box::pin(delete_once(
        &mut working,
        CatalogKind::Policy,
        "spare",
        async |input| Box::pin(harness.mgr.sequential_catalog_delete(input)).await,
    ))
    .await
    .unwrap();
    assert_installed(&harness, 30);

    let blocked = Box::pin(delete_once(
        &mut working,
        CatalogKind::Policy,
        "working",
        async |input| Box::pin(harness.mgr.sequential_catalog_delete(input)).await,
    ))
    .await
    .unwrap_err();
    assert!(
        blocked.contains(
            "policy working is still referenced by neighbor 10.0.0.2 export_policy_chain"
        )
    );
    let obsolete = Box::pin(delete_once(
        &mut working,
        CatalogKind::Policy,
        "committed",
        async |input| Box::pin(harness.mgr.sequential_catalog_delete(input)).await,
    ))
    .await
    .unwrap();
    assert_installed(&harness, 30);
    let published = neighbor_assignment(&mut harness.mgr, FIRST).await;
    assert_eq!(published.export_policy_names, ["committed"]);
    for policy in ["spare", "committed"] {
        assert!(get_policy_exists(&mut harness.mgr, policy).await);
    }
    assert!(matches!(
        delete_policy(&mut harness.mgr, "committed").await,
        OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::StillReferenced { .. })
    ));
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    harness
        .mgr
        .adopt_sighup_catalog(working, vec![deleted, obsolete]);
    for name in ["spare", "committed"] {
        let event = events.try_recv().unwrap();
        assert_eq!(
            (
                event.target.as_str(),
                event.operation,
                event.affected_peer_count
            ),
            (name, "delete", 0)
        );
        assert!(!get_policy_exists(&mut harness.mgr, name).await);
    }
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(get_policy_exists(&mut harness.mgr, "working").await);
    harness.shutdown().await;
}

async fn get_policy_exists(mgr: &mut PeerManager, name: &str) -> bool {
    let (reply, received) = oneshot::channel();
    let _ = Box::pin(mgr.dispatch_command(PeerManagerCommand::GetPolicy {
        name: name.into(),
        reply,
    }))
    .await;
    received.await.unwrap().is_some()
}

#[tokio::test]
async fn no_honor_catalog_keeps_referenced_policy_and_deletes_only_spare() {
    let mut harness = GenerationHarness::new(&baseline());
    check_catalog(&mut harness).await;
    harness.shutdown().await;
}

mod scoped_request {
    use super::*;
    use crate::reload::scoped_honor_rows_for_test;
    use rustbgpd_api::peer_types::SequentialHonor;

    async fn honor(mgr: &mut PeerManager, working: &Config, enabled: bool) {
        let (reply, received) = oneshot::channel();
        let _ = Box::pin(mgr.dispatch_command(PeerManagerCommand::SequentialHonor {
            setting: SequentialHonor::Blackhole(enabled),
            rows: Box::new(scoped_honor_rows_for_test(working)),
            reply,
        }))
        .await;
        received.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn catalog_after_scoped_redrive_has_equal_entering_state() {
        let prior = baseline();
        let mut harness = GenerationHarness::new(&prior);
        honor(&mut harness.mgr, &prior, false).await;
        assert_eq!(harness.mgr.current_config, prior);
        check_catalog(&mut harness).await;
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn scoped_policy_inputs_stay_private_across_maintenance_and_publication() {
        let mut prior = baseline();
        prior.bfd_profiles.push(crate::config::BfdProfileConfig {
            name: "fast".into(),
            min_tx_interval: 300,
            min_rx_interval: 300,
            multiplier: 3,
        });
        prior.neighbors[0].bfd = Some(crate::config::BfdConfig {
            profile: "fast".into(),
            enabled: true,
            strict: false,
            multihop: false,
        });
        let mut harness = GenerationHarness::new(&prior);
        let desired = crate::bfd_runtime::BfdRuntimeConfig::from_config(&prior).unwrap();
        assert_eq!(desired.sessions.len(), 1);
        assert_eq!(desired.sessions[0].peer, FIRST.parse::<IpAddr>().unwrap());
        let configured = desired
            .sessions
            .iter()
            .cloned()
            .map(|p| (p.peer, p))
            .collect();
        let (desired_tx, desired_rx) = tokio::sync::watch::channel(desired.clone());
        let (_states, states_rx) = crate::bfd_runtime::state_change_channel();
        harness.mgr = harness
            .mgr
            .with_bfd_coupling(desired_tx, states_rx, configured);
        let gates = harness.mgr.conditional_advertisements.clone();
        assert_eq!(attachment_semantics(&gates), ["10.0.0.2=absent"]);
        let before = neighbor_assignment(&mut harness.mgr, FIRST).await;
        assert_eq!(before.export_policy_names, ["committed"]);
        assert_installed(&harness, 10);

        let mut working = prior.clone();
        working.neighbors[0].export_policy_chain = vec!["working".into()];
        honor(&mut harness.mgr, &working, true).await;
        assert_installed(&harness, 30);
        assert!(harness.mgr.current_config.global.honor_blackhole);
        assert!(harness.mgr.conditional_reconcile_pending);
        harness.mgr.run_due_reconciles().await;
        assert!(!harness.mgr.conditional_reconcile_pending);
        let after = neighbor_assignment(&mut harness.mgr, FIRST).await;
        assert_eq!(
            after.export_policy_names, before.export_policy_names,
            "a subsequent read after maintenance must still see the committed assignment"
        );
        assert_eq!(harness.mgr.current_config.neighbors, prior.neighbors);
        assert_eq!(harness.mgr.conditional_advertisements, gates);
        assert_eq!(*desired_rx.borrow(), desired);
        assert_eq!(
            harness.mgr.bfd_coupling.as_ref().unwrap().configured[&desired.sessions[0].peer],
            desired.sessions[0]
        );
        assert_installed(&harness, 30);

        working.global.honor_blackhole = true;
        harness.mgr.replace_current_config(working);
        let published = neighbor_assignment(&mut harness.mgr, FIRST).await;
        assert_eq!(published.export_policy_names, ["working"]);
        harness.shutdown().await;
    }
}
