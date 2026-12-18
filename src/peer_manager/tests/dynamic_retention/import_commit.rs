use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use rustbgpd_api::peer_types::{ConfigEvent, OwnedCatalogMutationOutcome};

const CONFIG: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[peer_groups.ix-members]
import_policy_chain = ["filter"]
[peer_groups.other]
import_policy_chain = ["unrelated"]
[policy.definitions.filter]
default_action = "permit"
[policy.definitions.unrelated]
default_action = "permit"
[policy.definitions.block]
default_action = "deny"
[[dynamic_neighbors]]
prefix = "127.0.0.9/32"
peer_group = "ix-members"
remote_asn = 0
[[dynamic_neighbors]]
prefix = "127.0.0.10/32"
peer_group = "other"
remote_asn = 65002
"#;

fn tightened() -> String {
    CONFIG.replacen("\"permit\"", "\"deny\"", 1)
}

async fn keep(mgr: &mut PeerManager, address: IpAddr, octet: u8) -> PeerId {
    let before = loc_rib_count(&mgr.rib_tx).await;
    let mut client = accept_at(mgr, address).await;
    establish_restarting_at(mgr, &mut client, address).await;
    let peer = mgr.rib_peer_of(&key(address));
    announce_burst(&mut client, octet, 1).await;
    until_retention(&mgr.rib_tx, peer, |rows, _| rows == before + 1).await;
    drop(client);
    wait_until_member_at_leaves(mgr, address).await;
    assert!(mgr.retained_dynamic[&key(address)].theirs);
    until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
    peer
}

async fn fixture() -> (PeerManager, PeerId, tokio::task::JoinHandle<()>) {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(CONFIG));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let peer = keep(&mut mgr, MEMBER, 1).await;
    (mgr, peer, rib)
}

async fn reload(mgr: &mut PeerManager, candidate: Config) {
    let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(mgr.apply_reload_generation(
        candidate,
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn reload_only_withdraws_the_changed_ranges_routes() {
    let (mut mgr, peer, rib) = fixture().await;
    let other = keep(&mut mgr, "127.0.0.10".parse().unwrap(), 2).await;
    let prior = retention(&mgr.rib_tx, other).await;
    assert!(prior.next_deadline.is_some());
    reload(&mut mgr, load_test_config(&tightened())).await;
    let after = retention(&mgr.rib_tx, other).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, prior.next_deadline);
    assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&mgr.rib_tx).await, 1);
    rib.abort();
}

mod datasets;
mod queued;

#[tokio::test]
async fn peer_group_hot_edit_with_no_static_members_ends_retention() {
    let (mut mgr, peer, rib) = fixture().await;
    let mut definition = crate::policy_admin::config_peer_group_to_api(
        &mgr.current_config.peer_groups["ix-members"],
    );
    definition.import_policy_chain = vec!["block".to_string()];
    let event = ConfigEvent::SetPeerGroup {
        name: "ix-members".into(),
        definition,
        ack: None,
    };
    let outcome = Box::pin(mgr.apply_peer_group_change_owned(event, vec![])).await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&mgr.rib_tx).await, 0);
    rib.abort();
}

async fn transaction(persist: bool) {
    let (mut mgr, peer, rib) = fixture().await;
    let rib_tx = mgr.rib_tx.clone();
    let before = retention(&rib_tx, peer).await;
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    crate::config_transaction_control::apply_live_policy_test_transaction(
        tx.clone(),
        internal,
        tier_authorized_uds_test_config(&tightened()),
        persist,
    )
    .await;
    let after = retention(&rib_tx, peer).await;
    assert_eq!(after.stale_routes, usize::from(!persist));
    assert_eq!(loc_rib_count(&rib_tx).await, usize::from(!persist));
    if !persist {
        assert_eq!(after.next_deadline, before.next_deadline);
    }
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn transaction_withdraws_at_commit() {
    transaction(true).await;
}

#[tokio::test]
async fn failed_transaction_preserves_retention_and_deadline() {
    transaction(false).await;
}

#[tokio::test]
async fn reconnect_before_open_still_purges_the_previous_registration() {
    let (mut mgr, peer, rib) = fixture().await;
    let _client = accept(&mut mgr).await;
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), PeerId::UNASSIGNED);
    reload(&mut mgr, load_test_config(&tightened())).await;
    assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&mgr.rib_tx).await, 0);
    rib.abort();
}

#[tokio::test]
async fn reconnect_registering_before_commit_keeps_its_fresh_route() {
    for disconnect in [false, true] {
        let (mut mgr, peer, rib) = fixture().await;
        let mut client = accept(&mut mgr).await;
        // The reconnect was admitted before staging. Its OPEN and routes can
        // race the persist acknowledgement after it takes the new chain.
        mgr.config_snapshot_staged = true;
        let candidate = CONFIG.replace("chain = [\"filter\"]", "chain = [\"unrelated\"]");
        reload(&mut mgr, load_test_config(&candidate)).await;
        assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 1);
        establish_restarting(&mut mgr, &mut client).await;
        assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
        announce_burst(&mut client, 1, 1).await;
        until_retention(&mgr.rib_tx, peer, |n, r| n == 1 && r.stale_routes == 0).await;
        if disconnect {
            drop(client);
            wait_until_member_leaves(&mut mgr).await;
            until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
        }
        mgr.config_snapshot_staged = false;
        mgr.commit_import_retention().await.unwrap();
        assert_eq!(loc_rib_count(&mgr.rib_tx).await, 1);
        assert_eq!(
            retention(&mgr.rib_tx, peer).await.stale_routes,
            usize::from(disconnect)
        );
        rib.abort();
    }
}

#[tokio::test]
async fn commit_keeps_only_the_new_prefix_even_after_a_second_disconnect() {
    for (eor, disconnect) in [(false, false), (false, true), (true, true)] {
        reconnect_before_commit(eor, disconnect).await;
    }
}

async fn reconnect_before_commit(eor: bool, disconnect: bool) {
    use rustbgpd_wire::{Ipv4UnicastMode, UpdateMessage};
    let (mut mgr, peer, rib) = fixture().await;
    let mut client = accept(&mut mgr).await;
    mgr.config_snapshot_staged = true;
    let candidate = tightened().replace(
        "[policy.definitions.filter]\ndefault_action = \"deny\"",
        "[policy.definitions.filter]\ndefault_action = \"deny\"\n[[policy.definitions.filter.statements]]\naction = \"permit\"\nprefix = \"10.2.0.0/24\"",
    );
    reload(&mut mgr, load_test_config(&candidate)).await;
    establish_restarting(&mut mgr, &mut client).await;
    announce_burst(&mut client, 2, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, r| n == 2 && r.stale_routes == 1).await;
    if eor {
        let message = Message::Update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        ));
        super::super::collision::send_bgp_message(&mut client, &message).await;
        until_retention(&mgr.rib_tx, peer, |n, r| n == 1 && r.stale_routes == 0).await;
    }
    if disconnect {
        drop(client);
        wait_until_member_leaves(&mut mgr).await;
        until_retention(&mgr.rib_tx, peer, |_, r| {
            r.stale_routes == if eor { 1 } else { 2 }
        })
        .await;
    }
    let before = retention(&mgr.rib_tx, peer).await;
    mgr.config_snapshot_staged = false;
    mgr.commit_import_retention().await.unwrap();
    let after = retention(&mgr.rib_tx, peer).await;
    assert_eq!(after.stale_routes, usize::from(disconnect));
    if disconnect {
        assert_eq!(after.next_deadline, before.next_deadline);
    }
    let (reply, response) = oneshot::channel();
    mgr.rib_tx
        .send(RibUpdate::QueryBestRoutes {
            deadline: tokio::time::Instant::now() + Duration::from_secs(5),
            reply,
        })
        .await
        .unwrap();
    let best = response.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix.to_string(), "10.2.0.0/24");
    rib.abort();
}

#[tokio::test]
async fn retirement_between_stage_and_apply_waits_for_publication() {
    for commit in [false, true] {
        let (mut mgr, _, rib) = manager_with_rib();
        mgr.replace_current_config(load_test_config(CONFIG));
        mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
        let mut client = accept(&mut mgr).await;
        establish_restarting(&mut mgr, &mut client).await;
        let peer = mgr.rib_peer_of(&key(MEMBER));
        announce_burst(&mut client, 1, 1).await;
        until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;

        let previous = mgr.replace_current_config(load_test_config(&tightened()));
        mgr.claim_retained_dynamic_imports(&previous, true, &[]);
        mgr.config_snapshot_staged = true;
        drop(client);
        wait_until_member_leaves(&mut mgr).await;
        let (_, before) = until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
        let targets = vec![DynamicRangeTarget {
            addr: MEMBER,
            prefix_len: 32,
            peer_group: "ix-members".into(),
        }];
        Box::pin(mgr.apply_policy_impact_snapshot(vec![], targets))
            .await
            .unwrap();
        assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 1);
        mgr.config_snapshot_staged = false;
        if commit {
            mgr.commit_import_retention().await.unwrap();
        } else {
            mgr.replace_current_config(previous);
            mgr.discard_pending_import_retention();
            // A later commit must not resurrect the discarded claim.
            mgr.commit_import_retention().await.unwrap();
            assert_eq!(
                retention(&mgr.rib_tx, peer).await.next_deadline,
                before.next_deadline
            );
        }
        assert_eq!(loc_rib_count(&mgr.rib_tx).await, usize::from(!commit));
        rib.abort();
    }
}

#[tokio::test]
async fn an_unconfirmed_end_is_retried_without_widening_the_watermark() {
    let (mut mgr, peer, rib) = fixture().await;
    let through = mgr.retained_dynamic[&key(MEMBER)].last_session.unwrap();
    mgr.config_snapshot_staged = true;
    reload(&mut mgr, load_test_config(&tightened())).await;
    mgr.config_snapshot_staged = false;
    let real = mgr.rib_tx.clone();
    let mut held = hold_rib(&mut mgr);
    for unproven in [true, false] {
        let mut commit = Box::pin(mgr.commit_import_retention());
        let update = tokio::select! {
            result = &mut commit => panic!("commit before acknowledgement: {result:?}"),
            update = held.recv() => update.unwrap(),
        };
        let RibUpdate::EndRetainedThrough {
            peer: target,
            through: bound,
            reply,
        } = update
        else {
            panic!("expected a selective retention end");
        };
        assert_eq!((target, bound), (peer, through));
        if unproven {
            reply.send(rustbgpd_rib::RetainedEnd::Unproven).unwrap();
        } else {
            drop(reply);
        }
        let failure = commit.await.unwrap_err();
        assert!(matches!(
            failure.kind,
            super::super::super::policy::PolicySnapshotFailureKind::CompensationAmbiguous
        ));
        assert_eq!(retention(&real, peer).await.stale_routes, 1);
        mgr.discard_pending_import_retention();
    }
    mgr.rib_tx = real;
    mgr.commit_import_retention().await.unwrap();
    assert_eq!(loc_rib_count(&mgr.rib_tx).await, 0);
    rib.abort();
}

#[tokio::test]
async fn the_commit_follows_the_retired_sessions_last_fleet_rows() {
    let (mut mgr, tx, rib, held, peer) = member_with_held_end().await;
    mgr.config_snapshot_staged = true;
    mgr.set_honor_blackhole(true, None).await.unwrap();
    mgr.config_snapshot_staged = false;
    let mut commit = Box::pin(mgr.commit_import_retention());
    assert!(futures::poll!(&mut commit).is_pending());
    assert_eq!(loc_rib_count(&tx).await, 1);
    drop(held);
    commit.await.unwrap();
    until_retention(&tx, peer, |n, r| n == 0 && r.stale_routes == 0).await;
    rib.abort();
}

#[tokio::test]
async fn changing_a_local_as_range_to_accept_any_requires_external_import() {
    let (mut mgr, _, rib) = manager_with_rib();
    let mut initial = load_test_config(
        &CONFIG
            .replace("remote_asn = 0", "remote_asn = 65001")
            .replace("import_policy_chain = [\"filter\"]", ""),
    );
    initial.global.ebgp_requires_policy = Some(true);
    mgr.replace_current_config(initial);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    establish_with_open(&mut mgr, &mut client, MEMBER, restarting_open(65001)).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut client, 1, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
    drop(client);
    wait_until_member_leaves(&mut mgr).await;
    until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
    let mut desired = load_test_config(&CONFIG.replace("import_policy_chain = [\"filter\"]", ""));
    desired.global.ebgp_requires_policy = Some(true);
    desired.validate_structure().unwrap();
    let real = mgr.rib_tx.clone();
    let (_tx, rx) = mpsc::channel(1);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let (ack, done) = oneshot::channel();
    internal
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(desired),
            deletions: vec![],
            ack: Some(ack),
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    assert_eq!(retention(&real, peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&real).await, 0);
    actor.abort();
    rib.abort();
}

#[tokio::test]
async fn live_member_retiring_after_apply_still_owes_its_purge_at_commit() {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(CONFIG));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    let mut open = restarting_open(MEMBER_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut client, 1, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
    mgr.config_snapshot_staged = true;
    reload(&mut mgr, load_test_config(&tightened())).await;
    drop(client);
    wait_until_member_leaves(&mut mgr).await;
    until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
    mgr.config_snapshot_staged = false;
    mgr.commit_import_retention().await.unwrap();
    assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 0);
    rib.abort();
}

#[tokio::test]
async fn returning_member_gets_the_new_chain() {
    let (mut mgr, _, rib) = fixture().await;
    reload(&mut mgr, load_test_config(&tightened())).await;
    let _client = accept(&mut mgr).await;
    let policy = mgr.peers[&key(MEMBER)].import_policy.as_ref().unwrap();
    assert_eq!(
        policy.policies[0].policy.default_action,
        rustbgpd_policy::PolicyAction::Deny
    );
    rib.abort();
}

#[tokio::test]
async fn wildcard_accept_installs_the_external_honor_tail_before_learning_the_local_asn() {
    let (mut mgr, real, rib) = manager_with_rib();
    let mut initial = load_test_config(CONFIG);
    initial.global.honor_blackhole = true;
    let local = initial.global.asn;
    let at_accept = initial
        .retained_dynamic_import(MEMBER, 0, "ix-members")
        .unwrap();
    assert_ne!(
        initial
            .retained_dynamic_import(MEMBER, local, "ix-members")
            .unwrap(),
        at_accept
    );
    mgr.replace_current_config(initial);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    establish_with_open(&mut mgr, &mut client, MEMBER, restarting_open(local)).await;
    let managed = &mgr.peers[&key(MEMBER)];
    assert_eq!(managed.remote_asn, local);
    assert_eq!(managed.import_policy, at_accept);
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut client, 1, 1).await;
    until_retention(&real, peer, |n, _| n == 1).await;
    drop(client);
    wait_until_member_leaves(&mut mgr).await;
    until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
    mgr.set_honor_blackhole(false, None).await.unwrap();
    assert_eq!(loc_rib_count(&real).await, 0);
    rib.abort();
}

#[tokio::test]
async fn sequential_honor_reload_ends_the_down_members_retention() {
    for graceful in [true, false] {
        Box::pin(honor_reload(graceful, false)).await;
    }
}

#[tokio::test]
async fn sequential_honor_reload_fences_a_lost_withdrawal_reply() {
    for graceful in [true, false] {
        Box::pin(honor_reload(graceful, true)).await;
    }
}

async fn honor_reload(graceful: bool, lose_reply: bool) {
    use crate::config::AcceptedConfigSnapshot;
    use crate::reload::{self, SighupCompletion, SighupReloadOutcome, SighupReloadPlan};

    let (mut mgr, peer, rib) = fixture().await;
    let real = mgr.rib_tx.clone();
    let mut held = hold_rib(&mut mgr);
    let initial = mgr.current_config.clone();
    let mut desired = initial.clone();
    if graceful {
        desired.global.honor_graceful_shutdown = !initial.global.honor_graceful_shutdown;
    } else {
        desired.global.honor_blackhole = !initial.global.honor_blackhole;
    }
    let (tx, mut rx) = mpsc::channel(1);
    let apply = async move {
        reload::reload_config_with_tcp_ao(
            SighupReloadPlan {
                baseline_runtime: initial.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                honor_redrive: reload::HonorRedrive::default(),
                running_cluster_id: None,
            },
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &tx,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
    };
    let serve = async {
        let cmd = rx.recv().await.unwrap();
        assert!(matches!(cmd, PeerManagerCommand::SequentialHonor { .. }));
        assert!(mgr.dispatch_command(cmd).await.is_continue());
    };
    let withdrawal = async {
        let update = held.recv().await.unwrap();
        assert!(matches!(update, RibUpdate::EndRetainedThrough { .. }));
        if !lose_reply {
            real.send(update).await.unwrap();
        }
    };
    let (outcome, (), ()) = tokio::join!(apply, serve, withdrawal);
    if lose_reply {
        assert!(matches!(
            outcome,
            SighupReloadOutcome::RecoveryFenced { .. }
        ));
        assert_eq!(retention(&real, peer).await.stale_routes, 1);
        mgr.rib_tx.clone_from(&real);
        mgr.commit_import_retention().await.unwrap();
    } else {
        let SighupReloadOutcome::Acknowledged(result) = outcome else {
            panic!("honor change not acknowledged")
        };
        assert!(matches!(result.completion, SighupCompletion::Complete));
    }
    assert_eq!(retention(&real, peer).await.stale_routes, 0);
    rib.abort();
}

#[tokio::test]
async fn a_pending_honor_edit_waits_for_the_outer_boundary() {
    for staged in [true, false] {
        let (mut mgr, peer, rib) = fixture().await;
        if staged {
            mgr.config_snapshot_staged = true;
        } else {
            mgr.begin_import_retention_scope();
        }
        assert!(mgr.set_honor_graceful_shutdown(true, None).await.is_ok());
        assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 1);
        if staged {
            mgr.config_snapshot_staged = false;
            mgr.commit_import_retention().await.unwrap();
        } else {
            mgr.end_import_retention_scope(true).await.unwrap();
        }
        assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 0);
        rib.abort();
    }
}

fn rpol_set(name: &str, src: &str) -> rustbgpd_policy::rpol::RpolPolicySet {
    let file = std::sync::Arc::new(rustbgpd_policy::rpol::RpolFile::parse(src).expect("clean"));
    let mut set = rustbgpd_policy::rpol::RpolPolicySet::default();
    set.policies.insert(
        name.into(),
        rustbgpd_policy::rpol::RpolPolicyEntry {
            file,
            params: 0,
            path: "x.rpol".into(),
        },
    );
    set
}

#[tokio::test]
async fn sequential_toml_delete_activates_the_new_rpol_filter() {
    let (mut mgr, peer, rib) = fixture().await;
    let out = mgr
        .sync_rpol_policies_owned(
            vec!["x.rpol".into()],
            rpol_set("filter", "policy filter { term all { reject } }"),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        )
        .await;
    assert!(
        matches!(out, OwnedCatalogMutationOutcome::Success),
        "{out:?}"
    );
    assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 1);
    let (out, _) = mgr
        .sequential_catalog_delete(crate::peer_manager::SequentialDeleteInput::Policies {
            rows: std::collections::BTreeMap::default(),
            removed_groups: std::sync::Arc::default(),
            removed_policy: Some("filter".into()),
        })
        .await;
    assert!(
        matches!(out, OwnedCatalogMutationOutcome::Success),
        "{out:?}"
    );
    assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 0);
    rib.abort();
}

#[test]
fn retained_import_follows_inline_override_honor_and_missing_policy_rules() {
    let mut config = load_test_config(&CONFIG.replace(
        "import_policy_chain = [\"filter\"]",
        "[[peer_groups.ix-members.import_policy]]\naction = \"permit\"\nprefix = \"0.0.0.0/0\"\nle = 32",
    ));
    config.global.ebgp_requires_policy = Some(true);
    config.global.honor_blackhole = false;
    let resolve = |cfg: &Config, asn| {
        cfg.retained_dynamic_import(MEMBER, asn, "ix-members")
            .unwrap()
    };
    let external = resolve(&config, 0);
    let internal = resolve(&config, config.global.asn);
    config.policy.import_chain = vec!["renaming".to_owned()];
    assert_eq!(resolve(&config, 0), external);
    config.global.honor_blackhole = true;
    assert_ne!(resolve(&config, 0), external);
    assert_eq!(resolve(&config, config.global.asn), internal);

    config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .import_policy
        .clear();
    assert!(
        config
            .retained_dynamic_import(MEMBER, 0, "ix-members")
            .is_err()
    );
    config.policy.import_chain.clear();
    assert!(crate::config::is_reserved_rfc8212_deny(
        resolve(&config, 0).as_ref(),
        crate::config::RFC8212_MISSING_IMPORT_POLICY,
    ));
    assert!(resolve(&config, config.global.asn).is_none());
}

#[tokio::test]
async fn global_rename_purges_only_the_member_inheriting_that_import() {
    let (mut mgr, _, rib) = manager_with_rib();
    let mut initial = load_test_config(CONFIG);
    initial.policy.rpol = rpol_set("a", "policy a { term all { accept } }");
    initial.policy.import_chain = vec!["a".into()];
    initial
        .peer_groups
        .get_mut("other")
        .unwrap()
        .import_policy_chain
        .clear();
    mgr.replace_current_config(initial);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let overridden = keep(&mut mgr, MEMBER, 1).await;
    let inherited = keep(&mut mgr, "127.0.0.10".parse().unwrap(), 2).await;
    let before = retention(&mgr.rib_tx, overridden).await;
    // Sequential reload publishes the registry first. Only the second
    // member depends on the temporarily missing global name.
    let synced = mgr
        .sync_rpol_policies_owned(
            vec!["x.rpol".into()],
            rpol_set("b", "policy b { term all { reject } }"),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        )
        .await;
    assert!(
        matches!(synced, OwnedCatalogMutationOutcome::Success),
        "{synced:?}"
    );
    let applied = Box::pin(mgr.apply_policy_change_owned(
        ConfigEvent::SetGlobalImportChain {
            policy_names: vec!["b".into()],
            ack: None,
        },
        None,
    ))
    .await;
    assert!(
        matches!(applied, OwnedCatalogMutationOutcome::Success),
        "{applied:?}"
    );
    assert_eq!(retention(&mgr.rib_tx, inherited).await.stale_routes, 0);
    let after = retention(&mgr.rib_tx, overridden).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, before.next_deadline);
    assert_eq!(loc_rib_count(&mgr.rib_tx).await, 1);
    rib.abort();
}

#[tokio::test]
async fn sequential_rename_cannot_assume_an_unresolved_import_is_unchanged() {
    Box::pin(rename_chain(true)).await;
}

#[tokio::test]
async fn sequential_export_only_rename_keeps_retained_imports() {
    Box::pin(rename_chain(false)).await;
}

async fn rename_chain(import: bool) {
    let (mut mgr, _, rib) = manager_with_rib();
    let mut initial = load_test_config(CONFIG);
    initial.policy.rpol = rpol_set("a", "policy a { term all { accept } }");
    let group = initial.peer_groups.get_mut("ix-members").unwrap();
    if import {
        group.import_policy_chain = vec!["a".into()];
    } else {
        group.export_policy_chain = vec!["a".into()];
    }
    mgr.replace_current_config(initial);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let peer = keep(&mut mgr, MEMBER, 1).await;
    let out = mgr
        .sync_rpol_policies_owned(
            vec!["x.rpol".into()],
            rpol_set("b", "policy b { term all { reject } }"),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        )
        .await;
    assert!(
        matches!(out, OwnedCatalogMutationOutcome::Success),
        "{out:?}"
    );
    let mut definition = crate::policy_admin::config_peer_group_to_api(
        &mgr.current_config.peer_groups["ix-members"],
    );
    if import {
        definition.import_policy_chain = vec!["b".to_string()];
    } else {
        definition.export_policy_chain = vec!["b".to_string()];
    }
    let out = Box::pin(mgr.apply_peer_group_change_owned_with(
        ConfigEvent::SetPeerGroup {
            name: "ix-members".into(),
            definition,
            ack: None,
        },
        vec![],
        true,
    ))
    .await;
    assert!(
        matches!(out, OwnedCatalogMutationOutcome::Success),
        "{out:?}"
    );
    assert_eq!(
        retention(&mgr.rib_tx, peer).await.stale_routes,
        usize::from(!import)
    );
    rib.abort();
}

#[tokio::test]
async fn a_late_query_about_pre_commit_rows_cannot_postpone_rechecking_the_slot() {
    let (mut mgr, peer, rib) = fixture().await;
    mgr.check_due_retained_dynamic();
    let answer = (&mut mgr.retention.pass.as_mut().unwrap().answer)
        .await
        .unwrap();
    let client = accept(&mut mgr).await;
    reload(&mut mgr, load_test_config(&tightened())).await;
    assert_eq!(retention(&mgr.rib_tx, peer).await.stale_routes, 0);
    drop(client);
    wait_until_member_leaves(&mut mgr).await;
    mgr.finish_retention_pass(answer);
    settle(&mut mgr).await;
    // The neighbor may still be retaining our routes, not the other way around.
    assert!(
        mgr.retained_dynamic
            .get(&key(MEMBER))
            .is_none_or(|r| !r.theirs)
    );
    rib.abort();
}

#[tokio::test]
async fn compare_once_per_group_and_configured_asn_across_ranges() {
    use crate::config::POLICY_RESOLUTIONS;

    let (mut mgr, _, rib) = manager_with_rib();
    let config = CONFIG.replace("peer_group = \"other\"", "peer_group = \"ix-members\"");
    for (asn, expected) in [(0, 1), (65002, 2)] {
        let current = config.replace("remote_asn = 65002", &format!("remote_asn = {asn}"));
        mgr.replace_current_config(load_test_config(&current));
        mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
        if mgr.retained_dynamic.is_empty() {
            keep(&mut mgr, MEMBER, 1).await;
            keep(&mut mgr, "127.0.0.10".parse().unwrap(), 2).await;
        }
        let candidate = current.replacen("\"permit\"", "\"deny\"", 1);
        let next = load_test_config(&candidate);
        mgr.begin_import_retention_scope();
        POLICY_RESOLUTIONS.set(0);
        mgr.replace_current_config(next);
        assert_eq!(POLICY_RESOLUTIONS.get(), 2 * expected);
        mgr.end_import_retention_scope(false).await.unwrap();
    }
    rib.abort();
}
