use super::*;
use crate::config::plan_reload_peer_actions;
use crate::peer_manager::generation::ReloadGenerationOutcome;

pub(super) async fn reload(
    mgr: &mut PeerManager,
    path: &std::path::Path,
) -> ReloadGenerationOutcome {
    let prior = &mgr.current_config;
    let mut candidate = Config::load_with_diagnostics_and_staged_datasets(
        path.to_str().unwrap(),
        &prior.policy.dataset_bindings,
    )
    .unwrap();
    let staged = candidate.prepare_staged_datasets(&prior.policy.dataset_bindings);
    let prepared = staged.prepare_generation(prior, &candidate).unwrap();
    let actions = plan_reload_peer_actions(prior, &candidate).unwrap();
    Box::pin(mgr.apply_reload_generation(candidate, actions, prepared)).await
}

/// The manager can qualify a down peer while the actor's later ordered read
/// finds no channel capacity. Hold every slot *after* the stale-count query.
async fn refuse_full_mailbox(fixture: &mut Retained, path: &std::path::Path) {
    let (tx, mut rx) = mpsc::channel(1);
    let rib = std::mem::replace(&mut fixture.mgr.rib_tx, tx);
    let fill_mailbox = async {
        let Some(RibUpdate::QueryPeerRetainedStale { peer, reply }) = rx.recv().await else {
            panic!("expected the down-peer qualification")
        };
        assert_eq!(peer, fixture.source_peer);
        let stale = peer_retention(&rib, peer).await.stale_routes;
        let permits = rib.reserve_many(rib.max_capacity()).await.unwrap();
        reply.send(stale).unwrap();
        permits
    };
    let (outcome, held) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(reload(&mut fixture.mgr, path), fill_mailbox)
    })
    .await
    .expect("the full RIB channel rejects rather than blocking the reload");
    drop(held);
    fixture.mgr.rib_tx = rib;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::RejectedNoEffect(e) if e.contains("(import)")),
        "{outcome:?}"
    );
    assert!(fixture.mgr.peers[&key(SOURCE)].pending_refresh);
}

#[tokio::test]
async fn down_import_settles_after_session_replacement_without_reconnecting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustbgpd.toml");
    let data = dir.path().join("members.list");
    let rpol = dir.path().join("members.rpol");
    std::fs::write(&data, "64500\n").unwrap();
    std::fs::write(
        &rpol,
        "dataset asn-set members\npolicy all { term any { accept } }\n\
         policy listed { term yes { if route.origin-as in members { accept } } term no { reject } }",
    )
    .unwrap();
    let configure = |hold, chain: &str| {
        let toml = format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = [{rpol:?}]
[policy.datasets.members]
path = {data:?}
[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
hold_time = {hold}
import_policy_chain = ["{chain}"]
"#
        );
        std::fs::write(&path, tier_authorized_uds_test_config(&toml)).unwrap();
    };
    configure(90, "all");
    let config = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
    let source = PeerManager::peer_manager_config_from_resolved(
        config.resolved_neighbors().unwrap().pop().unwrap(),
        false,
    );
    let (mgr, rib, task) = manager_with_rib_for(config);
    // Isolate the inherited owner ID from actual GR retention, covered below.
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities
        .retain(|cap| !matches!(cap, Capability::GracefulRestart { .. }));
    let (mut f, remote) = Box::pin(established_source_on(mgr, rib, task, source, open)).await;
    let key = key(SOURCE);
    let first = f.mgr.peers[&key].session_id();
    configure(60, "all");
    let outcome = reload(&mut f.mgr, &path).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(r) if r.replaced == 1),
        "{outcome:?}"
    );
    drop(remote);
    f.observer.await_withdrawn(prefix()).await;
    await_loc_rib_count(&f.rib_tx, 0).await;
    let successor = &f.mgr.peers[&key];
    let second = successor.session_id();
    assert_ne!(first, second);
    assert_eq!(
        successor.handle().rib_registration_owner(second),
        Some(first)
    );

    configure(60, "listed");
    let outcome = reload(&mut f.mgr, &path).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(r) if r.policy_updated == 1),
        "{outcome:?}"
    );
    assert!(f.mgr.peers[&key].pending_refresh);
    let live = Arc::clone(
        f.mgr
            .current_config
            .policy
            .dataset_bindings
            .get("members")
            .unwrap(),
    );
    std::fs::write(&data, "64500\n64999\n").unwrap();
    refuse_full_mailbox(&mut f, &path).await;
    assert_eq!(live.pin().data.records(), 1);
    let outcome = reload(&mut f.mgr, &path).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(live.pin().data.records(), 2);
    assert_eq!(f.mgr.peers[&key].session_id(), second);
    assert!(!f.mgr.peers[&key].pending_refresh);
    f.rib_task.abort();
}

#[tokio::test]
async fn down_import_debt_settles_after_retention_expires_without_reconnect() {
    for llgr in [false, true] {
        let mut fixture = if llgr {
            let mut config = make_config(SOURCE, SOURCE_ASN);
            config.llgr_stale_time = 300;
            retained_source_with(config, graceful_open_llgr(SOURCE_ASN)).await
        } else {
            retained_source().await
        };
        // The dataset dependency and outstanding refresh are the fixture.
        // The down actor, retained row, expiry and read are real.
        let manager = &mut fixture.mgr;
        let source = key(SOURCE);
        let session = manager.peers[&source].session_id();
        let peer = manager.peers.get_mut(&source).unwrap();
        peer.import_policy = Some(super::super::wait_sites::dataset_policy_chain());
        peer.pending_refresh = true;
        let mut targets = vec![ResolvedPeerPolicy {
            address: SOURCE,
            interface: None,
            vrf: None,
            import_policy: peer.import_policy.clone(),
            export_policy: peer.export_policy.clone(),
        }];
        let candidate = manager.current_config.clone();
        let changed = ["customers".to_owned()];
        let result = manager
            .prepare_dataset_dependents(&candidate, &changed, &mut targets)
            .await;
        assert!(matches!(result, Err(ref e) if e.contains("retains 1 stale")));
        assert!(manager.peers[&source].pending_refresh);
        let retention = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
        assert_eq!(retention.stale_routes, 1);
        tokio::time::pause();
        let wait = retention
            .next_deadline
            .unwrap()
            .saturating_duration_since(tokio::time::Instant::now());
        tokio::time::advance(wait + Duration::from_secs(1)).await;
        fixture.observer.await_withdrawn(prefix()).await;
        await_loc_rib_count(&fixture.rib_tx, 0).await;
        manager
            .prepare_dataset_dependents(&candidate, &changed, &mut targets)
            .await
            .unwrap();
        assert!(!manager.peers[&source].pending_refresh);
        assert!(targets.is_empty());
        assert_eq!(manager.peers[&source].session_id(), session);
        fixture.rib_task.abort();
        tokio::time::resume();
    }
}
