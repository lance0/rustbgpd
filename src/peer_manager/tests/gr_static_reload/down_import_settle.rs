use super::*;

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
