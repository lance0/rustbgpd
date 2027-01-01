//! The operator can end retention even while an import change is staged.
use super::*;
use crate::peer_manager::tests::gr_static_reload::{
    dial_import::restore,
    staged_commit::{commit, stage},
};

#[tokio::test]
async fn operator_requests_during_gr_and_llgr() {
    for llgr in [false, true] {
        for event in [Event::Disable, Event::Reset, Event::Drain(true)] {
            let mut f = if llgr {
                let mut cfg = make_config(SOURCE, SOURCE_ASN);
                cfg.llgr_stale_time = 300;
                Box::pin(retained_source_with(cfg, graceful_open_llgr(SOURCE_ASN))).await
            } else {
                Box::pin(retained_source()).await
            };
            let retention = await_retention(&f.rib_tx, f.source_peer, 1).await;
            let deadline = retention.next_deadline.unwrap();
            assert_eq!(
                deadline.saturating_duration_since(tokio::time::Instant::now())
                    > Duration::from_secs(200),
                llgr
            );
            let peer = key(SOURCE);
            f.mgr.enable_peer(peer.clone()).await.unwrap();
            assert!(
                f.mgr
                    .soft_reset_in_reporting_delivery(peer.clone(), Vec::new(), false)
                    .await
                    .is_err()
            );
            assert!(f.mgr.refresh_outbound(peer.clone()).await.is_err());
            f.mgr
                .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
                    address: SOURCE,
                    interface: None,
                    vrf: None,
                    import_policy: None,
                    export_policy: Some(deny_policy_chain()),
                }])
                .await
                .unwrap();
            let prior = Box::pin(stage(&mut f.mgr, deny_policy_chain())).await;
            let staged = peer_retention(&f.rib_tx, f.source_peer).await;
            assert_eq!(staged.stale_routes, 1);
            assert_eq!(staged.next_deadline, Some(deadline));
            match event {
                Event::Disable => f.mgr.disable_peer(peer.clone(), None).await.unwrap(),
                Event::Reset => f.mgr.reset_peer(peer.clone(), None).await.unwrap(),
                Event::Drain(enabled) => f
                    .mgr
                    .set_graceful_shutdown(Some(peer.clone()), enabled)
                    .await
                    .unwrap(),
                _ => unreachable!(),
            }
            let drain = event == Event::Drain(true);
            let remaining = usize::from(drain);
            await_loc_rib_count(&f.rib_tx, remaining).await;
            Box::pin(restore(&mut f.mgr, prior)).await;
            let restored = peer_retention(&f.rib_tx, f.source_peer).await;
            assert_eq!(restored.stale_routes, remaining);
            let info = f.mgr.get_peer_info(&peer).await.unwrap();
            assert_eq!(info.enabled, event != Event::Disable);
            assert_eq!(info.graceful_shutdown_advertise_intent, drain);
            if drain {
                assert_eq!(restored.next_deadline, Some(deadline));
                Box::pin(stage(&mut f.mgr, deny_policy_chain())).await;
                commit(&mut f.mgr).await.unwrap();
                await_loc_rib_count(&f.rib_tx, 0).await;
            }
            f.rib_task.abort();
        }
    }
}
