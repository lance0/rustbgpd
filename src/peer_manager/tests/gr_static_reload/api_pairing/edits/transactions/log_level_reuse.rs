//! A config transaction that deletes a static neighbor leaves its configured
//! `log_level` in the live per-peer levels. A dynamic member that the range
//! then admits at the same address uses that stale level, not its group's,
//! until the next SIGHUP or restart replaces the levels from the new config.
use super::super::walk::Client;
use super::*;
use crate::peer_manager::tests::collision::expect_cease;
use rustbgpd_transport::handle::peer_session_span;
use std::sync::atomic::{AtomicUsize, Ordering};
use tracing_subscriber::layer::SubscriberExt;

fn group_and_static(group_level: &str, own_level: &str) -> Config {
    load_test_config(&format!(
        r#"{BASE}
[peer_groups.edge]
log_level = "{group_level}"
families = ["ipv4_unicast", "ipv6_unicast"]
export_policy_chain = ["permit-all"]

[[dynamic_neighbors]]
prefix = "127.0.0.0/24"
remote_asn = {SOURCE_ASN}
peer_group = "edge"

[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
families = ["ipv4_unicast", "ipv6_unicast"]
log_level = "{own_level}"
"#
    ))
}

#[tokio::test]
async fn transaction_delete_keeps_the_deleted_static_log_level_for_a_dynamic_member() {
    // `(group, own, expected)` debug events from a dynamic member at SOURCE.
    // The stale address key must shadow the group's level both when it is
    // more verbose and when it is quieter.
    for (group_level, own_level, expected) in [("info", "debug", 1), ("debug", "info", 0)] {
        let before = group_and_static(group_level, own_level);
        let mut deleted = before.clone();
        deleted.neighbors.clear();
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let (layer, levels) = rustbgpd_telemetry::peer_level_layer(
            crate::test_support::EventCount(count.clone()),
            tracing_subscriber::EnvFilter::new("info"),
        );
        levels.replace(&before.per_peer_log_levels()).unwrap();
        let (mut f, mut socket) = Box::pin(client(&before)).await;
        f.mgr.peer_log_levels = Some(levels);
        let mut daemon = run(f);
        daemon.commit(&deleted).await;
        expect_cease(&mut socket, &mut BytesMut::new(), 9, &[6, 3]).await;
        let member = Client::connect(&daemon.peers)
            .await
            .expect("the range accepts the deleted neighbor's address");
        let info = daemon.info().await;
        assert!(info.is_dynamic, "{group_level}/{own_level}: {info:?}");
        let range = deleted.dynamic_neighbors[0].clone();
        let transport = deleted
            .dynamic_member_transport(SOURCE, range.remote_asn, &range.peer_group)
            .expect("the dynamic member resolves its group's transport");
        let _guard = crate::test_support::capture_logs(tracing_subscriber::registry().with(layer));
        let before = count.load(Ordering::SeqCst);
        peer_session_span(&transport).in_scope(|| tracing::debug!("probe"));
        assert_eq!(
            count.load(Ordering::SeqCst) - before,
            expected,
            "{group_level}/{own_level}: transaction delete keeps the deleted static level"
        );
        drop(member);
        daemon.stop();
    }
}
