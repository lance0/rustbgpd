//! `retain_pre_policy` through a reload, over a real session. The peer's OPEN
//! has no Route Refresh capability, so whatever a new import policy does to
//! the route it sent, the session did with the input it kept.

use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;

/// IPv6 is configured and not negotiated: a whole-peer replay passes over it.
const BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[policy.definitions.pass]
default_action = "permit"
[policy.definitions.block]
default_action = "deny"
[peer_groups.edge]
retain_pre_policy = false
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"
families = ["ipv4_unicast", "ipv6_unicast"]
import_policy_chain = ["pass"]
export_policy_chain = ["pass"]
"#;

fn with(retain: bool, chain: &str) -> Config {
    load_test_config(
        &BASE
            .replace(
                "retain_pre_policy = false",
                &format!("retain_pre_policy = {retain}"),
            )
            .replace(
                "import_policy_chain = [\"pass\"]",
                &format!("import_policy_chain = [\"{chain}\"]"),
            ),
    )
}

async fn established(retain: bool) -> (Retained, TcpStream) {
    let initial = with(retain, "pass");
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let source = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let open = graceful_open(SOURCE_ASN);
    Box::pin(established_source_on(mgr, rib, task, source, open)).await
}

async fn reload(f: &mut Retained, retain: bool, chain: &str) -> ReloadGenerationOutcome {
    let candidate = with(retain, chain);
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &candidate).unwrap();
    Box::pin(f.mgr.apply_reload_generation(
        candidate,
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await
}

/// Whether the running session lists pre-policy routes, and how many.
async fn kept(f: &Retained) -> (bool, usize) {
    let (reply, answer) = oneshot::channel();
    f.mgr.peers[&key(SOURCE)]
        .handle()
        .commands_sender()
        .send(PeerCommand::ListPrePolicyRoutes {
            afi: None,
            after: None,
            page_size: 10,
            reply,
        })
        .await
        .unwrap();
    let page = answer.await.unwrap();
    (page.enabled, page.routes.len())
}

#[tokio::test]
async fn a_reload_changes_the_import_policy_of_a_peer_without_route_refresh() {
    let (mut f, _source) = established(true).await;
    let session = f.mgr.peers[&key(SOURCE)].session_id();
    assert_eq!(kept(&f).await, (true, 1));

    let outcome = reload(&mut f, true, "block").await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.await_withdrawn(prefix()).await;
    assert_eq!(kept(&f).await, (true, 1), "a denied route is still kept");

    let outcome = reload(&mut f, true, "pass").await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.await_advertised(prefix()).await;
    assert_eq!(f.mgr.peers[&key(SOURCE)].session_id(), session);
    f.rib_task.abort();
}

/// The same reload without the setting is refused as before.
#[tokio::test]
async fn the_same_reload_without_the_setting_is_refused() {
    let (mut f, _source) = established(false).await;
    let outcome = reload(&mut f, false, "block").await;
    assert!(
        !matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.drain();
    assert!(f.observer.routes.contains(&prefix()));
    f.rib_task.abort();
}

/// The setting moves in place, inherited from the group. The one reload that
/// turns it off may also need the input it kept.
#[tokio::test]
async fn a_reload_turns_the_setting_on_and_off_without_a_session_reset() {
    let (mut f, _source) = established(false).await;
    let session = f.mgr.peers[&key(SOURCE)].session_id();
    assert_eq!(kept(&f).await, (false, 0));
    for (retain, listed) in [(true, (true, 0)), (false, (false, 0))] {
        let outcome = reload(&mut f, retain, "pass").await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        assert_eq!(kept(&f).await, listed);
        let source = &f.mgr.peers[&key(SOURCE)];
        assert_eq!(source.transport_config.retain_pre_policy, retain);
        assert_eq!(source.session_id(), session);
    }
    f.observer.drain();
    assert!(f.observer.withdrawn.is_empty());
    f.rib_task.abort();

    let (mut f, _source) = established(true).await;
    let outcome = reload(&mut f, false, "block").await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.await_withdrawn(prefix()).await;
    assert_eq!(kept(&f).await, (false, 0));
    f.rib_task.abort();
}
