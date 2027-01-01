//! A changed session option rebuilds the sessions that use it and no others.

use super::*;

const BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-session-options.sock"
principal = "local-admin"
[security.grpc.roles]
"local-admin" = "operator"
[peer_groups.edge]
#group
[[neighbors]]
address = "127.0.0.10"
remote_asn = 65002
#own
[[neighbors]]
address = "127.0.0.11"
remote_asn = 65003
peer_group = "edge"
[[neighbors]]
address = "127.0.0.12"
remote_asn = 65004
"#;

/// Each option, and its default written out.
const OPTIONS: &[(&str, &str)] = &[
    ("allow_own_as = 2", "allow_own_as = 0"),
    ("as_override = true", "as_override = false"),
];

/// Reload from one text to the other; which of the three sessions are new?
async fn reload(before: &str, after: &str) -> (PeerManager, [bool; 3]) {
    let load = |toml: &str| {
        crate::config::Config::load_toml_with_diagnostics(toml, "test.toml").expect(toml)
    };
    let (initial, candidate) = (load(before), load(after));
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
    mgr.current_config = initial.clone();
    let peers = (initial.neighbors.iter())
        .map(|n| {
            let resolved = initial.resolve_neighbor(n).unwrap();
            PeerManager::peer_manager_config_from_resolved(resolved, false)
        })
        .collect();
    mgr.add_configured_peers(peers).await.unwrap();
    let keys = [10, 11, 12].map(|last| key(IpAddr::from([127, 0, 0, last])));
    let prior = keys.clone().map(|k| mgr.peers[&k].session_id());
    let actions = crate::config::plan_reload_peer_actions(&initial, &candidate).unwrap();
    let outcome = Box::pin(mgr.apply_reload_generation(
        candidate.clone(),
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(matches!(
        outcome,
        crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
    ));
    // Both ways to build a transport config agree.
    for (k, n) in keys.iter().zip(candidate.neighbors.iter()) {
        let resolved = candidate.resolve_neighbor(n).unwrap().transport_config;
        let running = &mgr.peers[k].transport_config;
        assert_eq!(running.session_options, resolved.session_options);
        // An undo rebuilds the session from this record.
        let undo = PeerManager::removed_peer_config(k, &mgr.peers[k]);
        assert_eq!(undo.session_options, resolved.session_options);
        assert_eq!(running.remote_addr, resolved.remote_addr);
        assert_eq!(running.peer, resolved.peer);
    }
    let changed = [0, 1, 2].map(|i| mgr.peers[&keys[i]].session_id() != prior[i]);
    (mgr, changed)
}

#[tokio::test]
async fn a_reload_rebuilds_only_the_sessions_whose_option_changed() {
    for (option, default) in OPTIONS {
        let own = BASE.replace("#own", option);
        let group = BASE.replace("#group", option);
        for (before, after, expected) in [
            (BASE, own.as_str(), [true, false, false]),
            (own.as_str(), BASE, [true, false, false]),
            (BASE, group.as_str(), [false, true, false]),
            // A written default is the same session.
            (BASE, &BASE.replace("#own", default), [false; 3]),
            (BASE, &BASE.replace("#group", default), [false; 3]),
        ] {
            let (mgr, changed) = Box::pin(reload(before, after)).await;
            assert_eq!(changed, expected, "{option}");
            drop(mgr);
        }
    }
}
