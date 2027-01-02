//! A runtime delete takes the neighbor's or peer group's outbound maximum
//! out of the RIB too; a replacement keeps it.
use super::*;
use rustbgpd_api::peer_types::{
    OwnedCatalogMutation, OwnedCatalogMutationOutcome, OwnedNeighborMutation,
    OwnedNeighborMutationOutcome,
};
use rustbgpd_rib::{PeerEndpoint, PeerId, RibManager};

const CONFIG: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.edge]
max_prefixes_out_ipv4_unicast = 3
[[neighbors]]
address = "192.0.2.10"
remote_asn = 65002
max_prefixes_out_ipv4_unicast = 1
[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv6_unicast"]
max_prefixes_out_ipv6_unicast = 2
"#;

const NEIGHBOR: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const LEARNED: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
const MEMBER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));

async fn manager(config: Config) -> (PeerManager, mpsc::Sender<RibUpdate>) {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib = RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    tokio::spawn(rib.run());
    crate::reload::apply_outbound_prefix_limits(&rib_tx, &config)
        .await
        .unwrap();
    let mgr = PeerManager::new_with_config(
        mpsc::channel(16).1,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        config,
    );
    (mgr, rib_tx)
}

#[tokio::test]
async fn a_deleted_static_level_does_not_follow_a_dynamic_member() {
    use rustbgpd_transport::handle::peer_session_span;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::layer::SubscriberExt;
    for (own, group, expected) in [("info", "debug", 1), ("debug", "info", 0)] {
        let config = load_test_config(&format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.edge]
log_level = "{group}"
[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "edge"
remote_asn = 65002
[[neighbors]]
address = "192.0.2.10"
remote_asn = 65002
admin_down = true
log_level = "{own}"
[[neighbors]]
address = "192.0.2.20"
remote_asn = 65002
admin_down = true
peer_group = "edge"
log_level = "{own}"
"#
        ));
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let (layer, levels) = rustbgpd_telemetry::peer_level_layer(
            crate::test_support::EventCount(count.clone()),
            tracing_subscriber::EnvFilter::new("info"),
        );
        levels.replace(&config.per_peer_log_levels()).unwrap();
        let peers = config
            .resolved_neighbors()
            .unwrap()
            .into_iter()
            .map(|r| PeerManager::peer_manager_config_from_resolved(r, false))
            .collect();
        let (mut mgr, _rib) = manager(config).await;
        mgr.peer_log_levels = Some(levels);
        mgr.add_configured_peers_for_test(peers).await;
        delete_neighbor(&mut mgr, OwnedNeighborMutation::Delete(key(NEIGHBOR))).await;
        let range = mgr.match_dynamic_range(NEIGHBOR).unwrap();
        let cfg = &mgr.current_config;
        let dynamic = cfg
            .dynamic_member_transport(NEIGHBOR, range.remote_asn, &range.peer_group)
            .unwrap();
        let survivor = cfg.resolve_neighbor(&cfg.neighbors[0]).unwrap();
        let _guard = crate::test_support::capture_logs(tracing_subscriber::registry().with(layer));
        for (transport, shown) in [
            (&dynamic, expected),
            (&survivor.transport_config, 1 - expected),
        ] {
            let before = count.load(Ordering::SeqCst);
            peer_session_span(transport).in_scope(|| tracing::debug!("probe"));
            assert_eq!(
                count.load(Ordering::SeqCst) - before,
                shown,
                "{own} -> {group}"
            );
        }
    }
}

/// The peer manager and the RIB as the daemon starts them on [`CONFIG`].
async fn started() -> (PeerManager, mpsc::Sender<RibUpdate>) {
    let (mut mgr, rib_tx) = manager(load_test_config(CONFIG)).await;
    mgr.add_peer(make_config(NEIGHBOR, 65002)).await.unwrap();
    (mgr, rib_tx)
}

#[tokio::test]
async fn first_learned_endpoint_is_capped_before_the_static_roster_starts() {
    let config = load_test_config(CONFIG);
    let (tx, rx) = mpsc::channel(64);
    let (_queries, query_rx) = mpsc::channel(4);
    let rib = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    let task = crate::start_rib(rib, &tx, &config).await.unwrap();
    assert_eq!(limits(&tx, LEARNED, Some("swp1"), None).await, [2]);
    task.abort();
}

/// The outbound maxima that a new session at this endpoint gets.
async fn limits(
    rib: &mpsc::Sender<RibUpdate>,
    address: IpAddr,
    interface: Option<&str>,
    group: Option<&str>,
) -> Vec<u32> {
    let peer = PeerId::allocate(PeerEndpoint::new(address, interface, None));
    let (outbound_tx, _outbound_rx) = mpsc::channel(16);
    rib.send(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 1,
        peer_group: group.map(str::to_owned),
    })
    .await
    .unwrap();
    rib.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 1,
        peer,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    let (reply, state) = oneshot::channel();
    rib.send(RibUpdate::QueryPeerOutboundState { peer, reply })
        .await
        .unwrap();
    let rows = state.await.unwrap().outbound_prefix_limits;
    rows.iter().filter_map(|row| row.limit).collect()
}

async fn change_catalog(mgr: &mut PeerManager, mutation: OwnedCatalogMutation) {
    let (reply, outcome) = oneshot::channel();
    let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
    let _ = Box::pin(mgr.dispatch_command(command)).await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
}

fn delete_group() -> OwnedCatalogMutation {
    OwnedCatalogMutation::DeletePeerGroup {
        name: "edge".into(),
    }
}

/// Fill the peer manager's RIB mailbox, which holds one update.
fn fill_mailbox(mgr: &mut PeerManager) -> mpsc::Receiver<RibUpdate> {
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let peer = PeerId::UNASSIGNED;
    rib_tx.try_send(RibUpdate::ReleasePeer { peer }).unwrap();
    mgr.rib_tx = rib_tx;
    rib_rx
}

async fn delete_neighbor(mgr: &mut PeerManager, mutation: OwnedNeighborMutation) {
    let (reply, outcome) = oneshot::channel();
    let command = PeerManagerCommand::OwnedNeighborMutation { mutation, reply };
    let _ = Box::pin(mgr.dispatch_command(command)).await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(outcome, OwnedNeighborMutationOutcome::Success),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_deleted_neighbor_added_again_has_no_outbound_limit() {
    let (mut mgr, rib) = started().await;
    assert_eq!(limits(&rib, NEIGHBOR, None, None).await, [1]);
    delete_neighbor(&mut mgr, OwnedNeighborMutation::Delete(key(NEIGHBOR))).await;
    mgr.runtime_create_peer(Box::new(
        rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
            address: Some(NEIGHBOR),
            interface: None,
            remote_asn: 65003,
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
    ))
    .await
    .unwrap();
    assert_eq!(limits(&rib, NEIGHBOR, None, None).await, [0; 0]);
    assert_eq!(limits(&rib, LEARNED, Some("swp1"), None).await, [2]);
    assert_eq!(limits(&rib, MEMBER, None, Some("edge")).await, [3]);
}

#[tokio::test]
async fn a_deleted_interface_only_neighbor_added_again_has_no_outbound_limit() {
    let (mut mgr, rib) = started().await;
    assert_eq!(limits(&rib, LEARNED, Some("swp1"), None).await, [2]);
    let mutation = OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into());
    delete_neighbor(&mut mgr, mutation).await;
    assert_eq!(limits(&rib, LEARNED, Some("swp1"), None).await, [0; 0]);
    assert_eq!(limits(&rib, NEIGHBOR, None, None).await, [1]);
}

#[tokio::test]
async fn a_deleted_peer_group_added_again_has_no_outbound_limit() {
    let (mut mgr, rib) = started().await;
    assert_eq!(limits(&rib, MEMBER, None, Some("edge")).await, [3]);
    change_catalog(&mut mgr, delete_group()).await;
    assert_eq!(limits(&rib, MEMBER, None, Some("edge")).await, [0; 0]);
    assert_eq!(limits(&rib, NEIGHBOR, None, None).await, [1]);
}

/// With a full RIB mailbox the removal of a deleted peer group's maximum
/// waits. No session starts before it: one could be of a new group with that
/// name and take the old maximum.
#[tokio::test]
async fn a_session_does_not_start_before_the_removal_of_a_groups_limit() {
    let (mut mgr, _rib) = started().await;
    let mut rib_rx = fill_mailbox(&mut mgr);
    change_catalog(&mut mgr, delete_group()).await;

    assert!(mgr.refuse_inbound_behind_deferred_cleanup(&key(NEIGHBOR), false));
    {
        let mut add = Box::pin(mgr.add_peer(make_config(MEMBER, 65004)));
        assert!(futures::poll!(&mut add).is_pending(), "the add waits");
        let filler = rib_rx.recv().await;
        assert!(matches!(filler, Some(RibUpdate::ReleasePeer { .. })));
        add.await.unwrap();
    }
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::ForgetOutboundPrefixLimit { .. })
    ));
    assert!(!mgr.refuse_inbound_behind_deferred_cleanup(&key(NEIGHBOR), false));
}

/// The removal can still wait when a reload has added the group again with a
/// maximum and committed its table. It leaves the new maximum alone.
#[tokio::test]
async fn a_removal_later_than_a_reload_keeps_the_groups_new_limit() {
    let (mut mgr, rib) = started().await;
    let mut rib_rx = fill_mailbox(&mut mgr);
    change_catalog(&mut mgr, delete_group()).await;
    let mut reloaded = load_test_config(CONFIG);
    reloaded
        .peer_groups
        .get_mut("edge")
        .unwrap()
        .max_prefixes_out_ipv4_unicast = std::num::NonZeroU32::new(7);
    crate::reload::apply_outbound_prefix_limits(&rib, &reloaded)
        .await
        .unwrap();

    rib_rx.recv().await.unwrap();
    assert!(mgr.deferred_rib.send_oldest().await);
    let removal = rib_rx.recv().await.unwrap();
    assert!(matches!(
        removal,
        RibUpdate::ForgetOutboundPrefixLimit { .. }
    ));
    rib.send(removal).await.unwrap();
    assert_eq!(limits(&rib, MEMBER, None, Some("edge")).await, [7]);
}

/// The API adds peer groups and neighbors without a maximum, so adding and
/// deleting them again and again behind a full RIB mailbox queues one removal
/// for each maximum the configuration had.
#[tokio::test]
async fn adds_and_deletes_over_the_api_do_not_grow_the_queue() {
    let (mut mgr, _rib) = started().await;
    let _rib_rx = fill_mailbox(&mut mgr);
    let port = mgr
        .current_config
        .neighbors
        .interface_only_on("swp1")
        .unwrap()
        .clone();
    for _ in 0..3 {
        change_catalog(&mut mgr, delete_group()).await;
        let mut config = mgr.current_config.clone();
        config
            .peer_groups
            .insert("edge".into(), crate::config::PeerGroupConfig::default());
        mgr.replace_current_config(config);
        let mutation = OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into());
        delete_neighbor(&mut mgr, mutation).await;
        let mut config = mgr.current_config.clone();
        let mut port = port.clone();
        port.max_prefixes_out_ipv6_unicast = None;
        config.neighbors.set_interface_only("swp1", Some(port));
        mgr.replace_current_config(config);
        assert_eq!(mgr.deferred_rib.queue.len(), 2);
    }
}

/// A replacement deletes the neighbor and adds it again, and its
/// configuration still has the maximum.
#[tokio::test]
async fn a_replaced_neighbor_keeps_its_outbound_limit() {
    let (mut mgr, rib) = started().await;
    let session = mgr.peers[&key(NEIGHBOR)].session_id();
    let mut config = make_config(NEIGHBOR, 65002);
    config.hold_time = Some(33);
    let (reply, outcome) = oneshot::channel();
    let command = PeerManagerCommand::ReconfigurePeer {
        config,
        undo: false,
        reply,
    };
    let _ = Box::pin(mgr.dispatch_command(command)).await;
    outcome.await.unwrap().unwrap();
    assert_ne!(mgr.peers[&key(NEIGHBOR)].session_id(), session, "replaced");
    assert_eq!(limits(&rib, NEIGHBOR, None, None).await, [1]);
}
