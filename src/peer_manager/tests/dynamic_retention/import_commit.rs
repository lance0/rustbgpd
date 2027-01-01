use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::peer_manager::tests::collision::send_bgp_message;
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
mod honor;
mod queued;

/// Observe the actual handle and cutoff at RIB admission. Losing the
/// first request leaves the original rows available for the retry.
fn relay_ends(
    mgr: &mut PeerManager,
    mut lose_first: bool,
) -> (
    tokio::task::JoinHandle<()>,
    mpsc::UnboundedReceiver<(PeerId, u64)>,
) {
    let dest = mgr.rib_tx.clone();
    let mut held = hold_rib(mgr);
    let (seen, ends) = mpsc::unbounded_channel();
    let relay = tokio::spawn(async move {
        while let Some(update) = held.recv().await {
            if let RibUpdate::EndRetainedThrough { peer, through, .. } = &update {
                seen.send((*peer, *through)).unwrap();
                if std::mem::take(&mut lose_first) {
                    continue;
                }
            }
            dest.send(update).await.unwrap();
        }
    });
    (relay, ends)
}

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
    Box::pin(transaction(true)).await;
}

#[tokio::test]
async fn failed_transaction_preserves_retention_and_deadline() {
    Box::pin(transaction(false)).await;
}

async fn wait_for_retired_member_with_stale(
    tx: &mpsc::Sender<rustbgpd_api::peer_types::PeerManagerCommand>,
    rib_tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) {
    wait_for_retired_members_with_stale(tx, rib_tx, &[(peer, 1)]).await;
}

async fn wait_for_retired_members_with_stale(
    tx: &mpsc::Sender<rustbgpd_api::peer_types::PeerManagerCommand>,
    rib_tx: &mpsc::Sender<RibUpdate>,
    expected: &[(PeerId, usize)],
) {
    let mut last = String::new();
    let outcome = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (reply, listed) = oneshot::channel();
            tx.send(rustbgpd_api::peer_types::PeerManagerCommand::ListPeers { reply })
                .await
                .unwrap();
            let listed = listed.await.unwrap();
            let mut counts = Vec::new();
            for (peer, _) in expected {
                counts.push(retention(rib_tx, *peer).await.stale_routes);
            }
            last = format!(
                "{} listed {:?}; stale={counts:?}",
                listed.len(),
                listed
                    .iter()
                    .map(|peer| (peer.address, peer.state))
                    .collect::<Vec<_>>()
            );
            if listed.is_empty()
                && counts
                    .iter()
                    .zip(expected)
                    .all(|(actual, (_, stale))| actual == stale)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        outcome.is_ok(),
        "the dynamic members did not retire with their routes retained: {last}"
    );
}

fn with_route_refresh(mut open: OpenMessage, enhanced: bool) -> OpenMessage {
    open.capabilities.push(Capability::RouteRefresh);
    if enhanced {
        open.capabilities.push(Capability::EnhancedRouteRefresh);
    }
    open
}

async fn read_route_refresh(client: &mut TcpStream) {
    use super::super::collision::read_bgp_message;
    use rustbgpd_wire::RouteRefreshSubtype;
    let mut buf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Message::RouteRefresh(refresh) = read_bgp_message(client, &mut buf).await {
                assert_eq!(refresh.subtype(), RouteRefreshSubtype::Normal);
                break;
            }
        }
    })
    .await
    .expect("the policy change sends Route Refresh");
}

async fn send_refresh_marker(client: &mut TcpStream, subtype: rustbgpd_wire::RouteRefreshSubtype) {
    use super::super::collision::send_bgp_message;
    use rustbgpd_wire::RouteRefreshMessage;
    send_bgp_message(
        client,
        &Message::RouteRefresh(RouteRefreshMessage::new_with_subtype(
            Afi::Ipv4,
            Safi::Unicast,
            subtype,
        )),
    )
    .await;
}

async fn accept_open_confirm(mgr: &mut PeerManager) -> TcpStream {
    use super::super::collision::{read_bgp_message, send_bgp_message};
    let mut client = accept(mgr).await;
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut client, &mut buf).await,
        Message::Open(_)
    ));
    let open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    send_bgp_message(&mut client, &Message::Open(open)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let rustbgpd_transport::StateQueryOutcome::State(state) = mgr.peers[&key(MEMBER)]
                .handle()
                .query_state_outcome(Duration::from_secs(1))
                .await
                && state.fsm_state == SessionState::OpenConfirm
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the accepted member reaches OpenConfirm");
    while let Ok(notification) = mgr.session_notify_rx.try_recv() {
        mgr.handle_session_notification(notification).await;
    }
    client
}

async fn failed_publish_rollback_after_completed_replay(enhanced: bool) {
    use rustbgpd_wire::RouteRefreshSubtype;
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&tightened()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    let open = with_route_refresh(restarting_open(MEMBER_ASN), enhanced);
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                read_route_refresh(&mut client).await;
                if enhanced {
                    use super::super::collision::send_bgp_message;
                    use rustbgpd_wire::{Ipv4UnicastMode, UpdateMessage};
                    let end =
                        UpdateMessage::build(&[], &[], &[], true, false, Ipv4UnicastMode::Body);
                    send_bgp_message(&mut client, &Message::Update(end)).await;
                    send_refresh_marker(&mut client, RouteRefreshSubtype::BoRR).await;
                }
                announce_burst(&mut client, 1, 1).await;
                until_retention(&callback_rib, peer, |n, _| n == 1).await;
                let retained_routes = if enhanced {
                    send_refresh_marker(&mut client, RouteRefreshSubtype::EoRR).await;
                    // A following UPDATE proves the session consumed EoRR in
                    // FIFO order before we close the connection.
                    announce_burst(&mut client, 2, 1).await;
                    until_retention(&callback_rib, peer, |n, _| n == 2).await;
                    2
                } else {
                    tokio::time::pause();
                    tokio::time::advance(
                        rustbgpd_rib::ERR_REFRESH_TIMEOUT + Duration::from_secs(1),
                    )
                    .await;
                    tokio::time::resume();
                    1
                };
                drop(client);
                wait_for_retired_members_with_stale(
                    &callback_tx,
                    &callback_rib,
                    &[(peer, retained_routes)],
                )
                .await;
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    assert_eq!(
        retention(&rib_tx, peer).await.stale_routes,
        0,
        "rollback must withdraw a route accepted after the refresh completed"
    );
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn failed_publish_rollback_withdraws_after_an_enhanced_refresh_completes() {
    Box::pin(failed_publish_rollback_after_completed_replay(true)).await;
}

#[tokio::test]
async fn failed_publish_rollback_withdraws_after_a_basic_refresh_completes() {
    Box::pin(failed_publish_rollback_after_completed_replay(false)).await;
}

#[tokio::test]
async fn failed_publish_rollback_withdraws_from_a_member_that_established_after_apply() {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&tightened()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept_open_confirm(&mut mgr).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), MEMBER_ASN);
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                use super::super::collision::send_bgp_message;
                send_bgp_message(&mut client, &Message::Keepalive).await;
                announce_burst(&mut client, 1, 1).await;
                until_retention(&callback_rib, peer, |n, _| n == 1).await;
                drop(client);
                wait_for_retired_member_with_stale(&callback_tx, &callback_rib, peer).await;
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    assert_eq!(
        retention(&rib_tx, peer).await.stale_routes,
        0,
        "rollback must withdraw the route accepted after establishing under the candidate"
    );
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn failed_publish_rollback_keeps_the_unchanged_members_retained_route_and_deadline() {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&tightened()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let other = Ipv4Addr::new(127, 0, 0, 10);
    let other_addr = IpAddr::V4(other);
    let mut changed = accept(&mut mgr).await;
    let changed_open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    establish_with_open(&mut mgr, &mut changed, MEMBER, changed_open).await;
    let mut unchanged = accept_at(&mut mgr, other_addr).await;
    let unchanged_open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    establish_with_open(&mut mgr, &mut unchanged, other_addr, unchanged_open).await;
    let changed_peer = mgr.rib_peer_of(&key(MEMBER));
    let other_peer = mgr.rib_peer_of(&key(other_addr));
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let (other_deadline_tx, other_deadline_rx) = oneshot::channel();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                announce_burst(&mut changed, 1, 1).await;
                announce_burst(&mut unchanged, 2, 1).await;
                until_retention(&callback_rib, changed_peer, |n, _| n == 2).await;
                drop(changed);
                drop(unchanged);
                wait_for_retired_members_with_stale(
                    &callback_tx,
                    &callback_rib,
                    &[(changed_peer, 1), (other_peer, 1)],
                )
                .await;
                other_deadline_tx
                    .send(retention(&callback_rib, other_peer).await.next_deadline)
                    .unwrap();
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    let other_after = retention(&rib_tx, other_peer).await;
    assert_eq!(other_after.stale_routes, 1);
    assert_eq!(other_after.next_deadline, other_deadline_rx.await.unwrap());
    assert_eq!(retention(&rib_tx, changed_peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    task.abort();
    rib.abort();
}

/// A dynamic member that accepts a route under the staged candidate and goes
/// down during the transaction keeps that route retained. The publication
/// then fails, the daemon restores the prior deny chain, and the route the
/// discarded candidate allowed must not stay in use.
#[tokio::test]
async fn failed_publish_withdraws_a_route_the_discarded_policy_allowed() {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&tightened()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    let mut open = restarting_open(MEMBER_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                announce_burst(&mut client, 1, 1).await;
                until_retention(&callback_rib, peer, |n, _| n == 1).await;
                drop(client);
                wait_for_retired_member_with_stale(&callback_tx, &callback_rib, peer).await;
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    let after = retention(&rib_tx, peer).await;
    assert_eq!(
        after.stale_routes, 0,
        "the restored deny chain must withdraw the discarded policy's route"
    );
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn failed_publish_keeps_routes_of_a_member_already_down_before_the_change() {
    let (mut mgr, peer, rib) = fixture().await;
    let rib_tx = mgr.rib_tx.clone();
    let before = retention(&rib_tx, peer).await;
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(&tightened()),
            async {},
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FailedPrecondition(_)
        ),
        "{failure:?}"
    );
    let after = retention(&rib_tx, peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, before.next_deadline);
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    task.abort();
    rib.abort();
}

/// The candidate denies 10.1.0.0/24 and permits 10.2.0.0/24, while CONFIG
/// permits both. The restored CONFIG allows a fresh route from the reconnect,
/// and the candidate's deny chain covers the retained route it discards.
fn old_prefix_policy() -> String {
    CONFIG.replace(
        "[policy.definitions.filter]\ndefault_action = \"permit\"",
        "[policy.definitions.filter]\ndefault_action = \"deny\"\n\
         [[policy.definitions.filter.statements]]\n\
         action = \"permit\"\nprefix = \"10.2.0.0/24\"",
    )
}

fn old_only_prefix_policy() -> String {
    CONFIG.replace(
        "[policy.definitions.filter]\ndefault_action = \"permit\"",
        "[policy.definitions.filter]\ndefault_action = \"deny\"\n\
         [[policy.definitions.filter.statements]]\n\
         action = \"permit\"\nprefix = \"10.1.0.0/24\"",
    )
}

async fn best_prefixes(tx: &mpsc::Sender<RibUpdate>) -> Vec<String> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        reply,
    })
    .await
    .unwrap();
    response
        .await
        .unwrap()
        .into_iter()
        .map(|route| route.prefix.to_string())
        .collect()
}

#[tokio::test]
async fn failed_publish_rollback_withdraws_the_later_suppliers_candidate_route() {
    use super::super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&old_only_prefix_policy()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut old = accept(&mut mgr).await;
    let old_open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    establish_with_open(&mut mgr, &mut old, MEMBER, old_open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut old, 1, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
    drop(old);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Ok(notification) = mgr.session_notify_rx.try_recv() {
                mgr.handle_session_notification(notification).await;
            }
            if !mgr.peers.contains_key(&key(MEMBER)) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first session retires");
    until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;

    // Reconnect B is admitted before staging. Its retirement must use its own
    // supplier cutoff, not the cutoff staged for the earlier session A.
    let mut new = accept(&mut mgr).await;
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                let mut buf = BytesMut::new();
                assert!(matches!(
                    read_bgp_message(&mut new, &mut buf).await,
                    Message::Open(_)
                ));
                let open = with_route_refresh(restarting_open(MEMBER_ASN), false);
                send_bgp_message(&mut new, &Message::Open(open)).await;
                loop {
                    match read_bgp_message(&mut new, &mut buf).await {
                        Message::Keepalive => break,
                        Message::Open(_) => {}
                        other => {
                            panic!("the reconnect did not answer OPEN with KEEPALIVE: {other:?}")
                        }
                    }
                }
                send_bgp_message(&mut new, &Message::Keepalive).await;
                announce_burst(&mut new, 2, 1).await;
                until_retention(&callback_rib, peer, |n, r| n == 2 && r.stale_routes == 1).await;
                drop(new);
                wait_for_retired_members_with_stale(&callback_tx, &callback_rib, &[(peer, 2)])
                    .await;
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    let prefixes = best_prefixes(&rib_tx).await;
    assert!(
        !prefixes.iter().any(|prefix| prefix == "10.2.0.0/24"),
        "rollback must withdraw the route accepted under the discarded policy: {prefixes:?}"
    );
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn failed_publish_rollback_keeps_routes_when_a_member_went_down_before_apply() {
    Box::pin(check_pre_apply_disconnect(false)).await;
}

#[tokio::test]
async fn failed_publish_rollback_keeps_routes_when_idle_arrives_between_restores() {
    Box::pin(check_pre_apply_disconnect(true)).await;
}

async fn check_pre_apply_disconnect(retire_between_restores: bool) {
    use crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish;

    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(CONFIG));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    let open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let primary = mgr.peers[&key(MEMBER)].session_id();
    announce_burst(&mut client, 1, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
    drop(client);
    let notice = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match mgr.session_notify_rx.recv().await {
                Some(notice @ SessionNotification::BackToIdle { session_id, .. })
                    if session_id == primary =>
                {
                    return notice;
                }
                Some(_) => {}
                None => panic!("the notification channel closed"),
            }
        }
    })
    .await
    .expect("the member publishes its idle notice");
    let (_, before) = until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
    let (inject_tx, replacement) =
        rustbgpd_transport::session_notification_channel(mgr.metrics.clone());
    mgr.session_notify_tx = inject_tx.clone();
    mgr.session_notify_rx = replacement;
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let retire = async {
        inject_tx.send(notice).unwrap();
        wait_for_retired_member_with_stale(&tx, &rib_tx, peer).await;
    };
    let candidate = tier_authorized_uds_test_config(&tightened());
    let failure = if retire_between_restores {
        let (relay, mut commands) = mpsc::channel(2);
        let apply = apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            relay,
            candidate,
            async {},
        );
        // The transaction sends the snapshot restore only after the live
        // policy restore replies. Hold just that command at the mailbox
        // until the manager has processed the real idle notification.
        let forward = async {
            let mut retire = Some(Box::pin(retire));
            while let Some(command) = commands.recv().await {
                if matches!(command, InternalCommand::RestoreTransactionConfig { .. })
                    && let Some(retire) = retire.take()
                {
                    retire.await;
                }
                internal.send(command).await.unwrap();
            }
            assert!(
                retire.is_none(),
                "publication failure did not restore the config snapshot"
            );
        };
        tokio::join!(apply, forward).0
    } else {
        apply_live_policy_test_transaction_failing_publish(tx.clone(), internal, candidate, retire)
            .await
    };
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    let after = retention(&rib_tx, peer).await;
    assert_eq!(
        (after.stale_routes, after.next_deadline),
        (1, before.next_deadline),
        "the member went down before the change; its route and GR deadline must survive"
    );
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn failed_publish_rollback_withdraws_when_a_pre_apply_down_member_reconnects_and_drops() {
    use super::super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&old_only_prefix_policy()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut old = accept(&mut mgr).await;
    let old_open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    establish_with_open(&mut mgr, &mut old, MEMBER, old_open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let primary = mgr.peers[&key(MEMBER)].session_id();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
    drop(old);
    let notice = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match mgr.session_notify_rx.recv().await {
                Some(notice @ SessionNotification::BackToIdle { session_id, .. })
                    if session_id == primary =>
                {
                    return notice;
                }
                Some(_) => {}
                None => panic!("the notification channel closed"),
            }
        }
    })
    .await
    .expect("the member publishes its idle notice");
    let (inject_tx, replacement) =
        rustbgpd_transport::session_notification_channel(mgr.metrics.clone());
    mgr.session_notify_tx = inject_tx.clone();
    mgr.session_notify_rx = replacement;
    let mut reconnect = accept(&mut mgr).await;
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                inject_tx.send(notice).unwrap();
                let mut buf = BytesMut::new();
                assert!(matches!(
                    read_bgp_message(&mut reconnect, &mut buf).await,
                    Message::Open(_)
                ));
                let open = with_route_refresh(restarting_open(MEMBER_ASN), false);
                send_bgp_message(&mut reconnect, &Message::Open(open)).await;
                loop {
                    match read_bgp_message(&mut reconnect, &mut buf).await {
                        Message::Keepalive => break,
                        Message::Open(_) => {}
                        other => panic!(
                            "the promoted reconnect did not answer OPEN with KEEPALIVE: {other:?}"
                        ),
                    }
                }
                send_bgp_message(&mut reconnect, &Message::Keepalive).await;
                announce_burst(&mut reconnect, 2, 1).await;
                until_retention(&callback_rib, peer, |n, r| n == 2 && r.stale_routes == 1).await;
                drop(reconnect);
                wait_for_retired_members_with_stale(&callback_tx, &callback_rib, &[(peer, 2)])
                    .await;
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    let prefixes = best_prefixes(&rib_tx).await;
    assert!(
        !prefixes.iter().any(|prefix| prefix == "10.2.0.0/24"),
        "the reconnect established after Apply and its candidate-only route must be withdrawn: {prefixes:?}"
    );
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn failed_publish_rollback_keeps_a_reconnected_members_fresh_route() {
    use super::super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(CONFIG));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut old = accept(&mut mgr).await;
    let old_open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    establish_with_open(&mut mgr, &mut old, MEMBER, old_open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut old, 1, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
    // Admit the reconnect before staging; new accepts and takeovers are
    // refused while the candidate snapshot is staged. The old session
    // retires into a dormant retained record while the promoted reconnect
    // completes its handshake and announces a fresh route.
    let (mut new, _successor) = established_takeover::start_takeover(
        &mut mgr,
        with_route_refresh(restarting_open(MEMBER_ASN), false),
    )
    .await;
    drop(old);
    assert!(mgr.retained_dynamic[&key(MEMBER)].check_at.is_none());
    until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
    let (new_tx, new_rx) = oneshot::channel();
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_rib = rib_tx.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(&old_prefix_policy()),
            async move {
                let mut buf = BytesMut::new();
                loop {
                    match read_bgp_message(&mut new, &mut buf).await {
                        Message::Open(_) => {}
                        Message::Keepalive => break,
                        other => panic!(
                            "the promoted reconnect did not answer OPEN with KEEPALIVE: {other:?}"
                        ),
                    }
                }
                send_bgp_message(&mut new, &Message::Keepalive).await;
                announce_burst(&mut new, 2, 1).await;
                until_retention(&callback_rib, peer, |n, r| n == 2 && r.stale_routes == 1).await;
                new_tx.send(new).unwrap();
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
    assert_eq!(loc_rib_count(&rib_tx).await, 2);
    drop(new_rx.await.unwrap());
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn confirmed_end_clears_a_dormant_retained_rollback_mark() {
    let (mut mgr, _, rib) = fixture().await;
    let _client = accept(&mut mgr).await;
    let member = key(MEMBER);
    let (slot, through) = {
        let retained = mgr.retained_dynamic.get_mut(&member).unwrap();
        assert!(
            retained.check_at.is_none(),
            "the live reconnect makes the retained record dormant"
        );
        retained.theirs = true;
        retained.rollback_purge = true;
        (retained.slot.get().unwrap(), retained.last_session.unwrap())
    };
    mgr.confirm_retained_end(&member, slot, through);
    assert!(
        !mgr.retained_dynamic[&member].rollback_purge,
        "a confirmed end clears the rollback mark even while the record is dormant"
    );

    mgr.retained_dynamic
        .get_mut(&member)
        .unwrap()
        .rollback_purge = true;
    mgr.commit_import_retention().await.unwrap();
    assert!(
        !mgr.retained_dynamic[&member].rollback_purge,
        "the transaction boundary ends the mark on every record"
    );
    rib.abort();
}

/// A restore whose retained-route settlement fails leaves imports unknown, so
/// the conditional gates stay as installed.
#[tokio::test]
async fn failed_import_settlement_in_a_restore_fences_conditional_gates() {
    let (mut mgr, _, rib) = fixture().await;
    let _client = accept(&mut mgr).await;
    let staged = mgr.current_config.clone();
    let rollback = mgr
        .stage_transaction_config(staged, crate::peer_manager::TransactionConfigScope::Full)
        .await
        .unwrap();
    let retained = mgr.retained_dynamic.get_mut(&key(MEMBER)).unwrap();
    retained.theirs = true;
    retained.rollback_purge = true;
    mgr.rib_tx = mpsc::channel(1).0;
    mgr.restore_transaction_config(rollback).await.unwrap_err();
    assert!(mgr.conditional_reconcile_fenced);
    rib.abort();
}

#[tokio::test]
async fn failed_publish_keeps_routes_when_the_import_policy_did_not_change() {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(CONFIG));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    let mut open = restarting_open(MEMBER_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let (deadline_tx, deadline_rx) = oneshot::channel();
    let candidate = CONFIG.replace(
        "import_policy_chain = [\"filter\"]",
        "import_policy_chain = [\"filter\"]\nexport_policy_chain = [\"unrelated\"]",
    );
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(&candidate),
            async move {
                announce_burst(&mut client, 1, 1).await;
                until_retention(&callback_rib, peer, |n, _| n == 1).await;
                drop(client);
                wait_for_retired_member_with_stale(&callback_tx, &callback_rib, peer).await;
                deadline_tx
                    .send(retention(&callback_rib, peer).await.next_deadline)
                    .unwrap();
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    let after = retention(&rib_tx, peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, deadline_rx.await.unwrap());
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn failed_publish_keeps_an_older_committed_purge_owed() {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&tightened()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let other = Ipv4Addr::new(127, 0, 0, 10);
    let other_addr = IpAddr::V4(other);
    let other_peer = keep(&mut mgr, other_addr, 2).await;
    let other_session = mgr.retained_dynamic[&key(other_addr)].last_session.unwrap();
    mgr.retention.outstanding_imports.insert(
        (
            key(other_addr),
            super::super::super::retained_dynamic::ImportRetry::Unconfirmed,
        ),
        (other_peer, other_session),
    );
    let other_before = retention(&mgr.rib_tx, other_peer).await;
    let mut client = accept(&mut mgr).await;
    let mut open = restarting_open(MEMBER_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let rib_tx = mgr.rib_tx.clone();
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = rib_tx.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                announce_burst(&mut client, 1, 1).await;
                until_retention(&callback_rib, peer, |n, _| n == 2).await;
                drop(client);
                wait_for_retired_member_with_stale(&callback_tx, &callback_rib, peer).await;
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
        ),
        "{failure:?}"
    );
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    let other_after = retention(&rib_tx, other_peer).await;
    assert_eq!(other_after.stale_routes, 1);
    assert_eq!(other_after.next_deadline, other_before.next_deadline);
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    let (reply, committed) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    committed.await.unwrap().unwrap();
    assert_eq!(retention(&rib_tx, other_peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    task.abort();
    rib.abort();
}

#[tokio::test]
async fn unconfirmed_rollback_withdrawal_fences_like_other_rollback_debt() {
    let (mut mgr, _, rib) = manager_with_rib();
    mgr.replace_current_config(load_test_config(&tightened()));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    let mut open = restarting_open(MEMBER_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let query_rib = mgr.rib_tx.clone();
    let relay_rib = query_rib.clone();
    let mut held = hold_rib(&mut mgr);
    let relay = tokio::spawn(async move {
        while let Some(update) = held.recv().await {
            if let RibUpdate::EndRetainedThrough { reply, .. } = update {
                let _ = reply.send(rustbgpd_rib::RetainedEnd::Unproven);
                continue;
            }
            if relay_rib.send(update).await.is_err() {
                break;
            }
        }
    });
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let task = tokio::spawn(mgr.run());
    let callback_tx = tx.clone();
    let callback_rib = query_rib.clone();
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx.clone(),
            internal,
            tier_authorized_uds_test_config(CONFIG),
            async move {
                announce_burst(&mut client, 1, 1).await;
                until_retention(&callback_rib, peer, |n, _| n == 1).await;
                drop(client);
                wait_for_retired_member_with_stale(&callback_tx, &callback_rib, peer).await;
            },
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::RecoveryRequired {
                reason: rustbgpd_api::runtime_config_settlement::RuntimeConfigFenceReason::KnownDivergence,
                ..
            }
        ),
        "{failure:?}"
    );
    assert_eq!(retention(&query_rib, peer).await.stale_routes, 1);
    task.abort();
    relay.abort();
    rib.abort();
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
        Box::pin(reconnect_before_commit(eor, disconnect)).await;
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
    assert_only_relearned_prefix(&mgr.rib_tx).await;
    rib.abort();
}

async fn assert_only_relearned_prefix(tx: &mpsc::Sender<RibUpdate>) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        reply,
    })
    .await
    .unwrap();
    let best = response.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix.to_string(), "10.2.0.0/24");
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
        mgr.claim_retained_dynamic_imports(&previous, retained_dynamic::ImportEdit::Snapshot);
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
            before_redial: None,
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

/// A live client of the accept-any range that turned out to be in our AS.
async fn internal_wildcard_member(
    mgr: &mut PeerManager,
    config: Config,
    route_refresh: bool,
) -> tokio::net::TcpStream {
    let local = config.global.asn;
    mgr.replace_current_config(config);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(mgr).await;
    let mut open = restarting_open(local);
    if route_refresh {
        open.capabilities.push(Capability::RouteRefresh);
    }
    establish_with_open(mgr, &mut client, MEMBER, open).await;
    assert_eq!(mgr.peers[&key(MEMBER)].remote_asn, local);
    client
}

/// ADR-0112: a client of an accept-any range stays external for as long as
/// its session lives. A reload of something else therefore changes none of
/// its rules, is not refused when the client has no Route Refresh, and
/// leaves a reconnect admitted, which gets the same rules.
#[tokio::test]
async fn an_unrelated_reload_keeps_the_rules_of_an_internal_wildcard_member() {
    for route_refresh in [true, false] {
        let (mut mgr, _, rib) = manager_with_rib();
        let honoring = |text: &str| {
            let mut config = load_test_config(text);
            config.global.honor_graceful_shutdown = true;
            config.global.honor_blackhole = true;
            config
        };
        let client = internal_wildcard_member(&mut mgr, honoring(CONFIG), route_refresh).await;
        let member = key(MEMBER);
        let accepted = mgr.peers[&member].import_policy.clone();
        assert_eq!(accepted.as_ref().unwrap().policies.len(), 3);
        let unrelated = "[policy.definitions.unrelated]\ndefault_action = ";
        let edited = CONFIG.replace(
            &format!("{unrelated}\"permit\""),
            &format!("{unrelated}\"deny\""),
        );
        reload(&mut mgr, honoring(&edited)).await;
        assert_eq!(mgr.peers[&member].import_policy, accepted);
        assert!(mgr.dynamic_takeover_admitted(&member));
        drop(client);
        wait_until_member_leaves(&mut mgr).await;
        let _client = accept(&mut mgr).await;
        assert_eq!(mgr.peers[&member].import_policy, accepted);
        rib.abort();
    }
}

/// Two routes of an internal client, `10.1.0.0/24` and up, that ask for
/// graceful-shutdown treatment.
async fn announce_shutting_down(client: &mut tokio::net::TcpStream, count: u8) {
    use rustbgpd_wire::{
        AsPath, Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode, Origin, PathAttribute, UpdateMessage,
    };
    let nlri: Vec<_> = (0..count)
        .map(|index| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 1, index, 0), 24),
        })
        .collect();
    let attributes = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::LocalPref(200),
        PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN]),
    ];
    let update = UpdateMessage::build(&nlri, &[], &attributes, true, false, Ipv4UnicastMode::Body);
    send_bgp_message(client, &Message::Update(update)).await;
}

/// Wait until the best routes carry these `LOCAL_PREF` values, by prefix.
async fn until_local_prefs(rib: &mpsc::Sender<RibUpdate>, expected: &[u32]) {
    let mut last = Vec::new();
    for _ in 0..1000 {
        let (reply, routes) = oneshot::channel();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        rib.send(RibUpdate::QueryBestRoutes { deadline, reply })
            .await
            .unwrap();
        let mut routes = routes.await.unwrap();
        routes.sort_by_key(|route| route.prefix);
        last = routes.iter().map(rustbgpd_rib::Route::local_pref).collect();
        if last == expected {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("LOCAL_PREF {last:?}, expected {expected:?}");
}

/// The class of a client lasts as long as its session. Once its range names
/// our AS, a Graceful Restart reconnect cannot take the old session over: it
/// would stay external. The next accept is internal. Routes kept from the
/// old session keep the attributes its policy gave them until the client
/// announces them again under the new one, or End-of-RIB removes them.
#[tokio::test]
async fn a_reconnect_after_the_range_became_internal_is_a_new_internal_client() {
    let edited = CONFIG.replacen("remote_asn = 0", "remote_asn = 65001", 1);
    let member = key(MEMBER);
    for (honor, routes) in [(true, 2), (true, 0), (false, 2), (false, 0)] {
        let (mut mgr, real, rib) = manager_with_rib();
        let load = |text: &str| {
            let mut config = load_test_config(text);
            config.global.honor_graceful_shutdown = honor;
            config.global.honor_blackhole = honor;
            config
        };
        let mut old = internal_wildcard_member(&mut mgr, load(CONFIG), true).await;
        let peer = mgr.rib_peer_of(&member);
        let kept = if honor { 0 } else { 200 };
        announce_shutting_down(&mut old, routes).await;
        until_local_prefs(&real, &vec![kept; routes.into()]).await;

        assert!(mgr.dynamic_takeover_admitted(&member));
        // The snapshot step of the sequential reload a range edit takes.
        mgr.adopt_sighup_catalog(load(&edited), vec![]);
        mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
        mgr.settle_snapshot_imports().await.unwrap();
        let managed = &mgr.peers[&member];
        assert!(managed.rfc8212_external, "until its session ends");
        assert!(!mgr.dynamic_takeover_admitted(&member), "honor {honor}");
        let _refused = accept_at(&mut mgr, MEMBER).await;
        assert!(mgr.peers[&member].pending_inbound.is_none());
        assert!(mgr.peers[&member].handle().is_established());

        drop(old);
        wait_until_member_leaves(&mut mgr).await;
        let stale = usize::from(routes);
        until_retention(&real, peer, |n, r| (n, r.stale_routes) == (stale, stale)).await;
        let mut new = accept(&mut mgr).await;
        let local = mgr.current_config.global.asn;
        establish_with_open(&mut mgr, &mut new, MEMBER, restarting_open(local)).await;
        let managed = &mgr.peers[&member];
        assert!(!managed.rfc8212_external);
        assert_eq!(managed.import_policy.as_ref().unwrap().policies.len(), 1);

        until_local_prefs(&real, &vec![kept; routes.into()]).await;
        announce_shutting_down(&mut new, 1).await;
        let mut expected = vec![kept; routes.into()];
        expected.resize(expected.len().max(1), 200);
        expected[0] = 200;
        until_local_prefs(&real, &expected).await;
        send_bgp_message(&mut new, &established_takeover::end_of_rib()).await;
        until_local_prefs(&real, &[200]).await;
        rib.abort();
    }
}

#[tokio::test]
async fn disabling_an_honor_tail_the_supplier_never_installed_keeps_its_routes() {
    let (mut mgr, real, rib) = manager_with_rib();
    let mut initial = load_test_config(CONFIG);
    initial.global.honor_blackhole = true;
    let local = initial.global.asn;
    initial.dynamic_neighbors[0].remote_asn = local;
    mgr.replace_current_config(initial);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(&mut mgr).await;
    establish_with_open(&mut mgr, &mut client, MEMBER, restarting_open(local)).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut client, 1, 1).await;
    until_retention(&real, peer, |n, _| n == 1).await;

    // Changing future accepts does not reinstall the live iBGP chain.
    let mut wildcard = mgr.current_config.clone();
    wildcard.dynamic_neighbors[0].remote_asn = 0;
    mgr.adopt_sighup_catalog(wildcard, vec![]);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    mgr.settle_snapshot_imports().await.unwrap();
    drop(client);
    wait_until_member_leaves(&mut mgr).await;
    let (_, prior) = until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
    mgr.set_honor_blackhole(false, None).await.unwrap();
    let after = retention(&real, peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, prior.next_deadline);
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
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["x.rpol".into()],
            rpol_set("filter", "policy filter { term all { reject } }"),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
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
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["x.rpol".into()],
            rpol_set("b", "policy b { term all { reject } }"),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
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
        .sync_rpol_policies_owned(rpol_snapshot(
            vec!["x.rpol".into()],
            rpol_set("b", "policy b { term all { reject } }"),
            rustbgpd_policy::datasets::DatasetBindings::default(),
        ))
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

/// A snapshot acknowledgement reports failed retained-import settlement
/// instead of confirming after the RIB says the supplier is unproven.
#[tokio::test]
async fn replace_config_snapshot_ack_reports_failed_import_settlement() {
    let (mut mgr, _peer, rib) = fixture().await;
    let first = mgr.retained_dynamic[&key(MEMBER)].last_session;
    assert!(first.is_some(), "the real session registered the retention");

    let downstream = mgr.rib_tx.clone();
    let (relay_tx, mut relay_rx) = mpsc::channel(16);
    mgr.rib_tx = relay_tx;
    let relay = tokio::spawn(async move {
        while let Some(update) = relay_rx.recv().await {
            if let RibUpdate::EndRetainedThrough { reply, .. } = update {
                let _ = reply.send(rustbgpd_rib::RetainedEnd::Unproven);
                continue;
            }
            if downstream.send(update).await.is_err() {
                break;
            }
        }
    });

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(16);
    mgr.rx = cmd_rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let (ack, done) = oneshot::channel();
    internal
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(load_test_config(&tightened())),
            deletions: Vec::new(),
            ack: Some(ack),
        })
        .await
        .unwrap();
    let error = tokio::time::timeout(std::time::Duration::from_secs(10), done)
        .await
        .expect("actor acknowledges the snapshot")
        .unwrap()
        .expect_err("failed import settlement must reject the snapshot ack");
    assert!(
        error.contains("retained route supplier unproven"),
        "{error}"
    );
    actor.abort();
    relay.abort();
    rib.abort();
}
