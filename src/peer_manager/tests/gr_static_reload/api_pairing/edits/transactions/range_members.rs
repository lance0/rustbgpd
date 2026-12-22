//! Which live range members a change to their group's session settings
//! resets: those the ranges in force would accept into the group again.
use super::super::walk::Client;
use super::*;
use crate::config::{DynamicNeighborConfig, PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;

/// Prefix, peer group and AS number of each range.
type Ranges = &'static [(&'static str, &'static str, u32)];

/// The ranges configured after `SOURCE` (`127.0.0.7`) was accepted into
/// `edge` from `127.0.0.0/24`, and whether they still accept it into `edge`.
const RANGES: [(Ranges, bool); 7] = [
    (&[("127.0.0.0/24", "edge", SOURCE_ASN)], true),
    // Narrowed.
    (&[("127.0.0.0/25", "edge", SOURCE_ASN)], true),
    // Split.
    (
        &[
            ("127.0.0.0/25", "edge", SOURCE_ASN),
            ("127.0.0.128/25", "edge", 0),
        ],
        true,
    ),
    // Outside every range.
    (&[("127.0.0.128/25", "edge", SOURCE_ASN)], false),
    // Another group's more specific range, beside the member's own.
    (
        &[
            ("127.0.0.0/24", "edge", SOURCE_ASN),
            ("127.0.0.0/25", "other", SOURCE_ASN),
        ],
        false,
    ),
    // Another group's range, and one of its group elsewhere.
    (
        &[
            ("127.0.0.0/24", "other", SOURCE_ASN),
            ("127.0.1.0/24", "edge", SOURCE_ASN),
        ],
        false,
    ),
    // Its range now takes another AS.
    (&[("127.0.0.0/24", "edge", OBSERVER_ASN)], false),
];

/// 10.1.0.0/24 and 10.2.0.0/24, of which `deny-first` denies the first.
fn route(octet: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, octet, 0, 0), 24)
}

/// A live member of `edge` that is sent both routes, with `ranges` configured
/// since.
async fn member_under(ranges: Ranges) -> (Daemon, TcpStream, Config) {
    let mut config = range_config_with(
        "permit-all",
        r#"
[policy.definitions.deny-first]
default_action = "permit"
[[policy.definitions.deny-first.statements]]
action = "deny"
prefix = "10.1.0.0/24"
"#,
    );
    let edge = config.peer_groups.get_mut("edge").unwrap();
    edge.route_server_client = Some(true);
    let edge = edge.clone();
    config.peer_groups.insert("other".into(), edge);
    let (f, socket) = Box::pin(range_client(config.clone())).await;
    let mut daemon = run(f);
    for octet in [1, 2] {
        daemon
            .rib_tx
            .send(from_observer(route(octet)))
            .await
            .unwrap();
    }
    daemon.sends(2, &ranges).await;
    let accepted = config.dynamic_neighbors[0].clone();
    let ranges: Vec<_> = (ranges.iter())
        .map(|(prefix, group, asn)| DynamicNeighborConfig {
            prefix: (*prefix).into(),
            peer_group: (*group).into(),
            remote_asn: *asn,
            ..accepted.clone()
        })
        .collect();
    if ranges != config.dynamic_neighbors {
        // A transaction cannot edit a range in place, so its own goes first.
        config.dynamic_neighbors.clear();
        daemon.commit(&config).await;
        config.dynamic_neighbors = ranges;
        daemon.commit(&config).await;
    }
    (daemon, socket, config)
}

async fn ended(mut session: TcpStream) {
    use tokio::io::AsyncReadExt as _;
    let ended = async { while !matches!(session.read(&mut [0; 4096]).await, Ok(0) | Err(_)) {} };
    let ended = tokio::time::timeout(Duration::from_secs(5), ended).await;
    ended.expect("the member's session is reset");
}

/// The member connects again once its session was reset.
async fn reconnect(daemon: &Daemon, old: TcpStream) -> Client {
    ended(old).await;
    for _ in 0..200 {
        if let Some(client) = Client::connect(&daemon.peers).await {
            return client;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the member cannot connect again");
}

/// One transaction changes the group's hold time and policy. A member it
/// resets runs both when it is back; one it leaves alone runs neither, and
/// the reply names it.
#[tokio::test]
async fn session_transaction_resets_the_members_its_ranges_accept() {
    for (ranges, reset) in RANGES {
        let (mut daemon, socket, mut config) = Box::pin(member_under(ranges)).await;
        let edge = config.peer_groups.get_mut("edge").unwrap();
        edge.hold_time = Some(45);
        edge.export_policy_chain = vec!["deny-first".into()];
        let response = daemon.apply(&config, "", async { true }).await.unwrap();
        let text = response.human_text;
        let signaled = text.contains("1 live dynamic session(s) signaled to reset");
        assert_eq!(signaled, reset, "{ranges:?}: {text}");
        let kept = text.contains("1 live dynamic session(s) left running: 127.0.0.7");
        assert_eq!(kept, !reset, "{ranges:?}: {text}");
        if reset {
            let mut client = Box::pin(reconnect(&daemon, socket)).await;
            let table = client.table().await.expect("the new session stays up");
            assert_eq!(table, BTreeSet::from([route(2)]), "{ranges:?}");
            assert_eq!(daemon.info().await.hold_time, Some(45), "{ranges:?}");
        } else {
            daemon.sends(2, &ranges).await;
            assert_eq!(daemon.info().await.hold_time, Some(90), "{ranges:?}");
        }
        daemon.stop();
    }
}

/// `SetPeerGroup` with a new discard list resets the same members.
#[tokio::test]
async fn set_peer_group_discard_list_resets_the_members_its_ranges_accept() {
    for (ranges, reset) in RANGES {
        let (daemon, socket, config) = Box::pin(member_under(ranges)).await;
        let mut definition =
            crate::policy_admin::config_peer_group_to_api(&config.peer_groups["edge"]);
        definition.discard_path_attributes = vec![4];
        let mutation = OwnedCatalogMutation::SetPeerGroup {
            name: "edge".into(),
            definition: Box::new(definition),
        };
        let (reply, outcome) = oneshot::channel();
        let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
        daemon.peers.send(command).await.unwrap();
        let outcome = outcome.await.unwrap();
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{ranges:?}: {outcome:?}"
        );
        if reset {
            let _client = Box::pin(reconnect(&daemon, socket)).await;
            assert_eq!(*daemon.info().await.discard_path_attributes, [4]);
        } else {
            daemon.sends(2, &ranges).await;
            let info = daemon.info().await;
            assert_eq!(info.state, rustbgpd_fsm::SessionState::Established);
            assert!(info.discard_path_attributes.is_empty(), "{ranges:?}");
        }
        daemon.stop();
    }
}

/// An operator's drain outlives the reset, in a narrowed range as in the one
/// that accepted the member.
#[tokio::test]
async fn a_reset_range_member_stays_drained() {
    for (ranges, _) in &RANGES[..2] {
        let (mut daemon, socket, mut config) = Box::pin(member_under(ranges)).await;
        Daemon::drain(daemon.peers.clone()).await;
        config.peer_groups.get_mut("edge").unwrap().hold_time = Some(45);
        daemon.commit(&config).await;
        let _client = Box::pin(reconnect(&daemon, socket)).await;
        let info = daemon.info().await;
        assert!(info.graceful_shutdown_advertise_intent, "{ranges:?}");
        daemon.stop();
    }
}

/// A rolled-back transaction does not claim a full restore while a member it
/// could not reset runs on: neither the abort's reply nor, after a timeout,
/// the recorded outcome.
#[tokio::test]
async fn a_rollback_names_the_members_it_could_not_reset() {
    for expires in [false, true] {
        let mut config = range_config("permit-all");
        let (f, _socket) = Box::pin(range_client(config.clone())).await;
        let queue = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
        let mut daemon = run(f);
        // The session takes no command, so neither reset reaches it.
        let _slots = queue.reserve_many(queue.max_capacity()).await.unwrap();
        config.peer_groups.get_mut("edge").unwrap().hold_time = Some(45);
        let timeout = if expires { 1 } else { 60 };
        let applied = daemon.apply_for(&config, "undo", timeout, async { true });
        let text = applied.await.unwrap().human_text;
        assert!(text.contains("could not be signaled"), "{text}");
        let expected = |text: &str| {
            text.contains("runs the restored config. 1 dynamic session(s)/range(s) could not")
                && text.contains("127.0.0.7: stop timed out")
        };
        if expires {
            persist(&mut daemon.persist, async { true }).await;
        } else {
            let text = daemon.abort("undo").await.unwrap().human_text;
            assert!(expected(&text), "{text}");
        }
        let status = daemon.controller.status_fn();
        let mut text = String::new();
        for _ in 0..200 {
            let request = proto::GetConfigTransactionStatusRequest::default();
            text = status(request).await.unwrap().human_text;
            if expected(&text) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(expected(&text), "{text}");
        daemon.stop();
    }
}

/// The commit reopens dynamic accepts before the transaction's reset arrives.
/// A session accepted in between is left alone, unless it still runs the
/// settings of one it replaced.
#[tokio::test]
async fn a_transaction_leaves_a_member_accepted_after_its_commit_alone() {
    let (mut f, socket) = Box::pin(range_client(range_config("permit-all"))).await;
    let accepted = f.mgr.peers[&key(SOURCE)].session_id();
    let (reply, committed) = oneshot::channel();
    let command = PeerManagerCommand::CommitConfigSnapshotStage { reply };
    let _ = Box::pin(f.mgr.dispatch_command(command)).await;
    committed.await.unwrap().unwrap();
    assert!(f.mgr.sessions_before_commit > accepted);

    f.mgr.sessions_before_commit = accepted;
    let range = rustbgpd_api::peer_types::DynamicRangeTarget {
        addr: "127.0.0.0".parse().unwrap(),
        prefix_len: 24,
        peer_group: "edge".into(),
    };
    for stale in [false, true] {
        if stale {
            let edge = f.mgr.current_config.peer_groups.get_mut("edge");
            edge.unwrap().hold_time = Some(45);
        }
        let (reply, outcome) = oneshot::channel();
        let command = PeerManagerCommand::BounceDynamicRangePeers {
            ranges: vec![range.clone()],
            purge_ranges: Vec::new(),
            reply,
        };
        let _ = Box::pin(f.mgr.dispatch_command(command)).await;
        let outcome = outcome.await.unwrap();
        assert_eq!(outcome.signaled, usize::from(stale), "{outcome:?}");
        assert!(outcome.kept.is_empty(), "{outcome:?}");
    }
    ended(socket).await;
    f.rib_task.abort();
}

/// A reload that changes the discard list resets a member whose range an
/// earlier change narrowed.
#[tokio::test]
async fn a_reload_resets_a_member_of_a_narrowed_range() {
    let mut config = range_config("permit-all");
    let edge = config.peer_groups.get_mut("edge").unwrap();
    edge.route_server_client = Some(true);
    let (mut f, socket) = Box::pin(range_client(config)).await;
    f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
    let narrowed = "127.0.0.0/25".to_string();
    f.mgr
        .add_dynamic_range(narrowed, "edge".into(), SOURCE_ASN, None)
        .unwrap();
    let mut config = f.mgr.current_config.clone();
    let edge = config.peer_groups.get_mut("edge").unwrap();
    edge.discard_path_attributes = Some(BTreeSet::from([4]));
    let diff = crate::config::diff_config(&f.mgr.current_config, &config);
    let families = crate::config::SighupReloadFamilies::from_diff(&diff);
    assert_eq!(
        crate::config::classify_sighup_reload(families),
        crate::config::SighupReloadRoute::Generation
    );
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &config).unwrap();
    let reload =
        f.mgr
            .apply_reload_generation(config, actions, PreparedDatasetGeneration::default());
    let outcome = Box::pin(reload).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    ended(socket).await;
    f.rib_task.abort();
}
