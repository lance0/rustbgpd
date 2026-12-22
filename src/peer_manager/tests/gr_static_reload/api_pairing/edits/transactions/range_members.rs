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

/// One reload narrows the range and changes the discard list: the ranges of
/// the reloaded file decide.
#[tokio::test]
async fn a_reload_resets_a_member_of_the_range_it_narrows() {
    let mut config = range_config("permit-all");
    config
        .peer_groups
        .get_mut("edge")
        .unwrap()
        .route_server_client = Some(true);
    let (mut f, socket) = Box::pin(range_client(config.clone())).await;
    config.dynamic_neighbors[0].prefix = "127.0.0.0/25".into();
    let edge = config.peer_groups.get_mut("edge").unwrap();
    edge.discard_path_attributes = Some(BTreeSet::from([4]));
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
