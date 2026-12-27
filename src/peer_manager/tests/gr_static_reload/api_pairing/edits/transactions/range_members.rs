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
pub(super) async fn reconnect(daemon: &Daemon, old: TcpStream) -> Client {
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

/// A rolled-back transaction names a member that runs on under the candidate
/// because its reset did not arrive, in the abort's reply and, after a
/// timeout, in the recorded outcome. A member that no reset reached never ran
/// the candidate, so the text says only what is known.
#[tokio::test]
async fn a_rollback_names_the_members_it_could_not_reset() {
    let unconfirmed = |text: &str| {
        text.contains("The reset of 1 dynamic session(s)/range(s) could not be confirmed")
            && text.contains("may still run their old config")
            && text.contains("127.0.0.7: stop timed out")
    };
    for (expires, runs_candidate) in [(false, true), (true, true), (false, false)] {
        let mut config = range_config("permit-all");
        let (mut f, socket) = Box::pin(range_client(config.clone())).await;
        let current = Arc::new(std::sync::Mutex::new(None));
        f.mgr.test_command_hook = Some(Arc::new({
            let current = Arc::clone(&current);
            move |mgr, _| {
                let member = mgr.peers.get(&key(SOURCE));
                *current.lock().unwrap() = member.map(|member| member.handle().commands_sender());
            }
        }));
        let mut daemon = run(f);
        let queue = async |daemon: &Daemon| {
            daemon.info().await;
            current.lock().unwrap().clone().unwrap()
        };
        config.peer_groups.get_mut("edge").unwrap().hold_time = Some(45);
        let timeout = if expires { 3 } else { 60 };
        let old = queue(&daemon).await;
        let full = old.max_capacity() * usize::from(!runs_candidate);
        let slots = old.reserve_many(full).await.unwrap();
        let applied = daemon.apply_for(&config, "undo", timeout, async { true });
        let text = applied.await.unwrap().human_text;
        assert_eq!(unconfirmed(&text), !runs_candidate, "{text}");
        drop(slots);
        let _client = if runs_candidate {
            Some(Box::pin(reconnect(&daemon, socket)).await)
        } else {
            None
        };
        let runs = if runs_candidate { 45 } else { 90 };
        assert_eq!(daemon.info().await.hold_time, Some(runs));

        // The session takes no command, so the rollback cannot reset it.
        let session = queue(&daemon).await;
        let _slots = session.reserve_many(session.max_capacity()).await.unwrap();
        if expires {
            persist(&mut daemon.persist, async { true }).await;
        } else {
            let text = daemon.abort("undo").await.unwrap().human_text;
            assert!(unconfirmed(&text), "{text}");
        }
        let status = daemon.controller.status_fn();
        let mut text = String::new();
        for _ in 0..200 {
            let request = proto::GetConfigTransactionStatusRequest::default();
            text = status(request).await.unwrap().human_text;
            if unconfirmed(&text) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(unconfirmed(&text), "{text}");
        assert_eq!(daemon.info().await.hold_time, Some(runs));
        daemon.stop();
    }
}

/// The commit reopens dynamic accepts before the transaction's reset arrives.
/// A member accepted in between is left alone, unless it still runs the
/// settings or the policies of a session it replaced.
#[tokio::test]
async fn a_transaction_leaves_a_member_accepted_after_its_commit_alone() {
    let deny_all = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
    let config = range_config_with("permit-all", deny_all);
    let (mut f, before) = Box::pin(range_client(config)).await;
    let (reply, committed) = oneshot::channel();
    let command = PeerManagerCommand::CommitConfigSnapshotStage { reply };
    let _ = Box::pin(f.mgr.dispatch_command(command)).await;
    committed.await.unwrap().unwrap();
    let address = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let (after, _) = Box::pin(establish_peer_with(&mut f.mgr, address, dual_stack_open())).await;
    let policy = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let (after_policy, _) =
        Box::pin(establish_peer_with(&mut f.mgr, policy, dual_stack_open())).await;

    let reset = async |mgr: &mut PeerManager| {
        let (reply, outcome) = oneshot::channel();
        let range = rustbgpd_api::peer_types::DynamicRangeTarget {
            addr: "127.0.0.0".parse().unwrap(),
            prefix_len: 24,
            peer_group: "edge".into(),
        };
        let command = PeerManagerCommand::BounceDynamicRangePeers {
            ranges: vec![range],
            purge_ranges: Vec::new(),
            groups: vec!["edge".into()],
            reply,
        };
        let _ = Box::pin(mgr.dispatch_command(command)).await;
        outcome.await.unwrap()
    };
    let outcome = reset(&mut f.mgr).await;
    assert_eq!(outcome.signaled, 1, "{outcome:?}");
    assert!(outcome.kept.is_empty(), "{outcome:?}");
    ended(before).await;
    for member in [address, policy] {
        let info = f.mgr.get_peer_info(&key(member)).await.unwrap();
        assert_eq!(info.state, SessionState::Established);
    }

    // The first member runs the new policy, the other one still the old.
    let edge = f.mgr.current_config.peer_groups.get_mut("edge").unwrap();
    edge.export_policy_chain = vec!["deny-all".into()];
    let resolved = f.mgr.current_config.resolve_dynamic_neighbor(
        address,
        SOURCE_ASN,
        "",
        &f.mgr.current_config.peer_groups["edge"],
        "edge",
        false,
    );
    let export = resolved.unwrap().export_policy;
    f.mgr.peers.get_mut(&key(address)).unwrap().export_policy = export;
    let outcome = reset(&mut f.mgr).await;
    // `before` was not retired yet, so its reset is signaled again.
    assert_eq!(outcome.signaled, 2, "{outcome:?}");
    ended(after_policy).await;

    let edge = f.mgr.current_config.peer_groups.get_mut("edge");
    edge.unwrap().hold_time = Some(45);
    reset(&mut f.mgr).await;
    ended(after).await;
    f.rib_task.abort();
}

/// Another connection from the member, past the daemon's OPEN.
async fn connect(mgr: &mut PeerManager) -> TcpStream {
    connect_from(mgr, SOURCE).await
}

async fn connect_from(mgr: &mut PeerManager, address: IpAddr) -> TcpStream {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap());
    let (socket, accepted) = tokio::join!(socket, listener.accept());
    let mut socket = socket.unwrap();
    mgr.handle_inbound(accepted.unwrap().0, sock(address), None, None)
        .await;
    let open = read_bgp_message(&mut socket, &mut BytesMut::new()).await;
    assert!(matches!(open, Message::Open(_)));
    socket
}

/// A connection that lost the collision sent its OPEN first, with another AS.
/// The member takes the AS of the session it keeps, also if that session's
/// `Established` event was dropped, and a range that takes only that AS
/// resets it.
#[tokio::test]
async fn a_collision_loser_does_not_name_the_members_as() {
    // The second connection replaces the first with its own OPEN, unless the
    // first is Established by the time that OPEN is handled.
    for promoted in [false, true] {
        let mut config = range_config("permit-all");
        config.dynamic_neighbors[0].remote_asn = 0;
        let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(config);
        // Sessions drop every lifecycle event, as they do on a full channel.
        mgr.session_lifecycle_rx.close();
        let first = connect(&mut mgr).await;
        let second = connect(&mut mgr).await;
        let candidate = mgr.peers[&key(SOURCE)].pending_inbound.as_ref();
        let candidate = candidate.unwrap().session_id;
        let (mut winner, mut loser) = if promoted {
            (second, first)
        } else {
            (first, second)
        };
        send_bgp_message(&mut loser, &Message::Open(graceful_open(OBSERVER_ASN))).await;
        let losers_open = mgr.session_notify_rx.recv().await.unwrap();
        send_bgp_message(&mut winner, &Message::Open(dual_stack_open())).await;
        send_bgp_message(&mut winner, &Message::Keepalive).await;
        if promoted {
            mgr.handle_session_notification(losers_open).await;
            assert_ne!(mgr.peers[&key(SOURCE)].session_id(), candidate);
            let winners_open = mgr.session_notify_rx.recv().await.unwrap();
            mgr.handle_session_notification(winners_open).await;
        } else {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !mgr.peers[&key(SOURCE)].handle().is_established() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the first connection establishes");
            mgr.handle_session_notification(losers_open).await;
        }
        ended(loser).await;
        let kept = mgr.peers[&key(SOURCE)].session_id();
        assert_eq!(kept == candidate, promoted);

        await_peer_established(&mut mgr, SOURCE).await;
        // The session can be Established before its OPEN notice is handled.
        while let Ok(notice) = mgr.session_notify_rx.try_recv() {
            mgr.handle_session_notification(notice).await;
        }
        assert_eq!(
            mgr.peers[&key(SOURCE)].remote_asn,
            SOURCE_ASN,
            "promoted: {promoted}"
        );

        mgr.current_config.dynamic_neighbors[0].remote_asn = SOURCE_ASN;
        mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
        let ranges = [rustbgpd_api::peer_types::DynamicRangeTarget {
            addr: "127.0.0.0".parse().unwrap(),
            prefix_len: 24,
            peer_group: "edge".into(),
        }];
        let outcome = mgr
            .bounce_dynamic_peers_for_ranges(&ranges, &[], u64::MAX)
            .await;
        assert_eq!(outcome.signaled, 1, "{outcome:?}");
        ended(winner).await;
        drop(rib_tx);
        rib_task.abort();
    }
}

#[tokio::test]
async fn direct_group_edit_counts_a_purged_range_member_once() {
    for overlap in [true, false] {
        let mut config = range_config("permit-all");
        config
            .peer_groups
            .get_mut("edge")
            .unwrap()
            .route_server_client = Some(true);
        let (mut f, socket) = Box::pin(range_client(config)).await;
        let original = crate::policy_admin::config_peer_group_to_api(
            &f.mgr.current_config.peer_groups["edge"],
        );
        let mut with_discard = original.clone();
        with_discard.discard_path_attributes = vec![4];
        let edit = |definition| OwnedCatalogMutation::SetPeerGroup {
            name: "edge".into(),
            definition: Box::new(definition),
        };
        let mut next = if overlap {
            // With no readmitting range, this edit advances the catalog but leaves
            // the session running its original discard list. Restore admission.
            f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
            mutate(&mut f, edit(with_discard)).await;
            f.mgr
                .add_dynamic_range("127.0.0.0/24".into(), "edge".into(), SOURCE_ASN, None)
                .unwrap();
            original
        } else {
            with_discard
        };
        next.export_policy_chain = vec!["deny-target".into()];
        let before = f.mgr.peers[&key(SOURCE)].export_policy.clone();
        let mut events = f.mgr.policy_events_tx.subscribe();
        mutate(&mut f, edit(next)).await;
        assert_eq!(f.mgr.peers[&key(SOURCE)].export_policy != before, overlap);
        ended(socket).await;
        let event = events.try_recv().unwrap();
        assert_eq!(event.target_type, "peer_group");
        assert_eq!(event.target, "edge");
        assert_eq!(event.affected_peer_count, 1, "policy overlap: {overlap}");
        f.rib_task.abort();
    }
}

/// A reload that changes the discard list resets a member whose range an
/// earlier change narrowed. Until the old session ends, queries name the
/// range that accepted it.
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
    let mut events = f.mgr.policy_events_tx.subscribe();
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &config).unwrap();
    let reload =
        f.mgr
            .apply_reload_generation(config, actions, PreparedDatasetGeneration::default());
    let outcome = Box::pin(reload).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let info = f.mgr.get_peer_info(&key(SOURCE)).await.unwrap();
    assert_eq!(info.accepted_dynamic_range.unwrap().prefix_len, 24);
    ended(socket).await;
    let event = events.try_recv().unwrap();
    assert_eq!(event.target, "edge");
    assert_eq!(event.affected_peer_count, 1);
    f.rib_task.abort();
}

/// A session of an any-AS range can be Established while its OPEN notice
/// still waits. A change that makes the group external-only then leaves the
/// member up, since it might be a local-AS one that cannot come back. A range
/// that still takes every AS resets it.
#[tokio::test]
async fn a_member_whose_as_is_unknown_is_reset_only_if_every_as_is_accepted() {
    const LOCAL_ASN: u32 = 65001;
    for external_only in [true, false] {
        let mut config = range_config("permit-all");
        config.dynamic_neighbors[0].remote_asn = 0;
        assert_eq!(config.global.asn, LOCAL_ASN);
        let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(config);
        let mut socket = connect(&mut mgr).await;
        send_bgp_message(&mut socket, &Message::Open(graceful_open(LOCAL_ASN))).await;
        send_bgp_message(&mut socket, &Message::Keepalive).await;
        let established = async {
            loop {
                let session = mgr.peers[&key(SOURCE)].handle().commands_sender();
                let state = PeerHandle::query_state_with(session, Duration::from_secs(1)).await;
                if state.is_some_and(|state| state.fsm_state == SessionState::Established) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        let established = tokio::time::timeout(Duration::from_secs(5), established);
        established.await.expect("the session establishes");
        assert_eq!(mgr.peers[&key(SOURCE)].remote_asn, 0);

        let edge = mgr.current_config.peer_groups.get_mut("edge").unwrap();
        edge.hold_time = Some(45);
        edge.route_server_client = external_only.then_some(true);
        let ranges = [rustbgpd_api::peer_types::DynamicRangeTarget {
            addr: "127.0.0.0".parse().unwrap(),
            prefix_len: 24,
            peer_group: "edge".into(),
        }];
        let outcome = mgr
            .bounce_dynamic_peers_for_ranges(&ranges, &[], u64::MAX)
            .await;
        assert_eq!(outcome.signaled, usize::from(!external_only), "{outcome:?}");
        let kept = mgr.members_left_running(|group| group == "edge");
        assert_eq!(kept.len(), usize::from(external_only), "{kept:?}");
        rib_task.abort();
    }
}

/// A reset keeps the member's routes under graceful restart, unless the group
/// now has another import policy: those routes were accepted by the old one.
#[tokio::test]
async fn a_reset_withdraws_the_routes_of_an_import_policy_that_changed() {
    for (ranges, _) in &RANGES[..2] {
        for import_changes in [false, true] {
            let (mut daemon, mut socket, mut config) = Box::pin(member_under(ranges)).await;
            let update = peer_update([10, 9, 0, 0], None);
            send_bgp_message(&mut socket, &update).await;
            await_loc_rib_count(&daemon.rib_tx, 3).await;
            let edge = config.peer_groups.get_mut("edge").unwrap();
            edge.hold_time = Some(45);
            if import_changes {
                edge.import_policy_chain = vec!["deny-first".into()];
            }
            daemon.commit(&config).await;
            ended(socket).await;
            // Once the manager retired the member, its session has decided
            // what is retained.
            let retired = async {
                loop {
                    let (reply, info) = oneshot::channel();
                    let peer = key(SOURCE);
                    let command = PeerManagerCommand::GetPeerState { peer, reply };
                    daemon.peers.send(command).await.unwrap();
                    if info.await.unwrap().is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let retired = tokio::time::timeout(Duration::from_secs(5), retired);
            retired.await.expect("the member is retired");
            let kept = loc_rib_count(&daemon.rib_tx).await;
            let want = 2 + usize::from(!import_changes);
            assert_eq!(kept, want, "{ranges:?}, import changes: {import_changes}");
            daemon.stop();
        }
    }
}

/// A reset reaches the member's first connection while a second one, which
/// started from the same old settings, waits for the collision verdict. The
/// first ends before the verdict, and the second does not take its place.
#[tokio::test]
async fn a_reset_member_does_not_keep_its_old_settings_through_a_collision() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(range_config("permit-all"));
    let _first = connect(&mut mgr).await;
    let mut second = connect(&mut mgr).await;
    let candidate = mgr.peers[&key(SOURCE)].pending_inbound.as_ref();
    let candidate = candidate.unwrap().session_id;
    send_bgp_message(&mut second, &Message::Open(dual_stack_open())).await;
    let open = mgr.session_notify_rx.recv().await.unwrap();
    assert!(matches!(
        &open,
        SessionNotification::OpenReceived { session_id, .. } if *session_id == candidate
    ));

    let edge = mgr.current_config.peer_groups.get_mut("edge").unwrap();
    edge.hold_time = Some(45);
    let ranges = [rustbgpd_api::peer_types::DynamicRangeTarget {
        addr: "127.0.0.0".parse().unwrap(),
        prefix_len: 24,
        peer_group: "edge".into(),
    }];
    let outcome = mgr
        .bounce_dynamic_peers_for_ranges(&ranges, &[], u64::MAX)
        .await;
    assert_eq!(outcome.signaled, 1, "{outcome:?}");
    mgr.handle_session_notification(open).await;
    assert!(!mgr.peers.contains_key(&key(SOURCE)));
    ended(second).await;
    rib_task.abort();
}

/// The member's session drops after a transaction committed and before its
/// reset arrives, with the idle notice handled by then or still queued. The
/// reset still withdraws what the old import policy accepted and graceful
/// restart kept.
#[tokio::test]
async fn a_reset_reaches_the_routes_of_a_member_that_dropped_after_the_commit() {
    for retired_first in [true, false] {
        for import_changes in [true, false] {
            let case = format!("retired first: {retired_first}, import changes: {import_changes}");
            let deny_all = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
            let config = range_config_with("permit-all", deny_all);
            let (mut f, mut socket) = Box::pin(range_client(config)).await;
            send_bgp_message(&mut socket, &peer_update([10, 9, 0, 0], None)).await;
            await_loc_rib_count(&f.rib_tx, 1).await;
            let mut next = f.mgr.current_config.clone();
            let edge = next.peer_groups.get_mut("edge").unwrap();
            edge.hold_time = Some(45);
            if import_changes {
                edge.import_policy_chain = vec!["deny-all".into()];
            }
            let full = crate::peer_manager::TransactionConfigScope::Full;
            Box::pin(f.mgr.stage_transaction_config(next, full))
                .await
                .unwrap();
            let (reply, committed) = oneshot::channel();
            let command = PeerManagerCommand::CommitConfigSnapshotStage { reply };
            let _ = Box::pin(f.mgr.dispatch_command(command)).await;
            committed.await.unwrap().unwrap();

            let session = f.mgr.peers[&key(SOURCE)].session_id();
            drop(socket);
            let end = f.mgr.peers[&key(SOURCE)]
                .handle()
                .session_end_retention_state();
            let ended = async {
                while !end.get().theirs {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let ended = tokio::time::timeout(Duration::from_secs(5), ended);
            ended.await.expect("the session ends");
            if retired_first {
                await_back_to_idle(&mut f.mgr, session).await;
                assert!(!f.mgr.peers.contains_key(&key(SOURCE)), "{case}");
            }
            assert_eq!(loc_rib_count(&f.rib_tx).await, 1, "{case}");

            let (reply, outcome) = oneshot::channel();
            let command = PeerManagerCommand::BounceDynamicRangePeers {
                ranges: vec![rustbgpd_api::peer_types::DynamicRangeTarget {
                    addr: "127.0.0.0".parse().unwrap(),
                    prefix_len: 24,
                    peer_group: "edge".into(),
                }],
                purge_ranges: Vec::new(),
                groups: vec!["edge".into()],
                reply,
            };
            let _ = Box::pin(f.mgr.dispatch_command(command)).await;
            let outcome = outcome.await.unwrap();
            assert!(outcome.failures.is_empty(), "{case}: {outcome:?}");
            if !retired_first {
                await_back_to_idle(&mut f.mgr, session).await;
            }
            let kept = loc_rib_count(&f.rib_tx).await;
            assert_eq!(kept, usize::from(!import_changes), "{case}");
            f.rib_task.abort();
        }
    }
}

/// A reset compares an edited `.rpol` import policy with the installed one
/// once, however many members run it. So does the report of the members that
/// no range accepts.
#[tokio::test]
async fn a_reset_compiles_the_import_policies_once_for_all_members() {
    let dir = tempfile::tempdir().unwrap();
    let rpol = dir.path().join("import.rpol");
    let load = |action: &str| {
        std::fs::write(
            &rpol,
            format!("policy inbound {{ term any {{ {action} }} }}"),
        )
        .unwrap();
        let files = format!("[policy]\nrpol_files = [{rpol:?}]\n[global]");
        let base = BASE.replacen("[global]", &files, 1);
        let path = dir.path().join("rustbgpd.toml");
        let toml = format!(
            r#"{base}
[peer_groups.edge]
import_policy_chain = ["inbound"]
export_policy_chain = ["permit-all"]

[[dynamic_neighbors]]
prefix = "127.0.0.0/24"
remote_asn = {SOURCE_ASN}
peer_group = "edge"
"#
        );
        std::fs::write(&path, tier_authorized_uds_test_config(&toml)).unwrap();
        Config::load_with_diagnostics(path.to_str().unwrap()).unwrap()
    };
    let compiles = || rustbgpd_policy::engine::CHAIN_COMPILES.get();
    for (members, range_left) in [(8, true), (32, true), (8, false), (32, false)] {
        let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(load("accept"));
        let mut clients = Vec::new();
        for host in 1..=members {
            let address = IpAddr::V4(Ipv4Addr::new(127, 0, 0, host));
            clients.push(connect_from(&mut mgr, address).await);
        }
        mgr.current_config = load("reject");
        if !range_left {
            mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
        }
        let ranges = [rustbgpd_api::peer_types::DynamicRangeTarget {
            addr: "127.0.0.0".parse().unwrap(),
            prefix_len: 24,
            peer_group: "edge".into(),
        }];
        let before = compiles();
        let settled = if range_left {
            let outcome = mgr
                .bounce_dynamic_peers_for_ranges(&ranges, &[], u64::MAX)
                .await;
            outcome.signaled
        } else {
            mgr.members_left_running(|_| true).len()
        };
        let work = compiles() - before;
        assert_eq!(settled, usize::from(members));
        assert_eq!(work, 2, "{members} members: the old and the new policy");
        rib_task.abort();
    }
}
