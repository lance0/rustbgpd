//! Catalog and neighbor edits against live sessions: what a client is sent
//! after an edit is what the configuration then in force sends.
use super::*;
use rustbgpd_api::peer_types::{
    NamedPolicyDefinition, OwnedNeighborMutation, OwnedNeighborMutationError,
    OwnedNeighborMutationOutcome, PeerLifecycleError, PresenceAwareNeighborCreate, RemoteAsnMode,
};

#[cfg(target_os = "linux")]
mod run_walk;
mod transactions;
mod walk;

/// `SOURCE` is accepted from a dynamic range that inherits `edge`.
fn range_config(policy: &str) -> Config {
    range_config_with(policy, "")
}

fn range_config_with(policy: &str, more: &str) -> Config {
    load_test_config(&format!(
        r#"{BASE}
[peer_groups.edge]
families = ["ipv4_unicast", "ipv6_unicast"]
export_policy_chain = ["{policy}"]

[[dynamic_neighbors]]
prefix = "127.0.0.0/24"
remote_asn = {SOURCE_ASN}
peer_group = "edge"
{more}"#
    ))
}

fn dual_stack_open() -> OpenMessage {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::MultiProtocol {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    open
}

/// A real session accepted from the range, on a running RIB.
async fn range_client(initial: Config) -> (Retained, TcpStream) {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(initial);
    let updates = register_observer(&rib_tx).await;
    let (socket, _) = Box::pin(establish_source_with(&mut mgr, dual_stack_open())).await;
    assert!(mgr.peers[&key(SOURCE)].is_dynamic);
    let source_peer = mgr.rib_peer_of(&key(SOURCE));
    let observer = Observer {
        updates,
        routes: BTreeSet::new(),
        withdrawn: BTreeSet::new(),
    };
    (
        Retained {
            mgr,
            rib_tx,
            rib_task,
            observer,
            source_peer,
        },
        socket,
    )
}

async fn mutate(f: &mut Retained, mutation: OwnedCatalogMutation) {
    let (reply, response) = oneshot::channel();
    let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
    let _ = Box::pin(f.mgr.dispatch_command(command)).await;
    let outcome = response.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    f.mgr.run_due_reconciles().await;
}

fn policy_definition(config: &Config, name: &str) -> NamedPolicyDefinition {
    let definition = &config.policy.definitions[name];
    let statements = definition.statements.iter();
    NamedPolicyDefinition {
        default_action: definition.default_action.clone(),
        statements: statements
            .map(crate::policy_admin::config_statement_to_api)
            .collect(),
    }
}

/// `SetPolicy` that makes `permit-all` deny `target()`.
fn deny_target() -> OwnedCatalogMutation {
    OwnedCatalogMutation::SetPolicy {
        name: "permit-all".into(),
        definition: Box::new(policy_definition(&load_test_config(BASE), "deny-target")),
    }
}

/// `target()` and `barrier()` carry the same attributes, so the client is sent
/// both in one UPDATE or the target is withheld.
fn from_observer(prefix: Ipv4Prefix) -> RibUpdate {
    let mut route = route_from_peer(
        Prefix::V4(prefix),
        "10.0.0.3".parse().unwrap(),
        rustbgpd_rib::RouteOrigin::Ebgp,
        0,
        OBSERVER,
    );
    route.attributes = rustbgpd_rib::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(path(vec![OBSERVER_ASN])),
    ]);
    RibUpdate::RoutesReceived {
        peer: observer_peer(),
        session_id: 1,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// Whether the client is sent `target()`, read up to the barrier route.
async fn target_reaches(rib_tx: &mpsc::Sender<RibUpdate>, socket: &mut TcpStream) -> bool {
    rib_tx.send(from_observer(target())).await.unwrap();
    rib_tx.send(from_observer(barrier())).await.unwrap();
    !read_exports(socket).await.paths.is_empty()
}

/// Control: the route reaches the client before any edit.
#[tokio::test]
async fn a_live_range_member_is_sent_what_its_policy_permits() {
    let (f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
    assert!(target_reaches(&f.rib_tx, &mut socket).await);
    f.rib_task.abort();
}

/// Control: with no group edit in between, a policy edit reaches the live
/// range member.
#[tokio::test]
async fn policy_edit_reaches_a_live_range_member() {
    let (mut f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
    mutate(&mut f, deny_target()).await;
    assert!(!target_reaches(&f.rib_tx, &mut socket).await);
    f.rib_task.abort();
}

/// A group edit that needs a reconnect defers the live range member, so a
/// policy edit skips it. Once the group edit is taken back, nothing is left to
/// wait for: the member must run the policy in force.
#[tokio::test]
async fn reverted_group_edit_leaves_no_old_policy_on_a_live_range_member() {
    let (mut f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
    let session = f.mgr.peers[&key(SOURCE)].session_id();
    let original =
        crate::policy_admin::config_peer_group_to_api(&f.mgr.current_config.peer_groups["edge"]);
    let mut edited = original.clone();
    edited.hold_time = Some(45);
    for mutation in [
        OwnedCatalogMutation::SetPeerGroup {
            name: "edge".into(),
            definition: Box::new(edited),
        },
        deny_target(),
        OwnedCatalogMutation::SetPeerGroup {
            name: "edge".into(),
            definition: Box::new(original),
        },
    ] {
        mutate(&mut f, mutation).await;
    }
    let member = &f.mgr.peers[&key(SOURCE)];
    assert_eq!(member.session_id(), session);
    assert!(!member.dynamic_policy_deferred(&f.mgr.current_config, false));
    assert!(
        !target_reaches(&f.rib_tx, &mut socket).await,
        "the running configuration denies this route"
    );
    f.rib_task.abort();
}

/// A group edit that needs a reconnect keeps the member's policy with its
/// session settings until then.
#[tokio::test]
async fn group_policy_edit_with_a_new_hold_time_waits_for_a_reconnect() {
    let (mut f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
    let mut edited =
        crate::policy_admin::config_peer_group_to_api(&f.mgr.current_config.peer_groups["edge"]);
    edited.hold_time = Some(45);
    edited.export_policy_chain = vec!["deny-target".into()];
    let mutation = OwnedCatalogMutation::SetPeerGroup {
        name: "edge".into(),
        definition: Box::new(edited),
    };
    mutate(&mut f, mutation).await;
    assert!(target_reaches(&f.rib_tx, &mut socket).await);
    f.rib_task.abort();
}

/// Writing the default hold time into the group changes no member's session,
/// so the policy in the same edit has no reconnect to wait for.
#[tokio::test]
async fn group_policy_edit_with_an_explicit_default_reaches_a_live_range_member() {
    let (mut f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
    let mut edited =
        crate::policy_admin::config_peer_group_to_api(&f.mgr.current_config.peer_groups["edge"]);
    edited.hold_time = Some(90);
    edited.export_policy_chain = vec!["deny-target".into()];
    mutate(
        &mut f,
        OwnedCatalogMutation::SetPeerGroup {
            name: "edge".into(),
            definition: Box::new(edited),
        },
    )
    .await;
    let member = &f.mgr.peers[&key(SOURCE)];
    assert!(!member.dynamic_policy_deferred(&f.mgr.current_config, false));
    assert!(
        !target_reaches(&f.rib_tx, &mut socket).await,
        "the running configuration denies this route"
    );
    f.rib_task.abort();
}

/// With no range left for the group, policy and group edits still reach the
/// member; only a transaction does not.
#[tokio::test]
async fn targeted_edits_reach_a_member_no_range_admits() {
    for group_edit in [false, true] {
        let (mut f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
        f.mgr.current_config.dynamic_neighbors.clear();
        let mut edited = crate::policy_admin::config_peer_group_to_api(
            &f.mgr.current_config.peer_groups["edge"],
        );
        edited.export_policy_chain = vec!["deny-target".into()];
        let mutation = if group_edit {
            OwnedCatalogMutation::SetPeerGroup {
                name: "edge".into(),
                definition: Box::new(edited),
            }
        } else {
            deny_target()
        };
        mutate(&mut f, mutation).await;
        assert!(
            !target_reaches(&f.rib_tx, &mut socket).await,
            "{group_edit}"
        );
        f.rib_task.abort();
    }
}

/// The policy event counts each member once, live range members included,
/// whether the group edit is applied in place or rebuilds the static member.
#[tokio::test]
async fn group_edit_counts_a_range_member_once() {
    let static_member =
        "[[neighbors]]\naddress = \"192.0.2.7\"\nremote_asn = 65002\npeer_group = \"edge\"\n";
    for (hold_time, sibling, count) in [
        (None, "", 1),
        (Some(90), "", 1),
        (None, static_member, 2),
        (Some(90), static_member, 2),
    ] {
        let initial = range_config_with("permit-all", sibling);
        let (mut f, mut socket) = Box::pin(range_client(initial)).await;
        if !sibling.is_empty() {
            let sibling = "192.0.2.7".parse().unwrap();
            let handle = fake_peer_handle(sibling, SessionState::Idle, None, Arc::default());
            insert_test_managed_peer(&mut f.mgr, sibling, handle, false);
        }
        let mut events = f.mgr.policy_events_tx.subscribe();
        let mut edited = crate::policy_admin::config_peer_group_to_api(
            &f.mgr.current_config.peer_groups["edge"],
        );
        edited.hold_time = hold_time;
        edited.export_policy_chain = vec!["deny-target".into()];
        let mutation = OwnedCatalogMutation::SetPeerGroup {
            name: "edge".into(),
            definition: Box::new(edited),
        };
        mutate(&mut f, mutation).await;
        let event = events.try_recv().unwrap();
        assert_eq!(event.affected_peer_count, count, "{hold_time:?} {sibling}");
        assert!(events.try_recv().is_err(), "one edit, one event");
        assert!(!target_reaches(&f.rib_tx, &mut socket).await);
        f.rib_task.abort();
    }
}

/// The same edit while rebuilding a static member of the group fails. With
/// `lose_restore`, the live member never answers the restore of its policy.
async fn failed_group_edit(lose_restore: bool) -> (OwnedCatalogMutationOutcome, bool) {
    let sibling: IpAddr = "192.0.2.7".parse().unwrap();
    let member =
        "[[neighbors]]\naddress = \"192.0.2.7\"\nremote_asn = 65002\npeer_group = \"edge\"\n";
    let initial = range_config_with("permit-all", member);
    let (mut f, mut socket) = Box::pin(range_client(initial)).await;
    insert_test_managed_peer(&mut f.mgr, sibling, closed_peer_handle(), false);
    f.mgr.inject_reconfigure_failures.insert(key(sibling), 0);
    if lose_restore {
        let session = f.mgr.peers[&key(SOURCE)].session_id();
        let running = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
        let (commands, mut received) = mpsc::channel(8);
        let proxy = tokio::spawn(async move {
            let mut installs = 0;
            while let Some(command) = received.recv().await {
                if matches!(command, PeerCommand::UpdateExportPolicy { .. }) {
                    installs += 1;
                    if installs > 1 {
                        continue;
                    }
                }
                let _ = running.send(command).await;
            }
            Ok(())
        });
        let handle = PeerHandle::from_parts(commands, proxy);
        let real = f.mgr.peers.replace_handle(&key(SOURCE), handle, session);
        std::mem::forget(real);
    }
    let mut edited =
        crate::policy_admin::config_peer_group_to_api(&f.mgr.current_config.peer_groups["edge"]);
    edited.hold_time = Some(90);
    edited.export_policy_chain = vec!["deny-target".into()];
    let (reply, response) = oneshot::channel();
    let mutation = OwnedCatalogMutation::SetPeerGroup {
        name: "edge".into(),
        definition: Box::new(edited),
    };
    let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
    let _ = Box::pin(f.mgr.dispatch_command(command)).await;
    let outcome = response.await.unwrap();
    let sent = target_reaches(&f.rib_tx, &mut socket).await;
    f.rib_task.abort();
    (outcome, sent)
}

#[tokio::test]
async fn failed_group_edit_returns_a_live_range_member_to_its_policy() {
    let (outcome, sent) = Box::pin(failed_group_edit(false)).await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert!(sent, "the running configuration permits this route");
}

#[tokio::test]
async fn group_edit_that_cannot_restore_a_range_member_is_ambiguous() {
    let (outcome, _) = Box::pin(failed_group_edit(true)).await;
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "{outcome:?}"
    );
}

/// Stands in front of the RIB; holds every command while `hold` is taken.
fn hold_rib(mgr: &mut PeerManager) -> Arc<tokio::sync::Mutex<()>> {
    let hold = Arc::new(tokio::sync::Mutex::new(()));
    let (tx, mut rx) = mpsc::channel(1);
    let rib = std::mem::replace(&mut mgr.rib_tx, tx);
    let gate = Arc::clone(&hold);
    tokio::spawn(async move {
        loop {
            let open = gate.lock().await;
            let Some(command) = rx.recv().await else {
                return;
            };
            drop(open);
            rib.send(command).await.unwrap();
        }
    });
    hold
}

/// Stop the RIB's intake with its mailbox full.
async fn fill_rib_mailbox(
    mgr: &PeerManager,
    stall: &Arc<tokio::sync::Mutex<()>>,
) -> tokio::sync::OwnedMutexGuard<()> {
    let query = || {
        let (reply, _) = oneshot::channel();
        let _ = mgr.rib_tx.try_send(RibUpdate::QueryLocRibCount { reply });
    };
    let stalled = loop {
        query();
        if let Ok(stalled) = Arc::clone(stall).try_lock_owned() {
            break stalled;
        }
        tokio::task::yield_now().await;
    };
    while mgr.rib_tx.capacity() > 0 {
        query();
        tokio::task::yield_now().await;
    }
    stalled
}

/// A manager whose `edge` group carries a conditional advertisement that
/// withholds everything (its condition route is absent), with no neighbor.
fn gated_group() -> Config {
    gated_group_with("")
}

fn gated_group_with(more: &str) -> Config {
    load_test_config(&format!(
        r#"{BASE}
[policy.conditional_advertisements.backup]
advertise_policy = "permit-all"
advertise_if = "present"
condition_prefixes = ["172.20.0.0/16"]
settle_time = 0
[peer_groups.edge]
families = ["ipv4_unicast", "ipv6_unicast"]
export_policy_chain = ["permit-all"]
conditional_advertisements = ["backup"]
{more}"#
    ))
}

/// `AddNeighbor` for a neighbor of the group `edge`.
fn create(address: IpAddr) -> PresenceAwareNeighborCreate {
    PresenceAwareNeighborCreate {
        address: Some(address),
        interface: None,
        remote_asn: SOURCE_ASN,
        remote_asn_mode: RemoteAsnMode::default(),
        description: None,
        peer_group: Some("edge".into()),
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
    }
}

async fn add_to_gated_group(mgr: &mut PeerManager) -> OwnedNeighborMutationOutcome {
    let (reply, response) = oneshot::channel();
    let command = PeerManagerCommand::OwnedNeighborMutation {
        mutation: OwnedNeighborMutation::Add(Box::new(create(SOURCE))),
        reply,
    };
    let _ = Box::pin(mgr.dispatch_command(command)).await;
    response.await.unwrap()
}

/// With the RIB answering, the gate is in place before the session.
#[tokio::test]
async fn an_added_neighbor_is_gated() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(gated_group());
    let updates = register_observer(&rib_tx).await;
    let outcome = Box::pin(add_to_gated_group(&mut mgr)).await;
    assert!(
        matches!(outcome, OwnedNeighborMutationOutcome::Success),
        "{outcome:?}"
    );
    assert_eq!(mgr.conditional_advertisements.attachments.len(), 1);

    let (mut socket, _) = Box::pin(establish_source_with(&mut mgr, dual_stack_open())).await;
    let source_peer = mgr.rib_peer_of(&key(SOURCE));
    let f = Retained {
        mgr,
        rib_tx,
        rib_task,
        observer: Observer {
            updates,
            routes: BTreeSet::new(),
            withdrawn: BTreeSet::new(),
        },
        source_peer,
    };
    announce_prefix(&f, target()).await;
    let sent = tokio::time::timeout(Duration::from_secs(2), async {
        let mut buf = BytesMut::new();
        loop {
            if let Message::Update(update) = read_bgp_message(&mut socket, &mut buf).await {
                let parsed = update.parse(true, false, &[]).unwrap();
                if parsed.announced.iter().any(|n| n.prefix == target()) {
                    return;
                }
            }
        }
    })
    .await
    .is_ok();
    f.rib_task.abort();
    assert!(!sent, "the running configuration withholds this route");
}

/// A gate the RIB cannot take refuses the add, and nothing is left behind.
#[tokio::test]
async fn an_add_whose_gate_cannot_be_queued_is_refused_whole() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(gated_group());
    let config = mgr.current_config.clone();
    let gates = mgr.conditional_advertisements.clone();
    let stall = hold_rib(&mut mgr);
    let stalled = fill_rib_mailbox(&mgr, &stall).await;

    let outcome = Box::pin(add_to_gated_group(&mut mgr)).await;
    assert!(
        matches!(
            outcome,
            OwnedNeighborMutationOutcome::RejectedNoEffect(OwnedNeighborMutationError::Peer(
                PeerLifecycleError::Unavailable(_)
            ))
        ),
        "{outcome:?}"
    );
    assert!(mgr.peers.is_empty());
    assert_eq!(mgr.current_config, config);
    assert_eq!(mgr.conditional_advertisements, gates);
    assert!(!mgr.conditional_reconcile_pending);
    assert!(!mgr.conditional_install_uncertain && !mgr.conditional_reconcile_fenced);

    // The refusal is not sticky.
    drop(stalled);
    let outcome = Box::pin(add_to_gated_group(&mut mgr)).await;
    assert!(
        matches!(outcome, OwnedNeighborMutationOutcome::Success),
        "{outcome:?}"
    );
    rib_task.abort();
}

/// Relay to the RIB, noting each gate install and restore. `lose_restore`
/// drops the restore instead of relaying it.
fn log_gates(
    mgr: &mut PeerManager,
    lose_restore: bool,
) -> Arc<std::sync::Mutex<Vec<&'static str>>> {
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (tx, mut rx) = mpsc::channel(8);
    let rib = std::mem::replace(&mut mgr.rib_tx, tx);
    let gates = Arc::clone(&log);
    tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match &command {
                RibUpdate::InstallConditionalAdvertisements { .. } => {
                    gates.lock().unwrap().push("install");
                }
                RibUpdate::RestoreConditionalAdvertisements { .. } => {
                    gates.lock().unwrap().push("restore");
                    if lose_restore {
                        continue;
                    }
                }
                _ => {}
            }
            rib.send(command).await.unwrap();
        }
    });
    log
}

/// An add that fails after its gate was installed takes the gate back before
/// it reports: a later connection from the address must not find it.
#[tokio::test]
async fn a_failed_add_takes_its_gate_back() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(gated_group());
    let config = mgr.current_config.clone();
    let gates = mgr.conditional_advertisements.clone();
    let log = log_gates(&mut mgr, false);
    mgr.fail_next_peer_start = true;

    let outcome = Box::pin(add_to_gated_group(&mut mgr)).await;
    assert!(
        matches!(outcome, OwnedNeighborMutationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert!(mgr.peers.is_empty());
    assert_eq!(mgr.current_config, config);
    assert_eq!(mgr.conditional_advertisements, gates);
    mgr.run_due_reconciles().await;
    assert_eq!(*log.lock().unwrap(), ["install", "restore"]);
    rib_task.abort();
}

#[tokio::test]
async fn a_failed_add_that_cannot_take_its_gate_back_is_ambiguous() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(gated_group());
    log_gates(&mut mgr, true);
    mgr.fail_next_peer_start = true;

    let outcome = Box::pin(add_to_gated_group(&mut mgr)).await;
    assert!(
        matches!(
            outcome,
            OwnedNeighborMutationOutcome::CompensationAmbiguous(_)
        ),
        "{outcome:?}"
    );
    assert!(mgr.conditional_reconcile_fenced);
    rib_task.abort();
}

/// A gate belongs to a configured neighbor. One left installed at an address
/// where a range has since accepted a member is removed, not kept for it.
#[tokio::test]
async fn a_range_member_does_not_keep_a_gate_left_at_its_address() {
    let range = format!(
        "[peer_groups.plain]\nfamilies = [\"ipv4_unicast\", \"ipv6_unicast\"]\n\
         [[dynamic_neighbors]]\nprefix = \"127.0.0.0/24\"\n\
         remote_asn = {SOURCE_ASN}\npeer_group = \"plain\"\n"
    );
    let gated = gated_group_with(&format!(
        "{range}[[neighbors]]\naddress = \"{SOURCE}\"\nremote_asn = {SOURCE_ASN}\n\
         peer_group = \"edge\"\n"
    ));
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(gated_group_with(&range));
    mgr.install_conditional_advertisements_for(
        Some(&gated),
        crate::peer_manager::conditional::ConditionalReplyWait::Owned,
    )
    .await
    .unwrap();
    assert_eq!(mgr.conditional_advertisements.attachments.len(), 1);
    let _client = Box::pin(establish_source_with(&mut mgr, dual_stack_open())).await;
    assert!(mgr.peers[&key(SOURCE)].is_dynamic);

    mgr.conditional_reconcile_pending = true;
    mgr.run_due_reconciles().await;
    assert!(mgr.conditional_advertisements.attachments.is_empty());
    rib_task.abort();
}

/// A RIB that loses the acknowledgement may hold the gate: not a clean refusal.
#[tokio::test]
async fn an_add_whose_gate_is_unacknowledged_is_ambiguous() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib_for(gated_group());
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    mgr.rib_tx = rib_tx;
    let rib = tokio::spawn(async move {
        while let Some(command) = rib_rx.recv().await {
            if matches!(command, RibUpdate::InstallConditionalAdvertisements { .. }) {
                return;
            }
        }
    });
    let outcome = Box::pin(add_to_gated_group(&mut mgr)).await;
    assert!(
        matches!(
            outcome,
            OwnedNeighborMutationOutcome::CompensationAmbiguous(_)
        ),
        "{outcome:?}"
    );
    assert!(mgr.peers.is_empty());
    rib.await.unwrap();
    rib_task.abort();
}
