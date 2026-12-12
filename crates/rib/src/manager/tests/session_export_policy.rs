use super::lifecycle::test_routes_received;
use super::*;
use crate::PeerId;
use rustbgpd_policy::{NamedPolicy, Policy, PolicyAction};

fn chain(action: PolicyAction) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: action,
    }])
}

fn register(manager: &mut RibManager, id: u64) {
    let (outbound_tx, _rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: peer(),
        session_id: id,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        add_path_send_max: 0,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
}

fn peer() -> PeerId {
    PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 2).into())
}

fn record(manager: &mut RibManager, id: u64, policy: Option<PolicyChain>) {
    manager.handle_update(RibUpdate::SetPeerSessionExportPolicy {
        peer: peer(),
        session_id: id,
        export_policy: policy,
    });
}

#[tokio::test]
async fn accepted_session_policy_targets_survivor_without_outbound_commit() {
    let (_tx, rx) = mpsc::channel(16);
    let old = chain(PolicyAction::Deny);
    let next = chain(PolicyAction::Permit);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(old.clone()),
        None,
        BgpMetrics::new(),
    );
    register(&mut manager, 7);
    register(&mut manager, 8);
    record(&mut manager, 7, Some(next.clone()));
    let sessions = &manager.live_sessions[&peer()];
    assert_eq!(sessions[0].export_policy, Some(next));
    assert_eq!(sessions[1].export_policy, Some(old.clone()));
    assert_eq!(manager.export_chains[&peer()], Some(old.clone()));
    // Unknown and retired sessions cannot overwrite either current record.
    record(&mut manager, 99, None);
    assert_eq!(manager.live_sessions[&peer()].len(), 2);
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer(),
        session_id: 7,
    });
    record(&mut manager, 7, None);
    assert_eq!(manager.live_sessions[&peer()][0].export_policy, Some(old));
}

#[tokio::test]
async fn accepted_session_policy_rollback_and_none_survive_promotion() {
    let (_tx, rx) = mpsc::channel(16);
    let old = chain(PolicyAction::Deny);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(old.clone()),
        None,
        BgpMetrics::new(),
    );
    register(&mut manager, 7);
    assert_eq!(
        manager.live_sessions[&peer()][0].export_policy,
        Some(old.clone())
    );
    record(&mut manager, 7, Some(chain(PolicyAction::Permit)));
    record(&mut manager, 7, Some(old.clone()));
    register(&mut manager, 8);
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer(),
        session_id: 8,
    });
    assert_eq!(manager.export_chains[&peer()], Some(old.clone()));
    record(&mut manager, 7, None);
    register(&mut manager, 9);
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer(),
        session_id: 9,
    });
    assert_eq!(manager.export_chains[&peer()], None);
    // A fresh embedding PeerUp still inherits the configured fallback.
    register(&mut manager, 10);
    assert_eq!(manager.export_chains[&peer()], Some(old));
}

#[tokio::test]
async fn replaced_session_policy_releases_compiled_body_after_last_owner() {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register(&mut manager, 7);
    register(&mut manager, 8);
    let compiled = Arc::new(chain(PolicyAction::Deny).compiled().clone());
    let weak = Arc::downgrade(&compiled);
    let policy = PolicyChain::from_named(vec![NamedPolicy::from_rpol("old".into(), compiled)]);
    record(&mut manager, 7, Some(policy.clone()));
    record(&mut manager, 8, Some(policy));
    record(&mut manager, 7, None);
    assert!(
        weak.upgrade().is_some(),
        "unupdated sibling still owns old body"
    );
    record(&mut manager, 8, None);
    assert!(
        weak.upgrade().is_none(),
        "last replay owner released old body"
    );
}

/// Register `peer` ungrouped: Add-Path send keeps the chain per peer, so the
/// RIB installs the session's own (uncounted) chain rather than a group handle.
fn register_ungrouped(manager: &mut RibManager, peer: PeerId, export_policy: Option<PolicyChain>) {
    let (outbound_tx, _rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 1,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
        outbound_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2),
        add_path_send_max: 2,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
}

fn installed_counter_id(manager: &RibManager, peer: PeerId) -> Option<u64> {
    manager.export_chains[&peer]
        .as_ref()
        .expect("peer has an installed chain")
        .installed_hit_counters()
        .map(|counters| counters.id())
}

/// ADR-0136: every export install path creates the chain's counter instance
/// before any route is evaluated or any statistics read runs, and a read then
/// reports that instance without creating another.
/// Break-to-red: removing the creation at construction, single replacement
/// or the batch kernel leaves that step's instance absent.
#[tokio::test]
async fn export_counters_are_created_at_every_install_path() {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(chain(PolicyAction::Permit)),
        None,
        BgpMetrics::new(),
    );
    assert!(
        manager
            .export_chains
            .global()
            .unwrap()
            .installed_hit_counters()
            .is_some(),
        "global fallback is counted from construction"
    );

    let target = peer();
    register_ungrouped(&mut manager, target, Some(chain(PolicyAction::Deny)));
    assert_eq!(manager.grouped_member_of(target), None);
    let registered = installed_counter_id(&manager, target).expect("registration creates counters");

    manager
        .replace_peer_export_policy_synchronously(target, Some(chain(PolicyAction::Permit)))
        .unwrap();
    let replaced = installed_counter_id(&manager, target).expect("replacement creates counters");
    assert!(replaced > registered);

    manager
        .apply_export_policy_replacements_synchronously(vec![
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: target,
                export_policy: Some(chain(PolicyAction::Deny)),
            },
        ])
        .unwrap();
    let batched = installed_counter_id(&manager, target).expect("batch creates counters");
    assert!(batched > replaced);

    manager
        .restore_export_policy_replacements_synchronously(vec![
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: target,
                export_policy: Some(chain(PolicyAction::Permit)),
            },
        ])
        .unwrap();
    let restored = installed_counter_id(&manager, target).expect("rollback creates counters");
    assert!(restored > batched);

    let rows = manager_export_rows(&mut manager, None).await;
    assert_eq!(rows.len(), 2, "per-peer row plus the global fallback");
    assert_eq!(rows[0].peer, Some(target));
    assert_eq!(rows[0].counter_instance, restored);
    assert_eq!(installed_counter_id(&manager, target), Some(restored));
}

/// ADR-0136: a published export roster entry holds its chain's counter
/// instance, so an installed chain without counters cannot reach a read.
/// A chain inserted past every install path gets its instance when the
/// roster that designates it is published, and a read reports that instance;
/// a disabled peer reports no row and an unaffected peer the global fallback.
#[tokio::test]
async fn export_roster_entries_always_hold_the_evaluated_instance() {
    let uncounted = PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 7).into());
    let disabled = PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 8).into());
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(chain(PolicyAction::Permit)),
        None,
        BgpMetrics::new(),
    );
    // Bypass every install path: the chain has no instance yet.
    manager
        .export_chains
        .insert(uncounted, Some(chain(PolicyAction::Deny)));
    manager.export_chains.insert(disabled, None);
    assert!(
        manager.export_chains[&uncounted]
            .as_ref()
            .unwrap()
            .installed_hit_counters()
            .is_none()
    );

    let rows = manager_export_rows(&mut manager, None).await;
    let installed = manager.export_chains[&uncounted]
        .as_ref()
        .unwrap()
        .installed_hit_counters()
        .expect("publication gives the installed chain its instance")
        .id();
    let global = manager
        .export_chains
        .global()
        .unwrap()
        .installed_hit_counters()
        .unwrap()
        .id();
    let shape: Vec<_> = rows
        .iter()
        .map(|row| (row.peer, row.counter_instance))
        .collect();
    assert_eq!(shape, [(Some(uncounted), installed), (None, global)]);

    assert!(
        manager_export_rows(&mut manager, Some(disabled))
            .await
            .is_empty(),
        "no export policy installed is an empty success"
    );
    let fallback = manager_export_rows(&mut manager, Some(peer())).await;
    assert_eq!(
        fallback
            .iter()
            .map(|row| (row.peer, row.counter_instance))
            .collect::<Vec<_>>(),
        [(Some(peer()), global)],
        "an unaffected peer reads the counted global fallback"
    );
}

/// How the session waits for its registration when a command names its peer.
#[derive(Clone, Copy, Debug)]
enum Absent {
    /// Its registration waits behind queued work.
    Deferred,
    /// Another session of the peer is registered and about to lose a
    /// connection collision, so this session registers next.
    Survivor,
}

/// Every command that changes or restores a peer's export policy.
#[derive(Clone, Copy, Debug)]
enum Command {
    Replace,
    ReplaceCohort,
    ReplaceAuthoritatively,
    ApplyPaced,
    RestoreCohort,
    RestoreAuthoritatively,
    RestorePaced,
}

const COMMANDS: [Command; 7] = [
    Command::Replace,
    Command::ReplaceCohort,
    Command::ReplaceAuthoritatively,
    Command::ApplyPaced,
    Command::RestoreCohort,
    Command::RestoreAuthoritatively,
    Command::RestorePaced,
];

/// Run `command` with `policy` for [`peer`]. `gone` drops its reply first.
fn run(manager: &mut RibManager, command: Command, policy: PolicyChain, gone: bool) {
    run_naming(manager, command, &[peer()], &policy, gone);
}

/// [`run`] for a batch that names `peers`.
fn run_naming(
    manager: &mut RibManager,
    command: Command,
    peers: &[PeerId],
    policy: &PolicyChain,
    gone: bool,
) {
    fn reply<T: 'static>(gone: bool, held: &mut Vec<Box<dyn std::any::Any>>) -> oneshot::Sender<T> {
        let (reply, response) = oneshot::channel();
        if !gone {
            held.push(Box::new(response));
        }
        reply
    }
    let held = &mut Vec::new();
    let replacements = peers
        .iter()
        .map(|&peer| crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy.clone()),
        })
        .collect();
    manager.handle_update(match command {
        Command::Replace => RibUpdate::ReplacePeerExportPolicy {
            peer: peers[0],
            expected_registration: None,
            export_policy: Some(policy.clone()),
            reply: reply(gone, held),
        },
        Command::ReplaceCohort => RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply: reply(gone, held),
        },
        Command::ReplaceAuthoritatively => RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply: reply(gone, held),
        },
        Command::ApplyPaced => RibUpdate::ApplyPacedExportPolicies {
            replacements,
            cost: None,
            reply: reply(gone, held),
        },
        Command::RestoreCohort => RibUpdate::RestorePeerExportPolicies {
            replacements,
            reply: reply(gone, held),
        },
        Command::RestoreAuthoritatively => RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply: reply(gone, held),
        },
        Command::RestorePaced => RibUpdate::RestorePacedExportPolicies {
            replacements,
            cost: None,
            reply: reply(gone, held),
        },
    });
}

/// Session 7 waits for its registration as `absent` describes, with
/// `recorded` as the last policy it reported.
fn waiting_session(absent: Absent, recorded: PolicyChain) -> RibManager {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(chain(PolicyAction::Deny)),
        None,
        BgpMetrics::new(),
    );
    manager.initial_dump_defer_min_routes = 0;
    let source = PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 9).into());
    register_test_peer(&mut manager, source, 0);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 9, 0), 24);
    manager.handle_update(test_routes_received(
        source,
        vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 9))],
    ));
    drain_route_chunks(&mut manager);

    if matches!(absent, Absent::Deferred) {
        tx.try_send(test_routes_received(source, vec![])).unwrap();
    }
    register(&mut manager, 7);
    if matches!(absent, Absent::Survivor) {
        register(&mut manager, 8);
    }
    assert_eq!(
        manager.pending_initial_registrations.len(),
        usize::from(matches!(absent, Absent::Deferred))
    );
    record(&mut manager, 7, Some(recorded));
    manager
}

/// The session last reported `Permit`, and its report of `Deny` is still on
/// its way when `command` names `Deny` for the peer. The next registration
/// must install `Deny`, whichever message names it first.
async fn a_command_reaches_the_next_registration(command: Command, absent: Absent) {
    let commanded = chain(PolicyAction::Deny);
    let mut manager = waiting_session(absent, chain(PolicyAction::Permit));
    run(&mut manager, command, commanded.clone(), false);
    match absent {
        Absent::Deferred => {
            assert!(!manager.outbound_peers.contains_key(&peer()));
            while manager.drain_ready_updates().await {}
            manager.advance_pending_initial_registration();
        }
        Absent::Survivor => manager.handle_update(RibUpdate::PeerDown {
            peer: peer(),
            session_id: 8,
        }),
    }
    assert!(manager.outbound_peers.contains_key(&peer()));
    let installed = manager.export_chains[&peer()].clone();
    // The late report changes only the record.
    record(&mut manager, 7, Some(commanded.clone()));
    assert_eq!(manager.export_chains[&peer()], installed);
    assert_eq!(
        installed,
        Some(commanded),
        "{command:?}, {absent:?}: the next registration installs the commanded policy"
    );
}

#[tokio::test]
async fn every_export_policy_command_reaches_a_deferred_registration() {
    for command in COMMANDS {
        a_command_reaches_the_next_registration(command, Absent::Deferred).await;
    }
}

/// The two cohort commands move a registered member only when they commit:
/// `clean_transition_records_the_policy_it_commits` covers them.
#[tokio::test]
async fn every_export_policy_command_reaches_a_collision_survivor() {
    for command in COMMANDS {
        if !matches!(command, Command::ReplaceCohort | Command::RestoreCohort) {
            a_command_reaches_the_next_registration(command, Absent::Survivor).await;
        }
    }
}

/// Two forward commands are skipped once their caller has gone: the caller's
/// rollback is already queued. They leave the recorded policy alone; every
/// other command applies and records without a caller.
#[tokio::test]
async fn a_skipped_command_leaves_the_recorded_policy() {
    for command in COMMANDS {
        let recorded = chain(PolicyAction::Permit);
        let commanded = chain(PolicyAction::Deny);
        let mut manager = waiting_session(Absent::Deferred, recorded.clone());
        run(&mut manager, command, commanded.clone(), true);
        let expected = match command {
            Command::ReplaceAuthoritatively | Command::ApplyPaced => recorded,
            _ => commanded,
        };
        assert_eq!(
            manager.live_sessions[&peer()][0].export_policy,
            Some(expected),
            "{command:?}"
        );
    }
}

/// A batch refused as a whole records nothing: while another clean transition
/// runs, or when it names one peer twice.
#[tokio::test]
async fn a_refused_batch_leaves_the_recorded_policy() {
    let recorded = chain(PolicyAction::Permit);
    let commanded = chain(PolicyAction::Deny);
    let source = PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 9).into());
    let refused = |manager: &RibManager, command, why| {
        assert_eq!(
            manager.live_sessions[&peer()][0].export_policy,
            Some(recorded.clone()),
            "{command:?}, {why}"
        );
    };
    for command in COMMANDS {
        if matches!(command, Command::Replace) {
            continue;
        }
        for absent in [Absent::Deferred, Absent::Survivor] {
            let mut manager = waiting_session(absent, recorded.clone());
            run_naming(
                &mut manager,
                Command::ReplaceCohort,
                &[source],
                &chain(PolicyAction::Permit),
                false,
            );
            assert!(manager.pending_clean_policy_transition.is_some());
            run(&mut manager, command, commanded.clone(), false);
            refused(&manager, command, "another transition runs");
        }
    }
    for command in [
        Command::ApplyPaced,
        Command::RestoreAuthoritatively,
        Command::RestorePaced,
    ] {
        let mut manager = waiting_session(Absent::Survivor, recorded.clone());
        run_naming(&mut manager, command, &[peer(); 2], &commanded, false);
        refused(&manager, command, "duplicate peer");
    }
}

/// A retry for one registration does not touch its successor.
#[tokio::test]
async fn a_retry_for_another_registration_leaves_the_recorded_policy() {
    let recorded = chain(PolicyAction::Permit);
    let mut manager = waiting_session(Absent::Survivor, recorded.clone());
    let (writer, _rx) = mpsc::channel(1);
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer: peer(),
        expected_registration: Some(crate::update::ExportRegistration::new(peer(), 7, &writer)),
        export_policy: Some(chain(PolicyAction::Deny)),
        reply,
    });
    assert!(response.await.unwrap().is_err());
    assert_eq!(
        manager.live_sessions[&peer()][0].export_policy,
        Some(recorded)
    );
}
