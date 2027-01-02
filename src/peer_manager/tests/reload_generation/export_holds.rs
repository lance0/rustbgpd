//! Who owns the export holds, when they are released, and what an accepted
//! dynamic session keeps while a group reshape waits for its reconnect.
use super::*;
use rustbgpd_api::peer_types::{
    DynamicRangeTarget, NamedPolicyDefinition, OwnedCatalogMutationOutcome,
    OwnedHotUpdatePeerOutcome,
};

type Holds = Vec<Vec<IpAddr>>;

const FIRST: &str = "10.0.0.2";
const SECOND: &str = "10.0.0.3";

/// Record the endpoints of each hold command and pass on everything else.
/// The command at index `lose` is recorded but never acknowledged.
fn record_holds(mgr: &mut PeerManager, lose: Option<usize>) -> Arc<Mutex<Holds>> {
    let log = Arc::new(Mutex::new(Holds::new()));
    let sink = Arc::clone(&log);
    let (tx, mut rx) = mpsc::channel(64);
    let stub = std::mem::replace(&mut mgr.rib_tx, tx);
    tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            if let RibUpdate::SetExportReloadHolds { peers, .. } = &update {
                let mut log = sink.lock().unwrap();
                log.push(peers.iter().map(|peer| peer.addr).collect());
                if lose == Some(log.len() - 1) {
                    continue;
                }
            }
            let _ = stub.send(update).await;
        }
    });
    log
}

fn edge_config(policy: &str, extra: &str) -> Config {
    load_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.old]
default_action = "permit"
[policy.definitions.new]
default_action = "deny"
[peer_groups.edge]
hold_time = 90
export_policy_chain = ["{policy}"]
{extra}
[[neighbors]]
address = "{FIRST}"
remote_asn = 65002
peer_group = "edge"
[[neighbors]]
address = "{SECOND}"
remote_asn = 65003
peer_group = "edge"
"#
    ))
}

#[derive(Clone, Copy, Debug)]
enum Owner {
    Neighbor,
    Group,
    Generation,
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    /// The RIB never acknowledges the hold command at this index.
    LostAck(usize),
    /// The first neighbor refuses its update before any effect.
    Refused,
    /// The first neighbor's update fails with its state unknown.
    Failed,
}

/// Move the export policy and an export setting together through `owner`.
async fn paired_edit(owner: Owner, fault: Fault) -> (&'static str, Holds) {
    let mut harness = GenerationHarness::new(&edge_config("old", ""));
    let next = edge_config("new", "remove_private_as = \"all\"");
    let first = key(FIRST.parse().unwrap());
    let mut lose = None;
    match fault {
        Fault::None => {}
        Fault::LostAck(index) => lose = Some(index),
        Fault::Refused => {
            harness.mgr.inject_hot_update_refusals.insert(first.clone());
        }
        Fault::Failed => {
            let failures = &mut harness.mgr.inject_hot_update_failures;
            failures.insert(first.clone(), 0);
        }
    }
    let holds = record_holds(&mut harness.mgr, lose);
    let verdict = match owner {
        Owner::Neighbor => {
            let resolved = next.resolve_neighbor(&next.neighbors[0]).unwrap();
            let config = PeerManager::peer_manager_config_from_resolved(resolved, false);
            match harness.mgr.hot_update_peer_owned(config).await {
                OwnedHotUpdatePeerOutcome::Success { .. } => "applied",
                OwnedHotUpdatePeerOutcome::RejectedNoEffect(_) => "restored",
                OwnedHotUpdatePeerOutcome::KnownDivergence(_) => "ambiguous",
            }
        }
        Owner::Group => {
            let group = &next.peer_groups["edge"];
            let event = ConfigEvent::SetPeerGroup {
                name: "edge".into(),
                definition: crate::policy_admin::config_peer_group_to_api(group),
                ack: None,
            };
            let members = vec![first, key(SECOND.parse().unwrap())];
            match Box::pin(harness.mgr.apply_peer_group_change_owned(event, members)).await {
                OwnedCatalogMutationOutcome::Success => "applied",
                OwnedCatalogMutationOutcome::RejectedNoEffect(_)
                | OwnedCatalogMutationOutcome::FullyCompensated(_) => "restored",
                OwnedCatalogMutationOutcome::CompensationAmbiguous(_) => "ambiguous",
            }
        }
        Owner::Generation => match harness.apply(&next).await {
            ReloadGenerationOutcome::Applied(_) => "applied",
            ReloadGenerationOutcome::RejectedNoEffect(_)
            | ReloadGenerationOutcome::FullyCompensated(_) => "restored",
            ReloadGenerationOutcome::CompensationAmbiguous(_) => "ambiguous",
        },
    };
    let holds = holds.lock().unwrap().clone();
    harness.shutdown().await;
    (verdict, holds)
}

/// Each owner holds all its members once and releases them once the pair is
/// settled. After an ambiguous result it must not release them: the RIB would
/// export a policy and settings that may not match.
#[tokio::test]
async fn export_holds_are_released_only_after_a_settled_edit() {
    for owner in [Owner::Neighbor, Owner::Group, Owner::Generation] {
        let mut held: Vec<IpAddr> = vec![FIRST.parse().unwrap()];
        if !matches!(owner, Owner::Neighbor) {
            held.push(SECOND.parse().unwrap());
        }
        let kept = vec![held.clone()];
        let released = vec![held, Vec::new()];
        for (fault, verdict, holds) in [
            (Fault::None, "applied", &released),
            (Fault::Refused, "restored", &released),
            (Fault::Failed, "ambiguous", &kept),
            (Fault::LostAck(0), "ambiguous", &kept),
            (Fault::LostAck(1), "ambiguous", &released),
        ] {
            assert_eq!(
                Box::pin(paired_edit(owner, fault)).await,
                (verdict, holds.clone()),
                "{owner:?} {fault:?}"
            );
        }
    }
}

/// An unconfirmed gate install is sent again even when the gates are equal,
/// so the writer about to be replaced can still send.
#[tokio::test]
async fn an_unconfirmed_gate_install_holds_replaced_neighbors() {
    for uncertain in [false, true] {
        let mut harness = GenerationHarness::new(&edge_config("old", ""));
        harness.mgr.conditional_install_uncertain = uncertain;
        let holds = record_holds(&mut harness.mgr, None);
        let mut next = harness.mgr.current_config.clone();
        next.neighbors[0].hold_time = Some(60);
        // The stub does not answer the repeated gate install, so the edit
        // ends there, still held.
        let outcome = harness.apply(&next).await;
        assert_eq!(
            matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
            uncertain,
            "{outcome:?}"
        );
        let expected: Holds = if uncertain {
            vec![vec![FIRST.parse().unwrap()]]
        } else {
            Vec::new()
        };
        assert_eq!(*holds.lock().unwrap(), expected);
        harness.shutdown().await;
    }
}

/// A full RIB queue refuses the edit before the hold is queued behind it.
#[tokio::test(start_paused = true)]
async fn a_full_rib_queue_refuses_a_held_generation_without_effect() {
    let mut harness = GenerationHarness::new(&edge_config("old", ""));
    let (tx, mut rx) = mpsc::channel(1);
    let (reply, _response) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    harness.mgr.rib_tx = tx;
    let next = edge_config("new", "remove_private_as = \"all\"");
    let outcome = tokio::time::timeout(Duration::from_mins(1), harness.apply(&next))
        .await
        .expect("the edit must not wait for room without a limit");
    assert!(
        matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert!(matches!(
        rx.try_recv(),
        Ok(RibUpdate::QueryLocRibCount { .. })
    ));
    assert!(rx.try_recv().is_err(), "no hold may stay queued");
    harness.shutdown().await;
}

fn dynamic_config() -> Config {
    load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.both]
default_action = "permit"
[peer_groups.members]
hold_time = 90
local_ipv6_nexthop = "2001:db8::1"
import_policy_chain = ["both"]
export_policy_chain = ["both"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030
"#,
    )
}

fn assert_success(outcome: &OwnedCatalogMutationOutcome) {
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
}

/// Every policy path outside a reload must also skip a dynamic session whose
/// group reshape waits for its reconnect, and reach the others.
#[tokio::test]
async fn deferred_dynamic_session_keeps_its_pair_through_api_edits() {
    for deferred in [false, true] {
        let mut harness = GenerationHarness::new(&dynamic_config());
        let peer = harness.add_dynamic("10.9.0.2", "members", true);
        if deferred {
            let mut next = harness.mgr.current_config.clone();
            let group = next.peer_groups.get_mut("members").unwrap();
            group.hold_time = Some(60);
            group.local_ipv6_nexthop = Some("2001:db8::2".into());
            group.remove_private_as = Some("all".into());
            let outcome = harness.apply(&next).await;
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
        }
        let session = Arc::clone(&harness.counters[&peer.address]);
        let installs = || {
            (
                session.import_installs.load(Ordering::SeqCst),
                session.export_installs.load(Ordering::SeqCst),
            )
        };
        let settings = |harness: &GenerationHarness| {
            let managed = &harness.mgr.peers[&peer];
            (
                managed.transport_config.local_ipv6_nexthop,
                managed.transport_config.remove_private_as,
                managed.import_policy.clone(),
                managed.export_policy.clone(),
            )
        };
        let kept = settings(&harness);
        assert_eq!(installs(), (0, 0));

        let event = ConfigEvent::SetPolicy {
            name: "both".into(),
            definition: NamedPolicyDefinition {
                default_action: "deny".into(),
                statements: Vec::new(),
            },
            ack: None,
        };
        assert_success(&harness.mgr.apply_policy_change_owned(event, None).await);
        assert_eq!(installs() == (0, 0), deferred, "policy edit");

        // As a transaction does, stage the definition, then target the range.
        let definitions = &mut harness.mgr.current_config.policy.definitions;
        definitions.get_mut("both").unwrap().default_action = "permit".into();
        let range = DynamicRangeTarget {
            addr: "10.9.0.0".parse().unwrap(),
            prefix_len: 24,
            peer_group: "members".into(),
        };
        let priors = harness
            .mgr
            .apply_policy_impact_snapshot(Vec::new(), vec![range])
            .await
            .unwrap();
        assert_eq!(priors.is_empty(), deferred, "range edit");

        for blackhole in [false, true] {
            let before = installs();
            let mgr = &mut harness.mgr;
            if blackhole {
                let enabled = !mgr.current_config.global.honor_blackhole;
                mgr.set_honor_blackhole(enabled, None).await.unwrap();
            } else {
                let enabled = !mgr.current_config.global.honor_graceful_shutdown;
                mgr.set_honor_graceful_shutdown(enabled, None)
                    .await
                    .unwrap();
            }
            assert_eq!(installs() == before, deferred, "blackhole={blackhole}");
        }

        // A limit is not tied to the reshape: it applies, on its own.
        let mut definition = crate::policy_admin::config_peer_group_to_api(
            &harness.mgr.current_config.peer_groups["members"],
        );
        definition.max_prefixes = Some(500);
        let event = ConfigEvent::SetPeerGroup {
            name: "members".into(),
            definition,
            ack: None,
        };
        let outcome = harness
            .mgr
            .apply_peer_group_change_owned(event, Vec::new())
            .await;
        assert_success(&outcome);
        assert_eq!(harness.mgr.peers[&peer].max_prefixes, Some(500));
        if deferred {
            assert_eq!(settings(&harness), kept);
            assert_eq!(installs(), (0, 0));
        }
        harness.shutdown().await;
    }
}

/// Settings a session holds from the daemon, its range or its OPEN are not a
/// group reshape: counting one would defer its policy until it reconnects.
#[tokio::test]
async fn settings_outside_the_group_do_not_defer_dynamic_policy() {
    use rustbgpd_transport::TransportConfig;
    type Change = (&'static str, fn(&mut TransportConfig));

    let mut harness = GenerationHarness::new(&dynamic_config());
    let peer = harness.add_dynamic("10.9.0.2", "members", true);
    let config = harness.mgr.current_config.clone();
    let managed = harness.mgr.peers.get_mut(&peer).unwrap();
    let base = managed.transport_config.clone();
    let changes: [Change; 4] = [
        ("cluster_id", |t| {
            t.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
        }),
        ("bmp_rib_out", |t| t.bmp_rib_out = true),
        ("tcp_ao", |t| {
            let key = rustbgpd_transport::TcpAoConfig {
                key: "secret".into(),
                send_id: 1,
                recv_id: 1,
                algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
                preferred: true,
                deprecated: false,
            };
            t.tcp_ao = Some(key.into());
        }),
        ("peer_interface", |t| t.peer_interface = Some("eth0".into())),
    ];
    for (name, change) in changes {
        managed.transport_config = base.clone();
        change(&mut managed.transport_config);
        assert!(managed.transport_config != base, "{name}");
        assert!(!managed.dynamic_policy_deferred(&config, false), "{name}");
    }
    managed.transport_config = base;
    // A member is never dialed, so its session has nothing to take from these.
    let mut dialing = config.clone();
    let group = dialing.peer_groups.get_mut("members").unwrap();
    group.remote_port = Some(1179);
    group.passive = Some(true);
    group.connect_retry_time = Some(20);
    assert!(!managed.dynamic_policy_deferred(&dialing, false));
    let mut without_group = config;
    without_group.peer_groups.clear();
    assert!(managed.dynamic_policy_deferred(&without_group, false));
    harness.shutdown().await;
}

/// Reload `fixture` with the denied prefix moved from 198.51.100.0/24 to
/// 203.0.113.0/24, and check that `peer` keeps judging by the old list.
async fn assert_reload_pins(fixture: &RsFixture, harness: &mut GenerationHarness, peer: &PeerKey) {
    let prior = harness.mgr.current_config.clone();
    let live = prior.policy.dataset_bindings.get("primary").unwrap();
    let (candidate, actions, datasets) = prepare_condition_dataset_candidate(fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, datasets),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let mut route = sample_route();
    route.prefix = Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(198, 51, 100, 0),
        24,
    )));
    let managed = &harness.mgr.peers[peer];
    let session = &harness.counters[&peer.address];
    for (kept, installed) in [
        (&managed.import_policy, &session.installed_import),
        (&managed.export_policy, &session.installed_export),
    ] {
        let installed = installed.lock().unwrap();
        for chain in [kept, &*installed].into_iter().flatten() {
            let chain = chain.compiled();
            assert_eq!(chain.evaluate(&route).action, PolicyAction::Deny);
            assert!(!Arc::ptr_eq(&chain.datasets[0].handle, live));
        }
    }
    assert!(session.installed_export.lock().unwrap().is_some());
}

/// A dynamic session that keeps its chains must stop reading a dataset the
/// same reload changes: when a limit edit applies while its reshape waits,
/// and when its range and group are gone.
#[tokio::test]
async fn kept_dynamic_chains_do_not_follow_a_dataset_swapped_in_the_same_reload() {
    let group = |cap: u16| {
        format!(
            r#"[peer_groups.members]
hold_time = 60
gr_peer_restart_time_max = {cap}
import_policy_chain = ["members-out"]
export_policy_chain = ["members-out"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030"#
        )
    };
    for removed in [false, true] {
        let fixture = RsFixture::new();
        native_batches::write_bound_config(&fixture, false, "198.51.100.0/24", true, &group(120));
        let mut harness = GenerationHarness::new(&fixture.load());
        let peer = harness.add_dynamic("10.9.0.2", "members", true);
        if !removed {
            let managed = harness.mgr.peers.get_mut(&peer).unwrap();
            managed.transport_config.peer.hold_time = 90;
        }
        let next = if removed { String::new() } else { group(180) };
        native_batches::write_bound_config(&fixture, false, "203.0.113.0/24", true, &next);
        Box::pin(assert_reload_pins(&fixture, &mut harness, &peer)).await;
        assert_eq!(
            harness.mgr.peers[&peer]
                .transport_config
                .gr_peer_restart_time_max,
            if removed { 120 } else { 180 }
        );
        harness.shutdown().await;
    }
}

/// A bound peer whose interface-only neighbor the reload deletes runs until
/// the port reconcile after the commit, so it needs the same pin.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_deleted_ports_bound_session_does_not_follow_a_dataset_swap() {
    let fixture = RsFixture::new();
    native_batches::write_bound_config(&fixture, false, "198.51.100.0/24", true, "");
    let GenerationHarness { mgr, counters, rib } = GenerationHarness::new(&fixture.load());
    let (mgr, _channels) = Box::pin(super::super::unnumbered::attach_bound_port(mgr)).await;
    let mut harness = GenerationHarness { mgr, counters, rib };
    let peer = harness.add_bound_interface_only("swp1", "fe80::2", 7);
    assert_eq!(harness.mgr.unnumbered_owner_of(&peer), Some("swp1"));

    native_batches::write_bound_config(&fixture, false, "203.0.113.0/24", true, "");
    let text = std::fs::read_to_string(&fixture.config_path).unwrap();
    let start = text.find("[[neighbors]]").unwrap();
    let end = text.find("export_policy_chain").unwrap();
    let end = end + text[end..].find('\n').unwrap();
    std::fs::write(
        &fixture.config_path,
        format!("{}{}", &text[..start], &text[end..]),
    )
    .unwrap();
    Box::pin(assert_reload_pins(&fixture, &mut harness, &peer)).await;
    harness.shutdown().await;
}

/// A new import chain that starts to read a changed dataset arrives with the
/// new contents, so the refresh after its install is the only one it needs.
/// `a_new_import_chain_cannot_read_the_old_dataset` checks the routes.
#[tokio::test]
async fn an_import_chain_that_starts_reading_a_changed_dataset_refreshes_once() {
    let peers = |chain: &str| {
        format!(
            r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
import_policy_chain = ["{chain}"]
[policy.definitions.open]
default_action = "permit"
[peer_groups.members]
import_policy_chain = ["{chain}"]
export_policy_chain = ["open"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030"#
        )
    };
    let fixture = RsFixture::new();
    native_batches::write_bound_config(&fixture, false, "198.51.100.0/24", true, &peers("open"));
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let dynamic = harness.add_dynamic("10.9.0.2", "members", true);
    let next = peers("members-out");
    native_batches::write_bound_config(&fixture, false, "203.0.113.0/24", true, &next);
    let (candidate, actions, datasets) = prepare_condition_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, datasets),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    for peer in [key(FIRST.parse().unwrap()), dynamic] {
        let session = &harness.counters[&peer.address];
        assert_eq!(session.import_installs.load(Ordering::SeqCst), 1, "{peer}");
        assert_eq!(session.route_refreshes.load(Ordering::SeqCst), 1, "{peer}");
        assert!(!harness.mgr.peers[&peer].pending_refresh, "{peer}");
    }
    harness.shutdown().await;
}

/// The session takes its stop while the generation waits for the RIB to
/// release the holds. The answer does not list that stop, whether the reload
/// applied or was undone.
#[tokio::test]
async fn a_stop_taken_while_the_holds_are_released_is_not_listed() {
    let config = |down: bool, second: &str| {
        load_test_config(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [policy.definitions.new]\ndefault_action = \"deny\"\n\
             [[neighbors]]\naddress = \"{FIRST}\"\nremote_asn = 65002\nadmin_down = {down}\n\
             [[neighbors]]\naddress = \"{SECOND}\"\nremote_asn = 65003\n{second}"
        ))
    };
    let first = key(FIRST.parse().unwrap());
    let mut listed = Vec::new();
    for refused in [false, true] {
        let edit = "remove_private_as = \"all\"\nexport_policy_chain = [\"new\"]\n";
        let next = config(!refused, edit);
        let mut h = GenerationHarness::new(&config(refused, ""));
        let (sender, mut commands) = mpsc::channel(1);
        let managed = h.mgr.peers.get_mut(&first).unwrap();
        managed.enabled = !refused;
        managed.admin_down = refused.then(String::new);
        if refused {
            let second = key(SECOND.parse().unwrap());
            h.mgr.inject_hot_update_refusals.insert(second);
        } else {
            // Fill the queue, as the start of the refused reload does.
            sender.try_send(PeerCommand::Start).unwrap();
        }
        let session = PeerHandle::from_parts(sender, tokio::spawn(std::future::pending()));
        let id = h.mgr.peers[&first].session_id();
        h.mgr.peers.replace_handle(&first, session, id).unwrap();

        let (tx, mut rx) = mpsc::channel(64);
        let rib = std::mem::replace(&mut h.mgr.rib_tx, tx);
        let release = tokio::spawn(async move {
            let mut taken = false;
            while let Some(update) = rx.recv().await {
                if matches!(&update, RibUpdate::SetExportReloadHolds { peers, .. } if peers.is_empty())
                {
                    assert!(matches!(commands.recv().await, Some(PeerCommand::Start)));
                    let stop = commands.recv().await;
                    taken = matches!(stop, Some(PeerCommand::Stop { .. }));
                }
                let _ = rib.send(update).await;
            }
            taken
        });
        let stops = match h.apply(&next).await {
            ReloadGenerationOutcome::Applied(receipt) if !refused => receipt.stops_pending,
            ReloadGenerationOutcome::FullyCompensated(undone) if refused => undone.stops_pending,
            outcome => panic!("{outcome:?}"),
        };
        listed.push((refused, stops));
        h.rib.abort();
        drop(h);
        assert!(release.await.unwrap(), "refused: {refused}");
    }
    assert_eq!(listed, [(false, vec![]), (true, vec![])]);
}

/// A superseding stage whose gate reuses the private name of a frozen copy
/// keeps both the original and the candidate decision.
#[tokio::test]
async fn superseding_stage_keeps_old_and_new_gates_when_a_config_name_matches_a_retiring_copy() {
    let fixture = RsFixture::new();
    let original = transaction_gate(&fixture, "backup");
    let first = transaction_gate(&fixture, "core");
    let second = {
        let toml = fixture.base_toml().replacen(
            "[peer_groups.members]\n",
            "[policy.definitions.backup-routes]\ndefault_action = \"deny\"\n\n\
             [policy.conditional_advertisements.\"backup (retiring)\"]\n\
             advertise_policy = \"backup-routes\"\nadvertise_if = \"present\"\n\
             condition_prefixes = [\"198.51.100.0/24\"]\n\n\
             [peer_groups.members]\n\
             conditional_advertisements = [\"backup (retiring)\"]\n",
            1,
        );
        fixture.write_toml(&toml);
        fixture.load()
    };
    let mut harness = GenerationHarness::new(&original);
    let (_log, sets, relay) = relay_conditional_sets_to_real_rib(&mut harness);
    let first_token = harness
        .mgr
        .stage_transaction_config(first, TransactionConfigScope::Full)
        .await
        .unwrap();
    let second_token = harness
        .mgr
        .stage_transaction_config(second, TransactionConfigScope::Full)
        .await
        .unwrap();
    let installed = sets
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("the superseding install");
    assert_eq!(
        attachment_semantics(&installed),
        [
            "10.0.0.2=present",
            "10.0.0.2=absent retiring",
            "2001:db8::3=present",
            "2001:db8::3=absent retiring",
        ]
    );
    drop((first_token, second_token));
    harness.shutdown().await;
    relay.abort();
}
