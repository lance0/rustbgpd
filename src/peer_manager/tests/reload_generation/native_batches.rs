//! Native generation correlation across the peer-manager/RIB mailbox.
use super::*;
use serde_json::{Value, json};

mod dataset_set;
mod dataset_work;

async fn apply_native(
    internal: &mpsc::Sender<InternalCommand>,
    operation_id: Option<u64>,
    candidate: Config,
) -> usize {
    let (reply, response) = oneshot::channel();
    internal
        .send(InternalCommand::ApplyReloadGeneration {
            operation_id,
            candidate: Box::new(candidate),
            actions: Vec::new(),
            datasets: PreparedDatasetGeneration::default(),
            reply,
        })
        .await
        .unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("generation did not settle")
        .unwrap();
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("generation did not apply: {outcome:?}");
    };
    receipt.policy_updated
}

/// The other batch is outside the operation. It runs on the same real RIB
/// after the PM sends its clean command and before that command can reply.
async fn relay_policy_batches(
    mut input: mpsc::Receiver<RibUpdate>,
    rib: mpsc::Sender<RibUpdate>,
    mut insert_foreign_batch: bool,
) {
    while let Some(cmd) = input.recv().await {
        if insert_foreign_batch && matches!(cmd, RibUpdate::ReplacePeerExportPolicies { .. }) {
            insert_foreign_batch = false;
            let (reply, response) = oneshot::channel();
            rib.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: Vec::new(),
                reply,
            })
            .await
            .unwrap();
            assert_eq!(
                response.await.unwrap().unwrap(),
                Vec::<rustbgpd_rib::PeerId>::new()
            );
        }
        rib.send(cmd).await.unwrap();
    }
}

pub(super) async fn register_inventory(
    harness: &mut GenerationHarness,
) -> Vec<mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>> {
    register_inventory_with_roster(harness).await.0
}

async fn register_inventory_with_roster(
    harness: &mut GenerationHarness,
) -> (
    Vec<mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>>,
    rustbgpd_rib::export_roster::ExportRosterReader,
) {
    harness.rib.abort();
    let (tx, rx) = mpsc::channel(64);
    harness.mgr.rib_tx = tx.clone();
    let rib = rustbgpd_rib::RibManager::new(
        rx,
        mpsc::channel(1).1,
        None,
        None,
        harness.mgr.metrics.clone(),
    )
    .with_conditional_advertisements(harness.mgr.conditional_advertisements.clone());
    let exports = rib.export_roster();
    harness.rib = tokio::spawn(rib.run());
    let mut receivers = Vec::new();
    for (key, managed) in &harness.mgr.peers {
        let peer = harness.mgr.rib_peer_of(key);
        let session_id = managed.session_id();
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id,
            encoder: Arc::new(crate::test_support::AnyExport),
        })
        .await
        .unwrap();
        let (registration, receiver) =
            generation_peer_up(peer, session_id, managed.export_policy.clone());
        managed
            .handle()
            .rib_registration_state()
            .send_test_lifecycle(&tx, registration)
            .await
            .unwrap();
        receivers.push(receiver);
    }
    (receivers, exports)
}

/// Both edits retag every route. Thus inventory announces count actual rows
/// compared, including the cold batch, not the number of mailbox commands.
async fn two_pair_inventory(members: usize) -> (u64, u64) {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let _guard = crate::test_support::capture_logs(subscriber);

    let size = (members * 2).to_string();
    let fixture = generated_scenario_fixture(&size, &size, &[("GEN_EXPORT_PAIRS", "2")]);
    let mut harness = GenerationHarness::new(&fixture.load());
    let mut receivers = register_inventory(&mut harness).await;
    let _source = seed_inventory(&harness.mgr.rib_tx, INVENTORY_ROWS).await;
    let check_rows = |receivers: &mut [mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>]| {
        for receiver in receivers {
            let mut received = 0;
            while let Ok(update) = receiver.try_recv() {
                received += update.announce.len();
            }
            assert_eq!(
                received,
                usize::from(INVENTORY_ROWS),
                "one table per client"
            );
        }
    };
    check_rows(&mut receivers);
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.policy_updated, members * 2);
    check_rows(&mut receivers);
    harness.shutdown().await;

    let mut synchronous = 0;
    let mut prestaged = 0;
    for line in std::fs::read_to_string(log.path()).unwrap().lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        let fields = &event["fields"];
        if event["target"] == "authoritative_batch_phase" {
            synchronous += fields["inventory_announces"].as_u64().unwrap();
        } else if fields["message"]
            == "clean policy transition entering ProbeAndPrepare with prestaged inventory"
        {
            prestaged += fields["announce_len"].as_u64().unwrap();
        }
    }
    (synchronous, prestaged)
}

#[derive(Default)]
struct SecondPair {
    /// Each policy command, its members, and the second pair's session
    /// switches before the RIB receives it.
    steps: Vec<(&'static str, usize, u32)>,
    answers: Vec<Result<rustbgpd_rib::update::DestinationPreparation, String>>,
    clients: Vec<mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>>,
}

/// Relay the manager's commands for two pairs of 251 and 250 members. With
/// `cold_client`, a new permit-all client registers just ahead of the second
/// pair's Prepare, so its table build owns the destination.
fn observe_second_pair(
    harness: &mut GenerationHarness,
    cold_client: bool,
) -> tokio::task::JoinHandle<SecondPair> {
    let (relay, mut rx) = mpsc::channel(32);
    let rib = std::mem::replace(&mut harness.mgr.rib_tx, relay);
    let counters = harness.counters.clone();
    tokio::spawn(async move {
        let second = counters.keys().nth(251).copied().unwrap();
        let installed = || {
            counters
                .range(second..)
                .map(|(_, session)| session.export_installs.load(Ordering::SeqCst))
                .sum::<u32>()
        };
        let mut pair = SecondPair::default();
        while let Some(mut update) = rx.recv().await {
            match &mut update {
                RibUpdate::PrepareExportPolicyDestination { peer, reply, .. }
                    if peer.addr() >= second =>
                {
                    if cold_client {
                        let client =
                            rustbgpd_rib::PeerId::from_addr(Ipv4Addr::new(127, 2, 0, 1).into());
                        // A missing encoder would fail the founder's first replay
                        // and dirty the destination *after* Prepare answered.
                        rib.try_send(RibUpdate::SetPeerExportEncoder {
                            peer: client,
                            session_id: 9002,
                            encoder: Arc::new(crate::test_support::AnyExport),
                        })
                        .unwrap();
                        let (up, receiver) = generation_peer_up(client, 9002, None);
                        pair.clients.push(receiver);
                        rib.try_send(up).unwrap();
                    }
                    let (tx, result) = oneshot::channel();
                    let caller = std::mem::replace(reply, tx);
                    rib.try_send(update).unwrap();
                    let answer = result.await.unwrap();
                    pair.steps.push(("prepare", 0, installed()));
                    pair.answers.push(answer.clone());
                    caller.send(answer).unwrap();
                    continue;
                }
                RibUpdate::ReplacePeerExportPolicies { replacements, .. } => {
                    pair.steps.push(("clean", replacements.len(), installed()));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. }
                    if replacements[0].peer.addr() >= second =>
                {
                    pair.steps.push(("batch", replacements.len(), installed()));
                }
                _ => {}
            }
            rib.send(update).await.unwrap();
        }
        pair
    })
}

/// At most one batch of sessions is ahead of the RIB.
fn assert_second_pair_in_batches(pair: &SecondPair) {
    assert_eq!(
        pair.steps,
        [
            ("clean", 251, 0),
            ("prepare", 0, 0),
            ("batch", 100, 100),
            ("batch", 100, 200),
            ("batch", 50, 250)
        ]
    );
    assert_eq!(
        pair.answers,
        [Ok(
            rustbgpd_rib::update::DestinationPreparation::InventoryRejected
        )]
    );
}

fn assert_second_pair_clean(pair: &SecondPair) {
    assert_eq!(
        pair.steps,
        [("clean", 251, 0), ("prepare", 0, 0), ("clean", 250, 250)]
    );
    assert_eq!(
        pair.answers,
        [Ok(rustbgpd_rib::update::DestinationPreparation::Staged)]
    );
}

// One more change than the clean transition permits.
const OVER_LIMIT: u16 = 1_025;

async fn filtered_second_pair(filtered: u16) -> SecondPair {
    let fixture = generated_scenario_fixture(
        "501",
        "501",
        &[
            ("GEN_EXPORT_PAIRS", "2"),
            ("GEN_FILTER_COUNT", &filtered.to_string()),
        ],
    );
    let mut harness = GenerationHarness::new(&fixture.load());
    let mut receivers = register_inventory(&mut harness).await;
    let _source = seed_inventory(&harness.mgr.rib_tx, INVENTORY_ROWS.max(filtered)).await;
    let observer = observe_second_pair(&mut harness, false);
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    harness.shutdown().await;
    let pair = observer.await.unwrap();
    for receiver in &mut receivers {
        let mut withdrawn = 0;
        while let Ok(update) = receiver.try_recv() {
            withdrawn += update.unicast_withdrawals().count();
        }
        assert_eq!(withdrawn, usize::from(filtered));
    }
    pair
}

#[tokio::test]
async fn filtered_second_pair_with_one_withdrawal_commits_cleanly() {
    assert_second_pair_clean(&Box::pin(filtered_second_pair(1)).await);
}

#[tokio::test]
async fn filtered_second_pair_switches_only_one_batch_at_a_time() {
    assert_second_pair_in_batches(&Box::pin(filtered_second_pair(OVER_LIMIT)).await);
}

/// The second pair drops its filter. Its permit-all table is built for a new
/// client that registers just ahead of Prepare, and then handed over.
async fn handed_off_destination(filtered: &str, released: usize) -> SecondPair {
    const SECOND: &str = "export_policy_chain = [\"member-out-1\"]\n";
    let fixture = generated_scenario_fixture("501", "501", &[("GEN_EXPORT_PAIRS", "2")]);
    let write_policies = |tag: u32| {
        std::fs::write(
            fixture.dir.path().join("member.rpol"),
            format!(
                "prefix-set filtered {{ {filtered} }}
                 policy member-in {{ term all {{ accept }} }}
                 policy member-out {{ term all {{ add community 65400:{tag}; accept }} }}
                 policy member-out-1 {{
                     term drop {{ if route.prefix in filtered {{ reject }} }}
                     term all {{ accept }}
                 }}"
            ),
        )
        .unwrap();
    };
    write_policies(1000);
    // A neighbor without its own chain must not inherit one.
    let config = std::fs::read_to_string(&fixture.config_path)
        .unwrap()
        .replace("export_chain = [\"member-out\"]\n", "")
        .replace(
            "hold_time = 180\n\n",
            "hold_time = 180\nexport_policy_chain = [\"member-out\"]\n\n",
        );
    assert_eq!(config.matches(SECOND).count(), 250);
    std::fs::write(&fixture.config_path, &config).unwrap();
    let mut harness = GenerationHarness::new(&fixture.load());
    let mut receivers = register_inventory(&mut harness).await;
    let _source = seed_inventory(&harness.mgr.rib_tx, 10_240).await;
    for receiver in &mut receivers {
        while receiver.try_recv().is_ok() {}
    }

    let observer = observe_second_pair(&mut harness, true);
    write_policies(2000);
    std::fs::write(&fixture.config_path, config.replace(SECOND, "")).unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    harness.shutdown().await;
    let pair = observer.await.unwrap();
    let mut second_pair = 0;
    for receiver in &mut receivers {
        let mut announced = 0;
        while let Ok(update) = receiver.try_recv() {
            assert_eq!(update.unicast_withdrawals().next(), None);
            announced += update.announce.len();
        }
        if announced == released {
            second_pair += 1;
        } else {
            assert_eq!(announced, 10_240, "the first pair retags every row");
        }
    }
    assert_eq!(second_pair, 250);
    pair
}

#[tokio::test]
async fn handed_off_destination_releases_one_prefix_cleanly() {
    let pair = Box::pin(handed_off_destination("20.0.0.0/24", 1)).await;
    assert_second_pair_clean(&pair);
}

#[tokio::test]
async fn handed_off_destination_keeps_over_limit_permits_in_batches() {
    let pair = Box::pin(handed_off_destination(
        "20.0.0.0/14 ge 24 le 24, 20.4.0.0/24",
        usize::from(OVER_LIMIT),
    ))
    .await;
    assert_second_pair_in_batches(&pair);
}

#[tokio::test]
async fn failed_filtered_pair_settles_its_preparation_and_leaves_no_movers() {
    let fixture = generated_scenario_fixture(
        "203",
        "203",
        &[
            ("GEN_EXPORT_PAIRS", "2"),
            ("GEN_FILTER_COUNT", &OVER_LIMIT.to_string()),
        ],
    );
    let mut harness = GenerationHarness::new(&fixture.load());
    let _receivers = register_inventory(&mut harness).await;
    let _source = seed_inventory(&harness.mgr.rib_tx, OVER_LIMIT).await;
    let (relay, mut rx) = mpsc::channel(32);
    let rib = std::mem::replace(&mut harness.mgr.rib_tx, relay);
    let prior: Vec<_> = harness
        .mgr
        .peers
        .iter()
        .map(|(key, managed)| {
            (
                harness.mgr.rib_peer_of(key),
                managed
                    .export_policy
                    .as_ref()
                    .map(PolicyChain::compiled_shared),
            )
        })
        .collect();
    // Reject member 101 after the first batch of 100 has taken the table.
    let second = *harness.counters.keys().nth(102).unwrap();
    let failing = *harness.counters.keys().next_back().unwrap();
    harness.counters[&failing]
        .reject_export_updates
        .store(1, Ordering::SeqCst);
    let observer = tokio::spawn(async move {
        let mut id = None;
        let mut batches = Vec::new();
        let mut settled = 0;
        while let Some(update) = rx.recv().await {
            match &update {
                RibUpdate::PrepareExportPolicyDestination {
                    preparation, peer, ..
                } if peer.addr() >= second => {
                    id = *preparation;
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. }
                    if replacements[0].peer.addr() >= second =>
                {
                    batches.push(replacements.len());
                }
                RibUpdate::DiscardPreparedExportPolicyDestination { prepared_batch, .. }
                    if id.is_some() && *prepared_batch == id =>
                {
                    settled += 1;
                }
                _ => {}
            }
            rib.send(update).await.unwrap();
        }
        (rib, batches, settled)
    });
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
            if error.contains("injected export-policy apply failure")),
        "{outcome:?}"
    );
    harness.shutdown().await;
    let (rib, batches, settled) = observer.await.unwrap();
    assert_eq!(batches, [100]);
    assert_eq!(settled, 1);
    for (peer, chain) in prior {
        assert_eq!(
            rib_installed_export_chain(&rib, peer).await,
            chain,
            "{peer}"
        );
    }
}

/// A bound peer is still on its original RS-control setting until the port
/// reconcile replaces it. Neither complete configuration exports 198.51.100/24.
#[tokio::test]
async fn rebind_does_not_mix_a_new_named_set_with_old_rs_control_during_replay() {
    check_bound_replay(false).await;
}

#[tokio::test]
async fn rebind_does_not_mix_a_new_dataset_with_old_rs_control_during_replay() {
    check_bound_replay(true).await;
}

async fn check_bound_replay(dataset: bool) {
    for (prior, next, expected) in [
        (false, false, true),
        (true, true, false),
        (false, true, false),
    ] {
        let replay = Box::pin(bound_replay(prior, next, dataset));
        let delivered = tokio::time::timeout(Duration::from_secs(20), replay)
            .await
            .expect("initial marker");
        assert_eq!(
            delivered, expected,
            "RS control {prior} -> {next}: admission of 0:65001 route on old binding"
        );
    }
}

fn dynamic_rs_config(fixture: &RsFixture, control: bool, hold: u16, deny: &str) -> Config {
    let path = fixture.dir.path().join("members.rpol");
    let policy = format!(
        "prefix-set primary {{ {deny} }}\n\
         policy members-out {{\n\
           term selected {{ if route.prefix in primary {{ reject }} }}\n\
           term rest {{ accept }}\n\
         }}"
    );
    std::fs::write(&path, policy).unwrap();
    fixture.write_toml(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = [{path:?}]
[peer_groups.members]
hold_time = {hold}
route_server_client = true
rs_control_communities = {control}
export_policy_chain = ["members-out"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030
"#
    ));
    fixture.load()
}

pub(super) fn write_bound_config(
    fixture: &RsFixture,
    control: bool,
    deny: &str,
    dataset: bool,
    extra: &str,
) {
    let path = fixture.dir.path().join("members.rpol");
    let (declaration, binding) = if dataset {
        std::fs::write(fixture.dir.path().join("primary.list"), deny).unwrap();
        (
            "dataset prefix-set primary".to_owned(),
            "[policy.datasets.primary]\npath = \"primary.list\"",
        )
    } else {
        (format!("prefix-set primary {{ {deny} }}"), "")
    };
    let policy = format!(
        "{declaration}\n\
         policy members-out {{\n\
           term selected {{ if route.prefix in primary {{ reject }} }}\n\
           term rest {{ accept }}\n\
         }}"
    );
    std::fs::write(&path, policy).unwrap();
    fixture.write_toml(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = [{path:?}]
{binding}
[[neighbors]]
interface = "swp1"
remote_asn = 65002
families = ["ipv4_unicast"]
route_server_client = true
rs_control_communities = {control}
export_policy_chain = ["members-out"]
{extra}
"#
    ));
}

async fn bound_replay(prior: bool, next: bool, dataset: bool) -> bool {
    use rustbgpd_wire::{Origin, PathAttribute};
    let fixture = RsFixture::new();
    write_bound_config(&fixture, prior, "198.51.100.0/24", dataset, "");
    let old = fixture.load();
    write_bound_config(&fixture, next, "203.0.113.0/24", dataset, "");
    let (candidate, actions, datasets) = if dataset {
        prepare_condition_dataset_candidate(&fixture, &old)
    } else {
        let candidate = fixture.load();
        let actions = plan_reload_peer_actions(&old, &candidate).unwrap();
        (candidate, actions, PreparedDatasetGeneration::default())
    };
    assert_eq!(
        crate::config::interface_only_rebinds(&old, &candidate).len(),
        usize::from(prior != next)
    );
    let (mut harness, _writers) = registered_generation(&old).await;
    let bound = harness.add_bound_interface_only("swp1", "fe80::2", 7);
    let peer = harness.mgr.rib_peer_of(&bound);
    let tx = harness.mgr.rib_tx.clone();
    let _source = seed_inventory(&tx, 10_240).await;
    let mut update = condition_route_update();
    let RibUpdate::RoutesReceived {
        session_id,
        announced,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    *session_id = 9001;
    let target = announced[0].prefix;
    announced[0].attributes = rustbgpd_rib::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::Communities(vec![65001]),
    ]);
    tx.send(update).await.unwrap();

    let managed = &harness.mgr.peers[&bound];
    let session_id = managed.session_id();
    tx.send(RibUpdate::SetPeerRsControl {
        peer,
        session_id,
        rs_control_asn: managed
            .transport_config
            .rs_control_communities
            .then_some(65001),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id,
        encoder: Arc::new(crate::test_support::AnyExport),
    })
    .await
    .unwrap();
    let (mut up, _) = generation_peer_up(peer, session_id, managed.export_policy.clone());
    let (out, mut rx) = mpsc::channel(1);
    let RibUpdate::PeerUp { outbound_tx, .. } = &mut up else {
        unreachable!()
    };
    *outbound_tx = out;
    managed
        .handle()
        .rib_registration_state()
        .send_test_lifecycle(&tx, up)
        .await
        .unwrap();
    // Hold the writer mid-table through the generation. Its session still
    // owns any announcements admitted before the port reconcile.
    let first = rx.recv().await.unwrap();
    assert!(!first.announce.is_empty() && first.end_of_rib.is_empty());
    assert!(first.announce.iter().all(|r| r.prefix != target));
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
    assert_eq!(harness.mgr.peers[&bound].session_id(), session_id);
    drop(first);
    let mut delivered = false;
    loop {
        let page = rx.recv().await.unwrap();
        delivered |= page
            .announce
            .iter()
            .enumerate()
            .any(|(i, r)| r.prefix == target && page.announces(i));
        if !page.end_of_rib.is_empty() {
            break;
        }
    }
    harness.shutdown().await;
    delivered
}

async fn seed_controlled_route(tx: &mpsc::Sender<RibUpdate>) -> rustbgpd_wire::Prefix {
    use rustbgpd_wire::{Origin, PathAttribute};

    let source = Ipv4Addr::new(10, 0, 0, 50);
    let source_peer = PeerId::from_addr(IpAddr::V4(source));
    let (mut source_up, _) = generation_peer_up(source_peer, 9001, None);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut source_up
    {
        sendable_families.clear();
    }
    tx.send(source_up).await.unwrap();
    let mut update = condition_route_update();
    let RibUpdate::RoutesReceived {
        session_id: source_session,
        announced,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    *source_session = 9001;
    announced[0].attributes = rustbgpd_rib::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::Communities(vec![65030]),
    ]);
    let target = announced[0].prefix;
    tx.send(update).await.unwrap();
    target
}

async fn dynamic_rs_reload_delivers(control_before: bool, control_after: bool, hold: u16) -> bool {
    let fixture = RsFixture::new();
    let old = dynamic_rs_config(&fixture, control_before, 90, "198.51.100.0/24");
    let (mut harness, _writers) = registered_generation(&old).await;
    let dynamic = harness.add_dynamic("10.9.0.2", "members", true);
    let peer = harness.mgr.rib_peer_of(&dynamic);
    let managed = &harness.mgr.peers[&dynamic];
    let session_id = managed.session_id();
    assert_eq!(
        managed.transport_config.rs_control_communities,
        control_before
    );
    let rs_control_asn = control_before.then_some(65001);
    let tx = harness.mgr.rib_tx.clone();
    let target = seed_controlled_route(&tx).await;

    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id,
        encoder: Arc::new(crate::test_support::AnyExport),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::SetPeerRsControl {
        peer,
        session_id,
        rs_control_asn,
    })
    .await
    .unwrap();
    let (mut up, mut rx) = generation_peer_up(peer, session_id, managed.export_policy.clone());
    if let RibUpdate::PeerUp { peer_asn, .. } = &mut up {
        *peer_asn = 65030;
    }
    managed
        .handle()
        .rib_registration_state()
        .send_test_lifecycle(&tx, up)
        .await
        .unwrap();

    let delivers = |page: &rustbgpd_rib::OutboundRouteUpdate| {
        page.announce
            .iter()
            .enumerate()
            .any(|(i, route)| route.prefix == target && page.announces(i))
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let page = rx.recv().await.unwrap();
            assert!(!delivers(&page), "old policy must deny the route");
            if !page.end_of_rib.is_empty() {
                break;
            }
        }
    })
    .await
    .expect("initial replay did not end");

    let candidate = dynamic_rs_config(&fixture, control_after, hold, "203.0.113.0/24");
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(
        harness.mgr.peers[&dynamic]
            .transport_config
            .rs_control_communities,
        control_before,
        "dynamic session keeps its prior transport settings"
    );
    // Read behind the acknowledged policy update, not after a wall-clock delay.
    let installed = rib_installed_export_chain(&tx, peer).await.unwrap();
    let mut route = sample_route();
    route.prefix = Some(target);
    assert_eq!(
        installed.evaluate(&route).action,
        if control_before == control_after {
            PolicyAction::Permit
        } else {
            PolicyAction::Deny
        }
    );
    let mut delivered = false;
    while let Ok(page) = rx.try_recv() {
        delivered |= delivers(&page);
    }
    harness.shutdown().await;
    delivered
}

#[tokio::test]
async fn dynamic_rs_reload_does_not_mix_new_chain_with_old_rs_control() {
    // With hold unchanged, only the RS-control difference can defer policy.
    for hold in [90, 60] {
        assert!(
            !Box::pin(dynamic_rs_reload_delivers(false, true, hold)).await,
            "old policy denies the route, new RS control suppresses 0:65030 (hold={hold})"
        );
    }
}

#[tokio::test]
async fn dynamic_rs_reload_controls_policy_move_and_rs_suppression() {
    assert!(
        Box::pin(dynamic_rs_reload_delivers(false, false, 90)).await,
        "without RS control the moved allow policy must deliver the route"
    );
    assert!(
        !Box::pin(dynamic_rs_reload_delivers(true, true, 90)).await,
        "with RS control on from the start, the 0:65030 tag suppresses the route"
    );
}

fn write_dynamic_reshape(fixture: &RsFixture, hold: u16, cap: u16, deny: &str, nexthop: &str) {
    let group = format!(
        r#"[peer_groups.members]
hold_time = {hold}
gr_peer_restart_time_max = {cap}
local_ipv6_nexthop = "{nexthop}"
route_server_client = true
rs_control_communities = false
import_policy_chain = ["members-out"]
export_policy_chain = ["members-out"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030"#
    );
    write_bound_config(fixture, false, deny, true, &group);
}

#[tokio::test]
async fn dynamic_reshape_pins_both_chains_through_later_hot_and_dataset_reloads() {
    use PolicyAction::{Deny, Permit};
    const RUNNING: &str = "2001:db8::1";
    const PENDING: &str = "2001:db8::2";
    let fixture = RsFixture::new();
    write_dynamic_reshape(&fixture, 90, 120, "198.51.100.0/24", RUNNING);
    let initial = fixture.load();
    let mut harness = GenerationHarness::new(&initial);
    let peer = harness.add_dynamic("10.9.0.2", "members", true);
    let _writers = register_inventory(&mut harness).await;
    let (commands, relay) = record_generation_policy_commands(&mut harness);
    let session = Arc::clone(&harness.counters[&peer.address]);
    let counters = || {
        [
            session.import_installs.load(Ordering::SeqCst),
            session.export_installs.load(Ordering::SeqCst),
            session.route_refreshes.load(Ordering::SeqCst),
        ]
    };
    let mut route = sample_route();
    route.prefix = Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(198, 51, 100, 0),
        24,
    )));
    let mut frozen = None;
    for (hold, cap, deny, nexthop, expected) in [
        (60, 120, "203.0.113.0/24", RUNNING, Deny),
        (60, 180, "192.0.2.0/24", RUNNING, Deny),
        (90, 180, "203.0.113.0/24", RUNNING, Permit),
        // A cap-only update must not pull the deferred next hop into the old policy.
        (60, 180, "198.51.100.0/24", PENDING, Permit),
        (60, 240, "198.51.100.0/24\n192.0.2.0/24", PENDING, Permit),
        (90, 240, "198.51.100.0/24", RUNNING, Deny),
    ] {
        let live_binding = hold == 90;
        let before = counters();
        commands.lock().unwrap().clear();
        write_dynamic_reshape(&fixture, hold, cap, deny, nexthop);
        let (candidate, actions, datasets) =
            prepare_condition_dataset_candidate(&fixture, &harness.mgr.current_config);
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
        let running = &harness.mgr.current_config.policy.dataset_bindings;
        let live = Arc::clone(running.get("primary").unwrap());
        let managed = &harness.mgr.peers[&peer];
        assert_eq!(managed.transport_config.peer.hold_time, 90);
        assert_eq!(managed.transport_config.gr_peer_restart_time_max, cap);
        assert_eq!(
            managed.transport_config.local_ipv6_nexthop,
            Some(RUNNING.parse().unwrap())
        );
        let export_chain =
            rib_installed_export_chain(&harness.mgr.rib_tx, harness.mgr.rib_peer_of(&peer))
                .await
                .unwrap();
        let import = managed.import_policy.as_ref().unwrap();
        for chain in [import.compiled(), export_chain.as_ref()] {
            assert_eq!(chain.evaluate(&route).action, expected);
            assert_eq!(
                Arc::ptr_eq(&chain.datasets[0].handle, &live),
                live_binding,
                "only an installed candidate follows the live binding"
            );
        }
        let handle = &import.compiled().datasets[0].handle;
        assert!(Arc::ptr_eq(handle, &export_chain.datasets[0].handle));
        let refreshed = commands
            .lock()
            .unwrap()
            .iter()
            .any(|(_, peers)| peers.contains(&peer.address));
        if !live_binding && let Some(prior) = &frozen {
            assert!(Arc::ptr_eq(handle, prior), "reuse the frozen handle");
            assert_eq!(counters(), before, "no reinstall or import refresh");
            assert!(!refreshed, "no export replay for a frozen reader");
        } else {
            assert!(
                counters()
                    .into_iter()
                    .zip(before)
                    .all(|(now, old)| now > old)
            );
            assert!(refreshed, "the change reached a live reader");
            frozen = (!live_binding).then(|| Arc::clone(handle));
        }
    }
    harness.shutdown().await;
    relay.await.unwrap();
}

#[tokio::test]
async fn rebind_isolates_both_directions_and_rollback_restores_live_datasets() {
    let fixture = RsFixture::new();
    let shared = r#"
import_policy_chain = ["members-out"]
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
route_server_client = true
rs_control_communities = false
import_policy_chain = ["members-out"]
export_policy_chain = ["members-out"]"#;
    write_bound_config(&fixture, false, "198.51.100.0/24", true, shared);
    let old = fixture.load();
    let mut harness = GenerationHarness::new(&old);
    let bound = harness.add_bound_interface_only("swp1", "fe80::2", 7);
    let other = key("10.0.0.2".parse().unwrap());
    let _writers = register_inventory(&mut harness).await;
    write_bound_config(&fixture, true, "203.0.113.0/24", true, shared);
    // The continuing member refuses the first refresh after publication.
    harness.counters[&other.address]
        .refresh_failures
        .lock()
        .unwrap()
        .push_back(rustbgpd_transport::PeerCommandError::SendFailed(
            "refused after publication".to_owned(),
        ));
    let mut route = sample_route();
    route.prefix = Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(198, 51, 100, 0),
        24,
    )));
    for rollback in [true, false] {
        let (candidate, actions, datasets) = prepare_condition_dataset_candidate(&fixture, &old);
        let outcome = Box::pin(
            harness
                .mgr
                .apply_reload_generation(candidate, actions, datasets),
        )
        .await;
        if rollback {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
                "{outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
        }
        let live = old.policy.dataset_bindings.get("primary").unwrap();
        for peer in [&bound, &other] {
            let export =
                rib_installed_export_chain(&harness.mgr.rib_tx, harness.mgr.rib_peer_of(peer))
                    .await
                    .unwrap();
            let import = harness.mgr.peers[peer].import_policy.as_ref().unwrap();
            let expected = if rollback || peer == &bound {
                PolicyAction::Deny
            } else {
                PolicyAction::Permit
            };
            for chain in [import.compiled(), export.as_ref()] {
                assert_eq!(chain.evaluate(&route).action, expected, "{peer}");
                assert_eq!(
                    Arc::ptr_eq(&chain.datasets[0].handle, live),
                    rollback || peer == &other,
                    "only the retiring session stops following later updates"
                );
            }
        }
    }
    harness.shutdown().await;
}

const INVENTORY_ROWS: u16 = 128;

async fn seed_inventory(
    tx: &mpsc::Sender<RibUpdate>,
    rows: u16,
) -> mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate> {
    let mut routes = condition_route_update();
    let RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced,
        ..
    } = &mut routes
    else {
        unreachable!();
    };
    let source = *peer;
    *session_id = 9001;
    let (mut source_up, source_rx) = generation_peer_up(source, *session_id, None);
    // The source only sends: it must not found the clients' permit-all group.
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut source_up
    {
        sendable_families.clear();
    }
    tx.send(source_up).await.unwrap();
    let route = announced.pop().unwrap();
    for i in 0..u32::from(rows) {
        let mut row = route.clone();
        row.prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            Ipv4Addr::from(0x1400_0000 + (i << 8)),
            24,
        ));
        announced.push(row);
    }
    tx.send(routes).await.unwrap();
    assert!(rib_installed_export_chain(tx, source).await.is_none());
    source_rx
}

#[tokio::test]
async fn two_export_pairs_compare_once_each_from_the_first_batch() {
    let mut work = Vec::new();
    for members in [8, 32, 201] {
        work.push(
            tokio::time::timeout(
                Duration::from_secs(30),
                Box::pin(two_pair_inventory(members)),
            )
            .await
            .expect("two-pair reload stalled"),
        );
    }
    assert_eq!(
        work,
        [(0, 2 * u64::from(INVENTORY_ROWS)); 3],
        "(synchronous, prestaged) rows per reload"
    );
}

async fn native_batch_rows(overlap: bool) -> Vec<Value> {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let _guard = crate::test_support::capture_logs(subscriber);

    // The changed members' policy reads peer context, so the PM tries its
    // clean cohort and the real RIB hands that cohort back to authority.
    let fixture = generated_scenario_fixture("4", "3", &[("GEN_EXPORT_PEER_CONTEXT", "1")]);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let metrics = harness.mgr.metrics.clone();
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, mpsc::channel(1).1, None, None, metrics.clone())
            .run(),
    );
    let mut receivers = Vec::new();
    for (key, managed) in &harness.mgr.peers {
        let peer = harness.mgr.rib_peer_of(key);
        let (registration, receiver) =
            generation_peer_up(peer, managed.session_id(), managed.export_policy.clone());
        rib_tx.send(registration).await.unwrap();
        receivers.push(receiver);
        assert_eq!(
            rib_installed_export_chain(&rib_tx, peer).await,
            managed
                .export_policy
                .as_ref()
                .map(PolicyChain::compiled_shared)
        );
    }
    let (relay_tx, relay_rx) = mpsc::channel(64);
    let relay = tokio::spawn(relay_policy_batches(relay_rx, rib_tx, overlap));
    harness.rib.abort();
    harness.mgr.rib_tx = relay_tx;
    let (commands, command_rx) = mpsc::channel(4);
    let (internal, internal_rx) = mpsc::channel(4);
    harness.mgr.rx = command_rx;
    harness.mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(Box::pin(harness.mgr.run()));

    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let candidate = fixture.load();
    let expected_batches = 2 + u64::from(overlap);
    assert_eq!(apply_native(&internal, Some(814), candidate).await, 3);
    assert_eq!(metrics.rib_policy_batch(), expected_batches);
    // An untracked reverse generation still executes both batches. It cannot
    // inherit the previous ID, manufacture an ordinal or add to its roster.
    assert_eq!(apply_native(&internal, None, prior.clone()).await, 3);
    assert_eq!(metrics.rib_policy_batch(), expected_batches + 2);
    // A tracked same-config generation must explicitly close an empty roster.
    assert_eq!(apply_native(&internal, Some(815), prior).await, 0);
    assert_eq!(metrics.rib_policy_batch(), expected_batches + 2);
    commands.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
    relay.await.unwrap();
    rib.abort();
    drop(receivers);

    std::fs::read_to_string(log.path())
        .unwrap()
        .lines()
        .filter_map(|line| {
            let event: Value = serde_json::from_str(line).unwrap();
            let fields = &event["fields"];
            matches!(
                fields["message"].as_str(),
                Some("reload policy batch acknowledged" | "reload policy batches complete")
            )
            .then(|| fields.clone())
        })
        .collect()
}

#[tokio::test]
async fn native_reload_batch_acknowledgements_preserve_nonexclusive_serials() {
    for overlap in [false, true] {
        let clean_serial = if overlap { 2 } else { 1 };
        let actual = tokio::time::timeout(
            Duration::from_secs(30),
            Box::pin(native_batch_rows(overlap)),
        )
        .await
        .expect("native batch evidence fixture stalled");
        assert_eq!(
            actual,
            vec![
                json!({"message":"reload policy batch acknowledged","operation_id":814,"ordinal":1,
                   "kind":"clean","before":0,"batch_id":clean_serial}),
                json!({"message":"reload policy batch acknowledged","operation_id":814,"ordinal":2,
                   "kind":"authoritative","before":clean_serial,"batch_id":clean_serial+1}),
                json!({"message":"reload policy batches complete","operation_id":814,"batches":2}),
                json!({"message":"reload policy batches complete","operation_id":815,"batches":0}),
            ]
        );
    }
}

/// Register the harness peers in a real RIB as two update groups that share
/// the harness's export policy pairs: the peers at `dual_stack` positions, in
/// address order, also negotiate IPv6.
async fn register_split_inventory(
    harness: &mut GenerationHarness,
    dual_stack: impl Fn(usize) -> bool,
) -> (
    mpsc::Sender<RibUpdate>,
    Vec<mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>>,
) {
    register_group_inventory(harness, |index| usize::from(dual_stack(index))).await
}

/// The same for up to eight update groups. Each bit of a peer's group number
/// is one property that separates groups: IPv6, route-reflector client and
/// no RFC 1997 handling.
async fn register_group_inventory(
    harness: &mut GenerationHarness,
    group_of: impl Fn(usize) -> usize,
) -> (
    mpsc::Sender<RibUpdate>,
    Vec<mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>>,
) {
    harness.rib.abort();
    let (tx, rx) = mpsc::channel(64);
    harness.mgr.rib_tx = tx.clone();
    let rib = rustbgpd_rib::RibManager::new(
        rx,
        mpsc::channel(1).1,
        None,
        None,
        harness.mgr.metrics.clone(),
    )
    .with_conditional_advertisements(harness.mgr.conditional_advertisements.clone());
    harness.rib = tokio::spawn(rib.run());
    let mut keys: Vec<PeerKey> = harness.mgr.peers.keys().cloned().collect();
    keys.sort_by_key(|key| key.address);
    let mut receivers = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let managed = &harness.mgr.peers[key];
        let peer = harness.mgr.rib_peer_of(key);
        let session_id = managed.session_id();
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id,
            encoder: Arc::new(crate::test_support::AnyExport),
        })
        .await
        .unwrap();
        let (mut registration, receiver) =
            generation_peer_up(peer, session_id, managed.export_policy.clone());
        if let RibUpdate::PeerUp {
            sendable_families,
            route_reflector_client,
            interpret_rfc1997,
            ..
        } = &mut registration
        {
            let group = group_of(index);
            if group & 1 != 0 {
                sendable_families.push((rustbgpd_wire::Afi::Ipv6, rustbgpd_wire::Safi::Unicast));
            }
            *route_reflector_client = group & 2 != 0;
            *interpret_rfc1997 = group & 4 == 0;
        }
        managed
            .handle()
            .rib_registration_state()
            .send_test_lifecycle(&tx, registration)
            .await
            .unwrap();
        receivers.push(receiver);
    }
    (tx, receivers)
}

fn fold_route_updates(
    receivers: &mut [mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>],
    seen: &mut [usize],
    tables: &mut [BTreeMap<rustbgpd_wire::Prefix, Vec<u32>>],
) -> usize {
    let mut moved = 0;
    for ((rx, count), table) in receivers
        .iter_mut()
        .zip(seen.iter_mut())
        .zip(tables.iter_mut())
    {
        while let Ok(update) = rx.try_recv() {
            moved += 1;
            *count += 1;
            for (prefix, path_id) in update.unicast_withdrawals() {
                assert_eq!(*path_id, 0);
                table.remove(prefix);
            }
            for row in update.announce.iter() {
                table.insert(row.prefix, row.communities().to_vec());
            }
        }
    }
    moved
}

async fn drain_initial_counts(
    receivers: &mut [mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>],
    rows: usize,
) {
    let mut counts = vec![0usize; receivers.len()];
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        for (rx, count) in receivers.iter_mut().zip(counts.iter_mut()) {
            while let Ok(update) = rx.try_recv() {
                *count += update.announce.len();
                *count = (*count).saturating_sub(update.unicast_withdrawals().count());
            }
        }
        if counts.iter().all(|&count| count == rows) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "initial inventory did not settle: {counts:?}"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn drain_initial_inventory(
    receivers: &mut [mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>],
    rows: usize,
) -> Vec<BTreeMap<rustbgpd_wire::Prefix, Vec<u32>>> {
    let mut tables = vec![BTreeMap::new(); receivers.len()];
    let mut sends = vec![0usize; receivers.len()];
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        fold_route_updates(receivers, &mut sends, &mut tables);
        if tables.iter().all(|table| table.len() == rows) {
            return tables;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "initial inventory did not settle: {:?}",
            tables.iter().map(BTreeMap::len).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn drain_final_inventory(
    receivers: &mut [mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>],
    tables: &mut [BTreeMap<rustbgpd_wire::Prefix, Vec<u32>>],
    rows: usize,
    expected_tag: u32,
) {
    let mut sends = vec![0usize; receivers.len()];
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let mut quiet = 0usize;
    loop {
        let moved = fold_route_updates(receivers, &mut sends, tables);
        let settled = tables.iter().all(|table| {
            table.len() == rows && table.values().all(|tags| tags.contains(&expected_tag))
        });
        quiet = if settled && moved == 0 { quiet + 1 } else { 0 };
        if quiet >= 2 {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "final inventory did not settle: {:?}",
            tables.iter().map(BTreeMap::len).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "test totals are small non-negative integer counters"
)]
fn ineligible_reload_fallbacks(metrics: &rustbgpd_telemetry::BgpMetrics) -> u64 {
    let mut total = 0;
    for family in metrics.registry().gather() {
        if family.name() != "bgp_rib_paced_fallback_total" {
            continue;
        }
        for metric in family.get_metric() {
            let label = |name: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == name)
                    .map(|label| label.value().to_owned())
            };
            if label("job").as_deref() == Some("reload_build")
                && label("cause").as_deref() == Some("ineligible_shape")
            {
                total += metric.get_counter().get_value() as u64;
            }
        }
    }
    total
}

async fn installed_chains(
    tx: &mpsc::Sender<RibUpdate>,
    harness: &GenerationHarness,
) -> Vec<(IpAddr, Option<Arc<rustbgpd_policy::ir::CompiledChain>>)> {
    let mut rows = Vec::new();
    for key in harness.mgr.peers.keys() {
        let peer = harness.mgr.rib_peer_of(key);
        rows.push((key.address, rib_installed_export_chain(tx, peer).await));
    }
    rows.sort_by_key(|(addr, _)| *addr);
    rows
}

/// One RIB command of the split walk, as the relay saw it.
#[derive(Debug, PartialEq)]
enum SplitStep {
    Prepare,
    Clean(usize),
    Query(usize),
    Batch(Vec<IpAddr>),
}

/// Relay the manager's commands to `tx`. Preparations are dropped, so no pair
/// is promoted, and each update-group query and authoritative batch is held
/// for `hold` first.
fn relay_split_steps(
    harness: &mut GenerationHarness,
    tx: &mpsc::Sender<RibUpdate>,
    hold: Duration,
) -> (Arc<Mutex<Vec<SplitStep>>>, tokio::task::JoinHandle<()>) {
    let (relay_tx, mut relay_rx) = mpsc::channel(64);
    harness.mgr.rib_tx = relay_tx;
    let steps = Arc::new(Mutex::new(Vec::new()));
    let (seen, downstream) = (Arc::clone(&steps), tx.clone());
    let relay = tokio::spawn(async move {
        while let Some(update) = relay_rx.recv().await {
            let step = match &update {
                RibUpdate::PrepareExportPolicyDestination { .. } => {
                    seen.lock().unwrap().push(SplitStep::Prepare);
                    continue;
                }
                RibUpdate::ReplacePeerExportPolicies { replacements, .. } => {
                    Some(SplitStep::Clean(replacements.len()))
                }
                RibUpdate::QueryNeighborRibSnapshots { peers, .. } => {
                    tokio::time::sleep(hold).await;
                    Some(SplitStep::Query(peers.len()))
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. } => {
                    tokio::time::sleep(hold).await;
                    Some(SplitStep::Batch(
                        replacements.iter().map(|r| r.peer.addr()).collect(),
                    ))
                }
                _ => None,
            };
            seen.lock().unwrap().extend(step);
            if downstream.send(update).await.is_err() {
                break;
            }
        }
    });
    (steps, relay)
}

#[tokio::test]
async fn split_policy_batch_builds_every_group_in_pages() {
    for group_size in [8usize, 32] {
        let size = (group_size * 2).to_string();
        let fixture = generated_scenario_fixture(&size, &size, &[]);
        let mut harness = GenerationHarness::new(&fixture.load());
        let (rib_tx, mut receivers) =
            register_split_inventory(&mut harness, |index| index >= group_size).await;
        let _source = seed_inventory(&rib_tx, 12_000).await;
        drain_initial_counts(&mut receivers, 12_000).await;
        let pages_before = rustbgpd_rib::authoritative_reload_build_pages();
        std::fs::copy(
            fixture.dir.path().join("gen-b.rpol"),
            fixture.dir.path().join("member.rpol"),
        )
        .unwrap();
        let outcome = harness.apply(&fixture.load()).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "group_size={group_size}: {outcome:?}"
        );
        assert_eq!(
            ineligible_reload_fallbacks(&harness.mgr.metrics),
            0,
            "group_size={group_size}: a mixed batch built its tables in one RIB step"
        );
        // A page visits at most 1,024 rows, and both groups need every row.
        let pages = rustbgpd_rib::authoritative_reload_build_pages() - pages_before;
        assert!(
            pages >= 2 * 12_000 / 1_024,
            "group_size={group_size}: only {pages} pages"
        );
        harness.rib.abort();
        harness.shutdown().await;
    }
}

/// The cohort takes the first export pair. The second one, whose preparation
/// is refused too, takes the ordinary walk, which splits it as well.
#[tokio::test]
async fn ordinary_walk_splits_a_pair_by_update_group() {
    let fixture = generated_scenario_fixture("8", "8", &[("GEN_EXPORT_PAIRS", "2")]);
    let mut harness = GenerationHarness::new(&fixture.load());
    // Each pair holds four consecutive peers: two of each update group.
    let (tx, mut receivers) = register_split_inventory(&mut harness, |index| index % 2 == 1).await;
    let _source = seed_inventory(&tx, 12_000).await;
    drain_initial_counts(&mut receivers, 12_000).await;
    let mut peers: Vec<IpAddr> = harness.mgr.peers.keys().map(|key| key.address).collect();
    peers.sort();
    let old_chains = installed_chains(&tx, &harness).await;
    let (steps, relay) = relay_split_steps(&mut harness, &tx, Duration::ZERO);
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let batch = |first: usize| SplitStep::Batch(vec![peers[first], peers[first + 2]]);
    assert_eq!(
        *steps.lock().unwrap(),
        [
            SplitStep::Prepare,
            SplitStep::Clean(4),
            SplitStep::Query(4),
            batch(0),
            batch(1),
            SplitStep::Prepare,
            SplitStep::Query(4),
            batch(4),
            batch(5),
        ]
    );
    assert_eq!(ineligible_reload_fallbacks(&harness.mgr.metrics), 0);
    for ((peer, old), (_, new)) in old_chains
        .iter()
        .zip(&installed_chains(&tx, &harness).await)
    {
        assert_ne!(old, new, "{peer} moved to the new policy");
    }
    relay.abort();
    harness.rib.abort();
    harness.shutdown().await;
}

/// The query and each batch take 100 seconds: together more than the two
/// minutes the walk waits, but each answer renews them.
#[tokio::test(start_paused = true)]
async fn an_answered_update_group_query_renews_the_walk_budget() {
    let fixture = generated_scenario_fixture("4", "4", &[]);
    let mut harness = GenerationHarness::new(&fixture.load());
    let (tx, mut receivers) = register_split_inventory(&mut harness, |index| index >= 2).await;
    let _source = seed_inventory(&tx, 16).await;
    drain_initial_counts(&mut receivers, 16).await;
    let (steps, relay) = relay_split_steps(&mut harness, &tx, Duration::from_secs(100));
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let steps = std::mem::take(&mut *steps.lock().unwrap());
    assert!(
        matches!(
            steps[..],
            [
                ..,
                SplitStep::Query(4),
                SplitStep::Batch(_),
                SplitStep::Batch(_)
            ]
        ),
        "{steps:?}"
    );
    relay.abort();
    harness.rib.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn stale_update_group_label_loses_only_paging() {
    let fixture = generated_scenario_fixture("4", "4", &[]);
    let mut harness = GenerationHarness::new(&fixture.load());
    let (tx, mut receivers) = register_split_inventory(&mut harness, |index| index >= 2).await;
    // Reload builds are paged from 10,000 routes.
    let _source = seed_inventory(&tx, 12_000).await;
    let mut tables = drain_initial_inventory(&mut receivers, 12_000).await;
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let new_chain = fixture
        .load()
        .resolved_neighbors()
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .export_policy
        .as_ref()
        .map(PolicyChain::compiled_shared);
    let downstream = tx.clone();
    let batch_sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (relay_tx, mut relay_rx) = mpsc::channel(64);
    harness.mgr.rib_tx = relay_tx;
    let relay = tokio::spawn({
        let batch_sizes = Arc::clone(&batch_sizes);
        async move {
            while let Some(update) = relay_rx.recv().await {
                match update {
                    RibUpdate::QueryNeighborRibSnapshots {
                        peers,
                        comparison,
                        include_retained,
                        reply,
                    } => {
                        let (proxy, response) = oneshot::channel();
                        downstream
                            .send(RibUpdate::QueryNeighborRibSnapshots {
                                peers,
                                comparison,
                                include_retained,
                                reply: proxy,
                            })
                            .await
                            .unwrap();
                        let mut snapshot = response.await.unwrap();
                        for row in &mut snapshot.snapshots {
                            row.outbound.update_group = "group:stale".to_string();
                        }
                        let _ = reply.send(snapshot);
                    }
                    RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply,
                    } => {
                        batch_sizes.lock().unwrap().push(replacements.len());
                        downstream
                            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                replacements,
                                reply,
                            })
                            .await
                            .unwrap();
                    }
                    other => {
                        if downstream.send(other).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    let pages_before = rustbgpd_rib::authoritative_reload_build_pages();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(
        (
            batch_sizes.lock().unwrap().as_slice(),
            rustbgpd_rib::authoritative_reload_build_pages() - pages_before,
            ineligible_reload_fallbacks(&harness.mgr.metrics),
        ),
        ([4].as_slice(), 0, 1),
        "(batch sizes, pages, mixed-batch fallbacks): stale labels keep one mixed batch, \
         which the RIB cannot build in pages"
    );
    let chains = installed_chains(&tx, &harness).await;
    assert!(
        chains.iter().all(|(_, chain)| chain == &new_chain),
        "every client must finish on the new policy"
    );
    // Every client must finish with all the new policy's routes.
    drain_final_inventory(&mut receivers, &mut tables, 12_000, 0xFF78_07D0).await;
    relay.abort();
    harness.rib.abort();
    harness.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the refusal test keeps both group stages and the final policy and route checks together"
)]
async fn refused_second_group_restores_first_group_policy_and_routes_once() {
    let fixture = generated_scenario_fixture("4", "4", &[]);
    let mut harness = GenerationHarness::new(&fixture.load());
    let (tx, mut receivers) = register_split_inventory(&mut harness, |index| index >= 2).await;
    let _source = seed_inventory(&tx, 16).await;
    let mut tables = drain_initial_inventory(&mut receivers, 16).await;
    let old_chains = installed_chains(&tx, &harness).await;
    let old_policies: BTreeMap<IpAddr, Option<Arc<rustbgpd_policy::ir::CompiledChain>>> = harness
        .mgr
        .peers
        .iter()
        .map(|(key, managed)| {
            (
                key.address,
                managed
                    .export_policy
                    .as_ref()
                    .map(PolicyChain::compiled_shared),
            )
        })
        .collect();
    let probe_peer = harness
        .mgr
        .peers
        .keys()
        .map(|key| harness.mgr.rib_peer_of(key))
        .min()
        .unwrap();
    let first_committed = Arc::new(AtomicBool::new(false));
    let downstream = tx.clone();
    let (relay_tx, mut relay_rx) = mpsc::channel(64);
    harness.mgr.rib_tx = relay_tx;
    let relay = tokio::spawn({
        let first_committed = Arc::clone(&first_committed);
        async move {
            let mut batches = 0usize;
            while let Some(update) = relay_rx.recv().await {
                match update {
                    RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply,
                    } => {
                        batches += 1;
                        if batches == 1 {
                            let (proxy, response) = oneshot::channel();
                            downstream
                                .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                    replacements,
                                    reply: proxy,
                                })
                                .await
                                .unwrap();
                            let result = response.await.unwrap();
                            let (probe, probe_reply) = oneshot::channel();
                            downstream
                                .send(RibUpdate::QueryInstalledExportChain {
                                    peer: probe_peer,
                                    reply: probe,
                                })
                                .await
                                .unwrap();
                            let _ = probe_reply.await.unwrap();
                            first_committed.store(true, Ordering::SeqCst);
                            let _ = reply.send(result);
                        } else {
                            let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                                "second group batch refused",
                            )));
                        }
                    }
                    other => {
                        if downstream.send(other).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("expected compensated refusal, got {outcome:?}");
    };
    assert!(first_committed.load(Ordering::SeqCst));
    assert_eq!(
        error.matches("second group batch refused").count(),
        1,
        "the reload reports the refusal once: {error}"
    );
    let chains = installed_chains(&tx, &harness).await;
    assert_eq!(chains, old_chains, "every client's policy is restored");
    for (address, counters) in &harness.counters {
        let installed = counters
            .installed_export
            .lock()
            .unwrap()
            .as_ref()
            .map(PolicyChain::compiled_shared);
        assert_eq!(
            installed, old_policies[address],
            "session {address} restored"
        );
    }
    // Every client must have all its old policy's routes again.
    drain_final_inventory(&mut receivers, &mut tables, 16, 0xFF78_03E8).await;
    relay.abort();
    harness.rib.abort();
    harness.shutdown().await;
}

type RestoreSteps = Arc<std::sync::Mutex<Vec<(u8, Vec<IpAddr>)>>>;

fn restore_groups(steps: &[(u8, Vec<IpAddr>)], peers: &[IpAddr], groups: usize) -> Vec<usize> {
    let per_group = peers.len() / groups;
    let members: Vec<Vec<IpAddr>> = (0..groups)
        .map(|group| peers[group * per_group..(group + 1) * per_group].to_vec())
        .collect();
    let mut order = Vec::new();
    for (_, batch) in steps {
        let group = members
            .iter()
            .position(|group| batch.iter().all(|peer| group.contains(peer)))
            .unwrap_or_else(|| panic!("restore batch spans old groups: {batch:?}"));
        if order.last() != Some(&group) {
            order.push(group);
        }
    }
    order
}

fn relay_refuse_last_group(
    harness: &mut GenerationHarness,
    tx: &mpsc::Sender<RibUpdate>,
    groups: usize,
) -> (RestoreSteps, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let steps: RestoreSteps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pages_at_refusal = Arc::new(AtomicUsize::new(0));
    let downstream = tx.clone();
    let (relay_tx, mut relay_rx) = mpsc::channel(64);
    harness.mgr.rib_tx = relay_tx;
    let seen = Arc::clone(&steps);
    let refused_pages = Arc::clone(&pages_at_refusal);
    let relay = tokio::spawn(async move {
        let mut forward_batches = 0usize;
        while let Some(update) = relay_rx.recv().await {
            match &update {
                RibUpdate::RestorePeerExportPolicies { replacements, .. } => {
                    seen.lock()
                        .unwrap()
                        .push((0, replacements.iter().map(|row| row.peer.addr()).collect()));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => {
                    seen.lock()
                        .unwrap()
                        .push((1, replacements.iter().map(|row| row.peer.addr()).collect()));
                }
                RibUpdate::RestorePacedExportPolicies { replacements, .. } => {
                    seen.lock()
                        .unwrap()
                        .push((2, replacements.iter().map(|row| row.peer.addr()).collect()));
                }
                _ => {}
            }
            match update {
                RibUpdate::RestorePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Ok(
                        rustbgpd_rib::ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore,
                    ));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    forward_batches += 1;
                    if forward_batches == groups {
                        refused_pages.store(
                            rustbgpd_rib::authoritative_reload_build_pages(),
                            Ordering::SeqCst,
                        );
                        let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                            "last group batch refused",
                        )));
                    } else {
                        downstream
                            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                replacements,
                                reply,
                            })
                            .await
                            .unwrap();
                    }
                }
                other => {
                    if downstream.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (steps, pages_at_refusal, relay)
}

#[tokio::test]
async fn rollback_step_counts_follow_two_and_eight_old_groups() {
    for groups in [2usize, 8] {
        let size = (groups * 2).to_string();
        let fixture = generated_scenario_fixture(&size, &size, &[]);
        let mut harness = GenerationHarness::new(&fixture.load());
        let (tx, mut receivers) = register_group_inventory(&mut harness, |index| index / 2).await;
        let _source = seed_inventory(&tx, 12_000).await;
        drain_initial_counts(&mut receivers, 12_000).await;
        let mut peers: Vec<IpAddr> = harness.mgr.peers.keys().map(|key| key.address).collect();
        peers.sort();
        let (steps, pages_at_refusal, relay) = relay_refuse_last_group(&mut harness, &tx, groups);
        std::fs::copy(
            fixture.dir.path().join("gen-b.rpol"),
            fixture.dir.path().join("member.rpol"),
        )
        .unwrap();
        let outcome = harness.apply(&fixture.load()).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "groups={groups}: {outcome:?}"
        );
        let restore_pages = rustbgpd_rib::authoritative_reload_build_pages()
            - pages_at_refusal.load(Ordering::SeqCst);
        assert!(
            restore_pages >= (groups - 1) * (12_000 / 1_024),
            "groups={groups}: restore built only {restore_pages} pages"
        );
        let steps = std::mem::take(&mut *steps.lock().unwrap());
        let order = restore_groups(&steps, &peers, groups);
        assert_eq!(
            order,
            (0..groups).collect::<Vec<_>>(),
            "groups={groups}: committed old groups restore first: {steps:?}"
        );
        relay.abort();
        harness.rib.abort();
        harness.shutdown().await;
    }
}

/// One client's session refuses its old policy, so the RIB rollback has fewer
/// clients than the forward walk labeled. The others still go back by group,
/// in the forward order even if the first client of a group is the missing one.
#[tokio::test]
async fn rollback_without_one_client_still_restores_by_group() {
    let fixture = generated_scenario_fixture("4", "4", &[]);
    let mut harness = GenerationHarness::new(&fixture.load());
    let (tx, mut receivers) = register_split_inventory(&mut harness, |index| index % 2 == 1).await;
    let _source = seed_inventory(&tx, 16).await;
    drain_initial_counts(&mut receivers, 16).await;
    let mut peers: Vec<IpAddr> = harness.mgr.peers.keys().map(|key| key.address).collect();
    peers.sort();
    let steps: RestoreSteps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let queries = Arc::new(AtomicUsize::new(0));
    let failing = Arc::clone(&harness.counters[&peers[0]]);
    let downstream = tx.clone();
    let (relay_tx, mut relay_rx) = mpsc::channel(64);
    harness.mgr.rib_tx = relay_tx;
    let seen = Arc::clone(&steps);
    let seen_queries = Arc::clone(&queries);
    let relay = tokio::spawn(async move {
        let mut forward_batches = 0usize;
        while let Some(update) = relay_rx.recv().await {
            match &update {
                RibUpdate::QueryNeighborRibSnapshots { .. } => {
                    seen_queries.fetch_add(1, Ordering::SeqCst);
                    failing.reject_export_updates.store(1, Ordering::SeqCst);
                }
                RibUpdate::RestorePeerExportPolicies { replacements, .. }
                | RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => {
                    seen.lock()
                        .unwrap()
                        .push((0, replacements.iter().map(|row| row.peer.addr()).collect()));
                }
                _ => {}
            }
            match update {
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    forward_batches += 1;
                    if forward_batches == 2 {
                        let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                            "last group batch refused",
                        )));
                    } else {
                        downstream
                            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                replacements,
                                reply,
                            })
                            .await
                            .unwrap();
                    }
                }
                other => {
                    if downstream.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
        "{outcome:?}"
    );
    assert_eq!(queries.load(Ordering::SeqCst), 1);
    let steps = std::mem::take(&mut *steps.lock().unwrap());
    let mut batches: Vec<_> = steps.into_iter().map(|(_, batch)| batch).collect();
    batches.dedup();
    assert_eq!(batches, [vec![peers[2]], vec![peers[1], peers[3]]]);
    relay.abort();
    harness.rib.abort();
    harness.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the failed-second-restore test keeps both restore steps and retry state together"
)]
async fn failed_second_restore_reports_rejected_and_retry_restores_all() {
    let fixture = generated_scenario_fixture("4", "4", &[]);
    let mut harness = GenerationHarness::new(&fixture.load());
    let (tx, mut receivers) = register_split_inventory(&mut harness, |index| index >= 2).await;
    let _source = seed_inventory(&tx, 16).await;
    let mut tables = drain_initial_inventory(&mut receivers, 16).await;
    let mut peers: Vec<IpAddr> = harness.mgr.peers.keys().map(|key| key.address).collect();
    peers.sort();
    let group1 = peers[2..].to_vec();
    let old_chains = installed_chains(&tx, &harness).await;
    let old_targets: Vec<rustbgpd_api::peer_types::ResolvedPeerPolicy> = harness
        .mgr
        .peers
        .iter()
        .map(
            |(key, managed)| rustbgpd_api::peer_types::ResolvedPeerPolicy {
                address: key.address,
                interface: key.interface.clone(),
                vrf: None,
                import_policy: managed.import_policy.clone(),
                export_policy: managed.export_policy.clone(),
            },
        )
        .collect();
    let steps: RestoreSteps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let failed_second = Arc::new(AtomicBool::new(false));
    let downstream = tx.clone();
    let (relay_tx, mut relay_rx) = mpsc::channel(64);
    harness.mgr.rib_tx = relay_tx;
    let seen = Arc::clone(&steps);
    let failed = Arc::clone(&failed_second);
    let relay = tokio::spawn(async move {
        let mut forward_batches = 0usize;
        while let Some(update) = relay_rx.recv().await {
            let second_group_restore = match &update {
                RibUpdate::RestorePeerExportPolicies { replacements, .. }
                | RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => {
                    let batch: Vec<IpAddr> =
                        replacements.iter().map(|row| row.peer.addr()).collect();
                    seen.lock().unwrap().push((0, batch.clone()));
                    !failed.load(Ordering::SeqCst) && batch.iter().all(|peer| group1.contains(peer))
                }
                _ => false,
            };
            if second_group_restore {
                failed.store(true, Ordering::SeqCst);
                match update {
                    RibUpdate::RestorePeerExportPolicies { reply, .. } => {
                        let _ = reply.send(Err("second group restore refused".to_string()));
                    }
                    RibUpdate::RestorePeerExportPoliciesAuthoritatively { reply, .. } => {
                        let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                            "second group restore refused",
                        )));
                    }
                    _ => unreachable!(),
                }
                continue;
            }
            match update {
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    forward_batches += 1;
                    if forward_batches == 2 {
                        let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                            "last group batch refused",
                        )));
                    } else {
                        downstream
                            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                replacements,
                                reply,
                            })
                            .await
                            .unwrap();
                    }
                }
                other => {
                    if downstream.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    std::fs::copy(
        fixture.dir.path().join("gen-b.rpol"),
        fixture.dir.path().join("member.rpol"),
    )
    .unwrap();
    let outcome = harness.apply(&fixture.load()).await;
    let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
        panic!("expected ambiguous second restore refusal, got {outcome:?}");
    };
    assert_eq!(
        error.matches("policy_rollback_batch_rejected").count(),
        1,
        "{error}"
    );
    assert!(failed_second.load(Ordering::SeqCst));
    assert!(
        harness
            .mgr
            .peers
            .values()
            .all(|managed| managed.pending_export_apply),
        "retry intent stays armed after the failed restore batch"
    );
    let first_order = restore_groups(&std::mem::take(&mut *steps.lock().unwrap()), &peers, 2);
    assert_eq!(first_order, [0, 1]);
    let retry = harness
        .mgr
        .apply_resolved_policy_snapshot_classified(old_targets, true)
        .await;
    assert!(retry.is_ok(), "retry failed: {retry:?}");
    assert_eq!(installed_chains(&tx, &harness).await, old_chains);
    drain_final_inventory(&mut receivers, &mut tables, 16, 0xFF78_03E8).await;
    assert!(
        harness
            .mgr
            .peers
            .values()
            .all(|managed| !managed.pending_export_apply),
        "retry clears every outstanding export apply"
    );
    relay.abort();
    harness.rib.abort();
    harness.shutdown().await;
}
