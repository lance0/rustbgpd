//! RIB work and client output of a reload that changes a dataset, for every
//! way its contents can reach one shared export chain.
use super::*;

const ROWS: u16 = 256;

/// `members-out` rejects the listed prefix and runs `rest`.
fn write(fixture: &RsFixture, clients: usize, listed: u16, rest: &str) {
    use std::fmt::Write as _;
    let dir = fixture.dir.path();
    std::fs::write(
        dir.join("members.rpol"),
        format!(
            "dataset prefix-set primary
policy members-out {{
  term listed {{ if route.prefix in primary {{ reject }} }}
  term rest {{ {rest} }}
}}"
        ),
    )
    .unwrap();
    std::fs::write(dir.join("primary.list"), format!("20.0.{listed}.0/24")).unwrap();
    let mut toml = String::from(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["members.rpol"]
[policy.datasets.primary]
path = "primary.list"
[peer_groups.members]
export_policy_chain = ["members-out"]
"#,
    );
    for client in 1..=clients {
        write!(
            toml,
            "[[neighbors]]\naddress = \"10.1.0.{client}\"\nremote_asn = {}\npeer_group = \"members\"\n",
            65100 + client
        )
        .unwrap();
    }
    fixture.write_toml(&toml);
}

#[derive(Debug, Default, PartialEq)]
struct Reload {
    /// Policy and dataset commands the RIB received, with their members.
    commands: Vec<(&'static str, usize)>,
    /// Table rows compared to move the clients to another chain.
    rows: u64,
    /// Routes announced to and withdrawn from each client.
    wire: Vec<(usize, usize)>,
}

fn relay_commands(
    harness: &mut GenerationHarness,
) -> tokio::task::JoinHandle<Vec<(&'static str, usize)>> {
    let (relay, mut rx) = mpsc::channel(64);
    let rib = std::mem::replace(&mut harness.mgr.rib_tx, relay);
    tokio::spawn(async move {
        let mut commands = Vec::new();
        while let Some(update) = rx.recv().await {
            commands.extend(match &update {
                RibUpdate::ReplacePeerExportPolicy { .. } => Some(("replace one", 1)),
                RibUpdate::ReplacePeerExportPolicies { replacements, .. } => {
                    Some(("replace shared", replacements.len()))
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. } => {
                    Some(("replace", replacements.len()))
                }
                RibUpdate::ReevaluatePeerExportPolicies { peers, .. } => {
                    Some(("re-evaluate", peers.len()))
                }
                _ => None,
            });
            if rib.send(update).await.is_err() {
                break;
            }
        }
        commands
    })
}

async fn reload(clients: usize, added: usize, rest: &str) -> Reload {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let _quiet = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let _guard = tracing::subscriber::set_default(subscriber);

    let fixture = RsFixture::new();
    write(&fixture, clients, 1, "accept");
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let mut receivers = register_inventory(&mut harness).await;
    let _source = seed_inventory(&harness.mgr.rib_tx, ROWS).await;
    let mut drain = || {
        let mut wire = Vec::new();
        for receiver in &mut receivers {
            let mut seen = (0, 0);
            while let Ok(update) = receiver.try_recv() {
                seen.0 += update.announce.len();
                seen.1 += update.withdraw.len() + update.shared_withdraw.iter().count();
            }
            wire.push(seen);
        }
        wire
    };
    assert_eq!(drain(), vec![(usize::from(ROWS) - 1, 0); clients]);

    // A client added by the reload never registers with this RIB.
    let peer = harness
        .mgr
        .rib_peer_of(harness.mgr.peers.keys().next().unwrap());
    let relay = relay_commands(&mut harness);
    write(&fixture, clients + added, 2, rest);
    let (candidate, datasets) = prepare_dataset_candidate(&fixture, &prior);
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, datasets),
    )
    .await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.added, added);
    // The RIB answers in order, so everything the reload queued has run.
    rib_installed_export_chain(&harness.mgr.rib_tx, peer).await;
    let mut reload = Reload {
        wire: drain(),
        ..Reload::default()
    };
    harness.shutdown().await;
    reload.commands = relay.await.unwrap();
    for line in std::fs::read_to_string(log.path()).unwrap().lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        if event["target"] == "authoritative_batch_phase" {
            reload.rows += event["fields"]["inventory_announces"].as_u64().unwrap();
        } else if event["fields"]["message"]
            == "clean policy transition entering ProbeAndPrepare with prestaged inventory"
        {
            reload.rows += event["fields"]["announce_len"].as_u64().unwrap();
        }
    }
    reload
}

/// A dataset change alone, or beside an added client, re-evaluates the live
/// table once and moves nobody.
#[tokio::test]
async fn a_dataset_change_beside_an_added_client_stays_in_place() {
    for clients in [8, 32] {
        for added in [0, 1] {
            assert_eq!(
                Box::pin(reload(clients, added, "accept")).await,
                Reload {
                    commands: vec![("re-evaluate", clients)],
                    wire: vec![(1, 1); clients],
                    ..Reload::default()
                },
                "{clients} clients, {added} added"
            );
        }
    }
}

/// Changing the shared chain too moves the group once, with the new contents,
/// after comparing one table whatever the group's size.
#[tokio::test]
async fn a_dataset_change_beside_a_shared_chain_edit_moves_the_group_once() {
    let rows = usize::from(ROWS);
    for clients in [8, 32] {
        assert_eq!(
            Box::pin(reload(clients, 0, "set med 20; accept")).await,
            Reload {
                commands: vec![("replace shared", clients)],
                rows: u64::from(ROWS) - 1,
                wire: vec![(rows - 1, 1); clients],
            },
            "{clients} clients"
        );
    }
}

/// Conditional advertisements keep their clients out of the shared table, so
/// each client's own routes are evaluated again. A changed chain beside a
/// changed condition dataset does that a fixed number of times per client.
#[tokio::test(start_paused = true)]
async fn a_condition_dataset_change_beside_a_chain_edit_is_flat_per_client() {
    async fn reload(
        clients: usize,
        [old, new]: [&str; 2],
    ) -> (Vec<(&'static str, usize)>, u64, Vec<(usize, usize)>) {
        let fixture = RsFixture::new();
        let config = |condition: &str, rest: &str| {
            write(&fixture, clients, 1, rest);
            let dir = fixture.dir.path();
            std::fs::write(dir.join("condition.list"), condition).unwrap();
            let rpol = std::fs::read_to_string(dir.join("members.rpol")).unwrap();
            let gate = "
dataset prefix-set condition
policy condition-up { term up { if route.prefix in condition { accept } } term rest { reject } }
policy backup { term held { if route.prefix == 20.0.7.0/24 { accept } } term rest { reject } }";
            std::fs::write(dir.join("members.rpol"), rpol + gate).unwrap();
            let toml = std::fs::read_to_string(&fixture.config_path).unwrap();
            let toml = toml.replace(
                "[peer_groups.members]",
                r#"[policy.datasets.condition]
path = "condition.list"
[policy.conditional_advertisements.backup]
advertise_policy = "backup"
advertise_if = "present"
condition_prefixes = ["20.0.9.0/24"]
condition_policy = "condition-up"
settle_time = 0
[peer_groups.members]
conditional_advertisements = ["backup"]"#,
            );
            std::fs::write(&fixture.config_path, toml).unwrap();
        };
        config(old, "accept");
        let prior = fixture.load();
        let mut harness = GenerationHarness::new(&prior);
        let (mut receivers, exports) = register_inventory_with_roster(&mut harness).await;
        let _source = seed_inventory(&harness.mgr.rib_tx, ROWS).await;
        for receiver in &mut receivers {
            while receiver.try_recv().is_ok() {}
        }
        let relay = relay_commands(&mut harness);
        config(new, "set med 20; accept");
        let (candidate, datasets) = prepare_dataset_candidate(&fixture, &prior);
        let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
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
        harness.mgr.reconcile_conditional_advertisements().await;
        // The closing gate install resyncs a client once its queue is empty.
        let mut wire = vec![(0, 0); clients];
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            for (receiver, seen) in receivers.iter_mut().zip(&mut wire) {
                while let Ok(update) = receiver.try_recv() {
                    seen.0 += update.announce.len();
                    seen.1 += update.withdraw.len() + update.shared_withdraw.iter().count();
                }
            }
        }
        let counters: std::collections::BTreeMap<_, _> = (harness.mgr.peers.keys())
            .map(|key| harness.mgr.rib_peer_of(key))
            .map(|peer| Arc::clone(exports.load().for_peer(peer).unwrap()))
            .map(|counters| (counters.id(), counters.evals()))
            .collect();
        let evaluated = counters.values().sum();
        harness.shutdown().await;
        (relay.await.unwrap(), evaluated, wire)
    }
    let [holds, advertises] = ["20.0.8.0/24", "20.0.9.0/24"];
    let rows = usize::from(ROWS);
    for clients in [8, 32] {
        // The changed chain evaluates each client's table once and the closing
        // gate install once more. That one sends only what differs.
        for (lists, evaluated, wire) in [
            ([advertises, holds], 2 * (rows - 1), (rows - 2, 1)),
            ([holds, advertises], 2 * rows - 1, (rows - 1, 0)),
        ] {
            assert_eq!(
                Box::pin(reload(clients, lists)).await,
                (
                    vec![("replace shared", clients), ("replace", clients)],
                    (clients * evaluated) as u64,
                    vec![wire; clients],
                ),
                "{clients} clients, {lists:?}"
            );
        }
    }
}
