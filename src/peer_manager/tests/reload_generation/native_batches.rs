//! Native generation correlation across the peer-manager/RIB mailbox.
use super::*;
use serde_json::{Value, json};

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
    let _quiet = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let _guard = tracing::subscriber::set_default(subscriber);

    let size = (members * 2).to_string();
    let fixture = generated_scenario_fixture(&size, &size, &[("GEN_EXPORT_PAIRS", "2")]);
    let mut harness = GenerationHarness::new(&fixture.load());
    harness.rib.abort();
    let (tx, rx) = mpsc::channel(64);
    harness.mgr.rib_tx = tx.clone();
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(
            rx,
            mpsc::channel(1).1,
            None,
            None,
            harness.mgr.metrics.clone(),
        )
        .run(),
    );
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
    let _source = seed_inventory(&tx).await;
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
    rib.abort();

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

const INVENTORY_ROWS: u8 = 128;

async fn seed_inventory(
    tx: &mpsc::Sender<RibUpdate>,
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
    let (source_up, source_rx) = generation_peer_up(source, *session_id, None);
    tx.send(source_up).await.unwrap();
    let route = announced.pop().unwrap();
    for i in 0..INVENTORY_ROWS {
        let mut row = route.clone();
        row.prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            Ipv4Addr::new(20, 0, i, 0),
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
    // Register both subscribers so another test's first visit to a callsite
    // cannot cache its thread-local lack of interest for this capture.
    let _quiet = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let _guard = tracing::subscriber::set_default(subscriber);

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
