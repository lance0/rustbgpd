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
