//! Move the seeded route from second to first. Only a torn read can see both.
use super::*;
use rustbgpd_policy::datasets::AFTER_DATASET_STORE;

const HIT: &str = "20.0.0.0/24";
const MISS: &str = "20.9.0.0/24";

fn seeded_prefix() -> rustbgpd_wire::Prefix {
    rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(20, 0, 0, 0),
        24,
    ))
}

fn lists(fixture: &RsFixture, first: &str, second: &str) {
    std::fs::write(fixture.dir.path().join("first.list"), first).unwrap();
    std::fs::write(fixture.dir.path().join("second.list"), second).unwrap();
}

/// Run once, after the given store of the batch (1-based). Publishing the
/// datasets one at a time is only visible from the second store on.
fn at_store(store: usize, run: impl FnOnce() + 'static) {
    AFTER_DATASET_STORE.set(Some(Box::new(move || match store {
        1 => run(),
        _ => at_store(store - 1, Box::new(run) as Box<dyn FnOnce()>),
    })));
}

fn setup(attachment: &str) -> RsFixture {
    let fixture = RsFixture::new();
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        "dataset prefix-set first
         dataset prefix-set second
         policy both {
           term both { if route.prefix in first && route.prefix in second { accept } }
           term rest { reject }
         }
         policy suppress {
           term both { if route.prefix in first && route.prefix in second { reject } }
           term rest { accept }
         }
         policy incoming { term t { if route.prefix in first { accept } } term rest { reject } }
         policy outgoing { term t { if route.prefix in second { accept } } term rest { reject } }",
    )
    .unwrap();
    fixture.write_toml(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["members.rpol"]
[policy.datasets.first]
path = "first.list"
[policy.datasets.second]
path = "second.list"
[[neighbors]]
address = "10.1.0.1"
remote_asn = 65101
{attachment}
"#
    ));
    lists(&fixture, MISS, HIT);
    fixture
}

async fn check_wire(attachment: &str, store: usize) {
    let fixture = setup(attachment);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let mut client = register_inventory(&mut harness).await.remove(0);
    let rib = harness.mgr.rib_tx.clone();
    let peer = harness
        .mgr
        .rib_peer_of(harness.mgr.peers.keys().next().unwrap());
    lists(&fixture, HIT, MISS);
    let (candidate, datasets) = prepare_dataset_candidate(&fixture, &prior);
    // Complete the real RIB turn with the publisher paused after `store`.
    // Keep the source channel open until both reloads have settled.
    let (done, seen) = std::sync::mpsc::channel();
    at_store(store, move || {
        let source = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(tokio::time::timeout(
                Duration::from_secs(5),
                seed_inventory(&rib, 1),
            ))
        });
        let _ = done.send(source);
    });
    let outcome = Box::pin(harness.mgr.apply_reload_generation(
        candidate.clone(),
        Vec::new(),
        datasets,
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let _source = seen
        .try_recv()
        .expect("in-place swap")
        .expect("RIB received the route");
    rib_installed_export_chain(&harness.mgr.rib_tx, peer).await;
    while let Ok(update) = client.try_recv() {
        assert!(
            update.announce.is_empty(),
            "announced a route both sets reject"
        );
    }

    // Positive control: both lists really do contain the route now.
    lists(&fixture, HIT, HIT);
    let (next, datasets) = prepare_dataset_candidate(&fixture, &candidate);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(next, Vec::new(), datasets),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    rib_installed_export_chain(&harness.mgr.rib_tx, peer).await;
    let mut sent = Vec::new();
    while let Ok(update) = client.try_recv() {
        sent.extend(update.announce.iter().map(|row| row.prefix));
    }
    assert_eq!(sent, [seeded_prefix()]);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_both_configurations_reject_is_never_announced() {
    for store in [1, 2] {
        Box::pin(check_wire("export_policy_chain = [\"both\"]", store)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gate_reading_both_datasets_never_opens_between_stores() {
    for store in [1, 2] {
        Box::pin(check_wire(
            r#"conditional_advertisements = ["backup"]
[policy.conditional_advertisements.backup]
advertise_policy = "suppress"
advertise_if = "present"
condition_prefixes = ["198.51.100.0/24"]"#,
            store,
        ))
        .await;
    }
}

#[tokio::test]
async fn import_and_export_switch_at_publication_and_again_at_rollback() {
    use PolicyAction::{Deny, Permit};
    let fixture =
        setup("import_policy_chain = [\"incoming\"]\nexport_policy_chain = [\"outgoing\"]");
    let prior = fixture.load();
    let harness = GenerationHarness::new(&prior);
    let peer = harness.mgr.peers.values().next().unwrap();
    let import = peer.import_policy.clone().unwrap();
    let export = peer.export_policy.clone().unwrap();
    let decisions = move || {
        let route = rustbgpd_policy::RouteContext {
            prefix: Some(seeded_prefix()),
            ..sample_route()
        };
        (
            import.evaluate(&route).action,
            export.evaluate(&route).action,
        )
    };
    let observe = || {
        let read = decisions.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        at_store(1, move || {
            tx.send(read()).unwrap();
            at_store(1, move || tx.send(read()).unwrap());
        });
        rx
    };
    lists(&fixture, HIT, MISS);
    let (_, datasets) = prepare_dataset_candidate(&fixture, &prior);
    let during_apply = observe();
    let rollback = datasets.publish();
    assert_eq!(
        during_apply.try_iter().collect::<Vec<_>>(),
        [(Deny, Permit); 2]
    );
    assert_eq!(decisions(), (Permit, Deny));
    let during_restore = observe();
    rollback.restore();
    assert_eq!(
        during_restore.try_iter().collect::<Vec<_>>(),
        [(Permit, Deny); 2]
    );
    assert_eq!(decisions(), (Deny, Permit));
    harness.shutdown().await;
}
