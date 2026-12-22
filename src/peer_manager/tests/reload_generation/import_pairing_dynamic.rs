//! A dynamic group edit that changes a session-shaping field and a max-prefix
//! bound is deferred on the retained session. When the shaping field reverts,
//! the hot bound must still be delivered before the new import chain moves.
use super::*;
use rustbgpd_policy::PolicyAction;

#[tokio::test]
async fn dynamic_import_chain_waits_for_deferred_max_prefix_knob() {
    let fixture = RsFixture::new();
    let base = fixture.base_toml();
    let (groups, _) = base.split_once("[[neighbors]]").unwrap();
    let config = |hold: u32, bound: u32, local_pref: u32| {
        std::fs::write(
            fixture.dir.path().join("members.rpol"),
            format!(
                "policy members-out {{ term all {{ set med 10; accept }} }}\n\
                 policy members-in {{ term all {{ set local-pref {local_pref}; accept }} }}"
            ),
        )
        .unwrap();
        let groups = groups
            .replace("hold_time = 90", &format!("hold_time = {hold}"))
            .replace("max_prefixes = 1000", &format!("max_prefixes = {bound}"))
            .replace(
                "export_policy_chain = [\"members-out\"]",
                "export_policy_chain = [\"members-out\"]\nimport_policy_chain = [\"members-in\"]",
            );
        fixture.write_toml(&format!(
            r#"{groups}
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030"#
        ));
        fixture.load()
    };
    let mut harness = GenerationHarness::new(&config(90, 1000, 100));
    let peer = harness.add_dynamic("10.9.0.2", "members", true);
    let local_pref = |harness: &GenerationHarness| {
        let chain = harness.mgr.peers[&peer].import_policy.clone().unwrap();
        let verdict = chain.evaluate(&sample_route());
        assert_eq!(verdict.action, PolicyAction::Permit);
        verdict.modifications.set_local_pref
    };
    assert_eq!(local_pref(&harness), Some(100));

    // Hold changes skip the dynamic hot cohort, so both the new import chain
    // and the lowered bound wait on the retained session.
    let outcome = harness.apply(&config(60, 1, 200)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(local_pref(&harness), Some(100));
    assert!(
        harness.counters[&peer.address]
            .runtime_knobs
            .lock()
            .unwrap()
            .is_empty()
    );

    // Reverting only the hold lets the policy compare anew. The candidate
    // import chain is allowed to install, but the stale higher bound is still
    // on the session unless the runtime knobs moved with it.
    let outcome = harness.apply(&config(90, 1, 200)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let knobs: Vec<_> = harness.counters[&peer.address]
        .runtime_knobs
        .lock()
        .unwrap()
        .iter()
        .map(|k| (k.max_prefixes, k.max_prefix_action))
        .collect();
    assert_eq!(
        (local_pref(&harness), knobs),
        (Some(100), vec![]),
        "new import chain paired with deferred max-prefix bound"
    );
    // A subsequent all-hot edit can finally deliver both.
    let outcome = harness.apply(&config(90, 2, 200)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(local_pref(&harness), Some(200));
    assert_eq!(
        harness.mgr.peers[&peer].transport_config.max_prefixes,
        Some(2)
    );
    harness.shutdown().await;
}
