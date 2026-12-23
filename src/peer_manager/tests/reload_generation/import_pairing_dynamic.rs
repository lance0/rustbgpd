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

fn member_config(fixture: &RsFixture, toml: &str, policies: &str) -> Config {
    std::fs::write(fixture.dir.path().join("members.rpol"), policies).unwrap();
    fixture.write_toml(&toml.replacen(
        "export_policy_chain = [\"members-out\"]",
        "export_policy_chain = [\"members-out\"]\nimport_policy_chain = [\"members-in\"]",
        1,
    ));
    fixture.load()
}

#[tokio::test]
async fn deferred_member_takes_an_independent_limit_despite_an_unused_set() {
    // Live local-pref stays at 100. Compare the second edit both to that
    // session and to the first edit, which may itself have deferred a chain.
    for (first, second, expected) in [
        (100, 100, 1),
        (200, 100, 1),
        (200, 200, 1),
        (100, 200, 1000),
    ] {
        let fixture = RsFixture::new();
        let base = fixture.base_toml();
        let (groups, _) = base.split_once("[[neighbors]]").unwrap();
        let toml = format!(
            "{groups}\n[[dynamic_neighbors]]\nprefix = \"10.9.0.0/24\"\npeer_group = \"members\"\nremote_asn = 65030"
        );
        let policies = |pref: u32| {
            format!(
                "{RS_RPOL_MED_10}\npolicy members-in {{ term all {{ set local-pref {pref}; accept }} }}"
            )
        };
        let initial = member_config(&fixture, &toml, &policies(100));
        let mut harness = GenerationHarness::new(&initial);
        let peer = harness.add_dynamic("10.9.0.2", "members", true);
        let deferred = toml.replace("hold_time = 90", "hold_time = 60");
        let outcome = harness
            .apply(&member_config(&fixture, &deferred, &policies(first)))
            .await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        let candidate = member_config(
            &fixture,
            &deferred.replace("max_prefixes = 1000", "max_prefixes = 1"),
            &format!("prefix-set unused {{ 20.0.0.0/24 }}\n{}", policies(second)),
        );
        let outcome = harness.apply(&candidate).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        let session = &harness.counters[&peer.address];
        assert_eq!(session.import_installs.load(Ordering::SeqCst), 0);
        let bound = session
            .runtime_knobs
            .lock()
            .unwrap()
            .last()
            .map(|k| k.max_prefixes);
        assert_eq!(
            bound,
            (expected == 1).then_some(Some(1)),
            "{first} -> {second}"
        );
        assert_eq!(
            harness.mgr.peers[&peer].max_prefixes,
            Some(expected),
            "{first} -> {second}"
        );
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn unused_set_change_keeps_dynamic_limit_rollback_with_the_knob_step() {
    let fixture = RsFixture::new();
    let base = fixture.base_toml();
    let (groups, _) = base.split_once("[[neighbors]]").unwrap();
    let toml = format!(
        "{groups}\n[[dynamic_neighbors]]\nprefix = \"10.9.0.0/24\"\npeer_group = \"members\"\nremote_asn = 65030"
    );
    let policies = format!(
        "{RS_RPOL_MED_10}\npolicy members-in {{ term all {{ set local-pref 100; accept }} }}"
    );
    let prior = member_config(&fixture, &toml, &policies);
    let mut harness = GenerationHarness::new(&prior);
    let peer = harness.add_dynamic("10.9.0.2", "members", true);
    let refusing = harness.add_dynamic("10.9.0.3", "members", true);
    harness.mgr.inject_hot_update_refusals.insert(refusing);
    let candidate = member_config(
        &fixture,
        &toml.replace("max_prefixes = 1000", "max_prefixes = 1"),
        &format!("prefix-set unused {{ 20.0.0.0/24 }}\n{policies}"),
    );
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.mgr.current_config, prior);
    let session = &harness.counters[&peer.address];
    assert_eq!(session.import_installs.load(Ordering::SeqCst), 0);
    let bounds: Vec<_> = session
        .runtime_knobs
        .lock()
        .unwrap()
        .iter()
        .map(|k| k.max_prefixes)
        .collect();
    assert_eq!(bounds, [Some(1), Some(1000)]);
    assert_eq!(
        harness.mgr.peers[&peer].transport_config.max_prefixes,
        Some(1000)
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn cohort_export_refusal_restores_the_failing_members_import_limit() {
    let fixture = RsFixture::new();
    let base = fixture.base_toml();
    let prior = member_config(
        &fixture,
        &base,
        &format!(
            "{RS_RPOL_MED_10}\npolicy members-in {{ term all {{ set local-pref 100; accept }} }}"
        ),
    );
    let mut harness = GenerationHarness::new(&prior);
    let failing: IpAddr = "2001:db8::3".parse().unwrap();
    harness.counters[&failing]
        .reject_export_updates
        .store(1, Ordering::SeqCst);
    let candidate = member_config(
        &fixture,
        &base.replace("max_prefixes = 1000", "max_prefixes = 1"),
        &format!(
            "{RS_RPOL_MED_20}\npolicy members-in {{ term all {{ set local-pref 200; accept }} }}"
        ),
    );
    let outcome = harness.apply(&candidate).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
        if error.contains("injected export-policy apply failure")),
        "{outcome:?}"
    );
    for addr in ["10.0.0.2".parse().unwrap(), failing] {
        let session = &harness.counters[&addr];
        assert_eq!(session.import_installs.load(Ordering::SeqCst), 2, "{addr}");
        assert_eq!(
            *session.import_install_bound.lock().unwrap(),
            Some(1000),
            "{addr}"
        );
        assert_eq!(
            harness.mgr.peers[&key(addr)].transport_config.max_prefixes,
            Some(1000)
        );
    }
    harness.shutdown().await;
}
