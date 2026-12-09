//! Live per-term hit counters (ADR-0096 Decision 3.3): counts
//! accumulate across evaluations on the standard
//! `evaluate_with_attribution` path, reset when a chain instance is
//! replaced (clone or reinstall), and are safe to read concurrently
//! with evaluation.

use std::sync::Arc;

use super::*;
use crate::rpol::RpolFile;
use crate::sets::SetStore;

const RPOL: &str = r"
policy tagger {
    term rpki-guard {
        if route.rpki == invalid { reject }
    }
    term tag {
        set med 5;
    }
    term wide-open {
        if route.local-pref >= 0 { accept }
    }
}
";

fn rpol_chain() -> PolicyChain {
    let file = RpolFile::parse(RPOL).expect("clean rpol");
    let mut store = SetStore::new();
    let compiled = file
        .compile_policy("tagger", &[], &mut store)
        .expect("policy exists");
    PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "tagger".to_string(),
        Arc::new(compiled),
    )])
}

fn route(prefix: Prefix, rpki: RpkiValidation) -> RouteContext<'static> {
    RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rpki,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    }
}

#[test]
fn counts_accumulate_across_evaluations() {
    let chain = rpol_chain();
    let clean = route(v4_prefix([10, 0, 0, 0], 24), RpkiValidation::NotFound);
    let invalid = route(v4_prefix([10, 0, 1, 0], 24), RpkiValidation::Invalid);

    // Two clean routes walk tag + wide-open; one invalid route stops
    // at rpki-guard.
    for _ in 0..2 {
        let _ = chain.evaluate_with_attribution(&clean);
    }
    let _ = chain.evaluate_with_attribution(&invalid);

    assert_eq!(chain.hit_counters().evals(), 3);
    let rows = chain.term_hit_rows();
    assert_eq!(rows.len(), 3);
    for row in &rows {
        assert_eq!(row.policy.as_deref(), Some("tagger"));
        assert_eq!(row.policy_index, 0);
    }
    assert_eq!(rows[0].term.as_deref(), Some("rpki-guard"));
    assert_eq!(rows[0].hits, 1);
    assert_eq!(rows[1].term.as_deref(), Some("tag"));
    assert_eq!(rows[1].hits, 2);
    assert_eq!(rows[2].term.as_deref(), Some("wide-open"));
    assert_eq!(rows[2].hits, 2);
}

#[test]
fn toml_terms_have_no_name_and_still_count() {
    let chain = PolicyChain::from_named(vec![NamedPolicy {
        name: Some("toml".to_string()),
        policy: Policy {
            entries: vec![stmt(
                Some(v4_prefix([10, 0, 0, 0], 8)),
                PolicyAction::Permit,
                vec![],
            )],
            default_action: PolicyAction::Deny,
        },
        rpol: None,
        honor_tail: false,
    }]);
    // No ge/le on the statement = exact-length prefix match.
    let _ = chain.evaluate_with_attribution(&route(
        v4_prefix([10, 0, 0, 0], 8),
        RpkiValidation::NotFound,
    ));
    let rows = chain.term_hit_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].term, None, "TOML statements are unnamed");
    assert_eq!(rows[0].term_index, 0);
    assert_eq!(rows[0].hits, 1);
}

/// Replacing a chain means installing a new instance (config apply
/// clones / rebuilds); the counters live on the instance, so the new
/// chain starts from zero — the "since chain install" contract.
#[test]
fn replaced_chain_instance_starts_from_zero() {
    let chain = rpol_chain();
    let clean = route(v4_prefix([10, 0, 0, 0], 24), RpkiValidation::NotFound);
    let _ = chain.evaluate_with_attribution(&clean);
    assert_eq!(chain.hit_counters().evals(), 1);

    let replacement = chain.clone();
    assert_eq!(replacement.hit_counters().evals(), 0);
    assert!(replacement.term_hit_rows().iter().all(|row| row.hits == 0));
    // The original keeps counting independently.
    let _ = chain.evaluate_with_attribution(&clean);
    assert_eq!(chain.hit_counters().evals(), 2);
    assert_eq!(replacement.hit_counters().evals(), 0);
}

#[test]
fn staged_hits_reuse_ir_and_preserve_existing_counter_instances() {
    let source = rpol_chain();
    let mut staged = source.fork_for_install();
    assert!(Arc::ptr_eq(
        &source.compiled_shared(),
        &staged.compiled_shared()
    ));
    let clean = route(v4_prefix([10, 0, 0, 0], 24), RpkiValidation::NotFound);
    let invalid = route(v4_prefix([10, 0, 1, 0], 24), RpkiValidation::Invalid);
    let _ = staged.evaluate(&clean);
    let _ = staged.evaluate(&invalid);
    let original = staged.share();
    let discarded = PolicyHitCounters::for_chain(staged.compiled());
    let _ = staged.compiled().evaluate_counting(&invalid, &discarded);
    assert!(staged.exclude_staged_evaluations(&discarded));
    assert_ne!(original.hit_counters().id(), staged.hit_counters().id());
    assert_eq!(source.hit_counters().evals(), 0);
    assert_eq!(original.hit_counters().evals(), 2);
    assert_eq!(original.hit_counters().snapshot(), [vec![1, 1, 1]]);
    assert_eq!(staged.hit_counters().evals(), 1);
    assert_eq!(staged.hit_counters().snapshot(), [vec![0, 1, 1]]);
}

#[test]
fn same_policies_uses_shared_ir_then_content() {
    let source = rpol_chain();
    let fork = source.fork_for_install();
    assert!(source.same_policies(&fork) && fork.same_policies(&source));
    // A clone has no compiled IR yet, so only the content comparison can match.
    let clone = source.clone();
    assert!(source.same_policies(&clone));
    assert!(!source.same_policies(&PolicyChain::new(Vec::new())));
}

#[test]
fn concurrent_evaluation_and_reads_agree_on_totals() {
    let chain = Arc::new(rpol_chain());
    let threads = 4;
    let per_thread = 1000;
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let chain = Arc::clone(&chain);
            scope.spawn(move || {
                let clean = route(v4_prefix([10, 0, 0, 0], 24), RpkiValidation::NotFound);
                for _ in 0..per_thread {
                    let _ = chain.evaluate_with_attribution(&clean);
                    // Concurrent snapshot reads must never tear or panic.
                    let _ = chain.hit_counters().snapshot();
                }
            });
        }
    });
    let total = u64::try_from(threads * per_thread).unwrap();
    assert_eq!(chain.hit_counters().evals(), total);
    let rows = chain.term_hit_rows();
    assert_eq!(rows[1].hits, total, "tag matched every route");
    assert_eq!(rows[2].hits, total, "wide-open matched every route");
    assert_eq!(rows[0].hits, 0, "rpki-guard never matched");
}

/// ADR-0136: every counter instance draws a process-wide id from one
/// monotonic sequence starting at 1. Ids are unique across concurrent
/// creators and increase in each creator's creation order.
/// Break-to-red: drawing the id with a plain `load` instead of `fetch_add`
/// makes every instance share an id.
#[test]
fn counter_instance_ids_are_unique_and_monotonic_across_threads() {
    let compiled = rpol_chain().compiled().clone();
    let per_thread: Vec<Vec<u64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let compiled = &compiled;
                scope.spawn(move || {
                    (0..500)
                        .map(|_| PolicyHitCounters::for_chain(compiled).id())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    for ids in &per_thread {
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(ids.iter().all(|&id| id >= 1), "0 never names an instance");
    }
    let mut all: Vec<u64> = per_thread.into_iter().flatten().collect();
    let created = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), created, "no two instances share an id");
}

/// The instance carries its labels and id: `share()` hands out the same
/// instance, a clone (a reinstall) gets a new one with equal labels, and
/// rows come from the instance alone.
/// Break-to-red: building the instance with no labels empties the rows.
#[test]
fn labels_and_id_travel_with_the_counter_instance() {
    let chain = rpol_chain();
    let instance = Arc::clone(chain.hit_counters());
    let expected = [(
        Some(Arc::<str>::from("tagger")),
        vec![
            Some("rpki-guard".to_string()),
            Some("tag".to_string()),
            Some("wide-open".to_string()),
        ],
    )];
    assert_eq!(instance.labels(), expected);
    assert_eq!(chain.share().hit_counters().id(), instance.id());

    let reinstalled = chain.clone();
    assert!(reinstalled.installed_hit_counters().is_none());
    assert!(reinstalled.hit_counters().id() > instance.id());
    assert_eq!(reinstalled.hit_counters().labels(), expected);

    let _ = chain.evaluate_with_attribution(&route(
        v4_prefix([10, 0, 0, 0], 24),
        RpkiValidation::NotFound,
    ));
    let rows = instance.term_hit_rows();
    assert_eq!(rows, chain.term_hit_rows());
    let labels: Vec<_> = rows
        .iter()
        .map(|row| (row.policy.as_deref(), row.term.as_deref(), row.hits))
        .collect();
    assert_eq!(
        labels,
        [
            (Some("tagger"), Some("rpki-guard"), 0),
            (Some("tagger"), Some("tag"), 1),
            (Some("tagger"), Some("wide-open"), 1),
        ]
    );
}
