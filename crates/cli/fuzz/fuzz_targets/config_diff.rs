#![no_main]
//! Fuzz accepted-config reload diff and classification.
//!
//! Two accepted documents are separated by a line containing `---`. A
//! single document exercises `diff(a, a)` and order-independent edits. The
//! target checks that self-diffs are empty, reordering documented
//! order-independent collections changes nothing, and classification is
//! independent of those list orders.

#[allow(dead_code)]
#[path = "../config_support.rs"]
mod support;

use libfuzzer_sys::fuzz_target;
use rustbgpd::config::{
    Config, SighupReloadFamilies, classify_config_transaction_v1, classify_sighup_reload,
    config_diff_json_value, diff_config, format_config_diff,
};

fn accepted(source: &str) -> Option<Config> {
    if support::uses_external_files(source) {
        return None;
    }
    Config::load_toml_with_diagnostics(source, "fuzz-config.toml").ok()
}

fn check_diff(a: &Config, b: &Config) {
    let diff = diff_config(a, b);
    let classification = classify_config_transaction_v1(&diff);
    let class_key = support::classification_key(&classification);
    let sighup_key = diff.sighup_route.describe();
    let _ = classify_sighup_reload(SighupReloadFamilies::from_diff(&diff));
    let _ = format_config_diff(&diff);
    let _ = config_diff_json_value(&diff);

    let mut a_reordered = a.clone();
    let mut b_reordered = b.clone();
    support::reorder_order_independent(&mut a_reordered);
    support::reorder_order_independent(&mut b_reordered);

    let reorder_a = diff_config(a, &a_reordered);
    assert!(
        !reorder_a.has_any_changes(),
        "reordering documented order-independent fields changed the diff:\n{}",
        format_config_diff(&reorder_a)
    );
    let reorder_b = diff_config(b, &b_reordered);
    assert!(
        !reorder_b.has_any_changes(),
        "reordering documented order-independent fields changed the diff:\n{}",
        format_config_diff(&reorder_b)
    );

    let reordered_diff = diff_config(&a_reordered, &b_reordered);
    let reordered_class =
        support::classification_key(&classify_config_transaction_v1(&reordered_diff));
    assert_eq!(
        class_key, reordered_class,
        "transaction classification depends on order-independent list order"
    );
    let reordered_sighup = reordered_diff.sighup_route.describe();
    let _ = classify_sighup_reload(SighupReloadFamilies::from_diff(&reordered_diff));
    assert_eq!(
        sighup_key, reordered_sighup,
        "SIGHUP classification depends on order-independent list order"
    );
}

fn assert_empty_self_diff(config: &Config) {
    let diff = diff_config(config, config);
    assert!(
        !diff.has_any_changes(),
        "diff(a, a) is not empty:\n{}",
        format_config_diff(&diff)
    );
    let classification = classify_config_transaction_v1(&diff);
    assert!(
        classification.is_noop(),
        "diff(a, a) classification is not a no-op: {classification:?}"
    );
    let _ = format_config_diff(&diff);
    let _ = config_diff_json_value(&diff);
}

fuzz_target!(|data: &[u8]| {
    if data.len() > support::MAX_INPUT {
        return;
    }
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let (left, right) = source
        .split_once("\n---\n")
        .map_or((source, source), |(left, right)| (left, right));
    let Some(a) = accepted(left) else {
        return;
    };
    let Some(b) = accepted(right) else {
        return;
    };
    assert_empty_self_diff(&a);
    assert_empty_self_diff(&b);
    check_diff(&a, &b);
});
