#![no_main]
//! Fuzz accepted-config reload diff and classification.
//!
//! Raw inputs are two accepted documents separated by a line containing
//! `---`, or one document for self-diff. Inputs starting with `RSFG1` are
//! structured recipes over checked-in example configurations. A single
//! document exercises `diff(a, a)` and order-independent edits; paired
//! documents check that reordering documented order-independent collections
//! changes nothing, classification is independent of those list orders, and
//! comparing A with B names the same settings as comparing B with A.

use std::borrow::Cow;
use std::collections::BTreeSet;

#[path = "../structured.rs"]
mod structured;

#[allow(dead_code)]
#[path = "../config_support.rs"]
mod support;

use libfuzzer_sys::fuzz_target;
use rustbgpd::config::{
    Config, ConfigDiff, FieldChange, SighupReloadFamilies, classify_config_transaction_v1,
    classify_sighup_reload, config_diff_json_value, diff_config, format_config_diff,
};

fn accepted(source: &str) -> Option<Config> {
    if support::uses_external_files(source) {
        return None;
    }
    Config::load_toml_with_diagnostics(source, "fuzz-config.toml").ok()
}

fn field_names(changes: &[FieldChange]) -> BTreeSet<String> {
    changes
        .iter()
        .map(|change| change.field.to_string())
        .collect()
}

fn added_labels(diff: &ConfigDiff) -> BTreeSet<String> {
    diff.neighbors
        .added
        .iter()
        .map(|neighbor| match &neighbor.interface {
            Some(interface) => format!("{}%{interface}", neighbor.address),
            None => neighbor.address.clone(),
        })
        .collect()
}

fn neighbor_change_keys(diff: &ConfigDiff) -> BTreeSet<(String, Option<String>, BTreeSet<String>)> {
    diff.neighbors
        .changed
        .iter()
        .map(|neighbor| {
            (
                neighbor.address.clone(),
                neighbor.interface.clone(),
                field_names(&neighbor.changes),
            )
        })
        .collect()
}

fn string_set<'a>(values: impl Iterator<Item = &'a String>) -> BTreeSet<&'a str> {
    values.map(String::as_str).collect()
}

fn assert_same_settings(a: &Config, b: &Config) {
    let ab = diff_config(a, b);
    let ba = diff_config(b, a);
    assert_eq!(
        ab.has_any_changes(),
        ba.has_any_changes(),
        "A->B and B->A disagree on whether anything changed"
    );
    assert_eq!(
        added_labels(&ab),
        ba.neighbors
            .removed
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>(),
        "neighbors added by A->B are not the neighbors removed by B->A"
    );
    assert_eq!(
        added_labels(&ba),
        ab.neighbors
            .removed
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>(),
        "neighbors added by B->A are not the neighbors removed by A->B"
    );
    assert_eq!(
        neighbor_change_keys(&ab),
        neighbor_change_keys(&ba),
        "changed neighbor settings differ by direction"
    );
    assert_eq!(
        string_set(ab.peer_groups.added.iter()),
        string_set(ba.peer_groups.removed.iter())
    );
    assert_eq!(
        string_set(ba.peer_groups.added.iter()),
        string_set(ab.peer_groups.removed.iter())
    );
    assert_eq!(
        string_set(ab.peer_groups.changed.iter()),
        string_set(ba.peer_groups.changed.iter())
    );
    let group_details = |diff: &ConfigDiff| {
        diff.peer_group_details
            .iter()
            .map(|(name, changes)| (name.clone(), field_names(changes)))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        group_details(&ab),
        group_details(&ba),
        "changed peer-group settings differ by direction"
    );
    assert_eq!(
        string_set(ab.policy.definitions_added.iter()),
        string_set(ba.policy.definitions_removed.iter())
    );
    assert_eq!(
        string_set(ba.policy.definitions_added.iter()),
        string_set(ab.policy.definitions_removed.iter())
    );
    assert_eq!(
        string_set(ab.policy.definitions_changed.iter()),
        string_set(ba.policy.definitions_changed.iter())
    );
    assert_eq!(
        string_set(ab.policy.neighbor_sets_added.iter()),
        string_set(ba.policy.neighbor_sets_removed.iter())
    );
    assert_eq!(
        string_set(ba.policy.neighbor_sets_added.iter()),
        string_set(ab.policy.neighbor_sets_removed.iter())
    );
    assert_eq!(
        string_set(ab.policy.neighbor_sets_changed.iter()),
        string_set(ba.policy.neighbor_sets_changed.iter())
    );
    assert_eq!(
        string_set(ab.policy.conditional_advertisements_changed.iter()),
        string_set(ba.policy.conditional_advertisements_changed.iter())
    );
    assert_eq!(
        ab.policy.declared_datasets_count,
        ba.policy.declared_datasets_count
    );
    assert_eq!(
        field_names(&ab.global_changes)
            .into_iter()
            .filter(|field| field != "cluster_id (derived)")
            .collect::<BTreeSet<_>>(),
        field_names(&ba.global_changes)
            .into_iter()
            .filter(|field| field != "cluster_id (derived)")
            .collect::<BTreeSet<_>>(),
        "global restart-required setting names differ by direction"
    );
    assert_eq!(field_names(&ab.rpki_changes), field_names(&ba.rpki_changes));
    assert_eq!(field_names(&ab.bmp_changes), field_names(&ba.bmp_changes));
    assert_eq!(field_names(&ab.mrt_changes), field_names(&ba.mrt_changes));
    macro_rules! same {
        ($($field:ident $(. $sub:ident)*),* $(,)?) => {
            $(assert_eq!(
                ab.$field $(.$sub)*, ba.$field $(.$sub)*,
                concat!("A->B and B->A disagree on ", stringify!($field))
            );)*
        };
    }
    same!(
        policy.import_chain_changed,
        policy.export_chain_changed,
        policy.route_flap_dampening_changed,
        policy.rpol_changed,
        policy.datasets_changed,
        honor_graceful_shutdown_changed,
        honor_blackhole_changed,
        config_epoch_changed,
        ebgp_requires_policy_changed,
        rpki_changed,
        bmp_changed,
        gnmi_dialout_changed,
        mrt_changed,
        evpn_instances_changed,
        evpn_ip_vrfs_changed,
        ethernet_segments_changed,
        evpn_core_isolation_changed,
        managed_netdevs_changed,
        security_grpc_changed,
        inbound_admission_changed,
        flowspec_changed,
        fib_tables_changed,
        dynamic_neighbors_changed,
        dynamic_neighbor_limit_changed,
        dynamic_neighbor_tcp_ao_changed,
        apply_bum_enforcement_changed,
        blackhole_fib_discard_changed,
        neighbor_tcp_ao_changed,
        tcp_mss_changed,
        interface_only_neighbors_changed,
        unnumbered_changed,
        bfd_changed,
        policy_explain_changed,
        policy_reject_retention_changed,
    );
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
    assert_same_settings(a, b);
    for neighbor in &diff.neighbors.changed {
        let address = &neighbor.address;
        assert!(
            !neighbor.changes.is_empty(),
            "no setting named for {address}"
        );
    }
    // A refused candidate is reported as refused, not as changes to apply.
    if !diff.has_any_changes() && diff.reload_validation_error.is_none() {
        let [mut a, mut b] = [a.clone(), b.clone()];
        support::normalize(&mut a);
        support::normalize(&mut b);
        assert_eq!(a, b, "a change was not reported");
    }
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

fn split_input(data: &[u8]) -> Option<(Cow<'_, str>, Cow<'_, str>)> {
    if let Some(payload) = structured::payload(data) {
        let (left, right) = support::structured_pair(payload);
        return Some((Cow::Owned(left), Cow::Owned(right)));
    }
    let source = std::str::from_utf8(data).ok()?;
    Some(source.split_once("\n---\n").map_or(
        (Cow::Borrowed(source), Cow::Borrowed(source)),
        |(left, right)| (Cow::Borrowed(left), Cow::Borrowed(right)),
    ))
}

fuzz_target!(|data: &[u8]| {
    if data.len() > support::MAX_INPUT {
        return;
    }
    let Some((left, right)) = split_input(data) else {
        return;
    };
    let Some(a) = accepted(&left) else {
        return;
    };
    let Some(b) = accepted(&right) else {
        return;
    };
    assert_empty_self_diff(&a);
    assert_empty_self_diff(&b);
    check_diff(&a, &b);
});
