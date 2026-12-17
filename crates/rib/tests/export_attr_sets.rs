//! Isolate this process-wide lifetime gauge from concurrent RIB tests.

use std::sync::Arc;

use rustbgpd_policy::RouteModifications;
use rustbgpd_rib::{AttrInternTable, AttrSet};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::PathAttribute;

#[test]
fn count_allocations_not_references_or_distinct_values() {
    let metrics = BgpMetrics::new();
    let check = |expected: u32| {
        let families = metrics.registry().gather();
        let family = families
            .iter()
            .find(|f| f.name() == "bgp_rib_export_attr_sets")
            .unwrap();
        let live = family.get_metric()[0].get_gauge().get_value();
        assert!((live - f64::from(expected)).abs() < f64::EPSILON);
    };
    let source = AttrSet::new(vec![PathAttribute::LocalPref(100)]);
    let mut first = Arc::clone(&source);
    AttrSet::apply_export_modifications(&mut first, &RouteModifications::default());
    check(0);
    let mods = RouteModifications {
        set_local_pref: Some(200),
        ..Default::default()
    };
    AttrSet::apply_export_modifications(&mut first, &mods);
    AttrSet::apply_export_modifications(&mut first, &mods);
    let shared = Arc::clone(&first);
    check(1);
    let mut second = Arc::clone(&source);
    AttrSet::apply_export_modifications(&mut second, &mods);
    assert_eq!(first, second);
    check(2);
    // Copy-on-write for another export forks a third allocation.
    AttrSet::apply_export_modifications(&mut first, &mods);
    check(3);
    drop(first);
    let mut table = AttrInternTable::new();
    let mut canonical = AttrSet::new(vec![PathAttribute::LocalPref(200)]);
    table.intern(&mut canonical);
    table.intern(&mut second);
    assert!(Arc::ptr_eq(&second, &canonical));
    check(1);
    let weak = Arc::downgrade(&shared);
    drop(shared);
    check(0);
    assert!(weak.upgrade().is_none());

    // Reverse the interning order: a received route adopts the export
    // allocation. Its inbound LLGR fork is not an export-policy result.
    let mut exports = AttrInternTable::new();
    let mut outbound = Arc::clone(&source);
    AttrSet::apply_export_modifications(&mut outbound, &mods);
    exports.intern(&mut outbound);
    let mut received = AttrSet::new(vec![PathAttribute::LocalPref(200)]);
    exports.intern(&mut received);
    assert!(Arc::ptr_eq(&received, &outbound));
    AttrSet::edit(&mut received, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    exports.intern(&mut received);
    check(1);
    drop(outbound);
    exports.gc();
    check(0);
}
