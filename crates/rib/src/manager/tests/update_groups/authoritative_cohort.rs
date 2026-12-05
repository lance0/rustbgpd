//! `bgp_rib_paced_fallback_total{job="authoritative_cohort"}`: a refused
//! shared cohort is attributed once, to the guarded input that stopped it.

use super::*;

use crate::manager::initial_member_replay::PacedFallbackCause;

/// An RFC 7947 control administrator distinct from `community_chain`'s
/// 65000-administered tags, so only the injected row is control-tagged.
const CONTROL_ASN: u32 = 64_500;

pub(super) fn refusal_count(manager: &RibManager, cause: &str) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "authoritative_cohort"), ("cause", cause)],
    )
}

#[test]
fn a_tagged_changed_row_counts_inventory_rejected() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old_policy, 3, 4, None, Some(CONTROL_ASN));
    let movers = &peers[..2];
    // Move two members away, leaving the old group owned by the incumbent.
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &next_policy))
        .unwrap();
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    // A changed row carrying a control community cannot ride the shared
    // delta, so the return trip refuses its inventory.
    let mut route = make_route_with_lp(fixture_prefix(9), OVERLAP_SOURCE, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![(CONTROL_ASN << 16) | 1]));
    });
    churn_fixture_source(&mut manager, vec![route], vec![]);
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let before = refusal_count(&manager, "inventory_rejected");
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
        .unwrap();
    assert_eq!(refusal_count(&manager, "inventory_rejected") - before, 1.0);
}

#[test]
fn an_absent_source_group_is_unpublished_table_not_slot_busy() {
    let mut fleet = batched_pcb_fleet(Some(&community_chain(0xFDE8_0001)));
    let gid = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    // Present, but the locked shape is the refusal.
    assert_eq!(
        fleet.manager.uncertain_policy_destination_refusal(gid),
        Some(PacedFallbackCause::IneligibleShape)
    );
    // A held slot is contention.
    fleet.manager.paced_policy_destination = Some(usize::MAX);
    assert_eq!(
        fleet.manager.uncertain_policy_destination_refusal(gid),
        Some(PacedFallbackCause::SlotBusy)
    );
    fleet.manager.paced_policy_destination = None;
    // An absent source table is its own cause, never slot contention.
    assert!(fleet.manager.group_ribs.remove(&gid).is_some());
    assert_eq!(
        fleet.manager.uncertain_policy_destination_refusal(gid),
        Some(PacedFallbackCause::UnpublishedTable)
    );
}
