//! `bgp_rib_paced_fallback_total{job="authoritative_cohort"}` caller-level
//! refusals: a source group whose movers split across destinations, and a
//! cohort with no member ready for the shared delta. Each counts once for
//! the cohort, never once per mover, and a deliberate paced hand-back or a
//! partially ready cohort counts zero here.

use super::authoritative_cohort::refusal_count;
use super::*;

/// One replacement per mover, each with a distinct export chain, so the
/// movers of one source group land in different destination groups.
fn split_replacements(members: &[PeerId]) -> Vec<crate::update::PeerExportPolicyReplacement> {
    members
        .iter()
        .enumerate()
        .map(
            |(index, &peer)| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(community_chain(0xFDE8_0010 + u32::try_from(index).unwrap())),
            },
        )
        .collect()
}

type Replacements = Vec<crate::update::PeerExportPolicyReplacement>;

fn apply_authoritative(manager: &mut RibManager, replacements: Replacements) -> Vec<PeerId> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements,
        reply,
    });
    response.try_recv().unwrap().unwrap()
}

fn apply_paced(
    manager: &mut RibManager,
    replacements: Replacements,
) -> crate::update::PacedApplyOutcome {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
        replacements,
        cost: None,
        reply,
    });
    response.try_recv().unwrap().unwrap()
}

#[test]
fn a_source_group_split_across_destinations_counts_one_caller_refusal() {
    let initial = community_chain(0xFDE8_0001);
    let mut fleet = mixed_family_fleet(&initial, (Afi::L2Vpn, Safi::Evpn), 2);
    let before = refusal_count(&fleet.manager, "ineligible_shape");
    let deferred = apply_authoritative(&mut fleet.manager, split_replacements(&fleet.members));
    assert_eq!(deferred, fleet.members);
    assert_eq!(
        refusal_count(&fleet.manager, "ineligible_shape") - before,
        1.0,
        "one mixed-destination source group counts once, not once per mover"
    );
}

#[test]
fn the_paced_walk_does_not_count_its_deliberate_hand_back() {
    let initial = community_chain(0xFDE8_0001);
    let mut fleet = mixed_family_fleet(&initial, (Afi::L2Vpn, Safi::Evpn), 0);
    let before = refusal_count(&fleet.manager, "ineligible_shape");
    let outcome = apply_paced(&mut fleet.manager, split_replacements(&fleet.members));
    assert_eq!(outcome.applied + outcome.pending.len(), fleet.members.len());
    assert_eq!(
        refusal_count(&fleet.manager, "ineligible_shape") - before,
        0.0,
        "the paced path folds its whole candidate set back deliberately"
    );
}

#[test]
fn an_entirely_unready_cohort_counts_one_caller_refusal() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut fleet = mixed_family_fleet(&old_policy, (Afi::L2Vpn, Safi::Evpn), 0);
    let before = refusal_count(&fleet.manager, "ineligible_shape");
    let deferred = apply_paced_batch(&mut fleet.manager, &fleet.members, &next_policy);
    assert_eq!(
        refusal_count(&fleet.manager, "ineligible_shape") - before,
        1.0,
        "one entirely unready cohort counts once, not once per member"
    );
    assert_eq!(deferred, fleet.members);
}

#[test]
fn a_partially_ready_cohort_does_not_count_a_caller_refusal() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut fleet = mixed_family_fleet(&old_policy, (Afi::L2Vpn, Safi::Evpn), 1);
    let before = refusal_count(&fleet.manager, "ineligible_shape");
    let deferred = apply_paced_batch(&mut fleet.manager, &fleet.members, &next_policy);
    assert_eq!(
        refusal_count(&fleet.manager, "ineligible_shape") - before,
        0.0,
        "only a wholly unready cohort is a caller-level refusal"
    );
    assert_eq!(deferred, fleet.members[..MIXED_MEMBERS]);
}
