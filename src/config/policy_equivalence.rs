//! Whether a reload keeps an installed policy although its `.rpol` file changed.

use std::sync::Arc;

use rustbgpd_policy::{
    PolicyChain,
    ir::{MatchExpr, SetId, TermAction},
};

/// Keep the installed evaluation handle and counters; the candidate config
/// still owns its complete source/catalog.
pub(crate) fn retain_installed_policy(
    installed: Option<&PolicyChain>,
    candidate: &mut Option<PolicyChain>,
) {
    if let (Some(installed), Some(next)) = (installed, candidate.as_ref())
        && installed != next
        && equivalent_rpol(installed, next)
    {
        *candidate = Some(installed.share());
    }
}

/// Ignore unused RPOL source tables consistently for generation resolution,
/// honor re-drive and retained suppliers. Compiling mixed/TOML chains can discard source
/// distinctions. Local/loop guards and collapsed set aliases also keep their
/// existing structural comparison.
#[expect(
    clippy::too_many_lines,
    reason = "one exhaustive comparison over every action and guard kind; splitting it would hide a missed variant"
)]
pub(crate) fn equivalent_rpol(installed: &PolicyChain, next: &PolicyChain) -> bool {
    let comparable = |chain: &PolicyChain| {
        let compiled = chain.compiled();
        chain.policies.iter().all(|named| {
            named.rpol.as_ref().is_some_and(|rpol| {
                let community_named = |id: SetId| {
                    let (names, sets) = (&rpol.community_set_names, &rpol.community_sets);
                    let compiled_names = &compiled.community_set_names;
                    retains_set_name(id, sets, names, &compiled.community_sets, compiled_names)
                };
                rpol.policies.iter().all(|policy| {
                    policy.terms.iter().all(|term| {
                        let action_comparable = match &term.action {
                            TermAction::ForEach(_) => false,
                            TermAction::Permit(_)
                            | TermAction::Done(_)
                            | TermAction::Deny
                            | TermAction::Continue(_)
                            | TermAction::Bind { .. }
                            | TermAction::Break
                            | TermAction::ContinueLoop
                            | TermAction::CommunityVar { .. }
                            | TermAction::RemoveLargeCommunityAdmin { .. }
                            | TermAction::RemoveAllCommunities { .. } => true,
                            TermAction::RemoveCommunitiesInSet { set, .. } => {
                                set.source_set().is_none_or(community_named)
                            }
                        };
                        action_comparable
                            && !term.guard.any_node(&|guard| match guard {
                                MatchExpr::LocalInAsnSet { .. }
                                | MatchExpr::LocalInCommunitySet { .. } => true,
                                MatchExpr::AddressInSet(_, id) | MatchExpr::PrefixInSet(id) => !retains_set_name(
                                    *id,
                                    &rpol.prefix_sets,
                                    &rpol.prefix_set_names,
                                    &compiled.prefix_sets,
                                    &compiled.prefix_set_names,
                                ),
                                MatchExpr::CommunityInSet(id)
                                | MatchExpr::CommunityKindInSet(id, _) => !community_named(*id),
                                MatchExpr::AsPathMatchesSet(id) => !retains_set_name(
                                    *id,
                                    &rpol.as_path_sets,
                                    &rpol.as_path_set_names,
                                    &compiled.as_path_sets,
                                    &compiled.as_path_set_names,
                                ),
                                MatchExpr::OriginAsInSet(id) | MatchExpr::PeerAsInSet(id)
                                | MatchExpr::AsPathInSet(_, id) => {
                                    !retains_set_name(
                                        *id,
                                        &rpol.asn_sets,
                                        &rpol.asn_set_names,
                                        &compiled.asn_sets,
                                        &compiled.asn_set_names,
                                    )
                                }
                                MatchExpr::True
                                | MatchExpr::PrefixEq { .. }
                                | MatchExpr::PrefixNe { .. }
                                | MatchExpr::CommunityContains(_)
                                | MatchExpr::AsPathMatches(_)
                                | MatchExpr::AsPathLen(_)
                                | MatchExpr::OriginAsEq(_)
                                | MatchExpr::OriginAsNe(_)
                                | MatchExpr::LocalPref(_)
                                | MatchExpr::Med(_)
                                | MatchExpr::NextHopEq(_)
                                | MatchExpr::NextHopEqPeer
                                | MatchExpr::NextHopNe(_)
                                | MatchExpr::NextHopNePeer
                                | MatchExpr::NeighborIn(_)
                                | MatchExpr::NeighborNe(_)
                                | MatchExpr::RouteTypeIs(_)
                                | MatchExpr::RouteTypeNe(_)
                                | MatchExpr::EvpnRouteTypeIs(_)
                                | MatchExpr::EvpnRouteTypeNe(_)
                                | MatchExpr::FamilyIs(_)
                                | MatchExpr::FamilyNe(_)
                                | MatchExpr::RpkiIs(_)
                                | MatchExpr::AspaIs(_)
                                | MatchExpr::Exists(_)
                                | MatchExpr::ValueCmp(_)
                                // Dataset splicing retains name/kind identity;
                                // contents are refreshed independently below.
                                | MatchExpr::InDataset { .. }
                                // any_node visits the boolean children.
                                | MatchExpr::And(_)
                                | MatchExpr::Or(_)
                                | MatchExpr::Not(_) => false,
                            })
                    })
                })
            })
        })
    };
    installed
        .policies
        .iter()
        .map(|policy| &policy.name)
        .eq(next.policies.iter().map(|policy| &policy.name))
        && comparable(installed)
        && comparable(next)
        && installed.compiled() == next.compiled()
}

/// Splicing deduplicates donor Arcs and keeps the first source name. Require
/// each referenced name to survive on that same Arc, including across files.
fn retains_set_name<T>(
    id: SetId,
    source: &[Arc<T>],
    source_names: &[Option<String>],
    compiled: &[Arc<T>],
    compiled_names: &[Option<String>],
) -> bool {
    let index = id.0 as usize;
    let (Some(source), Some(name)) = (source.get(index), source_names.get(index)) else {
        return false;
    };
    compiled
        .iter()
        .zip(compiled_names)
        .any(|(set, compiled_name)| Arc::ptr_eq(source, set) && name == compiled_name)
}

#[cfg(test)]
mod tests {
    use super::retains_set_name;
    use rustbgpd_policy::ir::SetId;
    use std::sync::Arc;

    #[test]
    fn missing_set_or_name_entries_do_not_prove_name_retention() {
        let sets = [Arc::new(())];
        let names = [Some("selected".to_string())];
        assert!(retains_set_name(SetId(0), &sets, &names, &sets, &names));
        assert!(!retains_set_name(SetId(1), &sets, &names, &sets, &names));
        assert!(!retains_set_name(SetId(0), &sets, &[], &sets, &names));
        assert!(!retains_set_name(SetId(0), &sets, &names, &sets, &[]));
        assert!(!retains_set_name(SetId(0), &sets, &[], &sets, &[]));
    }
}
