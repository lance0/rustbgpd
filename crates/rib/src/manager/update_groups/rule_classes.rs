//! RFC 7947 rule classes for the shared clean export-policy transition
//! (ADR-0105).
//!
//! A changed key whose route or SOURCE route carries a route-server control
//! community for one of the cohort's RS ASNs used to send the whole cohort to
//! the per-member walk. A control set's suppress and prepend verdicts depend
//! only on its own communities, the RS ASN and the target's ASN, and an
//! export-policy reload leaves the source control unchanged. So each
//! distinct source control set is interned once as a rule id, its verdict is
//! taken once per RS ASN, and only the target ASNs the set names can differ
//! from that generic verdict. Each RS ASN gets one rewritten copy of the
//! tagged rows (control communities scrubbed, the generic prepend applied);
//! members of that ASN skip the rules suppressed toward them, and a target
//! with its own prepend count takes that rule's rows in a private supplement.
//! The RIB decides everything; transport only reads rule ids.
//!
//! Work is O(table + rules × RS ASNs + named pairs), independent of the
//! number of members that no rule names.

use super::{LargeCommunity, NextHopAction, Route};
use crate::fast_hash::{FastMap, FastSet, FastState};
use crate::manager::distribution::rs_control::{
    RsControlVerdicts, apply_rs_control_egress, rs_control_projection,
};
use crate::update::{RuleExclusion, SharedGroupEncode};
use std::hash::BuildHasher;
use std::sync::Arc;

/// One interned source control set: the projection
/// [`rs_control_projection`] keeps, sorted.
pub(in crate::manager) struct RuleControl {
    communities: Box<[u32]>,
    large: Box<[LargeCommunity]>,
}

/// The distinct source control sets of one transition's changed rows. Rule
/// `0` means no control community; rule `n` is `controls[n - 1]`.
#[derive(Default)]
pub(in crate::manager) struct RuleClasses {
    controls: Vec<RuleControl>,
    index: hashbrown::HashTable<u32>,
    /// Control communities across every rule: each named target is one of
    /// them, so this bounds the targets one RS ASN's rules can name.
    communities: usize,
}

fn control_hash(communities: &[u32], large: &[LargeCommunity]) -> u64 {
    FastState::default().hash_one((communities, large))
}

impl RuleClasses {
    /// The rule of a changed row: `0` unless `tagged`, else the interned
    /// projection of its source control over `rs_asns`. `rows` bounds the
    /// rows the walk can intern; the first tagged row reserves it, so the
    /// index never rehashes its rules inside a walk stride.
    pub(in crate::manager) fn rule_for(
        &mut self,
        tagged: bool,
        source: (&[u32], &[LargeCommunity]),
        rs_asns: &[u32],
        rows: usize,
    ) -> u32 {
        if !tagged {
            return 0;
        }
        if self.index.capacity() == 0 {
            let controls = &self.controls;
            self.index.reserve(rows, |&rule| {
                let control = &controls[rule as usize - 1];
                control_hash(&control.communities, &control.large)
            });
        }
        let (communities, large) = rs_control_projection(source.0, source.1, rs_asns);
        self.intern(&communities, &large)
    }

    fn intern(&mut self, communities: &[u32], large: &[LargeCommunity]) -> u32 {
        let hash = control_hash(communities, large);
        let controls = &self.controls;
        if let Some(&rule) = self.index.find(hash, |&rule| {
            let control = &controls[rule as usize - 1];
            *control.communities == *communities && *control.large == *large
        }) {
            return rule;
        }
        self.communities += communities.len() + large.len();
        self.controls.push(RuleControl {
            communities: communities.into(),
            large: large.into(),
        });
        let rule = u32::try_from(self.controls.len()).expect("one rule per table row at most");
        let controls = &self.controls;
        self.index.insert_unique(hash, rule, |&rule| {
            // Called only when the index grows and rehashes its rules.
            #[cfg(test)]
            crate::manager::slice_timing::record_work("rule_index_rehash", 1);
            let control = &controls[rule as usize - 1];
            control_hash(&control.communities, &control.large)
        });
        rule
    }

    pub(in crate::manager) fn len(&self) -> usize {
        self.controls.len()
    }

    /// Free the index once the walk has interned its last rule.
    pub(in crate::manager) fn finish(&mut self) {
        self.index = hashbrown::HashTable::new();
    }

    pub(in crate::manager) fn is_empty(&self) -> bool {
        self.controls.is_empty()
    }

    pub(in crate::manager) fn control(&self, rule: u32) -> (&[u32], &[LargeCommunity]) {
        let control = &self.controls[rule as usize - 1];
        (&control.communities, &control.large)
    }

    /// Release under a shared retirement budget: one unit per owned rule
    /// and one for each allocation. `false` leaves the rest for later.
    pub(in crate::manager) fn retire_page(&mut self, budget: &mut usize) -> bool {
        if !super::policy_transition::retire_inventory_vec(&mut self.controls, budget) {
            return false;
        }
        if self.index.capacity() > 0 {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            self.index = hashbrown::HashTable::new();
        }
        true
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        crate::manager::retire_vec(&mut self.controls, checkpoint);
        checkpoint();
        self.index = hashbrown::HashTable::new();
    }
}

/// A rule naming a target, with its exact `(suppressed, prepend)` verdict
/// toward that target.
type NamedRule = (u32, (bool, u8));

/// One RS ASN's verdicts and rewritten rows, sealed for emission.
pub(in crate::manager) struct RuleVariant {
    pub(in crate::manager) rs_asn: u32,
    /// `(suppressed, prepend)` toward every unnamed target, by rule.
    generic: Vec<(bool, u8)>,
    /// The rules naming each target ASN, each with its exact verdict
    /// toward that target, in rule order.
    named: FastMap<u32, Vec<NamedRule>>,
    /// Rules every unnamed member of this ASN skips.
    pub(in crate::manager) generic_exclusion: Arc<RuleExclusion>,
    pub(in crate::manager) announce: Arc<Vec<Route>>,
    pub(in crate::manager) next_hop_override: Arc<Vec<Option<NextHopAction>>>,
    pub(in crate::manager) rules: Arc<Vec<u32>>,
    pub(in crate::manager) shared_encode: Arc<SharedGroupEncode>,
}

/// What one rs-control member takes on the clean transition.
pub(in crate::manager) struct MemberRules {
    pub(in crate::manager) variant: usize,
    pub(in crate::manager) exclusion: Arc<RuleExclusion>,
    /// Rows of these rules, rewritten with this prepend count for the member.
    pub(in crate::manager) private: Vec<(u32, u8)>,
}

/// One rs-control member's rules, planned a route slice per stride.
pub(in crate::manager) struct MemberPlan {
    variant: usize,
    /// Rules naming the member planned so far.
    cursor: usize,
    exclusion: Option<RuleExclusion>,
    private: Vec<(u32, u8)>,
    private_len: usize,
}

/// Every cohort RS ASN's variant, plus the raw rows each private rule owns.
#[derive(Default)]
pub(in crate::manager) struct RuleVariants {
    pub(in crate::manager) variants: Vec<RuleVariant>,
    /// Raw inventory positions of each rule some member takes privately.
    rule_rows: FastMap<u32, Vec<u32>>,
    /// The raw rows' exclusion for rs-control members: every nonzero rule.
    pub(in crate::manager) every_rule: Arc<RuleExclusion>,
}

/// Rewritten attribute sets by (source set pointer, prepend count), each the
/// row it was first written to. Content-equal sources are one interned
/// `Arc`, so their rewrites stay one `Arc` too, and the shared encoder,
/// which groups by attribute pointer, packs them into one UPDATE. Plain
/// integers, so dropping the memo does not walk its entries.
type RewriteMemo = FastMap<(usize, u8), u32>;

/// `route` rewritten for `rs_asn` with `prepend`, sharing the attribute set
/// of an earlier row in `rows` rewritten from the same source set.
fn rewrite(
    route: &Route,
    rs_asn: u32,
    prepend: u8,
    rows: &[Route],
    memo: &mut RewriteMemo,
) -> Route {
    let mut rewritten = route.clone();
    let key = (Arc::as_ptr(&route.attributes) as usize, prepend);
    if let Some(&row) = memo.get(&key) {
        rewritten.attributes = Arc::clone(&rows[row as usize].attributes);
    } else {
        apply_rs_control_egress(&mut rewritten, rs_asn, prepend);
        memo.insert(key, u32::try_from(rows.len()).expect("table rows fit u32"));
    }
    rewritten
}

/// One RS ASN's variant under construction.
struct VariantBuild {
    variant: RuleVariant,
    exclusion: RuleExclusion,
    /// Rules some member of this variant can take from its shared rows.
    shared: FastSet<u32>,
    rows: Vec<Route>,
    next_hops: Vec<Option<NextHopAction>>,
    rules: Vec<u32>,
    memo: RewriteMemo,
}

/// A member's private rows under construction and where the rewrite
/// resumes: the private rule and the row within it.
#[derive(Default)]
pub(in crate::manager) struct PrivateRowsBuild {
    cursor: (usize, usize),
    pub(in crate::manager) announce: Vec<Route>,
    pub(in crate::manager) next_hop_override: Vec<Option<NextHopAction>>,
    memo: RewriteMemo,
}

/// The variants under construction: first every rule's verdicts, then the
/// rewritten rows, each in bounded slices.
pub(in crate::manager) struct RuleVariantsBuilder {
    variants: Vec<VariantBuild>,
    /// Rules some member takes privately.
    private: FastSet<u32>,
    rule_rows: FastMap<u32, Vec<u32>>,
    /// Rules whose verdicts are taken, in rule order.
    pub(in crate::manager) verdicts: usize,
    /// Raw rows rewritten.
    pub(in crate::manager) cursor: usize,
}

impl RuleVariantsBuilder {
    /// One empty variant per RS ASN: O(RS ASNs). Each target index is
    /// reserved for every target the rules could name, so taking the
    /// verdicts never grows and rehashes it.
    pub(in crate::manager) fn new(classes: &RuleClasses, rs_asns: &[u32]) -> Self {
        let variants = rs_asns
            .iter()
            .map(|&rs_asn| {
                let mut generic = Vec::with_capacity(classes.len() + 1);
                generic.push((false, 0));
                VariantBuild {
                    variant: RuleVariant {
                        rs_asn,
                        generic,
                        named: FastMap::with_capacity_and_hasher(
                            classes.communities,
                            FastState::default(),
                        ),
                        generic_exclusion: Arc::default(),
                        announce: Arc::default(),
                        next_hop_override: Arc::default(),
                        rules: Arc::default(),
                        shared_encode: Arc::default(),
                    },
                    exclusion: RuleExclusion::default(),
                    shared: FastSet::default(),
                    rows: Vec::new(),
                    next_hops: Vec::new(),
                    rules: Vec::new(),
                    memo: RewriteMemo::default(),
                }
            })
            .collect();
        Self {
            variants,
            private: FastSet::default(),
            rule_rows: FastMap::default(),
            verdicts: 0,
            cursor: 0,
        }
    }

    /// Take the verdicts of rules `verdicts + 1..=end` toward every RS ASN
    /// and index the ASNs each names: O(rules × RS ASNs + named pairs) over
    /// the whole pass. Returns whether every rule is done.
    pub(in crate::manager) fn take_verdicts(
        &mut self,
        classes: &RuleClasses,
        end: usize,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        for index in self.verdicts..end {
            let rule = u32::try_from(index + 1).expect("rule ids fit u32");
            let (communities, large) = classes.control(rule);
            for build in &mut self.variants {
                checkpoint();
                // One pass over the set, then one lookup per named target.
                let verdicts = RsControlVerdicts::new(communities, large, build.variant.rs_asn);
                let verdict = verdicts.generic();
                build.variant.generic.push(verdict);
                if verdict.0 {
                    build.exclusion.set(rule, true);
                } else {
                    build.shared.insert(rule);
                }
                for (asn, exact) in verdicts.named() {
                    checkpoint();
                    #[cfg(test)]
                    let capacity = build.variant.named.capacity();
                    build
                        .variant
                        .named
                        .entry(asn)
                        .or_default()
                        .push((rule, exact));
                    #[cfg(test)]
                    if build.variant.named.capacity() != capacity {
                        crate::manager::slice_timing::record_work(
                            "rule_index_rehash",
                            build.variant.named.len(),
                        );
                    }
                    if !exact.0 {
                        if exact.1 == verdict.1 {
                            build.shared.insert(rule);
                        } else {
                            self.private.insert(rule);
                        }
                    }
                }
            }
        }
        self.verdicts = end;
        end == classes.len()
    }

    /// Rewrite raw rows `cursor..end` into each variant. Returns whether the
    /// last row is done.
    pub(in crate::manager) fn extend(
        &mut self,
        announce: &[Route],
        next_hop_override: &[Option<NextHopAction>],
        rules: &[u32],
        end: usize,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        for position in self.cursor..end {
            checkpoint();
            let rule = rules[position];
            if rule == 0 {
                continue;
            }
            for build in &mut self.variants {
                checkpoint();
                if !build.shared.contains(&rule) {
                    continue;
                }
                let route = rewrite(
                    &announce[position],
                    build.variant.rs_asn,
                    build.variant.generic[rule as usize].1,
                    &build.rows,
                    &mut build.memo,
                );
                build.rows.push(route);
                build.next_hops.push(next_hop_override[position].clone());
                build.rules.push(rule);
            }
            if self.private.contains(&rule) {
                self.rule_rows
                    .entry(rule)
                    .or_default()
                    .push(u32::try_from(position).expect("table rows fit u32"));
            }
        }
        self.cursor = end;
        end == announce.len()
    }

    pub(in crate::manager) fn finish(self) -> RuleVariants {
        RuleVariants {
            variants: self
                .variants
                .into_iter()
                .map(|build| {
                    let mut variant = build.variant;
                    variant.generic_exclusion = Arc::new(build.exclusion);
                    variant.announce = Arc::new(build.rows);
                    variant.next_hop_override = Arc::new(build.next_hops);
                    variant.rules = Arc::new(build.rules);
                    variant
                })
                .collect(),
            rule_rows: self.rule_rows,
            every_rule: Arc::new(RuleExclusion::every_rule()),
        }
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        for build in &mut self.variants {
            crate::manager::retire_vec(&mut build.rows, checkpoint);
            crate::manager::retire_vec(&mut build.next_hops, checkpoint);
            crate::manager::retire_vec(&mut build.rules, checkpoint);
            for (_, rules) in build.variant.named.drain() {
                checkpoint();
                drop(rules);
            }
        }
        for (_, rows) in self.rule_rows.drain() {
            checkpoint();
            drop(rows);
        }
    }
}

impl RuleVariants {
    /// Start planning member `(rs_asn, peer_asn)`: `None` when no variant
    /// serves its RS ASN.
    pub(in crate::manager) fn plan_member(&self, rs_asn: u32) -> Option<MemberPlan> {
        Some(MemberPlan {
            variant: self.variants.iter().position(|v| v.rs_asn == rs_asn)?,
            cursor: 0,
            exclusion: None,
            private: Vec::new(),
            private_len: 0,
        })
    }

    /// Plan up to `budget` more of the rules naming `peer_asn`. Members no
    /// rule names keep the variant's generic exclusion `Arc`; a named member
    /// gets its own copy, O(rules / 64) once. Returns whether every rule
    /// naming it is planned.
    pub(in crate::manager) fn extend_member_plan(
        &self,
        plan: &mut MemberPlan,
        peer_asn: u32,
        mut budget: usize,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let entry = &self.variants[plan.variant];
        let named = entry.named.get(&peer_asn).map_or(&[][..], Vec::as_slice);
        while let Some(&(rule, exact)) = named.get(plan.cursor) {
            if budget == 0 {
                return false;
            }
            checkpoint();
            budget -= 1;
            plan.cursor += 1;
            let generic = entry.generic[rule as usize];
            if exact == generic {
                continue;
            }
            let excluded = exact.0 || exact.1 != generic.1;
            if excluded != generic.0 {
                plan.exclusion
                    .get_or_insert_with(|| (*entry.generic_exclusion).clone())
                    .set(rule, excluded);
            }
            if !exact.0 && exact.1 != generic.1 {
                plan.private.push((rule, exact.1));
                plan.private_len += self.rule_rows.get(&rule).map_or(0, Vec::len);
            }
        }
        true
    }

    /// The planned member's rules, and how many private rows it takes.
    pub(in crate::manager) fn finish_member_plan(&self, plan: MemberPlan) -> (MemberRules, usize) {
        let entry = &self.variants[plan.variant];
        (
            MemberRules {
                variant: plan.variant,
                exclusion: plan
                    .exclusion
                    .map_or_else(|| Arc::clone(&entry.generic_exclusion), Arc::new),
                private: plan.private,
            },
            plan.private_len,
        )
    }

    /// Rewrite up to `budget` more of the member's private rows into
    /// `build`: each private rule's raw rows, rewritten for its RS ASN with
    /// the member's own prepend count. Returns whether every row is done.
    pub(in crate::manager) fn extend_private_rows(
        &self,
        member: &MemberRules,
        announce: &[Route],
        next_hop_override: &[Option<NextHopAction>],
        build: &mut PrivateRowsBuild,
        mut budget: usize,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let rs_asn = self.variants[member.variant].rs_asn;
        while let Some(&(rule, prepend)) = member.private.get(build.cursor.0) {
            let positions = self.rule_rows.get(&rule).map_or(&[][..], Vec::as_slice);
            while let Some(&position) = positions.get(build.cursor.1) {
                if budget == 0 {
                    return false;
                }
                checkpoint();
                budget -= 1;
                let position = position as usize;
                let route = rewrite(
                    &announce[position],
                    rs_asn,
                    prepend,
                    &build.announce,
                    &mut build.memo,
                );
                build.announce.push(route);
                build
                    .next_hop_override
                    .push(next_hop_override[position].clone());
                build.cursor.1 += 1;
            }
            build.cursor = (build.cursor.0 + 1, 0);
        }
        true
    }

    /// Release row by row: the last owner of a variant's rows drops each
    /// rewritten route between checkpoints, never the whole table at once.
    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        use crate::manager::distribution::retire_arc_vec;
        for mut variant in self.variants.drain(..) {
            retire_arc_vec(std::mem::take(&mut variant.announce), checkpoint);
            retire_arc_vec(std::mem::take(&mut variant.next_hop_override), checkpoint);
            retire_arc_vec(std::mem::take(&mut variant.rules), checkpoint);
            for (_, rules) in variant.named.drain() {
                checkpoint();
                drop(rules);
            }
        }
        for (_, rows) in self.rule_rows.drain() {
            checkpoint();
            drop(rows);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RS: u32 = 65_000;

    /// Plan member `asn` of `RS` in one stride.
    fn plan(variants: &RuleVariants, asn: u32) -> (MemberRules, usize) {
        let mut plan = variants.plan_member(RS).unwrap();
        assert!(variants.extend_member_plan(&mut plan, asn, usize::MAX, &mut || {}));
        variants.finish_member_plan(plan)
    }

    fn large(local_data1: u32, local_data2: u32) -> LargeCommunity {
        LargeCommunity {
            global_admin: RS,
            local_data1,
            local_data2,
        }
    }

    /// One rule naming C targets costs O(C) community visits to take its
    /// verdicts: one pass over the set, then one lookup per target, not a
    /// rescan per target.
    #[test]
    fn a_rule_naming_many_targets_costs_linear_work() {
        let visits = |targets: u32| {
            let mut control = vec![large(0, 0)];
            for target in 1..=targets {
                control.push(large([0, 1, 101][(target % 3) as usize], 65_000 + target));
            }
            let mut classes = RuleClasses::default();
            classes.rule_for(true, (&[], &control), &[RS], 16);
            let scans = |work: &std::collections::BTreeMap<&str, usize>| {
                work.get("rs_control_scan").copied().unwrap_or(0)
            };
            let before = crate::manager::slice_timing::group_work();
            let mut builder = RuleVariantsBuilder::new(&classes, &[RS]);
            assert!(builder.take_verdicts(&classes, classes.len(), &mut || {}));
            scans(&crate::manager::slice_timing::group_work()) - scans(&before)
        };
        let (small, wide) = (visits(50), visits(200));
        assert!(small > 0);
        assert!(
            wide * 10 <= small * 4 * 12,
            "50 targets: {small}, 200 targets: {wide}"
        );
    }

    #[test]
    fn indexing_many_targets_of_one_rule_does_not_rehash() {
        use crate::manager::slice_timing::group_work;
        let targets = 65_100..65_132;
        let control: Vec<_> = targets.clone().map(|asn| large(0, asn)).collect();
        let mut classes = RuleClasses::default();
        let rule = classes.rule_for(true, (&[], &control), &[RS], 1);
        let mut builder = RuleVariantsBuilder::new(&classes, &[RS]);
        let before = group_work();
        assert!(builder.take_verdicts(&classes, 1, &mut || {}));
        assert_eq!(
            group_work().get("rule_index_rehash"),
            before.get("rule_index_rehash"),
            "indexing all targets must fit the initial reservation"
        );
        let variants = builder.finish();
        for asn in targets {
            assert!(plan(&variants, asn).0.exclusion.excludes(rule), "AS{asn}");
        }
    }

    #[test]
    fn sliced_member_plan_reserves_all_private_rows() {
        const TARGET: u32 = 65_101;
        let mut classes = RuleClasses::default();
        let first = classes.rule_for(true, (&[], &[large(101, TARGET)]), &[RS], 5);
        let second = classes.rule_for(true, (&[], &[large(102, TARGET)]), &[RS], 5);
        let rules = [first, second, first, second, second];
        let announce: Vec<_> = (0..5)
            .map(|index| {
                crate::test_support::make_route(
                    rustbgpd_wire::Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 0, index, 0), 24),
                    std::net::Ipv4Addr::new(192, 0, 2, 1),
                )
            })
            .collect();
        let hops = [const { None }; 5];
        let mut builder = RuleVariantsBuilder::new(&classes, &[RS]);
        assert!(builder.take_verdicts(&classes, classes.len(), &mut || {}));
        assert!(builder.extend(&announce, &hops, &rules, announce.len(), &mut || {}));
        let variants = builder.finish();
        let mut planning = variants.plan_member(RS).unwrap();
        assert!(!variants.extend_member_plan(&mut planning, TARGET, 1, &mut || {}));
        assert!(variants.extend_member_plan(&mut planning, TARGET, 1, &mut || {}));
        let (member, reserved_rows) = variants.finish_member_plan(planning);
        let mut build = PrivateRowsBuild::default();
        assert!(variants.extend_private_rows(
            &member,
            &announce,
            &hops,
            &mut build,
            usize::MAX,
            &mut || {}
        ));
        assert_eq!(build.announce.len(), rules.len());
        assert_eq!(
            reserved_rows,
            build.announce.len(),
            "the plan must reserve for both strides before rewriting starts"
        );
    }

    /// Rows rewritten from one interned source attribute set share one
    /// rewritten `Arc`, in the variant and in a private envelope, so the
    /// shared encoder packs them into one UPDATE.
    #[test]
    fn rewrites_of_one_source_set_share_one_arc() {
        use rustbgpd_wire::{AsPath, AsPathSegment, PathAttribute};
        let mut classes = RuleClasses::default();
        // Prepend once to everyone and three times to 65101.
        let control = [large(101, 0), large(103, 65_101)];
        let rule = classes.rule_for(true, (&[], &control), &[RS], 16);
        let attributes = crate::attr_set::AttrSet::new(vec![
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65_009])],
            }),
            PathAttribute::LargeCommunities(control.to_vec()),
        ]);
        let announce: Vec<Route> = (0..3_u8)
            .map(|index| {
                let mut route = crate::test_support::make_route(
                    rustbgpd_wire::Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 0, index, 0), 24),
                    std::net::Ipv4Addr::new(192, 0, 2, 1),
                );
                route.attributes = Arc::clone(&attributes);
                route
            })
            .collect();
        let next_hops = vec![None; announce.len()];
        let rules = vec![rule; announce.len()];
        let mut builder = RuleVariantsBuilder::new(&classes, &[RS]);
        assert!(builder.take_verdicts(&classes, classes.len(), &mut || {}));
        assert!(builder.extend(&announce, &next_hops, &rules, announce.len(), &mut || {}));
        let variants = builder.finish();
        let shared = &variants.variants[0].announce;
        assert_eq!(shared.len(), 3);
        assert!(
            !Arc::ptr_eq(&shared[0].attributes, &attributes),
            "rewritten"
        );
        assert!(
            shared
                .iter()
                .all(|route| Arc::ptr_eq(&route.attributes, &shared[0].attributes))
        );
        let (member, _) = plan(&variants, 65_101);
        assert_eq!(member.private, [(rule, 3)]);
        let mut build = PrivateRowsBuild::default();
        assert!(variants.extend_private_rows(
            &member,
            &announce,
            &next_hops,
            &mut build,
            usize::MAX,
            &mut || {}
        ));
        assert_eq!(build.announce.len(), 3);
        assert!(!Arc::ptr_eq(
            &build.announce[0].attributes,
            &shared[0].attributes
        ));
        assert!(
            build
                .announce
                .iter()
                .all(|route| Arc::ptr_eq(&route.attributes, &build.announce[0].attributes))
        );
    }

    /// Members no rule names take the variant's generic exclusion by
    /// pointer, so their exclusion costs nothing per member; a named member
    /// gets its own copy with its exact verdicts.
    #[test]
    fn unnamed_members_share_the_generic_exclusion() {
        let mut classes = RuleClasses::default();
        // `RS:0:65101`: do not announce to 65101.
        let not_to_one = classes.rule_for(true, (&[], &[large(0, 65_101)]), &[RS], 16);
        // `RS:0:0` + `RS:1:65102`: announce to 65102 only.
        let only_to_two =
            classes.rule_for(true, (&[], &[large(0, 0), large(1, 65_102)]), &[RS], 16);
        let mut builder = RuleVariantsBuilder::new(&classes, &[RS]);
        assert!(builder.take_verdicts(&classes, classes.len(), &mut || {}));
        let variants = builder.finish();
        let member = |asn| plan(&variants, asn).0;
        let generic = &variants.variants[0].generic_exclusion;
        assert!(generic.excludes(only_to_two) && !generic.excludes(not_to_one));
        for asn in [65_103, 65_104] {
            let unnamed = member(asn);
            assert!(Arc::ptr_eq(&unnamed.exclusion, generic), "AS{asn}");
            assert_eq!(unnamed.private, []);
        }
        let one = member(65_101);
        assert!(!Arc::ptr_eq(&one.exclusion, generic));
        assert!(one.exclusion.excludes(not_to_one) && one.exclusion.excludes(only_to_two));
        let two = member(65_102);
        assert!(!Arc::ptr_eq(&two.exclusion, generic));
        assert!(!two.exclusion.excludes(not_to_one) && !two.exclusion.excludes(only_to_two));
    }
}
