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
    apply_rs_control_egress, rs_control_generic_verdict, rs_control_named_asns,
    rs_control_projection, rs_control_verdict,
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
}

fn control_hash(communities: &[u32], large: &[LargeCommunity]) -> u64 {
    FastState::default().hash_one((communities, large))
}

impl RuleClasses {
    /// The rule of a changed row: `0` unless `tagged`, else the interned
    /// projection of its source control over `rs_asns`.
    pub(in crate::manager) fn rule_for(
        &mut self,
        tagged: bool,
        source: (&[u32], &[LargeCommunity]),
        rs_asns: &[u32],
    ) -> u32 {
        if !tagged {
            return 0;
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
        self.controls.push(RuleControl {
            communities: communities.into(),
            large: large.into(),
        });
        let rule = u32::try_from(self.controls.len()).expect("one rule per table row at most");
        let controls = &self.controls;
        self.index.insert_unique(hash, rule, |&rule| {
            let control = &controls[rule as usize - 1];
            control_hash(&control.communities, &control.large)
        });
        rule
    }

    pub(in crate::manager) fn len(&self) -> usize {
        self.controls.len()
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

/// One RS ASN's verdicts and rewritten rows, sealed for emission.
pub(in crate::manager) struct RuleVariant {
    pub(in crate::manager) rs_asn: u32,
    /// `(suppressed, prepend)` toward every unnamed target, by rule.
    generic: Vec<(bool, u8)>,
    /// The rules naming each target ASN.
    named: FastMap<u32, Vec<u32>>,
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

/// Every cohort RS ASN's variant, plus the raw rows each private rule owns.
#[derive(Default)]
pub(in crate::manager) struct RuleVariants {
    pub(in crate::manager) variants: Vec<RuleVariant>,
    /// Raw inventory positions of each rule some member takes privately.
    rule_rows: FastMap<u32, Vec<u32>>,
    /// The raw rows' exclusion for rs-control members: every nonzero rule.
    pub(in crate::manager) every_rule: Arc<RuleExclusion>,
}

/// One variant under construction: its verdicts and its rewritten rows,
/// next-hop actions and rules.
type VariantRows = (
    RuleVariant,
    Vec<Route>,
    Vec<Option<NextHopAction>>,
    Vec<u32>,
);

/// The variant rows under construction, built in bounded row slices.
pub(in crate::manager) struct RuleVariantsBuilder {
    variants: Vec<VariantRows>,
    /// Rules some member of each variant can take from its shared rows.
    shared: Vec<FastSet<u32>>,
    /// Rules some member takes privately.
    private: FastSet<u32>,
    rule_rows: FastMap<u32, Vec<u32>>,
    pub(in crate::manager) cursor: usize,
}

impl RuleVariantsBuilder {
    /// Take every rule's verdict once per RS ASN and index the ASNs it
    /// names: O(rules × RS ASNs + named pairs).
    pub(in crate::manager) fn new(
        classes: &RuleClasses,
        rs_asns: &[u32],
        checkpoint: &mut impl FnMut(),
    ) -> Self {
        let mut private = FastSet::default();
        let mut shared = Vec::with_capacity(rs_asns.len());
        let variants = rs_asns
            .iter()
            .map(|&rs_asn| {
                let mut generic = Vec::with_capacity(classes.len() + 1);
                generic.push((false, 0));
                let mut named: FastMap<u32, Vec<u32>> = FastMap::default();
                let mut exclusion = RuleExclusion::default();
                let mut takes_shared = FastSet::default();
                for index in 0..classes.len() {
                    checkpoint();
                    let rule = u32::try_from(index + 1).expect("rule ids fit u32");
                    let (communities, large) = classes.control(rule);
                    let verdict = rs_control_generic_verdict(communities, large, rs_asn);
                    generic.push(verdict);
                    if verdict.0 {
                        exclusion.set(rule, true);
                    } else {
                        takes_shared.insert(rule);
                    }
                    for asn in rs_control_named_asns(communities, large, rs_asn) {
                        checkpoint();
                        let rules = named.entry(asn).or_default();
                        // Rules are visited in order, so a target repeated
                        // within one rule is always the last entry.
                        if rules.last() == Some(&rule) {
                            continue;
                        }
                        rules.push(rule);
                        let exact = rs_control_verdict(communities, large, rs_asn, asn);
                        if !exact.0 {
                            if exact.1 == verdict.1 {
                                takes_shared.insert(rule);
                            } else {
                                private.insert(rule);
                            }
                        }
                    }
                }
                shared.push(takes_shared);
                (
                    RuleVariant {
                        rs_asn,
                        generic,
                        named,
                        generic_exclusion: Arc::new(exclusion),
                        announce: Arc::default(),
                        next_hop_override: Arc::default(),
                        rules: Arc::default(),
                        shared_encode: Arc::default(),
                    },
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
            })
            .collect();
        Self {
            variants,
            shared,
            private,
            rule_rows: FastMap::default(),
            cursor: 0,
        }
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
            for ((variant, rows, next_hops, row_rules), shared) in
                self.variants.iter_mut().zip(&self.shared)
            {
                checkpoint();
                if !shared.contains(&rule) {
                    continue;
                }
                let mut route = announce[position].clone();
                apply_rs_control_egress(
                    &mut route,
                    variant.rs_asn,
                    variant.generic[rule as usize].1,
                );
                rows.push(route);
                next_hops.push(next_hop_override[position].clone());
                row_rules.push(rule);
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
                .map(|(mut variant, rows, next_hops, rules)| {
                    variant.announce = Arc::new(rows);
                    variant.next_hop_override = Arc::new(next_hops);
                    variant.rules = Arc::new(rules);
                    variant
                })
                .collect(),
            rule_rows: self.rule_rows,
            every_rule: Arc::new(RuleExclusion::every_rule()),
        }
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        for (_, rows, next_hops, rules) in &mut self.variants {
            crate::manager::retire_vec(rows, checkpoint);
            crate::manager::retire_vec(next_hops, checkpoint);
            crate::manager::retire_vec(rules, checkpoint);
        }
        for (_, rows) in self.rule_rows.drain() {
            checkpoint();
            drop(rows);
        }
    }
}

impl RuleVariants {
    /// The variant and exclusion of member `(rs_asn, peer_asn)`. Members no
    /// rule names share the variant's generic exclusion `Arc`; a named member
    /// gets its own copy, O(named rules + rules / 64).
    pub(in crate::manager) fn member(
        &self,
        classes: &RuleClasses,
        rs_asn: u32,
        peer_asn: u32,
        checkpoint: &mut impl FnMut(),
    ) -> Option<MemberRules> {
        let variant = self.variants.iter().position(|v| v.rs_asn == rs_asn)?;
        let entry = &self.variants[variant];
        let mut exclusion: Option<RuleExclusion> = None;
        let mut private = Vec::new();
        for &rule in entry.named.get(&peer_asn).into_iter().flatten() {
            checkpoint();
            let (communities, large) = classes.control(rule);
            let exact = rs_control_verdict(communities, large, rs_asn, peer_asn);
            let generic = entry.generic[rule as usize];
            if exact == generic {
                continue;
            }
            let excluded = exact.0 || exact.1 != generic.1;
            if excluded != generic.0 {
                exclusion
                    .get_or_insert_with(|| (*entry.generic_exclusion).clone())
                    .set(rule, excluded);
            }
            if !exact.0 && exact.1 != generic.1 {
                private.push((rule, exact.1));
            }
        }
        Some(MemberRules {
            variant,
            exclusion: exclusion.map_or_else(|| Arc::clone(&entry.generic_exclusion), Arc::new),
            private,
        })
    }

    /// The member's private rows: each private rule's raw rows, rewritten
    /// for its RS ASN with its own prepend count.
    pub(in crate::manager) fn private_rows(
        &self,
        member: &MemberRules,
        announce: &[Route],
        next_hop_override: &[Option<NextHopAction>],
        checkpoint: &mut impl FnMut(),
    ) -> (Vec<Route>, Vec<Option<NextHopAction>>) {
        let rs_asn = self.variants[member.variant].rs_asn;
        let mut rows = Vec::new();
        let mut next_hops = Vec::new();
        for &(rule, prepend) in &member.private {
            for &position in self.rule_rows.get(&rule).into_iter().flatten() {
                checkpoint();
                let mut route = announce[position as usize].clone();
                apply_rs_control_egress(&mut route, rs_asn, prepend);
                rows.push(route);
                next_hops.push(next_hop_override[position as usize].clone());
            }
        }
        (rows, next_hops)
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        for mut variant in self.variants.drain(..) {
            checkpoint();
            drop(std::mem::take(&mut variant.announce));
            checkpoint();
            drop(std::mem::take(&mut variant.next_hop_override));
            drop(std::mem::take(&mut variant.rules));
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
