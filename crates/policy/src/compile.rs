//! TOML-chain → IR compiler (ADR-0096 Decision 5).
//!
//! Every `PolicyStatement` compiles to one [`Term`] whose guard is the
//! And of its configured predicates — exactly mirroring the legacy
//! matcher's semantics, including the RFC 4271 implicit `LOCAL_PREF`
//! 100 / `MED` 0 defaults (those live in the evaluator's `Cmp`
//! handling), first-match-wins within a policy, and `GoBGP` chain
//! semantics across policies. Decision compatibility with the legacy
//! evaluator is pinned by the golden corpus in
//! `engine/tests/ir_parity.rs`.
//!
//! Match data with more than one member (a statement's
//! `match_community` OR-list) is interned through the [`SetStore`]
//! into indexed, content-deduplicated sets; single-criterion matches
//! stay inline (no set indirection for the trivial case). TOML
//! statements carry at most one prefix, so this frontend never emits
//! [`MatchExpr::PrefixInSet`] — prefix sets arrive with the `.rpol`
//! frontend (and are already evaluable for hand-built IR).

use std::cell::Cell;
use std::sync::Arc;

use crate::datasets::MAX_UNIT_DATASETS;
use crate::engine::{AsPathRegex, NamedPolicy, PolicyAction, PolicyChain, PolicyStatement};
use crate::ir::{
    Cmp, CommunitySetRef, CompiledChain, CompiledPolicy, DatasetId, DatasetSlot, ForEachNode,
    LoopSource, MatchExpr, PolicySource, RegexId, SetId, Term, TermAction,
};
use crate::sets::{AsPathSet, AsnSet, CommunitySet, PrefixSet, SetStore};

/// Maximum structural IR nodes in a configured chain (ADR-0103 Decision 3).
/// This bounds chain size, independently of per-policy evaluation cost and
/// runtime loop fuel. Match-set contents and regex data are not IR nodes.
pub const MAX_CHAIN_NODES: usize = 1_000_000;

const CHAIN_NODE_LIMIT: &str = "compiled policy chain exceeds MAX_CHAIN_NODES (1000000 IR nodes)";
const CHAIN_LOOP_FUEL_LIMIT: &str =
    "compiled policy chain static loop iterations exceed MAX_EVAL_COST (1000000 steps)";

/// Incremental structural budget for fallible frontend composition.
///
/// Each policy, term, action, guard and value-expression node counts once.
/// Loop bodies count once structurally, and repeated members count separately.
/// [`Self::add_policy`] also sums each member's static named-set loop
/// iterations against `MAX_EVAL_COST`, and the ASNs its members can prepend
/// to one route by [`crate::engine::MAX_PREPEND_ASNS`].
/// [`Self::add_named`] also bounds the chain's merged dataset table by the
/// [`MAX_UNIT_DATASETS`] slots one evaluation pins.
/// Public infallible compilation and hand-built IR remain trusted embedding
/// boundaries; callers accepting untrusted chains must check this budget.
#[derive(Debug)]
pub struct ChainNodeBudget {
    nodes: Cell<usize>,
    datasets: Vec<DatasetSlot>,
    /// The most ASNs the members charged so far can prepend to one route.
    prepends: u64,
    /// Cumulative static loop iterations over named sets across the chain.
    static_loop_iterations: u64,
}

impl Default for ChainNodeBudget {
    fn default() -> Self {
        Self {
            nodes: Cell::new(MAX_CHAIN_NODES),
            datasets: Vec::new(),
            prepends: 0,
            static_loop_iterations: 0,
        }
    }
}

impl ChainNodeBudget {
    fn exhausted(&self, nodes: usize) -> bool {
        match self.nodes.get().checked_sub(nodes) {
            Some(remaining) => {
                self.nodes.set(remaining);
                false
            }
            None => true,
        }
    }

    fn term_exhausted(&self, term: &Term) -> bool {
        term.any_term(&|term| {
            self.exhausted(2)
                || term.guard.any_node(&|guard| {
                    self.exhausted(1)
                        || matches!(guard, MatchExpr::ValueCmp(node)
                            if node.lhs.any_node(&|_| self.exhausted(1))
                                || node.rhs.any_node(&|_| self.exhausted(1)))
                })
                || match &term.action {
                    TermAction::Bind { expr, .. } => expr.any_node(&|_| self.exhausted(1)),
                    TermAction::Permit(mods)
                    | TermAction::Done(mods)
                    | TermAction::Continue(mods) => mods
                        .set_local_pref_computed
                        .iter()
                        .chain(mods.set_med_computed.iter())
                        .any(|expr| expr.any_node(&|_| self.exhausted(1))),
                    TermAction::Deny
                    | TermAction::ForEach(_)
                    | TermAction::Break
                    | TermAction::ContinueLoop
                    | TermAction::CommunityVar { .. }
                    | TermAction::RemoveLargeCommunityAdmin { .. }
                    | TermAction::RemoveAllCommunities { .. }
                    | TermAction::RemoveCommunitiesInSet { .. } => false,
                }
        })
    }

    fn add_prepend_bound(&mut self, bound: u64) -> Result<(), String> {
        self.prepends = self.prepends.saturating_add(bound);
        let limit = crate::engine::MAX_PREPEND_ASNS;
        if self.prepends > limit as u64 {
            return Err(format!(
                "the chain can prepend {} ASNs to one route; at most {limit} fit",
                self.prepends
            ));
        }
        Ok(())
    }

    /// Charge one compiled policy, stopping at the first node, static
    /// loop-iteration, or cumulative `AS_PATH` prepend total over the limit.
    ///
    /// # Errors
    /// Returns a diagnostic when the cumulative chain exceeds the node cap,
    /// `MAX_EVAL_COST` static loop iterations, or
    /// [`crate::engine::MAX_PREPEND_ASNS`] prepended ASNs.
    pub fn add_policy(&mut self, policy: &CompiledPolicy) -> Result<(), String> {
        if self.exhausted(1) || policy.terms.iter().any(|term| self.term_exhausted(term)) {
            return Err(CHAIN_NODE_LIMIT.to_owned());
        }
        self.static_loop_iterations = self
            .static_loop_iterations
            .saturating_add(policy.static_loop_iterations);
        if self.static_loop_iterations > crate::eval::MAX_EVAL_COST {
            return Err(CHAIN_LOOP_FUEL_LIMIT.to_owned());
        }
        self.add_prepend_bound(policy.prepend_bound)
    }

    /// Charge one named member using the same IR accounting for both frontends.
    /// TOML statements compile individually so oversized inline policies do not
    /// require an oversized compiled chain or populate its lazy evaluation cache.
    /// An `.rpol` member's probed dataset bindings join the chain's merged
    /// table with the same deduplication [`compile_chain`] applies.
    ///
    /// # Errors
    /// Returns a diagnostic when the cumulative chain exceeds the node cap,
    /// references more datasets than one evaluation pins, or can prepend more
    /// ASNs to one route than [`crate::engine::MAX_PREPEND_ASNS`].
    pub fn add_named(&mut self, named: &NamedPolicy, store: &mut SetStore) -> Result<(), String> {
        self.add_named_nodes(named, store)?;
        // `.rpol` members already charged each policy's `prepend_bound`
        // through `add_policy` above. A TOML policy runs one statement, so it
        // adds its largest through the same check.
        if named.rpol.is_none() {
            let bound = named
                .policy
                .entries
                .iter()
                .map(|statement| statement.modifications.prepend_len() as u64)
                .max()
                .unwrap_or(0);
            self.add_prepend_bound(bound)?;
        }
        Ok(())
    }

    fn add_named_nodes(&mut self, named: &NamedPolicy, store: &mut SetStore) -> Result<(), String> {
        if let Some(chain) = named.rpol.as_deref() {
            // Lowering can allocate a slot whose probe emits no term (an empty
            // `if` body); splicing keeps only slots a retained guard probes.
            let probed = vec![Cell::new(false); chain.datasets.len()];
            for term in chain.policies.iter().flat_map(|policy| &policy.terms) {
                let mark = |id: &DatasetId| {
                    if let Some(probed) = probed.get(id.0 as usize) {
                        probed.set(true);
                    }
                };
                term.any_term(&|term| {
                    // A removal by dataset membership reads its slot too.
                    if let TermAction::RemoveCommunitiesInSet {
                        set: CommunitySetRef::Dataset(id),
                        ..
                    } = &term.action
                    {
                        mark(id);
                    }
                    term.guard.any_node(&|expr| {
                        if let MatchExpr::InDataset { id, .. } = expr {
                            mark(id);
                        }
                        false
                    })
                });
            }
            for (slot, _) in chain.datasets.iter().zip(&probed).filter(|(_, p)| p.get()) {
                if !self.datasets.iter().any(|seen| same_binding(seen, slot)) {
                    self.datasets.push(slot.clone());
                }
            }
            if self.datasets.len() > MAX_UNIT_DATASETS {
                return Err(format!(
                    "compiled policy chain references {} datasets; at most \
                     MAX_UNIT_DATASETS ({MAX_UNIT_DATASETS}) fit one evaluation",
                    self.datasets.len()
                ));
            }
            for policy in &chain.policies {
                self.add_policy(policy)?;
            }
        } else {
            if self.exhausted(1) {
                return Err(CHAIN_NODE_LIMIT.to_owned());
            }
            for statement in &named.policy.entries {
                let term = compile_statement(statement, store, &mut ChainSets::default());
                if self.term_exhausted(&term) {
                    return Err(CHAIN_NODE_LIMIT.to_owned());
                }
            }
        }
        Ok(())
    }
}

/// One chain dataset slot per name and live handle: a composed chain can carry
/// two bindings of one name (a dry-run candidate beside installed members), and
/// each member must keep its own.
fn same_binding(existing: &DatasetSlot, slot: &DatasetSlot) -> bool {
    existing.name == slot.name && Arc::ptr_eq(&existing.handle, &slot.handle)
}

/// Compile a TOML policy chain into the IR, interning match sets and
/// regexes through `store` (identical set data across policies — or
/// across chains compiled through the same store — shares one `Arc`'d
/// structure).
///
/// `.rpol`-backed chain members (`NamedPolicy.rpol`) arrive
/// pre-compiled from the config resolver; they are spliced into the
/// combined chain with their set/regex ids remapped into the chain's
/// merged tables (`Arc` identity dedupes tables shared across
/// members compiled from the same file).
#[must_use]
pub fn compile_chain(chain: &PolicyChain, store: &mut SetStore) -> CompiledChain {
    let mut sets = ChainSets::default();
    let mut policies = Vec::with_capacity(chain.policies.len());
    // `prepend as self` operand value (LAN-296): every rpol member of
    // one chain is stamped by the same config resolve with the same
    // `[global] asn`, so propagating the first `Some` into the spliced
    // chain is exact.
    let mut local_asn = None;
    for named in &chain.policies {
        if let Some(rpol) = named.rpol.as_deref() {
            local_asn = local_asn.or(rpol.local_asn);
            for policy in &rpol.policies {
                let mut spliced = splice_policy(policy, rpol, &mut sets);
                // Attribute to the configured chain-reference name
                // (e.g. `"customer-in(200)"`), matching how TOML
                // members are labeled for metrics / explain.
                spliced.name = named.name.clone().map(Arc::from);
                policies.push(spliced);
            }
            continue;
        }
        policies.push(CompiledPolicy {
            name: named.name.clone().map(Arc::from),
            terms: named
                .policy
                .entries
                .iter()
                .map(|statement| compile_statement(statement, store, &mut sets))
                .collect(),
            default_action: named.policy.default_action,
            source: if named.honor_tail {
                PolicySource::HonorTail {
                    marker: crate::engine::honor_marker(&named.policy),
                }
            } else {
                PolicySource::Toml
            },
            // First match decides, so one statement's prepends apply.
            prepend_bound: named
                .policy
                .entries
                .iter()
                .map(|statement| statement.modifications.prepend_len() as u64)
                .max()
                .unwrap_or(0),
            static_loop_iterations: 0,
        });
    }
    sets.into_chain(policies, local_asn)
}

/// Compose a chain from already-compiled policies, each spliced by index
/// from its donor chain's tables and named as given: `(name, donor,
/// policy index)`. Donors are borrowed, so composing around a large
/// installed chain copies only the policies it keeps. The first donor
/// `local_asn` wins, as in [`compile_chain`].
///
/// # Panics
///
/// If a policy index is out of range for its donor.
#[must_use]
pub fn splice_compiled(members: &[(Option<Arc<str>>, &CompiledChain, usize)]) -> CompiledChain {
    let mut sets = ChainSets::default();
    let mut local_asn = None;
    let policies = members
        .iter()
        .map(|(name, donor, index)| {
            local_asn = local_asn.or(donor.local_asn);
            let mut spliced = splice_policy(&donor.policies[*index], donor, &mut sets);
            spliced.name.clone_from(name);
            spliced
        })
        .collect();
    sets.into_chain(policies, local_asn)
}

/// Copy one pre-compiled `.rpol` policy into the combined chain,
/// rewriting every `SetId` / `RegexId` from the donor chain's tables
/// into the merged chain tables.
fn splice_policy(
    policy: &CompiledPolicy,
    donor: &CompiledChain,
    sets: &mut ChainSets,
) -> CompiledPolicy {
    CompiledPolicy {
        name: policy.name.clone(),
        terms: remap_terms(&policy.terms, donor, sets),
        default_action: policy.default_action,
        source: policy.source,
        prepend_bound: policy.prepend_bound,
        static_loop_iterations: policy.static_loop_iterations,
    }
}

/// Remap every term's guard **and** action: `for` loop sources and loop
/// bodies carry their own table ids, which index the merged tables after
/// splicing exactly like top-level guards do.
fn remap_terms(terms: &[Term], donor: &CompiledChain, sets: &mut ChainSets) -> Vec<Term> {
    terms
        .iter()
        .map(|term| Term {
            name: term.name.clone(),
            guard: remap_expr(&term.guard, donor, sets),
            action: match &term.action {
                TermAction::ForEach(node) => TermAction::ForEach(Box::new(ForEachNode {
                    source: match &node.source {
                        LoopSource::AsnSet(id) => LoopSource::AsnSet(sets.remap_asns(donor, *id)),
                        other => *other,
                    },
                    slot: node.slot,
                    var: node.var.clone(),
                    body: remap_terms(&node.body, donor, sets),
                })),
                TermAction::RemoveCommunitiesInSet {
                    attribute,
                    set,
                    negate,
                } => TermAction::RemoveCommunitiesInSet {
                    attribute: *attribute,
                    set: match set {
                        CommunitySetRef::Set(id) => {
                            let index = id.0 as usize;
                            CommunitySetRef::Set(sets.community_set_id(
                                donor.community_sets[index].clone(),
                                donor.community_set_names.get(index).cloned().flatten(),
                            ))
                        }
                        CommunitySetRef::Dataset(id) => CommunitySetRef::Dataset(
                            sets.dataset_id(&donor.datasets[id.0 as usize]),
                        ),
                    },
                    negate: *negate,
                },
                other => other.clone(),
            },
        })
        .collect()
}

/// Rewrite set/regex table ids from `donor`'s tables into `sets`.
/// Structure and semantics are otherwise preserved verbatim.
fn remap_expr(expr: &MatchExpr, donor: &CompiledChain, sets: &mut ChainSets) -> MatchExpr {
    match expr {
        MatchExpr::AddressInSet(_, id) | MatchExpr::PrefixInSet(id) => {
            let index = id.0 as usize;
            let remapped = sets.prefix_set_id(
                donor.prefix_sets[index].clone(),
                donor.prefix_set_names.get(index).cloned().flatten(),
            );
            if let MatchExpr::AddressInSet(field, _) = expr {
                MatchExpr::AddressInSet(*field, remapped)
            } else {
                MatchExpr::PrefixInSet(remapped)
            }
        }
        MatchExpr::CommunityInSet(id) => {
            let index = id.0 as usize;
            MatchExpr::CommunityInSet(sets.community_set_id(
                donor.community_sets[index].clone(),
                donor.community_set_names.get(index).cloned().flatten(),
            ))
        }
        MatchExpr::CommunityKindInSet(id, kind) => {
            let index = id.0 as usize;
            MatchExpr::CommunityKindInSet(
                sets.community_set_id(
                    donor.community_sets[index].clone(),
                    donor.community_set_names.get(index).cloned().flatten(),
                ),
                *kind,
            )
        }
        MatchExpr::AsPathInSet(field, id) => {
            MatchExpr::AsPathInSet(*field, sets.remap_asns(donor, *id))
        }
        MatchExpr::OriginAsInSet(id) => MatchExpr::OriginAsInSet(sets.remap_asns(donor, *id)),
        MatchExpr::PeerAsInSet(id) => MatchExpr::PeerAsInSet(sets.remap_asns(donor, *id)),
        MatchExpr::LocalInAsnSet { slot, name, set } => MatchExpr::LocalInAsnSet {
            slot: *slot,
            name: name.clone(),
            set: sets.remap_asns(donor, *set),
        },
        MatchExpr::LocalInCommunitySet { slot, name, set } => {
            let index = set.0 as usize;
            MatchExpr::LocalInCommunitySet {
                slot: *slot,
                name: name.clone(),
                set: sets.community_set_id(
                    donor.community_sets[index].clone(),
                    donor.community_set_names.get(index).cloned().flatten(),
                ),
            }
        }
        MatchExpr::AsPathMatchesSet(id) => {
            MatchExpr::AsPathMatchesSet(sets.remap_paths(donor, *id))
        }
        MatchExpr::AsPathMatches(id) => {
            MatchExpr::AsPathMatches(sets.regex_id(donor.as_path_regexes[id.0 as usize].clone()))
        }
        // LAN-305: dataset probes remap into the merged dataset table.
        // Dataset names are daemon-global (one handle per name), so
        // deduping by name is exact across donors.
        MatchExpr::InDataset { probe, id } => MatchExpr::InDataset {
            probe: probe.clone(),
            id: sets.dataset_id(&donor.datasets[id.0 as usize]),
        },
        MatchExpr::And(children) => MatchExpr::And(
            children
                .iter()
                .map(|child| remap_expr(child, donor, sets))
                .collect(),
        ),
        MatchExpr::Or(children) => MatchExpr::Or(
            children
                .iter()
                .map(|child| remap_expr(child, donor, sets))
                .collect(),
        ),
        MatchExpr::Not(inner) => MatchExpr::Not(Box::new(remap_expr(inner, donor, sets))),
        other => other.clone(),
    }
}

fn compile_statement(
    statement: &PolicyStatement,
    store: &mut SetStore,
    sets: &mut ChainSets,
) -> Term {
    let mut children = Vec::new();

    // Emit in the legacy matcher's tier order (scalars → prefix →
    // neighbor-set → community → regex); the cost-class sort below is
    // then a stable no-op for TOML input but keeps the invariant
    // explicit for any future frontend that emits out of order.
    if let Some(route_type) = statement.match_route_type {
        children.push(MatchExpr::RouteTypeIs(route_type));
    }
    if let Some(evpn_type) = statement.match_evpn_route_type {
        children.push(MatchExpr::EvpnRouteTypeIs(evpn_type));
    }
    if let Some(state) = statement.match_rpki_validation {
        children.push(MatchExpr::RpkiIs(state));
    }
    if let Some(state) = statement.match_aspa_validation {
        children.push(MatchExpr::AspaIs(state));
    }
    if let Some(v) = statement.match_as_path_length_ge {
        children.push(MatchExpr::AsPathLen(Cmp::Ge(v)));
    }
    if let Some(v) = statement.match_as_path_length_le {
        children.push(MatchExpr::AsPathLen(Cmp::Le(v)));
    }
    if let Some(v) = statement.match_local_pref_ge {
        children.push(MatchExpr::LocalPref(Cmp::Ge(v)));
    }
    if let Some(v) = statement.match_local_pref_le {
        children.push(MatchExpr::LocalPref(Cmp::Le(v)));
    }
    if let Some(v) = statement.match_med_ge {
        children.push(MatchExpr::Med(Cmp::Ge(v)));
    }
    if let Some(v) = statement.match_med_le {
        children.push(MatchExpr::Med(Cmp::Le(v)));
    }
    if let Some(next_hop) = statement.match_next_hop {
        children.push(MatchExpr::NextHopEq(next_hop));
    }
    if let Some(prefix) = statement.prefix {
        children.push(MatchExpr::PrefixEq {
            prefix,
            ge: statement.ge,
            le: statement.le,
        });
    }
    if let Some(set) = statement.match_neighbor_set.as_ref() {
        children.push(MatchExpr::NeighborIn(Arc::clone(set)));
    }
    match statement.match_community.as_slice() {
        [] => {}
        [single] => children.push(MatchExpr::CommunityContains(*single)),
        criteria => {
            let set = store.community_set(criteria);
            children.push(MatchExpr::CommunityInSet(sets.community_set_id(set, None)));
        }
    }
    if let Some(regex) = statement.match_as_path.as_ref() {
        let interned = store.as_path_regex(regex);
        children.push(MatchExpr::AsPathMatches(sets.regex_id(interned)));
    }

    // And is commutative and side-effect-free; order cheapest-first so
    // a cheap miss skips the expensive community/regex work.
    children.sort_by_key(MatchExpr::cost_class);

    let guard = match children.len() {
        0 => MatchExpr::True,
        1 => children.pop().expect("len checked"),
        _ => MatchExpr::And(children),
    };

    Term {
        name: None,
        guard,
        // A Deny statement's configured modifications are dropped at
        // compile time — the legacy evaluator returns
        // `PolicyResult::deny()` and never applies them.
        action: match statement.action {
            PolicyAction::Permit => TermAction::Permit(statement.modifications.clone()),
            PolicyAction::Deny => TermAction::Deny,
        },
    }
}

/// Chain-local set tables under construction: maps store-interned
/// `Arc`s to chain-local [`SetId`] / [`RegexId`] indexes, deduplicating
/// by `Arc` identity (chains are small; a linear scan beats a side
/// table).
#[derive(Default)]
struct ChainSets {
    prefix_sets: Vec<Arc<PrefixSet>>,
    community_sets: Vec<Arc<CommunitySet>>,
    asn_sets: Vec<Arc<AsnSet>>,
    as_path_sets: Vec<Arc<AsPathSet>>,
    as_path_set_names: Vec<Option<String>>,
    as_path_regexes: Vec<Arc<AsPathRegex>>,
    prefix_set_names: Vec<Option<String>>,
    community_set_names: Vec<Option<String>>,
    asn_set_names: Vec<Option<String>>,
    datasets: Vec<DatasetSlot>,
}

impl ChainSets {
    fn into_chain(self, policies: Vec<CompiledPolicy>, local_asn: Option<u32>) -> CompiledChain {
        let mut chain = CompiledChain {
            policies,
            prefix_sets: self.prefix_sets,
            community_sets: self.community_sets,
            asn_sets: self.asn_sets,
            as_path_sets: self.as_path_sets,
            as_path_set_names: self.as_path_set_names,
            as_path_regexes: self.as_path_regexes,
            prefix_set_names: self.prefix_set_names,
            community_set_names: self.community_set_names,
            asn_set_names: self.asn_set_names,
            datasets: self.datasets,
            local_asn,
            reads: None,
        };
        chain.reads = Some(chain.walk_reads());
        chain
    }

    fn prefix_set_id(&mut self, set: Arc<PrefixSet>, name: Option<String>) -> SetId {
        let index = self
            .prefix_sets
            .iter()
            .position(|existing| Arc::ptr_eq(existing, &set))
            .unwrap_or_else(|| {
                self.prefix_sets.push(set);
                self.prefix_set_names.push(name);
                self.prefix_sets.len() - 1
            });
        SetId(u32::try_from(index).expect("set table fits u32"))
    }

    fn community_set_id(&mut self, set: Arc<CommunitySet>, name: Option<String>) -> SetId {
        let index = self
            .community_sets
            .iter()
            .position(|existing| Arc::ptr_eq(existing, &set))
            .unwrap_or_else(|| {
                self.community_sets.push(set);
                self.community_set_names.push(name);
                self.community_sets.len() - 1
            });
        SetId(u32::try_from(index).expect("set table fits u32"))
    }

    fn remap_asns(&mut self, donor: &CompiledChain, id: SetId) -> SetId {
        let source = id.0 as usize;
        let set = &donor.asn_sets[source];
        let index = self
            .asn_sets
            .iter()
            .position(|existing| Arc::ptr_eq(existing, set))
            .unwrap_or_else(|| {
                self.asn_sets.push(Arc::clone(set));
                self.asn_set_names
                    .push(donor.asn_set_names.get(source).cloned().flatten());
                self.asn_sets.len() - 1
            });
        SetId(u32::try_from(index).expect("set table fits u32"))
    }

    fn remap_paths(&mut self, donor: &CompiledChain, id: SetId) -> SetId {
        let source = id.0 as usize;
        let set = &donor.as_path_sets[source];
        let name = donor.as_path_set_names.get(source).and_then(Option::as_ref);
        // Aliases share the matcher but retain their own names for explain.
        let index = self
            .as_path_sets
            .iter()
            .zip(&self.as_path_set_names)
            .position(|(existing, label)| Arc::ptr_eq(existing, set) && label.as_ref() == name)
            .unwrap_or_else(|| {
                self.as_path_sets.push(Arc::clone(set));
                self.as_path_set_names.push(name.cloned());
                self.as_path_sets.len() - 1
            });
        SetId(u32::try_from(index).expect("set table fits u32"))
    }

    fn dataset_id(&mut self, slot: &DatasetSlot) -> DatasetId {
        let index = self
            .datasets
            .iter()
            .position(|existing| same_binding(existing, slot))
            .unwrap_or_else(|| {
                self.datasets.push(slot.clone());
                self.datasets.len() - 1
            });
        DatasetId(u32::try_from(index).expect("dataset table fits u32"))
    }

    fn regex_id(&mut self, regex: Arc<AsPathRegex>) -> RegexId {
        let index = self
            .as_path_regexes
            .iter()
            .position(|existing| Arc::ptr_eq(existing, &regex))
            .unwrap_or_else(|| {
                self.as_path_regexes.push(regex);
                self.as_path_regexes.len() - 1
            });
        RegexId(u32::try_from(index).expect("regex table fits u32"))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use rustbgpd_wire::{ExtendedCommunity, Ipv4Prefix, LargeCommunity, Prefix};

    use crate::engine::{
        NamedPolicy, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteContext,
        RouteModifications,
    };
    use crate::ir::{MatchExpr, PolicySource};
    use crate::rpol::RpolFile;
    use crate::sets::SetStore;

    const RPOL: &str = r#"
prefix-set customers { 10.10.0.0/16 ge 24 le 28 }

policy customer-in(peer_lp: u32) {
    term customer-routes {
        if route.prefix in customers { set local-pref peer_lp; accept }
    }
    term transit-guard {
        if route.as-path matches "_65010_" { reject }
    }
}

policy bogon-filter {
    term bogons { if route.prefix == 127.0.0.0/8 { reject } }
}
"#;

    fn ctx(prefix: Prefix, as_path_str: &str) -> RouteContext<'_> {
        RouteContext {
            prefix: Some(prefix),
            next_hop: None,
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str,
            as_path: None,
            as_path_len: 1,
            origin_asn: None,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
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

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len))
    }

    /// A TOML deny statement for 192.0.2.0/24, to mix into the chain.
    fn toml_deny_policy() -> NamedPolicy {
        NamedPolicy {
            name: Some("toml-deny".to_string()),
            policy: Policy {
                entries: vec![PolicyStatement {
                    prefix: Some(v4(192, 0, 2, 0, 24)),
                    ge: None,
                    le: None,
                    action: PolicyAction::Deny,
                    match_community: vec![],
                    match_as_path: None,
                    match_neighbor_set: None,
                    match_route_type: None,
                    match_evpn_route_type: None,
                    match_rpki_validation: None,
                    match_aspa_validation: None,
                    match_as_path_length_ge: None,
                    match_as_path_length_le: None,
                    match_local_pref_ge: None,
                    match_local_pref_le: None,
                    match_med_ge: None,
                    match_med_le: None,
                    match_next_hop: None,
                    modifications: RouteModifications::default(),
                }],
                default_action: PolicyAction::Permit,
            },
            rpol: None,
            honor_tail: false,
        }
    }

    /// Mixed TOML + monomorphized-rpol chain: the rpol member splices
    /// pre-compiled with its set/regex ids remapped into the merged
    /// chain tables, and evaluates with its instantiation argument.
    #[test]
    fn chain_splices_rpol_members_with_id_remap() {
        let file = RpolFile::parse(RPOL).expect("clean rpol");
        let mut store = SetStore::new();
        let customer = file
            .compile_policy("customer-in", &[200], &mut store)
            .expect("policy exists");
        let bogon = file
            .compile_policy("bogon-filter", &[], &mut store)
            .expect("policy exists");

        let chain = PolicyChain::from_named(vec![
            toml_deny_policy(),
            NamedPolicy::from_rpol("customer-in(200)".to_string(), Arc::new(customer)),
            NamedPolicy::from_rpol("bogon-filter".to_string(), Arc::new(bogon)),
        ]);
        let compiled = chain.compiled();
        assert_eq!(compiled.policies.len(), 3);
        assert_eq!(compiled.policies[0].source, PolicySource::Toml);
        assert_eq!(compiled.policies[1].source, PolicySource::Rpol);
        // Attribution uses the configured chain-reference name.
        assert_eq!(
            compiled.policies[1].name.as_deref(),
            Some("customer-in(200)")
        );
        // Both rpol members came from one file compiled through one
        // store: the (single) prefix set dedupes by Arc identity.
        assert_eq!(compiled.prefix_sets.len(), 1);
        assert_eq!(compiled.as_path_regexes.len(), 1);
        // The remapped PrefixInSet id must index the merged table.
        assert!(
            compiled.policies[1].terms[0]
                .guard
                .any_node(&|expr| matches!(expr, MatchExpr::PrefixInSet(id) if id.0 == 0))
        );

        // Evaluation end-to-end through the merged chain:
        // customer prefix → permit with the monomorphized local-pref.
        let (result, eval) = chain.evaluate_with_attribution(&ctx(v4(10, 10, 3, 0, 24), ""));
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(result.modifications.set_local_pref, Some(200));
        assert_eq!(
            eval.matched_policy.as_deref(),
            Some(crate::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
        );
        // Transit AS in the path → the rpol regex guard denies.
        let (result, eval) =
            chain.evaluate_with_attribution(&ctx(v4(203, 0, 113, 0, 24), "65010 65020"));
        assert_eq!(result.action, PolicyAction::Deny);
        assert_eq!(eval.matched_policy.as_deref(), Some("customer-in(200)"));
        // TOML member still denies its prefix first.
        let (result, eval) = chain.evaluate_with_attribution(&ctx(v4(192, 0, 2, 0, 24), ""));
        assert_eq!(result.action, PolicyAction::Deny);
        assert_eq!(eval.matched_policy.as_deref(), Some("toml-deny"));
    }

    /// Chain identity (the ADR-0076 planner diff) is compiled content:
    /// same source twice → equal; different instantiation or edited
    /// source → unequal.
    #[test]
    fn rpol_member_partial_eq_is_compiled_content() {
        let member = |source: &str, lp: u32| {
            let file = RpolFile::parse(source).expect("clean rpol");
            let mut store = SetStore::new();
            NamedPolicy::from_rpol(
                format!("customer-in({lp})"),
                Arc::new(
                    file.compile_policy("customer-in", &[lp], &mut store)
                        .expect("policy exists"),
                ),
            )
        };
        assert_eq!(member(RPOL, 200), member(RPOL, 200));
        assert_ne!(member(RPOL, 200), member(RPOL, 300));
        let edited = RPOL.replace("ge 24 le 28", "ge 24 le 32");
        assert_ne!(member(RPOL, 200), member(&edited, 200));
    }

    /// `requires_*` analyses see spliced rpol guards.
    #[test]
    fn requires_analyses_cover_rpol_members() {
        let file = RpolFile::parse(RPOL).expect("clean rpol");
        let mut store = SetStore::new();
        let customer = file
            .compile_policy("customer-in", &[200], &mut store)
            .expect("policy exists");
        let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "customer-in(200)".to_string(),
            Arc::new(customer),
        )]);
        assert!(chain.requires_as_path_string());
        assert!(!chain.requires_rpki_validation());

        let file = RpolFile::parse(
            "asn-set one { 1 }
             policy p { term t {
                 for a in one { if a == 1 && route.rpki == invalid { reject } }
                 accept
             } }",
        )
        .expect("clean rpol");
        let in_loop = file
            .compile_policy("p", &[], &mut store)
            .expect("policy exists");
        let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "p".to_string(),
            Arc::new(in_loop),
        )]);
        assert!(chain.requires_rpki_validation());
    }

    #[test]
    fn source_control_mutation_classifier_covers_literals_and_nested_variables() {
        let classifies = |modifications| {
            let mut named = toml_deny_policy();
            let statement = &mut named.policy.entries[0];
            statement.prefix = None;
            statement.action = PolicyAction::Permit;
            statement.modifications = modifications;
            PolicyChain::from_named(vec![named]).modifies_source_control_communities()
        };
        let large = LargeCommunity::new(65_000, 1, 2);
        for modifications in [
            RouteModifications {
                communities_add: vec![1],
                ..RouteModifications::default()
            },
            RouteModifications {
                communities_remove: vec![1],
                ..RouteModifications::default()
            },
            RouteModifications {
                large_communities_add: vec![large],
                ..RouteModifications::default()
            },
            RouteModifications {
                large_communities_remove: vec![large],
                ..RouteModifications::default()
            },
        ] {
            assert!(classifies(modifications));
        }
        assert!(!classifies(RouteModifications::default()));
        assert!(!classifies(RouteModifications {
            extended_communities_add: vec![ExtendedCommunity::new(1)],
            extended_communities_remove: vec![ExtendedCommunity::new(2)],
            ..RouteModifications::default()
        }));

        let file = RpolFile::parse(
            "asn-set one { 1 }
            policy p { term t {
                for outer in route.communities {
                    for ignored in one {
                        remove community outer;
                        add community outer
                    }
                }
                accept
            } }",
        )
        .expect("clean nested community-variable program");
        let mut store = SetStore::new();
        let compiled = file
            .compile_policy("p", &[], &mut store)
            .expect("policy exists");
        let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "p".to_string(),
            Arc::new(compiled),
        )]);
        assert!(chain.modifies_source_control_communities());
    }

    #[test]
    fn extended_community_mutation_classifier_covers_toml_and_rpol_forms() {
        let classifies = |modifications| {
            let mut named = toml_deny_policy();
            let statement = &mut named.policy.entries[0];
            statement.prefix = None;
            statement.action = PolicyAction::Permit;
            statement.modifications = modifications;
            PolicyChain::from_named(vec![named]).modifies_extended_communities()
        };
        let large = LargeCommunity::new(65_000, 1, 2);
        for modifications in [
            RouteModifications {
                extended_communities_add: vec![ExtendedCommunity::new(1)],
                ..RouteModifications::default()
            },
            RouteModifications {
                extended_communities_remove: vec![ExtendedCommunity::new(2)],
                ..RouteModifications::default()
            },
        ] {
            assert!(classifies(modifications));
        }
        assert!(!classifies(RouteModifications::default()));
        assert!(!classifies(RouteModifications {
            communities_add: vec![1],
            communities_remove: vec![2],
            large_communities_add: vec![large],
            large_communities_remove: vec![large],
            ..RouteModifications::default()
        }));

        for (source, expected) in [
            (
                "policy p { term t { remove ext-community *; accept } }",
                true,
            ),
            (
                "community-set s { RT:65001:100 }
                 policy p { term t { remove ext-community in s; accept } }",
                true,
            ),
            (
                "asn-set one { 1 }
                 policy p { term t {
                     for ignored in one { add ext-community RT:65001:200 }
                     accept
                 } }",
                true,
            ),
            (
                "policy p { term t { remove community *; remove large-community *:*:*; accept } }",
                false,
            ),
            (
                "community-set s { 65001:100 }
                 policy p { term t { remove community in s; accept } }",
                false,
            ),
        ] {
            let file = RpolFile::parse(source).expect("clean rpol program");
            let mut store = SetStore::new();
            let compiled = file
                .compile_policy("p", &[], &mut store)
                .expect("policy exists");
            let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
                "p".to_string(),
                Arc::new(compiled),
            )]);
            assert_eq!(chain.modifies_extended_communities(), expected, "{source}");
            // Every source here changes extended communities or the kinds
            // route-server control reads, never both.
            assert_eq!(
                chain.modifies_source_control_communities(),
                !expected,
                "{source}"
            );
        }
    }

    /// An rpol member's placeholder `policy` never reaches evaluation:
    /// a Deny-defaulted placeholder must not leak a deny.
    #[test]
    fn rpol_member_placeholder_policy_is_ignored() {
        let file = RpolFile::parse(RPOL).expect("clean rpol");
        let mut store = SetStore::new();
        let bogon = file
            .compile_policy("bogon-filter", &[], &mut store)
            .expect("policy exists");
        let mut member = NamedPolicy::from_rpol("bogon-filter".to_string(), Arc::new(bogon));
        member.policy = Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Deny,
        };
        let chain = PolicyChain::from_named(vec![member]);
        let (result, _) = chain.evaluate_with_attribution(&ctx(v4(10, 0, 0, 0, 24), ""));
        assert_eq!(result.action, PolicyAction::Permit);
    }
    #[test]
    fn chain_node_budget_exact_limit_and_one_over() {
        use super::{ChainNodeBudget, MAX_CHAIN_NODES};
        use crate::ir::{CompiledPolicy, MatchExpr, PolicySource, Term, TermAction};

        // One policy + one term + one action + one And + its leaves.
        let mut policy = CompiledPolicy {
            name: None,
            terms: vec![Term {
                name: None,
                guard: MatchExpr::And(vec![MatchExpr::True; MAX_CHAIN_NODES - 4]),
                action: TermAction::Deny,
            }],
            default_action: crate::PolicyAction::Permit,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations: 0,
        };
        ChainNodeBudget::default().add_policy(&policy).unwrap();
        let MatchExpr::And(children) = &mut policy.terms[0].guard else {
            unreachable!()
        };
        children.push(MatchExpr::True);
        assert!(
            ChainNodeBudget::default()
                .add_policy(&policy)
                .unwrap_err()
                .contains("MAX_CHAIN_NODES")
        );

        // Empty policies still consume overhead, including repeated members.
        policy.terms.clear();
        let mut budget = ChainNodeBudget {
            nodes: std::cell::Cell::new(1),
            ..ChainNodeBudget::default()
        };
        budget.add_policy(&policy).unwrap();
        assert!(budget.add_policy(&policy).is_err());
    }

    #[test]
    fn chain_node_budget_add_policy_enforces_prepend_bound() {
        use super::ChainNodeBudget;
        use crate::ir::{CompiledPolicy, PolicySource};

        let make = |prepend_bound| CompiledPolicy {
            name: None,
            terms: vec![],
            default_action: crate::PolicyAction::Permit,
            source: PolicySource::Rpol,
            prepend_bound,
            static_loop_iterations: 0,
        };
        let mut exact = ChainNodeBudget::default();
        exact.add_policy(&make(150)).unwrap();
        exact.add_policy(&make(105)).unwrap();

        let mut over = ChainNodeBudget::default();
        over.add_policy(&make(150)).unwrap();
        let err = over.add_policy(&make(106)).unwrap_err();
        assert!(err.contains("256") && err.contains("255"), "{err}");
    }

    #[test]
    fn chain_node_budget_nested_guards_values_and_loop_body() {
        use super::ChainNodeBudget;
        use crate::ir::{
            CompiledPolicy, ForEachNode, LoopSource, MatchExpr, PolicySource, Term, TermAction,
            ValueCmpNode, ValueCmpOp, ValueExpr,
        };

        let value = ValueExpr::Clamp(
            Box::new(ValueExpr::Min(
                Box::new(ValueExpr::Const(1)),
                Box::new(ValueExpr::Const(2)),
            )),
            Box::new(ValueExpr::Const(0)),
            Box::new(ValueExpr::Const(3)),
        ); // Six value nodes.
        let policy = CompiledPolicy {
            name: None,
            terms: vec![Term {
                name: None,
                guard: MatchExpr::Not(Box::new(MatchExpr::Or(vec![MatchExpr::ValueCmp(
                    Box::new(ValueCmpNode {
                        op: ValueCmpOp::Eq,
                        lhs: value.clone(),
                        rhs: ValueExpr::Const(0),
                    }),
                )]))), // Three guards + seven value nodes.
                action: TermAction::ForEach(Box::new(ForEachNode {
                    source: LoopSource::Communities,
                    slot: 0,
                    var: "c".into(),
                    body: vec![
                        Term {
                            name: None,
                            guard: MatchExpr::True,
                            action: TermAction::Bind {
                                slot: 1,
                                name: "v".into(),
                                expr: value.clone(),
                            },
                        },
                        Term {
                            name: None,
                            guard: MatchExpr::True,
                            action: TermAction::Continue(crate::RouteModifications {
                                set_local_pref_computed: Some(Arc::new(value.clone())),
                                set_med_computed: Some(Arc::new(value)),
                                ..Default::default()
                            }),
                        },
                    ],
                })),
            }],
            default_action: crate::PolicyAction::Permit,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations: 0,
        };
        // Policy 1 + outer term/action 2 + guard/value 10 + body (9 + 15).
        ChainNodeBudget {
            nodes: std::cell::Cell::new(37),
            ..ChainNodeBudget::default()
        }
        .add_policy(&policy)
        .unwrap();
        assert!(
            ChainNodeBudget {
                nodes: std::cell::Cell::new(36),
                ..ChainNodeBudget::default()
            }
            .add_policy(&policy)
            .is_err()
        );
    }

    /// The merged dataset table is bounded by the evaluation pin frame,
    /// counting each name/handle binding once across members.
    #[test]
    fn chain_budget_bounds_merged_dataset_bindings() {
        use super::ChainNodeBudget;
        use crate::datasets::{DatasetData, DatasetHandle, DatasetKind, MAX_UNIT_DATASETS};
        use crate::ir::{
            CompiledChain, CompiledPolicy, DatasetId, DatasetProbe, DatasetSlot, ForEachNode,
            LoopSource, MatchExpr, PolicySource, Term, TermAction,
        };
        use crate::sets::AsnSet;

        let slots: Vec<DatasetSlot> = (0..=MAX_UNIT_DATASETS)
            .map(|index| {
                let name = format!("d{index}");
                DatasetSlot {
                    handle: Arc::new(DatasetHandle::new(
                        &name,
                        DatasetKind::Asn,
                        DatasetData::Asn(AsnSet::new([64500])),
                    )),
                    name: name.into(),
                    kind: DatasetKind::Asn,
                }
            })
            .collect();
        let probe = |index: usize| {
            MatchExpr::Not(Box::new(MatchExpr::InDataset {
                probe: DatasetProbe::OriginAs,
                id: DatasetId(u32::try_from(index).unwrap()),
            }))
        };
        // Probes every slot, the last only inside a loop body; an unprobed
        // member keeps its slots in the donor table but no guard reads them.
        let build = |slots: &[DatasetSlot], probed: bool| {
            let mut chain = CompiledChain::empty();
            chain.datasets = slots.to_vec();
            if probed {
                let last = slots.len() - 1;
                chain.policies.push(CompiledPolicy {
                    name: None,
                    terms: vec![Term {
                        name: None,
                        guard: MatchExpr::And((0..last).map(probe).collect()),
                        action: TermAction::ForEach(Box::new(ForEachNode {
                            source: LoopSource::Communities,
                            slot: 0,
                            var: "c".into(),
                            body: vec![Term {
                                name: None,
                                guard: probe(last),
                                action: TermAction::Deny,
                            }],
                        })),
                    }],
                    default_action: PolicyAction::Permit,
                    source: PolicySource::Rpol,
                    prepend_bound: 0,
                    static_loop_iterations: 0,
                });
            }
            NamedPolicy::from_rpol("m".to_string(), Arc::new(chain))
        };
        let member = |slots: &[DatasetSlot]| build(slots, true);
        let charge = |members: &[NamedPolicy]| {
            let mut budget = ChainNodeBudget::default();
            members
                .iter()
                .try_for_each(|named| budget.add_named(named, &mut SetStore::new()))
        };

        let (first, second) = slots.split_at(9);
        let exact = [member(first), member(&second[..7]), member(first)];
        charge(&exact).expect("16 distinct bindings, one repeated member");
        let error = charge(&[member(first), member(second)]).unwrap_err();
        assert!(
            error.contains("references 17 datasets") && error.contains("MAX_UNIT_DATASETS (16)"),
            "{error}"
        );
        // Same name, different live handle: a second binding.
        let mut rebound = slots[0].clone();
        rebound.handle = Arc::new(DatasetHandle::new(
            "d0",
            DatasetKind::Asn,
            DatasetData::Asn(AsnSet::new([64500])),
        ));
        let mut fifteen = slots[1..MAX_UNIT_DATASETS].to_vec();
        fifteen.push(rebound);
        assert!(charge(&[member(&slots[..1]), member(&fifteen)]).is_err());
        // Unprobed donor slots are not chain bindings.
        charge(&[build(&slots[..16], false), member(&slots[16..])]).expect("one probed binding");
    }

    #[test]
    fn chain_budget_static_loop_iterations_limit_and_saturation() {
        use super::ChainNodeBudget;
        use crate::eval::MAX_EVAL_COST;
        use crate::ir::{CompiledPolicy, PolicySource};

        let make = |static_loop_iterations: u64| CompiledPolicy {
            name: None,
            terms: Vec::new(),
            default_action: PolicyAction::Permit,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations,
        };

        let mut exact = ChainNodeBudget::default();
        exact.add_policy(&make(MAX_EVAL_COST - 1)).unwrap();
        exact.add_policy(&make(1)).unwrap();
        let err = exact.add_policy(&make(1)).unwrap_err();
        assert!(err.contains("MAX_EVAL_COST"), "{err}");

        // Saturating addition must never wrap around u64::MAX back under the cap.
        let mut saturating = ChainNodeBudget::default();
        assert!(saturating.add_policy(&make(u64::MAX)).is_err());
        assert!(saturating.add_policy(&make(1)).is_err());
    }
}
