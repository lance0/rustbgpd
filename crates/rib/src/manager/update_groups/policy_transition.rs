use super::super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::payload::NewDenials;
use super::{
    BatchedMemberSupplement, BatchedTransitionCounters, BatchedTransitionInventory,
    CleanPolicyTransitionInventory, CleanPolicyTransitionInventoryBuilder, FastMap, GroupKey,
    GroupMembership, GroupRibOut, LargeCommunity, NextHopAction, PolicyAction, PolicyChain,
    PolicyTransitionGroupStart, Prefix, RibManager, Route, RuleClasses, RunnerUp, SlotChange,
    UpdateGroupClassification, classify_update_group, routes_equal, source_control_input,
};
use crate::PeerId;
use crate::manager::distribution::rs_control::{rs_control_projection, rs_control_route_tagged};
use crate::manager::{POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE, PolicyFilteredRouteKey};
use rustbgpd_wire::{Afi, Safi};
use std::collections::HashSet;
use tracing::info;

use crate::adj_rib_out::BucketCursor;
use crate::fast_hash::{AddrMap, FastSet, ShardedMap};
use crate::manager::POLICY_TRANSITION_ROUTE_SLICE;
use std::collections::{BTreeMap, BTreeSet};

/// One `None` arm of the clean-transition inventory walk. Every arm
/// degrades the WHOLE cohort back to the authoritative per-peer path,
/// so name the group pair and the term that fired: a degraded cohort
/// is otherwise indistinguishable in the log from one that never
/// qualified for the fast path at all.
fn inventory_degraded(source: usize, destination: usize, key: Option<(Prefix, u32)>, term: &str) {
    info!(
        source,
        destination,
        ?key,
        term,
        "clean transition inventory degraded"
    );
}

/// One destination entry's verdict in a clean-transition inventory walk.
enum InventoryEntry {
    Unchanged,
    /// Announced in the shared delta under its RFC 7947 control rule
    /// (`0` when neither side carries a control community).
    Changed {
        next_hop: Option<NextHopAction>,
        rule: u32,
    },
}

/// The change at one member's own slot, where the shared delta excludes it.
pub(super) enum OwnSlot<'a> {
    Same,
    /// The lane entry goes out unmodified.
    Announce(&'a RunnerUp),
    Withdraw,
    /// The member's control communities were resolved on both sides.
    Controlled(SlotChange),
}

/// What one destination row contributes to a shared policy move.
pub(super) struct BatchedRow<'a> {
    /// The source group stages the key too.
    pub(super) matched: bool,
    /// The row rides the shared delta, with `next_hop`.
    pub(super) changed: bool,
    pub(super) next_hop: Option<NextHopAction>,
    /// The ranked fallback list, or the entry it starts from, changed.
    pub(super) fallback_changed: bool,
    /// The slot of the row's own source.
    pub(super) own: OwnSlot<'a>,
}

/// The one rule for a row of a shared policy move, read from the two tables
/// alone, so that a walk may take rows in any order and take a row again.
pub(super) struct BatchedRowRule<'a> {
    pub(super) source: &'a GroupRibOut,
    pub(super) destination: &'a GroupRibOut,
    pub(super) rs_asns: &'a [u32],
    pub(super) rs_control: &'a dyn Fn(PeerId) -> Option<(u32, u32)>,
}

impl<'a> BatchedRowRule<'a> {
    fn attrs_tagged(&self, (communities, large): (&[u32], &[LargeCommunity])) -> bool {
        self.rs_asns
            .iter()
            .any(|&rs_asn| rs_control_route_tagged(communities, large, rs_asn))
    }

    fn route_tagged(&self, route: &Route) -> bool {
        self.attrs_tagged((route.communities(), route.large_communities()))
    }

    fn same_projection(
        &self,
        old: (&[u32], &[LargeCommunity]),
        new: (&[u32], &[LargeCommunity]),
    ) -> bool {
        rs_control_projection(old.0, old.1, self.rs_asns)
            == rs_control_projection(new.0, new.1, self.rs_asns)
    }

    /// The pre-commit backstop strips an OTC-blocked route from every
    /// emission; an emitted delta containing one cannot ride the
    /// shared payload, so its cohort degrades to the per-member path
    /// (which runs the backstop at its own seams).
    fn blocked(&self, route: &Route) -> bool {
        crate::manager::distribution::otc_egress_blocked(route, self.destination.local_role)
    }

    /// The control rule of a changed row, `0` for an untagged one. The walk
    /// sees at most `rows` rows.
    pub(super) fn class(&self, route: &Route, classes: &mut RuleClasses, rows: usize) -> u32 {
        let control = self
            .destination
            .source_control((route.prefix, route.path_id));
        let tagged = self.route_tagged(route) || self.attrs_tagged(control);
        classes.rule_for(tagged, control, self.rs_asns, rows)
    }

    /// Compare the destination's `route` with the source's row at its key,
    /// or refuse the shared move. A caller that already found a changed
    /// fallback list passes `fallback_known` to skip that comparison.
    pub(super) fn row(
        &self,
        route: &Route,
        fallback_known: bool,
    ) -> Result<BatchedRow<'a>, PacedFallbackCause> {
        let (source, destination, rs_asns) = (self.source, self.destination, self.rs_asns);
        let key = (route.prefix, route.path_id);
        let next_hop = destination.nh_override(key);
        let prior = source.table.get(&route.prefix, route.path_id);
        let changed = prior
            .is_none_or(|old| !routes_equal(old, route) || source.nh_override(key) != next_hop);
        let action_only = |old: Option<super::AdvEntry<'_>>, new: Option<super::AdvEntry<'_>>| {
            old.zip(new)
                .is_some_and(|(old, new)| old.nh != new.nh && routes_equal(old.route, new.route))
        };
        // Resolve both source exceptions too: a policy winner change can
        // replace an old lane with an equal Route but a different action.
        if prior.is_some_and(|old| changed && routes_equal(old, route))
            || [route.peer, prior.map_or(route.peer, |old| old.peer)]
                .into_iter()
                .any(|member| {
                    action_only(
                        source.adv_entry(member, &route.prefix, route.path_id),
                        destination.adv_entry(member, &route.prefix, route.path_id),
                    )
                })
        {
            return Err(PacedFallbackCause::InventoryRejected);
        }
        // Member verdicts come from the SOURCE control, so they hold
        // across the move only when both groups project it the same.
        if !rs_asns.is_empty()
            && prior.is_some()
            && !self.same_projection(source.source_control(key), destination.source_control(key))
        {
            return Err(PacedFallbackCause::RsControlChanged);
        }
        // An rs-control member whose winner is suppressed toward it holds
        // a fallback candidate; a policy that changes that list changes
        // the member's slot without touching the shared entries.
        // Only a member named by a suppression index can need this
        // correction. Check both indexes before reserving its delivery.
        let fallback_changed =
            !fallback_known && !rs_asns.is_empty() && source.per_client_best && {
                let old = source.rs_fallback.get(&route.prefix);
                let new = destination.rs_fallback.get(&route.prefix);
                !super::payload::rs_fallback_equal(old, new)
                    || (new.is_some() && prior.is_none_or(|old| old.peer != route.peer))
            };
        if changed && self.blocked(route) {
            return Err(PacedFallbackCause::InventoryRejected);
        }
        Ok(BatchedRow {
            matched: prior.is_some(),
            changed,
            next_hop,
            fallback_changed,
            own: self.own_slot(route, prior)?,
        })
    }

    /// Member-scoped correction for the slot's own source — the
    /// one member the shared exclusion silences at this key. Its
    /// wire held `adv_source(m)` (the source group's lane
    /// substitution when it also sourced the old winner, the old
    /// entry otherwise); its target is the destination lane's
    /// substitution or nothing (ADR-0126 Decision 4).
    fn own_slot(
        &self,
        route: &Route,
        prior: Option<&Route>,
    ) -> Result<OwnSlot<'a>, PacedFallbackCause> {
        let (source, destination, rs_asns) = (self.source, self.destination, self.rs_asns);
        let lane_new = destination.runner_up.get(&route.prefix);
        let prior_source = prior.map(|prior_route| prior_route.peer);
        let lane_old = source.runner_up.get(&route.prefix);
        // One member receives this row, so its own slots decide it when
        // control communities can suppress or rewrite the lane.
        let controlled = (source.per_client_best && !rs_asns.is_empty())
            .then(|| (self.rs_control)(route.peer))
            .flatten()
            .filter(|_| {
                source.rs_fallback.contains_key(&route.prefix)
                    || destination.rs_fallback.contains_key(&route.prefix)
                    || [lane_old, lane_new].into_iter().flatten().any(|entry| {
                        self.route_tagged(&entry.route)
                            || self.attrs_tagged(source_control_input(entry.source_attrs.as_ref()))
                    })
            });
        if let Some(rs) = controlled {
            if lane_new.is_some_and(|entry| self.blocked(&entry.route)) {
                return Err(PacedFallbackCause::InventoryRejected);
            }
            let key = (route.prefix, route.path_id);
            return Ok(OwnSlot::Controlled(
                destination.rs_slot_change(source, route.peer, key, rs),
            ));
        }
        let Some(entry) = lane_new else {
            // Over-withdraw-safe: emit whenever the source group
            // staged the key and the member's wire could hold
            // anything there (a displaced other-sourced entry — the
            // source-flip arm — or a retired substitution). A no-op
            // when the wire was already empty.
            let had_wire =
                prior.is_some() && (prior_source != Some(route.peer) || lane_old.is_some());
            return Ok(if had_wire {
                OwnSlot::Withdraw
            } else {
                OwnSlot::Same
            });
        };
        // Equal post-policy lanes can still prepend differently.
        // A prepend-only control has no ranked fallback list.
        let suppressed = prior_source == Some(route.peer)
            && lane_old.is_some_and(|prev| {
                routes_equal(&prev.route, &entry.route)
                    && prev.nh == entry.nh
                    && (rs_asns.is_empty()
                        || self.same_projection(
                            source
                                .source_control_for_route(&prev.route, prev.source_attrs.as_ref()),
                            destination.source_control_for_route(
                                &entry.route,
                                entry.source_attrs.as_ref(),
                            ),
                        ))
            });
        if suppressed {
            return Ok(OwnSlot::Same);
        }
        if self.blocked(&entry.route) {
            return Err(PacedFallbackCause::InventoryRejected);
        }
        Ok(OwnSlot::Announce(entry))
    }
}

/// The inventory term of a key whose source control communities differ
/// between the two groups: member verdicts may flip, so no shared delta can
/// carry it.
const RS_CONTROL_CHANGED: &str = "rs-control source changed";

/// The paced fallback cause of an inventory term.
fn degraded_cause(term: &str) -> PacedFallbackCause {
    if term == RS_CONTROL_CHANGED {
        PacedFallbackCause::RsControlChanged
    } else {
        PacedFallbackCause::InventoryRejected
    }
}

/// Single-best export sets the outbound path ID to zero. Denial history
/// instead identifies the *input* path, including a received Add-Path ID.
fn released_denial(
    old: &GroupRibOut,
    new: &GroupRibOut,
    route: &Route,
    loc: &crate::loc_rib::LocRib,
) -> bool {
    route.path_id == 0
        && !new.policy_filtered.contains_key(&route.prefix)
        && loc.get(&route.prefix).is_some_and(|best| {
            best.peer == route.peer
                && old.policy_filtered.get(&route.prefix).is_some_and(|paths| {
                    paths.len() == 1 && paths.get(&(best.peer, best.path_id)).is_some()
                })
        })
}

/// Each destination slot must replace a row from the same peer or release
/// that winner's exact denial. Only a replacement has a prior RS verdict.
/// With RS ASNs in play, both groups' SOURCE control communities must decide
/// the same verdicts (`Err` [`RS_CONTROL_CHANGED`]): an export-policy reload
/// never changes the source route, so every member keeps its verdict and the
/// shared delta needs only a per-member filter. A changed entry tagged on
/// EITHER side of policy for one of `rs_asns` is interned as a rule (see
/// [`RibManager::extend_clean_policy_transition_inventory`]).
fn inventory_entry(
    old: &GroupRibOut,
    new: &GroupRibOut,
    route: &Route,
    (rs_asns, classes): (&[u32], &mut RuleClasses),
    compare_actions: &mut bool,
    loc: &crate::loc_rib::LocRib,
    newly_permitted: &mut HashSet<Prefix>,
) -> Result<InventoryEntry, &'static str> {
    let key = (route.prefix, route.path_id);
    let source = (!rs_asns.is_empty()).then(|| new.source_control(key));
    let next_hop = new.nh_override(key);
    let mut action_only = false;
    if let Some(prior) = old.table.get(&route.prefix, route.path_id) {
        if prior.peer != route.peer {
            return Err("source flip");
        }
        if let Some((communities, large)) = source {
            let (old_communities, old_large) = old.source_control(key);
            if rs_control_projection(old_communities, old_large, rs_asns)
                != rs_control_projection(communities, large, rs_asns)
            {
                return Err(RS_CONTROL_CHANGED);
            }
        }
        if routes_equal(prior, route) {
            if old.nh_override(key) == next_hop {
                return Ok(InventoryEntry::Unchanged);
            }
            action_only = true;
        }
    } else {
        if !released_denial(old, new, route, loc) {
            return Err("source table drift");
        }
        if newly_permitted.len() >= POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE {
            return Err("too many released denials");
        }
        newly_permitted.insert(route.prefix);
    }
    let rule = source.map_or(0, |(communities, large)| {
        let tagged = rs_asns.iter().any(|&rs_asn| {
            rs_control_route_tagged(route.communities(), route.large_communities(), rs_asn)
                || rs_control_route_tagged(communities, large, rs_asn)
        });
        // At most one rule per destination row, plus the bounded dirty suffix
        // a prestaged reconciliation appends.
        let rows = new
            .table
            .len()
            .saturating_add(crate::manager::POLICY_TRANSITION_ROUTE_SLICE);
        classes.rule_for(tagged, (communities, large), rs_asns, rows)
    });
    // A receiver mask and RS variants both need the raw rule column. Never
    // combine them, in either visit order. Repair may leave this flag set
    // after removing the last action change; the sealed probe rechecks OLD.
    if (action_only || *compare_actions) && !classes.is_empty() {
        return Err("next-hop comparison with route-server rules");
    }
    *compare_actions |= action_only;
    Ok(InventoryEntry::Changed { next_hop, rule })
}

/// An absent first-write handle means the key was inserted after tracking began.
pub(in crate::manager) type InventoryLog = ShardedMap<(Prefix, u32), Option<u32>>;

/// The prestage walks slab slots in order but only some slots emit rows.
/// Record one mask and output offset per 64 slots to recover a row position
/// even when its table slot was subsequently removed or reused.
struct InventoryBlock {
    first_row: usize,
    emitted: u64,
}

/// A clean-transition inventory built outside the fence, right after the
/// unfenced destination prestage. From the walk's first slice on, both
/// groups log every key a table write touches
/// ([`GroupRibOut::inventory_log`]). The bounded walk clones owned route rows;
/// logged keys are reconciled against frozen tables during `BuildInventory`,
/// so slot reuse and subsequent churn cannot retain stale rows or proofs.
pub(in crate::manager) struct PrestagedTransitionInventory {
    source: usize,
    destination: usize,
    /// True only when the walk can also build the memberless table's RS index.
    pub(in crate::manager) memberless: bool,
    /// Every distinct RS ASN configured when the walk began; `rules` are
    /// relative to this set.
    rs_asns: Vec<u32>,
    /// Next destination slab slot to visit.
    cursor: usize,
    /// Later appends are dirty by construction and are reconciled at the fence.
    initial_slots: usize,
    complete: bool,
    /// Only while `BuildInventory` owns the fence. No group writes or seam
    /// admission can interleave with a partially repaired payload.
    repair: Option<Box<InventoryRepair>>,
    blocks: Vec<InventoryBlock>,
    newly_permitted: HashSet<Prefix>,
    /// Owned rows probed in bounded slices and reconciled before final sealing.
    pub(in crate::manager) announce: Vec<Route>,
    pub(in crate::manager) next_hop_override: Vec<Option<NextHopAction>>,
    /// The RFC 7947 control rule of each `announce` row, aligned with it.
    rules: Vec<u32>,
    classes: Box<RuleClasses>,
    pub(in crate::manager) compare_actions: bool,
    pub(in crate::manager) probe: Option<crate::manager::distribution::PrestagedTransitionProbe>,
    /// Keys failing a drift check as of their last visit.
    pub(in crate::manager) failed: ShardedMap<(Prefix, u32), &'static str>,
    /// The keys of `failed` whose term is [`RS_CONTROL_CHANGED`], so the
    /// fenced re-check finds the preferred cause without a scan.
    rs_control_failed: ShardedMap<(Prefix, u32), ()>,
}

impl PrestagedTransitionInventory {
    fn fail(&mut self, key: (Prefix, u32), term: &'static str) {
        // The walk visits each untouched key once; reconciliation clears its old failure first.
        self.failed.insert(key, term);
        if term == RS_CONTROL_CHANGED {
            self.rs_control_failed.insert(key, ());
        }
    }

    fn clear_failure(&mut self, key: (Prefix, u32)) {
        if self.failed.remove(&key) == Some(RS_CONTROL_CHANGED) {
            self.rs_control_failed.remove(&key);
        }
    }

    fn original_position(&self, slot: u32, key: (Prefix, u32)) -> Option<usize> {
        let slot = slot as usize;
        let block = self.blocks.get(slot / 64)?;
        let bit = 1_u64 << (slot % 64);
        if block.emitted & bit == 0 {
            return None;
        }
        let index = block.first_row + (block.emitted & (bit - 1)).count_ones() as usize;
        #[cfg(test)]
        crate::manager::slice_timing::record_work("fenced_compaction_visits", 1);
        let route = &self.announce[index];
        ((route.prefix, route.path_id) == key).then_some(index)
    }

    #[cfg(test)]
    pub(in crate::manager) fn repair_keys(&self) -> usize {
        self.repair.as_ref().map_or(0, |repair| repair.dirty_keys)
    }
}

/// Drain source-only keys first, then every destination write. This preserves
/// the first-write slot without building or sorting a union of the two logs.
struct InventoryRepair {
    logs: [InventoryLog; 2],
    cursors: [BucketCursor; 2],
    removals: BTreeSet<usize>,
    additions: BTreeMap<(Prefix, u32), (Option<NextHopAction>, u32)>,
    // Only needed for the bounded re-probe. Tail moves follow the row.
    changed: BTreeSet<usize>,
    growth: Option<PayloadGrowth>,
    prior_count: usize,
    dirty_keys: usize,
    touched_rows: usize,
    changed_rows: usize,
    started: std::time::Instant,
}

/// Net growth beyond the reserved suffix must not let `Vec::push` copy the
/// entire old payload in one poll. Move the aligned rows under the same cap.
type PayloadGrowth = std::iter::Zip<
    std::iter::Zip<std::vec::IntoIter<Route>, std::vec::IntoIter<Option<NextHopAction>>>,
    std::vec::IntoIter<u32>,
>;

impl InventoryRepair {
    fn new(logs: [InventoryLog; 2], prior_count: usize) -> Self {
        Self {
            logs,
            cursors: Default::default(),
            removals: BTreeSet::new(),
            additions: BTreeMap::new(),
            changed: BTreeSet::new(),
            growth: None,
            prior_count,
            dirty_keys: 0,
            touched_rows: 0,
            changed_rows: 0,
            started: std::time::Instant::now(),
        }
    }

    /// Precommit lag can leave a partial log, pending edits and both halves
    /// of a payload move. The inventory owns the already moved rows.
    fn retire_page(&mut self, budget: &mut usize) -> bool {
        if !crate::adj_rib_out::retire_owned_iter(&mut self.growth, budget, &mut || {}) {
            return false;
        }
        while *budget > 0 && self.removals.pop_last().is_some() {
            *budget -= 1;
        }
        while *budget > 0 && self.additions.pop_last().is_some() {
            *budget -= 1;
        }
        while *budget > 0 && self.changed.pop_last().is_some() {
            *budget -= 1;
        }
        self.removals.is_empty()
            && self.additions.is_empty()
            && self.changed.is_empty()
            && self
                .logs
                .iter_mut()
                .all(|log| retire_plain_shards(log, budget))
    }

    fn next_key(
        &mut self,
        new: &GroupRibOut,
        budget: &mut usize,
    ) -> Option<((Prefix, u32), Option<u32>)> {
        while let Some((key, _)) = self.cursors[0].next(&mut self.logs[0], budget) {
            if !self.logs[1].contains_key(&key) {
                return Some((key, new.table.handle(&key.0, key.1)));
            }
        }
        self.cursors[1].next(&mut self.logs[1], budget)
    }

    fn reconcile(
        &mut self,
        state: &mut PrestagedTransitionInventory,
        key: (Prefix, u32),
        slot: Option<u32>,
        old: &GroupRibOut,
        new: &GroupRibOut,
        loc: &crate::loc_rib::LocRib,
    ) {
        let position = slot.and_then(|slot| state.original_position(slot, key));
        self.dirty_keys += 1;
        self.touched_rows += usize::from(position.is_some());
        state.clear_failure(key);
        if let Some(route) = new.table.get(&key.0, key.1) {
            match inventory_entry(
                old,
                new,
                route,
                (&state.rs_asns, &mut state.classes),
                &mut state.compare_actions,
                loc,
                &mut state.newly_permitted,
            ) {
                Err(term) => state.fail(key, term),
                Ok(InventoryEntry::Unchanged) => {}
                Ok(InventoryEntry::Changed { next_hop, rule }) => {
                    self.changed_rows += 1;
                    if let Some(index) = position {
                        // Replacing the same key cannot invalidate a later
                        // original_position check, even on a recycled slot.
                        #[cfg(test)]
                        crate::manager::slice_timing::record_work("fenced_compaction_visits", 1);
                        state.announce[index] = route.clone();
                        state.next_hop_override[index] = next_hop;
                        state.rules[index] = rule;
                        if state.probe.is_some()
                            && self.changed_rows <= POLICY_TRANSITION_ROUTE_SLICE
                        {
                            self.changed.insert(index);
                        }
                    } else {
                        self.additions.insert(key, (next_hop, rule));
                    }
                    return;
                }
            }
        }
        if let Some(index) = position {
            self.removals.insert(index);
        }
    }

    fn compact(
        &mut self,
        state: &mut PrestagedTransitionInventory,
        new: &GroupRibOut,
        budget: &mut usize,
        mut checkpoint: impl FnMut(),
    ) -> Result<bool, PacedFallbackCause> {
        // Highest hole first: pending removals keep their original indices.
        while !self.removals.is_empty() {
            if *budget == 0 {
                return Ok(false);
            }
            *budget -= 1;
            checkpoint();
            let index = self.removals.pop_last().unwrap();
            let last = state.announce.len() - 1;
            #[cfg(test)]
            crate::manager::slice_timing::record_work(
                "fenced_compaction_visits",
                1 + usize::from(index != last),
            );
            state.announce.swap_remove(index);
            state.next_hop_override.swap_remove(index);
            state.rules.swap_remove(index);
            if let Some(probe) = &mut state.probe {
                probe.forget_length_at(index);
                probe.encoded_lengths.swap_remove(index);
                if self.changed.remove(&last) {
                    self.changed.insert(index);
                }
            }
        }
        let needed = state.announce.len() + self.additions.len();
        if self.growth.is_none()
            && (needed > state.announce.capacity()
                || needed > state.next_hop_override.capacity()
                || needed > state.rules.capacity())
        {
            let rows = std::mem::replace(&mut state.announce, Vec::with_capacity(needed));
            let hops = std::mem::replace(&mut state.next_hop_override, Vec::with_capacity(needed));
            let rules = std::mem::replace(&mut state.rules, Vec::with_capacity(needed));
            self.growth = Some(rows.into_iter().zip(hops).zip(rules));
        }
        if let Some(growth) = &mut self.growth {
            for ((route, hop), rule) in growth.by_ref().take(*budget) {
                *budget -= 1;
                checkpoint();
                #[cfg(test)]
                crate::manager::slice_timing::record_work("fenced_compaction_visits", 1);
                state.announce.push(route);
                state.next_hop_override.push(hop);
                state.rules.push(rule);
            }
            if growth.len() != 0 {
                return Ok(false);
            }
            self.growth = None;
        }
        while !self.additions.is_empty() {
            if *budget == 0 {
                return Ok(false);
            }
            *budget -= 1;
            checkpoint();
            let ((prefix, path), (next_hop, rule)) = self.additions.pop_first().unwrap();
            let route = new
                .table
                .get(&prefix, path)
                .ok_or(PacedFallbackCause::InventoryRejected)?;
            if let Some(probe) = &mut state.probe {
                self.changed.insert(state.announce.len());
                probe.encoded_lengths.push(0);
            }
            state.announce.push(route.clone());
            state.next_hop_override.push(next_hop);
            state.rules.push(rule);
        }
        Ok(true)
    }
}

/// Detached scratch from an evicted optional policy destination. The two
/// published groups stop recording writes at detach, before either can be
/// removed or recreated. The slot owner supplies one shared poll budget.
#[derive(Default)]
pub(in crate::manager) struct OptionalInventoryRetirement {
    unsent: Vec<Route>,
    pub(in crate::manager) staging: Option<Box<crate::manager::distribution::PrestageBuffers>>,
    inventory: Option<PrestagedTransitionInventory>,
    logs: [Option<InventoryLog>; 2],
}

impl OptionalInventoryRetirement {
    pub(in crate::manager) fn unsent(unsent: Vec<Route>) -> Self {
        Self {
            unsent,
            ..Self::default()
        }
    }

    pub(in crate::manager) fn retire_page(&mut self, budget: &mut usize) -> bool {
        if !retire_inventory_vec(&mut self.unsent, budget) {
            return false;
        }
        if let Some(staging) = &mut self.staging {
            if !staging.retire_page(budget) {
                return false;
            }
            self.staging = None;
        }
        let Some(inventory) = &mut self.inventory else {
            return true;
        };
        let PrestagedTransitionInventory {
            source: _,
            destination: _,
            memberless: _,
            rs_asns,
            cursor: _,
            initial_slots: _,
            complete: _,
            repair,
            blocks,
            newly_permitted: _,
            announce,
            next_hop_override,
            rules,
            classes,
            compare_actions: _,
            probe,
            failed,
            rs_control_failed,
        } = inventory;
        if let Some(pending) = repair {
            if !pending.retire_page(budget) || *budget == 0 {
                return false;
            }
            *budget -= 1;
            *repair = None;
        }
        if !retire_inventory_vec(announce, budget)
            || !retire_inventory_vec(next_hop_override, budget)
            || !retire_inventory_vec(rules, budget)
            || !classes.retire_page(budget)
            || !retire_inventory_vec(rs_asns, budget)
            || !retire_inventory_vec(blocks, budget)
        {
            return false;
        }
        if let Some(proof) = probe {
            if !retire_inventory_vec(&mut proof.encoded_lengths, budget)
                || !proof.retire_length_counts(budget)
                || *budget == 0
            {
                return false;
            }
            // Release the immutable encoder snapshot after its lengths.
            *budget -= 1;
            *probe = None;
        }
        if !retire_plain_shards(failed, budget) || !retire_plain_shards(rs_control_failed, budget) {
            return false;
        }
        for log in self.logs.iter_mut().flatten() {
            if !retire_plain_shards(log, budget) {
                return false;
            }
        }
        self.inventory = None;
        true
    }
}

/// Charge each owned row destructor and the backing allocation separately.
/// Plain buffers (next hops, RS ASNs, encoded lengths) need just the release.
pub(super) fn retire_inventory_vec<T>(items: &mut Vec<T>, budget: &mut usize) -> bool {
    if std::mem::needs_drop::<T>() {
        let count = items.len().min(*budget);
        items.truncate(items.len() - count);
        *budget -= count;
        if !items.is_empty() {
            return false;
        }
    }
    if std::mem::size_of::<T>() > 0 && items.capacity() > 0 {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        *items = Vec::new();
    }
    true
}

/// Both the change logs and the failed proofs contain only Copy
/// entries. Hashbrown drops such a table by freeing its allocation, without
/// iterating or clearing buckets. Only the fixed shard headers are inspected
/// here, even when a mostly empty shard retains a large allocation.
pub(super) fn retire_plain_shards<K: Copy, V: Copy>(
    map: &mut ShardedMap<K, V>,
    budget: &mut usize,
) -> bool {
    for shard in map.shards_mut() {
        if shard.allocation_size() == 0 {
            continue;
        }
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        *shard = crate::fast_hash::Shard::new();
    }
    if matches!(map, ShardedMap::Split(_)) {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        *map = ShardedMap::default();
    }
    true
}

/// What the fenced re-check made of a prestaged inventory.
pub(in crate::manager) enum PrestagedInventoryOutcome {
    /// Equal to a fenced full walk of the current tables.
    Ready(
        Box<CleanPolicyTransitionInventoryBuilder>,
        Option<crate::manager::distribution::PrestagedTransitionProbe>,
    ),
    /// A drift check fails on the current tables: degrade exactly as the
    /// fenced walk would, under the cause the fenced walk reports.
    Degraded(PacedFallbackCause),
    /// The prestaged walk cannot vouch for the current tables (none, for
    /// another pair, stopped at a failure that has since cleared, a group
    /// recreated, or an RS ASN outside the walk's set): run the fenced walk.
    Unusable(PacedFallbackCause),
}

/// Only a necessary condition. Pre-policy suppression can leave a key in
/// neither set, so the seal must also prove each change in both directions.
fn matching_counts(old: &GroupRibOut, new: &GroupRibOut) -> bool {
    old.table.len() + old.policy_filtered.len() == new.table.len() + new.policy_filtered.len()
        && old.table.len().abs_diff(new.table.len()) <= POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE
}

fn complete_delta(old: &GroupRibOut, new: &GroupRibOut, released: usize, denied: usize) -> bool {
    released + denied <= POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE
        && old.table.len() + released == new.table.len() + denied
}

pub(super) fn clean_inventory(group: &GroupRibOut) -> bool {
    // Per-client-best denials and runner-up substitutions have their own
    // receiver-specific semantics (ADR-0126 Decision 8).
    !group.per_client_best
        && group.dirty_members.is_empty()
        && group.tombstones.is_empty()
        && group.vpn_tombstones.is_empty()
        && group.table.vpn_len() == 0
        && group.vpn_policy_denied.is_empty()
        && group.otc_blocked.is_empty()
}

fn eligible_inventory_pair(old: &GroupRibOut, new: &GroupRibOut) -> bool {
    clean_inventory(old) && clean_inventory(new) && matching_counts(old, new)
}

/// A single-best group's denial has no advertised slot or inventory-log row.
/// Compare live identities before prestaging and again under the fence.
/// Labels are not part of the member's denial history. Commit accounts for
/// each denial under the destination's current label, less own-source rows.
fn clean_inventory_pair(
    old_group: &GroupRibOut,
    new_group: &GroupRibOut,
    loc: &crate::loc_rib::LocRib,
    mut record: impl FnMut(u32, PolicyFilteredRouteKey),
) -> Result<(), &'static str> {
    // Count ordered entries or physical hash buckets, including empty ones.
    const SCAN_LIMIT: usize = 16_384;
    const PATH_CAPACITY_LIMIT: usize = 64;
    if !eligible_inventory_pair(old_group, new_group) {
        return Err("advertised inventory or group state differs");
    }
    let old = &old_group.policy_filtered;
    let new = &new_group.policy_filtered;
    // Bound the OLD member history check independently of the shared walk.
    if old.len() > SCAN_LIMIT {
        return Err("denial proof exceeds scan limit");
    }
    if new.is_empty() {
        return Ok(());
    }
    let slots = |rows: &super::PolicyRows<_, _>| match rows {
        super::PolicyRows::Ordered(rows) => rows.len(),
        super::PolicyRows::Sharded(rows) => rows
            .shards()
            .iter()
            .map(hashbrown::HashTable::num_buckets)
            .sum(),
    };
    // A sparse destination can still prove an unchanged set by walking
    // the source. A changed set needs the actual NEW identities instead.
    let reverse = slots(new) > SCAN_LIMIT && old.len() == new.len();
    let (scan, lookup) = if reverse { (old, new) } else { (new, old) };
    if slots(scan) > SCAN_LIMIT {
        return Err("denial proof exceeds scan limit");
    }
    let mut denied = 0;
    for (prefix, paths) in scan.iter() {
        // Single-best staging replaces each prefix's complete bucket with
        // one fresh identity. PCB, which retains multiple paths, is excluded.
        if paths.len() != 1 {
            return Err("denial has multiple or missing identities");
        }
        if paths.capacity() > PATH_CAPACITY_LIMIT {
            return Err("denial path bucket exceeds scan limit");
        }
        let (key, _) = paths.iter().next().expect("one denial identity");
        #[cfg(test)]
        super::super::slice_timing::record_work("clean_denial_identity_probes", 1);
        if let Some(other) = lookup.get(prefix) {
            if other.len() != 1 || other.get(key).is_none() {
                return Err("denial identity differs");
            }
            continue;
        }
        if reverse || new_group.table.get(prefix, 0).is_some() {
            return Err("unmatched denial");
        }
        let &(source_peer, path_id) = key;
        let slot = old_group
            .table
            .handle(prefix, 0)
            .ok_or("missing old advertisement")?;
        if old_group
            .table
            .unicast_slot(slot as usize)
            .is_none_or(|route| route.peer != source_peer)
            || loc
                .get(prefix)
                .is_none_or(|best| (best.peer, best.path_id) != *key)
        {
            return Err("denied source or path changed");
        }
        denied += 1;
        if denied > POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE {
            return Err("too many new denials");
        }
        record(
            slot,
            PolicyFilteredRouteKey {
                prefix: *prefix,
                source_peer,
                path_id,
                target_peer: super::GROUP_FILTERED_PLACEHOLDER,
            },
        );
    }
    // An empty destination has no slab page on which to finish the proof.
    if new_group.table.is_empty() && !complete_delta(old_group, new_group, 0, denied) {
        return Err("unmatched old advertisement");
    }
    Ok(())
}

impl RibManager {
    /// Only the fenced walk and the seal retain the withdrawal identities.
    fn sealed_denials(&self, old: &GroupRibOut, new: &GroupRibOut) -> Option<NewDenials> {
        let mut denied = Vec::new();
        clean_inventory_pair(old, new, &self.loc_rib, |slot, key| {
            denied.push((slot, key));
        })
        .ok()?;
        Some(denied)
    }

    /// Validate a clean transition pair and capture the destination slab slot
    /// upper bound for bounded physical-slot inventory paging. Dirty state or
    /// private-family participation rejects the optimization before a member is
    /// moved or an envelope is emitted.
    pub(in crate::manager) fn begin_clean_policy_transition_inventory(
        &self,
        source: usize,
        destination: usize,
    ) -> Option<(usize, NewDenials)> {
        let old = self.group_ribs.get(&source)?;
        let new = self.group_ribs.get(&destination)?;
        let denied = self.sealed_denials(old, new)?;
        self.replacement_checkpoint(true);
        Some((new.table.unicast_slot_count(), denied))
    }

    /// Accumulate one bounded physical-slot slice of the destination slab,
    /// returning the number of live routes visited in `slots`. An unexplained withdrawal,
    /// source flip, or table drift rejects the complete optimized plan before
    /// emission, and so does a key whose SOURCE control communities
    /// (RFC 7947 §2.3.2) decide different verdicts for the cohort's RS ASNs
    /// (`rs_asns`) in the two groups. A changed key tagged on EITHER side of
    /// policy (the source residue drives per-target suppression and prepend
    /// even when policy strips the tag, and a policy-added tag needs the
    /// per-target scrub) rides the shared cohort under its interned rule: each
    /// member's verdict is the same before and after the reload, so the shared
    /// emit needs only the per-member rule exclusion, never a withdrawal.
    pub(in crate::manager) fn extend_clean_policy_transition_inventory(
        &self,
        source: usize,
        destination: usize,
        slots: std::ops::Range<usize>,
        slot_limit: usize,
        rs_asns: &[u32],
        inventory: &mut CleanPolicyTransitionInventoryBuilder,
    ) -> Result<usize, PacedFallbackCause> {
        let Some(old) = self.group_ribs.get(&source) else {
            inventory_degraded(source, destination, None, "source group missing");
            return Err(PacedFallbackCause::InventoryRejected);
        };
        let Some(new) = self.group_ribs.get(&destination) else {
            inventory_degraded(source, destination, None, "destination group missing");
            return Err(PacedFallbackCause::InventoryRejected);
        };
        // The pre-seal actor fence (`sealed_pair() == None`) guarantees that
        // neither group mutates during `BuildInventory`. Checking slot count
        // and live length here is defense in depth only: a balanced
        // withdraw+insert could reuse a visited LIFO slot with equal counts
        // if the fence were ever relaxed.
        if new.table.unicast_slot_count() != slot_limit || !matching_counts(old, new) {
            inventory_degraded(source, destination, None, "destination table drift");
            return Err(PacedFallbackCause::InventoryRejected);
        }
        self.replacement_checkpoint(true);
        // Fold permit counts per chunk keyed by borrowed labels, then merge
        // into the owned builder maps once: the per-route path used to clone
        // the `Option<String>` label twice per route, which dominated this
        // walk at reload-stall scale. The merge clones one label per
        // distinct (label) / (source, label) pair per chunk instead.
        let mut chunk_totals: FastMap<Option<&str>, u64> = FastMap::default();
        let mut chunk_by_source: AddrMap<PeerId, FastMap<Option<&str>, u64>> = AddrMap::default();
        // Run-length fold for the permit counters: tables interleave far
        // fewer (source, label) flips than routes (contiguous prefix blocks
        // from one source are the common shape), so accumulate runs and
        // touch the maps once per flip instead of twice per route.
        let mut fold = |peer, label, count| {
            *chunk_totals.entry(label).or_default() += count;
            let by_source = chunk_by_source.entry(peer).or_default();
            *by_source.entry(label).or_default() += count;
        };
        let mut run: Option<(PeerId, Option<&str>, u64)> = None;
        let mut live_seen = 0usize;
        let last_page = slots.end == slot_limit;
        for slot in slots {
            self.replacement_checkpoint_at("shared_inventory", false);
            let Some(route) = new.table.unicast_slot(slot) else {
                continue;
            };
            live_seen += 1;
            let key = (route.prefix, route.path_id);
            match inventory_entry(
                old,
                new,
                route,
                (rs_asns, &mut inventory.classes),
                &mut inventory.compare_actions,
                &self.loc_rib,
                &mut inventory.newly_permitted,
            ) {
                Err(term) => {
                    inventory_degraded(source, destination, Some(key), term);
                    return Err(degraded_cause(term));
                }
                Ok(InventoryEntry::Unchanged) => {}
                Ok(InventoryEntry::Changed { next_hop, rule }) => {
                    if inventory.announce.capacity() == 0 {
                        inventory
                            .reserve_rows(new.table.len(), || self.replacement_checkpoint(true));
                    }
                    inventory.announce.push(route.clone());
                    inventory.next_hop_override.push(next_hop);
                    inventory.rules.push(rule);
                }
            }

            let label = new.permit_policy_label.as_deref();
            run = Some(match run {
                Some((peer, run_label, count)) if peer == route.peer && run_label == label => {
                    (peer, run_label, count + 1)
                }
                Some((peer, run_label, count)) => {
                    fold(peer, run_label, count);
                    (route.peer, label, 1)
                }
                None => (route.peer, label, 1),
            });
        }
        let released = inventory.newly_permitted.len();
        let denied = inventory.newly_denied.len();
        if last_page && !complete_delta(old, new, released, denied) {
            inventory_degraded(source, destination, None, "unmatched old advertisement");
            return Err(PacedFallbackCause::InventoryRejected);
        }
        #[cfg(test)]
        if live_seen > 0 {
            crate::manager::slice_timing::record_work("fenced_inventory_rows", live_seen);
        }
        if let Some((peer, run_label, count)) = run {
            fold(peer, run_label, count);
        }
        for (label, count) in chunk_totals {
            self.replacement_checkpoint(false);
            *inventory
                .permit_totals
                .entry(label.map(str::to_owned))
                .or_default() += count;
        }
        for (peer, counts) in chunk_by_source {
            self.replacement_checkpoint(false);
            let by_source = inventory.permit_by_source.entry(peer).or_default();
            for (label, count) in counts {
                self.replacement_checkpoint(false);
                *by_source.entry(label.map(str::to_owned)).or_default() += count;
            }
        }
        self.replacement_checkpoint(true);
        Ok(live_seen)
    }

    /// Start the unfenced inventory walk for a just-prestaged destination.
    /// Skipped (the fence then walks as before) unless both groups exist
    /// and are clean now; the fenced re-check repeats every pair predicate.
    pub(in crate::manager) fn begin_prestaged_transition_inventory(
        &mut self,
        source: usize,
        destination: usize,
    ) {
        self.retire_prestaged_transition_inventory();
        let (Some(old), Some(new)) = (
            self.group_ribs.get(&source),
            self.group_ribs.get(&destination),
        ) else {
            return;
        };
        if source == destination
            || clean_inventory_pair(old, new, &self.loc_rib, |_, _| {}).is_err()
        {
            return;
        }
        let initial_slots = new.table.unicast_slot_count();
        let memberless = new.members.is_empty();
        let mut rs_asns = self.peer_rs_control.values().copied().collect::<Vec<_>>();
        rs_asns.sort_unstable();
        rs_asns.dedup();
        for gid in [source, destination] {
            if let Some(group) = self.group_ribs.get_mut(&gid) {
                group.inventory_log = Some(ShardedMap::default());
            }
        }
        // With any rs-control peer configured, the walk also builds the
        // memberless destination's control index, so its first rs-control
        // member does not build it under the fence.
        if memberless && !rs_asns.is_empty() {
            let readiness = &self.replacement_readiness;
            if let Some(group) = self.group_ribs.get_mut(&destination)
                && group.rs_members.is_empty()
            {
                group.begin_prestaged_rs_index(&mut || {
                    crate::manager::checkpoint_with_summary_reader(readiness, None, false, None);
                });
            }
        }
        self.prestaged_inventory = Some(PrestagedTransitionInventory {
            source,
            destination,
            memberless,
            rs_asns,
            cursor: 0,
            initial_slots,
            complete: false,
            repair: None,
            blocks: Vec::with_capacity(initial_slots.div_ceil(64)),
            newly_permitted: HashSet::new(),
            announce: Vec::new(),
            next_hop_override: Vec::new(),
            rules: Vec::new(),
            classes: Box::default(),
            compare_actions: false,
            probe: None,
            failed: ShardedMap::default(),
            rs_control_failed: ShardedMap::default(),
        });
    }

    /// Walk one bounded slice of destination slab slots into the prestaged
    /// inventory. Returns `true` once no walk remains (finished, never
    /// begun, or abandoned because a group disappeared).
    pub(in crate::manager) fn extend_prestaged_transition_inventory(&mut self) -> bool {
        let Some(mut prestaged) = self.prestaged_inventory.take() else {
            return true;
        };
        let start = prestaged.cursor;
        let Some(complete) = self.walk_prestaged_transition_slice(&mut prestaged) else {
            self.note_paced_fallback(
                PacedJob::DestinationPrestage,
                PacedFallbackCause::GroupChanged,
                None,
            );
            self.prestaged_inventory = Some(prestaged);
            self.retire_prestaged_transition_inventory();
            return true;
        };
        if prestaged.memberless && !prestaged.rs_asns.is_empty() {
            let readiness = &self.replacement_readiness;
            if let Some(group) = self.group_ribs.get_mut(&prestaged.destination)
                && group.rs_members.is_empty()
            {
                group.index_prestaged_rs_slots(start..prestaged.cursor, &mut || {
                    crate::manager::checkpoint_with_summary_reader(
                        readiness,
                        Some("shared_inventory"),
                        false,
                        None,
                    );
                });
            }
        }
        prestaged.complete = complete;
        self.prestaged_inventory = Some(prestaged);
        complete
    }

    /// `None` when a group disappeared or was recreated (its key log is
    /// gone), else whether the walk reached the last original slab slot.
    fn walk_prestaged_transition_slice(
        &self,
        prestaged: &mut PrestagedTransitionInventory,
    ) -> Option<bool> {
        let old = self.group_ribs.get(&prestaged.source)?;
        let new = self.group_ribs.get(&prestaged.destination)?;
        old.inventory_log.as_ref()?;
        let destination_writes = new.inventory_log.as_ref()?;
        let changed = (!destination_writes.is_empty()).then_some(destination_writes);
        let end = crate::manager::policy_transition_slice_end(
            prestaged.cursor,
            prestaged.initial_slots,
            crate::manager::POLICY_TRANSITION_ROUTE_SLICE,
        );
        #[cfg(test)]
        crate::manager::slice_timing::record_work(
            "prepared_inventory_slots",
            end - prestaged.cursor,
        );
        for slot in prestaged.cursor..end {
            self.replacement_checkpoint_at("shared_inventory", false);
            if slot.is_multiple_of(64) {
                prestaged.blocks.push(InventoryBlock {
                    first_row: prestaged.announce.len(),
                    emitted: 0,
                });
            }
            let Some(route) = new.table.unicast_slot(slot) else {
                continue;
            };
            let key = (route.prefix, route.path_id);
            // Its first pre-write slot is the only place an old row might
            // have been staged. Re-evaluate this key once at the fence.
            if changed.is_some_and(|writes| writes.contains_key(&key)) {
                continue;
            }
            match inventory_entry(
                old,
                new,
                route,
                (&prestaged.rs_asns, &mut prestaged.classes),
                &mut prestaged.compare_actions,
                &self.loc_rib,
                &mut prestaged.newly_permitted,
            ) {
                Err(term) => {
                    prestaged.fail(key, term);
                    // Stop at this key. The fence rechecks it, and walks the
                    // tables afresh if churn has cleared the failure.
                    prestaged.cursor = slot + 1;
                    return Some(prestaged.cursor == prestaged.initial_slots);
                }
                Ok(InventoryEntry::Unchanged) => {}
                Ok(InventoryEntry::Changed { next_hop, rule }) => {
                    if prestaged.announce.capacity() == 0 {
                        // Reserve the retained proof's bounded dirty suffix
                        // while unfenced, before reconciliation can append it.
                        let capacity = new
                            .table
                            .len()
                            .saturating_add(crate::manager::POLICY_TRANSITION_ROUTE_SLICE);
                        self.replacement_checkpoint(true);
                        prestaged.announce.reserve_exact(capacity);
                        self.replacement_checkpoint(true);
                        prestaged.next_hop_override.reserve_exact(capacity);
                        self.replacement_checkpoint(true);
                        prestaged.rules.reserve_exact(capacity);
                        self.replacement_checkpoint(true);
                    }
                    prestaged.blocks[slot / 64].emitted |= 1 << (slot % 64);
                    prestaged.announce.push(route.clone());
                    prestaged.next_hop_override.push(next_hop);
                    prestaged.rules.push(rule);
                }
            }
        }
        prestaged.cursor = end;
        Some(end == prestaged.initial_slots)
    }

    /// Drive the same fenced pages to completion for direct inventory oracles.
    #[cfg(test)]
    pub(in crate::manager) fn take_prestaged_transition_inventory(
        &mut self,
        source: usize,
        destination: usize,
        rs_asns: &[u32],
    ) -> PrestagedInventoryOutcome {
        loop {
            if let Some(outcome) =
                self.poll_prestaged_transition_inventory(source, destination, rs_asns)
            {
                return outcome;
            }
        }
    }

    /// `None` parks `BuildInventory` with both logs detached. The actor still
    /// owns the unsealed fence, so neither table can change between pages.
    pub(in crate::manager) fn poll_prestaged_transition_inventory(
        &mut self,
        source: usize,
        destination: usize,
        rs_asns: &[u32],
    ) -> Option<PrestagedInventoryOutcome> {
        use PrestagedInventoryOutcome::{Ready, Unusable};
        let OptionalInventoryRetirement {
            inventory, logs, ..
        } = self.take_optional_inventory_retirement();
        let Some(mut state) = inventory else {
            return Some(Unusable(PacedFallbackCause::InventoryMissing));
        };
        let outcome = if (state.source, state.destination) != (source, destination) {
            Some(Unusable(PacedFallbackCause::InventoryIncomplete))
        } else if let Some(repair) = state.repair.take() {
            self.repair_inventory_page(&mut state, repair)
        } else if logs.iter().any(Option::is_none)
            || !rs_asns
                .iter()
                .all(|asn| state.rs_asns.binary_search(asn).is_ok())
        {
            Some(Unusable(PacedFallbackCause::InventoryIncomplete))
        } else if !state.complete {
            // A stopped walk answers from its failed row alone.
            Some(self.recheck_prestaged_transition_inventory(&mut state))
        } else {
            let started = std::time::Instant::now();
            let logs = logs.map(Option::unwrap);
            let prior_count = state.announce.len();
            if let Some(mut probe) = state
                .probe
                .take_if(|p| p.cursor != prior_count || p.encoded_lengths.len() != prior_count)
            {
                self.note_paced_fallback(
                    PacedJob::PolicyInventory,
                    PacedFallbackCause::ProofState,
                    None,
                );
                probe.retire_with(&mut || self.replacement_checkpoint(false));
            }
            if logs.iter().all(ShardedMap::is_empty) {
                tracing::debug!(
                    target: "rustbgpd_rib::clean_export_probe",
                    path = "unchanged", dirty_keys = 0, touched_rows = 0, changed_rows = 0,
                    proof_retained = state.probe.is_some(), elapsed_us = started.elapsed().as_micros(),
                    "clean policy transition prestaged payload reconciled"
                );
                Some(self.recheck_prestaged_transition_inventory(&mut state))
            } else if !eligible_inventory_pair(
                &self.group_ribs[&source],
                &self.group_ribs[&destination],
            ) {
                // Both logs came from live groups. Repair changes only the
                // payload, not the frozen counts. Leave the denial walk to seal.
                Some(PrestagedInventoryOutcome::Degraded(
                    PacedFallbackCause::InventoryRejected,
                ))
            } else {
                // A replacement may precede the release it displaces by many
                // pages. Invalidate all dirty releases before consuming either
                // log. Only the bounded release set is scanned, not the logs.
                state
                    .newly_permitted
                    .retain(|prefix| !logs.iter().any(|log| log.contains_key(&(*prefix, 0))));
                self.repair_inventory_page(
                    &mut state,
                    Box::new(InventoryRepair::new(logs, prior_count)),
                )
            }
        };
        let seal =
            matches!(outcome, Some(Ready(..))) && state.memberless && !state.rs_asns.is_empty();
        self.prestaged_inventory = Some(state);
        // A rejected pair goes straight to discard_uncommitted_transition.
        // Leave the payload with its destination for paged retirement.
        if matches!(outcome, Some(Ready(..) | Unusable(_))) {
            self.retire_prestaged_transition_inventory();
            if seal
                && let Some(group) = self.group_ribs.get_mut(&destination)
                && group.members.is_empty()
                && group.rs_members.is_empty()
            {
                group.seal_prestaged_rs_index(&[], &mut || {});
            }
        }
        outcome
    }

    fn repair_inventory_page(
        &mut self,
        state: &mut PrestagedTransitionInventory,
        mut repair: Box<InventoryRepair>,
    ) -> Option<PrestagedInventoryOutcome> {
        let mut budget = POLICY_TRANSITION_ROUTE_SLICE;
        let (source, destination) = (state.source, state.destination);
        if !self.group_ribs.contains_key(&source) || !self.group_ribs.contains_key(&destination) {
            state.repair = Some(repair);
            return Some(PrestagedInventoryOutcome::Degraded(
                PacedFallbackCause::GroupChanged,
            ));
        }
        let index = state.memberless && !state.rs_asns.is_empty();
        // The pair is frozen for this poll. Checkpoints serve reads only.
        while let Some((key, slot)) = repair.next_key(&self.group_ribs[&destination], &mut budget) {
            self.replacement_checkpoint(false);
            repair.reconcile(
                state,
                key,
                slot,
                &self.group_ribs[&source],
                &self.group_ribs[&destination],
                &self.loc_rib,
            );
            if index
                && let Some(group) = self.group_ribs.get_mut(&destination)
                && group.members.is_empty()
                && group.rs_members.is_empty()
                && group.rs_index_proof != Some(super::RsIndexProof::Founder)
            {
                group.reindex_rs_keys(&[key], &mut || {});
            }
        }
        if repair.logs.iter().any(|log| !log.is_empty()) {
            state.repair = Some(repair);
            return None;
        }
        let checkpoint = || self.replacement_checkpoint(false);
        // The initial proof reserves one re-probe slice of spare lengths.
        // Never let a shorter buffer copy the full proof on an addition.
        if let Some(mut probe) = state.probe.take_if(|proof| {
            repair.changed_rows > POLICY_TRANSITION_ROUTE_SLICE
                || proof.encoded_lengths.len() - repair.removals.len() + repair.additions.len()
                    > proof.encoded_lengths.capacity()
        }) {
            self.note_paced_fallback(
                PacedJob::PolicyInventory,
                PacedFallbackCause::DirtyProofRetired,
                None,
            );
            probe.retire_with(&mut &checkpoint);
        }
        match repair.compact(
            state,
            &self.group_ribs[&destination],
            &mut budget,
            checkpoint,
        ) {
            Ok(true) => {}
            Ok(false) => {
                state.repair = Some(repair);
                return None;
            }
            Err(cause) => {
                state.repair = Some(repair);
                return Some(PrestagedInventoryOutcome::Degraded(cause));
            }
        }
        if let Some(mut probe) = state.probe.take_if(|probe| {
            probe.cursor = state.announce.len();
            let positions = repair.changed.iter().copied().collect::<Vec<_>>();
            !crate::manager::distribution::reprobe_prestaged_transition_rows(
                &state.announce,
                &state.next_hop_override,
                probe,
                &positions,
                &mut &checkpoint,
            )
        }) {
            self.note_paced_fallback(
                PacedJob::PolicyInventory,
                PacedFallbackCause::DirtyProofRetired,
                None,
            );
            probe.retire_with(&mut &checkpoint);
        }
        let path = if repair.prior_count == state.announce.len() {
            "patch"
        } else {
            "resize"
        };
        tracing::debug!(
            target: "rustbgpd_rib::clean_export_probe",
            path, dirty_keys = repair.dirty_keys, touched_rows = repair.touched_rows,
            changed_rows = repair.changed_rows, proof_retained = state.probe.is_some(),
            elapsed_us = repair.started.elapsed().as_micros(),
            "clean policy transition prestaged payload reconciled"
        );
        Some(self.recheck_prestaged_transition_inventory(state))
    }

    fn recheck_prestaged_transition_inventory(
        &self,
        prestaged: &mut PrestagedTransitionInventory,
    ) -> PrestagedInventoryOutcome {
        let (source, destination) = (prestaged.source, prestaged.destination);
        let (Some(old), Some(new)) = (
            self.group_ribs.get(&source),
            self.group_ribs.get(&destination),
        ) else {
            return PrestagedInventoryOutcome::Degraded(PacedFallbackCause::InventoryRejected);
        };
        let Some(newly_denied) = self.sealed_denials(old, new) else {
            return PrestagedInventoryOutcome::Degraded(PacedFallbackCause::InventoryRejected);
        };
        if !prestaged.complete {
            // The walk stopped at its first failure. While that key still
            // fails, it refutes the pair without the rows behind it.
            let key = prestaged.failed.keys().next().copied();
            let term = key.and_then(|(prefix, path_id)| {
                let route = new.table.get(&prefix, path_id)?;
                inventory_entry(
                    old,
                    new,
                    route,
                    (&prestaged.rs_asns, &mut prestaged.classes),
                    &mut prestaged.compare_actions,
                    &self.loc_rib,
                    &mut HashSet::new(),
                )
                .err()
            });
            return match term {
                Some(term) => {
                    inventory_degraded(source, destination, key, term);
                    PrestagedInventoryOutcome::Degraded(degraded_cause(term))
                }
                None => {
                    PrestagedInventoryOutcome::Unusable(PacedFallbackCause::InventoryIncomplete)
                }
            };
        }
        let checkpoint = || {
            self.replacement_checkpoint_at("shared_inventory", false);
        };
        // A denied-only write need not touch either advertised slot. Recheck
        // the released identities (at most one production slice) at the seal.
        // Every other destination row matched an old slot. The new denials
        // name distinct old slots absent there, so equality proves coverage
        // without a reverse scan, even when a swap leaves the sizes equal.
        if !complete_delta(
            old,
            new,
            prestaged.newly_permitted.len(),
            newly_denied.len(),
        ) || !prestaged.newly_permitted.iter().all(|prefix| {
            checkpoint();
            old.table.get(prefix, 0).is_none()
                && new
                    .table
                    .get(prefix, 0)
                    .is_some_and(|route| released_denial(old, new, route, &self.loc_rib))
        }) {
            return PrestagedInventoryOutcome::Degraded(PacedFallbackCause::InventoryRejected);
        }
        // Prefer the dedicated cause: any changed source control set blocks
        // the shared delta whatever else drifted.
        let failed = prestaged
            .rs_control_failed
            .keys()
            .next()
            .map(|&key| (key, RS_CONTROL_CHANGED))
            .or_else(|| {
                prestaged
                    .failed
                    .iter()
                    .next()
                    .map(|(&key, &term)| (key, term))
            });
        if let Some((key, term)) = failed {
            inventory_degraded(source, destination, Some(key), term);
            return PrestagedInventoryOutcome::Degraded(degraded_cause(term));
        }
        // A repair can remove a failed key without removing its interned
        // rule. The rule column still cannot serve both purposes.
        if prestaged.compare_actions && !prestaged.classes.is_empty() {
            return PrestagedInventoryOutcome::Degraded(PacedFallbackCause::InventoryRejected);
        }
        // Rules are relative to the walk's ASN superset, which covers the
        // cohort's own ASNs: every verdict the cohort needs reads them.
        let mut inventory = CleanPolicyTransitionInventoryBuilder {
            newly_permitted: std::mem::take(&mut prestaged.newly_permitted),
            newly_denied,
            announce: std::mem::take(&mut prestaged.announce),
            next_hop_override: std::mem::take(&mut prestaged.next_hop_override),
            rules: std::mem::take(&mut prestaged.rules),
            classes: std::mem::take(&mut prestaged.classes),
            compare_actions: prestaged.compare_actions,
            ..CleanPolicyTransitionInventoryBuilder::default()
        };
        // Permit counts: one per staged entry under the group-uniform
        // label, so `source_counts` already holds the per-source fold
        // (VPN slots are empty: `clean_inventory_pair` proved it).
        let label = new.permit_policy_label.as_deref().map(str::to_owned);
        let mut total = 0;
        for (&peer, counts) in &new.source_counts {
            checkpoint();
            let count = u64::try_from(counts[0] + counts[1]).unwrap_or(u64::MAX);
            if count > 0 {
                total += count;
                inventory
                    .permit_by_source
                    .entry(peer)
                    .or_default()
                    .insert(label.clone(), count);
            }
        }
        if total > 0 {
            inventory.permit_totals.insert(label, total);
        }
        PrestagedInventoryOutcome::Ready(Box::new(inventory), prestaged.probe.take())
    }

    pub(in crate::manager) fn take_destination_inventory_retirement(
        &mut self,
        gid: usize,
    ) -> Option<OptionalInventoryRetirement> {
        if self
            .prestaged_inventory
            .as_ref()
            .is_some_and(|state| state.destination == gid)
        {
            Some(self.take_optional_inventory_retirement())
        } else {
            None
        }
    }

    /// Transfer a completed or partial optional inventory to its retiring
    /// slot. A missing group has already released its own log.
    pub(in crate::manager) fn take_optional_inventory_retirement(
        &mut self,
    ) -> OptionalInventoryRetirement {
        let inventory = self.prestaged_inventory.take();
        let logs = match &inventory {
            Some(state) => [state.source, state.destination].map(|gid| {
                self.group_ribs
                    .get_mut(&gid)
                    .and_then(|group| group.inventory_log.take())
            }),
            None => [None, None],
        };
        OptionalInventoryRetirement {
            inventory,
            logs,
            staging: None,
            unsent: Vec::new(),
        }
    }

    /// Both a lagged repair and a rejected seal still own the saved rows.
    /// Retire them with the abandoned preparation, even after compaction.
    pub(in crate::manager) fn discard_transition_inventory(&mut self, created: &mut Option<usize>) {
        if let Some(state) = &self.prestaged_inventory {
            let gid = state.destination;
            if !state.memberless {
                self.retire_borrowed_destination_inventory();
                return;
            }
            if *created == Some(gid)
                && self
                    .group_ribs
                    .get(&gid)
                    .is_some_and(|g| g.members.is_empty() && g.retires_in_pages())
                && self.first_group_build.is_none()
                && !self.optional_destination_retirement_active()
            {
                self.retire_cancelled_optional_destination(gid, None);
                *created = None;
                return;
            }
        }
        self.retire_prestaged_transition_inventory();
    }

    /// Drop any prestaged inventory and stop its groups' key logs. Every
    /// path that retires or hands off a prepared destination calls this.
    pub(in crate::manager) fn retire_prestaged_transition_inventory(&mut self) {
        if let Some(group) = self
            .prestaged_inventory
            .as_ref()
            .filter(|state| state.memberless)
            .and_then(|state| self.group_ribs.get_mut(&state.destination))
        {
            group.invalidate_prestaged_rs_index();
        }
        let OptionalInventoryRetirement {
            inventory, logs, ..
        } = self.take_optional_inventory_retirement();
        let Some(mut prestaged) = inventory else {
            return;
        };
        if let Some(mut repair) = prestaged.repair.take() {
            while !repair.retire_page(&mut 1) {
                self.replacement_checkpoint(false);
            }
        }
        // As in retire_plain_shards, these maps have no entry destructors.
        // Draining a sparse proof would visit its buckets inside the fence.
        drop((
            logs,
            prestaged.failed,
            prestaged.rs_control_failed,
            prestaged.blocks,
        ));
        prestaged
            .classes
            .retire_with(&mut || self.replacement_checkpoint(false));
        crate::manager::retire_vec(&mut prestaged.rules, &mut || {
            self.replacement_checkpoint(false);
        });
        if let Some(mut probe) = prestaged.probe.take() {
            probe.retire_with(&mut || self.replacement_checkpoint(false));
        }
        self.replacement_checkpoint(true);
        crate::manager::retire_vec(&mut prestaged.announce, &mut || {
            self.replacement_checkpoint(false);
        });
        crate::manager::retire_vec(&mut prestaged.next_hop_override, &mut || {
            self.replacement_checkpoint(false);
        });
        self.replacement_checkpoint(true);
    }

    /// Say why the fenced inventory was refused. The actor loop counts the
    /// handoff once, as `clean_transition/inventory_rejected`.
    pub(in crate::manager) fn debug_refused_clean_inventory(
        &self,
        source: usize,
        destination: usize,
        history_target: Option<PeerId>,
    ) {
        tracing::debug!(
            source,
            destination,
            ?history_target,
            reason = if history_target.is_some() {
                "target denial history differs"
            } else {
                self.group_ribs
                    .get(&source)
                    .zip(self.group_ribs.get(&destination))
                    .map_or("group missing", |(old, new)| {
                        clean_inventory_pair(old, new, &self.loc_rib, |_, _| {})
                            .err()
                            .unwrap_or("advertised inventory or group state differs")
                    })
            },
            "clean export-policy inventory refused; handing cohort to authoritative apply"
        );
    }

    /// The source denials already have a target-stamped event history. A differing
    /// history must take the authoritative restamp before any writer receives
    /// a clean envelope. Only visit the bounded denial set, in the member
    /// prepare phase. A non-singleton bucket cannot be a single-best verdict.
    pub(in crate::manager) fn clean_denial_history_matches(
        &self,
        peer: PeerId,
        source: usize,
    ) -> bool {
        let group = &self.group_ribs[&source];
        if group.policy_filtered.is_empty() {
            return true;
        }
        let own: u64 = group
            .denial_counts
            .labels
            .values()
            .filter_map(|(_, sources)| sources.get(&peer))
            .sum();
        let history = self.policy_filtered_routes.get(&peer);
        history.map_or(0, std::collections::BTreeMap::len) as u64 + own
            == group.policy_filtered.len() as u64
            && history.into_iter().flatten().all(|(prefix, bucket)| {
                #[cfg(test)]
                super::super::slice_timing::record_work("clean_target_denial_probes", 1);
                let super::super::PolicyFilteredBucket::One(key) = bucket else {
                    return false;
                };
                key.target_peer == peer
                    && key.source_peer != peer
                    && key.prefix == *prefix
                    && group
                        .policy_filtered
                        .get(prefix)
                        .is_some_and(|paths| paths.get(&(key.source_peer, key.path_id)).is_some())
            })
    }

    /// Remove released denials and publish just the new identities.
    /// Replay destination totals, excluding the member's own sources.
    pub(in crate::manager) fn commit_clean_policy_transition_verdicts(
        &mut self,
        peer: PeerId,
        inventory: &CleanPolicyTransitionInventory,
        destination: usize,
    ) {
        let own = inventory.permit_by_source.get(&peer);
        let mut rows = inventory
            .permit_totals
            .iter()
            .filter_map(|(label, total)| {
                self.replacement_checkpoint(false);
                let count = total.saturating_sub(
                    own.and_then(|counts| counts.get(label))
                        .copied()
                        .unwrap_or(0),
                );
                (count > 0).then_some((label.clone(), PolicyAction::Permit, count))
            })
            .collect::<Vec<_>>();
        let group = &self.group_ribs[&destination];
        if group.policy_filtered.is_empty() {
            self.clear_policy_filtered_routes_for_peer(peer);
        } else {
            group
                .denial_counts
                .extend_counter_rows(peer, [false; 2], &mut rows);
            if !inventory.newly_permitted.is_empty() || !inventory.newly_denied.is_empty() {
                // The verified OLD history contains no newly denied key.
                // Remove only releases; insertions use the usual event publisher.
                let current = inventory
                    .newly_denied
                    .iter()
                    .filter_map(|&(_, key)| {
                        self.replacement_checkpoint(false);
                        (key.source_peer != peer).then_some(PolicyFilteredRouteKey {
                            target_peer: peer,
                            ..key
                        })
                    })
                    .collect();
                self.update_policy_filtered_routes_for_prefixes(
                    peer,
                    &inventory.newly_permitted,
                    &current,
                );
            }
        }
        self.bump_export_counters(peer, &rows);
    }

    /// Whether a source/destination group pair qualifies for the shared
    /// batched authoritative transition: unicast-only on both sides and
    /// differing only in export-chain content (the clean transition's
    /// narrow shape, checked on the interned keys). The keys leave EVPN,
    /// labeled, `FlowSpec` and BGP-LS out, so each mover must also pass
    /// [`Self::shared_policy_transition_member_ready`].
    pub(in crate::manager) fn batched_transition_keys_qualify(
        &self,
        source: usize,
        destination: usize,
    ) -> bool {
        let (Some(source_key), Some(destination_key)) = (
            self.update_groups.group_key(source),
            self.update_groups.group_key(destination),
        ) else {
            return false;
        };
        source_key.is_unicast_only()
            && destination_key.is_unicast_only()
            && !self
                .group_ribs
                .get(&source)
                .is_some_and(GroupRibOut::owns_evpn_routes)
            && !self
                .group_ribs
                .get(&destination)
                .is_some_and(GroupRibOut::owns_evpn_routes)
            && source_key.same_staging_profile_except_chain(destination_key)
    }

    /// Can a freshly built destination's shared inventory commit without a
    /// route-dependent refusal? An occupied or already prepared destination
    /// can use the exact inventory check without creating a speculative table.
    pub(in crate::manager) fn cold_batched_inventory_can_commit(
        &self,
        source: usize,
        destination: usize,
        members: &[PeerId],
    ) -> bool {
        let (Some(group), Some(key), Some(&exemplar)) = (
            self.group_ribs.get(&source),
            self.update_groups.group_key(destination),
            members.first(),
        ) else {
            return false;
        };
        self.cold_shared_inventory_eligible(group, key, self.export_policy_for(exemplar), members)
    }

    /// The incoming policy is explicit so admission can check it before
    /// installation or interning, using the same proof as the batch handler.
    pub(super) fn cold_shared_inventory_eligible(
        &self,
        group: &GroupRibOut,
        key: &GroupKey,
        target_policy: Option<&PolicyChain>,
        members: &[PeerId],
    ) -> bool {
        use rustbgpd_policy::RouteFamily;

        // Newly permitted routes can carry OTC or RS tags absent from the
        // source table. RS checks use movers' ASNs against both original and
        // post-policy attributes, including the per-client-best fallback.
        if super::super::distribution::otc_role_blocks(group.local_role)
            || !group.otc_blocked.is_empty()
            || members
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .any(|peer| self.peer_rs_control.contains_key(peer))
            || group.table.has_next_hop_overrides()
        {
            return false;
        }
        // An action-only difference also vetoes a winner's source-specific
        // lane. The lane was staged under the group's own immutable chain,
        // independently of the replacement temporarily installed on the peer.
        let source_lane_policy = (!group.runner_up.is_empty())
            .then_some(group.export_chain.as_ref())
            .flatten();
        [target_policy, source_lane_policy]
            .into_iter()
            .flatten()
            .all(|chain| {
                (!key.sendable_ipv4_unicast
                    || chain
                        .set_next_hop_reaching(RouteFamily::Ipv4Unicast)
                        .is_none())
                    && (!key.sendable_ipv6_unicast
                        || chain
                            .set_next_hop_reaching(RouteFamily::Ipv6Unicast)
                            .is_none())
            })
    }

    /// Whether a member may take a shared policy transition (the clean
    /// transition or the batched authoritative cohort). Both re-export
    /// IPv4/IPv6 unicast only, so every family the member can send must be
    /// unicast and its Adj-RIB-Out must hold no other family's rows.
    /// A unicast-only group key does not prove this: EVPN (private feed),
    /// labeled unicast, `FlowSpec`, BGP-LS and multicast stay out of the
    /// key, so a mixed member shares a unicast group and must take the
    /// per-member path to have its other families re-exported.
    pub(in crate::manager) fn shared_policy_transition_member_ready(&self, peer: PeerId) -> bool {
        // The shared old-to-new delta assumes the member received the whole
        // source table. Regroup a partial replay against its admitted rows.
        if self.is_initial_member_replay(peer) {
            return false;
        }
        // Neither shared path adds new routes to a record of sent routes,
        // except for a held family. After the release the record is in use
        // until the member's End-of-RIB turn, and a withdrawal of a route
        // that it lacks would not go out.
        if self.held_policy_mask(peer) == 0 && self.initial_group_admitted(peer).is_some() {
            return false;
        }
        self.shared_policy_transition_ready_but_replay(peer)
    }

    /// [`Self::shared_policy_transition_member_ready`] apart from a live replay.
    pub(in crate::manager) fn shared_policy_transition_ready_but_replay(
        &self,
        peer: PeerId,
    ) -> bool {
        // Both shared paths reserve directly, outside the commit ladder.
        if self.export_reload_held(peer) {
            return false;
        }
        let only_unicast = self
            .peer_sendable_families
            .get(&peer)
            .is_some_and(|families| {
                !families.is_empty()
                    && families.iter().all(|&family| {
                        family.1 == rustbgpd_wire::Safi::Unicast
                            // A shared old→new delta cannot represent an
                            // unpublished group table or a partial initial dump.
                            && !self.owed_release_open(family)
                            && (!self.late_release_join_pending(peer, family)
                                || self.held_policy_page(peer,usize::from(family.0==rustbgpd_wire::Afi::Ipv6)).is_some())
                    })
            });
        only_unicast
            && self.adj_ribs_out.get(&peer).is_none_or(|rib| {
                rib.flowspec_len() == 0
                    && rib.evpn_len() == 0
                    && rib.bgpls_len() == 0
                    && rib.vpn_len() == 0
                    && rib.labeled_len() == 0
                    && rib.rtc_len() == 0
            })
    }

    /// The fingerprint itself: disqualifiers first (design §1), then
    /// the group key from RIB-staging inputs.
    pub(in crate::manager) fn compute_update_group_membership(
        &mut self,
        peer: PeerId,
    ) -> GroupMembership {
        let chain = self.export_policy_for(peer).cloned();
        self.compute_update_group_membership_for_policy(peer, chain.as_ref(), None)
    }

    /// Classify a prospective policy without changing the peer's installed
    /// policy or runtime membership. Registry IDs are append-only; the
    /// enclosing operation retains prospective IDs until it commits or
    /// discards them. No group table or wire state is touched here.
    pub(in crate::manager) fn compute_update_group_membership_for_policy(
        &mut self,
        peer: PeerId,
        chain: Option<&PolicyChain>,
        receipt: Option<&mut crate::manager::AuthoritativeTransitionReceipt>,
    ) -> GroupMembership {
        // Differential-oracle hook: force every peer onto the per-peer
        // fallback path so identical scenarios can be compared grouped
        // vs ungrouped. Reuses the policy-peer-context reason label.
        #[cfg(test)]
        if self.test_force_ungrouped {
            return GroupMembership::PolicyPeerContext;
        }
        // Slow-peer isolation (LAN-470): a transport-flagged slow peer
        // stays on the per-peer path so its backlog cannot drag the
        // shared staging pass. Checked before the classifier — it
        // overrides an otherwise-groupable fingerprint.
        if self.slow_isolated_peers.contains(&peer) {
            return GroupMembership::SlowPeer;
        }
        let input = self.installed_group_classifier_input(peer, chain);
        let fingerprint = match classify_update_group(input) {
            UpdateGroupClassification::PolicyPeerContext => {
                return GroupMembership::PolicyPeerContext;
            }
            UpdateGroupClassification::AddPathSend => return GroupMembership::AddPathSend,
            UpdateGroupClassification::PerClientBest => return GroupMembership::PerClientBest,
            UpdateGroupClassification::OrrVantage => return GroupMembership::OrrVantage,
            UpdateGroupClassification::OrfInstalled => return GroupMembership::OrfInstalled,
            UpdateGroupClassification::ConditionalAdvertisement => {
                return GroupMembership::ConditionalAdvertisement;
            }
            UpdateGroupClassification::Groupable(fingerprint) => fingerprint,
        };

        // Clone released before the &mut intern below; chains are small
        // and this runs at config/session-lifecycle frequency only.
        let chain_idx = chain.map(|chain| self.update_groups.intern_chain(chain, receipt));
        #[cfg(feature = "bench-internals")]
        let owns_evpn = self.bench_evpn_ownership_candidate(peer);
        #[cfg(not(feature = "bench-internals"))]
        let owns_evpn = false;
        GroupMembership::Grouped(self.update_groups.group_for(GroupKey::from_fingerprint(
            fingerprint,
            chain_idx,
            owns_evpn,
        )))
    }

    pub(super) fn installed_group_classifier_input(
        &self,
        peer: PeerId,
        chain: Option<&PolicyChain>,
    ) -> super::UpdateGroupClassifierInput {
        // ORF-receive negotiated ⇒ ungrouped from the start (the RFC
        // 5291 §6 gate never meets grouping). Read from the live
        // session record — `peer_orf_pending` drains as gates lift, so
        // it can't answer "was ORF negotiated" later in the session.
        let orf_negotiated = self
            .live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .is_some_and(|record| !record.negotiated_orf_recv.is_empty());
        self.update_group_classifier_input(
            peer,
            chain,
            orf_negotiated || self.peer_orf_filters.contains_key(&peer),
            false,
            None,
        )
    }

    /// Preflight the prospective group id for a clean unicast-only policy
    /// transition and prove that only the chain dimension changes.
    pub(in crate::manager) fn clean_policy_transition_destination(
        &mut self,
        peer: PeerId,
        policy: Option<&PolicyChain>,
    ) -> Option<(usize, usize)> {
        let GroupMembership::Grouped(source) = self.update_groups.members.get(&peer)? else {
            return None;
        };
        let source = *source;
        // A per-client-best source group never takes the ADR-0105 fast
        // path — nor its unfenced destination prestage, whose only
        // preflight is this function. Checked on the source cell: the
        // ADR-0126 `per_client_best` key bit keeps source and
        // destination in agreement, so rejecting the source here also
        // keeps every destination cell the prestage creates plain.
        // Re-inclusion is demand-gated (ADR-0126 Decision 8).
        if self
            .group_ribs
            .get(&source)
            .is_some_and(|group| group.per_client_best)
        {
            return None;
        }
        let GroupMembership::Grouped(destination) =
            self.compute_update_group_membership_for_policy(peer, policy, None)
        else {
            return None;
        };
        // The Loc-RIB can be empty for the held family while a maintained
        // group still has frozen rows. Direct permits must not carry them.
        if self.selection_deferred_any()
            && [source, destination].into_iter().any(|gid| {
                self.group_ribs.get(&gid).is_some_and(|group| {
                    [Afi::Ipv4, Afi::Ipv6].into_iter().any(|afi| {
                        self.selection_deferred((afi, Safi::Unicast))
                            && group.table.unicast_prefix_count(afi) != 0
                    })
                })
            })
        {
            return None;
        }
        let source_key = self.update_groups.group_key(source)?;
        let destination_key = self.update_groups.group_key(destination)?;
        (source != destination
            && source_key.is_unicast_only()
            && destination_key.is_unicast_only()
            && !self
                .group_ribs
                .get(&source)
                .is_some_and(GroupRibOut::owns_evpn_routes)
            && !self
                .group_ribs
                .get(&destination)
                .is_some_and(GroupRibOut::owns_evpn_routes)
            && source_key.same_staging_profile_except_chain(destination_key))
        .then_some((source, destination))
    }

    /// Register discovery for a new, memberless destination. Occupied groups are already maintained.
    pub(in crate::manager) fn begin_policy_transition_group(
        &mut self,
        gid: usize,
        peer: PeerId,
        export_policy: Option<&PolicyChain>,
    ) -> PolicyTransitionGroupStart {
        if self.group_ribs.contains_key(&gid) {
            return PolicyTransitionGroupStart::Maintained;
        }
        self.replacement_checkpoint(true);
        let mut group = GroupRibOut::new(
            export_policy.map(PolicyChain::share),
            self.peer_is_ebgp.get(&peer).copied().unwrap_or(false),
            self.peer_interpret_rfc1997.contains(&peer),
            self.peer_is_rr_client.get(&peer).copied().unwrap_or(false),
            self.peer_local_roles.get(&peer).copied().flatten(),
            self.peer_sendable_families
                .get(&peer)
                .cloned()
                .unwrap_or_default(),
            self.peer_advertised_llgr_families
                .get(&peer)
                .cloned()
                .unwrap_or_default(),
            // ADR-0126 Decision 1: derived from the key bit. In
            // practice always false here — per-client-best SOURCE
            // groups never pass the fast-path preflight (Decision 8),
            // and the key bit keeps source and destination in
            // agreement.
            self.update_groups
                .group_key(gid)
                .is_some_and(|key| key.per_client_best),
            // Later pages allocate their slab segments as they fill.
            self.loc_rib.len().min(crate::slab::SEGMENT),
        );
        self.replacement_checkpoint(true);
        group.evpn_table_stamp = self.next_evpn_table_stamp().unwrap_or(0);
        self.group_ribs.insert(gid, group);
        self.loc_rib.start_policy_discovery(gid);
        PolicyTransitionGroupStart::Created
    }

    /// Stage one bounded prefix chunk into an unowned destination group.
    pub(in crate::manager) fn stage_policy_transition_group_chunk(
        &mut self,
        gid: usize,
        prefixes: &[Prefix],
        memo: &mut crate::manager::distribution::ExportMemo,
    ) {
        self.replacement_checkpoint(true);
        let mut prefixes = prefixes
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .copied()
            .collect::<FastSet<_>>();
        self.replacement_checkpoint(true);
        let mut output = self.stage_group_prefixes(gid, &prefixes, memo);
        output.retire_with(&mut |force| self.replacement_checkpoint(force));
        crate::manager::retire_hash_set(&mut prefixes, &mut || self.replacement_checkpoint(false));
        self.replacement_checkpoint(true);
        drop(output);
        drop(prefixes);
        self.replacement_checkpoint(true);
    }

    /// Remove a partially or fully staged, still-unowned destination before
    /// the caller hands the transition back to the authoritative per-peer path.
    ///
    /// `false` means the group had members and was therefore KEPT — it is
    /// now an owned, maintained group, not a leak. Callers that can only
    /// reach this with a group they created must treat `false` as an error;
    /// callers cleaning up a possibly-adopted prestage discard it explicitly.
    #[must_use = "false leaves the group in place; a caller that created it must treat that as an error"]
    pub(in crate::manager) fn discard_uncommitted_policy_transition_group(
        &mut self,
        gid: usize,
    ) -> bool {
        self.loc_rib.stop_policy_discovery(gid);
        if self.retire_prepared_first_group(gid) {
            return true;
        }
        let removable = self
            .group_ribs
            .get(&gid)
            .is_none_or(|group| group.members.is_empty());
        if removable {
            self.remove_group_with_readiness(gid);
        }
        removable
    }

    /// Commit a preflighted clean transition after every writer slot and exact
    /// snapshot has been validated. No regroup baseline is needed because the
    /// shared transition diff is already the authoritative old-to-new wire
    /// delta accepted by every target writer.
    pub(in crate::manager) fn commit_clean_policy_transition_member(
        &mut self,
        peer: PeerId,
        source: usize,
        destination: usize,
        page_source_retirement: bool,
        source_batch: Option<u64>,
    ) {
        #[cfg(test)]
        crate::manager::slice_timing::record_work("shared_transition_member_commits", 1);
        self.transfer_policy_member(
            peer,
            source,
            destination,
            page_source_retirement,
            source_batch,
        );
    }

    /// The resync checks the current group. Require the same published,
    /// plain unicast shape at the destination, without building a table or
    /// walking a member's exceptions during the hand-off.
    pub(in crate::manager) fn can_move_reconciling_member(
        &self,
        peer: PeerId,
        source: usize,
        destination: usize,
    ) -> bool {
        let old = &self.group_ribs[&source];
        let Some(new) = self.group_ribs.get(&destination) else {
            return false;
        };
        !old.per_client_best
            && old.retires_in_pages()
            && new.retires_in_pages()
            && new.evpn_table_stamp != 0
            && !new.members.is_empty()
            && !self.peer_unexportable.contains_key(&peer)
            && self.rs_control_context(peer).is_none_or(|control| {
                new.rs_member_visits(peer, control) <= crate::loc_rib::REGISTRATION_PAGE_SIZE
                    && (old.rs_members.len() > 1 || old.members.len() == 1)
            })
            && (old.members.len() > 1
                || (self.first_group_build.is_none()
                    && !self.optional_destination_retirement_active()))
    }

    pub(in crate::manager) fn move_reconciling_member(
        &mut self,
        peer: PeerId,
        source: usize,
        destination: usize,
    ) {
        let last = self.group_ribs[&source].members.len() == 1;
        self.transfer_policy_member(peer, source, destination, last, None);
        self.group_ribs
            .get_mut(&destination)
            .expect("installed group")
            .dirty_members
            .insert(peer);
        self.refresh_update_group_gauges();
        self.refresh_group_residue_gauge();
    }

    fn transfer_policy_member(
        &mut self,
        peer: PeerId,
        source: usize,
        destination: usize,
        page_source_retirement: bool,
        source_batch: Option<u64>,
    ) {
        // Every mover can leave the source control index for the retiring table.
        if self.leave_group_keeping_table(source, peer, page_source_retirement) {
            let paged = page_source_retirement
                && match self.detach_transition_source(source, source_batch) {
                    Ok(()) => true,
                    Err(cause) => {
                        self.note_paced_fallback(
                            crate::manager::initial_member_replay::PacedJob::SourceRetirement,
                            cause,
                            peer,
                        );
                        false
                    }
                };
            if !paged {
                self.remove_group_with_readiness(source);
            }
        }
        self.update_groups
            .members
            .insert(peer, GroupMembership::Grouped(destination));
        self.install_group_member(destination, peer);
        self.metrics.record_update_group_regroup();
    }

    /// Publish cohort-wide gauges once after the synchronous membership commit.
    /// Refreshing them per member is both unobservable (queries cannot
    /// interleave in the commit section) and quadratic for large cohorts.
    /// The advertised page generation advances here as well: general queries
    /// are served from the pre-commit state between the earlier polls, so a
    /// continuation started there must not resume over the switched
    /// memberships.
    pub(in crate::manager) fn finish_clean_policy_transition_commit(&mut self) {
        self.refresh_update_group_gauges();
        self.refresh_group_residue_gauge();
        self.advance_advertised_pages();
    }

    /// Build the shared old→new inventory for one batched authoritative
    /// cohort transition ([`crate::update::RibUpdate::ReplacePeerExportPoliciesAuthoritatively`]):
    /// every batch member of `source` moves to the current staged
    /// `destination` (same staging profile except the chain — validated
    /// by the caller). A changed key carrying an RFC 7947 control-form
    /// community for one of the cohort's rs-control ASNs on either side of
    /// policy rides under its rule class, as on the clean transition: each
    /// row's rule is interned from its SOURCE control, which must project
    /// the same in both groups (refused as `rs_control_changed` otherwise),
    /// so every member keeps its verdict and needs only a per-member filter.
    /// [`BatchedRowRule`] decides each row; a client whose own slot control
    /// communities can suppress or rewrite gets its correction there. The
    /// refusal names its cause; a speculative refusal hands any partial
    /// inventory to the newly created table's retirement owner.
    ///
    /// The shared announce carries each destination entry whose wire
    /// form differs from the source entry at the same key
    /// (equality-suppressed — O(actual policy diff), a content-equal
    /// restage emits nothing); the shared withdraw carries the keys the
    /// destination no longer stages (over-withdraw safe toward members
    /// whose wire never held them). Per-member divergence is exactly the
    /// ADR-0126 Decision 4 emit-time exception set: split horizon rides
    /// the envelope's `announce_source_exclusion`, and the lane
    /// substitution toward each winner's source rides the member-scoped
    /// supplements built here. Counter aggregates are folded once so the
    /// per-member replay is O(labels), not O(table) — the same rows
    /// [`RibManager::apply_group_join_counters`] would derive per member.
    #[expect(
        clippy::too_many_lines,
        reason = "one walk keeps the shared delta, the lane supplements, \
                  refusal retirement, and the counter fold aligned"
    )]
    pub(in crate::manager) fn batched_transition_inventory(
        source: &GroupRibOut,
        destination: &GroupRibOut,
        rs_asns: &[u32],
        rs_control: &dyn Fn(PeerId) -> Option<(u32, u32)>,
        speculative: bool,
        mut visit_destination: impl FnMut(Prefix),
        checkpoint: &mut impl FnMut(bool),
    ) -> Result<
        BatchedTransitionInventory,
        (
            PacedFallbackCause,
            Option<Box<super::RejectedBatchedInventory>>,
        ),
    > {
        debug_assert!(!speculative || destination.members.is_empty());
        // Every prefix with a reportable OTC rejection has a diagnostic map entry,
        // even when per-client best also stages an alternate. Membership changes
        // must reconcile each member's diagnostic through the regular path.
        if !source.otc_blocked.is_empty() || !destination.otc_blocked.is_empty() {
            return Err((PacedFallbackCause::InventoryRejected, None));
        }
        let rule = BatchedRowRule {
            source,
            destination,
            rs_asns,
            rs_control,
        };
        checkpoint(true);
        let mut announce: Vec<Route> = Vec::with_capacity(destination.table.len());
        checkpoint(true);
        let mut next_hop_override: Vec<Option<NextHopAction>> =
            Vec::with_capacity(destination.table.len());
        checkpoint(true);
        let mut supplements: AddrMap<PeerId, BatchedMemberSupplement> = AddrMap::default();
        let mut counters = BatchedTransitionCounters::default();
        // One rule per announced row from the first tagged row on.
        let mut rules: Vec<u32> = Vec::new();
        let mut classes = RuleClasses::default();
        let mut matched = 0;
        let mut rejected = None;
        let mut fallback_changed = false;
        for route in destination.table.iter() {
            checkpoint(false);
            visit_destination(route.prefix);
            let row = match rule.row(route, fallback_changed) {
                Ok(row) => row,
                Err(cause) => {
                    rejected = Some(cause);
                    break;
                }
            };
            matched += usize::from(row.matched);
            fallback_changed |= row.fallback_changed;
            if row.changed {
                if !rs_asns.is_empty() {
                    let class = rule.class(route, &mut classes, destination.table.len());
                    if class != 0 || !rules.is_empty() {
                        if rules.is_empty() {
                            checkpoint(true);
                            rules.reserve_exact(destination.table.len());
                            rules.resize(announce.len(), 0);
                            checkpoint(true);
                        }
                        rules.push(class);
                    }
                }
                next_hop_override.push(row.next_hop);
                announce.push(route.clone());
            }
            // Counter fold: one permit per staged entry, labelled by its
            // retained decision attribution; per-source rows feed the
            // Decision 4 `totals − own + lane` synthesis below.
            let label = destination.permit_policy_label.clone();
            counters.record_permit(route.peer, label);
            let key = (route.prefix, route.path_id);
            let source_count = || {
                destination
                    .source_counts
                    .get(&route.peer)
                    .map_or(0, |counts| counts[0] + counts[1])
            };
            match row.own {
                OwnSlot::Controlled(SlotChange::Same) | OwnSlot::Same => {}
                OwnSlot::Controlled(SlotChange::Announce(row)) => supplements
                    .entry(route.peer)
                    .or_default()
                    .announce
                    .push(*row),
                OwnSlot::Controlled(SlotChange::Withdraw) => supplements
                    .entry(route.peer)
                    .or_default()
                    .withdraw
                    .push(key),
                OwnSlot::Announce(entry) => {
                    let supplement = supplements.entry(route.peer).or_default();
                    if supplement.announce.capacity() == 0 {
                        checkpoint(true);
                        supplement.announce.reserve_exact(source_count());
                        checkpoint(true);
                    }
                    supplement
                        .announce
                        .push((entry.route.clone(), entry.nh.clone()));
                }
                OwnSlot::Withdraw => {
                    let supplement = supplements.entry(route.peer).or_default();
                    if supplement.withdraw.capacity() == 0 {
                        checkpoint(true);
                        supplement.withdraw.reserve_exact(source_count());
                        checkpoint(true);
                    }
                    supplement.withdraw.push(key);
                }
            }
        }
        if let Some(cause) = rejected {
            crate::manager::retire_vec(&mut rules, &mut || checkpoint(false));
            if speculative {
                // Every partial permit and supplement belongs to the source
                // of a destination slab row. Its exclusive retirement owns
                // these allocations before any other table write can intervene.
                return Err((
                    cause,
                    Some(Box::new(super::RejectedBatchedInventory::new(
                        announce,
                        next_hop_override,
                        classes,
                        supplements,
                        counters,
                    ))),
                ));
            }
            classes.retire_with(&mut || checkpoint(false));
            checkpoint(true);
            crate::manager::retire_vec(&mut announce, &mut || checkpoint(false));
            crate::manager::retire_vec(&mut next_hop_override, &mut || checkpoint(false));
            for (_, mut supplement) in supplements.drain() {
                checkpoint(false);
                crate::manager::retire_vec(&mut supplement.announce, &mut || checkpoint(false));
                crate::manager::retire_vec(&mut supplement.withdraw, &mut || checkpoint(false));
            }
            checkpoint(true);
            drop(announce);
            drop(next_hop_override);
            drop(supplements);
            counters.retire_with(checkpoint);
            drop(counters);
            checkpoint(true);
            return Err((cause, None));
        }
        checkpoint(true);
        // Each staged key occurs once, so every unmatched source key needs a withdrawal.
        // A count above the source length would break that invariant; the
        // exact scan below still derives the withdrawals in that case.
        let missing = source.table.len().checked_sub(matched);
        debug_assert!(
            missing.is_some(),
            "matched {matched} destination keys against {} source keys",
            source.table.len()
        );
        let mut withdraw = Vec::with_capacity(missing.unwrap_or(source.table.len()));
        checkpoint(true);
        if missing != Some(0) {
            for route in source.table.iter() {
                #[cfg(test)]
                crate::manager::WITHDRAW_SCAN_VISITS
                    .set(crate::manager::WITHDRAW_SCAN_VISITS.get() + 1);
                checkpoint(false);
                if destination
                    .table
                    .get(&route.prefix, route.path_id)
                    .is_none()
                {
                    withdraw.push((route.prefix, route.path_id));
                }
            }
        }
        for entry in destination.runner_up.values() {
            checkpoint(false);
            counters.record_lane(entry.winner_source, entry.policy_label.clone());
        }
        let mut denied = Vec::with_capacity(destination.policy_filtered.len());
        for prefix in source.policy_filtered.keys() {
            checkpoint(false);
            if !destination.policy_filtered.contains_key(prefix) {
                denied.push(*prefix);
            }
        }
        for (prefix, denials) in destination.policy_filtered.iter() {
            checkpoint(false);
            denied.push(*prefix);
            for (&(source_peer, _), label) in denials.iter() {
                checkpoint(false);
                counters.record_deny(source_peer, label.clone());
            }
        }
        checkpoint(true);
        let announce = announce.into();
        checkpoint(true);
        let next_hop_override = next_hop_override.into();
        checkpoint(true);
        let rules = rules.into();
        checkpoint(true);
        Ok(BatchedTransitionInventory {
            announce,
            next_hop_override,
            rules,
            classes,
            variants: super::RuleVariants::default(),
            fallback_changed,
            withdraw,
            supplements,
            denied,
            encoded: None,
            counters,
        })
    }

    /// Replay one cohort member's export counters from the batched
    /// inventory's pre-aggregated rows — the exact rows
    /// [`Self::apply_group_join_counters`] would fold from a full table
    /// walk (`totals − own-sourced + lane substitutions` on the permit
    /// side, `totals − own-sourced` on the denial side), at O(labels)
    /// per member instead of O(table).
    pub(in crate::manager) fn apply_batched_transition_counters(
        &mut self,
        peer: PeerId,
        inventory: &BatchedTransitionInventory,
    ) {
        let rows = inventory
            .counters
            .rows_for(peer, &mut || self.replacement_checkpoint(false));
        if !rows.is_empty() {
            self.bump_export_counters(peer, &rows);
        }
    }
}

#[cfg(test)]
mod growth_tests {
    use super::*;
    use crate::fast_hash::assert_growth_bounded;
    use crate::test_support::make_route_with_lp;
    use rustbgpd_wire::{Afi, Ipv4Prefix, PathAttribute, Safi};
    use std::net::Ipv4Addr;

    #[test]
    fn optional_inventory_releases_sparse_proof_allocations_one_at_a_time() {
        use crate::fast_hash::{SHARD_SPLIT_AT, SHARDS};

        let mut proof = ShardedMap::with_capacity(SHARD_SPLIT_AT);
        let key = (Prefix::V4(Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32)), 0);
        proof.insert(key, "source flip");
        assert!(proof.remove(&key).is_some());
        assert!(proof.is_empty());
        for released in 1..=SHARDS {
            let mut allowance = 1;
            assert!(!retire_plain_shards(&mut proof, &mut allowance));
            assert_eq!(allowance, 0);
            assert_eq!(
                proof
                    .shards()
                    .iter()
                    .filter(|s| s.allocation_size() > 0)
                    .count(),
                SHARDS - released,
                "empty buckets do not require a scan; each remaining shard owns storage"
            );
        }
        let mut allowance = 2;
        assert!(retire_plain_shards(&mut proof, &mut allowance));
        assert_eq!(allowance, 1, "release the split header allocation");
        assert!(matches!(proof, ShardedMap::One(_)));
    }

    #[test]
    fn optional_inventory_charges_every_owned_route_and_the_final_buffer() {
        let route = make_route_with_lp(
            Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32),
            Ipv4Addr::LOCALHOST,
            100,
        );
        let attrs = std::sync::Arc::downgrade(&route.attributes);
        let mut rows = vec![route; 2049];
        let initial_refs = attrs.strong_count();
        for released in [1024, 2048] {
            let mut allowance = 1024;
            assert!(!retire_inventory_vec(&mut rows, &mut allowance));
            assert_eq!(allowance, 0);
            assert_eq!(rows.len(), 2049 - released);
            assert_eq!(attrs.strong_count(), initial_refs - released);
        }
        let mut allowance = 1;
        assert!(!retire_inventory_vec(&mut rows, &mut allowance));
        assert_eq!(allowance, 0);
        assert!(rows.is_empty() && rows.capacity() >= 2049);
        let mut allowance = 2;
        assert!(retire_inventory_vec(&mut rows, &mut allowance));
        assert_eq!(allowance, 1);
        assert_eq!(rows.capacity(), 0);
    }

    #[test]
    fn overlapping_logs_visit_each_key_once_under_the_bucket_budget() {
        let prefix = |i| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + i), 32));
        let mut logs = [InventoryLog::default(), InventoryLog::default()];
        for i in 0..32_768 {
            logs[0].insert((prefix(i), 0), None);
            logs[1].insert((prefix(i + 16_384), 0), Some(i));
        }
        let manager = inventory_manager();
        let mut repair = InventoryRepair::new(logs, 0);
        let mut seen = FastSet::default();
        while repair.logs.iter().any(|log| !log.is_empty()) {
            let mut budget = crate::manager::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE;
            while let Some(((key, _), slot)) = repair.next_key(&manager.group_ribs[&2], &mut budget)
            {
                if let Some(i) = slot {
                    assert_eq!(key, prefix(i + 16_384));
                }
                assert!(seen.insert(key));
            }
            assert!(budget == 0 || repair.logs.iter().all(ShardedMap::is_empty));
        }
        assert_eq!(seen.len(), 49_152);
    }

    fn inventory_manager() -> RibManager {
        let (_, updates) = tokio::sync::mpsc::channel(1);
        let (_, queries) = tokio::sync::mpsc::channel(1);
        let mut manager = RibManager::new(
            updates,
            queries,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        for gid in [1, 2] {
            manager.group_ribs.insert(
                gid,
                GroupRibOut::new(
                    None,
                    false,
                    false,
                    true,
                    None,
                    vec![(Afi::Ipv4, Safi::Unicast)],
                    vec![],
                    false,
                    0,
                ),
            );
        }
        manager
            .peer_rs_control
            .insert(PeerId::from_addr(Ipv4Addr::LOCALHOST.into()), 65_000);
        manager
    }

    /// The fenced re-check reports the dedicated cause whenever any key
    /// fails with a changed source control set, however many other keys
    /// failed first, and the first other failure otherwise; a re-checked
    /// key that no longer fails drops out of both.
    #[test]
    fn prestaged_recheck_prefers_the_rs_control_cause() {
        let degraded = |rs_control: bool, cleared: bool| {
            let mut manager = inventory_manager();
            let route = |index: u32, peer: u8| {
                make_route_with_lp(
                    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + index), 32),
                    Ipv4Addr::new(192, 0, 2, peer),
                    100,
                )
            };
            // Source flips.
            for index in 0..256 {
                manager
                    .group_ribs
                    .get_mut(&1)
                    .unwrap()
                    .table
                    .insert(route(index, 1));
                manager
                    .group_ribs
                    .get_mut(&2)
                    .unwrap()
                    .table
                    .insert(route(index, 2));
            }
            let changed = (
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0100), 32)),
                0,
            );
            if rs_control {
                // `0:65000` in the old generation only.
                let mut tagged = route(256, 1);
                let mut attrs = tagged.attributes.to_vec();
                attrs.push(PathAttribute::Communities(vec![65_000]));
                tagged.attributes = crate::attr_set::AttrSet::new(attrs);
                manager.group_ribs.get_mut(&1).unwrap().table.insert(tagged);
                manager
                    .group_ribs
                    .get_mut(&2)
                    .unwrap()
                    .table
                    .insert(route(256, 1));
            }
            manager.begin_prestaged_transition_inventory(1, 2);
            while !manager.extend_prestaged_transition_inventory() {}
            if cleared {
                // Churn drops the old set after the walk: the logged key is
                // re-checked at the fence and no longer fails.
                let group = manager.group_ribs.get_mut(&1).unwrap();
                group.table.insert(route(256, 1));
                group.inventory_log.as_mut().unwrap().insert(changed, None);
            }
            match manager.take_prestaged_transition_inventory(1, 2, &[65_000]) {
                PrestagedInventoryOutcome::Degraded(cause) => cause,
                _ => panic!("the source flips degrade the inventory"),
            }
        };
        assert_eq!(
            degraded(false, false),
            PacedFallbackCause::InventoryRejected
        );
        assert_eq!(degraded(true, false), PacedFallbackCause::RsControlChanged);
        assert_eq!(degraded(true, true), PacedFallbackCause::InventoryRejected);
    }

    fn growth_inventory() -> RibManager {
        let mut manager = inventory_manager();
        // Seed the frozen slab before the walk. A later append follows the
        // ordinary dirty log and does not extend the initial walk.
        for index in 0..u32::try_from(2 * crate::fast_hash::SHARD_SPLIT_AT).unwrap() {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + index), 32);
            let old = make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 1), 100);
            let mut new = make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 2), 200);
            let mut attrs = new.attributes.to_vec();
            attrs.push(PathAttribute::Communities(vec![(65_000 << 16) | 7]));
            new.attributes = crate::attr_set::AttrSet::new(attrs);
            manager.group_ribs.get_mut(&1).unwrap().table.insert(old);
            manager.group_ribs.get_mut(&2).unwrap().table.insert(new);
        }
        manager.begin_prestaged_transition_inventory(1, 2);
        manager
    }

    fn walk_growth_row(manager: &mut RibManager, index: u32) {
        manager.extend_prestaged_transition_inventory();
        let inventory = manager.prestaged_inventory.as_ref().unwrap();
        assert_eq!(inventory.failed.len(), usize::try_from(index).unwrap() + 1);
    }

    #[test]
    fn prestaged_failed_grows_one_shard_per_insert() {
        assert_growth_bounded(
            "prestaged failures",
            &mut growth_inventory(),
            walk_growth_row,
            |manager| {
                manager
                    .prestaged_inventory
                    .as_ref()
                    .unwrap()
                    .failed
                    .capacity()
            },
        );
    }
}
