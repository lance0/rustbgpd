use std::sync::Arc;

use crate::PeerId;
use crate::manager::{ReplacementReadinessContext, checkpoint_with_summary_reader, retire_vec};
use crate::update::ExactExportKey;

use super::payload::PriorGroupSlots;
use super::{
    GroupDelta, GroupRibOut, GroupStageOutput, HashMap, HashSet, LaneDelta, PolicyAction,
    PolicyChain, PolicyFilteredRouteKey, PolicyLabel, Prefix, RibManager, RunnerUp,
    VpnDenialRecord, VpnGroupDelta, VpnGroupStageOutput, VpnRibRoute, VpnRibRouteKey, VpnRouteKey,
    capture_source_attrs, source_control_input,
};

/// A per-client-best prefix's recomputed exception lane and RFC 7947
/// fallback list, committed together after the pass.
type LaneUpdate = (Prefix, Option<RunnerUp>, Option<super::RsFallback>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Staging {
    Live,
    Private { replace_existing: bool },
}

impl RibManager {
    /// The group a staging pass read at its top, for the commit block
    /// at its bottom. `&mut self` held across the whole pass is the
    /// only thing that makes this lookup infallible; a future
    /// re-entrant (async) staging pass would break that exclusivity
    /// silently, so assert the invariant rather than only unwrap it.
    fn staged_group_mut(groups: &mut HashMap<usize, GroupRibOut>, gid: usize) -> &mut GroupRibOut {
        debug_assert!(
            groups.contains_key(&gid),
            "staging exclusivity: group {gid} read at the top of the pass must still exist at commit"
        );
        groups
            .get_mut(&gid)
            .expect("group staged above still exists")
    }

    /// Every member of a detached group reads its captured row during the
    /// commit. Other readers can still borrow the rest of the RIB.
    pub(super) fn with_staged_group<T>(
        &mut self,
        gid: usize,
        commit: impl FnOnce(
            &mut GroupRibOut,
            &Option<std::sync::Arc<ReplacementReadinessContext>>,
            Option<&Self>,
        ) -> T,
    ) -> T {
        if self.can_detach_summary_group(gid) {
            let mut group = self.group_ribs.remove(&gid).expect("group staged above");
            let result = commit(&mut group, &self.replacement_readiness, Some(self));
            self.group_ribs.insert(gid, group);
            result
        } else {
            commit(
                Self::staged_group_mut(&mut self.group_ribs, gid),
                &self.replacement_readiness,
                None,
            )
        }
    }

    /// Subtract the prior projection before a stage, then restore the new one.
    /// A release supplies one member page. Other stages visit only peers with
    /// an overlay. Neither walk depends on the number of retained refusals.
    fn adjust_staged_rejections(
        &mut self,
        gid: usize,
        members: Option<&[PeerId]>,
        keys: &(impl ExactSizeIterator<Item = ExactExportKey> + Clone),
        in_scope: impl Fn(&ExactExportKey) -> bool,
        add: bool,
    ) {
        let group = Self::staged_group_mut(&mut self.group_ribs, gid);
        if group.visible_rejections.is_empty() {
            return;
        }
        // The projection reads the group while its member counters change.
        let mut counters = std::mem::take(&mut group.visible_rejections);
        let group = &self.group_ribs[&gid];
        let live = self.can_detach_summary_group(gid).then_some(&*self);
        let empty = super::super::RtcMembership::default();
        let rtc = group.rtc_negotiated();
        let checkpoint = || {
            #[cfg(test)]
            crate::manager::source_departure::inspect_receiver_row();
            checkpoint_with_summary_reader(&self.replacement_readiness, None, false, live);
        };
        let adjust = |peer: PeerId, counts: &mut [usize; 4]| {
            let Some(rejected) = self.peer_unexportable.get(&peer) else {
                return;
            };
            let rs = group.rs_members.get(&peer).copied();
            let filter = rtc.then(|| self.peer_rt_membership.get(&peer).unwrap_or(&empty));
            let mut adjust_key = |key: &ExactExportKey| {
                if let Some(slot) = group.visible_rejected_slot(peer, key, rs, filter) {
                    if add {
                        counts[slot] += 1;
                    } else {
                        super::views::decrement_refused_count(&mut counts[slot], gid, peer, slot);
                    }
                }
            };
            // HashSet iteration visits capacity even after withdrawals.
            if rejected.capacity() < keys.len() {
                for key in rejected {
                    checkpoint();
                    if in_scope(key) {
                        adjust_key(key);
                    }
                }
            } else {
                for key in keys.clone() {
                    checkpoint();
                    if rejected.contains(&key) {
                        adjust_key(&key);
                    }
                }
            }
        };
        if let Some(members) = members {
            for peer in members {
                if let Some(counts) = counters.get_mut(peer) {
                    adjust(*peer, counts);
                }
            }
        } else {
            for (peer, counts) in &mut counters {
                adjust(*peer, counts);
            }
        }
        Self::staged_group_mut(&mut self.group_ribs, gid).visible_rejections = counters;
    }

    pub(in crate::manager) fn adjust_staged_unicast_rejections<S: std::hash::BuildHasher>(
        &mut self,
        gid: usize,
        members: Option<&[PeerId]>,
        prefixes: &HashSet<Prefix, S>,
        add: bool,
    ) {
        self.adjust_staged_rejections(
            gid,
            members,
            &prefixes.iter().map(|p| ExactExportKey::Unicast(*p, 0)),
            |key| matches!(key, ExactExportKey::Unicast(prefix, 0) if prefixes.contains(prefix)),
            add,
        );
    }

    /// Run the shared staging pass for every live group over the pass's
    /// changed prefixes. Deltas are committed to the group tables here;
    /// the per-peer loop emits them per member via the source-flip
    /// matrix. `memo` is the pass-scoped export memo shared with the
    /// ungrouped fallback staging.
    ///
    /// A plain group stages exactly `best_changed`: its input is
    /// Loc-RIB-best-or-nothing, so the narrow set is complete. A
    /// per-client-best group's winner walk reads the candidate list,
    /// not the Loc-RIB best — a candidate change can flip the winner
    /// or the lane while the best stands — so it stages the widened
    /// `best_changed ∪ all_affected` set, mirroring the ungrouped
    /// per-client-best enumeration. The union is built once, and only
    /// when such a group exists; winner-equality and lane suppression
    /// make the widened pass a no-op wherever neither slot moved.
    ///
    /// Return the widened set alongside the deltas so every clean member
    /// reconciles its own diagnostics against the same immutable scope.
    /// With `targets`, groups with no member in it are skipped; see
    /// [`Self::pass_stages_group`] for the memberless flag.
    pub(in crate::manager) fn stage_update_groups(
        &mut self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
        memo: &mut crate::manager::distribution::ExportMemo,
        targets: Option<(&HashSet<PeerId>, bool)>,
    ) -> (HashMap<usize, GroupStageOutput>, Option<HashSet<Prefix>>) {
        let mut staged = HashMap::new();
        if self.group_ribs.is_empty() || (best_changed.is_empty() && all_affected.is_empty()) {
            return (staged, None);
        }
        self.replacement_checkpoint(true);
        let widened: Option<HashSet<Prefix>> = (!all_affected.is_empty()
            && self.group_ribs.values().any(|group| {
                self.replacement_checkpoint(false);
                group.per_client_best
            }))
        .then(|| {
            let mut widened = HashSet::with_capacity(best_changed.len() + all_affected.len());
            self.replacement_checkpoint(true);
            for prefix in best_changed.iter().chain(all_affected) {
                self.replacement_checkpoint_at("widened_pass", false);
                widened.insert(*prefix);
            }
            widened
        });
        self.replacement_checkpoint(true);
        let gids: Vec<usize> = self
            .group_ribs
            .iter()
            .filter(|(gid, group)| self.pass_stages_group(**gid, group, targets))
            .map(|(gid, _)| {
                self.replacement_checkpoint(false);
                *gid
            })
            .collect();
        self.replacement_checkpoint(true);
        for gid in gids {
            self.replacement_checkpoint(false);
            let prefixes = match (&widened, self.group_ribs.get(&gid)) {
                (Some(widened), Some(group)) if group.per_client_best => widened,
                _ => best_changed,
            };
            if prefixes.is_empty() {
                continue;
            }
            let out = self.stage_group_delivery(gid, prefixes, memo, false, None);
            staged.insert(gid, out);
        }
        // The staging commit is the one lane mutation site outside the
        // membership lifecycle (which refreshes via the gauge sweep).
        self.refresh_lane_gauge();
        self.replacement_checkpoint(true);
        (staged, widened)
    }

    /// Whether a pass restricted to `targets` stages group `gid`: it has a
    /// member there, or the flag is set, it has no member at all and it is
    /// not one of a pending sealed clean transition's two groups. The flag
    /// keeps a memberless table (a founder's published table waiting for a
    /// replay slot, a kept destination) current through an ingest pass
    /// targeted around or at a clean transition's pair, while the pair's
    /// own tables stay at the sealed inventory until the pair's pass.
    pub(in crate::manager) fn pass_stages_group(
        &self,
        gid: usize,
        group: &GroupRibOut,
        targets: Option<(&HashSet<PeerId>, bool)>,
    ) -> bool {
        targets.is_none_or(|(targets, memberless)| {
            group.members.iter().any(|member| {
                self.replacement_checkpoint(false);
                targets.contains(member)
            }) || (memberless
                && group.members.is_empty()
                && self
                    .pending_clean_policy_transition
                    .as_ref()
                    .and_then(
                        crate::manager::distribution::PendingCleanPolicyTransition::sealed_pair,
                    )
                    .is_none_or(|(source, destination)| gid != source && gid != destination))
        })
    }

    /// Commit one group's bounded prefix batch and build the common member payload.
    pub(in crate::manager) fn stage_group_delivery(
        &mut self,
        gid: usize,
        prefixes: &HashSet<Prefix>,
        memo: &mut crate::manager::distribution::ExportMemo,
        paged_members: bool,
        pcb: Option<crate::manager::distribution::PreparedPcbs>,
    ) -> GroupStageOutput {
        let mut out =
            self.stage_group_prefixes_inner(gid, prefixes, memo, paged_members, pcb, Staging::Live);
        // A memberless prestaged destination needs live table updates,
        // but no wire payload until a member adopts it.
        if self
            .group_ribs
            .get(&gid)
            .is_some_and(|group| !group.members.is_empty())
        {
            out.build_shared_emit(&mut |force| {
                self.replacement_checkpoint_at("staging_shared_emit", force);
            });
        }
        out
    }

    /// One shared export-tail pass for `gid` over `prefixes`, reusing
    /// `distribute_single_best_prefix` with split horizon lifted out
    /// (`ExportTarget::Group`) and the group table as the diff baseline
    /// — the SAME body as the per-peer path, parameterized, never
    /// copied (design risk 1). Deltas are committed before returning;
    /// tombstones extend when a member is already dirty.
    pub(super) fn stage_group_prefixes<S: std::hash::BuildHasher>(
        &mut self,
        gid: usize,
        prefixes: &HashSet<Prefix, S>,
        memo: &mut crate::manager::distribution::ExportMemo,
    ) -> GroupStageOutput {
        self.stage_group_prefixes_inner(gid, prefixes, memo, false, None, Staging::Live)
    }

    /// Lend the memberless table to the synchronous single-best stager for one
    /// page. The actor cannot dispatch a join or query until it is private again.
    pub(in crate::manager) fn stage_first_group_page(
        &mut self,
        gid: usize,
        table: GroupRibOut,
        prefixes: &HashSet<Prefix>,
        memo: &mut crate::manager::distribution::ExportMemo,
    ) -> GroupRibOut {
        let replace_existing = table.export_chain.is_some();
        self.stage_private_group_page(gid, table, prefixes, replace_existing, memo)
    }

    pub(in crate::manager) fn stage_private_group_page(
        &mut self,
        gid: usize,
        table: GroupRibOut,
        prefixes: &HashSet<Prefix>,
        replace_existing: bool,
        memo: &mut crate::manager::distribution::ExportMemo,
    ) -> GroupRibOut {
        let std::collections::hash_map::Entry::Vacant(slot) = self.group_ribs.entry(gid) else {
            return table;
        };
        slot.insert(table);
        self.stage_group_prefixes_inner(
            gid,
            prefixes,
            memo,
            false,
            None,
            Staging::Private { replace_existing },
        );
        self.group_ribs
            .remove(&gid)
            .expect("single exclusive staging pass")
    }

    #[expect(
        clippy::too_many_lines,
        reason = "shared table staging commits single-best and per-client-best results"
    )]
    fn stage_group_prefixes_inner<S: std::hash::BuildHasher>(
        &mut self,
        gid: usize,
        prefixes: &HashSet<Prefix, S>,
        memo: &mut crate::manager::distribution::ExportMemo,
        paged_members: bool,
        mut pcb: Option<crate::manager::distribution::PreparedPcbs>,
        staging: Staging,
    ) -> GroupStageOutput {
        let speculative = staging != Staging::Live;
        let replace_existing = matches!(
            staging,
            Staging::Private {
                replace_existing: true
            }
        );
        self.replacement_checkpoint(true);
        #[cfg(test)]
        let growth_before = (
            crate::test_support::REHASHED_KEYS.get(),
            crate::test_support::GROWING_SLAB_SLOTS.get(),
            super::super::slice_timing::checkpoint_count(),
        );
        let mut out = GroupStageOutput::default();
        out.deltas.reserve_exact(prefixes.len());
        self.replacement_checkpoint(true);
        let mut labeled_filtered: Vec<(PolicyFilteredRouteKey, Option<PolicyLabel>)> = Vec::new();
        let mut lane_updates: Vec<LaneUpdate> = Vec::new();
        let mut result = crate::manager::distribution::UnicastDistributionResult::default();
        let mut per_client_best_result =
            crate::manager::distribution::UnicastDistributionResult::default();
        let paged_pcb_denials = pcb.as_ref().is_some_and(|pcb| pcb.paged_denials);
        let per_client_best;
        let adjust_rejections;
        let borrowed;
        {
            let Some(group) = self.group_ribs.get(&gid) else {
                return out;
            };
            per_client_best = group.per_client_best;
            adjust_rejections = !paged_members && !group.visible_rejections.is_empty();
            if per_client_best {
                self.replacement_checkpoint(true);
                lane_updates.reserve_exact(prefixes.len());
                self.replacement_checkpoint(true);
            }
            // `share()`, not `clone()`: evaluations through the group
            // handle must land in the installed chain's ADR-0096 term
            // hit counters, exactly like the per-peer path's handle.
            let chain = group.export_chain.as_ref().map(PolicyChain::share);
            // A build page can also run outside an ordinary fanout.
            borrowed = memo.attach(&mut self.export_intern);
            for prefix in prefixes {
                #[cfg(test)]
                super::super::slice_timing::record_work("group_staged_key", 1);
                self.replacement_checkpoint(false);
                let prior_prefix = group.table.lookup_prefix(prefix);
                let old_source = prior_prefix.route.map(|r| r.peer);
                if group.per_client_best {
                    // ADR-0126 Decision 2: first-permitted winner walk
                    // + runner-up lane.
                    let deltas_before = out.deltas.len();
                    let stage = if let Some(prepared) =
                        pcb.as_mut().and_then(|pcb| pcb.prefixes.remove(prefix))
                    {
                        // The loop below drains everything but the denials.
                        let rows = prepared.rows;
                        per_client_best_result.announce = rows.announce;
                        per_client_best_result.next_hop_override = rows.next_hop_override;
                        per_client_best_result.withdraw = rows.withdraw;
                        per_client_best_result.local_sources = rows.local_sources;
                        per_client_best_result
                            .policy_filtered
                            .extend(rows.policy_filtered);
                        out.otc_blocked.extend(prepared.otc_blocked);
                        for page in prepared.evals {
                            out.evals.absorb(page);
                        }
                        prepared.stage
                    } else {
                        Self::distribute_group_per_client_best_prefix(
                            &self.ribs,
                            &self.unicast_prefix_peers,
                            &group.table,
                            &prior_prefix,
                            &self.peer_is_rr_client,
                            prefix,
                            self.selection_deferral.as_ref().is_some_and(|deferral| {
                                deferral.selection_deferred(crate::manager::helpers::prefix_family(
                                    prefix,
                                ))
                            }),
                            group.is_ebgp,
                            group.interpret_rfc1997,
                            group.is_rr_client,
                            group.local_role,
                            self.cluster_id,
                            Some(&group.sendable),
                            Some(&group.llgr),
                            chain.as_ref(),
                            memo,
                            &mut out.evals,
                            &mut per_client_best_result,
                            &mut out.otc_blocked,
                        )
                    };
                    // The winner announce (at most one — the walk
                    // stages a single `path_id 0` winner), captured
                    // for the lane-transition supersession decision.
                    let winner_announce = per_client_best_result
                        .announce
                        .first()
                        .map(|route| route.peer);
                    let source_path_ids =
                        std::mem::take(&mut per_client_best_result.received_source_path_ids);
                    for (index, (route, nh)) in per_client_best_result
                        .announce
                        .drain(..)
                        .zip(per_client_best_result.next_hop_override.drain(..))
                        .enumerate()
                    {
                        let (prior_route, prior_handle) = if route.path_id == 0 {
                            (prior_prefix.route, prior_prefix.handle)
                        } else {
                            group
                                .table
                                .lookup_route_and_handle(&route.prefix, route.path_id)
                        };
                        let prior_source_attrs =
                            super::payload::capture_prior_source_attrs_with_route(
                                group,
                                *prefix,
                                route.path_id,
                                prior_route,
                            );
                        let prior = PriorGroupSlots::capture_with_route(
                            group,
                            *prefix,
                            route.path_id,
                            prior_route,
                            prior_handle,
                            &mut |force| {
                                self.replacement_checkpoint(force);
                            },
                        );
                        out.deltas.push(GroupDelta {
                            prefix: *prefix,
                            path_id: route.path_id,
                            local_source: per_client_best_result
                                .local_sources
                                .remove(&(route.prefix, route.path_id)),
                            received_source_path_id: source_path_ids
                                .get(index)
                                .copied()
                                .unwrap_or(0),
                            new: Some((route, nh)),
                            old_source,
                            prior_source_attrs,
                            prior,
                            policy_label: stage.winner_label.clone(),
                            source_attrs: stage.winner_source_attrs.clone(),
                            lane: stage.runner_up.clone(),
                        });
                    }
                    for (p, path_id) in per_client_best_result.withdraw.drain(..) {
                        let (prior_route, prior_handle) = if path_id == 0 {
                            (prior_prefix.route, prior_prefix.handle)
                        } else {
                            group.table.lookup_route_and_handle(&p, path_id)
                        };
                        out.deltas.push(GroupDelta {
                            prefix: p,
                            path_id,
                            new: None,
                            local_source: None,
                            received_source_path_id: 0,
                            old_source: prior_route.map(|r| r.peer),
                            prior_source_attrs:
                                super::payload::capture_prior_source_attrs_with_route(
                                    group,
                                    p,
                                    path_id,
                                    prior_route,
                                ),
                            prior: PriorGroupSlots::capture_with_route(
                                group,
                                p,
                                path_id,
                                prior_route,
                                prior_handle,
                                &mut |force| {
                                    self.replacement_checkpoint(force);
                                },
                            ),
                            policy_label: None,
                            source_attrs: None,
                            lane: None,
                        });
                    }
                    // Winner-side tag-only transition, mirroring the
                    // plain arm's hook below: the pass staged nothing
                    // for this prefix (winner equality-suppressed)
                    // while the WINNER's source control communities
                    // moved — rs-control members' verdicts on the
                    // staged entry may flip with no wire change.
                    // A lane change needs no flag here: wherever a fallback
                    // list exists the lane entry is one of its entries,
                    // compared by the same predicate below.
                    let mut rs_view_moved = false;
                    if out.deltas.len() == deltas_before
                        && let Some(transition) = group.rs_tag_transition_with_staged(
                            *prefix,
                            prior_prefix.route,
                            prior_prefix.handle,
                            stage.winner_source_attrs.as_ref(),
                        )
                    {
                        if out.rs_transitions.capacity() == 0 {
                            self.replacement_checkpoint(true);
                            out.rs_transitions.reserve_exact(prefixes.len());
                            self.replacement_checkpoint(true);
                        }
                        out.rs_transitions.push(transition);
                        rs_view_moved = true;
                    }
                    // Lane transition (ADR-0126 Decision 5), equality-
                    // suppressed against the PRIOR lane entry:
                    // `routes_equal` includes the source peer, so a
                    // content-equal same-source reinstall is suppressed
                    // while a source flip never is. The SOURCE control
                    // communities must also be equal: lane entries
                    // carry source attributes so rs-control tag
                    // transitions extend to them — a control-community
                    // change the chain erases post-policy would
                    // otherwise flip `source(w)`'s suppress/prepend
                    // verdict with no recorded transition. The
                    // recomputed lane commits below regardless
                    // (Decision 6).
                    let prior = group.runner_up.get(prefix);
                    let (content_unchanged, control_unchanged) = match (prior, &stage.runner_up) {
                        (Some(old), Some(new)) => (
                            old.local_source == new.local_source
                                && crate::manager::helpers::unicast_routes_equal(
                                    &old.route,
                                    old.nh.as_ref(),
                                    &new.route,
                                    new.nh.as_ref(),
                                ),
                            source_control_input(old.source_attrs.as_ref())
                                == source_control_input(new.source_attrs.as_ref()),
                        ),
                        (None, None) => (true, true),
                        _ => (false, true),
                    };
                    if !(content_unchanged && control_unchanged) {
                        // The member the transition emits toward: the
                        // new entry's winner source, or the REPLACED
                        // entry's for a retire (how the retire arm
                        // knows `source(w)` — lane-only when the
                        // winner is unchanged, the OLD winner source
                        // on all-candidates-gone). Cleared when the
                        // winner announce delta's own arms already
                        // rewrite the target's slot: toward its NEW
                        // source (which reads `GroupDelta::lane`
                        // directly), and toward any OTHER member as
                        // the flip-away `w'` announce.
                        let target = stage
                            .runner_up
                            .as_ref()
                            .map(|entry| entry.winner_source)
                            .or_else(|| prior.map(|entry| entry.winner_source));
                        let emit_target = target.filter(|target| match winner_announce {
                            Some(source) => {
                                if stage.runner_up.is_some() {
                                    // Announce lane arm: superseded
                                    // unless the winner source is
                                    // unchanged (same-source content
                                    // change — the winner arm skips
                                    // its own source's slot).
                                    old_source == Some(*target)
                                } else {
                                    // Retire arm: superseded when the
                                    // winner flipped away from the
                                    // target (it receives `w'`).
                                    source == *target
                                }
                            }
                            None => true,
                        });
                        if out.lane_deltas.capacity() == 0 {
                            self.replacement_checkpoint(true);
                            out.lane_deltas.reserve_exact(prefixes.len());
                            self.replacement_checkpoint(true);
                        }
                        out.lane_deltas.push(LaneDelta {
                            prefix: *prefix,
                            new: stage.runner_up.clone(),
                            prior: prior.cloned(),
                            old_source: prior.map(|entry| entry.route.peer),
                            emit_target,
                            prior_source_attrs: prior.and_then(|entry| entry.source_attrs.clone()),
                            content_unchanged,
                        });
                    }
                    // RFC 7947 fallback view: where a walked candidate may
                    // be suppressed toward some member, an rs-control
                    // member's slot can move with the lane, a tag-only
                    // transition or the fallback list alone. Without a
                    // `path_id 0` winner delta (whose prior covers the
                    // slot) the member diff needs this prior snapshot.
                    let prior_fallback = (!group.rs_fallback.is_empty())
                        .then(|| group.rs_fallback.get(prefix))
                        .flatten();
                    let winner_delta = out.deltas[deltas_before..]
                        .iter()
                        .any(|delta| delta.path_id == 0);
                    // A winner delta over an old or new fallback list may
                    // move an rs-control member's next-hop action on its
                    // fallback slot: keep the action-equivalence check on
                    // when some fallback entry carries one.
                    out.has_next_hop_actions |= winner_delta
                        && prior_fallback
                            .into_iter()
                            .chain(stage.rs_fallback.iter())
                            .any(super::RsFallback::has_next_hop_actions);
                    if (prior_fallback.is_some() || stage.rs_fallback.is_some())
                        && !winner_delta
                        && (rs_view_moved
                            || !stage.release_fallback_equal.unwrap_or_else(|| {
                                super::payload::rs_fallback_equal(
                                    prior_fallback,
                                    stage.rs_fallback.as_ref(),
                                )
                            }))
                    {
                        let prior = PriorGroupSlots::capture_with_route(
                            group,
                            *prefix,
                            0,
                            prior_prefix.route,
                            prior_prefix.handle,
                            &mut |force| {
                                self.replacement_checkpoint(force);
                            },
                        );
                        if out.rs_priors.capacity() == 0 {
                            self.replacement_checkpoint(true);
                            out.rs_priors.reserve_exact(prefixes.len());
                            self.replacement_checkpoint(true);
                        }
                        out.rs_priors.push((*prefix, prior));
                    }
                    lane_updates.push((*prefix, stage.runner_up, stage.rs_fallback));
                    continue;
                }
                // RFC 7947 decisions at the member-emit seams are made
                // on the pre-policy SOURCE (the Loc-RIB best this pass
                // stages from); capture its attributes for the deltas
                // and the table residue.
                let source_attrs = self.loc_rib.get(prefix).and_then(capture_source_attrs);
                let deltas_before = out.deltas.len();
                let mut target = crate::manager::distribution::ExportTarget::Group {
                    evals: &mut out.evals,
                    local_role: group.local_role,
                    otc_blocked: &mut out.otc_blocked,
                };
                Self::distribute_single_best_prefix_with_prior(
                    &self.loc_rib,
                    &group.table,
                    Some(&prior_prefix),
                    &self.peer_is_rr_client,
                    prefix,
                    self.selection_deferred(crate::manager::helpers::prefix_family(prefix)),
                    &mut target,
                    group.is_ebgp,
                    group.interpret_rfc1997,
                    // Group staging is rs-control-agnostic: control
                    // communities diverge per TARGET, so they are
                    // enforced at the member-emit seams (LAN-474 —
                    // matrix walk, resync, join/refresh replay), never
                    // against the shared staged winner.
                    None,
                    group.is_rr_client,
                    self.cluster_id,
                    Some(&group.sendable),
                    Some(&group.llgr),
                    chain.as_ref(),
                    None, // ORF disqualifies from grouping — never present here
                    None, // so do conditional advertisements (ADR-0137)
                    memo,
                    &mut result,
                    // A private repair replaces the complete route. Wire-equal
                    // metadata changes (for example peer_router_id) must reach
                    // the adopted table even when a reload clears the policy.
                    replace_existing && old_source.is_some(),
                    &mut || {},
                );
                // Single-best stages at most one evaluation per prefix;
                // its decision-attribution label tags the staged entry (or
                // the denial residue) for join-time counter replay.
                let label = out.evals.take_last().and_then(|(label, _, _)| label);
                let source_path_ids = std::mem::take(&mut result.received_source_path_ids);
                for (index, (route, nh)) in result
                    .announce
                    .drain(..)
                    .zip(result.next_hop_override.drain(..))
                    .enumerate()
                {
                    let (prior_route, prior_handle) = if route.path_id == 0 {
                        (prior_prefix.route, prior_prefix.handle)
                    } else {
                        group
                            .table
                            .lookup_route_and_handle(&route.prefix, route.path_id)
                    };
                    if prior_route.is_some_and(|old| {
                        crate::manager::helpers::routes_equal_for_target(old, &route, group.is_ebgp)
                    }) {
                        let action = group
                            .nh_override_with_handle((route.prefix, route.path_id), prior_handle);
                        if action != nh {
                            self.replacement_checkpoint(true);
                            out.prior_equal_actions
                                .insert((route.prefix, route.path_id), action);
                            self.replacement_checkpoint(true);
                        }
                    }
                    let prior_source_attrs = super::payload::capture_prior_source_attrs_with_route(
                        group,
                        *prefix,
                        route.path_id,
                        prior_route,
                    );
                    let prior = PriorGroupSlots::capture_with_route(
                        group,
                        *prefix,
                        route.path_id,
                        prior_route,
                        prior_handle,
                        &mut |force| {
                            self.replacement_checkpoint(force);
                        },
                    );
                    out.deltas.push(GroupDelta {
                        prefix: *prefix,
                        path_id: route.path_id,
                        local_source: result.local_sources.remove(&(route.prefix, route.path_id)),
                        received_source_path_id: source_path_ids.get(index).copied().unwrap_or(0),
                        new: Some((route, nh)),
                        old_source,
                        prior_source_attrs,
                        prior,
                        policy_label: label.clone(),
                        source_attrs: source_attrs.clone(),
                        lane: None,
                    });
                }
                for (p, path_id) in result.withdraw.drain(..) {
                    let (prior_route, prior_handle) = if path_id == 0 {
                        (prior_prefix.route, prior_prefix.handle)
                    } else {
                        group.table.lookup_route_and_handle(&p, path_id)
                    };
                    out.deltas.push(GroupDelta {
                        prefix: p,
                        path_id,
                        new: None,
                        local_source: None,
                        received_source_path_id: 0,
                        old_source: prior_route.map(|r| r.peer),
                        prior_source_attrs: super::payload::capture_prior_source_attrs_with_route(
                            group,
                            p,
                            path_id,
                            prior_route,
                        ),
                        prior: PriorGroupSlots::capture_with_route(
                            group,
                            p,
                            path_id,
                            prior_route,
                            prior_handle,
                            &mut |force| {
                                self.replacement_checkpoint(force);
                            },
                        ),
                        policy_label: None,
                        source_attrs: None,
                        lane: None,
                    });
                }
                if out.deltas.len() == deltas_before
                    && let Some(transition) = group.rs_tag_transition_with_staged(
                        *prefix,
                        prior_prefix.route,
                        prior_prefix.handle,
                        source_attrs.as_ref(),
                    )
                {
                    if out.rs_transitions.capacity() == 0 {
                        self.replacement_checkpoint(true);
                        out.rs_transitions.reserve_exact(prefixes.len());
                        self.replacement_checkpoint(true);
                    }
                    out.rs_transitions.push(transition);
                }
                if labeled_filtered.capacity() == 0 && !result.policy_filtered.is_empty() {
                    self.replacement_checkpoint(true);
                    labeled_filtered.reserve_exact(prefixes.len());
                    self.replacement_checkpoint(true);
                }
                labeled_filtered.extend(
                    result
                        .policy_filtered
                        .drain(..)
                        .map(|key| (key, label.clone())),
                );
            }
        }
        if per_client_best {
            labeled_filtered = per_client_best_result.policy_filtered;
        }
        self.replacement_checkpoint(true);
        // The committed table forgets a withdrawn row's provenance; keep the
        // exempt rows withdrawn outright while our End-of-RIB may be held,
        // for a GR helper's flap.
        if !speculative && self.helper_stale_may_hold_any() {
            let withdrawn = out
                .deltas
                .iter()
                .filter(|delta| delta.new.is_none() && delta.withdrawn_exempt())
                .map(|delta| (delta.prefix, delta.path_id));
            self.record_hold_exempt_withdrawn(
                super::super::HoldWithdrawOwner::Group(gid),
                withdrawn,
                "group_commit",
            );
        }
        if adjust_rejections {
            self.adjust_staged_unicast_rejections(gid, None, prefixes, false);
        }
        let dirty = self.with_staged_group(gid, |group, readiness, live| {
            let mut checkpoint = || {
                checkpoint_with_summary_reader(
                    readiness,
                    cfg!(test).then_some("staged_table_commit"),
                    false,
                    live,
                );
            };
            // Keys whose rs-control count correction this commit may move.
            let founder_index = group.rs_index_proof == Some(super::RsIndexProof::Founder);
            let rs_touched: Vec<(Prefix, u32)> = if group.has_rs_members() || founder_index {
                let keys: crate::fast_hash::FastSet<(Prefix, u32)> = out
                    .deltas
                    .iter()
                    .map(|delta| (delta.prefix, delta.path_id))
                    .chain(lane_updates.iter().map(|(prefix, _, _)| (*prefix, 0)))
                    .chain(
                        out.rs_transitions
                            .iter()
                            .map(|transition| (transition.prefix, transition.path_id)),
                    )
                    .inspect(|_| checkpoint())
                    .collect();
                keys.into_iter().collect()
            } else {
                Vec::new()
            };
            if !paged_members {
                group.rs_adjust_before_commit(&rs_touched, &mut checkpoint);
            }
            for delta in &out.deltas {
                checkpoint();
                if speculative {
                    if delta.new.is_some() && delta.old_source.is_none() {
                        group.table.prepare_first_group_insert();
                    }
                    if delta.local_source.is_some() {
                        group.table.prepare_first_group_local_sources();
                    }
                }
                group.apply_delta(delta);
            }
            // Lane commits live in this commit block ON PURPOSE: the
            // `join_group` table-build pass discards the returned output
            // but must still leave a fully populated lane behind.
            for (prefix, entry, rs_fallback) in lane_updates {
                checkpoint();
                group.apply_lane(prefix, entry);
                group.apply_rs_fallback(prefix, rs_fallback);
            }
            group.commit_rs_transitions(&out.rs_transitions, &mut checkpoint);
            if paged_members || founder_index {
                group.reindex_rs_keys(&rs_touched, &mut checkpoint);
                if founder_index {
                    group.rs_index_proof = Some(super::RsIndexProof::Founder);
                }
            } else {
                group.rs_adjust_after_commit(&rs_touched, &mut checkpoint);
            }
            group.record_otc_blocked(prefixes, &out.otc_blocked, &mut checkpoint);
            if !paged_pcb_denials {
                group.record_policy_filtered(prefixes, &labeled_filtered, &mut checkpoint);
            }
            // The release delivers each staged delta to dirty members as well.
            // Their page records these same tombstones and source-flip withdrawals.
            if !paged_members && !group.dirty_members.is_empty() {
                for delta in &out.deltas {
                    checkpoint();
                    if delta.new.is_none() {
                        group.tombstones.insert((delta.prefix, delta.path_id));
                    }
                }
                // A member ALREADY dirty when a source flip stages onto it
                // never reaches the per-member matrix (its pass takes the
                // resync arm), so its member-scoped withdraw of the displaced
                // route would be lost: the key stays IN the table (invisible
                // to tombstones) and the resync announces table ∖ own-sourced.
                // Record it as an extra (over-)withdraw at staging; the
                // resync's `member_retains` guard drops it if the source
                // flips back before the resync runs.
                Some(
                    group
                        .dirty_members
                        .iter()
                        .inspect(|_| checkpoint())
                        .copied()
                        .collect::<Vec<_>>(),
                )
            } else {
                None
            }
        });
        if let Some(dirty) = dirty {
            self.replacement_checkpoint(true);
            let scoped_reads = self.replacement_summary_groups.is_some();
            for member in dirty {
                self.replacement_checkpoint(false);
                let lost: Vec<(Prefix, u32)> = out
                    .member_scoped_withdraws(member, || self.replacement_checkpoint(false))
                    .collect();
                if lost.is_empty() {
                    continue;
                }
                let unicast = &mut self
                    .pending_extra_withdraws
                    .entry(member)
                    .or_default()
                    .unicast;
                if scoped_reads {
                    let mut unicast = std::mem::take(unicast);
                    unicast.extend(
                        lost.into_iter()
                            .inspect(|_| self.replacement_checkpoint(false)),
                    );
                    self.pending_extra_withdraws
                        .get_mut(&member)
                        .expect("existing withdrawals")
                        .unicast = unicast;
                } else {
                    let readiness = &self.replacement_readiness;
                    unicast.extend(lost.into_iter().inspect(|_| {
                        super::super::replacement_readiness_checkpoint(readiness, false);
                    }));
                }
            }
            self.refresh_group_residue_gauge();
        }
        if adjust_rejections {
            self.adjust_staged_unicast_rejections(gid, None, prefixes, true);
        }
        self.replacement_checkpoint(true);
        retire_vec(&mut labeled_filtered, &mut || {
            self.replacement_checkpoint(false);
        });
        self.replacement_checkpoint(true);
        #[cfg(test)]
        {
            let evals = out.evals.totals.iter().map(|(_, _, n)| n).sum::<u64>();
            super::super::slice_timing::record_work(
                "group_policy_evals",
                usize::try_from(evals).unwrap(),
            );
            super::super::slice_timing::record_work(
                "group_stage_checkpoints",
                super::super::slice_timing::checkpoint_count() - growth_before.2,
            );
            super::super::slice_timing::record_work(
                "group_rehashed_keys",
                crate::test_support::REHASHED_KEYS.get() - growth_before.0,
            );
            super::super::slice_timing::record_work(
                "group_growing_slab_slots",
                crate::test_support::GROWING_SLAB_SLOTS.get() - growth_before.1,
            );
        }
        if borrowed {
            memo.detach(&mut self.export_intern);
        }
        out
    }

    /// Run the shared VPN staging pass for every VPN-staging group over
    /// the pass's changed RD+prefix identities. Deltas are committed to
    /// the group tables here; `recompute_and_distribute_vpn` emits them
    /// per member via the RT-pass source-flip matrix (Φ applied at emit
    /// for RTC-negotiated groups).
    ///
    /// With `targets`, groups with no member in it are skipped.
    pub(in crate::manager) fn stage_vpn_update_groups(
        &mut self,
        changed: &HashSet<VpnRouteKey>,
        targets: Option<&HashSet<PeerId>>,
    ) -> HashMap<usize, VpnGroupStageOutput> {
        let mut staged = HashMap::new();
        if changed.is_empty() || self.group_ribs.is_empty() {
            return staged;
        }
        let gids: Vec<usize> = self
            .group_ribs
            .iter()
            .filter(|(_, group)| {
                self.replacement_checkpoint(false);
                group.stages_vpn()
                    && targets.is_none_or(|targets| {
                        group.members.iter().any(|member| {
                            self.replacement_checkpoint(false);
                            targets.contains(member)
                        })
                    })
            })
            .map(|(gid, _)| *gid)
            .collect();
        for gid in gids {
            self.replacement_checkpoint(false);
            staged.insert(gid, self.stage_group_vpn_keys(gid, changed));
        }
        staged
    }

    /// One shared VPN export-tail pass for `gid` over `keys`, reusing
    /// `stage_vpn_routes`'s single-best body with split horizon lifted
    /// out (`ExportTarget::Group`) and the group table's VPN maps as the
    /// diff baseline — the SAME body as the per-peer path, parameterized,
    /// never copied (design risk 1). Deltas are committed before
    /// returning; VPN tombstones extend when a member is already dirty.
    #[expect(
        clippy::too_many_lines,
        reason = "keep staging and its readiness-aware temporary retirement in one transaction"
    )]
    pub(super) fn stage_group_vpn_keys(
        &mut self,
        gid: usize,
        keys: &HashSet<VpnRouteKey>,
    ) -> VpnGroupStageOutput {
        // Shared VPN tables move even when every member's outbound send defers.
        if !keys.is_empty() {
            self.advance_advertised_pages_except_flowspec();
        }
        self.replacement_checkpoint(true);
        let mut out = VpnGroupStageOutput {
            deltas: Vec::with_capacity(keys.len()),
            ..VpnGroupStageOutput::default()
        };
        self.replacement_checkpoint(true);
        let mut denials: Vec<(VpnRouteKey, VpnDenialRecord)> = Vec::new();
        let adjust_rejections;
        {
            let Some(group) = self.group_ribs.get(&gid) else {
                return out;
            };
            adjust_rejections = !group.visible_rejections.is_empty();
            // `share()`, not `clone()` — ADR-0096 term hit counters, as
            // in `stage_group_prefixes`.
            let chain = group.export_chain.as_ref().map(PolicyChain::share);
            let mut announce: Vec<VpnRibRoute> = Vec::new();
            let mut withdraw: Vec<VpnRibRouteKey> = Vec::new();
            let mut ignored_otc_blocked = Vec::new();
            let context = crate::manager::VpnLabeledStagingContext {
                loc_rib: &self.loc_rib,
                ribs: &self.ribs,
                rib_out: &group.table,
                peer_is_rr_client: &self.peer_is_rr_client,
                target_is_ebgp: group.is_ebgp,
                interpret_rfc1997: group.interpret_rfc1997,
                target_is_rr_client: group.is_rr_client,
                cluster_id: self.cluster_id,
                sendable: Some(&group.sendable),
                llgr: Some(&group.llgr),
                orr_ctx: None,              // ORR disqualifies from grouping.
                add_path_send_limits: None, // Effective cap is inapplicable to grouped peers.
                add_path_send_families: &[],
                export_pol: chain.as_ref(),
                force: false,
            };
            // Reused single-key set: the staging body iterates a key set,
            // but the delta needs per-key `old` capture and eval labels.
            let mut key_set: HashSet<VpnRouteKey> = HashSet::with_capacity(1);
            for key in keys {
                self.replacement_checkpoint(false);
                key_set.clear();
                key_set.insert(*key);
                let mut target = crate::manager::distribution::ExportTarget::Group {
                    evals: &mut out.evals,
                    local_role: group.local_role,
                    otc_blocked: &mut ignored_otc_blocked,
                };
                Self::stage_vpn_routes(
                    &context,
                    &key_set,
                    &mut target,
                    // RT gate deferred to member emit: Φ is per-member
                    // state, applied by the RT-pass matrix (the delta
                    // carries `old` for exactly that).
                    None,
                    &mut announce,
                    &mut withdraw,
                    Some(&mut self.export_intern),
                );
                // Single-best stages at most one eval per key: a Permit
                // labels the staged entry; a Deny lands in the persistent
                // denial residue (join-time counter replay).
                let last = out.evals.take_last();
                let label = match &last {
                    Some((label, PolicyAction::Permit, _)) => label.clone(),
                    _ => None,
                };
                if let Some((label, PolicyAction::Deny, source)) = last {
                    // The evaluated route is the Loc-RIB best (group
                    // targets never carry ORR); its RTs let an RTC
                    // member's join replay Φ-gate the denial.
                    let rts = self
                        .loc_rib
                        .get_vpn(key)
                        .map(|best| best.extended_communities().to_vec())
                        .unwrap_or_default();
                    denials.push((*key, (source, label, rts)));
                }
                let rib_key = VpnRibRouteKey {
                    nlri_key: *key,
                    path_id: 0,
                };
                if announce.is_empty() && withdraw.is_empty() {
                    if group.vpn_rt_passthrough {
                        continue;
                    }
                    // Export policy can normalize extended communities so the
                    // post-policy route compares equal even though the received
                    // Route Targets changed. Borrow first so unchanged keys
                    // allocate nothing, and emit a delta only when the source
                    // extended communities differ so `vpn_source_attrs` updates
                    // and RTC members whose membership flips receive the
                    // announce or withdrawal.
                    let Some(existing) = group.table.get_vpn(&rib_key) else {
                        continue;
                    };
                    let old_source = group.vpn_source_attrs.get(key);
                    let new_source = self.loc_rib.get_vpn(key).map(|best| &best.attributes);
                    let old_ecs = old_source.map_or_else(
                        || existing.extended_communities(),
                        |attrs| attrs.extended_communities(),
                    );
                    let new_ecs = new_source.map_or_else(
                        || existing.extended_communities(),
                        |attrs| attrs.extended_communities(),
                    );
                    if old_ecs != new_ecs {
                        let existing_owned = existing.clone();
                        let new_src = new_source
                            .filter(|attrs| {
                                attrs.extended_communities()
                                    != existing_owned.extended_communities()
                            })
                            .map(Arc::clone);
                        out.deltas.push(VpnGroupDelta {
                            key: *key,
                            new: Some(existing_owned.clone()),
                            new_source_attrs: new_src,
                            old: Some(existing_owned),
                            old_source_attrs: old_source.map(Arc::clone),
                            post_policy_unchanged: true,
                            policy_label: label,
                        });
                    }
                    continue;
                }
                // Prior staged entry and pre-policy source attributes,
                // captured before commit — one clone per delta, total
                // (slice 2's Φ(old) / Φ(new) inputs).
                let old = group.table.get_vpn(&rib_key).cloned();
                let old_source_attrs = (!group.vpn_rt_passthrough)
                    .then(|| group.vpn_source_attrs.get(key).cloned())
                    .flatten();
                let new_source_attrs = (!group.vpn_rt_passthrough)
                    .then(|| {
                        self.loc_rib
                            .get_vpn(key)
                            .map(|best| Arc::clone(&best.attributes))
                    })
                    .flatten();
                for route in announce.drain(..) {
                    let new_src = new_source_attrs.as_ref().and_then(|attrs| {
                        (attrs.extended_communities() != route.extended_communities())
                            .then(|| Arc::clone(attrs))
                    });
                    out.deltas.push(VpnGroupDelta {
                        key: *key,
                        new: Some(route),
                        new_source_attrs: new_src,
                        old: old.clone(),
                        old_source_attrs: old_source_attrs.clone(),
                        post_policy_unchanged: false,
                        policy_label: label.clone(),
                    });
                }
                for rib_key in withdraw.drain(..) {
                    debug_assert_eq!(rib_key.path_id, 0, "group table stages path 0 only");
                    out.deltas.push(VpnGroupDelta {
                        key: *key,
                        new: None,
                        new_source_attrs: None,
                        old: old.clone(),
                        old_source_attrs: old_source_attrs.clone(),
                        post_policy_unchanged: false,
                        policy_label: None,
                    });
                }
            }
            retire_vec(&mut ignored_otc_blocked, &mut || {
                self.replacement_checkpoint(false);
            });
            self.replacement_checkpoint(true);
        }
        self.replacement_checkpoint(true);
        let rejected_keys = keys.iter().map(|&nlri_key| {
            ExactExportKey::Vpn(VpnRibRouteKey {
                nlri_key,
                path_id: 0,
            })
        });
        let in_scope = |key: &ExactExportKey| matches!(key, ExactExportKey::Vpn(key) if key.path_id == 0 && keys.contains(&key.nlri_key));
        if adjust_rejections {
            self.adjust_staged_rejections(gid, None, &rejected_keys, in_scope, false);
        }
        let dirty = self.with_staged_group(gid, |group, readiness, live| {
            let checkpoint = || checkpoint_with_summary_reader(readiness, None, false, live);
            for delta in &out.deltas {
                checkpoint();
                group.apply_vpn_delta(delta);
            }
            // Denial-residue transition scope: this pass's keys replace their
            // prior records (the `record_policy_filtered` shape).
            for key in keys {
                checkpoint();
                group.vpn_policy_denied.remove(key);
            }
            for (key, denial) in denials {
                checkpoint();
                group.vpn_policy_denied.insert(key, denial);
            }
            if group.dirty_members.is_empty() {
                false
            } else {
                group.vpn_tombstones.extend(
                    out.deltas
                        .iter()
                        .filter(|d| {
                            checkpoint();
                            d.new.is_none()
                        })
                        .map(|d| d.key),
                );
                true
            }
        });
        if dirty {
            self.refresh_group_residue_gauge();
        }
        if adjust_rejections {
            self.adjust_staged_rejections(gid, None, &rejected_keys, in_scope, true);
        }
        self.replacement_checkpoint(true);
        out
    }
}

impl GroupRibOut {
    pub(in crate::manager) fn has_member_rejections(&self) -> bool {
        !self.visible_rejections.is_empty()
    }
}
