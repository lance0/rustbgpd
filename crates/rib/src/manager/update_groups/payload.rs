//! Shared staged payloads and per-member delta emission for update groups.

use crate::PeerId;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rustbgpd_policy::{NextHopAction, PolicyAction, PolicyEvaluation};
use rustbgpd_wire::{ExtendedCommunity, LargeCommunity, PathAttribute, Prefix, VpnRouteKey};

use super::{GroupRibOut, PolicyLabel, RtcMembership};
use crate::attr_set::AttrSet;
use crate::fast_hash::{AddrMap, FastMap, FastSet};
use crate::route::{Route, VpnRibRoute, VpnRibRouteKey};

/// One entry of a shared group staging pass: the new staged route (or a
/// withdrawal) for a `(prefix, path_id)` key, plus the source peer of
/// the entry it replaced and prior slots for member-specific admission.
#[derive(Debug, Clone)]
pub(in crate::manager) struct GroupDelta {
    pub(in crate::manager) prefix: Prefix,
    pub(in crate::manager) path_id: u32,
    /// Newly staged post-policy route + its next-hop-override flag, or
    /// `None` for a withdrawal.
    pub(in crate::manager) new: Option<(Route, Option<NextHopAction>)>,
    pub(in crate::manager) local_source: Option<crate::adj_rib_out::LocalExportSource>,
    /// Source peer of the group-table entry this delta replaces, read
    /// BEFORE commit. `None` = the key was not previously staged.
    pub(in crate::manager) old_source: Option<PeerId>,
    /// Plain groups retain only SOURCE control attributes for prior eligibility;
    /// full route/lane snapshots are confined to per-client-best groups.
    pub(in crate::manager) prior_source_attrs: Option<Arc<AttrSet>>,
    /// The old shared entry and exception lane, read before this pass commits.
    /// Receivers resolve their actual prior slot for admission and equality.
    pub(in crate::manager) prior: Option<Box<PriorGroupSlots>>,
    /// Decision attribution of the permitting evaluation (`None` = absent or
    /// empty chain). Retained on the staged entry so a later join can
    /// replay the member's export counters without re-running policy.
    pub(in crate::manager) policy_label: Option<PolicyLabel>,
    /// Pre-policy SOURCE attributes of an announce delta (`None` for a
    /// withdrawal, or when the source carries no communities). RFC 7947
    /// control decisions — per-target suppression and prepend — are
    /// made on the source route, exactly like the ungrouped path's
    /// pre-policy gate; only the scrub reads the post-policy `new`.
    pub(in crate::manager) source_attrs: Option<Arc<AttrSet>>,
    /// ADR-0126 Decision 5: the RECOMPUTED (post-pass) exception-lane
    /// entry for this delta's prefix, carried on per-client-best
    /// announce deltas so [`emit_group_deltas_for_member_with_checkpoint`] stays a
    /// self-contained free fn. The `member == source(w_new)` arm reads
    /// it directly: a member becoming the winner's source receives the
    /// runner-up substitution (or a withdraw when the lane is empty)
    /// instead of the shared announce. Always `None` for plain groups,
    /// for withdraw deltas (no winner ⇒ no runner-up), and for
    /// non-zero-path residue withdraws.
    pub(in crate::manager) lane: Option<RunnerUp>,
}

/// Prior advertised slots retained only for a changed group key's delta.
#[derive(Debug, Clone)]
pub(in crate::manager) struct PriorGroupSlots {
    pub(super) route: Route,
    pub(super) local_source: Option<crate::adj_rib_out::LocalExportSource>,
    pub(super) nh: Option<NextHopAction>,
    pub(super) source_attrs: Option<Arc<AttrSet>>,
    pub(super) lane: Option<RunnerUp>,
    /// The prior RFC 7947 fallback list ([`GroupRibOut::rs_fallback`]).
    pub(super) rs_fallback: Option<super::RsFallback>,
}

impl PriorGroupSlots {
    pub(super) fn capture_with_route(
        group: &GroupRibOut,
        prefix: Prefix,
        path_id: u32,
        prior_route: Option<&Route>,
        prior_handle: Option<u32>,
        checkpoint: &mut impl FnMut(bool),
    ) -> Option<Box<Self>> {
        if !group.per_client_best {
            return None;
        }
        let route = prior_route?;
        checkpoint(true);
        let prior = Box::new(Self {
            route: route.clone(),
            local_source: group.table.local_export_source(&prefix, path_id),
            nh: group.nh_override_with_handle((prefix, path_id), prior_handle),
            source_attrs: if group.source_control_passthrough {
                capture_source_attrs(route)
            } else {
                group.source_attrs.get(&(prefix, path_id)).cloned()
            },
            lane: (group.per_client_best && path_id == 0)
                .then(|| group.runner_up.get(&prefix).cloned())
                .flatten(),
            rs_fallback: (path_id == 0 && !group.rs_fallback.is_empty())
                .then(|| group.rs_fallback.get(&prefix).cloned())
                .flatten(),
        });
        checkpoint(true);
        Some(prior)
    }

    pub(in crate::manager) fn adv_entry(&self, member: PeerId) -> Option<AdvEntry<'_>> {
        if self.route.peer != member {
            return Some(AdvEntry {
                route: &self.route,
                local_source: self.local_source,
                nh: self.nh.as_ref(),
                source_attrs: self.source_attrs.as_ref(),
                policy_label: None,
            });
        }
        self.lane.as_ref().map(RunnerUp::adv_entry)
    }

    /// [`Self::adv_entry`] for an `rs_control_communities` member: the
    /// prior counterpart of [`GroupRibOut::adv_entry_for`].
    pub(in crate::manager) fn adv_entry_for(
        &self,
        member: PeerId,
        rs_control: Option<(u32, u32)>,
    ) -> Option<AdvEntry<'_>> {
        let winner = AdvEntry {
            route: &self.route,
            local_source: self.local_source,
            nh: self.nh.as_ref(),
            source_attrs: self.source_attrs.as_ref(),
            policy_label: None,
        };
        resolve_member_slot(
            #[cfg(test)]
            false,
            member,
            rs_control,
            winner,
            self.lane.as_ref(),
            self.rs_fallback.as_ref(),
            |entry| source_control_input(entry.source_attrs),
        )
    }
}

/// The ONE RFC 7947 resolution of a per-client-best member's slot, shared
/// by the live group view and the prior snapshots: the first candidate in
/// best-path order that the member did not source and whose SOURCE control
/// communities do not suppress toward it — the per-peer walk, which drops
/// suppressed candidates before ranking. `fallback` is the walk's ordered
/// rank-ordered alternatives where control communities or OTC diagnostics
/// require them. OTC-marked diagnostic rows in a blocking-role list
/// cannot supply the member's advertised slot.
pub(in crate::manager) fn resolve_member_slot<'a>(
    #[cfg(test)] counting_index: bool,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    winner: AdvEntry<'a>,
    lane: Option<&'a RunnerUp>,
    fallback: Option<&'a super::RsFallback>,
    control: impl Fn(&AdvEntry<'a>) -> (&'a [u32], &'a [LargeCommunity]),
) -> Option<AdvEntry<'a>> {
    use crate::manager::distribution::rs_control::rs_control_suppressed;
    let eligible = |entry: &AdvEntry<'a>| {
        let (communities, large_communities) = control(entry);
        !rs_control_suppressed(communities, large_communities, rs_control)
    };
    match fallback.filter(|_| rs_control.is_some()) {
        Some(fallback) => {
            if winner.route.peer != member && eligible(&winner) {
                return Some(winner);
            }
            if let Some(slots) = fallback.prepared_slots(rs_control.expect("checked above")) {
                return slots
                    .into_iter()
                    .flatten()
                    .map(|index| fallback[index].adv_entry())
                    .find(|entry| entry.route.peer != member);
            }
            fallback
                .iter()
                .filter(|row| {
                    #[cfg(test)]
                    if counting_index {
                        crate::manager::slice_timing::record_work("pcb_rs_fallback_search", 1);
                    }
                    !fallback.blocks(row)
                })
                .map(RunnerUp::adv_entry)
                .find(|entry| entry.route.peer != member && eligible(entry))
        }
        None => if winner.route.peer == member {
            lane.map(RunnerUp::adv_entry)
        } else {
            Some(winner)
        }
        .filter(eligible),
    }
}

/// Whether a source route carries a community that can suppress it toward
/// some RFC 7947 target, for any route-server ASN: a standard community
/// administered by `0` (`0:PEER`, `0:RS`) or a large community with function
/// `0` (`RS:0:PEER`, `RS:0:0`). A superset of every suppression verdict, so a
/// walk over candidates without one needs no per-member fallback.
pub(in crate::manager) fn may_suppress(communities: &[u32], large: &[LargeCommunity]) -> bool {
    communities.iter().any(|&c| c >> 16 == 0) || large.iter().any(|lc| lc.local_data1 == 0)
}

/// Which members held a key that leaves their group's table.
#[derive(Clone, Copy)]
pub(in crate::manager) struct WithdrawnSlot {
    /// The one member without it, the source of the route. `None` if that
    /// member had another path instead.
    pub(super) without: Option<PeerId>,
    /// A member with control communities must search for its own answer.
    pub(super) rs_search: bool,
}

/// Content equality of two exception-lane payloads, including the SOURCE
/// control communities that drive rs-control verdicts.
pub(in crate::manager) fn runner_up_equal(old: &RunnerUp, new: &RunnerUp) -> bool {
    old.local_source == new.local_source
        && crate::manager::helpers::unicast_routes_equal(
            &old.route,
            old.nh.as_ref(),
            &new.route,
            new.nh.as_ref(),
        )
        && source_control_input(old.source_attrs.as_ref())
            == source_control_input(new.source_attrs.as_ref())
}

/// [`runner_up_equal`] over two RFC 7947 fallback lists.
pub(in crate::manager) fn rs_fallback_equal(
    old: Option<&super::RsFallback>,
    new: Option<&super::RsFallback>,
) -> bool {
    match (old, new) {
        (None, None) => true,
        (Some(old), Some(new)) => {
            old.same_selection_mode(new)
                && old.len() == new.len()
                && old
                    .iter()
                    .zip(new.iter())
                    .all(|(a, b)| runner_up_equal(a, b))
        }
        _ => false,
    }
}

pub(super) fn capture_prior_source_attrs_with_route(
    group: &GroupRibOut,
    prefix: Prefix,
    path_id: u32,
    prior_route: Option<&Route>,
) -> Option<Arc<AttrSet>> {
    if group.per_client_best {
        return None;
    }
    let route = prior_route?;
    if group.source_control_passthrough {
        capture_source_attrs(route)
    } else {
        group.source_attrs.get(&(prefix, path_id)).cloned()
    }
}

/// Capture a source route's attributes for RFC 7947 decisions at the
/// member-emit seams. `None` — no communities at all — keeps the
/// common case allocation-free (the capture itself is an `Arc` clone).
pub(in crate::manager) fn capture_source_attrs(source: &Route) -> Option<Arc<AttrSet>> {
    (!source.communities().is_empty() || !source.large_communities().is_empty())
        .then(|| Arc::clone(&source.attributes))
}

/// One staged runner-up of a per-client-best group (ADR-0126 Decision
/// 3): the exception lane's per-prefix payload — the same shape the
/// group table keeps per staged key: the post-policy route shell with
/// its source peer preserved, the next-hop-override residue, the
/// captured pre-policy SOURCE attributes, and the permitting decision
/// attribution for join-time counter replay.
#[derive(Debug, Clone)]
pub(in crate::manager) struct RunnerUp {
    pub(in crate::manager) route: Route,
    pub(in crate::manager) local_source: Option<crate::adj_rib_out::LocalExportSource>,
    pub(in crate::manager) nh: Option<NextHopAction>,
    pub(in crate::manager) source_attrs: Option<Arc<AttrSet>>,
    pub(in crate::manager) policy_label: Option<PolicyLabel>,
    /// Source of the winner this entry substitutes for. Every ADR-0126
    /// Decision 5 lane arm is member-scoped "toward `source(w)`", and
    /// [`LaneDelta::old_source`] carries the old RUNNER-UP's source —
    /// without this field no emit, count, or replay seam could know
    /// which member the substitution targets.
    pub(in crate::manager) winner_source: PeerId,
}

impl RunnerUp {
    pub(in crate::manager) fn adv_entry(&self) -> AdvEntry<'_> {
        AdvEntry {
            route: &self.route,
            local_source: self.local_source,
            nh: self.nh.as_ref(),
            source_attrs: self.source_attrs.as_ref(),
            policy_label: self.policy_label.as_ref(),
        }
    }
}

/// One slot of a member's derived advertised view — what
/// [`GroupRibOut::adv_entry`] resolves `adv(m)` to at one staged key:
/// the route on the member's wire plus the residue every read seam
/// fetches alongside it. Borrowed from the group: either the staged
/// table entry with its table residue, or the exception-lane
/// runner-up substituting for it with the lane's own payload.
#[derive(Clone, Copy)]
pub(in crate::manager) struct AdvEntry<'a> {
    pub(in crate::manager) route: &'a Route,
    pub(in crate::manager) local_source: Option<crate::adj_rib_out::LocalExportSource>,
    /// Next-hop-override residue for the slot.
    pub(in crate::manager) nh: Option<&'a NextHopAction>,
    /// Modifying-policy groups and [`RunnerUp`] lane entries may carry captured
    /// pre-policy RFC 7947 control attributes. Passthrough mode ignores this
    /// field and derives equivalent input from [`Self::route`]; its dense
    /// staged entries leave the field `None`.
    pub(in crate::manager) source_attrs: Option<&'a Arc<AttrSet>>,
    /// Decision attribution of the permitting evaluation (`None` = absent or
    /// empty chain) — join-time counter replay residue.
    pub(in crate::manager) policy_label: Option<&'a PolicyLabel>,
}

impl AdvEntry<'_> {
    /// Whether a selection hold on the unicast families `held` keeps this row
    /// back. Injected routes that a hold lets pass are never held back.
    pub(in crate::manager) fn held_back(&self, held: [bool; 2]) -> bool {
        held[usize::from(matches!(self.route.prefix, Prefix::V6(_)))]
            && !self
                .local_source
                .is_some_and(|source| source.deferral_exempt)
    }
}

/// One exception-lane transition of a per-client-best staging pass
/// (ADR-0126 Decision 5): the newly staged runner-up (`None` when the
/// lane empties) plus the source of the lane entry it replaced — the
/// old RUNNER-UP's source, never the winner's (that is
/// [`RunnerUp::winner_source`]) — read BEFORE commit; the same
/// `(new, old_source)` shape as [`GroupDelta`]. Carried beside the
/// winner deltas so the lane-only case (runner-up flips or retires
/// while the winner is unchanged) has a first-class encoding, consumed
/// per member by [`emit_lane_deltas_for_member_with_checkpoint`].
#[derive(Debug, Clone)]
pub(in crate::manager) struct LaneDelta {
    pub(in crate::manager) prefix: Prefix,
    pub(in crate::manager) new: Option<RunnerUp>,
    /// The replaced lane slot, before this pass commits its desired view.
    pub(in crate::manager) prior: Option<RunnerUp>,
    pub(in crate::manager) old_source: Option<PeerId>,
    /// The ONE member this transition emits toward, resolved at
    /// staging time (every Decision 5 lane arm is member-scoped
    /// "toward `source(w)`"): the new entry's [`RunnerUp::winner_source`]
    /// for an announce, the REPLACED entry's for a retire — which is
    /// how a retire knows its target after the lane emptied (the
    /// prior entry is read before commit). `None` when the same
    /// pass's winner announce delta supersedes the lane arm — its
    /// `member == source(w_new)` matrix arm already rewrites the
    /// target's slot from [`GroupDelta::lane`], so a lane emission on
    /// top would double-announce or compose announce+withdraw. The
    /// precedence: the winner-delta arms own every member slot they
    /// rewrite; the lane arm owns exactly the slots they skip
    /// (`source(w)` under an unchanged winner source, and the old
    /// `source(w)` on all-candidates-gone).
    pub(in crate::manager) emit_target: Option<PeerId>,
    /// Captured source attributes of the REPLACED lane entry — the
    /// was-side input for rs-control verdict flips across the
    /// transition, mirroring [`RsTagTransition::prior_source_attrs`].
    pub(in crate::manager) prior_source_attrs: Option<Arc<AttrSet>>,
    /// The post-policy lane route is content-equal across the
    /// transition (`routes_equal`) — the transition was recorded only
    /// because the SOURCE control communities moved. The emit arm then
    /// mirrors [`emit_rs_tag_transitions_with_checkpoint`]: nothing toward a non-rs
    /// target (its wire form is unchanged — the per-peer path would
    /// equality-suppress), withdraw/re-announce toward an rs-control
    /// target exactly when its suppress/prepend verdict flips.
    pub(in crate::manager) content_unchanged: bool,
}

/// Outcome of one per-client-best group walk over a prefix (ADR-0126
/// Decision 2): the winner residue for the staged [`GroupDelta`] plus
/// the recomputed exception-lane content. The winner announce/withdraw
/// itself rides the caller's output vectors, like every other
/// distribution body.
#[derive(Default)]
pub(in crate::manager) struct PerClientBestPrefixStage {
    /// Decision attribution of the winner's permitting evaluation, captured
    /// at its own permit point: [`GroupEvalAccumulator::take_last`]
    /// returns the walk's LAST evaluation — the runner-up's permit or
    /// a trailing denial — never the winner's.
    pub(in crate::manager) winner_label: Option<PolicyLabel>,
    /// Captured pre-policy SOURCE attributes of the winner candidate.
    /// The first permitted candidate need not be the Loc-RIB best, so
    /// the caller cannot capture these from the Loc-RIB.
    pub(in crate::manager) winner_source_attrs: Option<Arc<AttrSet>>,
    /// The recomputed runner-up (`None` = lane empty), rebuilt from
    /// scratch every pass — no stale second-best by construction
    /// (ADR-0126 Decision 6).
    pub(in crate::manager) runner_up: Option<RunnerUp>,
    /// Ranked alternatives for member-specific control communities and OTC diagnostics.
    /// Wire selection uses only eligible rows.
    pub(in crate::manager) rs_fallback: Option<super::RsFallback>,
    /// Full list comparison, when the release evaluated it across actor turns.
    pub(super) release_fallback_equal: Option<bool>,
}

/// Communities and large communities carried by a captured source
/// attribute list (empty slices when nothing was captured).
pub(in crate::manager) fn source_control_input(
    attrs: Option<&Arc<AttrSet>>,
) -> (&[u32], &[LargeCommunity]) {
    let Some(attrs) = attrs else {
        return (&[], &[]);
    };
    let communities = attrs
        .iter()
        .find_map(PathAttribute::communities)
        .unwrap_or(&[]);
    let large_communities = attrs
        .iter()
        .find_map(PathAttribute::large_communities)
        .unwrap_or(&[]);
    (communities, large_communities)
}

/// A tag-only transition staged by a pass: the post-policy route was
/// equality-suppressed against the group table (nothing changed on the
/// shared wire) while the SOURCE control communities changed — a
/// difference policy made invisible post-policy. Non-rs members see
/// nothing (their wire form is the unchanged staged route), but an
/// rs-control member's suppress/prepend verdict may flip, so these
/// ride next to the deltas through the per-member emit seam.
#[derive(Debug, Clone)]
pub(in crate::manager) struct RsTagTransition {
    pub(in crate::manager) prefix: Prefix,
    pub(in crate::manager) path_id: u32,
    /// The staged (post-policy) route, re-emitted toward members whose
    /// verdict flips to announce.
    pub(in crate::manager) route: Route,
    /// Next-hop-override residue for the staged entry.
    pub(in crate::manager) nh: Option<NextHopAction>,
    /// Captured source attributes before this pass.
    pub(in crate::manager) prior_source_attrs: Option<Arc<AttrSet>>,
    /// Captured source attributes after this pass.
    pub(in crate::manager) source_attrs: Option<Arc<AttrSet>>,
}

pub(super) enum RsTagChange {
    Unchanged,
    Withdraw,
    Announce { prepend: u8 },
}

impl RsTagTransition {
    /// Compare the pre-policy controls even when export policy erased them
    /// from the shared body. A deferred writer needs the same verdict as emit,
    /// but only the key, not a cloned and rewritten route.
    pub(super) fn change_for(&self, member: PeerId, rs: (u32, u32)) -> RsTagChange {
        use crate::manager::distribution::rs_control::{
            rs_control_prepend_count, rs_control_suppressed,
        };

        if self.route.peer == member {
            return RsTagChange::Unchanged;
        }
        let (old_std, old_large) = source_control_input(self.prior_source_attrs.as_ref());
        let (new_std, new_large) = source_control_input(self.source_attrs.as_ref());
        let was_suppressed = rs_control_suppressed(old_std, old_large, Some(rs));
        if rs_control_suppressed(new_std, new_large, Some(rs)) {
            return if was_suppressed {
                RsTagChange::Unchanged
            } else {
                RsTagChange::Withdraw
            };
        }
        let (rs_asn, member_asn) = rs;
        let prepend = rs_control_prepend_count(new_large, rs_asn, member_asn);
        if was_suppressed || rs_control_prepend_count(old_large, rs_asn, member_asn) != prepend {
            RsTagChange::Announce { prepend }
        } else {
            RsTagChange::Unchanged
        }
    }
}

/// The `Arc`-shared unicast announce payload of one group staging pass:
/// the announce vector and its aligned next-hop-override flags, enqueued
/// per member by `Arc` clone.
pub(in crate::manager) type SharedUnicastPayload = (
    std::sync::Arc<Vec<Route>>,
    std::sync::Arc<Vec<Option<NextHopAction>>>,
);

/// Old advertised slab slot (wire order) and the newly denied input identity.
pub(in crate::manager) type NewDenials = Vec<(u32, crate::manager::PolicyFilteredRouteKey)>;

/// Immutable old-to-new inventory for the strict clean policy-transition
/// path. The route shells and aligned next-hop decisions are materialized once
/// for the whole cohort; transport excludes each target's own source.
pub(in crate::manager) struct CleanPolicyTransitionInventory {
    /// Old denials now advertised. Only these prefixes leave member history.
    pub(in crate::manager) newly_permitted: HashSet<Prefix>,
    /// Old advertised keys in slab order, before member exclusions.
    pub(in crate::manager) withdraw: crate::update::SharedWithdrawals,
    pub(in crate::manager) announce: std::sync::Arc<Vec<Route>>,
    pub(in crate::manager) next_hop_override: std::sync::Arc<Vec<Option<NextHopAction>>>,
    /// RFC 7947 rule IDs or, for action comparisons, one shared silence
    /// mask. The two uses are mutually exclusive.
    pub(in crate::manager) rules: std::sync::Arc<Vec<u32>>,
    pub(in crate::manager) compare_actions: bool,
    /// Once a mixed class claims the column, later classes may only read it.
    pub(in crate::manager) action_exclusion: Option<Arc<crate::update::RuleExclusion>>,
    pub(in crate::manager) classes: Box<super::RuleClasses>,
    /// Each cohort RS ASN's rewritten rows, built after the inventory when
    /// any row carries a rule and the cohort has rs-control members.
    pub(in crate::manager) variants: Box<super::RuleVariants>,
    /// Destination-group permit verdicts, aggregated once for counter replay.
    pub(in crate::manager) permit_totals: HashMap<Option<String>, u64>,
    /// The subset of each aggregate sourced by one peer. Split-horizon
    /// excludes these verdicts from that peer's counter replay.
    pub(in crate::manager) permit_by_source: HashMap<PeerId, HashMap<Option<String>, u64>>,
}

impl CleanPolicyTransitionInventory {
    /// If no writer owns the payload (including all-silent commits), the
    /// actor must release the route shells in pages. Take the last reference
    /// atomically: the writer can drain its envelope during the commit.
    pub(in crate::manager) fn take_unsent_actions(&mut self) -> Option<Vec<Route>> {
        if self.compare_actions && self.announce.len() > crate::loc_rib::REGISTRATION_PAGE_SIZE {
            Arc::into_inner(std::mem::take(&mut self.announce))
        } else {
            None
        }
    }

    /// The interned control set of row `index`, `None` for rule `0`.
    #[cfg(test)]
    pub(in crate::manager) fn row_control(
        &self,
        index: usize,
    ) -> Option<(Vec<u32>, Vec<rustbgpd_wire::LargeCommunity>)> {
        let rule = self.rules.get(index).copied().unwrap_or(0);
        (rule != 0).then(|| {
            let (communities, large) = self.classes.control(rule);
            (communities.to_vec(), large.to_vec())
        })
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        checkpoint(true);
        retire_clean_policy_counts(
            &mut self.permit_totals,
            &mut self.permit_by_source,
            checkpoint,
        );
        drop(std::mem::take(&mut self.announce));
        checkpoint(true);
        drop(std::mem::take(&mut self.next_hop_override));
        checkpoint(true);
        drop(std::mem::take(&mut self.rules));
        self.classes.retire_with(&mut || checkpoint(false));
        self.variants.retire_with(&mut || checkpoint(false));
        checkpoint(true);
    }
}

fn retire_clean_policy_counts(
    permit_totals: &mut HashMap<Option<String>, u64>,
    permit_by_source: &mut HashMap<PeerId, HashMap<Option<String>, u64>>,
    checkpoint: &mut impl FnMut(bool),
) {
    for row in permit_totals.drain() {
        drop(row);
        checkpoint(false);
    }
    for (_, mut rows) in permit_by_source.drain() {
        for row in rows.drain() {
            drop(row);
            checkpoint(false);
        }
        checkpoint(false);
    }
    checkpoint(true);
    drop(std::mem::take(permit_totals));
    checkpoint(true);
    drop(std::mem::take(permit_by_source));
    checkpoint(true);
}

/// Pre-emission inventory accumulated by the actor-owned clean transition.
/// The builder is private to that transaction and never represents committed
/// peer-visible state.
#[derive(Default)]
pub(in crate::manager) struct CleanPolicyTransitionInventoryBuilder {
    pub(super) newly_permitted: HashSet<Prefix>,
    pub(in crate::manager) newly_denied: NewDenials,
    pub(super) announce: Vec<Route>,
    pub(super) next_hop_override: Vec<Option<NextHopAction>>,
    pub(super) rules: Vec<u32>,
    pub(super) classes: Box<super::RuleClasses>,
    pub(super) compare_actions: bool,
    pub(super) permit_totals: HashMap<Option<String>, u64>,
    pub(super) permit_by_source: HashMap<PeerId, HashMap<Option<String>, u64>>,
}

impl CleanPolicyTransitionInventoryBuilder {
    pub(super) fn reserve_rows(&mut self, rows: usize, mut checkpoint: impl FnMut()) {
        checkpoint();
        self.announce.reserve_exact(rows);
        checkpoint();
        self.next_hop_override.reserve_exact(rows);
        checkpoint();
        self.rules.reserve_exact(rows);
        checkpoint();
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        checkpoint(true);
        crate::manager::retire_vec(&mut self.announce, &mut || checkpoint(false));
        crate::manager::retire_vec(&mut self.next_hop_override, &mut || checkpoint(false));
        crate::manager::retire_vec(&mut self.rules, &mut || checkpoint(false));
        self.classes.retire_with(&mut || checkpoint(false));
        retire_clean_policy_counts(
            &mut self.permit_totals,
            &mut self.permit_by_source,
            checkpoint,
        );
    }

    pub(in crate::manager) fn finish(
        self,
        checkpoint: &mut impl FnMut(bool),
    ) -> CleanPolicyTransitionInventory {
        checkpoint(true);
        let started = std::time::Instant::now();
        let announce = Arc::new(self.announce);
        checkpoint(true);
        let next_hop_override = Arc::new(self.next_hop_override);
        checkpoint(true);
        // Reuse the aligned column for receiver comparisons rather than
        // allocating or initializing a second vector under the fence.
        let rules = if self.classes.is_empty() && !self.compare_actions {
            Arc::default()
        } else {
            Arc::new(self.rules)
        };
        checkpoint(true);
        tracing::debug!(
            target: "rustbgpd_rib::clean_export_probe",
            phase = "fenced",
            elapsed_us = started.elapsed().as_micros(),
            "clean policy transition prestaged payload sealed"
        );
        let mut newly_denied = self.newly_denied;
        let withdraw = if newly_denied.is_empty() {
            crate::update::SharedWithdrawals::default()
        } else {
            newly_denied.sort_unstable_by_key(|&(slot, _)| slot);
            // The denial carries the input path ID; single-best exports use zero.
            let keys: Vec<_> = newly_denied
                .iter()
                .map(|(_, key)| (key.prefix, 0))
                .collect();
            Arc::new(keys).into()
        };
        CleanPolicyTransitionInventory {
            newly_permitted: self.newly_permitted,
            withdraw,
            announce,
            next_hop_override,
            rules,
            classes: self.classes,
            compare_actions: self.compare_actions,
            action_exclusion: None,
            variants: Box::default(),
            permit_totals: self.permit_totals,
            permit_by_source: self.permit_by_source,
        }
    }
}

pub(in crate::manager) enum PolicyTransitionGroupStart {
    Maintained,
    Created,
}

/// Result of one shared staging pass over a group: the deltas (already
/// committed to the group table), the accumulated export-policy
/// verdicts for per-member counter replay, and the pre-built SHARED
/// per-member emission (design §9 / slice 4).
///
/// The shared emission is the source-flip matrix output for any member
/// that is neither the new source nor the displaced old source of any
/// delta — the overwhelming majority in an RR fanout. Those members
/// enqueue `Arc` clones of ONE announce/nh-flag vector (zero `Route`
/// shell copies per member); the exception members (`exceptions`) fall
/// back to the per-member matrix walk.
#[derive(Default)]
pub(in crate::manager) struct GroupStageOutput {
    pub(in crate::manager) deltas: Vec<GroupDelta>,
    /// Prior actions only for equal-body plain-group transitions. Their delta
    /// body is also the old route; other plain history remains unknown here.
    pub(in crate::manager) prior_equal_actions: FastMap<(Prefix, u32), Option<NextHopAction>>,
    /// Any changed shared or exception slot carries next-hop action residue.
    pub(in crate::manager) has_next_hop_actions: bool,
    pub(in crate::manager) evals: GroupEvalAccumulator,
    /// RFC 9234 denials from this staging pass, replayed per member for
    /// transport's existing metric/event diagnostics.
    pub(in crate::manager) otc_blocked: Vec<Route>,
    /// Announce payload for non-exception members, built once per pass.
    pub(in crate::manager) shared_announce: std::sync::Arc<Vec<Route>>,
    /// Next-hop-override flags aligned with `shared_announce`.
    pub(in crate::manager) shared_nh: std::sync::Arc<Vec<Option<NextHopAction>>>,
    /// Withdraw keys for non-exception members.
    pub(in crate::manager) shared_withdraw: Arc<Vec<(Prefix, u32)>>,
    /// Positions in `shared_withdraw` of each withdraw delta's old source's
    /// own rows, ascending. That source never held those keys, so it takes
    /// the shared withdrawals without them instead of walking every delta.
    /// Written only by [`Self::build_shared_emit`].
    shared_withdraw_sources: FastMap<PeerId, Vec<u32>>,
    /// Encoding shared by members of this staged emission.
    pub(in crate::manager) shared_encode: Arc<crate::update::SharedGroupEncode>,
    /// Tag-only transitions of this pass ([`RsTagTransition`]): keys
    /// whose staged route was equality-suppressed while the source
    /// control communities changed. Deliberately outside the shared
    /// emission — only rs-control members act on them.
    pub(in crate::manager) rs_transitions: Vec<RsTagTransition>,
    /// Exception-lane transitions of this pass ([`LaneDelta`]) —
    /// per-client-best groups only, always empty for plain groups.
    /// Deliberately outside `deltas` and the shared emission: exactly
    /// one member acts on a lane transition (its
    /// [`LaneDelta::emit_target`]), via
    /// [`emit_lane_deltas_for_member_with_checkpoint`] in the per-member walk.
    pub(in crate::manager) lane_deltas: Vec<LaneDelta>,
    /// Prior slots of the per-client-best prefixes whose RFC 7947 fallback
    /// view may have moved without a `path_id 0` winner delta (a lane,
    /// tag-only or fallback-list change while some candidate carries a
    /// suppression-form community). An rs-control member diffs its
    /// resolved slot for these ([`emit_pcb_rs_member_with_checkpoint`]).
    pub(in crate::manager) rs_priors: Vec<(Prefix, Option<Box<PriorGroupSlots>>)>,
    /// Members whose emission differs from the shared one: the new
    /// source of an announce delta (announce → substitution/withdraw),
    /// the former PCB winner source (compare its prior substitution),
    /// the old source of a withdraw delta (withdraw → skip/lane
    /// withdraw), or a consumed lane transition's `emit_target`
    /// (member-scoped emission the shared payload does not carry).
    pub(super) exceptions: FastSet<PeerId>,
    /// Exception members that cannot be expressed as the shared payload minus
    /// their own-sourced announcements and withdrawals, and therefore still
    /// need the full per-member matrix walk.
    source_exclusion_unsafe: FastSet<PeerId>,
    /// Number of shared announcements sourced by each member. This makes the
    /// all-own-source no-op test O(1): emitting an otherwise empty envelope
    /// changes marker ordering even though transport would encode no UPDATE.
    shared_source_counts: FastMap<PeerId, usize>,
    /// RS ASNs for which some delta's prior source carried a control-form
    /// community. Recorded by [`Self::build_shared_emit`]; `None` before
    /// that, or when a delta keeps a per-member prior snapshot.
    prior_control_tags: Option<crate::manager::distribution::rs_control::ControlTagInventory>,
}

impl GroupStageOutput {
    /// Whether no prior of this pass was control-tagged for `rs_asn`. Only a
    /// tagged prior can have been suppressed toward an rs-control member, so
    /// such a member's withdrawals here are admitted exactly like a plain
    /// member's.
    pub(in crate::manager) fn prior_untagged_for(&self, rs_asn: u32) -> bool {
        self.prior_control_tags
            .as_ref()
            .is_some_and(|tags| !tags.tagged(rs_asn))
    }

    /// The member's prior slot at every key this pass touched, for the
    /// action-equivalence check. Collected into a map, later entries win: a
    /// lane prior is the same slot a delta prior resolves for the winner's
    /// source, and an rs-control member's resolved slots (`rs_control`)
    /// come last, including the fallback-view priors ([`Self::rs_priors`]).
    pub(in crate::manager) fn prior_slots(
        &self,
        member: PeerId,
        rs_control: Option<(u32, u32)>,
    ) -> impl Iterator<Item = ((Prefix, u32), AdvEntry<'_>)> {
        let lane = self.lane_deltas.iter().filter_map(move |delta| {
            delta
                .prior
                .as_ref()
                .filter(|entry| entry.winner_source == member)
                .map(|entry| {
                    (
                        (delta.prefix, 0),
                        AdvEntry {
                            route: &entry.route,
                            local_source: entry.local_source,
                            nh: entry.nh.as_ref(),
                            source_attrs: entry.source_attrs.as_ref(),
                            policy_label: None,
                        },
                    )
                })
        });
        let fallback_views = self
            .rs_priors
            .iter()
            .filter(move |_| rs_control.is_some())
            .filter_map(move |(prefix, prior)| {
                prior
                    .as_deref()?
                    .adv_entry_for(member, rs_control)
                    .map(|entry| ((*prefix, 0), entry))
            });
        lane.chain(self.deltas.iter().filter_map(move |delta| {
            let key = (delta.prefix, delta.path_id);
            let entry = if let Some(prior) = &delta.prior {
                prior.adv_entry_for(member, rs_control)
            } else {
                let action = self.prior_equal_actions.get(&key)?;
                let (route, _) = delta.new.as_ref()?;
                (delta.old_source == Some(route.peer) && route.peer != member).then_some(AdvEntry {
                    route,
                    local_source: delta.local_source,
                    nh: action.as_ref(),
                    source_attrs: delta.prior_source_attrs.as_ref(),
                    policy_label: None,
                })
            };
            entry.map(|entry| (key, entry))
        }))
        .chain(fallback_views)
    }

    /// Keys withdrawn by this pass — the tombstone contribution when a
    /// member is (or goes) dirty.
    pub(in crate::manager) fn withdrawn_keys<'a>(
        &'a self,
        mut checkpoint: impl FnMut() + 'a,
    ) -> impl Iterator<Item = (Prefix, u32)> + 'a {
        self.deltas
            .iter()
            .filter(move |d| {
                checkpoint();
                d.new.is_none()
            })
            .map(|d| (d.prefix, d.path_id))
    }

    /// Whether the pre-built shared emission is exactly this member's
    /// source-flip matrix output.
    pub(in crate::manager) fn shared_applies_to(&self, member: PeerId) -> bool {
        !self.exceptions.contains(&member)
    }

    /// Whether the shared announcement plus transport-side own-source
    /// exclusion is exactly this member's source-flip result. On a cold
    /// announce or a plain same-source replacement the source sees nothing
    /// for that slot: it has no displaced advertisement or lane to resolve.
    pub(in crate::manager) fn shared_applies_with_source_exclusion(&self, member: PeerId) -> bool {
        !self.source_exclusion_unsafe.contains(&member)
    }

    /// Whether the shared announcement carries a locally originated route.
    /// `shared_source_counts` is keyed by every shared route's source.
    pub(in crate::manager) fn shared_announce_has_local(&self) -> bool {
        self.shared_source_counts
            .contains_key(&crate::manager::helpers::LOCAL_PEER)
    }

    /// Whether own-source exclusion leaves an announcement or a withdrawal
    /// of a key the member did not source. If neither is true, the historical
    /// per-member matrix correctly emits no envelope for this member.
    pub(in crate::manager) fn shared_has_payload_after_source_exclusion(
        &self,
        member: PeerId,
    ) -> bool {
        self.shared_withdraw.len() > self.own_withdraw_positions(member).len()
            || self.shared_source_counts.get(&member).copied().unwrap_or(0)
                < self.shared_announce.len()
    }

    fn own_withdraw_positions(&self, member: PeerId) -> &[u32] {
        self.shared_withdraw_sources
            .get(&member)
            .map_or(&[], Vec::as_slice)
    }

    /// Copy the shared withdrawals minus `member`'s own rows into `out`, in
    /// shared order, with one checkpoint per copied gap. Returns `false` and
    /// copies nothing when the member sourced none of them, so the shared
    /// `Arc` serves it unchanged.
    pub(in crate::manager) fn copy_withdrawals_without_own(
        &self,
        member: PeerId,
        out: &mut Vec<(Prefix, u32)>,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let own = self.own_withdraw_positions(member);
        if own.is_empty() {
            return false;
        }
        out.reserve(self.shared_withdraw.len() - own.len());
        let mut start = 0;
        for &position in own {
            checkpoint();
            let position = position as usize;
            out.extend_from_slice(&self.shared_withdraw[start..position]);
            start = position + 1;
        }
        checkpoint();
        out.extend_from_slice(&self.shared_withdraw[start..]);
        true
    }

    /// Whether this pass carries a control-form community for `rs_asn`
    /// (LAN-474). A pass with none — the overwhelming majority — lets
    /// `rs_control_communities` members ride the shared emission
    /// untouched; a tagged pass drops them to the per-member matrix
    /// walk where suppression/prepend/scrub diverge per target. Tagged
    /// on EITHER side of policy: source tags drive suppress/prepend,
    /// post-policy tags need scrubbing; a tag-only transition counts on
    /// either side of the pass. Callers memoize per (group, `rs_asn`).
    #[cfg(test)]
    pub(in crate::manager) fn has_tagged_route(&self, rs_asn: u32) -> bool {
        self.has_tagged_route_with_checkpoint(rs_asn, &mut || {})
    }

    pub(in crate::manager) fn has_tagged_route_with_checkpoint(
        &self,
        rs_asn: u32,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        use crate::manager::distribution::rs_control::rs_control_route_tagged;
        let attrs_tagged = |attrs: Option<&Arc<AttrSet>>| {
            let (communities, large_communities) = source_control_input(attrs);
            rs_control_route_tagged(communities, large_communities, rs_asn)
        };
        // A recorded fallback-view change exists only where some candidate
        // may suppress toward a target. A per-client-best winner delta over a
        // tagged prior is the same: it may promote the member's current
        // fallback, or replace a winner whose scrubbed form the member already
        // holds, and the shared payload would re-announce it while the
        // resolved-slot diff emits nothing.
        !self.rs_priors.is_empty()
            || self.deltas.iter().any(|delta| {
                checkpoint();
                delta.prior.as_ref().is_some_and(|prior| {
                    prior.rs_fallback.is_some() || attrs_tagged(prior.source_attrs.as_ref())
                }) || delta.new.as_ref().is_some_and(|(route, _)| {
                    attrs_tagged(delta.source_attrs.as_ref())
                        || rs_control_route_tagged(
                            route.communities(),
                            route.large_communities(),
                            rs_asn,
                        )
                })
            })
            || self.rs_transitions.iter().any(|transition| {
                checkpoint();
                attrs_tagged(transition.prior_source_attrs.as_ref())
                    || attrs_tagged(transition.source_attrs.as_ref())
            })
            || self.lane_deltas.iter().any(|delta| {
                checkpoint();
                // ADR-0126: a tagged lane source must push `source(w)`
                // onto the per-member walk — the substituted announce
                // applies suppress/prepend/scrub from the LANE entry's
                // source attributes, which the shared payload cannot.
                delta.new.as_ref().is_some_and(|entry| {
                    attrs_tagged(entry.source_attrs.as_ref())
                        || rs_control_route_tagged(
                            entry.route.communities(),
                            entry.route.large_communities(),
                            rs_asn,
                        )
                })
            })
    }

    /// Member-scoped withdraw keys of this pass that [`Self::withdrawn_keys`]
    /// (the tombstone feed) never records, recorded into the member's
    /// extra (over-)withdraws when its emission is lost to a full
    /// channel:
    ///
    /// - the source-flip arm — the member is the delta's NEW source
    ///   and the displaced entry was another peer's, so the key stays
    ///   IN the group table. Under per-client-best the member's lost
    ///   emission may actually have been a substituted ANNOUNCE
    ///   ([`GroupDelta::lane`]) — or a genuine withdraw when the
    ///   substitution is rs-suppressed toward it, a per-member verdict
    ///   this method cannot see — so the key is recorded
    ///   unconditionally: the resync's `member_retains` guard (routed
    ///   through [`GroupRibOut::adv_entry`] and
    ///   [`GroupRibOut::source_control_for_route`]) drops it exactly when the
    ///   lane still substitutes, and the resync substitution announces
    ///   `adv(m)` in its place;
    /// - the ADR-0126 lane-retire arm — a retire toward its
    ///   [`LaneDelta::emit_target`]: the target's wire held the
    ///   substitution while the key stays IN the table, so the retire
    ///   withdraw is invisible to the tombstone feed. A superseded
    ///   retire (`emit_target` = None) needs no record — its target's
    ///   slot is owned by a winner delta this pass, whose own arms
    ///   (above, or the tombstone feed) cover the loss.
    ///
    /// Lost member-scoped ANNOUNCES (a lane flip or a substitution)
    /// leave no residue on purpose: announces are idempotent and the
    /// dirty resync re-derives them from `adv(m)`.
    pub(in crate::manager) fn member_scoped_withdraws<'a>(
        &'a self,
        member: PeerId,
        checkpoint: impl Fn() + Copy + 'a,
    ) -> impl Iterator<Item = (Prefix, u32)> + 'a {
        self.deltas
            .iter()
            .filter_map(move |delta| {
                checkpoint();
                (delta
                    .new
                    .as_ref()
                    .is_some_and(|(route, _)| route.peer == member)
                    && delta.old_source.is_some_and(|source| source != member))
                .then_some((delta.prefix, delta.path_id))
            })
            .chain(self.lane_deltas.iter().filter_map(move |delta| {
                checkpoint();
                (delta.new.is_none() && delta.emit_target == Some(member))
                    .then_some((delta.prefix, 0))
            }))
            // An rs-control member's fallback slot may have moved to nothing
            // while the key stays staged; over-withdraw is the safe direction
            // and the resync's retention guard drops a retained key.
            .chain(self.rs_priors.iter().map(move |(prefix, _)| {
                checkpoint();
                (*prefix, 0)
            }))
    }

    /// Build the shared emission from the committed deltas (one `Route`
    /// shell clone per delta, TOTAL — not per member).
    pub(super) fn build_shared_emit(&mut self, checkpoint: &mut impl FnMut(bool)) {
        checkpoint(true);
        self.has_next_hop_actions |= !self.prior_equal_actions.is_empty();
        let announce_count = self
            .deltas
            .iter()
            .filter(|delta| {
                checkpoint(false);
                delta.new.is_some()
            })
            .count();
        checkpoint(true);
        let mut announce: Vec<Route> = Vec::with_capacity(announce_count);
        checkpoint(true);
        let mut nh: Vec<Option<NextHopAction>> = Vec::with_capacity(announce_count);
        checkpoint(true);
        let withdraw = Arc::make_mut(&mut self.shared_withdraw);
        withdraw.reserve_exact(self.deltas.len() - announce_count);
        checkpoint(true);
        let mut prior_tags =
            crate::manager::distribution::rs_control::ControlTagInventory::default();
        let mut prior_snapshot = false;
        for delta in &self.deltas {
            checkpoint(false);
            let (communities, large_communities) =
                source_control_input(delta.prior_source_attrs.as_ref());
            prior_tags.record(communities, large_communities);
            prior_snapshot |= delta.prior.is_some();
            self.has_next_hop_actions |= delta.new.as_ref().is_some_and(|(_, nh)| nh.is_some())
                || delta.prior.as_ref().is_some_and(|old| {
                    old.nh.is_some() || old.lane.as_ref().is_some_and(|lane| lane.nh.is_some())
                })
                || delta.lane.as_ref().is_some_and(|lane| lane.nh.is_some());
            if let Some((route, flag)) = &delta.new {
                self.exceptions.insert(route.peer);
                if let Some(prior) = &delta.prior
                    && prior.route.peer != route.peer
                {
                    self.exceptions.insert(prior.route.peer);
                    self.source_exclusion_unsafe.insert(prior.route.peer);
                }
                // A true source flip can owe a withdrawal. A per-client-best
                // prior or new lane can also change the source's own view.
                if delta.old_source.is_some_and(|old| old != route.peer)
                    || delta.prior.is_some()
                    || delta.lane.is_some()
                {
                    self.source_exclusion_unsafe.insert(route.peer);
                }
                *self.shared_source_counts.entry(route.peer).or_default() += 1;
                nh.push(flag.clone());
                announce.push(route.clone());
            } else {
                if let Some(source) = delta.old_source {
                    // The source's matrix cell for its own withdrawal is a
                    // skip; every other withdraw row is its matrix output too.
                    self.exceptions.insert(source);
                    let position = u32::try_from(withdraw.len())
                        .expect("a staging pass withdraws fewer than 2^32 keys");
                    self.shared_withdraw_sources
                        .entry(source)
                        .or_default()
                        .push(position);
                }
                withdraw.push((delta.prefix, delta.path_id));
            }
        }
        // A consumed lane transition emits toward its target alone —
        // the shared payload carries nothing for it, so the target
        // must take the per-member walk (ADR-0126 Decision 5). A
        // superseded transition (`emit_target` = None) needs no entry:
        // its target is either winner source (inserted above), whose
        // matrix resolves the old/new slots, or is served by the shared payload.
        for delta in &self.lane_deltas {
            checkpoint(false);
            self.has_next_hop_actions |= delta.new.as_ref().is_some_and(|entry| entry.nh.is_some())
                || delta.prior.as_ref().is_some_and(|entry| entry.nh.is_some());
            if let Some(target) = delta.emit_target {
                self.exceptions.insert(target);
                self.source_exclusion_unsafe.insert(target);
            }
        }
        // A fallback-view change may move an rs-control member's next-hop
        // action without any delta or lane residue showing it.
        self.has_next_hop_actions |= !self.rs_priors.is_empty();
        self.prior_control_tags = (!prior_snapshot).then_some(prior_tags);
        checkpoint(true);
        self.shared_announce = announce.into();
        checkpoint(true);
        self.shared_nh = nh.into();
        checkpoint(true);
        self.shared_encode = Arc::default();
        checkpoint(true);
    }

    /// Retire discarded staging shells while the replacement fence is held.
    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        checkpoint(true);
        crate::manager::retire_vec(&mut self.deltas, &mut || checkpoint(false));
        crate::adj_rib_out::release_hash_map(&mut self.prior_equal_actions, &mut || {
            checkpoint(false);
        });
        crate::manager::retire_vec(&mut self.otc_blocked, &mut || checkpoint(false));
        crate::manager::retire_vec(&mut self.rs_transitions, &mut || checkpoint(false));
        crate::manager::retire_vec(&mut self.lane_deltas, &mut || checkpoint(false));
        crate::manager::retire_vec(&mut self.rs_priors, &mut || checkpoint(false));
        self.evals.retire_with(checkpoint);
        checkpoint(true);
        drop(std::mem::take(&mut self.shared_withdraw));
        checkpoint(true);
        crate::manager::retire_hash_set(&mut self.exceptions, &mut || checkpoint(false));
        crate::manager::retire_hash_set(&mut self.source_exclusion_unsafe, &mut || {
            checkpoint(false);
        });
        for _ in self.shared_source_counts.drain() {
            checkpoint(false);
        }
        for _ in self.shared_withdraw_sources.drain() {
            checkpoint(false);
        }
        drop(std::mem::take(&mut self.shared_withdraw_sources));
        checkpoint(true);
        drop(std::mem::take(&mut self.shared_source_counts));
        checkpoint(true);
        drop(std::mem::take(&mut self.shared_announce));
        checkpoint(true);
        drop(std::mem::take(&mut self.shared_nh));
        checkpoint(true);
        drop(std::mem::take(&mut self.shared_encode));
        checkpoint(true);
    }
}

/// Shared old→new wire delta of one batched authoritative cohort
/// transition ([`RibManager::batched_transition_inventory`](super::RibManager::batched_transition_inventory)):
/// the
/// equality-suppressed announce/withdraw payload every member shares
/// (split horizon via `announce_source_exclusion`), the member-scoped
/// lane/source-flip corrections, and the pre-aggregated counter rows.
#[derive(Default)]
pub(in crate::manager) struct BatchedTransitionInventory {
    /// Destination entries whose wire form differs from the source
    /// entry at the same key — `Arc`-shared across every member
    /// envelope (one `Route` shell clone per changed entry, total).
    pub(in crate::manager) announce: Arc<Vec<Route>>,
    /// Next-hop-override flags aligned with `announce`.
    pub(in crate::manager) next_hop_override: Arc<Vec<Option<NextHopAction>>>,
    /// The RFC 7947 control rule of each `announce` row (empty: all `0`),
    /// interned as on the clean transition.
    pub(in crate::manager) rules: Arc<Vec<u32>>,
    pub(in crate::manager) classes: super::RuleClasses,
    /// Each cohort RS ASN's rewritten rows, built once the inventory
    /// carries a rule.
    pub(in crate::manager) variants: super::RuleVariants,
    /// A changed ranked alternative is not in the shared winner delta.
    pub(in crate::manager) fallback_changed: bool,
    /// Keys the destination no longer stages (over-withdraw safe).
    pub(in crate::manager) withdraw: Vec<(Prefix, u32)>,
    /// Member-scoped corrections the shared exclusion cannot express:
    /// the ADR-0126 lane substitution toward each winner's source
    /// (announce) and the displaced/retired own-sourced slot (withdraw).
    pub(in crate::manager) supplements: AddrMap<PeerId, BatchedMemberSupplement>,
    /// Set when the pages of a reload checked every row above.
    pub(in crate::manager) encoded: Option<PagedEncodings>,
    /// Set if pages compared the tables, and so gave the denials of the new
    /// one the numbers of the old one. Whether some are new, by family.
    pub(in crate::manager) new_denials: Option<[bool; 2]>,
    pub(super) counters: BatchedTransitionCounters,
}

impl BatchedTransitionInventory {
    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        checkpoint(true);
        crate::manager::retire_vec(&mut self.withdraw, &mut || checkpoint(false));
        for (_, mut supplement) in self.supplements.drain() {
            checkpoint(false);
            crate::manager::retire_vec(&mut supplement.announce, &mut || checkpoint(false));
            crate::manager::retire_vec(&mut supplement.withdraw, &mut || checkpoint(false));
        }
        checkpoint(true);
        drop(std::mem::take(&mut self.supplements));
        checkpoint(true);
        self.counters.retire_with(checkpoint);
        checkpoint(true);
        drop(std::mem::take(&mut self.announce));
        checkpoint(true);
        drop(std::mem::take(&mut self.next_hop_override));
        checkpoint(true);
        crate::manager::distribution::retire_arc_vec(std::mem::take(&mut self.rules), &mut || {
            checkpoint(false);
        });
        self.classes.retire_with(&mut || checkpoint(false));
        self.variants.retire_with(&mut || checkpoint(false));
        checkpoint(true);
    }
}

/// What the pages of a reload found when they encoded each row of its move.
#[derive(Clone)]
pub(in crate::manager) struct PagedEncodings {
    pub(in crate::manager) peer: PeerId,
    /// The encoder of `peer` when the build started.
    pub(in crate::manager) encoder: Arc<dyn crate::update::ExactExportSnapshot>,
    /// The longest message of any row that was ever part of the move. That
    /// row can have changed since, so only a fit is conclusive.
    pub(in crate::manager) longest: usize,
}

/// One member's corrections beside the shared batched-transition payload.
#[derive(Default)]
pub(in crate::manager) struct BatchedMemberSupplement {
    pub(in crate::manager) announce: Vec<Route>,
    /// Parallel to `announce`, as in the shared rows.
    pub(in crate::manager) next_hop_override: Vec<Option<NextHopAction>>,
    /// How many of the first rows of `announce` are covered by the
    /// inventory's [`PagedEncodings`].
    pub(in crate::manager) encoded: usize,
    pub(in crate::manager) withdraw: Vec<(Prefix, u32)>,
}

impl BatchedMemberSupplement {
    pub(super) fn reserve_exact(&mut self, rows: usize) {
        self.announce.reserve_exact(rows);
        self.next_hop_override.reserve_exact(rows);
    }

    pub(super) fn push(&mut self, (route, next_hop): (Route, Option<NextHopAction>)) {
        self.announce.push(route);
        self.next_hop_override.push(next_hop);
    }

    pub(in crate::manager) fn rows(
        &self,
    ) -> impl Iterator<Item = (&Route, Option<&NextHopAction>)> {
        let next_hops = self.next_hop_override.iter().map(Option::as_ref);
        self.announce.iter().zip(next_hops)
    }
}

/// Pre-aggregated export-counter rows of one batched cohort transition:
/// permit totals per label with per-source breakdown, the lane's
/// per-winner-source substitution labels, and the denial residue rows —
/// the inputs of the ADR-0126 Decision 4 `totals − own + lane`
/// synthesis, folded once per cohort so the per-member replay is
/// O(labels) instead of the O(table) walk
/// [`RibManager::apply_group_join_counters`](super::RibManager::apply_group_join_counters)
/// performs.
#[derive(Default)]
pub(super) struct BatchedTransitionCounters {
    pub(super) permit_totals: FastMap<Option<PolicyLabel>, u64>,
    pub(super) permit_by_source: AddrMap<PeerId, FastMap<Option<PolicyLabel>, u64>>,
    pub(super) lane_by_winner_source: AddrMap<PeerId, FastMap<Option<PolicyLabel>, u64>>,
    pub(super) deny_totals: FastMap<Option<PolicyLabel>, u64>,
    pub(super) deny_by_source: AddrMap<PeerId, FastMap<Option<PolicyLabel>, u64>>,
}

impl BatchedTransitionCounters {
    pub(super) fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        for totals in [&mut self.permit_totals, &mut self.deny_totals] {
            for row in totals.drain() {
                drop(row);
                checkpoint(false);
            }
            checkpoint(true);
            drop(std::mem::take(totals));
            checkpoint(true);
        }
        for by_source in [
            &mut self.permit_by_source,
            &mut self.lane_by_winner_source,
            &mut self.deny_by_source,
        ] {
            for (_, mut rows) in by_source.drain() {
                for row in rows.drain() {
                    drop(row);
                    checkpoint(false);
                }
                checkpoint(false);
            }
            checkpoint(true);
            drop(std::mem::take(by_source));
            checkpoint(true);
        }
    }

    pub(super) fn record_permit(&mut self, source: PeerId, label: Option<PolicyLabel>) {
        *self
            .permit_by_source
            .entry(source)
            .or_default()
            .entry(label.clone())
            .or_default() += 1;
        *self.permit_totals.entry(label).or_default() += 1;
    }

    pub(super) fn record_lane(&mut self, winner_source: PeerId, label: Option<PolicyLabel>) {
        *self
            .lane_by_winner_source
            .entry(winner_source)
            .or_default()
            .entry(label)
            .or_default() += 1;
    }

    pub(super) fn record_deny(&mut self, source: PeerId, label: Option<PolicyLabel>) {
        *self
            .deny_by_source
            .entry(source)
            .or_default()
            .entry(label.clone())
            .or_default() += 1;
        *self.deny_totals.entry(label).or_default() += 1;
    }

    /// One member's replay rows: `totals − own-sourced (+ lane
    /// substitutions)` per label, permits and denials alike — the fold
    /// [`RibManager::apply_group_join_counters`](super::RibManager::apply_group_join_counters)
    /// derives per member from
    /// a full table walk.
    pub(super) fn rows_for(
        &self,
        peer: PeerId,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Option<String>, PolicyAction, u64)> {
        let mut rows = Vec::new();
        let own_permits = self.permit_by_source.get(&peer);
        let lane = self.lane_by_winner_source.get(&peer);
        let mut labels: Vec<&Option<PolicyLabel>> = self
            .permit_totals
            .keys()
            .inspect(|_| checkpoint())
            .collect();
        if let Some(lane) = lane {
            labels.extend(lane.keys().filter(|label| {
                checkpoint();
                !self.permit_totals.contains_key(*label)
            }));
        }
        for label in labels {
            checkpoint();
            let total = self.permit_totals.get(label).copied().unwrap_or(0);
            let own = own_permits
                .and_then(|counts| counts.get(label))
                .copied()
                .unwrap_or(0);
            let substituted = lane
                .and_then(|counts| counts.get(label))
                .copied()
                .unwrap_or(0);
            let count = total.saturating_sub(own) + substituted;
            if count > 0 {
                rows.push((
                    label.as_ref().map(ToString::to_string),
                    PolicyAction::Permit,
                    count,
                ));
            }
        }
        let own_denies = self.deny_by_source.get(&peer);
        for (label, total) in &self.deny_totals {
            checkpoint();
            let own = own_denies
                .and_then(|counts| counts.get(label))
                .copied()
                .unwrap_or(0);
            let count = total.saturating_sub(own);
            if count > 0 {
                rows.push((
                    label.as_ref().map(ToString::to_string),
                    PolicyAction::Deny,
                    count,
                ));
            }
        }
        rows
    }
}

/// A failed walk belongs to the chain, not to each client that replays
/// its verdict. Keep only the bounded kind counts until the group is owned.
#[derive(Clone, Default)]
pub(in crate::manager) struct GroupEvalErrors(smallvec::SmallVec<[(&'static str, u64); 1]>);

impl GroupEvalErrors {
    fn add(&mut self, kind: &'static str, count: u64) {
        if let Some((_, total)) = self.0.iter_mut().find(|(label, _)| *label == kind) {
            *total += count;
        } else {
            self.0.push((kind, count));
        }
    }

    pub(in crate::manager) fn absorb(&mut self, other: &mut Self) {
        for (kind, count) in other.0.drain(..) {
            self.add(kind, count);
        }
    }

    pub(in crate::manager) fn publish(
        &mut self,
        metrics: &rustbgpd_telemetry::BgpMetrics,
        mut checkpoint: impl FnMut(),
    ) {
        for (kind, count) in self.0.drain(..) {
            checkpoint();
            metrics.record_policy_eval_errors("export", kind, count);
        }
    }
}

/// Export-policy verdicts of one shared staging pass, aggregated by
/// (decision attribution, action) with a per-source-peer breakdown so each
/// member can be bumped by `totals − own-sourced` — exactly what the
/// per-peer path would have recorded (split horizon skips the eval for
/// the route's own source). Integer adds only; no per-(prefix × peer)
/// prometheus lookups (design §6).
#[derive(Clone, Default)]
pub(in crate::manager) struct GroupEvalAccumulator {
    pub(in crate::manager) errors: GroupEvalErrors,
    pub(super) totals: Vec<(Option<PolicyLabel>, PolicyAction, u64)>,
    pub(super) per_source: AddrMap<PeerId, Vec<(Option<PolicyLabel>, PolicyAction, u64)>>,
    /// Verdict (and source peer) of the most recent evaluation, consumed
    /// per key by the staging loops to label the staged entry / denial
    /// residue (single-best stages at most one eval per key).
    pub(super) last: Option<(Option<PolicyLabel>, PolicyAction, PeerId)>,
}

pub(super) fn bump_eval_row(
    rows: &mut Vec<(Option<PolicyLabel>, PolicyAction, u64)>,
    policy: Option<&PolicyLabel>,
    action: PolicyAction,
    n: u64,
) {
    if let Some((_, _, total)) = rows
        .iter_mut()
        .find(|(p, a, _)| *a == action && p.as_ref() == policy)
    {
        *total += n;
    } else {
        rows.push((policy.cloned(), action, n));
    }
}

/// Materialize a policy label only at the peer-counter boundary. Group
/// staging itself retains `PolicyLabel` handles, but telemetry's keyed rows
/// own their strings after the shared pass is complete.
pub(super) fn bump_counter_row(
    rows: &mut Vec<(Option<String>, PolicyAction, u64)>,
    policy: Option<&PolicyLabel>,
    action: PolicyAction,
) {
    bump_counter_row_with_checkpoint(rows, policy, action, &mut || {});
}

pub(super) fn bump_counter_row_with_checkpoint(
    rows: &mut Vec<(Option<String>, PolicyAction, u64)>,
    policy: Option<&PolicyLabel>,
    action: PolicyAction,
    checkpoint: &mut impl FnMut(),
) {
    if let Some((_, _, n)) = rows.iter_mut().find(|(p, a, _)| {
        checkpoint();
        *a == action && p.as_deref() == policy.map(AsRef::as_ref)
    }) {
        *n += 1;
    } else {
        rows.push((policy.map(ToString::to_string), action, 1));
    }
}

impl GroupEvalAccumulator {
    pub(in crate::manager) fn is_empty(&self) -> bool {
        self.totals.is_empty()
    }

    fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        crate::manager::retire_vec(&mut self.totals, &mut || checkpoint(false));
        for (_, mut rows) in self.per_source.drain() {
            checkpoint(false);
            crate::manager::retire_vec(&mut rows, &mut || checkpoint(false));
        }
        checkpoint(true);
        drop(std::mem::take(&mut self.per_source));
        checkpoint(true);
    }

    /// Add another accumulator's counts. `last` stays with its own walk.
    pub(in crate::manager) fn absorb(&mut self, other: Self) {
        let add = |rows: &mut Vec<(Option<PolicyLabel>, PolicyAction, u64)>, from| {
            for (policy, action, n) in from {
                match rows
                    .iter_mut()
                    .find(|(p, a, _)| *a == action && *p == policy)
                {
                    Some((_, _, total)) => *total += n,
                    None => rows.push((policy, action, n)),
                }
            }
        };
        add(&mut self.totals, other.totals);
        for (source, rows) in other.per_source {
            add(self.per_source.entry(source).or_default(), rows);
        }
    }

    /// Count `n` equal verdicts on routes of `source`.
    pub(in crate::manager) fn add(
        &mut self,
        policy: Option<&PolicyLabel>,
        action: PolicyAction,
        source: PeerId,
        n: u64,
    ) {
        bump_eval_row(&mut self.totals, policy, action, n);
        bump_eval_row(
            self.per_source.entry(source).or_default(),
            policy,
            action,
            n,
        );
    }

    /// Record one chain evaluation for the route sourced by `source`.
    pub(in crate::manager) fn record(&mut self, evaluation: &PolicyEvaluation, source: PeerId) {
        if let Some(error) = &evaluation.eval_error {
            self.errors.add(error.kind.label(), 1);
        }
        self.add(
            evaluation.matched_policy.as_ref(),
            evaluation.action,
            source,
            1,
        );
        self.last = Some((evaluation.matched_policy.clone(), evaluation.action, source));
    }

    /// Take (and clear) the last recorded verdict — the staging loop's
    /// per-key label / denial-residue hook.
    pub(in crate::manager) fn take_last(
        &mut self,
    ) -> Option<(Option<PolicyLabel>, PolicyAction, PeerId)> {
        self.last.take()
    }
}

/// Per-member emit for one shared staging pass — the source-flip matrix
/// (design §3). Announce / withdraw / skip is decided per delta entry
/// from `(member == new source, member == old source, lane)` alone:
///
/// | entry             | member == `new.peer`                                                          | member == `old_source`                       | else     |
/// |-------------------|-------------------------------------------------------------------------------|----------------------------------------------|----------|
/// | announce (`Some`) | `old_source` = member → skip (lane arms own the slot); else lane → announce `r`; else old exists → withdraw | announce (member was excluded, now eligible) | announce |
/// | withdraw (`None`) | —                                                                             | skip (lane retire arm owns the slot)         | withdraw |
///
/// The `member == new.peer` column is the ADR-0126 Decision 5 arm: a
/// member BECOMING the winner's source has its slot rewritten here —
/// announce the runner-up substitution ([`GroupDelta::lane`], an
/// implicit replace at `path_id 0`) when the lane holds one, withdraw
/// the displaced other-sourced entry otherwise. A member that ALREADY
/// was the source (`old_source` = member) holds the lane substitution,
/// which transitions only with the lane — its emissions ride
/// [`emit_lane_deltas_for_member_with_checkpoint`] (same for the retiring source of a
/// withdraw delta, whose lane-retire withdraw rides the same arm).
/// For a plain group `lane` is always `None`, reducing every cell to
/// the historical matrix above it.
///
/// `nh_override_flags` stays aligned with `announce` by pushing in the
/// same arm. A free function so the risk-2 unit matrix can drive it
/// directly.
///
/// `rs_control` is `(rs_asn, member_asn)` for an
/// `rs_control_communities` member (LAN-474): a route whose SOURCE
/// control communities (`GroupDelta::source_attrs` — captured
/// pre-policy, like the ungrouped path's gate) suppress it toward this
/// member emits a withdraw of whatever other-sourced entry the member
/// may hold (over-withdraw is the safe direction), and an announced
/// route is rewritten per target — prepend decided on the source,
/// scrub on the post-policy route. `None` — or an untagged source and
/// route — is byte-identical to the shared emission.
#[cfg(test)]
pub(in crate::manager) fn emit_group_deltas_for_member(
    deltas: &[GroupDelta],
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
) {
    emit_group_deltas_for_member_with_checkpoint(
        deltas,
        member,
        rs_control,
        announce,
        withdraw,
        nh_override_flags,
        &mut || {},
    );
}

pub(in crate::manager) fn emit_group_deltas_for_member_with_checkpoint<'a>(
    deltas: impl IntoIterator<Item = &'a GroupDelta>,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
    checkpoint: &mut impl FnMut(),
) {
    use crate::manager::distribution::rs_control::{
        rs_control_route_rewrite, rs_control_suppressed,
    };
    for delta in deltas {
        #[cfg(test)]
        crate::manager::source_departure::inspect_receiver_row();
        checkpoint();
        match &delta.new {
            Some((route, nh)) => {
                if let Some(prior) = &delta.prior
                    && prior.route.peer != route.peer
                    && (prior.route.peer == member || route.peer == member)
                {
                    emit_pcb_source_flip(
                        delta,
                        prior,
                        member,
                        rs_control,
                        announce,
                        withdraw,
                        nh_override_flags,
                    );
                    continue;
                }
                let (source_communities, source_large_communities) =
                    source_control_input(delta.source_attrs.as_ref());
                if route.peer == member {
                    // Split horizon applied at emit: the new best is
                    // the member's own route.
                    if delta.old_source == Some(member) {
                        // The member already was the source: its wire
                        // holds the lane substitution (or nothing),
                        // which moves only with the lane — the
                        // LaneDelta arms own this slot.
                    } else if let Some(entry) = &delta.lane {
                        // ADR-0126 Decision 5: the member becoming
                        // `source(w)` receives the runner-up — an
                        // implicit replace of whatever other-sourced
                        // entry its wire held. rs-control decides on
                        // the LANE entry's source attributes.
                        let (lane_communities, lane_large_communities) =
                            source_control_input(entry.source_attrs.as_ref());
                        if rs_control_suppressed(
                            lane_communities,
                            lane_large_communities,
                            rs_control,
                        ) {
                            if delta.old_source.is_some() {
                                withdraw.push((delta.prefix, delta.path_id));
                            }
                        } else {
                            let mut route = entry.route.clone();
                            rs_control_route_rewrite(
                                &mut route,
                                lane_large_communities,
                                rs_control,
                            );
                            nh_override_flags.push(entry.nh.clone());
                            announce.push(route);
                        }
                    } else if delta.old_source.is_some() {
                        // Empty lane: the member previously held a
                        // different source's advertisement for this
                        // key — withdraw it (per-peer semantics: best
                        // == target ⇒ withdraw existing). Absent old
                        // entry ⇒ the member never had it — skip.
                        withdraw.push((delta.prefix, delta.path_id));
                    }
                } else if rs_control_suppressed(
                    source_communities,
                    source_large_communities,
                    rs_control,
                ) {
                    // RFC 7947 §2.3.2 per-target suppression: same
                    // matrix shape as the split-horizon arm — displace
                    // whatever other-sourced entry the member may hold.
                    if delta.old_source.is_some_and(|source| source != member) {
                        withdraw.push((delta.prefix, delta.path_id));
                    }
                } else {
                    let mut route = route.clone();
                    rs_control_route_rewrite(&mut route, source_large_communities, rs_control);
                    nh_override_flags.push(nh.clone());
                    announce.push(route);
                }
            }
            None => {
                // A member never receives its own-sourced entries, so a
                // withdrawal of one is a no-op for it (and a withdraw
                // delta with no old entry — unreachable by construction
                // — would be a no-op for everyone). A per-client-best
                // old source whose wire held the lane substitution gets
                // its withdraw from the lane-retire arm
                // (`emit_lane_deltas_for_member`) — all-candidates-gone
                // recomputes the lane empty, which always records the
                // retire when an entry existed.
                if delta.old_source.is_some_and(|source| source != member) {
                    withdraw.push((delta.prefix, delta.path_id));
                }
            }
        }
    }
}

fn emit_pcb_source_flip(
    delta: &GroupDelta,
    prior: &PriorGroupSlots,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
) {
    let Some((route, nh)) = &delta.new else {
        return;
    };
    let old = prior
        .adv_entry(member)
        .and_then(|entry| prepare_pcb_slot(entry, rs_control));
    let prior_local_source = prior.adv_entry(member).and_then(|entry| entry.local_source);
    let next_local_source = if route.peer == member {
        delta.lane.as_ref().and_then(|entry| entry.local_source)
    } else {
        delta.local_source
    };
    let new = if route.peer == member {
        delta.lane.as_ref().map(|entry| AdvEntry {
            route: &entry.route,
            local_source: entry.local_source,
            nh: entry.nh.as_ref(),
            source_attrs: entry.source_attrs.as_ref(),
            policy_label: entry.policy_label.as_ref(),
        })
    } else {
        Some(AdvEntry {
            route,
            local_source: delta.local_source,
            nh: nh.as_ref(),
            source_attrs: delta.source_attrs.as_ref(),
            policy_label: delta.policy_label.as_ref(),
        })
    }
    .and_then(|entry| prepare_pcb_slot(entry, rs_control));
    match new {
        Some((new, nh))
            if prior_local_source != next_local_source
                || old.as_ref().is_none_or(|(old, old_nh)| {
                    !crate::manager::helpers::unicast_exports_equal(
                        old,
                        old_nh.as_ref(),
                        &new,
                        nh.as_ref(),
                    )
                }) =>
        {
            nh_override_flags.push(nh);
            announce.push(new);
        }
        None if old.is_some() => withdraw.push((delta.prefix, delta.path_id)),
        _ => {}
    }
}

fn prepare_pcb_slot(
    entry: AdvEntry<'_>,
    rs_control: Option<(u32, u32)>,
) -> Option<(Route, Option<NextHopAction>)> {
    use crate::manager::distribution::rs_control::{
        rs_control_route_rewrite, rs_control_suppressed,
    };
    let (communities, large_communities) = source_control_input(entry.source_attrs);
    if rs_control_suppressed(communities, large_communities, rs_control) {
        return None;
    }
    let mut route = entry.route.clone();
    rs_control_route_rewrite(&mut route, large_communities, rs_control);
    Some((route, entry.nh.cloned()))
}

/// Per-member emit of one per-client-best staging pass for an
/// `rs_control_communities` member. Control communities make the member's
/// slot a per-target selection ([`resolve_member_slot`]): a candidate
/// suppressed toward the member gives way to the next eligible one, exactly
/// as the per-peer walk drops it before ranking. Each `path_id 0` key with a
/// winner delta or a recorded fallback-view change
/// ([`GroupStageOutput::rs_priors`]) therefore diffs the member's resolved
/// slot before and after the pass — announce on any change, withdraw when it
/// empties. The lane and tag-only arms keep the remaining keys, none of whose
/// walked candidates carries a suppression-form community, and the non-zero
/// residue withdraws keep the shared matrix arm.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the per-member emit arms it replaces for rs-control members"
)]
pub(in crate::manager) fn emit_pcb_rs_member_with_checkpoint(
    stage: &GroupStageOutput,
    group: &GroupRibOut,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
    checkpoint: &mut impl FnMut(),
) {
    use crate::manager::distribution::rs_control::rs_control_route_rewrite;
    let mut resolved: crate::fast_hash::FastSet<Prefix> = crate::fast_hash::FastSet::default();
    resolved.reserve(
        stage
            .deltas
            .iter()
            .filter(|delta| delta.path_id == 0)
            .count()
            + stage.rs_priors.len(),
    );
    let slots = stage
        .deltas
        .iter()
        .filter(|delta| delta.path_id == 0)
        .map(|delta| (delta.prefix, delta.prior.as_deref()))
        .chain(
            stage
                .rs_priors
                .iter()
                .map(|(prefix, prior)| (*prefix, prior.as_deref())),
        );
    for (prefix, prior) in slots {
        #[cfg(test)]
        crate::manager::source_departure::inspect_receiver_row();
        checkpoint();
        resolved.insert(prefix);
        let old = prior
            .and_then(|prior| prior.adv_entry_for(member, rs_control))
            .map(|entry| {
                let (_, large) = source_control_input(entry.source_attrs);
                let mut route = entry.route.clone();
                rs_control_route_rewrite(&mut route, large, rs_control);
                (route, entry.nh.cloned(), entry.local_source)
            });
        let Some(entry) = group.adv_entry_for(member, &prefix, 0, rs_control) else {
            if old.is_some() {
                withdraw.push((prefix, 0));
            }
            continue;
        };
        let (_, large) = group.source_control_for_route(entry.route, entry.source_attrs);
        let mut route = entry.route.clone();
        rs_control_route_rewrite(&mut route, large, rs_control);
        let nh = entry.nh.cloned();
        if old.as_ref().is_none_or(|(old, old_nh, old_local)| {
            *old_local != entry.local_source
                || !crate::manager::helpers::unicast_exports_equal(
                    old,
                    old_nh.as_ref(),
                    &route,
                    nh.as_ref(),
                )
        }) {
            nh_override_flags.push(nh);
            announce.push(route);
        }
    }
    emit_group_deltas_for_member_with_checkpoint(
        stage.deltas.iter().filter(|delta| delta.path_id != 0),
        member,
        rs_control,
        announce,
        withdraw,
        nh_override_flags,
        checkpoint,
    );
    emit_lane_deltas_for_member_with_checkpoint(
        stage
            .lane_deltas
            .iter()
            .filter(|delta| !resolved.contains(&delta.prefix)),
        member,
        rs_control,
        announce,
        withdraw,
        nh_override_flags,
        checkpoint,
    );
    emit_rs_tag_transitions_with_checkpoint(
        stage
            .rs_transitions
            .iter()
            .filter(|transition| !resolved.contains(&transition.prefix)),
        member,
        rs_control,
        announce,
        withdraw,
        nh_override_flags,
        checkpoint,
    );
}

/// Per-member emit for a pass's exception-lane transitions (ADR-0126
/// Decision 5, the lane arm): each [`LaneDelta`] is member-scoped —
/// it emits toward its [`LaneDelta::emit_target`] (`source(w)`) alone
/// and toward nobody else. Announce the new runner-up `r'` (an
/// implicit replace at `path_id 0`, with its next-hop flag) or
/// withdraw `(prefix, 0)` on a retire. A transition whose winner
/// announce delta superseded it (`emit_target` = None — the
/// winner-delta arms already rewrote the target's slot) emits
/// nothing here; the exhaustive steady-state matrix proves no
/// double-announce or announce+withdraw composition escapes.
///
/// rs-control divergence applies from the LANE entry's source
/// attributes: a suppressed substitution withdraws whatever the
/// target's wire held (over-withdraw is the safe direction, as in the
/// winner matrix), and a content-equal tag-only transition
/// ([`LaneDelta::content_unchanged`]) mirrors
/// [`emit_rs_tag_transitions_with_checkpoint`] — nothing toward a non-rs target,
/// withdraw/re-announce toward an rs target exactly on a
/// suppress/prepend verdict flip. A no-op for every member other
/// than the target, and for plain groups (no lane deltas exist).
#[cfg(test)]
pub(in crate::manager) fn emit_lane_deltas_for_member(
    lane_deltas: &[LaneDelta],
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
) {
    emit_lane_deltas_for_member_with_checkpoint(
        lane_deltas,
        member,
        rs_control,
        announce,
        withdraw,
        nh_override_flags,
        &mut || {},
    );
}

pub(in crate::manager) fn emit_lane_deltas_for_member_with_checkpoint<'a>(
    lane_deltas: impl IntoIterator<Item = &'a LaneDelta>,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
    checkpoint: &mut impl FnMut(),
) {
    use crate::manager::distribution::rs_control::{
        rs_control_prepend_count, rs_control_route_rewrite, rs_control_suppressed,
    };
    for delta in lane_deltas {
        #[cfg(test)]
        crate::manager::source_departure::inspect_receiver_row();
        checkpoint();
        if delta.emit_target != Some(member) {
            continue;
        }
        match &delta.new {
            Some(entry) => {
                let (communities, large_communities) =
                    source_control_input(entry.source_attrs.as_ref());
                let now = rs_control_suppressed(communities, large_communities, rs_control);
                if delta.content_unchanged {
                    // Tag-only transition: the target's wire form is
                    // unchanged unless its rs-control verdict flips.
                    let (prior_communities, prior_large_communities) =
                        source_control_input(delta.prior_source_attrs.as_ref());
                    let was = rs_control_suppressed(
                        prior_communities,
                        prior_large_communities,
                        rs_control,
                    );
                    if now {
                        if !was {
                            withdraw.push((delta.prefix, 0));
                        }
                    } else if was
                        || rs_control.is_some_and(|(rs_asn, member_asn)| {
                            rs_control_prepend_count(prior_large_communities, rs_asn, member_asn)
                                != rs_control_prepend_count(large_communities, rs_asn, member_asn)
                        })
                    {
                        let mut route = entry.route.clone();
                        rs_control_route_rewrite(&mut route, large_communities, rs_control);
                        nh_override_flags.push(entry.nh.clone());
                        announce.push(route);
                    }
                } else if now {
                    // Suppressed substitution: displace whatever the
                    // target's wire held (its old runner-up).
                    if delta.old_source.is_some() {
                        withdraw.push((delta.prefix, 0));
                    }
                } else {
                    let mut route = entry.route.clone();
                    rs_control_route_rewrite(&mut route, large_communities, rs_control);
                    // The target already holds this wire form when the
                    // replaced entry differed only in communities the
                    // rewrite scrubs toward it.
                    let held = delta.prior.as_ref().is_some_and(|prior| {
                        let (prior_communities, prior_large) =
                            source_control_input(prior.source_attrs.as_ref());
                        prior.winner_source == member
                            && prior.local_source == entry.local_source
                            && !rs_control_suppressed(prior_communities, prior_large, rs_control)
                            && {
                                let mut old = prior.route.clone();
                                rs_control_route_rewrite(&mut old, prior_large, rs_control);
                                crate::manager::helpers::unicast_exports_equal(
                                    &old,
                                    prior.nh.as_ref(),
                                    &route,
                                    entry.nh.as_ref(),
                                )
                            }
                    });
                    if !held {
                        nh_override_flags.push(entry.nh.clone());
                        announce.push(route);
                    }
                }
            }
            None => {
                // Retire: an entry existed (a retire transition is
                // recorded only when one did), and the target's wire
                // held it at the path-id-free slot.
                withdraw.push((delta.prefix, 0));
            }
        }
    }
}

/// Per-member emit for a pass's tag-only transitions
/// ([`RsTagTransition`]): the old/new source verdicts decide the
/// member's exact stream delta — withdraw when suppression turns on,
/// re-announce (rewritten) when it turns off or the prepend count
/// changes, nothing otherwise — matching what the per-peer path's
/// restage + Adj-RIB-Out diff would emit. A no-op for members without
/// `rs_control_communities`: their wire form is the unchanged staged
/// route.
#[cfg(test)]
pub(in crate::manager) fn emit_rs_tag_transitions(
    transitions: &[RsTagTransition],
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
) {
    emit_rs_tag_transitions_with_checkpoint(
        transitions,
        member,
        rs_control,
        announce,
        withdraw,
        nh_override_flags,
        &mut || {},
    );
}

pub(in crate::manager) fn emit_rs_tag_transitions_with_checkpoint<'a>(
    transitions: impl IntoIterator<Item = &'a RsTagTransition>,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    announce: &mut Vec<Route>,
    withdraw: &mut Vec<(Prefix, u32)>,
    nh_override_flags: &mut Vec<Option<NextHopAction>>,
    checkpoint: &mut impl FnMut(),
) {
    use crate::manager::distribution::rs_control::apply_rs_control_egress;

    let Some(rs) = rs_control else {
        return;
    };
    for transition in transitions {
        #[cfg(test)]
        crate::manager::source_departure::inspect_receiver_row();
        checkpoint();
        match transition.change_for(member, rs) {
            RsTagChange::Unchanged => {}
            RsTagChange::Withdraw => withdraw.push((transition.prefix, transition.path_id)),
            RsTagChange::Announce { prepend } => {
                let mut route = transition.route.clone();
                apply_rs_control_egress(&mut route, rs.0, prepend);
                nh_override_flags.push(transition.nh.clone());
                announce.push(route);
            }
        }
    }
}

/// A persistent group-verdict VPN denial: (source peer, denying policy
/// label, the denied route's extended communities — the Φ gate input
/// for an RTC member's join-time counter replay).
pub(super) type VpnDenialRecord = (PeerId, Option<PolicyLabel>, Vec<ExtendedCommunity>);

/// One entry of a shared group VPN staging pass. Unlike the unicast
/// [`GroupDelta`] this carries the full displaced route (`old`), not just
/// its source: the RT-pass matrix needs the displaced entry's extended
/// communities to decide `had` per member (design §2.1). `path_id` is
/// fixed at 0 — Add-Path send disqualifies from grouping.
#[derive(Debug, Clone)]
pub(in crate::manager) struct VpnGroupDelta {
    pub(in crate::manager) key: VpnRouteKey,
    /// Newly staged post-policy route (source-faithful, ADR-0077 §6), or
    /// `None` for a withdrawal.
    pub(in crate::manager) new: Option<VpnRibRoute>,
    /// Pre-policy source attributes for `new` when export policy changed
    /// extended communities; `None` when `new`'s extended communities equal
    /// the received Route Targets.
    pub(in crate::manager) new_source_attrs: Option<Arc<AttrSet>>,
    /// Filled at commit with the displaced row, if previously staged.
    pub(in crate::manager) old: Option<VpnRibRoute>,
    /// Pre-policy source attributes for `old` when stored in
    /// `group.vpn_source_attrs` before commit; `None` when `old`'s extended
    /// communities equaled its received Route Targets.
    pub(in crate::manager) old_source_attrs: Option<Arc<AttrSet>>,
    /// True when export policy normalized the post-policy route to be equal to
    /// `old`, so only the pre-policy Route Targets changed: members whose
    /// visibility did not flip skip re-announcing an identical wire route.
    pub(in crate::manager) post_policy_unchanged: bool,
    /// Decision attribution of the permitting evaluation — join-time counter
    /// replay residue, exactly like [`GroupDelta::policy_label`].
    pub(in crate::manager) policy_label: Option<PolicyLabel>,
}

impl VpnGroupDelta {
    /// Received (pre-policy) extended communities for `old`, or `&[]` when
    /// absent.
    pub(in crate::manager) fn old_rt_ecs(&self) -> &[ExtendedCommunity] {
        self.old_source_attrs
            .as_deref()
            .map(AttrSet::extended_communities)
            .or_else(|| self.old.as_ref().map(VpnRibRoute::extended_communities))
            .unwrap_or(&[])
    }

    /// Received (pre-policy) extended communities for `new`, or `&[]` when
    /// absent.
    pub(in crate::manager) fn new_rt_ecs(&self) -> &[ExtendedCommunity] {
        self.new_source_attrs
            .as_deref()
            .map(AttrSet::extended_communities)
            .or_else(|| self.new.as_ref().map(VpnRibRoute::extended_communities))
            .unwrap_or(&[])
    }
}

type ProbedSession = Arc<dyn crate::update::ExactExportSnapshot>;

/// Result of one shared VPN staging pass over a group: deltas (already
/// committed to the group table) plus the accumulated export-policy
/// verdicts for per-member counter replay. Clean members with the complete
/// announce view reuse one payload and progressive encoding cell.
#[derive(Default)]
pub(in crate::manager) struct VpnGroupStageOutput {
    pub(in crate::manager) deltas: Vec<VpnGroupDelta>,
    pub(in crate::manager) evals: GroupEvalAccumulator,
    pub(in crate::manager) shared_announce: std::sync::OnceLock<std::sync::Arc<Vec<VpnRibRoute>>>,
    pub(in crate::manager) shared_encode: std::sync::Arc<crate::update::SharedGroupEncode>,
    /// The sessions whose exact probes accepted all of `shared_announce`,
    /// one per wire encoding, each with the longest message among them.
    pub(in crate::manager) shared_probes: std::cell::RefCell<Vec<(ProbedSession, usize)>>,
    #[cfg(test)]
    pub(in crate::manager) tracked: bool,
}

#[cfg(test)]
impl Drop for VpnGroupStageOutput {
    fn drop(&mut self) {
        if self.tracked {
            vpn_stage_peak::note_dropped();
        }
    }
}

/// The stage a group member's VPN batch was emitted from, for a commit that
/// has to know what the member held before it.
#[derive(Clone, Copy)]
pub(in crate::manager) struct VpnMemberStage<'a> {
    pub(in crate::manager) stage: &'a VpnGroupStageOutput,
    pub(in crate::manager) filter: Option<&'a RtcMembership>,
}

impl VpnMemberStage<'_> {
    /// Whether `announce` is the pass's complete shared payload.
    pub(in crate::manager) fn announces_all(self, announce: &Arc<Vec<VpnRibRoute>>) -> bool {
        self.stage
            .shared_announce
            .get()
            .is_some_and(|shared| Arc::ptr_eq(shared, announce))
    }

    /// The result for the shared payload's longest message under `target`,
    /// if a session that encodes as it does accepted the whole payload and
    /// `target` accepts that length. It then accepts every other route too.
    pub(in crate::manager) fn reuse_probe(
        self,
        target: &dyn crate::update::ExactExportSnapshot,
    ) -> Option<crate::update::ExactExportResult> {
        self.stage
            .shared_probes
            .borrow()
            .iter()
            .find_map(|(source, longest)| {
                target.reuse_successful_probes(source.as_ref(), &[*longest])
            })
            .and_then(|results| match results.as_slice() {
                [Ok(result)] => Some(*result),
                _ => None,
            })
    }

    /// Keep the probes of `session`, which accepted the whole payload. A
    /// session past `limit` encodings is not kept; its equals probe alone.
    pub(in crate::manager) fn keep_probe(
        self,
        session: &ProbedSession,
        longest: usize,
        limit: usize,
    ) {
        let mut probes = self.stage.shared_probes.borrow_mut();
        if probes.len() < limit {
            probes.push((Arc::clone(session), longest));
        }
    }

    /// The keys of this pass whose previous route `member` was eligible for.
    pub(in crate::manager) fn prior_keys(
        self,
        member: PeerId,
        mut checkpoint: impl FnMut(),
    ) -> impl Iterator<Item = VpnRibRouteKey> {
        self.stage.deltas.iter().filter_map(move |delta| {
            checkpoint();
            #[cfg(test)]
            crate::manager::slice_timing::record_work("vpn_group_prior_keys", 1);
            delta
                .old
                .as_ref()
                .is_some_and(|old| old.peer != member && rt_passes(self.filter, delta.old_rt_ecs()))
                .then_some(VpnRibRouteKey {
                    nlri_key: delta.key,
                    path_id: 0,
                })
        })
    }
}

impl VpnGroupStageOutput {
    pub(in crate::manager) fn with_capacity(capacity: usize) -> Self {
        #[cfg(test)]
        vpn_stage_peak::note_created();
        Self {
            deltas: Vec::with_capacity(capacity),
            evals: GroupEvalAccumulator::default(),
            shared_announce: std::sync::OnceLock::new(),
            shared_encode: std::sync::Arc::default(),
            shared_probes: std::cell::RefCell::default(),
            #[cfg(test)]
            tracked: true,
        }
    }

    /// Retire a table-build pass's unused route shells cooperatively.
    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        checkpoint(true);
        crate::manager::retire_vec(&mut self.deltas, &mut || checkpoint(false));
        if let Some(announce) = self.shared_announce.take()
            && let Some(mut announce) = std::sync::Arc::into_inner(announce)
        {
            crate::manager::retire_vec(&mut announce, &mut || checkpoint(false));
        }
        self.evals.retire_with(checkpoint);
        checkpoint(true);
    }

    /// Member-scoped withdraw keys of this pass that the VPN tombstone
    /// feed (deltas with `new == None`) never records: `had ∧ ¬gets`
    /// entries whose delta still holds a staged route — a source flip
    /// ONTO the member, or a route mutating out of its Φ — so the
    /// member's emission is a withdraw while the key stays IN the group
    /// table. Recorded into the member's extra (over-)withdraws when
    /// its emission is lost to a full channel.
    pub(in crate::manager) fn member_scoped_withdraws<'a>(
        &'a self,
        member: PeerId,
        filter: Option<&'a RtcMembership>,
        mut checkpoint: impl FnMut() + 'a,
    ) -> impl Iterator<Item = VpnRouteKey> + 'a {
        self.deltas.iter().filter_map(move |delta| {
            checkpoint();
            let had = delta
                .old
                .as_ref()
                .is_some_and(|old| old.peer != member && rt_passes(filter, delta.old_rt_ecs()));
            let gets = delta
                .new
                .as_ref()
                .is_some_and(|new| new.peer != member && rt_passes(filter, delta.new_rt_ecs()));
            (delta.new.is_some() && had && !gets).then_some(delta.key)
        })
    }
}

/// Whether a route's received (pre-policy) extended communities pass a
/// member's RFC 4684 RT filter: no filter (SAFI 132 not negotiated —
/// group-uniform via the key), or any extended community falls inside the
/// membership. REUSES [`RtcMembership::matches_any`] — the one
/// implementation of RTC matching semantics (design §2.2: there is no second
/// copy of the 96-bit covering-prefix core to drift).
pub(in crate::manager) fn rt_passes(
    filter: Option<&RtcMembership>,
    rts: &[ExtendedCommunity],
) -> bool {
    filter.is_none_or(|membership| membership.matches_any(rts))
}

/// Per-member VPN emit for one shared staging pass — the design §2.2
/// RT-pass source-flip matrix (`pass_m` = no filter ∨
/// `Φ_m.matches_any`; a non-RTC group passes `None` = the slice-1
/// degenerate `pass ≡ true` case):
///
/// - `had`  = `old` exists ∧ `old.peer ≠ member` ∧ `pass_m(old_rt_ecs)`
/// - `gets` = `new` exists ∧ `new.peer ≠ member` ∧ `pass_m(new_rt_ecs)`
/// - emit: `gets` (and `!had ∨ !post_policy_unchanged`) → announce `new`;
///   `had ∧ ¬gets` → withdraw `(key, 0)`; else skip.
///
/// Returns the member's net advertised-count delta per VPN family slot
/// `[vpnv4, vpnv6]` (`gets ∧ ¬had` = +1, `had ∧ ¬gets` = −1) — the
/// incremental input for the per-member counters an RT filter makes
/// non-derivable from the group's source counts (design §2.4).
#[cfg(test)]
pub(in crate::manager) fn emit_vpn_group_deltas_for_member(
    deltas: &[VpnGroupDelta],
    member: PeerId,
    filter: Option<&RtcMembership>,
    vpn_announce: &mut Vec<VpnRibRoute>,
    vpn_withdraw: &mut Vec<VpnRibRouteKey>,
) -> [i64; 2] {
    emit_vpn_group_deltas_for_member_with_checkpoint(
        deltas,
        member,
        filter,
        &mut |route| vpn_announce.push(route.clone()),
        &mut |key| vpn_withdraw.push(key),
        &mut || {},
    )
}

pub(in crate::manager) fn emit_vpn_group_deltas_for_member_with_checkpoint(
    deltas: &[VpnGroupDelta],
    member: PeerId,
    filter: Option<&RtcMembership>,
    announce: &mut impl FnMut(&VpnRibRoute),
    withdraw: &mut impl FnMut(VpnRibRouteKey),
    checkpoint: &mut impl FnMut(),
) -> [i64; 2] {
    let mut count_delta = [0i64; 2];
    for delta in deltas {
        checkpoint();
        let had = delta
            .old
            .as_ref()
            .is_some_and(|old| old.peer != member && rt_passes(filter, delta.old_rt_ecs()));
        let gets = delta
            .new
            .as_ref()
            .is_some_and(|new| new.peer != member && rt_passes(filter, delta.new_rt_ecs()));
        let slot = GroupRibOut::vpn_count_slot(&delta.key) - 2;
        if gets {
            if !had || !delta.post_policy_unchanged {
                announce(delta.new.as_ref().expect("gets implies new exists"));
            }
            if !had {
                count_delta[slot] += 1;
            }
        } else if had {
            withdraw(VpnRibRouteKey {
                nlri_key: delta.key,
                path_id: 0,
            });
            count_delta[slot] -= 1;
        }
    }
    count_delta
}
/// The received match input is shared with the source RIB, before export edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::manager) struct EvpnGroupInput {
    pub(in crate::manager) attributes: Arc<AttrSet>,
    pub(in crate::manager) source_is_rr_client: bool,
}

/// One displaced EVPN value; only changed keys retain an old route shell.
#[derive(Clone, Debug)]
pub(in crate::manager) struct EvpnGroupEntry {
    pub(in crate::manager) route: crate::route::EvpnRibRoute,
    pub(in crate::manager) input: EvpnGroupInput,
}

impl EvpnGroupInput {
    /// The part of [`Self::eligible`] that is the same for every member:
    /// whether the group's sessions may carry the route at all.
    pub(in crate::manager) fn reflectable(
        &self,
        route: &crate::route::EvpnRibRoute,
        group: &super::GroupRibOut,
        cluster_id: Option<std::net::Ipv4Addr>,
    ) -> bool {
        group.is_ebgp
            || route.origin_type != crate::route::RouteOrigin::Ibgp
            || (cluster_id.is_some() && (self.source_is_rr_client || group.is_rr_client))
    }

    pub(in crate::manager) fn eligible(
        &self,
        route: &crate::route::EvpnRibRoute,
        member: PeerId,
        group: &super::GroupRibOut,
        cluster_id: Option<std::net::Ipv4Addr>,
        membership: Option<&super::RtcMembership>,
        rejected: Option<&HashSet<crate::update::ExactExportKey>>,
    ) -> bool {
        route.peer != member
            && self.reflectable(route, group, cluster_id)
            && membership.is_none_or(|filter| {
                filter.matches_any(
                    self.attributes
                        .iter()
                        .find_map(rustbgpd_wire::PathAttribute::extended_communities)
                        .unwrap_or(&[]),
                )
            })
            && rejected.is_none_or(|keys| {
                !keys.contains(&crate::update::ExactExportKey::Evpn(route.key()))
            })
    }
}

pub(in crate::manager) struct EvpnGroupDelta {
    pub(in crate::manager) key: rustbgpd_wire::EvpnRouteKey,
    pub(in crate::manager) old: Option<EvpnGroupEntry>,
    pub(in crate::manager) new: Option<EvpnGroupEntry>,
}

pub(in crate::manager) enum EvpnMemberDelta<'a> {
    Announce(&'a crate::route::EvpnRibRoute),
    Withdraw,
}

impl EvpnGroupDelta {
    /// The ordinary wire change for this member after both projections.
    pub(in crate::manager) fn for_member(
        &self,
        group: &super::GroupRibOut,
        member: PeerId,
        cluster_id: Option<std::net::Ipv4Addr>,
        membership: Option<&super::RtcMembership>,
        rejected: Option<&HashSet<crate::update::ExactExportKey>>,
    ) -> Option<EvpnMemberDelta<'_>> {
        let prior = self.old.as_ref().filter(|entry| {
            entry.input.eligible(
                &entry.route,
                member,
                group,
                cluster_id,
                membership,
                rejected,
            )
        });
        let current = self.new.as_ref().filter(|entry| {
            // Changed desired values need a fresh exact-export probe even
            // when the previous value failed; admission owns overlay commit.
            entry
                .input
                .eligible(&entry.route, member, group, cluster_id, membership, None)
        });
        match (prior, current) {
            (Some(_), None) => Some(EvpnMemberDelta::Withdraw),
            (old, Some(new))
                if old.is_none_or(|old| {
                    !crate::manager::helpers::evpn_routes_equal_for_target(
                        &old.route,
                        &new.route,
                        group.is_ebgp,
                    )
                }) =>
            {
                Some(EvpnMemberDelta::Announce(&new.route))
            }
            _ => None,
        }
    }

    /// The canonical changed announcement before per-member eligibility.
    pub(in crate::manager) fn changed_announce(
        &self,
        target_is_ebgp: bool,
    ) -> Option<&crate::route::EvpnRibRoute> {
        let new = self.new.as_ref()?;
        self.old
            .as_ref()
            .is_none_or(|old| {
                !crate::manager::helpers::evpn_routes_equal_for_target(
                    &old.route,
                    &new.route,
                    target_is_ebgp,
                )
            })
            .then_some(&new.route)
    }
}

#[derive(Default)]
pub(in crate::manager) struct EvpnGroupStageOutput {
    pub(in crate::manager) deltas: Vec<EvpnGroupDelta>,
    pub(in crate::manager) evals: GroupEvalAccumulator,
    pub(in crate::manager) shared_announce:
        std::sync::OnceLock<Arc<Vec<crate::route::EvpnRibRoute>>>,
    pub(in crate::manager) shared_encode: Arc<crate::update::SharedGroupEncode>,
}

impl EvpnGroupStageOutput {
    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        crate::manager::retire_vec(&mut self.deltas, &mut || checkpoint(false));
        if let Some(announce) = self.shared_announce.take()
            && let Some(mut announce) = Arc::into_inner(announce)
        {
            crate::manager::retire_vec(&mut announce, &mut || checkpoint(false));
        }
        self.evals.retire_with(checkpoint);
    }
}

/// Preparation only: activation will feed these ordinary per-peer payloads
/// through the existing final export probe and queue-admission transaction.
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "member emission uses the same old/new eligibility inputs as borrowed admitted projection"
)]
pub(in crate::manager) fn emit_evpn_group_deltas_for_member(
    group: &super::GroupRibOut,
    deltas: &[EvpnGroupDelta],
    member: PeerId,
    cluster_id: Option<std::net::Ipv4Addr>,
    membership: Option<&super::RtcMembership>,
    rejected: Option<&HashSet<crate::update::ExactExportKey>>,
    announce: &mut Vec<crate::route::EvpnRibRoute>,
    withdraw: &mut Vec<rustbgpd_wire::EvpnRouteKey>,
) {
    emit_evpn_group_deltas_for_member_with_checkpoint(
        group,
        deltas,
        member,
        cluster_id,
        membership,
        rejected,
        &mut |route| announce.push(route.clone()),
        withdraw,
        &mut || {},
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "member emission borrows the same actual old/new eligibility and payload queues with cooperative checkpoints"
)]
pub(in crate::manager) fn emit_evpn_group_deltas_for_member_with_checkpoint(
    group: &super::GroupRibOut,
    deltas: &[EvpnGroupDelta],
    member: PeerId,
    cluster_id: Option<std::net::Ipv4Addr>,
    membership: Option<&super::RtcMembership>,
    rejected: Option<&HashSet<crate::update::ExactExportKey>>,
    announce: &mut impl FnMut(&crate::route::EvpnRibRoute),
    withdraw: &mut Vec<rustbgpd_wire::EvpnRouteKey>,
    checkpoint: &mut impl FnMut(),
) {
    for delta in deltas {
        checkpoint();
        match delta.for_member(group, member, cluster_id, membership, rejected) {
            Some(EvpnMemberDelta::Announce(route)) => announce(route),
            Some(EvpnMemberDelta::Withdraw) => withdraw.push(delta.key),
            None => {}
        }
    }
}

#[cfg(test)]
pub(in crate::manager) mod vpn_stage_peak {
    use std::cell::Cell;

    thread_local! {
        static LIVE: Cell<usize> = const { Cell::new(0) };
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    pub(in crate::manager) fn reset() {
        LIVE.set(0);
        PEAK.set(0);
    }

    pub(in crate::manager) fn peak() -> usize {
        PEAK.get()
    }

    pub(in crate::manager) fn note_created() {
        let next = LIVE.get() + 1;
        LIVE.set(next);
        if next > PEAK.get() {
            PEAK.set(next);
        }
    }

    pub(super) fn note_dropped() {
        LIVE.set(LIVE.get().saturating_sub(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr_set::AttrSet;
    use crate::test_support::{make_route_with_lp, peer_v4};
    use rustbgpd_wire::{Ipv4Prefix, LargeCommunity, PathAttribute};
    use std::net::Ipv4Addr;

    /// A runner-up that differs only in its route-server control tags is sent
    /// again when they change the prepending, withdrawn when they now
    /// suppress it, and otherwise left alone.
    #[test]
    fn control_tags_of_a_runner_up_resend_or_withdraw_it() {
        const RS: u32 = 65_000;
        const TARGET_ASN: u32 = 65_100;
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 32);
        let deny = AttrSet::new(vec![PathAttribute::Communities(vec![TARGET_ASN])]);
        let prepend = |action| {
            AttrSet::new(vec![PathAttribute::LargeCommunities(vec![
                LargeCommunity {
                    global_admin: RS,
                    local_data1: action,
                    local_data2: 0,
                },
            ])])
        };
        let sent = Some(target);
        for (name, old_source, old, new, expected) in [
            (
                "more prepending",
                sent,
                Some(prepend(101)),
                prepend(102),
                (1, 0),
            ),
            (
                "same prepending",
                sent,
                Some(prepend(101)),
                prepend(101),
                (0, 0),
            ),
            (
                "now suppressed",
                sent,
                Some(prepend(101)),
                deny.clone(),
                (0, 1),
            ),
            ("new and suppressed", sent, None, deny.clone(), (0, 1)),
            ("never sent", None, None, deny.clone(), (0, 0)),
        ] {
            let content_unchanged = old.is_some();
            let delta = LaneDelta {
                prefix: Prefix::V4(prefix),
                new: Some(RunnerUp {
                    local_source: None,
                    route: make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 1), 100),
                    nh: None,
                    source_attrs: Some(new),
                    policy_label: None,
                    winner_source: target,
                }),
                prior: None,
                old_source,
                emit_target: Some(target),
                prior_source_attrs: old,
                content_unchanged,
            };
            let (mut announce, mut withdraw, mut next_hops) = (vec![], vec![], vec![]);
            emit_lane_deltas_for_member(
                std::slice::from_ref(&delta),
                target,
                Some((RS, TARGET_ASN)),
                &mut announce,
                &mut withdraw,
                &mut next_hops,
            );
            assert_eq!((announce.len(), withdraw.len()), expected, "{name}");
            assert_eq!(next_hops.len(), announce.len(), "{name}");
        }
    }
}
