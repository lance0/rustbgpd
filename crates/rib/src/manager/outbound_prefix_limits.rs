//! Per-peer outbound unicast prefix accounting (ADR-0113).
//!
//! The RIB manager owns export policy, RFC 9234 OTC filtering, exact-export
//! precommit, and Adj-RIB-Out truth, so it is also the owner of a local
//! capacity policy over what it advertises. This module holds that
//! accounting: a pure per-family batch admission helper plus the per-peer
//! state it reads and advances.
//!
//! A peer with no configured limit keeps exactly the state shape and
//! per-route cost it had before this accounting existed: no entry in
//! `RibManager::outbound_prefix_limits`, no per-route check, and — for an
//! update-group member — no per-route state.
//!
//! `max_prefixes_out_ipv4` / `max_prefixes_out_ipv6` reach this module as
//! resolver tables ([`OutboundPrefixLimitConfig`]): a neighbor entry
//! overrides its peer group, an absent neighbor entry inherits, and an
//! absent effective value is unlimited. The manager resolves each peer
//! itself, so an accepted dynamic child inherits its configured group's
//! effective values with no separate enumeration of live sessions.

use crate::PeerId;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use rustbgpd_wire::{Afi, Ipv4Prefix, Ipv6Prefix, Prefix, Safi};
use tracing::{info, warn};

use super::RibManager;
use super::helpers::prefix_family;
use super::initial_member_replay::PacedFallbackCause;
use crate::update::{
    OutboundPrefixLimitConfig, OutboundPrefixLimitFamilyState, OutboundPrefixLimitOwner,
    OutboundPrefixLimitPair, OutboundPrefixLimitViolation,
};

/// The unicast families this accounting covers. VPN, labeled unicast,
/// `FlowSpec`, EVPN, BGP-LS, and RT-Constrain are deliberately out of scope.
pub(in crate::manager) const LIMITED_FAMILIES: [Afi; 2] = [Afi::Ipv4, Afi::Ipv6];

/// Bounded metric/API label for a limited family.
pub(in crate::manager) fn family_label(afi: Afi) -> &'static str {
    match afi {
        Afi::Ipv6 => "ipv6_unicast",
        _ => "ipv4_unicast",
    }
}

/// One unicast family's admission state for a peer.
#[expect(
    clippy::struct_excessive_bools,
    reason = "accounting after removal, admission proof, blocking and a paged recheck have distinct lifetimes"
)]
#[derive(Debug, Default)]
pub(in crate::manager) struct FamilyAdmission {
    /// Cap on distinct advertised prefixes; `None` is unlimited. While
    /// `removed` is set it is `NonZeroU32::MAX`, which withholds nothing.
    pub(in crate::manager) limit: Option<NonZeroU32>,
    /// The maximum was removed, but the writer has not accepted the recovery
    /// that sends what it withheld. The family keeps accounting for what the
    /// peer was sent, as after a raise, until that recovery commits.
    removed: bool,
    /// Whether a blocking episode is open. A denial or an over-limit
    /// registration opens it. A scan of the whole table, removal or teardown
    /// clears it, and so does a commit that leaves a grouped member with as
    /// many prefixes as its group can send it. Other updates can free capacity
    /// but cannot prove that no withheld prefix is still wanted.
    pub(in crate::manager) blocking: bool,
    /// A scan of the whole table began during an episode, and nothing was
    /// withheld since. The episode stays visible until the scan ends. A denial
    /// clears this, so an edit of the limit does not have to.
    rechecking: bool,
    /// A first limit installed without the receiver's sent keys. Until a
    /// complete replay, a blocked replacement can hide an old advertisement.
    pub(in crate::manager) rebuilding: bool,
    /// The place in the Loc-RIB where the last recovery stopped. Most routes
    /// before it are on the peer.
    recovery_place: (usize, usize),
    /// Later checks refused routes that the last recovery offered, and none
    /// was withheld. Only a recovery of the whole family can tell if one is.
    recover_whole: bool,
}

impl FamilyAdmission {
    /// The maximum the running configuration sets; `None` once removed.
    pub(in crate::manager) fn configured_limit(&self) -> Option<NonZeroU32> {
        self.limit.filter(|_| !self.removed)
    }

    /// Preserve an open episode across edits. A second raise during a
    /// recheck needs no further rewind until a page actually blocks.
    fn install_limit(&mut self, limit: Option<NonZeroU32>, over_limit: bool) {
        self.limit = limit.or(Some(NonZeroU32::MAX));
        self.removed = limit.is_none();
        self.blocking = limit.is_some() && (self.blocking || over_limit);
    }
}

/// A peer's per-family outbound unicast admission state.
///
/// An entry exists only for a peer with at least one configured limit, or
/// with a removed one whose recovery is still owed; an absent entry is the
/// unlimited path, which allocates nothing and runs no per-route check.
#[derive(Debug, Default)]
pub(in crate::manager) struct OutboundPrefixLimits {
    ipv4: FamilyAdmission,
    ipv6: FamilyAdmission,
    /// Admitted IPv4 prefixes for a grouped member. The group's shared
    /// Adj-RIB-Out owns the route objects, so this exact typed set is only the
    /// member's bounded projection.
    grouped_admitted_ipv4: HashSet<Ipv4Prefix>,
    /// IPv6 sibling of `grouped_admitted_ipv4`.
    grouped_admitted_ipv6: HashSet<Ipv6Prefix>,
}

impl OutboundPrefixLimits {
    /// Borrow one unicast family's state, or `None` for a family outside
    /// [`LIMITED_FAMILIES`].
    pub(in crate::manager) fn family(&self, afi: Afi) -> Option<&FamilyAdmission> {
        match afi {
            Afi::Ipv4 => Some(&self.ipv4),
            Afi::Ipv6 => Some(&self.ipv6),
            _ => None,
        }
    }

    /// Whether the running configuration still limits a family.
    pub(in crate::manager) fn configured(&self) -> bool {
        self.ipv4.configured_limit().is_some() || self.ipv6.configured_limit().is_some()
    }

    /// Whether a grouped member's advertised projection includes `prefix`.
    /// A limited family shows exactly what took a slot; an unlimited one
    /// shows the whole group projection.
    pub(in crate::manager) fn admits_grouped(&self, prefix: &Prefix) -> bool {
        self.family(prefix_family(prefix).0)
            .is_none_or(|family| family.limit.is_none() || self.grouped_contains(prefix))
    }

    /// Mutable sibling of [`Self::family`].
    pub(in crate::manager) fn family_mut(&mut self, afi: Afi) -> Option<&mut FamilyAdmission> {
        match afi {
            Afi::Ipv4 => Some(&mut self.ipv4),
            Afi::Ipv6 => Some(&mut self.ipv6),
            _ => None,
        }
    }

    /// Whether this grouped member retained the exact prefix in its typed
    /// family set.
    pub(in crate::manager) fn grouped_contains(&self, prefix: &Prefix) -> bool {
        match prefix {
            Prefix::V4(prefix) => self.grouped_admitted_ipv4.contains(prefix),
            Prefix::V6(prefix) => self.grouped_admitted_ipv6.contains(prefix),
        }
    }

    /// Only a limited family owns an admitted set. Never treat an
    /// unlimited sibling's empty set as evidence that it sent nothing.
    pub(in crate::manager) fn grouped_prefixes(&self) -> impl Iterator<Item = Prefix> + '_ {
        self.grouped_admitted_ipv4
            .iter()
            .copied()
            .map(Prefix::V4)
            .chain(self.grouped_admitted_ipv6.iter().copied().map(Prefix::V6))
    }

    /// Distinct retained grouped prefixes for one limited family.
    pub(in crate::manager) fn grouped_len(&self, afi: Afi) -> usize {
        match afi {
            Afi::Ipv4 => self.grouped_admitted_ipv4.len(),
            Afi::Ipv6 => self.grouped_admitted_ipv6.len(),
            _ => 0,
        }
    }

    #[cfg(test)]
    pub(in crate::manager) fn grouped_capacity(&self, afi: Afi) -> usize {
        match afi {
            Afi::Ipv4 => self.grouped_admitted_ipv4.capacity(),
            Afi::Ipv6 => self.grouped_admitted_ipv6.capacity(),
            _ => 0,
        }
    }

    /// Remove one withdrawn prefix from its exact typed family set.
    pub(in crate::manager) fn grouped_remove(&mut self, prefix: &Prefix) {
        match prefix {
            Prefix::V4(prefix) => {
                self.grouped_admitted_ipv4.remove(prefix);
            }
            Prefix::V6(prefix) => {
                self.grouped_admitted_ipv6.remove(prefix);
            }
        }
    }

    /// Insert admitted verdict prefixes into the selected typed family set.
    pub(in crate::manager) fn grouped_extend(
        &mut self,
        afi: Afi,
        prefixes: impl IntoIterator<Item = Prefix>,
    ) {
        for prefix in prefixes {
            match (afi, prefix) {
                (Afi::Ipv4, Prefix::V4(prefix)) => {
                    self.grouped_admitted_ipv4.insert(prefix);
                }
                (Afi::Ipv6, Prefix::V6(prefix)) => {
                    self.grouped_admitted_ipv6.insert(prefix);
                }
                _ => debug_assert!(false, "admission verdict crossed address families"),
            }
        }
    }

    fn reserve_grouped_with_checkpoint(
        &mut self,
        afi: Afi,
        additional: usize,
        checkpoint: &mut impl FnMut(),
    ) {
        let capacity = self.grouped_len(afi).saturating_add(additional);
        checkpoint();
        let replacement = match afi {
            Afi::Ipv4 if self.grouped_admitted_ipv4.capacity() < capacity => {
                Some(TypedGroupedAdmitted::collect_with_capacity(
                    afi,
                    self.grouped_admitted_ipv4
                        .drain()
                        .inspect(|_| checkpoint())
                        .map(Prefix::V4),
                    capacity,
                ))
            }
            Afi::Ipv6 if self.grouped_admitted_ipv6.capacity() < capacity => {
                Some(TypedGroupedAdmitted::collect_with_capacity(
                    afi,
                    self.grouped_admitted_ipv6
                        .drain()
                        .inspect(|_| checkpoint())
                        .map(Prefix::V6),
                    capacity,
                ))
            }
            _ => None,
        };
        checkpoint();
        if let Some(replacement) = replacement {
            self.replace_grouped_with_checkpoint(replacement, checkpoint);
        }
        checkpoint();
    }

    /// Release retained grouped ownership for one family.
    pub(in crate::manager) fn grouped_clear_with_checkpoint(
        &mut self,
        afi: Afi,
        checkpoint: &mut impl FnMut(),
    ) {
        self.replace_grouped_with_checkpoint(
            TypedGroupedAdmitted::collect(afi, std::iter::empty()),
            checkpoint,
        );
    }

    fn replace_grouped_with_checkpoint(
        &mut self,
        admitted: TypedGroupedAdmitted,
        checkpoint: &mut impl FnMut(),
    ) {
        let mut retired =
            match admitted {
                TypedGroupedAdmitted::Ipv4(prefixes) => TypedGroupedAdmitted::Ipv4(
                    std::mem::replace(&mut self.grouped_admitted_ipv4, prefixes),
                ),
                TypedGroupedAdmitted::Ipv6(prefixes) => TypedGroupedAdmitted::Ipv6(
                    std::mem::replace(&mut self.grouped_admitted_ipv6, prefixes),
                ),
            };
        retired.retire_with(checkpoint);
    }
}

/// A directly collected grouped projection, preserving the address-family
/// type before it becomes retained peer state.
enum TypedGroupedAdmitted {
    Ipv4(HashSet<Ipv4Prefix>),
    Ipv6(HashSet<Ipv6Prefix>),
}

impl TypedGroupedAdmitted {
    fn collect(afi: Afi, prefixes: impl IntoIterator<Item = Prefix>) -> Self {
        Self::collect_with_capacity(afi, prefixes, 0)
    }

    fn collect_with_capacity(
        afi: Afi,
        prefixes: impl IntoIterator<Item = Prefix>,
        capacity: usize,
    ) -> Self {
        match afi {
            Afi::Ipv4 => {
                let mut admitted = HashSet::with_capacity(capacity);
                #[cfg(test)]
                let reserved = admitted.capacity();
                // Add-Path repeats a prefix, and inserting even a duplicate
                // into a full set grows it: look before inserting.
                for prefix in prefixes {
                    if let Prefix::V4(prefix) = prefix
                        && !admitted.contains(&prefix)
                    {
                        admitted.insert(prefix);
                    }
                }
                #[cfg(test)]
                assert_eq!(
                    admitted.capacity(),
                    reserved,
                    "IPv4 inventory grew while filling"
                );
                Self::Ipv4(admitted)
            }
            Afi::Ipv6 => {
                let mut admitted = HashSet::with_capacity(capacity);
                #[cfg(test)]
                let reserved = admitted.capacity();
                for prefix in prefixes {
                    if let Prefix::V6(prefix) = prefix
                        && !admitted.contains(&prefix)
                    {
                        admitted.insert(prefix);
                    }
                }
                #[cfg(test)]
                assert_eq!(
                    admitted.capacity(),
                    reserved,
                    "IPv6 inventory grew while filling"
                );
                Self::Ipv6(admitted)
            }
            _ => unreachable!("only limited unicast families are materialized"),
        }
    }

    fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        match self {
            Self::Ipv4(prefixes) => {
                checkpoint();
                for _ in prefixes.drain() {
                    checkpoint();
                }
                drop(std::mem::take(prefixes));
                checkpoint();
            }
            Self::Ipv6(prefixes) => {
                checkpoint();
                for _ in prefixes.drain() {
                    checkpoint();
                }
                drop(std::mem::take(prefixes));
                checkpoint();
            }
        }
    }

    fn afi(&self) -> Afi {
        match self {
            Self::Ipv4(_) => Afi::Ipv4,
            Self::Ipv6(_) => Afi::Ipv6,
        }
    }
}

/// Compile-time structural witness: changing either retained field back to
/// `HashSet<Prefix>` makes test compilation fail at these exact borrows.
#[cfg(test)]
pub(in crate::manager) fn assert_grouped_admitted_storage_is_family_typed(
    limits: &OutboundPrefixLimits,
) {
    fn ipv4(_: &HashSet<Ipv4Prefix>) {}
    fn ipv6(_: &HashSet<Ipv6Prefix>) {}
    ipv4(&limits.grouped_admitted_ipv4);
    ipv6(&limits.grouped_admitted_ipv6);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LimitStep {
    Stage,
    Finish(bool),
}

/// Configuration and transaction state for outbound prefix limits.
///
/// One field on [`RibManager`]: the resolver tables the operator's running
/// configuration installed, the single inactive prepared transaction slot,
/// and the coalesced family-scoped recovery intent.
#[derive(Debug, Default)]
pub(in crate::manager) struct OutboundLimitControl {
    /// Active resolver tables; every registration resolves against these.
    config: OutboundPrefixLimitConfig,
    /// Keep the prior resolver off the actor's stack except during SIGHUP.
    staged: Option<Box<(u64, OutboundPrefixLimitConfig)>>,
    /// The one prepared, inactive transaction. A second preparation
    /// replaces it, so an activation for a superseded identity is rejected
    /// rather than applied.
    prepared: Option<PreparedOutboundLimits>,
    /// Admission-configuration epoch: bumped whenever an installed limit
    /// changes. A prepared transaction that spans an epoch bump saw a
    /// different admission configuration than the one it would activate
    /// into, so activation rejects instead of applying it.
    epoch: u64,
    /// Last activated transaction identity. Activation is idempotent by it,
    /// so a retry or the boot-repair path cannot apply two transitions.
    activated: Option<u64>,
    /// Coalesced capacity-recovery intent: at most one resync per peer and
    /// family, regardless of how often capacity opens.
    recovery: BTreeMap<PeerId, HashSet<Afi>>,
    /// Peer whose recovery was most recently attempted. Selection resumes
    /// after it and wraps, so one backpressured peer cannot retain the head.
    recovery_cursor: Option<PeerId>,
}

impl OutboundLimitControl {
    /// Whether the running configuration names any outbound prefix limit,
    /// including one for a neighbor that has not registered yet.
    pub(in crate::manager) fn configured(&self) -> bool {
        self.staged.is_some()
            || !(self.config.neighbors.is_empty()
                && self.config.interfaces.is_empty()
                && self.config.groups.is_empty())
    }

    #[cfg(test)]
    pub(in crate::manager) fn advance_epoch_for_test(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// Drop the entry of a neighbor or peer group that a runtime delete
    /// removed. The delete can wait for mailbox room while a reload stages or
    /// commits its limits. It is the older change, so it applies to the tables
    /// from before that reload, and to none once `txn` is behind them.
    pub(in crate::manager) fn forget(&mut self, txn: u64, owner: &OutboundPrefixLimitOwner) {
        if self.activated > Some(txn) {
            return;
        }
        let config = match &mut self.staged {
            Some(staged) => &mut staged.1,
            None => &mut self.config,
        };
        config.remove(owner);
    }

    /// Drop one departing registration's pending recovery intent. The
    /// resolver tables are configuration and survive the session; a
    /// reconnect resolves them again.
    pub(in crate::manager) fn reap_peer(&mut self, peer: PeerId) {
        self.recovery.remove(&peer);
        if self.recovery.is_empty() {
            self.recovery_cursor = None;
        }
    }
}

/// A preflighted but inactive outbound prefix-limit edit.
#[derive(Debug)]
struct PreparedOutboundLimits {
    txn: u64,
    epoch: u64,
    config: OutboundPrefixLimitConfig,
    /// The sessions whose complete tables the candidate was preflighted
    /// against, sorted by peer. They decide only who the activation recheck
    /// may reject: limits resolve for the sessions live at activation. Each
    /// names its writer too, since a reconnect can reuse its session ID.
    sessions: Vec<crate::update::ExportRegistration>,
}

/// `usage` is [`usize::MAX`] when an incomplete recovery left it unknown.
fn over_limit_violation(
    peer: PeerId,
    afi: Afi,
    usage: usize,
    limit: NonZeroU32,
) -> OutboundPrefixLimitViolation {
    OutboundPrefixLimitViolation {
        peer,
        family: family_label(afi).to_string(),
        usage: if usage == usize::MAX {
            u64::MAX
        } else {
            u64::try_from(usage).unwrap_or(u64::MAX)
        },
        requested: limit.get(),
    }
}

/// `usage` is [`usize::MAX`] when an incomplete recovery left it unknown.
fn warn_late_session_over_limit(peer: PeerId, afi: Afi, usage: usize, limit: NonZeroU32) {
    let usage = if usage == usize::MAX {
        "unknown".to_string()
    } else {
        usage.to_string()
    };
    warn!(
        peer = %peer.label(),
        family = family_label(afi),
        %usage,
        %limit,
        "session came up around an outbound prefix-limit change and is above \
         its new limit: advertised prefixes stay and net-new prefixes are withheld \
         until usage drops below the limit"
    );
}

fn report_limit_recovered(peer: PeerId, afi: Afi) {
    info!(
        peer = %peer.label(),
        family = family_label(afi),
        "outbound prefix limit recovered: this family no longer withholds intent"
    );
}

/// One family's verdict for a single outgoing batch.
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::manager) struct BatchAdmission {
    /// Net-new prefixes dropped because the family is at its cap. Every path
    /// for such a prefix is dropped together: a prefix consumes one slot no
    /// matter how many RFC 7911 path identities carry it.
    pub(in crate::manager) blocked: HashSet<Prefix>,
    /// Net-new prefixes that took a free slot in this batch.
    pub(in crate::manager) admitted: HashSet<Prefix>,
}

/// Decide which of one family's announcements fit under `limit`.
///
/// `usage` is the family's distinct admitted-prefix count before the batch,
/// `freed` the prefixes whose last advertised path this batch withdraws, and
/// `is_admitted` answers whether a prefix is advertised today.
///
/// Withdrawals are never gated, and the post-withdraw projection is computed
/// first, so a batch that drops one prefix and adds another fits at a full
/// cap. An announcement for a prefix still admitted after the withdrawals
/// always passes — an attribute change or an additional path identity for an
/// admitted prefix is an update, not a new prefix.
#[cfg(test)]
pub(in crate::manager) fn admit_batch<'a>(
    limit: NonZeroU32,
    usage: usize,
    freed: &HashSet<Prefix>,
    announced: impl IntoIterator<Item = &'a Prefix>,
    is_admitted: impl Fn(&Prefix) -> bool,
) -> BatchAdmission {
    admit_batch_into(
        limit,
        usage,
        freed,
        announced,
        is_admitted,
        BatchAdmission::default(),
    )
}

fn admit_batch_into<'a>(
    limit: NonZeroU32,
    usage: usize,
    freed: &HashSet<Prefix>,
    announced: impl IntoIterator<Item = &'a Prefix>,
    is_admitted: impl Fn(&Prefix) -> bool,
    mut verdict: BatchAdmission,
) -> BatchAdmission {
    let limit = usize::try_from(limit.get()).unwrap_or(usize::MAX);
    let mut usage = usage.saturating_sub(freed.len());
    for prefix in announced {
        if verdict.admitted.contains(prefix) || verdict.blocked.contains(prefix) {
            continue;
        }
        if is_admitted(prefix) && !freed.contains(prefix) {
            continue;
        }
        if usage < limit {
            usage += 1;
            verdict.admitted.insert(*prefix);
        } else {
            verdict.blocked.insert(*prefix);
        }
    }
    verdict
}

/// One family's resolved batch inputs, carried from the read pass that needs
/// the peer's advertised state to the write pass that advances it.
struct FamilyVerdict {
    afi: Afi,
    /// Prefixes whose last advertised path this batch withdraws.
    freed: HashSet<Prefix>,
    /// Distinct admitted prefixes once this batch commits.
    post_usage: usize,
    limit: usize,
    verdict: BatchAdmission,
}

impl FamilyVerdict {
    fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        super::retire_hash_set(&mut self.freed, checkpoint);
        super::retire_hash_set(&mut self.verdict.admitted, checkpoint);
        super::retire_hash_set(&mut self.verdict.blocked, checkpoint);
    }
}

impl OutboundPrefixLimits {
    /// Whether a grouped member's own set is as large as the group's exportable
    /// view for it (`lens`), so its limit withholds nothing.
    fn grouped_whole(&self, lens: [usize; 2], afi: Afi) -> bool {
        lens[usize::from(afi == Afi::Ipv6)] == self.grouped_len(afi)
    }

    /// Update the admitted prefixes and report each family's block count and episode transition.
    fn apply_verdicts(
        &mut self,
        grouped: bool,
        verdicts: &[FamilyVerdict],
        mut checkpoint: impl FnMut(bool),
    ) -> Vec<(Afi, usize, Option<bool>)> {
        let mut episodes = Vec::new();
        for family_verdict in verdicts {
            checkpoint(false);
            if grouped || self.grouped_len(family_verdict.afi) != 0 {
                for prefix in &family_verdict.freed {
                    checkpoint(false);
                    self.grouped_remove(prefix);
                }
                checkpoint(true);
                self.reserve_grouped_with_checkpoint(
                    family_verdict.afi,
                    family_verdict.verdict.admitted.len(),
                    &mut || checkpoint(false),
                );
                checkpoint(true);
                self.grouped_extend(
                    family_verdict.afi,
                    family_verdict
                        .verdict
                        .admitted
                        .iter()
                        .inspect(|_| checkpoint(false))
                        .copied(),
                );
            }
            let Some(family) = self.family_mut(family_verdict.afi) else {
                continue;
            };
            let blocked = family_verdict.verdict.blocked.len();
            // This batch does not end an episode: it opens one (once) or
            // notices that capacity became available and schedules the
            // recovery, which re-derives the whole family.
            let transition = if blocked == 0 {
                (family.blocking && family_verdict.post_usage < family_verdict.limit)
                    .then_some(false)
            } else {
                let started = !family.blocking;
                family.blocking = true;
                family.rechecking = false;
                started.then_some(true)
            };
            episodes.push((family_verdict.afi, blocked, transition));
        }
        episodes
    }
}

impl RibManager {
    /// A clean attribute-only move keeps the complete OLD set of advertised keys.
    pub(in crate::manager) fn clean_admission_complete(&self, peer: PeerId) -> bool {
        let Some(limits) = self.outbound_prefix_limits.get(&peer) else {
            return true;
        };
        if self.pending_group_admitted.contains_record(peer) {
            return false;
        }
        let Some(lens) = self.grouped_exportable_unicast_lens(peer) else {
            return false;
        };
        LIMITED_FAMILIES.into_iter().all(|afi| {
            limits.family(afi).is_none_or(|family| {
                family.limit.is_none() || (!family.blocking && limits.grouped_whole(lens, afi))
            })
        })
    }

    /// Resolve one batch against every limited family of `peer`, reading the
    /// advertised state that decides admission but mutating nothing.
    ///
    /// A grouped member's admitted set is prefix-only: update groups
    /// disqualify Add-Path (ADR-0099), so its advertised identities are one
    /// path per prefix. An ungrouped peer reads its private Adj-RIB-Out,
    /// which does refcount path identities — there a prefix frees its slot
    /// only when its LAST advertised path leaves. The exception is an
    /// ungrouped peer that still holds a set: its private table does not
    /// cover everything it was sent until a resync commits, so the set
    /// decides admission and usage, and its proof, when it has one, decides
    /// which withdrawals free a slot.
    #[expect(
        clippy::too_many_lines,
        reason = "family admission sizes its withdrawal and verdict inventories before checkpointed fill and cleanup"
    )]
    fn outbound_limit_verdicts(
        &self,
        peer: PeerId,
        grouped: bool,
        announce_source_exclusion: Option<PeerId>,
        announce: &[crate::route::Route],
        withdraw: &[(Prefix, u32)],
        proofless_freed: Option<&crate::fast_hash::FastSet<Prefix>>,
    ) -> Vec<FamilyVerdict> {
        let Some(limits) = self.outbound_prefix_limits.get(&peer) else {
            return Vec::new();
        };
        self.replacement_checkpoint(true);
        let rib_out = self.adj_ribs_out.get(&peer);
        let mut verdicts = Vec::new();
        for afi in LIMITED_FAMILIES {
            let Some(limit) = limits.family(afi).and_then(|family| family.limit) else {
                continue;
            };
            // A dirty group leaver has no private baseline. Its bounded
            // member set remains the authority until the resync commits.
            let grouped = grouped || limits.grouped_len(afi) != 0;
            let is_admitted = |prefix: &Prefix| {
                if grouped {
                    limits.grouped_contains(prefix)
                } else {
                    rib_out.is_some_and(|rib| rib.iter_prefix(prefix).next().is_some())
                }
            };
            self.replacement_checkpoint(true);
            let mut withdrawn: HashMap<Prefix, (usize, HashSet<u32>)> =
                HashMap::with_capacity(withdraw.len());
            self.replacement_checkpoint(true);
            for (prefix, _) in withdraw {
                self.replacement_checkpoint(false);
                if prefix_family(prefix).0 == afi {
                    withdrawn.entry(*prefix).or_default().0 += 1;
                }
            }
            for (count, path_ids) in withdrawn.values_mut() {
                self.replacement_checkpoint(true);
                *path_ids = HashSet::with_capacity(*count);
                self.replacement_checkpoint(true);
            }
            for (prefix, path_id) in withdraw {
                self.replacement_checkpoint(false);
                if let Some((_, path_ids)) = withdrawn.get_mut(prefix) {
                    path_ids.insert(*path_id);
                }
            }
            self.replacement_checkpoint(true);
            let mut freed = HashSet::with_capacity(withdrawn.len());
            self.replacement_checkpoint(true);
            for (prefix, (_, mut path_ids)) in withdrawn.drain() {
                self.replacement_checkpoint(false);
                // A proofless page proves its last-path removals with the
                // capture receipt and the final batch; no admitted-key proof
                // exists for the keys-only or ungrouped branch.
                let receipt_freed = proofless_freed.is_some_and(|freed| freed.contains(&prefix));
                let frees_prefix = if grouped && self.grouped_member_of(peer).is_some() {
                    is_admitted(&prefix) || receipt_freed
                } else if grouped {
                    // A keys-only private handoff can still own several
                    // actual Add-Path ranks for this prefix. The bounded
                    // proof, rather than its incomplete body, proves the last
                    // path left; an unavailable proof never frees capacity.
                    receipt_freed
                        || self.pending_group_admitted.get(&peer).map_or_else(
                            || {
                                // A missed single-best group send can leave the
                                // limiter as the only exact prefix inventory.
                                is_admitted(&prefix)
                                    && path_ids.contains(&0)
                                    && !self.peer_add_path_send_families.get(&peer).is_some_and(
                                        |families| families.contains(&(afi, Safi::Unicast)),
                                    )
                            },
                            |proof| {
                                let mut found = false;
                                let mut retained = false;
                                proof.visit_unicast_prefix_paths(
                                    prefix,
                                    &mut |force| self.replacement_checkpoint(force),
                                    &mut |path_id| {
                                        found = true;
                                        retained |= !path_ids.contains(&path_id);
                                    },
                                );
                                found && !retained
                            },
                        )
                } else {
                    rib_out.is_some_and(|rib| {
                        // Borrow each path so a large Add-Path inventory stays checkpointed.
                        let mut advertised = rib.iter_prefix(&prefix).peekable();
                        advertised.peek().is_some()
                            && advertised.all(|route| {
                                self.replacement_checkpoint(false);
                                path_ids.contains(&route.path_id)
                            })
                    })
                };
                if frees_prefix {
                    freed.insert(prefix);
                }
                self.replacement_checkpoint(true);
                super::retire_hash_set(&mut path_ids, &mut || self.replacement_checkpoint(false));
                self.replacement_checkpoint(true);
            }
            self.replacement_checkpoint(true);
            drop(withdrawn);
            self.replacement_checkpoint(true);
            let usage = if grouped {
                limits.grouped_len(afi)
            } else {
                rib_out.map_or(0, |rib| rib.unicast_prefix_count(afi))
            };
            let headroom = usize::try_from(limit.get())
                .unwrap_or(usize::MAX)
                .saturating_sub(usage.saturating_sub(freed.len()));
            self.replacement_checkpoint(true);
            let admitted = HashSet::with_capacity(announce.len().min(headroom));
            self.replacement_checkpoint(true);
            let blocked = HashSet::with_capacity(announce.len().saturating_sub(headroom));
            self.replacement_checkpoint(true);
            let mut verdict = admit_batch_into(
                limit,
                usage,
                &freed,
                announce
                    .iter()
                    .inspect(|_| {
                        self.replacement_checkpoint_at("outbound_limits", false);
                    })
                    .filter(|route| announce_source_exclusion != Some(route.peer))
                    .map(|route| &route.prefix)
                    .filter(|prefix| prefix_family(prefix).0 == afi),
                is_admitted,
                BatchAdmission { blocked, admitted },
            );
            if freed.is_empty() && verdict.admitted.is_empty() && verdict.blocked.is_empty() {
                self.replacement_checkpoint(true);
                super::retire_hash_set(&mut freed, &mut || self.replacement_checkpoint(false));
                self.replacement_checkpoint(true);
                super::retire_hash_set(&mut verdict.admitted, &mut || {
                    self.replacement_checkpoint(false);
                });
                self.replacement_checkpoint(true);
                super::retire_hash_set(&mut verdict.blocked, &mut || {
                    self.replacement_checkpoint(false);
                });
                self.replacement_checkpoint(true);
                continue;
            }
            verdicts.push(FamilyVerdict {
                afi,
                post_usage: usage.saturating_sub(freed.len()) + verdict.admitted.len(),
                limit: usize::try_from(limit.get()).unwrap_or(usize::MAX),
                verdict,
                freed,
            });
        }
        self.replacement_checkpoint(true);
        verdicts
    }

    /// Apply this peer's outbound unicast prefix limits to one final batch.
    ///
    /// Runs at the per-peer commit seam: after export policy, split horizon,
    /// RFC 9234 OTC, and exact-export precommit have identified everything
    /// this peer must not receive, and before any Adj-RIB-Out or grouped
    /// admitted-set mutation and before the envelope is enqueued. A shared
    /// split-horizon payload remains intact for transport, so the explicit
    /// source exclusion is ignored for admission. Routes an earlier gate
    /// rejected therefore consume no capacity, and a blocked prefix never
    /// reaches Adj-RIB-Out or the wire.
    ///
    /// A proofless recovery may have suppressed a tombstone in favor of
    /// a replacement announcement. If capacity now drops that replacement,
    /// withdraw the key instead of leaving the old route on the receiver.
    /// An old route frozen by selection deferral stays until the release,
    /// whose replay then owes the withdrawal.
    ///
    /// Returns immediately for a peer with no configured limit.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "prefix-limit commit keeps aligned filtering, admission ownership, proofless free evidence and checkpointed cleanup together"
    )]
    pub(super) fn enforce_outbound_prefix_limits(
        &mut self,
        peer: PeerId,
        grouped: bool,
        announce_source_exclusion: Option<PeerId>,
        announce: &mut Arc<Vec<crate::route::Route>>,
        next_hop_override: &mut Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        received_source_path_ids: &mut Vec<u32>,
        withdraw: &mut std::borrow::Cow<'_, [(Prefix, u32)]>,
        proofless_freed: Option<&crate::fast_hash::FastSet<Prefix>>,
    ) -> bool {
        let mut verdicts = self.outbound_limit_verdicts(
            peer,
            grouped,
            announce_source_exclusion,
            announce,
            withdraw,
            proofless_freed,
        );
        if verdicts.is_empty() {
            return false;
        }

        self.replacement_checkpoint(true);
        let mut blocked = HashSet::with_capacity(
            verdicts
                .iter()
                .map(|family| family.verdict.blocked.len())
                .sum(),
        );
        self.replacement_checkpoint(true);
        blocked.extend(verdicts.iter().flat_map(|family| {
            family
                .verdict
                .blocked
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .copied()
        }));
        if !blocked.is_empty() {
            let keep = |route: &crate::route::Route| {
                announce_source_exclusion == Some(route.peer) || !blocked.contains(&route.prefix)
            };
            let kept = announce
                .iter()
                .zip(next_hop_override.iter())
                .inspect(|_| self.replacement_checkpoint(false))
                .filter(|(route, _)| keep(route))
                .count();
            self.replacement_checkpoint(true);
            let mut kept_routes = Vec::with_capacity(kept);
            self.replacement_checkpoint(true);
            let mut kept_next_hops = Vec::with_capacity(kept);
            let mut kept_sources = Vec::with_capacity(if received_source_path_ids.is_empty() {
                0
            } else {
                kept
            });
            self.replacement_checkpoint(true);
            let limits = &self.outbound_prefix_limits[&peer];
            let mut frozen = false;
            for (index, (route, next_hop)) in
                announce.iter().zip(next_hop_override.iter()).enumerate()
            {
                self.replacement_checkpoint(false);
                if keep(route) {
                    kept_routes.push(route.clone());
                    kept_next_hops.push(next_hop.clone());
                    if let Some(&source) = received_source_path_ids.get(index) {
                        kept_sources.push(source);
                    }
                } else if limits
                    .family(prefix_family(&route.prefix).0)
                    .is_some_and(|family| family.rebuilding)
                {
                    #[cfg(test)]
                    crate::manager::tests::grouped_move_work::count("blocked recovery keys", 1);
                    if self.frozen_unicast_withdraw(peer, &route.prefix, route.path_id) {
                        frozen = true;
                    } else {
                        withdraw.to_mut().push((route.prefix, route.path_id));
                    }
                }
            }
            if frozen {
                self.mark_selection_partial_recovery(peer);
            }
            self.replacement_checkpoint(true);
            let retired = std::mem::replace(announce, kept_routes.into());
            self.replacement_checkpoint(true);
            drop(retired);
            self.replacement_checkpoint(true);
            let retired = std::mem::replace(next_hop_override, kept_next_hops.into());
            self.replacement_checkpoint(true);
            drop(retired);
            self.replacement_checkpoint(true);
            *received_source_path_ids = kept_sources;
        }

        // The read pass produced verdicts from this installed limit. Only the
        // affected peer can detach it because its summary uses the entry row.
        let episodes = if self.can_detach_summary_peer(peer) {
            let mut limits = self
                .outbound_prefix_limits
                .remove(&peer)
                .expect("installed limit");
            let episodes = limits.apply_verdicts(grouped, &verdicts, |force| {
                #[cfg(test)]
                self.replacement_checkpoint_at("outbound_limit_commit", force);
                #[cfg(not(test))]
                self.replacement_checkpoint(force);
            });
            self.outbound_prefix_limits.insert(peer, limits);
            episodes
        } else {
            let readiness = &self.replacement_readiness;
            self.outbound_prefix_limits
                .get_mut(&peer)
                .expect("installed limit")
                .apply_verdicts(grouped, &verdicts, |force| {
                    super::replacement_readiness_checkpoint(readiness, force);
                })
        };

        for verdict in &mut verdicts {
            self.replacement_checkpoint(true);
            verdict.retire_with(&mut || self.replacement_checkpoint(false));
            self.replacement_checkpoint(true);
        }
        super::retire_vec(&mut verdicts, &mut || self.replacement_checkpoint(false));
        self.replacement_checkpoint(true);
        let peer_label = peer.label();
        for (afi, blocked, transition) in episodes {
            let family = family_label(afi);
            if blocked > 0 {
                // Bounded attempt telemetry: a count, never the prefixes.
                self.metrics.record_outbound_prefix_blocked(
                    &peer_label,
                    family,
                    u64::try_from(blocked).unwrap_or(u64::MAX),
                );
            }
            match transition {
                Some(true) => warn!(
                    peer = %peer_label,
                    family,
                    blocked,
                    "outbound prefix limit reached: net-new prefixes are being withheld \
                     from this peer while the session stays established"
                ),
                // Blocked intent is deliberately not inventoried — a
                // rejected-prefix overlay grows toward O(table) in exactly the
                // failure this contains — so re-derive it from current Loc-RIB
                // / group intent through the existing export and exact-export
                // path, for this family only. It cannot recursively re-arm
                // while the table stays over the cap: a resync that refills to
                // the cap leaves no headroom to notice.
                Some(false) => self.schedule_outbound_limit_recovery(peer, afi),
                None => {}
            }
        }
        // The gauges are NOT refreshed here: this seam runs before the
        // Adj-RIB-Out commit, so an ungrouped peer's usage would still read
        // the pre-batch count. The commit path refreshes them from the same
        // admitted truth the API reports, once that truth exists.
        let filtered = !blocked.is_empty();
        self.replacement_checkpoint(true);
        super::retire_hash_set(&mut blocked, &mut || self.replacement_checkpoint(false));
        self.replacement_checkpoint(true);
        filtered
    }

    /// Distinct admitted prefixes for one limited family.
    ///
    /// The definition of "usage" for enforcement, the neighbor API, and the
    /// gauges, so a limited grouped member can never report the shared group
    /// table where its own admitted projection is the truth. A limit
    /// transaction checks [`Self::outbound_limit_install_usage`] instead,
    /// which differs only for a still-unlimited peer that holds an admission
    /// proof and is grouped or still dirty.
    pub(in crate::manager) fn outbound_family_usage(
        &self,
        peer: PeerId,
        afi: Afi,
        grouped: bool,
    ) -> usize {
        let incomplete = self.private_unicast_admission_incomplete(peer);
        if !grouped
            && !incomplete
            && self
                .outbound_prefix_limits
                .get(&peer)
                .is_none_or(|limits| limits.grouped_len(afi) == 0)
        {
            return self
                .adj_ribs_out
                .get(&peer)
                .map_or(0, |rib| rib.unicast_prefix_count(afi));
        }
        if self
            .initial_group_admitted_counts(peer)
            .is_some_and(|counts| counts[4 + usize::from(afi == Afi::Ipv6)] == usize::MAX)
        {
            return usize::MAX;
        }
        if let Some(limits) = self.outbound_prefix_limits.get(&peer)
            && limits
                .family(afi)
                .is_some_and(|family| family.limit.is_some())
        {
            return limits.grouped_len(afi);
        }
        if incomplete {
            // The retained proof owns an incomplete private handoff. Its
            // unique-prefix cache is seeded once; an unavailable proof is
            // unknown admission, never spare capacity.
            return self
                .initial_group_admitted_counts(peer)
                .map_or(usize::MAX, |counts| {
                    counts[4 + usize::from(afi == Afi::Ipv6)]
                });
        }
        // An unlimited member materializes no admitted set, so its usage is
        // the group's own per-family accounting: shared table minus split
        // horizon minus this member's exact-export rejections.
        self.grouped_family_counts(peer)
            .and_then(|counts| {
                counts
                    .into_iter()
                    .find(|(family, _)| *family == (afi, Safi::Unicast))
                    .map(|(_, count)| usize::try_from(count).unwrap_or(usize::MAX))
            })
            .unwrap_or(0)
    }

    /// How many of the `all` prefixes that its group has for a member were let
    /// through by the member's maximum. `None` while that set is rebuilt.
    pub(super) fn limited_grouped_len(&self, peer: PeerId, afi: Afi, all: usize) -> Option<usize> {
        let Some((limits, family)) = self
            .outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| Some((limits, limits.family(afi)?)))
            .filter(|(_, family)| family.limit.is_some())
        else {
            return Some(all);
        };
        (!family.rebuilding).then(|| limits.grouped_len(afi))
    }

    /// Resolve inheritance separately before taking the tighter maximum.
    /// A missing override in one configuration may inherit a lower group cap.
    fn effective_limits(
        &self,
        config: &OutboundPrefixLimitConfig,
        prior: Option<&OutboundPrefixLimitConfig>,
        peer: PeerId,
    ) -> OutboundPrefixLimitPair {
        let next = self.resolve_outbound_limits(config, peer);
        let Some(prior) = prior else { return next };
        let old = self.resolve_outbound_limits(prior, peer);
        let tighter = |a: Option<NonZeroU32>, b: Option<NonZeroU32>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => a.or(b),
        };
        OutboundPrefixLimitPair {
            ipv4: tighter(old.ipv4, next.ipv4),
            ipv6: tighter(old.ipv6, next.ipv6),
        }
    }

    fn live_limits(&self, peer: PeerId) -> OutboundPrefixLimitPair {
        let control = &self.outbound_limit_control;
        self.effective_limits(
            &control.config,
            control.staged.as_deref().map(|(_, old)| old),
            peer,
        )
    }

    /// Resolve a peer's effective maxima against candidate resolver tables,
    /// per family: a neighbor entry's family (by endpoint, or for an
    /// interface-only neighbor's learned endpoint, by its interface)
    /// overrides its group's, and a family the entry leaves unset inherits
    /// the group's.
    fn resolve_outbound_limits(
        &self,
        config: &OutboundPrefixLimitConfig,
        peer: PeerId,
    ) -> OutboundPrefixLimitPair {
        let configured = (!config.neighbors.is_empty() || !config.interfaces.is_empty())
            .then(|| peer.endpoint())
            .flatten()
            .and_then(|endpoint| {
                config.neighbors.get(&endpoint).or_else(|| {
                    endpoint
                        .interface
                        .as_deref()
                        .and_then(|interface| config.interfaces.get(interface))
                })
            });
        let group = self
            .peer_group
            .get(&peer)
            .and_then(|group| config.groups.get(group))
            .copied()
            .unwrap_or_default();
        let configured = configured.copied().unwrap_or_default();
        OutboundPrefixLimitPair {
            ipv4: configured.ipv4.or(group.ipv4),
            ipv6: configured.ipv6.or(group.ipv6),
        }
    }

    /// Neighbor-facing rows for one peer, one per limited unicast family.
    pub(in crate::manager) fn outbound_prefix_limit_rows(
        &self,
        peer: PeerId,
    ) -> Vec<OutboundPrefixLimitFamilyState> {
        if !self.outbound_peers.contains_key(&peer) {
            return Vec::new();
        }
        let grouped = self.grouped_member_of(peer).is_some();
        LIMITED_FAMILIES
            .into_iter()
            .map(|afi| {
                let family = self
                    .outbound_prefix_limits
                    .get(&peer)
                    .and_then(|limits| limits.family(afi));
                let limit = family
                    .and_then(FamilyAdmission::configured_limit)
                    .map(NonZeroU32::get);
                // A selection receipt can still certify a count without the keys.
                let usage = if family.is_some_and(|family| family.rebuilding) {
                    self.initial_group_admitted_counts(peer)
                        .map_or(usize::MAX, |counts| {
                            counts[4 + usize::from(afi == Afi::Ipv6)]
                        })
                } else {
                    self.outbound_family_usage(peer, afi, grouped)
                };
                OutboundPrefixLimitFamilyState {
                    family: family_label(afi).to_string(),
                    usage: if usage == usize::MAX {
                        u64::MAX
                    } else {
                        u64::try_from(usage).unwrap_or(u64::MAX)
                    },
                    limit,
                    headroom: limit.filter(|_| usage != usize::MAX).map(|limit| {
                        limit.saturating_sub(u32::try_from(usage).unwrap_or(u32::MAX))
                    }),
                    blocking: family.is_some_and(|family| family.blocking),
                }
            })
            .collect()
    }

    /// Publish a member's admitted-usage gauges after its group and
    /// rejection records are committed, using its limit or usage refresh.
    pub(in crate::manager) fn refresh_outbound_gauges(&self, peer: PeerId) {
        if self.outbound_prefix_limits.contains_key(&peer) {
            self.refresh_outbound_limit_gauges(peer);
        } else {
            self.refresh_outbound_usage_gauges(peer);
        }
    }

    /// Republish one peer's capacity gauges from the same admitted truth the
    /// API reports. A family that became unlimited drops its limit and
    /// headroom series instead of keeping a stale finite value.
    pub(in crate::manager) fn refresh_outbound_limit_gauges(&self, peer: PeerId) {
        self.replacement_checkpoint(true);
        let series = self.peer_series(peer);
        for row in self.outbound_prefix_limit_rows(peer) {
            self.replacement_checkpoint(false);
            self.metrics.set_outbound_prefix_capacity(
                series.label(),
                &row.family,
                usize::try_from(row.usage).unwrap_or(usize::MAX),
                row.limit,
                row.blocking,
            );
        }
        self.replacement_checkpoint(true);
    }

    /// [`Self::refresh_outbound_limit_gauges`] for a peer with no outbound
    /// limit record. Its limit and headroom series are already absent: only a
    /// limit creates them, and every limit apply, including the removal of
    /// the last one, refreshes all live peers. Per-envelope commits of every
    /// member of a pass then skip removing series that do not exist.
    ///
    /// It publishes the values of [`Self::outbound_prefix_limit_rows`]
    /// through the registration's metric binding, without building the rows.
    pub(in crate::manager) fn refresh_outbound_usage_gauges(&self, peer: PeerId) {
        if !self.outbound_peers.contains_key(&peer) {
            return;
        }
        let grouped = self.grouped_member_of(peer).is_some();
        let limits = self.outbound_prefix_limits.get(&peer);
        self.peer_series(peer)
            .set_outbound_prefix_usage(LIMITED_FAMILIES.map(|afi| {
                let family = limits.and_then(|limits| limits.family(afi));
                debug_assert!(family.and_then(|family| family.limit).is_none());
                (
                    family_label(afi),
                    self.outbound_family_usage(peer, afi, grouped),
                    family.is_some_and(|family| family.blocking),
                )
            }));
    }

    /// A committed resync covers all visible families. A single-family replay
    /// covers just that family, and only when no regroup withdrawals remain.
    ///
    /// A complete resync also sent what a raised or removed maximum had
    /// withheld, so it ends that family's recovery: the recovery would send the
    /// table a second time.
    /// One that went out in pages is complete too: it rewinds when a maximum
    /// that withheld routes is removed ([`Self::install_outbound_limit`]).
    pub(super) fn settle_limit_inventory(&mut self, peer: PeerId, replay: Option<Afi>) {
        if !self.loc_rib.first_table_open(peer) {
            for afi in LIMITED_FAMILIES {
                // A queued recovery decides itself after a single-family replay.
                let owed = self.outbound_limit_recovery_owed(peer, afi);
                if replay.is_none_or(|only| only == afi && !owed) {
                    self.settle_limit_recovery(peer, afi);
                }
            }
        }
        let Some(limits) = self.outbound_prefix_limits.get(&peer) else {
            return;
        };
        let covered = LIMITED_FAMILIES.map(|afi| {
            limits.family(afi).is_some_and(|family| family.rebuilding)
                && replay.is_none_or(|only| only == afi)
                // A global hold need not have kept anything from this
                // writer. A complete resync then ends its last retry.
                && (!self.selection_deferred((afi, Safi::Unicast))
                    || (replay.is_none() && !self.selection_resync_held(peer)))
        });
        if !covered.contains(&true) {
            return;
        }
        let limits = self
            .outbound_prefix_limits
            .get_mut(&peer)
            .expect("installed limits");
        for (afi, complete) in LIMITED_FAMILIES.into_iter().zip(covered) {
            if complete {
                limits.family_mut(afi).expect("limited family").rebuilding = false;
            }
        }
        self.refresh_outbound_limit_gauges(peer);
    }

    /// A scan of `peer`'s whole table starts, in one turn or in pages. It also
    /// decides whether the maximum still withholds a route, so it can end the
    /// blocking episode, with or without a queued recovery.
    pub(super) fn begin_limit_recheck(&mut self, peer: PeerId) {
        for afi in LIMITED_FAMILIES {
            self.begin_family_recheck(peer, afi);
        }
    }

    /// [`Self::begin_limit_recheck`] for the replay of one whole family. If the
    /// writer refuses it, the peer is behind, and its resync begins another.
    pub(super) fn begin_family_recheck(&mut self, peer: PeerId, afi: Afi) {
        let limits = self.outbound_prefix_limits.get_mut(&peer);
        if let Some(family) = limits.and_then(|limits| limits.family_mut(afi))
            && family.blocking
        {
            family.rechecking = true;
        }
    }

    /// A private scan, a family's replay or a complete resync covered this
    /// family, even if another family is held. The blocking episode ends if
    /// that scan withheld nothing, or if a grouped member holds as many
    /// prefixes as its group can send it. Otherwise a full cap keeps the
    /// episode open: only a later withdrawal or limit change can make room.
    pub(super) fn settle_limit_recovery(&mut self, peer: PeerId, afi: Afi) {
        if !(self.outbound_limit_recovery_owed(peer, afi) || self.outbound_blocking(peer, afi))
            || self.outbound_limit_recovery_gated(peer, afi)
        {
            return;
        }
        let whole = self
            .grouped_exportable_unicast_lens(peer)
            .zip(self.outbound_prefix_limits.get(&peer))
            .is_some_and(|(lens, limits)| limits.grouped_whole(lens, afi));
        let usage = self.compare_outbound_usage(peer, afi);
        if let Some(family) = self
            .outbound_prefix_limits
            .get_mut(&peer)
            .and_then(|limits| limits.family_mut(afi))
        {
            // A raise can leave the family above its limit.
            if (family.rechecking || whole) && !usage.is_some_and(std::cmp::Ordering::is_gt) {
                family.blocking = false;
                self.refresh_outbound_limit_gauges(peer);
            }
        }
        if !self.outbound_blocking(peer, afi) {
            self.complete_outbound_limit_recovery(peer, afi);
            report_limit_recovered(peer, afi);
        } else if usage.is_some_and(std::cmp::Ordering::is_ge) {
            self.complete_outbound_limit_recovery(peer, afi);
        }
    }

    /// The last withheld route of a grouped member at its maximum can leave the
    /// group's table. The member then has everything and no slot opens, so this
    /// commit ends the blocking episode. A member that is behind waits for its
    /// resync: its own set and the table can differ at the same size.
    pub(super) fn settle_limit_at_fit(&mut self, peer: PeerId) {
        let blocking = LIMITED_FAMILIES.map(|afi| {
            self.outbound_blocking(peer, afi) && !self.outbound_limit_recovery_owed(peer, afi)
        });
        if blocking == [false; 2]
            || self.dirty_peers.contains(&peer)
            || self.pending_group_admitted.contains_record(peer)
        {
            return;
        }
        let Some(lens) = self.grouped_exportable_unicast_lens(peer) else {
            return;
        };
        for (afi, blocking) in LIMITED_FAMILIES.into_iter().zip(blocking) {
            let whole = self
                .outbound_prefix_limits
                .get(&peer)
                .is_some_and(|limits| {
                    limits.grouped_whole(lens, afi)
                        && limits.family(afi).is_some_and(|family| !family.rebuilding)
                });
            if blocking && whole {
                self.settle_limit_recovery(peer, afi);
            }
        }
    }

    /// Install this registration's effective limits before its initial feed
    /// is built, so a reconnect starts empty and admits up to the cap
    /// instead of flooding and then discovering it is over one.
    pub(super) fn install_registration_outbound_limits(&mut self, peer: PeerId) {
        let resolved = self.live_limits(peer);
        for afi in LIMITED_FAMILIES {
            let limit = resolved.family(afi);
            if limit.is_some() || self.outbound_prefix_limits.contains_key(&peer) {
                let family = self
                    .outbound_prefix_limits
                    .entry(peer)
                    .or_default()
                    .family_mut(afi)
                    .expect("LIMITED_FAMILIES are limited families");
                family.limit = limit;
                family.removed = false;
                family.rechecking = false;
                if limit.is_none() {
                    let readiness = self.replacement_readiness.clone();
                    let entry = self
                        .outbound_prefix_limits
                        .get_mut(&peer)
                        .expect("registration admission entry exists");
                    entry.family_mut(afi).expect("limited family").blocking = false;
                    entry.grouped_clear_with_checkpoint(afi, &mut || {
                        super::replacement_readiness_checkpoint(&readiness, false);
                    });
                }
            }
        }
        if self.outbound_prefix_limits.get(&peer).is_some_and(|entry| {
            LIMITED_FAMILIES.into_iter().all(|afi| {
                entry
                    .family(afi)
                    .is_none_or(|family| family.limit.is_none())
            })
        }) {
            self.outbound_prefix_limits.remove(&peer);
        }
        self.refresh_outbound_limit_gauges(peer);
    }

    /// Whether `peer`'s configuration limits either unicast family, read
    /// from the configuration, so before its registration installs it.
    pub(super) fn configured_outbound_limit(&self, peer: PeerId) -> bool {
        let resolved = self.live_limits(peer);
        LIMITED_FAMILIES
            .into_iter()
            .any(|afi| resolved.family(afi).is_some())
    }

    /// A raised or removed limit is not evidence that the writer has caught up.
    pub(super) fn peer_has_outbound_limit_recovery(&self, peer: PeerId) -> bool {
        self.outbound_limit_control.recovery.contains_key(&peer)
    }

    /// The same, but not for a family that a selection hold keeps back.
    pub(super) fn owes_live_limit_recovery(&self, peer: PeerId) -> bool {
        let owed = self.outbound_limit_control.recovery.get(&peer);
        owed.is_some_and(|families| {
            let mut families = families.iter();
            families.any(|&afi| !self.selection_deferred((afi, Safi::Unicast)))
        })
    }

    fn outbound_limit_recovery_owed(&self, peer: PeerId, afi: Afi) -> bool {
        let owed = self.outbound_limit_control.recovery.get(&peer);
        owed.is_some_and(|families| families.contains(&afi))
    }

    /// Families with a pending capacity-recovery resync for `peer`.
    #[cfg(test)]
    pub(in crate::manager) fn outbound_limit_recovery_for(&self, peer: PeerId) -> Vec<Afi> {
        LIMITED_FAMILIES
            .into_iter()
            .filter(|afi| {
                self.outbound_limit_control
                    .recovery
                    .get(&peer)
                    .is_some_and(|families| families.contains(afi))
            })
            .collect()
    }

    /// Whether any family-scoped capacity recovery is still owed, including
    /// intent parked behind a selection or ORF gate.
    #[cfg(test)]
    pub(in crate::manager) fn outbound_limit_recovery_pending(&self) -> bool {
        !self.outbound_limit_control.recovery.is_empty()
    }

    /// Whether a removed maximum of `peer` still owes its recovery.
    fn outbound_limit_removed(&self, peer: PeerId, afi: Afi) -> bool {
        self.outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(afi))
            .is_some_and(|family| family.removed)
    }

    /// Whether a selection hold or the RFC 5291 gate keeps the family's table
    /// from `peer`.
    fn outbound_limit_recovery_gated(&self, peer: PeerId, afi: Afi) -> bool {
        let family = (afi, Safi::Unicast);
        self.held_policy_retry_parked(peer)
            || self.selection_peer_convergence_held(peer, family)
            || self
                .peer_orf_pending
                .get(&peer)
                .is_some_and(|pending| pending.contains(&family))
    }

    /// Whether a queued recovery can run now.
    ///
    /// The recovery of a removed maximum waits for a resync that a tick will
    /// run or that is in the middle of its pages. That resync sends the whole
    /// family and ends the recovery itself ([`Self::settle_limit_inventory`]),
    /// so a recovery ahead of it would send the table twice. A dirty peer that
    /// only waits for the selection hold of another family has no such resync:
    /// [`Self::dirty_unit_due`] is what the tick selects by.
    ///
    /// A recovery would also end the record of what the peer was sent. While
    /// a resync still owes the withdrawal of a prefix the group no longer has,
    /// that record is the only trace of the prefix, so the recovery waits
    /// whether the resync is due or not. The recovery of a raised maximum
    /// waits for it too while the set is rebuilt: the set does not count that
    /// prefix, so the recovery would fill the maximum with others and leave
    /// the peer above it.
    fn outbound_limit_recovery_ready(&self, peer: PeerId, afi: Afi) -> bool {
        let removed = self.outbound_limit_removed(peer, afi);
        let rebuilding = self
            .outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(afi))
            .is_some_and(|family| family.rebuilding);
        // A private first table also owns recovery. Keep the replay parked
        // even if the maximum is set again before the next page.
        let waits = self.loc_rib.first_table_open(peer)
            || (removed
                && ((self.dirty_peers.contains(&peer) && self.dirty_unit_due(peer))
                    || self.is_initial_member_replay(peer)))
            || ((removed || rebuilding)
                && self.refresh_waits_for_group_withdrawals(peer, Safi::Unicast));
        !waits && !self.outbound_limit_recovery_gated(peer, afi)
    }

    /// Whether at least one queued recovery can run under the current
    /// selection and RFC 5291 gates, and behind the withdrawals a resync owes.
    ///
    /// Gate-blocked intent stays durable but does not keep the resync timer
    /// spinning. The event-loop message that releases either gate makes this
    /// predicate true, so the ordinary timer is armed on the next loop turn.
    /// A peer whose resync owes withdrawals is dirty, which arms the timer.
    pub(in crate::manager) fn outbound_limit_recovery_runnable(&self) -> bool {
        self.outbound_limit_control
            .recovery
            .iter()
            .any(|(&peer, families)| {
                if self.outbound_channel_gone(peer)
                    || !LIMITED_FAMILIES
                        .into_iter()
                        .any(|afi| families.contains(&afi))
                {
                    // One timer turn cleans stale/corrupt intent, then
                    // disarms; it is never retried as replay work.
                    return true;
                }
                LIMITED_FAMILIES.into_iter().any(|afi| {
                    families.contains(&afi) && self.outbound_limit_recovery_ready(peer, afi)
                })
            })
    }

    /// Coalesce one family-scoped capacity-recovery resync.
    fn schedule_outbound_limit_recovery(&mut self, peer: PeerId, afi: Afi) {
        if self.outbound_limit_control.recovery.is_empty() {
            self.outbound_limit_control.recovery_cursor = None;
        }
        self.outbound_limit_control
            .recovery
            .entry(peer)
            .or_default()
            .insert(afi);
    }

    /// Recheck blocked intent when committed recovery restores known headroom.
    pub(in crate::manager) fn recover_outbound_limit_headroom(&mut self, peer: PeerId) {
        let grouped = self.grouped_member_of(peer).is_some();
        for afi in LIMITED_FAMILIES {
            let limit = self
                .outbound_prefix_limits
                .get(&peer)
                .and_then(|limits| limits.family(afi))
                .filter(|family| family.blocking)
                .and_then(|family| family.limit);
            if let Some(limit) = limit
                && self.outbound_family_usage(peer, afi, grouped)
                    < usize::try_from(limit.get()).unwrap_or(usize::MAX)
            {
                self.schedule_outbound_limit_recovery(peer, afi);
            }
        }
    }

    /// Select one runnable family after the last attempted peer, then wrap.
    ///
    /// IPv4 precedes IPv6 within a peer, matching [`LIMITED_FAMILIES`].
    /// Empty/corrupt entries and closed/departed peers are discarded rather than
    /// parking the queue. Gate-blocked entries remain in place while the
    /// first runnable sibling is selected. A peer whose channel is full keeps
    /// its entry and place for a later tick; a family above its limit stays
    /// selectable so its recovery can finish without a send.
    fn take_next_outbound_limit_recovery(&mut self) -> Option<(PeerId, Afi)> {
        let outbound_peers = &self.outbound_peers;
        self.outbound_limit_control
            .recovery
            .retain(|peer, families| {
                outbound_peers
                    .get(peer)
                    .is_some_and(|sender| !sender.is_closed())
                    && LIMITED_FAMILIES
                        .into_iter()
                        .any(|afi| families.contains(&afi))
            });
        if self.outbound_limit_control.recovery.is_empty() {
            self.outbound_limit_control.recovery_cursor = None;
            return None;
        }
        let cursor = self.outbound_limit_control.recovery_cursor;
        let mut wrapped = None;
        let mut selected = None;
        'peers: for (&peer, families) in &self.outbound_limit_control.recovery {
            for afi in LIMITED_FAMILIES {
                if families.contains(&afi)
                    && self.outbound_limit_recovery_ready(peer, afi)
                    && (!self.outbound_channel_full(peer)
                        || self
                            .compare_outbound_usage(peer, afi)
                            .is_some_and(std::cmp::Ordering::is_gt))
                {
                    wrapped.get_or_insert((peer, afi));
                    if cursor.is_none_or(|cursor| peer > cursor) {
                        selected = Some((peer, afi));
                        break 'peers;
                    }
                }
            }
        }
        let selected = selected.or(wrapped);
        if let Some((peer, _)) = selected {
            self.outbound_limit_control.recovery_cursor = Some(peer);
        }
        selected
    }

    /// Lift the blocking latch, and a removed maximum, for the commit of a
    /// recovery replay. The replay covers the whole family, so once it
    /// commits, an unlimited family no longer needs its admitted set; without
    /// the maximum the commit does not grow that set to the table's size.
    /// Returns what a refused commit puts back.
    pub(super) fn lift_for_limit_recovery(
        &mut self,
        peer: PeerId,
        afi: Afi,
    ) -> Option<(bool, Option<NonZeroU32>)> {
        let family = self
            .outbound_prefix_limits
            .get_mut(&peer)?
            .family_mut(afi)?;
        let lifted = (family.blocking, family.limit);
        family.blocking = false;
        family.limit = family.configured_limit();
        Some(lifted)
    }

    /// Undo [`Self::lift_for_limit_recovery`] after a refused commit.
    pub(super) fn restore_after_limit_recovery(
        &mut self,
        peer: PeerId,
        afi: Afi,
        (blocking, limit): (bool, Option<NonZeroU32>),
    ) {
        if let Some(family) = self
            .outbound_prefix_limits
            .get_mut(&peer)
            .and_then(|limits| limits.family_mut(afi))
        {
            family.blocking = blocking;
            family.limit = limit;
        }
    }

    /// Drop one unlimited family's accounting, and the peer's entry with its
    /// last limited family.
    fn release_family_admission(&mut self, peer: PeerId, afi: Afi) {
        let readiness = self.replacement_readiness.clone();
        let Some(entry) = self.outbound_prefix_limits.get_mut(&peer) else {
            return;
        };
        if let Some(family) = entry.family_mut(afi) {
            *family = FamilyAdmission::default();
        }
        entry.grouped_clear_with_checkpoint(afi, &mut || {
            super::replacement_readiness_checkpoint_at(
                &readiness,
                "outbound_limit_inventory_retirement",
                false,
            );
        });
        // Keep the unlimited fast path exactly as it was: a peer with no
        // remaining limit owns no admission state at all.
        if LIMITED_FAMILIES.into_iter().all(|afi| {
            entry
                .family(afi)
                .is_none_or(|family| family.limit.is_none())
        }) {
            self.outbound_prefix_limits.remove(&peer);
        }
    }

    /// Remove one recovery only after its replay or a complete resync
    /// committed, and with it a removed maximum's accounting.
    fn complete_outbound_limit_recovery(&mut self, peer: PeerId, afi: Afi) {
        if self.outbound_limit_removed(peer, afi) {
            self.release_family_admission(peer, afi);
            self.refresh_outbound_limit_gauges(peer);
        }
        // A resync can take over an interrupted paged recheck.
        if let Some(family) = self
            .outbound_prefix_limits
            .get_mut(&peer)
            .and_then(|limits| limits.family_mut(afi))
        {
            family.rechecking = false;
            family.recover_whole = false;
        }
        let remove_peer = self
            .outbound_limit_control
            .recovery
            .get_mut(&peer)
            .is_some_and(|families| {
                families.remove(&afi);
                families.is_empty()
            });
        if remove_peer {
            self.outbound_limit_control.recovery.remove(&peer);
        }
        if self.outbound_limit_control.recovery.is_empty() {
            self.outbound_limit_control.recovery_cursor = None;
        }
    }

    /// How many prefixes a recovery can add to those that `peer` was sent.
    /// `None` if it must cover the whole family: the maximum was removed, or
    /// what the peer was sent is not known in full.
    pub(super) fn recovery_room(&self, peer: PeerId, afi: Afi) -> Option<usize> {
        let limits = self.outbound_prefix_limits.get(&peer)?;
        let family = limits.family(afi)?;
        let grouped = self.grouped_member_of(peer).is_some();
        // While a set is rebuilt, or kept after the peer left its group, a
        // resync is due. A forced resync or a selection hold leaves the peer
        // dirty or with a record.
        let whole = family.removed
            || family.recover_whole
            || self.dirty_peers.contains(&peer)
            || self.pending_group_admitted.contains_record(peer);
        let used = self.outbound_family_usage(peer, afi, grouped);
        (!whole).then_some((family.limit?.get() as usize).saturating_sub(used))
    }

    /// The prefixes that `peer` was not sent, from the place where the last
    /// recovery stopped.
    pub(super) fn unsent_prefixes(
        &self,
        peer: PeerId,
        afi: Afi,
    ) -> impl Iterator<Item = ((usize, usize), Prefix)> {
        let limits = &self.outbound_prefix_limits[&peer];
        let place = limits.family(afi).map(|family| family.recovery_place);
        let table = self.adj_ribs_out.get(&peer);
        let grouped = self.grouped_member_of(peer).is_some();
        self.loc_rib
            .prefixes_around(place.unwrap_or_default())
            .inspect(|_| self.replacement_checkpoint_at("limit_recovery_scan", false))
            .filter(move |(_, prefix)| {
                let sent = if grouped {
                    limits.grouped_contains(prefix)
                } else {
                    table.is_some_and(|table| table.iter_prefix(prefix).next().is_some())
                };
                prefix_family(prefix).0 == afi && !sent
            })
    }

    /// Note where a committed recovery stopped with a route more than its
    /// room.
    pub(super) fn stop_limit_recovery(&mut self, peer: PeerId, afi: Afi, place: (usize, usize)) {
        let limits = self.outbound_prefix_limits.get_mut(&peer);
        if let Some(family) = limits.and_then(|limits| limits.family_mut(afi)) {
            family.recovery_place = place;
            family.recover_whole = !family.blocking;
            family.blocking = true;
        }
        self.refresh_outbound_limit_gauges(peer);
    }

    /// Run at most one live family-scoped recovery resync.
    ///
    /// Closed/departed peers are discarded until one live peer/family is found or
    /// no runnable intent remains. Any runnable remainder stays ordered and
    /// keeps the ordinary resync timer armed for a later actor tick; gated
    /// intent parks until its release message. The replay
    /// re-derives current intent through the ordinary export and exact-export
    /// path without touching siblings or other families, and suppresses both
    /// End-of-RIB and RFC 7313 response markers: this is internal capacity
    /// recovery, not a route-refresh response the peer asked for.
    pub(super) fn drain_outbound_limit_recovery(&mut self) -> bool {
        let Some((peer, afi)) = self.take_next_outbound_limit_recovery() else {
            return false;
        };
        // A raise can leave a family above its limit. It has no headroom to
        // recover, and a replay would end the blocking episode. Complete it
        // without a send even when the writer is full; a withdrawal that
        // brings usage below the limit schedules another recovery.
        if self
            .compare_outbound_usage(peer, afi)
            .is_some_and(std::cmp::Ordering::is_gt)
        {
            self.complete_outbound_limit_recovery(peer, afi);
            return true;
        }
        let started = std::time::Instant::now();
        let whole = self.recovery_room(peer, afi).is_none();
        let outcome = self.send_route_refresh_response_inner(
            peer,
            afi,
            Safi::Unicast,
            super::route_refresh::FamilyReplayKind::PrefixLimitRecovery,
        );
        if outcome != super::route_refresh::FamilyReplayOutcome::Committed {
            return false;
        }
        let limits = self.outbound_prefix_limits.get(&peer);
        let stopped = !whole
            && (limits.and_then(|limits| limits.family(afi)))
                .is_some_and(|family| family.recover_whole);
        if !stopped {
            self.complete_outbound_limit_recovery(peer, afi);
            if !self.outbound_blocking(peer, afi) {
                report_limit_recovered(peer, afi);
            }
        }
        self.metrics
            .observe_rib_outbound_prefix_limit_recovery(started.elapsed());
        true
    }

    /// Compare known usage with the installed limit. Unknown usage is
    /// not proof that a recovery has no room.
    fn compare_outbound_usage(&self, peer: PeerId, afi: Afi) -> Option<std::cmp::Ordering> {
        let limit = self.outbound_prefix_limits.get(&peer)?.family(afi)?.limit?;
        let usage = self.outbound_family_usage(peer, afi, self.grouped_member_of(peer).is_some());
        (usage != usize::MAX).then(|| usage.cmp(&(limit.get() as usize)))
    }

    pub(in crate::manager) fn outbound_blocking(&self, peer: PeerId, afi: Afi) -> bool {
        self.outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(afi))
            .is_some_and(|family| family.blocking)
    }

    /// Preflight one candidate configuration across every live peer and hold
    /// it as an inactive prepared transaction.
    ///
    /// Adding or lowering a maximum is valid only where current usage is at
    /// or below the candidate; lowering is not an implicit pruning policy.
    /// One over-limit family rejects the whole edit — including a group-wide
    /// lowering that only one member cannot accept — and the running
    /// configuration, admission state, Adj-RIB-Out, and wire state are
    /// untouched either way.
    ///
    /// It runs under the same executor handoff and readiness owner as Apply:
    /// measuring a proof-backed member walks its admission proof.
    pub(super) fn handle_prepare_outbound_prefix_limits(
        &mut self,
        txn: u64,
        config: OutboundPrefixLimitConfig,
        reply: tokio::sync::oneshot::Sender<Result<(), Vec<OutboundPrefixLimitViolation>>>,
    ) {
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                manager.prepare_outbound_prefix_limits(txn, config, reply);
            });
        });
    }

    fn prepare_outbound_prefix_limits(
        &mut self,
        txn: u64,
        config: OutboundPrefixLimitConfig,
        reply: tokio::sync::oneshot::Sender<Result<(), Vec<OutboundPrefixLimitViolation>>>,
    ) {
        let mut violations = Vec::new();
        let mut sessions = Vec::new();
        for peer in self.outbound_peers.keys().copied().collect::<Vec<_>>() {
            let candidate = self.resolve_outbound_limits(&config, peer);
            let grouped = self.grouped_member_of(peer).is_some();
            for afi in LIMITED_FAMILIES {
                let Some(limit) = self.tightened_outbound_limit(peer, afi, candidate) else {
                    continue;
                };
                let usage = self.outbound_limit_install_usage(peer, afi, grouped);
                if usage > limit.get() as usize {
                    violations.push(over_limit_violation(peer, afi, usage, limit));
                }
            }
            // A session still owed a unicast End-of-RIB has not been sent its
            // whole initial table, so the count above proves nothing about
            // the rest of it. Activation treats it like a later arrival.
            if LIMITED_FAMILIES
                .into_iter()
                .any(|afi| self.eor.owes(peer, (afi, Safi::Unicast)))
            {
                continue;
            }
            if let Some(&session_id) = self.outbound_session_ids.get(&peer)
                && let Some(writer) = self.outbound_peers.get(&peer)
            {
                sessions.push(crate::update::ExportRegistration::new(
                    peer, session_id, writer,
                ));
            }
        }
        if violations.is_empty() {
            sessions.sort_unstable_by_key(|session| session.peer);
            self.outbound_limit_control.prepared = Some(PreparedOutboundLimits {
                txn,
                epoch: self.outbound_limit_control.epoch,
                config,
                sessions,
            });
            let _ = reply.send(Ok(()));
        } else {
            self.outbound_limit_control.prepared = None;
            let _ = reply.send(Err(violations));
        }
    }

    /// The maximum `candidate` adds or lowers for one family, or `None` when
    /// it keeps, raises or removes the installed one. Only an addition or a
    /// lowering has a usage precondition: a session that activation left
    /// above its maximum must not make a raise, or any later transaction
    /// that leaves the limit alone, fail.
    fn tightened_outbound_limit(
        &self,
        peer: PeerId,
        afi: Afi,
        candidate: OutboundPrefixLimitPair,
    ) -> Option<NonZeroU32> {
        let installed = self
            .outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(afi))
            .and_then(|family| family.limit);
        candidate
            .family(afi)
            .filter(|limit| installed.is_none_or(|installed| *limit < installed))
    }

    /// Activate or discard a prepared outbound prefix-limit transaction.
    ///
    /// Limits resolve here, for the sessions live now, so a session that
    /// registered after preparation, under the old configuration, takes the
    /// candidate too. A peer that is down is not visited: its next
    /// registration resolves the committed configuration from
    /// [`Self::install_registration_outbound_limits`].
    ///
    /// Activation rechecks the admission epoch and the lowering
    /// preconditions in one commit, and a prepared session that has grown
    /// past its candidate rejects all of it. A session that registered after
    /// preparation, or was still being sent its initial table then, never had
    /// that preflight, and an ordinary session flap must not fail a
    /// configuration that is already persisted, so one above its candidate
    /// takes the limit and withholds net-new prefixes until its usage drops.
    pub(super) fn handle_apply_outbound_prefix_limits(
        &mut self,
        txn: u64,
        step: LimitStep,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    ) {
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                manager.apply_outbound_prefix_limits(txn, step, reply);
            });
        });
    }

    /// Install the maxima a stopped reload goes back to. No session counts as
    /// preflighted, so none can refuse them.
    pub(super) fn handle_restore_outbound_prefix_limits(
        &mut self,
        txn: u64,
        config: OutboundPrefixLimitConfig,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    ) {
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                let restored = PreparedOutboundLimits {
                    txn,
                    epoch: manager.outbound_limit_control.epoch,
                    config,
                    sessions: Vec::new(),
                };
                manager.install_prepared_limits(restored, LimitStep::Finish(true), reply);
            });
        });
    }

    fn apply_outbound_prefix_limits(
        &mut self,
        txn: u64,
        step: LimitStep,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    ) {
        let control = &mut self.outbound_limit_control;
        if let Some((id, _)) = control.staged.as_deref() {
            if *id != txn {
                let _ = reply.send(Err(format!(
                    "outbound prefix-limit generation {id} is staged"
                )));
                return;
            }
            if let LimitStep::Finish(commit) = step {
                let (_, prior) = *control.staged.take().expect("matched staged generation");
                // Staging already checked the tighter limits. Resolve the live
                // registrations again, without a second usage veto at finish.
                let prepared = PreparedOutboundLimits {
                    txn,
                    epoch: control.epoch,
                    config: if commit {
                        std::mem::take(&mut control.config)
                    } else {
                        prior
                    },
                    sessions: Vec::new(),
                };
                return self.install_prepared_limits(prepared, step, reply);
            }
            let _ = reply.send(Ok(()));
            return;
        }
        if step == LimitStep::Finish(false) {
            if self
                .outbound_limit_control
                .prepared
                .as_ref()
                .is_some_and(|prepared| prepared.txn == txn)
            {
                self.outbound_limit_control.prepared = None;
            }
            let _ = reply.send(Ok(()));
            return;
        }
        if step == LimitStep::Finish(true) && self.outbound_limit_control.activated == Some(txn) {
            // Idempotent by transaction identity: a retry or the boot-repair
            // path cannot apply two recovery transitions.
            let _ = reply.send(Ok(()));
            return;
        }
        let Some(prepared_txn) = self
            .outbound_limit_control
            .prepared
            .as_ref()
            .map(|prepared| prepared.txn)
        else {
            let _ = reply.send(Err(format!(
                "no prepared outbound prefix-limit transaction {txn}"
            )));
            return;
        };
        if prepared_txn != txn {
            let _ = reply.send(Err(format!(
                "prepared outbound prefix-limit transaction {prepared_txn} superseded {txn}",
            )));
            return;
        }
        // The transaction identity is checked before consuming the slot so a
        // stale Apply cannot discard a newer prepared transaction.
        let prepared = self
            .outbound_limit_control
            .prepared
            .take()
            .expect("prepared transaction was checked above");
        if prepared.epoch != self.outbound_limit_control.epoch {
            let _ = reply.send(Err(
                "outbound prefix-limit admission epoch advanced after preparation".to_string(),
            ));
            return;
        }
        self.install_prepared_limits(prepared, step, reply);
    }

    fn install_prepared_limits(
        &mut self,
        mut prepared: PreparedOutboundLimits,
        step: LimitStep,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    ) {
        let txn = prepared.txn;
        let started = std::time::Instant::now();
        let mut targets: Vec<_> = self
            .outbound_peers
            .keys()
            .map(|&peer| {
                self.replacement_checkpoint_at("outbound_limit_install_targets", false);
                let prior =
                    (step == LimitStep::Stage).then_some(&self.outbound_limit_control.config);
                (peer, self.effective_limits(&prepared.config, prior, peer))
            })
            .collect();
        targets.sort_unstable_by_key(|(peer, _)| *peer);
        // Each checked family's seeded count, so install reserves exactly
        // what it seeds without walking a proof again.
        let mut seeded = Vec::with_capacity(targets.len());
        for &(peer, candidate) in &targets {
            self.replacement_checkpoint_at("outbound_limit_install_targets", false);
            let grouped = self.grouped_member_of(peer).is_some();
            let preflighted = self.preflighted_session(&prepared.sessions, peer);
            let mut counts = [0; 2];
            for afi in LIMITED_FAMILIES {
                let Some(limit) = self.tightened_outbound_limit(peer, afi, candidate) else {
                    continue;
                };
                let usage = self.outbound_limit_install_usage(peer, afi, grouped);
                counts[usize::from(afi == Afi::Ipv6)] = usage;
                if preflighted && usage > limit.get() as usize {
                    self.metrics
                        .observe_rib_outbound_prefix_limit_apply(started.elapsed());
                    let _ = reply.send(Err(format!(
                        "{}",
                        over_limit_violation(peer, afi, usage, limit)
                    )));
                    return;
                }
            }
            seeded.push(counts);
        }
        let control = &mut self.outbound_limit_control;
        let prior = std::mem::replace(&mut control.config, prepared.config);
        if step == LimitStep::Stage {
            control.staged = Some(Box::new((txn, prior)));
        } else if step == LimitStep::Finish(true) {
            control.activated = Some(txn);
        }
        for ((peer, candidate), counts) in targets.drain(..).zip(seeded) {
            self.replacement_checkpoint_at("outbound_limit_install_targets", false);
            for afi in LIMITED_FAMILIES {
                let seeded = counts[usize::from(afi == Afi::Ipv6)];
                self.install_outbound_limit(peer, afi, candidate.family(afi), seeded);
            }
            self.refresh_outbound_limit_gauges(peer);
        }
        super::retire_vec(&mut prepared.sessions, &mut || {
            self.replacement_checkpoint_at("outbound_limit_install_targets", false);
        });
        self.outbound_limit_control.epoch = self.outbound_limit_control.epoch.wrapping_add(1);
        self.metrics
            .observe_rib_outbound_prefix_limit_apply(started.elapsed());
        let _ = reply.send(Ok(()));
    }

    /// Whether `peer`'s live session is the one `sessions`, sorted by peer,
    /// recorded: the same session ID on the same writer.
    fn preflighted_session(
        &self,
        sessions: &[crate::update::ExportRegistration],
        peer: PeerId,
    ) -> bool {
        let Ok(index) = sessions.binary_search_by_key(&peer, |session| session.peer) else {
            return false;
        };
        let session = &sessions[index];
        self.outbound_session_ids
            .get(&peer)
            .is_some_and(|&id| session.names(peer, id))
            && self
                .outbound_peers
                .get(&peer)
                .is_some_and(|writer| session.matches_writer(writer))
    }

    /// The admission proof a first limit on `afi` seeds a set from, for a
    /// grouped member or for a peer that is still dirty on its private table.
    /// `None` when there is no proof to read. Only a member without a
    /// recovery fallback can then seed from the group's desired view.
    ///
    /// While a proof exists, distribution withdraws from the peer only the
    /// keys the proof holds, so the proof is what the member was sent. A
    /// member dirty behind a full writer can trail the group's desired view
    /// either way: a desired prefix it never received would stay charged
    /// after its route is deleted, since no withdrawal ever frees it, and a
    /// sent prefix with a pending withdrawal still holds a slot.
    fn outbound_limit_seed_proof(
        &self,
        peer: PeerId,
        afi: Afi,
        grouped: bool,
    ) -> Option<super::update_groups::admitted_recovery::AdmittedKeyView<'_>> {
        let unlimited = self
            .outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(afi))
            .is_none_or(|family| family.limit.is_none());
        ((grouped || self.dirty_peers.contains(&peer)) && unlimited)
            .then(|| self.pending_group_admitted.get(&peer))
            .flatten()
    }

    /// Unicast prefixes of a proof, prefix-major and each once per path.
    fn proof_unicast_prefixes<'a>(
        &'a self,
        proof: super::update_groups::admitted_recovery::AdmittedKeyView<'a>,
    ) -> impl Iterator<Item = Prefix> + 'a {
        proof
            .iter_with_checkpoint(|force| self.replacement_checkpoint(force))
            .filter_map(|key| match key {
                crate::update::ExactExportKey::Unicast(prefix, _) => Some(prefix),
                _ => None,
            })
    }

    /// The admitted set a first limit seeds from the member's proof, or
    /// `None` when [`Self::outbound_limit_seed_proof`] has none. `seeded` is
    /// this family's distinct proof-prefix count, which the apply-time
    /// recheck already measured; it is the exact capacity the set needs.
    fn grouped_admitted_from_proof(
        &self,
        peer: PeerId,
        afi: Afi,
        grouped: bool,
        seeded: usize,
    ) -> Option<TypedGroupedAdmitted> {
        let proof = self.outbound_limit_seed_proof(peer, afi, grouped)?;
        self.replacement_checkpoint_at("outbound_limit_install_inventory", true);
        let admitted = TypedGroupedAdmitted::collect_with_capacity(
            afi,
            self.proof_unicast_prefixes(proof),
            seeded,
        );
        self.replacement_checkpoint_at("outbound_limit_install_inventory", true);
        Some(admitted)
    }

    /// Distinct prefixes a limit on `afi` would charge this peer once
    /// installed: for a still-unlimited peer, the prefixes its proof names
    /// ([`Self::outbound_limit_seed_proof`]), else its current usage. Prepare
    /// and the apply-time recheck both read this, so a reload that measures a
    /// preflighted member over its new limit is refused before any mutation.
    ///
    /// A set still being rebuilt lacks prefixes the member was sent. The larger
    /// of a selection hold's receipt and the group's own count then stands in
    /// for them.
    fn outbound_limit_install_usage(&self, peer: PeerId, afi: Afi, grouped: bool) -> usize {
        let mut usage = self.outbound_family_usage(peer, afi, grouped);
        if self
            .outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(afi))
            .is_some_and(|family| family.rebuilding)
        {
            // A selection receipt still counts what this session was sent,
            // also after the member left its group.
            if let Some(counts) = self.initial_group_admitted_counts(peer) {
                usage = usage.max(counts[4 + usize::from(afi == Afi::Ipv6)]);
            }
            if let Some(group) = self
                .grouped_member_of(peer)
                .and_then(|gid| self.group_ribs.get(&gid))
            {
                let counts = group.family_counts_for(peer);
                let projected = counts.iter().find(|row| row.0 == (afi, Safi::Unicast));
                usage = usage
                    .max(projected.map_or(0, |row| usize::try_from(row.1).unwrap_or(usize::MAX)));
            }
        }
        let Some(proof) = (usage != usize::MAX)
            .then(|| self.outbound_limit_seed_proof(peer, afi, grouped))
            .flatten()
        else {
            return usage;
        };
        // Keys are sorted prefix-major, so a prefix's paths are adjacent.
        let mut previous = None;
        self.replacement_checkpoint_at("outbound_limit_seed_proof_count", true);
        let count = self
            .proof_unicast_prefixes(proof)
            .filter(|prefix| {
                let first = prefix_family(prefix).0 == afi && previous != Some(*prefix);
                previous = Some(*prefix);
                first
            })
            .count();
        self.replacement_checkpoint_at("outbound_limit_seed_proof_count", true);
        count
    }

    /// Before a raise or removal, can we prove the peer has nothing to recover?
    /// A blocking family can still owe prefixes even with spare capacity. A
    /// clear latch alone is insufficient: remove a blocking limit and reinstall
    /// it before the drain, and only the queued family records the missing rows.
    ///
    /// Require a live, clean writer without a recovery proof or fallback.
    /// A forced or partial initial table, a regroup baseline or outstanding
    /// withdrawals can all leave the advertised view behind current intent.
    /// Selection, owed routes, a delayed marker or pending ORF can likewise
    /// defer this family's delivery even when the peer isn't marked dirty.
    fn outbound_limit_recovery_unneeded(&self, peer: PeerId, afi: Afi) -> bool {
        let family = (afi, Safi::Unicast);
        if self.outbound_blocking(peer, afi)
            || self
                .outbound_limit_control
                .recovery
                .get(&peer)
                .is_some_and(|owed| owed.contains(&afi))
        {
            return false;
        }
        // A private join accounts for every sent path in Adj-RIB-Out.
        // Nothing behind the scan was withheld, even in a forced walk.
        if self.loc_rib.first_table_open(peer) {
            return true;
        }
        self.group_capture_fresh(peer)
            && !self.force_outbound_peers.contains(&peer)
            && !self.retain_initial_group_admitted(peer)
            && !self.pending_regroup_baseline.contains_key(&peer)
            && !self.pending_extra_withdraws.contains_key(&peer)
            && !self.selection_peer_convergence_held(peer, family)
            && !self.owes(peer, family)
            && !self.eor.owes(peer, family)
            && !self
                .peer_orf_pending
                .get(&peer)
                .is_some_and(|pending| pending.contains(&family))
    }

    /// The group can be empty at the check and regain every baseline row
    /// before resync. Recheck even unchanged routes against the new limit;
    /// retain their keys so missing or blocked paths still get withdrawn.
    fn begin_grouped_limit_recovery(&mut self, peer: PeerId) {
        // A held join can be clean yet have sent none of the group
        // table. Arrange a covering pass even without a missed send, and
        // after one that has caught up beside a held family.
        if !self.refresh_rides_resync(peer) {
            self.mark_outbound_dirty_inner(peer, false);
        }
        let Some(mut base) = self.pending_regroup_baseline.remove(&peer) else {
            return;
        };
        if !base.unicast.is_empty() {
            let mut extras = self
                .pending_extra_withdraws
                .remove(&peer)
                .unwrap_or_default();
            base.move_unicast_to_extras(&mut extras, |force| self.replacement_checkpoint(force));
            self.pending_extra_withdraws.insert(peer, extras);
            self.refresh_group_residue_gauge();
        }
        if !base.vpn.is_empty() {
            self.pending_regroup_baseline.insert(peer, base);
        }
    }

    /// Move one live family to its new maximum. `seeded` is the family's
    /// [`Self::outbound_limit_install_usage`] from the apply-time recheck. It
    /// is above `limit` only for a session preparation did not preflight,
    /// which opens a blocking episode here and keeps what it was sent.
    ///
    /// A removal that owes a recovery keeps the accounting until the recovery
    /// commits: a member's group already holds the routes the limit withheld.
    /// A replay whose earlier pages may lack such routes starts over, so that
    /// its last page ends the recovery.
    fn install_outbound_limit(
        &mut self,
        peer: PeerId,
        afi: Afi,
        limit: Option<NonZeroU32>,
        seeded: usize,
    ) {
        let family = self
            .outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(afi));
        if family.and_then(FamilyAdmission::configured_limit) == limit {
            return;
        }
        let previous = family.and_then(|family| family.limit);
        let blocked = family.is_some_and(|family| family.blocking && !family.rechecking);
        self.advance_export_settings();
        let grouped = self.grouped_member_of(peer).is_some();
        let incomplete = self.private_unicast_admission_incomplete(peer);
        // A raise or removal is the only edit that opens capacity a blocking
        // episode was withholding; a first install or a lowering can only
        // ever admit fewer prefixes than the peer already has.
        let opens_capacity = match (previous, limit) {
            (Some(_), None) => true,
            (Some(previous), Some(limit)) => limit > previous,
            (None, _) => false,
        };
        let skip_recovery = opens_capacity && self.outbound_limit_recovery_unneeded(peer, afi);
        if limit.is_none() && skip_recovery {
            self.release_family_admission(peer, afi);
            report_limit_recovered(peer, afi);
            return;
        }
        let over_limit = limit.is_some_and(|limit| seeded > limit.get() as usize);
        // A formerly unlimited grouped member owns no admitted set, so
        // materialize it as the bounded set the limiter now maintains. The
        // transaction checks measured it (`outbound_limit_install_usage`).
        // One above its limit holds everything the member was sent, so while
        // the member stays grouped a withdrawal of any of it still reaches
        // the peer; it can only shrink until it is back under the limit.
        let mut rebuilding = false;
        let materialized = (limit.is_some() && previous.is_none()).then(|| {
            if let Some(admitted) = self.grouped_admitted_from_proof(peer, afi, grouped, seeded) {
                return admitted;
            }
            rebuilding = (grouped || self.dirty_peers.contains(&peer))
                && self.group_recovery_fallback(peer).is_some();
            if grouped && rebuilding {
                self.begin_grouped_limit_recovery(peer);
                return TypedGroupedAdmitted::collect(afi, std::iter::empty());
            }
            // An ended session can have lost its proof, and the group's table
            // is then not what it was sent. It gets no more routes.
            if !grouped || self.outbound_channel_gone(peer) {
                // A refused proof can leave only local provenance for
                // rows admitted before the handoff. These keys still
                // occupy slots even without a private route body.
                if incomplete && let Some(rib) = self.adj_ribs_out.get(&peer) {
                    let known = rib
                        .iter()
                        .map(|r| r.prefix)
                        .chain(rib.local_export_sources().map(|(&(prefix, _), _)| prefix))
                        .inspect(|_| self.replacement_checkpoint(false));
                    return TypedGroupedAdmitted::collect_with_capacity(
                        afi,
                        known,
                        rib.unicast_prefix_count(afi) + rib.local_unicast_key_count(afi),
                    );
                }
                return TypedGroupedAdmitted::collect(afi, std::iter::empty());
            }
            // Every projected route keeps its staged prefix, including lane
            // substitutions and Add-Path slots. Exclusions only reduce this
            // distinct-family-prefix upper bound. Without a proof the
            // checks measured this projection, and later admissions cannot
            // pass the limit, so the larger of the two bounds this
            // retained set for its lifetime.
            let capacity = self
                .grouped_member_of(peer)
                .and_then(|gid| self.group_ribs.get(&gid))
                .map_or(0, |group| group.table.unicast_prefix_count(afi))
                .min(limit.map_or(usize::MAX, |limit| seeded.max(limit.get() as usize)));
            self.replacement_checkpoint_at("outbound_limit_install_inventory", true);
            let admitted = self.grouped_advertised_routes_iter(peer).map_or_else(
                || TypedGroupedAdmitted::collect(afi, std::iter::empty()),
                |routes| {
                    TypedGroupedAdmitted::collect_with_capacity(
                        afi,
                        routes.map(|route| route.prefix),
                        capacity,
                    )
                },
            );
            self.replacement_checkpoint_at("outbound_limit_install_inventory", true);
            admitted
        });

        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::replacement_readiness_checkpoint_at(
                &readiness,
                "outbound_limit_inventory_retirement",
                false,
            );
        };
        let rewind = blocked && opens_capacity && self.loc_rib.first_table_open(peer);
        let entry = self.outbound_prefix_limits.entry(peer).or_default();
        let Some(family) = entry.family_mut(afi) else {
            return;
        };
        family.install_limit(limit, over_limit);
        family.rebuilding |= rebuilding;
        if let Some(materialized) = materialized {
            entry.replace_grouped_with_checkpoint(materialized, &mut checkpoint);
        }
        if skip_recovery {
            report_limit_recovered(peer, afi);
        } else if opens_capacity {
            self.schedule_outbound_limit_recovery(peer, afi);
            if rewind || (blocked && limit.is_none()) {
                self.rewind_blocked_table(peer);
            }
        }
        if over_limit && let Some(limit) = limit {
            warn_late_session_over_limit(peer, afi, seeded, limit);
        }
    }

    /// Earlier pages can lack routes only if a limit blocked since the
    /// join. The recovery that could clear that latch waits for the pages.
    fn rewind_blocked_table(&mut self, peer: PeerId) {
        if self.is_initial_member_replay(peer) {
            self.recover_initial_member_replay(peer, PacedFallbackCause::PrefixLimit);
        } else if self.loc_rib.first_table_open(peer)
            && !self.resending_first_table(peer)
            && !self.rewind_first_table(peer, PacedFallbackCause::PrefixLimit)
        {
            self.mark_outbound_dirty(peer);
        }
    }

    /// Carry a limited peer's advertised-prefix ownership across a regroup.
    ///
    /// Entering a group, the private Adj-RIB-Out prefix index is about to be
    /// cleared, so its unicast prefixes become the bounded member set.
    /// A clean leave releases the set immediately; a dirty leave keeps it
    /// through the first complete private resync or a rejoin. Existing
    /// regroup baselines and tombstones still own the withdrawals: the
    /// limiter neither forgets an old advertisement nor treats a regroup as
    /// fresh capacity.
    pub(in crate::manager) fn carry_outbound_admitted_across_regroup(
        &mut self,
        peer: PeerId,
        entering_group: bool,
    ) {
        if !self.outbound_prefix_limits.contains_key(&peer) {
            return;
        }
        self.replacement_checkpoint(true);
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || super::replacement_readiness_checkpoint(&readiness, false);
        let mut seeded: Vec<TypedGroupedAdmitted> = LIMITED_FAMILIES
            .into_iter()
            .map(|afi| {
                super::replacement_readiness_checkpoint(&readiness, true);
                let admitted = if entering_group {
                    self.adj_ribs_out.get(&peer).map_or_else(
                        || TypedGroupedAdmitted::collect(afi, std::iter::empty()),
                        |rib| {
                            TypedGroupedAdmitted::collect_with_capacity(
                                afi,
                                rib.iter()
                                    .inspect(|_| checkpoint())
                                    .map(|route| route.prefix),
                                rib.unicast_prefix_count(afi),
                            )
                        },
                    )
                } else {
                    TypedGroupedAdmitted::collect(afi, std::iter::empty())
                };
                super::replacement_readiness_checkpoint(&readiness, true);
                admitted
            })
            .collect();
        self.replacement_checkpoint(true);
        let Some(entry) = self.outbound_prefix_limits.get_mut(&peer) else {
            for admitted in &mut seeded {
                admitted.retire_with(&mut checkpoint);
            }
            super::retire_vec(&mut seeded, &mut checkpoint);
            self.replacement_checkpoint(true);
            return;
        };
        for mut admitted in seeded.drain(..) {
            checkpoint();
            let afi = admitted.afi();
            let limited = entry
                .family(afi)
                .is_some_and(|family| family.limit.is_some());
            super::replacement_readiness_checkpoint(&readiness, true);
            if limited && !(entering_group && entry.grouped_len(afi) != 0) {
                entry.replace_grouped_with_checkpoint(admitted, &mut checkpoint);
            } else {
                admitted.retire_with(&mut checkpoint);
            }
            super::replacement_readiness_checkpoint(&readiness, true);
        }
        self.replacement_checkpoint(true);
        drop(seeded);
        self.replacement_checkpoint(true);
    }
}
