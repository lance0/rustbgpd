//! Update groups: shared outbound staging for peers whose staged routes
//! are identical (slice 2 of the update-groups arc).
//!
//! Slice 1 introduced the [`GroupKey`] fingerprint registry in shadow
//! mode. This slice makes membership REAL for grouped peers: each group
//! owns ONE staged outbound table ([`GroupRibOut`]), the export tail
//! runs once per (group, changed prefix) instead of once per (peer,
//! prefix), and per-member updates are derived from the shared delta by
//! the source-flip matrix ([`emit_group_deltas_for_member_with_checkpoint`]). Peers
//! hitting a v1 disqualifier keep today's per-peer path entirely — the
//! fallback is structural, and the per-peer path remains the
//! correctness oracle (design risk 1).
//!
//! Group-owned state (design §2): the staged table (post-policy routes
//! with source peer preserved — the equality-suppression baseline),
//! next-hop-override residue, withdrawal tombstones maintained only
//! while ≥1 member is dirty, and the persistent group-verdict
//! policy-denial set. Clean per-member state is O(1): membership id and dirty
//! flag. Recovery retains actually admitted keys; a regroup also retains a
//! transient baseline snapshot of the old view. **No standing per-peer advertised
//! unicast storage exists for grouped peers** — a member's advertised
//! set is `group table − own-sourced entries` (plus, for a
//! per-client-best group, the exception-lane substitution at each
//! own-sourced slot: ADR-0126 Decision 4's `adv(m)`, derived solely by
//! [`GroupRibOut::adv_entry`]).
//!
//! The one load-bearing registry property from slice 1 still holds: the
//! export-chain key component is chain **content** (interned via
//! `PolicyChain` `PartialEq`), never `Arc` identity — a SIGHUP / rpol
//! overlay / ADR-0076 txn that reinstalls a content-identical chain
//! keeps the key stable, does not count as a regroup, and (new in this
//! slice) skips the resync entirely. Mutable dataset contents are not part
//! of that key; dataset swaps explicitly re-evaluate affected staged output.

use crate::PeerId;
use crate::update::Rfc1997Export;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use rustbgpd_policy::datasets::{DatasetData, DatasetSnapshot};
use rustbgpd_policy::{NextHopAction, PolicyAction, PolicyChain, chain_default_permit_label};
use rustbgpd_wire::{Afi, BgpRole, LargeCommunity, Prefix, Safi, VpnAddressFamily, VpnRouteKey};
use tracing::{debug, info, warn};

use super::denials_told::{DenialsTold, denials_after, last_denied};
use super::distribution::OutboundCommitBatch;
use super::flowspec_validation::prefix_covers;
use crate::adj_rib_in::AdjRibIn;
use crate::attr_set::AttrSet;
use crate::fast_hash::{AddrMap, FastMap, FastState, ShardedMap};

#[cfg(test)]
use rustbgpd_wire::ExtendedCommunity;

pub(in crate::manager) mod admitted_recovery;
mod first_group_retirement;
mod first_pcb;
pub(in crate::manager) use first_pcb::FirstPcbCommit;
mod membership;
mod mutation_target;
mod optional_retirement;
mod policy_rows;
use optional_retirement::OtcBlocked;
pub(in crate::manager) use optional_retirement::{
    OptionalGroupRetirement, RejectedBatchedInventory,
};
use policy_rows::PolicyRows;
pub(in crate::manager) use policy_rows::{Denial, GroupDenials, RetiringDenials};
mod payload;
pub(in crate::manager) mod release_fallback;
pub(in crate::manager) use release_fallback::{ReleaseFallback, RsFallback};
mod policy_transition;
pub(in crate::manager) mod recovery_provenance;
pub(in crate::manager) use policy_transition::{
    OptionalInventoryRetirement, PrestagedInventoryOutcome, PrestagedTransitionInventory,
};
mod reload_comparison;
#[cfg(test)]
pub(in crate::manager) use reload_comparison::ENCODE_AT_COMMIT;
pub(in crate::manager) use reload_comparison::ReloadComparison;
mod rule_classes;
pub(super) mod slow_handoff;
pub(in crate::manager) use rule_classes::{
    MemberPlan, MemberRules, PrivateRowsBuild, RuleClasses, RuleVariants, RuleVariantsBuilder,
};
mod staging;
mod views;

#[cfg(test)]
pub(in crate::manager) use payload::emit_evpn_group_deltas_for_member;
#[cfg(test)]
pub(in crate::manager) use payload::vpn_stage_peak;
pub(in crate::manager) use payload::{
    AdvEntry, BatchedMemberSupplement, BatchedTransitionInventory, CleanPolicyTransitionInventory,
    CleanPolicyTransitionInventoryBuilder, EvpnGroupDelta, EvpnGroupEntry, EvpnGroupInput,
    EvpnGroupStageOutput, GroupDelta, GroupEvalAccumulator, GroupEvalErrors, GroupStageOutput,
    LaneDelta, PagedEncodings, PerClientBestPrefixStage, PolicyTransitionGroupStart,
    PriorGroupSlots, RsTagTransition, RunnerUp, SharedUnicastPayload, VpnGroupDelta,
    VpnGroupStageOutput, VpnMemberStage, WithdrawnSlot, capture_source_attrs,
    emit_evpn_group_deltas_for_member_with_checkpoint,
    emit_group_deltas_for_member_with_checkpoint, emit_lane_deltas_for_member_with_checkpoint,
    emit_pcb_rs_member_with_checkpoint, emit_rs_tag_transitions_with_checkpoint,
    emit_vpn_group_deltas_for_member_with_checkpoint, may_suppress, rt_passes,
    source_control_input,
};
use payload::{
    BatchedTransitionCounters, VpnDenialRecord, bump_counter_row, bump_counter_row_with_checkpoint,
};
#[cfg(test)]
use payload::{
    emit_group_deltas_for_member, emit_lane_deltas_for_member, emit_rs_tag_transitions,
    emit_vpn_group_deltas_for_member,
};

use super::helpers::{LOCAL_PEER, routes_equal, vpn_routes_equal_for_target};
use super::{PolicyFilteredRouteKey, RibManager, RtcMembership};
use crate::adj_rib_out::{AdjRibOut, is_unicast_host};
use crate::route::{EvpnRibRoute, Route, VpnRibRoute, VpnRibRouteKey};
use crate::update::{
    DatasetSwap, ExactExportKey, RibCommandError, RouteQueryKey, UpdateGroupClassification,
    UpdateGroupClassifierInput, UpdateGroupComparisonDifference, UpdateGroupComparisonMembership,
    UpdateGroupComparisonVerdict, UpdateGroupPeerComparison, UpdateGroupPeerSnapshot,
    UpdateGroupSnapshot, classify_update_group, route_query_key,
};

fn send_update_group_snapshot(
    reply: tokio::sync::oneshot::Sender<UpdateGroupSnapshot>,
    build: impl FnOnce(
        &tokio::sync::oneshot::Sender<UpdateGroupSnapshot>,
    ) -> Option<UpdateGroupSnapshot>,
) {
    if reply.is_closed() {
        debug!("update-group snapshot query canceled before materialization");
        return;
    }
    let Some(snapshot) = build(&reply) else {
        debug!("update-group snapshot query canceled during materialization");
        return;
    };
    let _ = reply.send(snapshot);
}

#[cfg(test)]
static SNAPSHOT_PEER_ORDER_KEY_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn snapshot_peer_order_key(peer: PeerId) -> [u8; 17] {
    #[cfg(test)]
    SNAPSHOT_PEER_ORDER_KEY_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let mut key = [0; 17];
    match peer.addr() {
        IpAddr::V4(addr) => key[1..5].copy_from_slice(&addr.octets()),
        IpAddr::V6(addr) => {
            key[0] = 1;
            key[1..].copy_from_slice(&addr.octets());
        }
    }
    key
}

fn materialize_update_group_snapshot(
    reply: &tokio::sync::oneshot::Sender<UpdateGroupSnapshot>,
    peers: &mut [PeerId],
    mut build_row: impl FnMut(PeerId) -> UpdateGroupPeerSnapshot,
) -> Option<UpdateGroupSnapshot> {
    if reply.is_closed() {
        return None;
    }
    peers.sort_by_key(|peer| snapshot_peer_order_key(*peer));

    let mut rows = Vec::with_capacity(peers.len());
    for &peer in peers.iter() {
        if reply.is_closed() {
            return None;
        }
        rows.push(build_row(peer));
    }
    if reply.is_closed() {
        return None;
    }
    Some(UpdateGroupSnapshot { peers: rows })
}

/// A configured policy name retained by shared staging. `Arc` keeps a
/// group-wide per-route verdict from rebuilding the same owned label at every
/// accumulator, delta, and residue handoff; metric/output boundaries convert
/// only when they need an owned string.
pub(in crate::manager) type PolicyLabel = Arc<str>;

/// Fingerprint of every RIB-staging input that makes per-peer staged
/// output differ (design §1). Per-peer wire preparation (next-hop
/// rewrite, AS prepend, `ORIGINATOR_ID`/`CLUSTER_LIST` stamping, …) lives
/// in transport and deliberately stays out of the key.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the fingerprint key IS a set of independent staging predicates; \
              packing them into a bitset would only obscure the design table"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GroupKey {
    /// ID in [`UpdateGroupRegistry::chains`] — the interned
    /// **content** of the peer's effective export chain (per-peer if
    /// set, else the global fallback). `None` = no export chain at all.
    chain: Option<usize>,
    /// eBGP target (split-horizon / LLGR §4.3 gate input).
    target_is_ebgp: bool,
    /// RFC 4456 route-reflector client (with the global `cluster_id`
    /// this fully captures the reflection semantics split).
    target_is_rr_client: bool,
    /// RFC 9234 local role (the OTC egress gate is role-dependent).
    target_local_role: Option<u8>,
    /// RFC 1997 `NO_EXPORT` egress enforcement (`interpret_rfc1997`).
    /// The gate outcome is target-dependent like the LLGR §4.3 gate: an
    /// honor-mode eBGP peer and a transparent route-server client must
    /// never share a staged winner for a `NO_EXPORT`-tagged route.
    interpret_rfc1997: Rfc1997Export,
    /// Sendable IPv4-unicast (v1 keys the unicast subset exactly).
    sendable_ipv4_unicast: bool,
    /// Sendable IPv6-unicast.
    sendable_ipv6_unicast: bool,
    /// Sendable `VPNv4` (SAFI 128) — the v2 VPN-staging key dimension.
    sendable_vpnv4: bool,
    /// Sendable `VPNv6` (SAFI 128).
    sendable_vpnv6: bool,
    /// Dormant ownership policy plus EVPN eligibility. Production stays false;
    /// an enabled cohort must not alias members that cannot send EVPN.
    owns_evpn: bool,
    /// RT-Constrain negotiated (sendable ∋ `(Ipv4, RtConstrain)`). Stays
    /// in the key (RTC groups must not mix with non-RTC groups: filter
    /// *presence* is group-uniform by construction); the RFC 4684 RT
    /// filter itself (`Φ_m`) is per-member state applied at emit — never
    /// part of the key, so a PE fleet with distinct RT sets still shares
    /// one group (design §2, option b).
    rtc_negotiated: bool,
    /// RFC 7947 §2.3.2 per-client best-path (ADR-0126 Decision 1): a
    /// mitigated group stages the first *permitted* candidate where a
    /// plain group stages Loc-RIB-best-or-nothing, so the two must
    /// never share a staged table. Set only on unicast-only keys — the
    /// classifier keeps VPN/RTC per-client-best combinations on the
    /// per-peer fallback with the existing `per_client_best` reason.
    per_client_best: bool,
    /// Families eligible for LLGR-stale export (RFC 9494 §4.3),
    /// sorted raw `(afi, safi)` values.
    llgr_families: Vec<(u16, u8)>,
}

impl GroupKey {
    fn from_fingerprint(
        fingerprint: crate::update::UpdateGroupFingerprint,
        chain: Option<usize>,
        owns_evpn: bool,
    ) -> Self {
        Self {
            chain,
            target_is_ebgp: fingerprint.target_is_ebgp,
            target_is_rr_client: fingerprint.target_is_rr_client,
            target_local_role: fingerprint.target_local_role,
            interpret_rfc1997: fingerprint.interpret_rfc1997,
            sendable_ipv4_unicast: fingerprint.sendable_ipv4_unicast,
            sendable_ipv6_unicast: fingerprint.sendable_ipv6_unicast,
            sendable_vpnv4: fingerprint.sendable_vpnv4,
            sendable_vpnv6: fingerprint.sendable_vpnv6,
            owns_evpn,
            rtc_negotiated: fingerprint.rtc_negotiated,
            per_client_best: fingerprint.per_client_best,
            llgr_families: fingerprint.llgr_families,
        }
    }

    /// Whether two groups differ only by the effective export-chain content.
    fn same_staging_profile_except_chain(&self, other: &Self) -> bool {
        let mut left = self.clone();
        let mut right = other.clone();
        left.chain = None;
        right.chain = None;
        left == right
    }

    fn mixed_vpn_reload(&self) -> bool {
        self.target_is_rr_client
            && !self.target_is_ebgp
            && !self.per_client_best
            && !self.owns_evpn
            && (self.sendable_ipv4_unicast || self.sendable_ipv6_unicast)
            && (self.sendable_vpnv4 || self.sendable_vpnv6)
    }

    /// PR-1's deliberately narrow transition shape: unicast only, with no
    /// RTC/VPN participation hidden in an otherwise groupable key.
    fn is_unicast_only(&self) -> bool {
        (self.sendable_ipv4_unicast || self.sendable_ipv6_unicast)
            && !self.sendable_vpnv4
            && !self.sendable_vpnv6
            && !self.owns_evpn
            && !self.rtc_negotiated
    }
}

/// Where a registered peer stands in the registry: grouped under a
/// stable group id, or ungrouped with the v1 disqualifier that put it
/// on the per-peer fallback path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GroupMembership {
    /// Fingerprint matched — member of the identified group.
    Grouped(usize),
    /// Export chain matches on peer address/ASN/group: content-equal
    /// chains can still yield peer-different verdicts.
    PolicyPeerContext,
    /// Add-Path send negotiated: the multipath candidate set is
    /// per-target (ranks shift when the target's own path is excluded).
    AddPathSend,
    /// RFC 7947 §2.3.2 per-client best-path on a NON-unicast-only key
    /// (VPN/RTC families negotiated) — the residual fallback since the
    /// ADR-0126 Phase 3 classifier flip; unicast-only per-client-best
    /// peers group on the `per_client_best` key bit instead.
    PerClientBest,
    /// ORR vantage bound: per-vantage winners are per-target
    /// (ADR-0095 Decision 5).
    OrrVantage,
    /// ORF-receive negotiated: the peer can push arbitrary per-peer
    /// prefix filters (RFC 5291).
    OrfInstalled,
    /// ADR-0137: conditional advertisements are attached. The gate depends
    /// on per-definition applied state that `GroupKey` does not cover.
    ConditionalAdvertisement,
    /// This session started alone. Its own routes would occupy a group
    /// table that no member can use.
    SoleNeighbor,
    /// Transport flagged the peer slow and `slow_peer_isolation` is
    /// configured (LAN-470): kept on the per-peer path so its wedged
    /// writer cannot hold back a shared group's staging pass. Rejoins
    /// through the ordinary regroup baseline diff when the flag clears.
    SlowPeer,
}

impl GroupMembership {
    pub(in crate::manager) fn group_id(&self) -> Option<usize> {
        match self {
            Self::Grouped(id) => Some(*id),
            _ => None,
        }
    }

    /// Operator-facing label: `group:N` or the ungrouped reason.
    pub(super) fn label(&self) -> String {
        match self {
            Self::Grouped(id) => format!("group:{id}"),
            Self::PolicyPeerContext => "policy_peer_context".to_string(),
            Self::AddPathSend => "add_path_send".to_string(),
            Self::PerClientBest => "per_client_best".to_string(),
            Self::OrrVantage => "orr_vantage".to_string(),
            Self::OrfInstalled => "orf_installed".to_string(),
            Self::ConditionalAdvertisement => "conditional_advertisement".to_string(),
            Self::SlowPeer => "slow_peer".to_string(),
            Self::SoleNeighbor => "sole_neighbor".to_string(),
        }
    }

    fn comparison_membership(&self) -> UpdateGroupComparisonMembership {
        match self {
            Self::Grouped(_) => UpdateGroupComparisonMembership::Grouped,
            Self::PolicyPeerContext => UpdateGroupComparisonMembership::PolicyPeerContext,
            Self::AddPathSend => UpdateGroupComparisonMembership::AddPathSend,
            Self::PerClientBest => UpdateGroupComparisonMembership::PerClientBest,
            Self::OrrVantage => UpdateGroupComparisonMembership::OrrVantage,
            Self::OrfInstalled => UpdateGroupComparisonMembership::OrfInstalled,
            Self::ConditionalAdvertisement => {
                UpdateGroupComparisonMembership::ConditionalAdvertisement
            }
            Self::SlowPeer => UpdateGroupComparisonMembership::SlowPeer,
            Self::SoleNeighbor => UpdateGroupComparisonMembership::SoleNeighbor,
        }
    }
}

fn grouped_differences(left: &GroupKey, right: &GroupKey) -> Vec<UpdateGroupComparisonDifference> {
    let GroupKey {
        chain: left_chain,
        target_is_ebgp: left_ebgp,
        target_is_rr_client: left_rr,
        target_local_role: left_role,
        interpret_rfc1997: left_rfc1997,
        sendable_ipv4_unicast: left_v4,
        sendable_ipv6_unicast: left_v6,
        sendable_vpnv4: left_vpnv4,
        sendable_vpnv6: left_vpnv6,
        owns_evpn: left_evpn,
        rtc_negotiated: left_rtc,
        per_client_best: left_pcb,
        llgr_families: left_llgr,
    } = left;
    let GroupKey {
        chain: right_chain,
        target_is_ebgp: right_ebgp,
        target_is_rr_client: right_rr,
        target_local_role: right_role,
        interpret_rfc1997: right_rfc1997,
        sendable_ipv4_unicast: right_v4,
        sendable_ipv6_unicast: right_v6,
        sendable_vpnv4: right_vpnv4,
        sendable_vpnv6: right_vpnv6,
        owns_evpn: right_evpn,
        rtc_negotiated: right_rtc,
        per_client_best: right_pcb,
        llgr_families: right_llgr,
    } = right;
    let mut differences = Vec::new();
    if left_chain != right_chain {
        differences.push(UpdateGroupComparisonDifference::ExportPolicy);
    }
    if left_ebgp != right_ebgp {
        differences.push(UpdateGroupComparisonDifference::SessionKind);
    }
    if left_rr != right_rr {
        differences.push(UpdateGroupComparisonDifference::RouteReflectorClient);
    }
    if left_role != right_role {
        differences.push(UpdateGroupComparisonDifference::LocalRole);
    }
    if left_rfc1997 != right_rfc1997 {
        differences.push(UpdateGroupComparisonDifference::Rfc1997Mode);
    }
    if left_v4 != right_v4
        || left_v6 != right_v6
        || left_vpnv4 != right_vpnv4
        || left_vpnv6 != right_vpnv6
        || left_evpn != right_evpn
        || left_rtc != right_rtc
    {
        differences.push(UpdateGroupComparisonDifference::NegotiatedFamilies);
    }
    if left_pcb != right_pcb {
        differences.push(UpdateGroupComparisonDifference::PerClientBest);
    }
    if left_llgr != right_llgr {
        differences.push(UpdateGroupComparisonDifference::LlgrFamilies);
    }
    differences
}

/// The last ordinary ownership sweep proved this memberless optional group
/// alone needs the intern slot. Every group or policy membership change runs
/// that sweep before yielding the actor. Eviction can release this one slot
/// even when the waiting registration subsequently disappears.
#[derive(Debug)]
struct OptionalChainOwner {
    gid: usize,
    chain: usize,
    // Other staging profiles can still name this chain even after their
    // last member left. Do not search unrelated groups during slot eviction.
    other_groups: smallvec::SmallVec<[usize; 1]>,
}

#[derive(Debug)]
struct RegisteredGroup {
    key: GroupKey,
    // A memberless key may survive its last member (or never have had one).
    // Remove its label only on the transition out of the published set.
    published: bool,
}

/// The registry: interned chain contents, group keys, and per-peer
/// membership. Owned by the [`RibManager`] task like all other RIB
/// state — no locking.
#[derive(Debug, Default)]
pub(super) struct UpdateGroupRegistry {
    /// Compare live policies by content, in allocation order. Neither ID
    /// sequence restarts when the last entry disappears.
    chains: BTreeMap<usize, PolicyChain>,
    next_chain: usize,
    optional_chain_owner: Option<OptionalChainOwner>,
    /// A key can recur while its chain is live. Chainless keys can always
    /// recur: only the staging profile distinguishes them.
    groups: BTreeMap<usize, RegisteredGroup>,
    next_group: usize,
    /// A synchronous authoritative batch preclassifies destinations before
    /// creating their group tables. Its local IDs stay pinned until return.
    pub(in crate::manager) reclamation_deferred: bool,
    /// Membership (group id or ungrouped reason) per registered peer.
    pub(super) members: HashMap<PeerId, GroupMembership>,
}

impl UpdateGroupRegistry {
    #[cfg(test)]
    pub(in crate::manager) fn fleet_registry_shape(&self) -> [(usize, usize); 2] {
        [
            (self.groups.len(), self.groups.len()),
            (self.chains.len(), self.chains.len()),
        ]
    }

    /// The lifetime allocation count, not the number of retained profiles.
    pub(super) fn allocated_groups(&self) -> usize {
        self.next_group
    }

    /// Intern a chain by content, returning its stable ID.
    fn intern_chain(
        &mut self,
        chain: &PolicyChain,
        mut receipt: Option<&mut super::AuthoritativeTransitionReceipt>,
    ) -> usize {
        for (&idx, candidate) in &self.chains {
            #[cfg(test)]
            super::grouped_move_work::count("intern chain slots", 1);
            if let Some(r) = receipt.as_deref_mut() {
                r.intern_candidates += 1;
            }
            #[cfg(test)]
            super::grouped_move_work::count("intern policy comparisons", 1);
            if candidate == chain {
                if let Some(r) = receipt {
                    r.intern_hits += 1;
                }
                return idx;
            }
        }
        if let Some(r) = receipt {
            r.intern_misses += 1;
        }
        #[cfg(test)]
        super::grouped_move_work::count("chain slots added", 1);
        let id = self.next_chain;
        self.next_chain = id.checked_add(1).expect("chain ID space exhausted");
        self.chains.insert(id, chain.clone());
        id
    }

    /// Read-only lookahead for a waiting registration. Only the founder
    /// that takes the build slot may allocate a chain or group identity.
    fn existing_registration_group(
        &self,
        key: &mut GroupKey,
        policy: Option<&PolicyChain>,
    ) -> Option<usize> {
        #[cfg(test)]
        super::slice_timing::record_work("pending_group_lookup", 1);
        if let Some(policy) = policy {
            key.chain = Some(self.chains.iter().find_map(|(&id, chain)| {
                #[cfg(test)]
                super::grouped_move_work::count("existing chain slots", 1);
                chain.same_policies(policy).then_some(id)
            })?);
        }
        self.groups.iter().find_map(|(&id, group)| {
            #[cfg(test)]
            super::grouped_move_work::count("existing group slots", 1);
            (group.key == *key).then_some(id)
        })
    }

    /// Look up (or create) the group for a key, returning its id.
    fn group_for(&mut self, key: GroupKey) -> usize {
        for (&id, group) in &self.groups {
            #[cfg(test)]
            super::grouped_move_work::count("group key comparisons", 1);
            if group.key == key {
                return id;
            }
        }
        #[cfg(test)]
        super::grouped_move_work::count("group keys added", 1);
        let id = self.next_group;
        self.next_group = id.checked_add(1).expect("group ID space exhausted");
        self.groups.insert(
            id,
            RegisteredGroup {
                key,
                published: false,
            },
        );
        id
    }

    /// A registered peer's membership, if any.
    pub(super) fn membership(&self, peer: PeerId) -> Option<&GroupMembership> {
        self.members.get(&peer)
    }

    pub(super) fn group_key(&self, id: usize) -> Option<&GroupKey> {
        self.groups.get(&id).map(|group| &group.key)
    }

    /// Waiting registrations compare the table's profile through its last
    /// retirement page, even after its policy left the intern registry.
    pub(super) fn finish_group_retirement(&mut self, gid: usize) {
        let Some(chain) = self.group_key(gid).and_then(|key| key.chain) else {
            return;
        };
        if !self.chains.contains_key(&chain) {
            self.groups.remove(&gid);
        } else if let Some(owner) = &mut self.optional_chain_owner
            && owner.chain == chain
            && owner.gid != gid
        {
            // The last sweep excluded this profile while the table drained.
            // It is reusable now, but the sole owner can leave before another sweep.
            owner.other_groups.push(gid);
        }
    }
}

/// A regrouped member's previously-advertised view, held until its
/// one-shot resync diff succeeds (design §4): the unicast table plus —
/// for a member whose VPN state is group-owned — the VPN view.
#[derive(Debug, Default)]
pub(in crate::manager) struct RegroupBaseline {
    pub(in crate::manager) unicast: FastMap<(Prefix, u32), Route>,
    pub(in crate::manager) next_hop_overrides: FastMap<(Prefix, u32), NextHopAction>,
    pub(in crate::manager) vpn: FastMap<VpnRouteKey, VpnRibRoute>,
}

/// Preserve existing wire values on overlap without growing a populated bucket
/// array. Both input maps remain owned by the actor throughout the move.
pub(in crate::manager) fn ensure_map_capacity_with_checkpoint<
    K: Eq + std::hash::Hash,
    V,
    S: std::hash::BuildHasher + Default,
>(
    base: &mut std::collections::HashMap<K, V, S>,
    capacity: usize,
    checkpoint: &mut impl FnMut(),
) {
    if capacity > base.capacity() {
        checkpoint();
        let mut replacement =
            std::collections::HashMap::with_capacity_and_hasher(capacity, S::default());
        let mut entries = std::mem::take(base).into_iter();
        for (key, value) in entries.by_ref() {
            checkpoint();
            replacement.insert(key, value);
            checkpoint();
        }
        checkpoint();
        drop(entries);
        checkpoint();
        *base = replacement;
    }
}

fn merge_owned_maps<K: Eq + std::hash::Hash, V, S: std::hash::BuildHasher + Default>(
    base: &mut std::collections::HashMap<K, V, S>,
    prior: std::collections::HashMap<K, V, S>,
    checkpoint: &mut impl FnMut(),
) {
    ensure_map_capacity_with_checkpoint(base, base.len().saturating_add(prior.len()), checkpoint);
    let mut entries = prior.into_iter();
    for (key, value) in entries.by_ref() {
        checkpoint();
        drop(base.insert(key, value));
        checkpoint();
    }
    checkpoint();
    drop(entries);
    checkpoint();
}

impl RegroupBaseline {
    /// Keep the withdrawal duty without suppressing equal announcements.
    /// VPN may still need its own baseline for the next resync.
    pub(in crate::manager) fn move_unicast_to_extras(
        &mut self,
        extras: &mut ExtraWithdraws,
        mut checkpoint: impl FnMut(bool),
    ) {
        crate::adj_rib_out::release_hash_map(&mut self.next_hop_overrides, &mut || {
            checkpoint(false);
        });
        let mut keys = std::mem::take(&mut self.unicast).into_keys();
        extras
            .unicast
            .extend(keys.by_ref().inspect(|_| checkpoint(false)));
        checkpoint(true);
        drop(keys);
        checkpoint(true);
    }

    fn merge_prior(&mut self, prior: Self, checkpoint: &mut impl FnMut()) {
        // An absent override means the prior wire used the stored next hop.
        // On overlap that None must replace a newer speculative override too.
        for key in prior.unicast.keys() {
            checkpoint();
            self.next_hop_overrides.remove(key);
        }
        merge_owned_maps(
            &mut self.next_hop_overrides,
            prior.next_hop_overrides,
            checkpoint,
        );
        merge_owned_maps(&mut self.unicast, prior.unicast, checkpoint);
        merge_owned_maps(&mut self.vpn, prior.vpn, checkpoint);
    }

    pub(in crate::manager) fn retire_with(
        &mut self,
        checkpoint: &mut impl crate::adj_rib_out::RetirementCheckpoint,
    ) {
        crate::adj_rib_out::release_hash_map(&mut self.unicast, checkpoint);
        crate::adj_rib_out::release_hash_map(&mut self.next_hop_overrides, checkpoint);
        crate::adj_rib_out::release_hash_map(&mut self.vpn, checkpoint);
    }
}

/// Candidate withdrawal keys carried across a dirty regroup. The member's
/// actual admitted-key proof bounds which candidates may reach the wire.
#[derive(Debug, Default)]
pub(in crate::manager) struct ExtraWithdraws {
    pub(in crate::manager) unicast: HashSet<(Prefix, u32)>,
    pub(in crate::manager) vpn: HashSet<VpnRouteKey>,
}

/// The RFC 7947 suppression targets a staged key's control communities can
/// name: target ASNs (`0:X`, `RS:0:X`, which also covers `0:RS` by the
/// route server's ASN) and whether the announce-to-none large form
/// (`RS:0:0`) is present. A superset over route-server ASNs.
#[derive(Debug, Clone, Default)]
pub(in crate::manager) struct RsTargets {
    asns: smallvec::SmallVec<[u32; 2]>,
    all: bool,
}

impl RsTargets {
    /// Add the ASNs these control communities name to the sorted, deduped
    /// set (`0:X`, `RS:0:X`), and the announce-to-none flag (`RS:0:0`).
    /// Sorting once keeps a route with thousands of distinct targets
    /// linear-logarithmic rather than quadratic.
    fn record(&mut self, communities: &[u32], large: &[LargeCommunity]) {
        self.asns.extend(
            communities
                .iter()
                .filter(|&&community| community >> 16 == 0)
                .map(|&community| community & 0xFFFF),
        );
        for lc in large.iter().filter(|lc| lc.local_data1 == 0) {
            if lc.local_data2 == 0 {
                self.all = true;
            } else {
                self.asns.push(lc.local_data2);
            }
        }
        self.asns.sort_unstable();
        self.asns.dedup();
    }

    /// Whether a member with `(rs_asn, member_asn)` can be suppressed here.
    fn names(&self, (rs_asn, member_asn): (u32, u32)) -> bool {
        self.all
            || self.asns.binary_search(&member_asn).is_ok()
            || self.asns.binary_search(&rs_asn).is_ok()
    }
}

/// One member's wire change at one key of a shared group move.
enum SlotChange {
    Same,
    Announce(Box<(Route, Option<NextHopAction>)>),
    Withdraw,
}

/// Proof available before the first controlled member takes the index.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RsIndexProof {
    /// The prestage fence sealed it. A later write invalidates the proof.
    Sealed,
    /// A paced founder or policy reload built it with its pages. Staging
    /// maintains it until the first controlled join, even while a writer or
    /// a full replay queue waits.
    Founder,
}

/// The group-owned staged outbound table (design §2): the unicast
/// portion of an [`AdjRibOut`] reused as substrate, plus the group's
/// membership/dirty bookkeeping and the group-uniform staging inputs
/// snapshot. One instance per non-empty group; dropped when the last
/// member leaves.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the group-uniform snapshot IS a set of independent staging \
              predicates, mirroring the GroupKey fingerprint they derive from"
)]
pub(in crate::manager) struct GroupRibOut {
    /// Post-policy staged routes, source peer preserved (needed by the
    /// source-flip matrix). Only the unicast maps of the substrate are
    /// used. This IS the equality-suppression baseline: `routes_equal`
    /// runs once per group against it.
    pub(in crate::manager) table: AdjRibOut,
    /// Non-owning older universe; removed keys stay unadmitted and new OLD
    /// keys use charged sparse additions. Storage lives only in the ledger.
    recovery_snapshot: Option<admitted_recovery::SnapshotHandle>,
    /// The hinted pool still names exactly the group's unicast keys and slots.
    recovery_keys_current: bool,
    /// Received RTC/reflection input beside the single post-policy EVPN body.
    pub(in crate::manager) evpn_inputs: FastMap<rustbgpd_wire::EvpnRouteKey, EvpnGroupInput>,
    pub(in crate::manager) evpn_policy_denied:
        FastMap<rustbgpd_wire::EvpnRouteKey, VpnDenialRecord>,
    /// Captured pre-policy SOURCE attributes per staged entry for a policy
    /// that can modify source-control communities (entries only for sources
    /// carrying communities; the `Arc` is shared with the Adj-RIB-In/Loc-RIB
    /// copy). RFC 7947 replay decisions for such groups read these, never the
    /// staged route: policy may have stripped a control community (deciding
    /// post-policy leaks a source-prohibited route) or added one (spurious
    /// steering). Proven passthrough groups leave this map empty.
    source_attrs: PolicyRows<(Prefix, u32), Arc<AttrSet>>,
    /// Group-uniform proof that export policy preserves the standard and
    /// large communities used by RFC 7947 control. Such groups derive the
    /// control input from their staged route and keep `source_attrs` empty.
    source_control_passthrough: bool,
    /// Captured pre-policy SOURCE attributes per staged VPN entry whose export
    /// policy modified extended communities (RFC 4684 RT-Constrain gates on
    /// received Route Targets, matching the per-peer path). Stored sparsely:
    /// absent when `vpn_rt_passthrough` is true or when a row's staged
    /// extended communities equal its received extended communities, sharing
    /// the Loc-RIB `Arc<AttrSet>`.
    vpn_source_attrs: ShardedMap<VpnRouteKey, Arc<AttrSet>>,
    /// Group-uniform proof that `vpn_source_attrs` is unneeded: either the
    /// group did not negotiate RT-Constrain (every member passes `filter = None`)
    /// or its export policy preserves extended communities. Such groups leave
    /// `vpn_source_attrs` empty and emit no source-RT-only deltas.
    vpn_rt_passthrough: bool,
    /// Staged-entry count per source peer — O(1) per-member advertised
    /// count synthesis (`len − own`), one slot per staged family
    /// (v4-unicast, v6-unicast, vpnv4, vpnv6) for the BMP stat-17
    /// family counts.
    source_counts: AddrMap<PeerId, [usize; 4]>,
    /// Refused slots otherwise visible to each member, in the same family order.
    /// Keep zero rows while refusals remain: staging can make them visible again.
    visible_rejections: AddrMap<PeerId, [usize; 4]>,
    /// Running column sums of `source_counts`, so a per-family count stays
    /// O(1) instead of walking every source. Maintained at the only two
    /// sites that move a slot.
    family_totals: [usize; 4],
    /// Keys withdrawn from the table since the first member went dirty, and
    /// keys whose withdrawal a selection hold keeps from a member without a
    /// record of what it was sent. One of the latter can still be in the
    /// table if route-server control hides its row from that member. Empty
    /// (and unmaintained) while no member is dirty. A dirty member's resync
    /// intersects candidates with its actually admitted keys and withdraws
    /// only those that this member no longer retains.
    pub(in crate::manager) tombstones: HashSet<(Prefix, u32)>,
    /// VPN sibling of `tombstones` (`path_id` fixed at 0).
    pub(in crate::manager) vpn_tombstones: HashSet<VpnRouteKey>,
    pub(in crate::manager) members: HashSet<PeerId>,
    pub(in crate::manager) dirty_members: HashSet<PeerId>,
    /// The number of each denial that the table had when its first client
    /// joined: `Denial::number` is zero there. No other table has it.
    installed_denials: u64,
    /// Whether the table has such a denial that is not numbered yet, by
    /// family (IPv4, IPv6).
    unnumbered_denials: [bool; 2],
    /// How many passes ended a denial here. A path that another table still
    /// denies under the same number is then a new denial for the clients that
    /// move there.
    denials_ended: u64,
    /// No denial of the family has a higher number.
    newest_denial: [u64; 2],
    /// Persistent group-verdict export-policy denials with the denying
    /// policy's label for join-time counter replay, keyed by prefix so
    /// a scoped per-member query probes the pass's staged set instead
    /// of scanning the whole residue. The stored target is always
    /// [`GROUP_FILTERED_PLACEHOLDER`] (every record funnels through
    /// [`Self::record_policy_filtered`] from the group walk), so only
    /// the varying key parts — `(source_peer, path_id)` — are kept;
    /// readers restamp the concrete member. Inner maps are never left
    /// empty ([`Self::record_policy_filtered`] removes whole prefixes),
    /// so outer emptiness remains "no denials". In prefix order, so that a
    /// scan can go on behind a prefix whatever happened to the table.
    policy_filtered: BTreeMap<Prefix, GroupDenials>,
    /// Totals of `policy_filtered` by source and label.
    denial_counts: policy_rows::DenialCounts,
    /// Default-Permit label for every staged unicast and VPN entry.
    /// Export-chain identity is group-uniform and immutable, and a chain
    /// Permit is always attributed to the shared chain sentinel, so retaining
    /// this once per group replaces two route-keyed label maps.
    permit_policy_label: Option<PolicyLabel>,
    /// Persistent group-verdict VPN export-policy denials: denied key →
    /// (source peer, denying policy label, the denied route's extended
    /// communities). The per-peer VPN path keeps no denial *records*
    /// (unlike unicast `policy_filtered` — VPN has no denied-routes
    /// query), but it DOES record a deny eval per denied key at every
    /// staging pass, so join-time counter replay needs this residue for
    /// parity. The extended communities let an RTC member's replay skip
    /// denials its Φ would have RT-gated before the eval (the per-peer
    /// path's RT gate precedes the policy evaluation).
    vpn_policy_denied: ShardedMap<VpnRouteKey, VpnDenialRecord>,
    /// Persistent RFC 9234 denial residue for join/resync diagnostics.
    otc_blocked: OtcBlocked,
    /// Per-member advertised VPN counts `[vpnv4, vpnv6]`, maintained
    /// ONLY for RTC-negotiated groups (Φ makes the counts non-derivable
    /// from `source_counts`; design §2.4) at the emit seams: staging
    /// emit, membership delta, join, and resync recompute-by-walk. A
    /// dirty window may drift them; the member's resync recompute
    /// restores exactness. Non-RTC groups keep the O(1) synthesis.
    pub(in crate::manager) vpn_member_counts: AddrMap<PeerId, [i64; 2]>,
    /// ADR-0126 Decision 3 exception lane: the per-prefix runner-up
    /// sidecar of a per-client-best group. Populated only where a
    /// distinct-source permitted runner-up exists — O(overlapped
    /// prefixes), never per member — and recomputed alongside the
    /// winner on every staging of the prefix. Always empty for plain
    /// groups.
    runner_up: PolicyRows<Prefix, RunnerUp>,
    /// Ranked alternatives for member-specific control-community selection and
    /// diagnostics. A marked diagnostic row can never occupy an advertised slot.
    rs_fallback: PolicyRows<Prefix, RsFallback>,
    /// RFC 7947 control contexts `(rs_asn, member_asn)` of the members that
    /// enforce control communities.
    rs_members: AddrMap<PeerId, (u32, u32)>,
    /// Staged keys where an rs-control member's wire slot
    /// ([`Self::adv_entry_post_backstop_for`]) may differ from `adv(m)`: a
    /// winner or lane entry with a suppression-form community, or a
    /// fallback list. Maintained while `rs_members` is non-empty and for a
    /// transparent paced PCB group awaiting its first controlled member.
    rs_tagged: PolicyRows<(Prefix, u32), RsTargets>,
    /// [`Self::rs_tagged`] keys by the ASN their targets name, so seeding a
    /// joining member resolves only the keys that can name it.
    rs_named: PolicyRows<u32, PolicyRows<(Prefix, u32), ()>>,
    /// [`Self::rs_tagged`] keys carrying the announce-to-none large form.
    rs_all: PolicyRows<(Prefix, u32), ()>,
    /// Per rs-control member, the per-family `[v4, v6]` difference between
    /// its wire slots and `adv(m)` over `rs_tagged`: the correction the O(1)
    /// count synthesis adds for that member.
    rs_count_adjust: AddrMap<PeerId, [i64; 2]>,
    rs_index_proof: Option<RsIndexProof>,
    /// ADR-0126 Decision 4 count residue: per-winner-source lane-entry
    /// counts `[v4, v6]` — how many lane entries currently substitute
    /// for member m (m receives the runner-up exactly where it sourced
    /// the winner). The derived-count synthesis
    /// (`advertised_count_for` / `family_counts_for`) reads its
    /// `+lane` term from this map; `source_counts` is keyed by
    /// staged-entry source and cannot express it. Maintained entirely
    /// by [`Self::apply_lane`], zeroed rows dropped (the
    /// `inc_source`/`dec_source` hygiene). Always empty for plain
    /// groups.
    pub(in crate::manager) lane_counts: AddrMap<PeerId, [usize; 2]>,
    /// A discarded preparation must not report its private evaluations.
    pub(in crate::manager) pending_eval_errors: GroupEvalErrors,
    // Group-uniform staging inputs, snapshot at group creation from the
    // first member (all members are key-equal by construction; a key
    // change moves peers to a different group, so these never mutate).
    pub(in crate::manager) export_chain: Option<PolicyChain>,
    /// The dataset generations that every row has been evaluated under, in
    /// the order of the chain's slots. A publication leaves them behind until
    /// the re-evaluation that follows it. The rows of a held family can be
    /// older until its release has evaluated them all.
    dataset_generations: Box<[u64]>,
    pub(in crate::manager) is_ebgp: bool,
    /// RFC 1997 `NO_EXPORT` egress enforcement — group-uniform (in the
    /// [`GroupKey`]).
    pub(in crate::manager) interpret_rfc1997: Rfc1997Export,
    pub(in crate::manager) is_rr_client: bool,
    pub(in crate::manager) local_role: Option<BgpRole>,
    pub(in crate::manager) sendable: Vec<(Afi, Safi)>,
    /// G1 prepares recovery without activating EVPN grouping. G2 must enable
    /// this only with its authoritative group table and received-RT metadata.
    owns_evpn: bool,
    /// Manager-unique revision of the paired EVPN route and received-input table.
    pub(in crate::manager) evpn_table_stamp: u64,
    pub(in crate::manager) llgr: Vec<(Afi, Safi)>,
    /// ADR-0126 per-client best. The shared walk stages a winner and a
    /// distinct-source runner-up that pass policy and OTC for the group's role.
    pub(in crate::manager) per_client_best: bool,
    /// Keys whose staged entry, next-hop override, source-control input,
    /// runner-up or ranked fallback list changed since a prestaged transition
    /// inventory began walking this group; `None` while no such inventory
    /// tracks it. The table writers ([`Self::apply_delta`],
    /// [`Self::commit_rs_transitions`]) and the staging commit's lane writes
    /// record the pre-write slab handle on first touch, even across slot
    /// reuse. Only a per-client-best group writes lanes, for every prefix it
    /// stages, and the clean transition never tracks one.
    pub(in crate::manager) inventory_log: Option<policy_transition::InventoryLog>,
    /// The log is of a reload comparison, which copies the numbers of the
    /// denied paths: it also takes a prefix whose denied paths change.
    pub(in crate::manager) logs_denials: bool,
    /// Unicast keys whose staged row at path ID zero or source-control
    /// input changed since the join cohorts replaying this table last
    /// looked; `None` while no cohort holds resolved rows of it. Both table
    /// writers record here; shared rows never read a runner-up.
    pub(in crate::manager) cohort_writes: Option<CohortWrites>,
}

/// The last [`Self::LIMIT`] keys written, oldest first, and how many were
/// written before them. A page remembers the count it was resolved at.
#[derive(Default)]
pub(in crate::manager) struct CohortWrites {
    keys: VecDeque<Prefix>,
    dropped: u64,
}

impl CohortWrites {
    /// A page looks up at most this many keys when it is sent.
    const LIMIT: usize = 1024;

    fn note(&mut self, prefix: Prefix) {
        if self.keys.len() == Self::LIMIT {
            self.keys.pop_front();
            self.dropped += 1;
        }
        self.keys.push_back(prefix);
    }

    pub(in crate::manager) fn count(&self) -> u64 {
        self.dropped + self.keys.len() as u64
    }

    /// Whether one of `prefixes` may have been written since the count was
    /// `seen`.
    pub(in crate::manager) fn touched(&self, seen: u64, prefixes: &HashSet<Prefix>) -> bool {
        let new = self.count().checked_sub(seen);
        new.and_then(|new| usize::try_from(new).ok())
            .filter(|new| *new <= self.keys.len())
            .is_none_or(|new| {
                let mut keys = self.keys.iter().rev().take(new);
                keys.any(|prefix| prefixes.contains(prefix))
            })
    }
}

/// Placeholder target for group-level policy-denial records; restamped
/// with the concrete member at emit time. `LOCAL_PEER` can never be an
/// outbound target.
const GROUP_FILTERED_PLACEHOLDER: PeerId = LOCAL_PEER;

/// The denied paths of a table whose clients have left.
pub(in crate::manager) struct NumberedDenials {
    paths: BTreeMap<Prefix, GroupDenials>,
    /// `GroupRibOut::installed_denials`.
    pub(in crate::manager) installed: u64,
    /// The paths of a prefix that a page frees in part.
    retiring: Option<RetiringDenials>,
}

impl NumberedDenials {
    pub(in crate::manager) fn number(&self, prefix: &Prefix, path: &(PeerId, u32)) -> Option<u64> {
        let denial = self.paths.get(prefix)?.get(path)?;
        Some(denial.number_or(self.installed))
    }

    pub(in crate::manager) fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// How many denied paths are left.
    #[cfg(test)]
    pub(in crate::manager) fn len(&self) -> usize {
        let retiring = self.retiring.as_ref().map_or(0, ExactSizeIterator::len);
        self.paths.values().map(GroupDenials::len).sum::<usize>() + retiring
    }

    /// Free one page of prefixes, and of the paths of those that have several.
    /// `true` if none is left.
    pub(in crate::manager) fn release_page(&mut self) -> bool {
        let mut budget = crate::loc_rib::registration_page_rows();
        loop {
            if !crate::adj_rib_out::retire_owned_iter(&mut self.retiring, &mut budget, &mut || {}) {
                return false;
            }
            if self.paths.is_empty() {
                return true;
            }
            if budget == 0 {
                return false;
            }
            budget -= 1;
            let (_, paths) = self.paths.pop_first().expect("not empty");
            if paths.len() > 1 {
                self.retiring = Some(paths.into_iter());
            }
        }
    }
}

/// Group-table capacities and a start time, read only while the bench
/// `map_growth` trace target is enabled.
#[cfg(feature = "bench-internals")]
type TableGrowthObservation = Option<([usize; 3], std::time::Instant)>;

#[cfg(feature = "bench-internals")]
pub(in crate::manager) fn table_growth_observation(table: &AdjRibOut) -> TableGrowthObservation {
    tracing::enabled!(target: "rustbgpd_rib::map_growth", tracing::Level::TRACE)
        .then(|| (table.bench_unicast_capacities(), std::time::Instant::now()))
}

/// Report each group-table store whose capacity changed since `observation`.
/// `site` names the write that grew it.
#[cfg(feature = "bench-internals")]
pub(in crate::manager) fn observe_table_growth(
    table: &AdjRibOut,
    site: &'static str,
    observation: TableGrowthObservation,
) {
    let Some((before, started)) = observation else {
        return;
    };
    let after = table.bench_unicast_capacities();
    for ((map, before), after) in ["group_slab", "group_prefix_trie", "group_self_next_hop"]
        .into_iter()
        .zip(before)
        .zip(after)
    {
        if before != after {
            tracing::trace!(target: "rustbgpd_rib::map_growth", map, site, before, after,
                entries = table.len(), elapsed_us = started.elapsed().as_micros(),
                "update-group map capacity changed");
        }
    }
}

/// The published generation of each dataset that `chain` reads.
fn dataset_generations(chain: Option<&PolicyChain>) -> Box<[u64]> {
    chain
        .into_iter()
        .flat_map(|chain| chain.compiled().referenced_datasets())
        .map(|slot| slot.handle.pin().generation)
        .collect()
}

impl GroupRibOut {
    /// Without swap identities any dataset the group reads may have changed.
    pub(in crate::manager) fn reads_swapped_dataset(&self, swaps: Option<&[DatasetSwap]>) -> bool {
        self.export_chain.as_ref().is_some_and(|chain| {
            chain.compiled().referenced_datasets().any(|slot| {
                swaps.is_none_or(|swaps| swaps.iter().any(|swap| slot.name == *swap.handle.name()))
            })
        })
    }

    #[cfg(test)]
    pub(in crate::manager) fn recovery_snapshot_for_test(
        &self,
    ) -> Option<admitted_recovery::SnapshotHandle> {
        self.recovery_snapshot
    }

    /// Every unicast prefix a per-member residue query can return:
    /// export-policy denials, OTC-blocked winners, runner-up lane entries
    /// and RFC 7947 fallback lists. A grouped join scopes its inventory to these.
    pub(in crate::manager) fn residue_prefixes(&self) -> impl Iterator<Item = Prefix> + '_ {
        self.diagnostic_prefixes()
            .chain(self.runner_up.keys().copied())
            // An rs-control member's resolved slot (and its OTC verdict) can
            // be a fallback entry on a prefix with no lane.
            .chain(self.rs_fallback.keys().copied())
    }

    #[cfg(feature = "bench-internals")]
    pub(in crate::manager) fn bench_otc_storage_shape(&self) -> (usize, usize) {
        self.otc_blocked.storage_shape()
    }

    fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        use crate::adj_rib_out::release_hash_map;
        #[cfg(test)]
        super::slice_timing::record_work("group_table_retired_rows", self.table.len());
        #[cfg(test)]
        super::slice_timing::record_work("synchronous_group_retirements", 1);
        #[cfg(test)]
        let phase = crate::manager::grouped_move_work::enter("group table retirement");
        self.table.retire_with(checkpoint);
        #[cfg(test)]
        drop(phase);
        release_hash_map(&mut self.evpn_inputs, checkpoint);
        release_hash_map(&mut self.evpn_policy_denied, checkpoint);
        self.source_attrs
            .release_with(checkpoint, |row, _| drop(row));
        crate::adj_rib_out::release_sharded_map(&mut self.vpn_source_attrs, checkpoint);
        release_hash_map(&mut self.source_counts, checkpoint);
        release_hash_map(&mut self.visible_rejections, checkpoint);
        for (_, paths) in std::mem::take(&mut self.policy_filtered) {
            checkpoint();
            paths.release(checkpoint);
        }
        crate::adj_rib_out::release_sharded_map(&mut self.vpn_policy_denied, checkpoint);
        self.otc_blocked.retire_with(checkpoint);
        release_hash_map(&mut self.vpn_member_counts, checkpoint);
        self.runner_up.release(checkpoint);
        self.rs_fallback.release(checkpoint);
        release_hash_map(&mut self.rs_members, checkpoint);
        self.clear_rs_index(checkpoint);
        release_hash_map(&mut self.rs_count_adjust, checkpoint);
        release_hash_map(&mut self.lane_counts, checkpoint);
        for _ in self.tombstones.drain() {
            checkpoint();
        }
        for _ in self.vpn_tombstones.drain() {
            checkpoint();
        }
        for _ in self.members.drain() {
            checkpoint();
        }
        for _ in self.dirty_members.drain() {
            checkpoint();
        }
        checkpoint();
        drop(self.export_chain.take());
        checkpoint();
        if let Some(mut log) = self.inventory_log.take() {
            crate::adj_rib_out::release_sharded_map(&mut log, checkpoint);
        }
        checkpoint();
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one constructor snapshots every group-uniform staging input; \
                  the bools are the GroupKey's independent staging predicates"
    )]
    fn new(
        export_chain: Option<PolicyChain>,
        is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        is_rr_client: bool,
        local_role: Option<BgpRole>,
        sendable: Vec<(Afi, Safi)>,
        llgr: Vec<(Afi, Safi)>,
        per_client_best: bool,
        capacity: usize,
    ) -> Self {
        let source_control_passthrough = export_chain
            .as_ref()
            .is_none_or(|chain| !chain.modifies_source_control_communities());
        let vpn_rt_passthrough = !sendable.contains(&(Afi::Ipv4, Safi::RtConstrain))
            || export_chain
                .as_ref()
                .is_none_or(|chain| !chain.modifies_extended_communities());
        let permit_policy_label = export_chain
            .as_ref()
            .filter(|chain| !chain.policies.is_empty())
            .map(|_| chain_default_permit_label());
        let dataset_generations = dataset_generations(export_chain.as_ref());
        Self {
            table: AdjRibOut::with_capacity(GROUP_FILTERED_PLACEHOLDER, capacity)
                .with_vpn_key_log(),
            recovery_snapshot: None,
            recovery_keys_current: false,
            evpn_inputs: FastMap::default(),
            evpn_policy_denied: FastMap::default(),
            source_attrs: PolicyRows::default(),
            source_control_passthrough,
            vpn_source_attrs: ShardedMap::default(),
            vpn_rt_passthrough,
            source_counts: AddrMap::default(),
            visible_rejections: AddrMap::default(),
            family_totals: [0; 4],
            tombstones: HashSet::new(),
            vpn_tombstones: HashSet::new(),
            members: HashSet::new(),
            dirty_members: HashSet::new(),
            installed_denials: 0,
            unnumbered_denials: [false; 2],
            denials_ended: 0,
            newest_denial: [0; 2],
            policy_filtered: BTreeMap::new(),
            denial_counts: policy_rows::DenialCounts::default(),
            permit_policy_label,
            vpn_policy_denied: ShardedMap::default(),
            otc_blocked: OtcBlocked::Ordinary(FastMap::default()),
            vpn_member_counts: AddrMap::default(),
            runner_up: PolicyRows::default(),
            rs_fallback: PolicyRows::default(),
            rs_members: AddrMap::default(),
            rs_tagged: PolicyRows::default(),
            rs_named: PolicyRows::default(),
            rs_all: PolicyRows::default(),
            rs_count_adjust: AddrMap::default(),
            lane_counts: AddrMap::default(),
            pending_eval_errors: GroupEvalErrors::default(),
            export_chain,
            dataset_generations,
            is_ebgp,
            interpret_rfc1997,
            is_rr_client,
            local_role,
            sendable,
            owns_evpn: false,
            evpn_table_stamp: 0,
            llgr,
            per_client_best,
            inventory_log: None,
            logs_denials: false,
            cohort_writes: None,
            rs_index_proof: None,
        }
    }

    /// Whether this group stages VPN routes: `VPNv4` or `VPNv6`
    /// sendable. RTC-negotiated groups stage too (v2 slice 2) — the RFC
    /// 4684 filter `Φ_m` is applied per member at emit by the RT-pass
    /// matrix, never at staging. Group-uniform — the input is in the
    /// [`GroupKey`].
    pub(in crate::manager) fn stages_vpn(&self) -> bool {
        self.sendable.iter().any(|&(_, safi)| safi == Safi::MplsVpn)
    }

    /// Whether this group's members negotiated RT-Constrain — filter
    /// *presence* is group-uniform (`rtc_negotiated` is in the key), so
    /// this decides between the per-member RT-pass emit + maintained
    /// counters (RTC) and the shared unfiltered emit + O(1) count
    /// synthesis (non-RTC).
    pub(in crate::manager) fn rtc_negotiated(&self) -> bool {
        self.sendable.contains(&(Afi::Ipv4, Safi::RtConstrain))
    }

    /// RTC EVPN keeps its private projection until OLD membership capture
    /// and separate RTC qualification are implemented.
    pub(in crate::manager) fn owns_evpn_routes(&self) -> bool {
        self.owns_evpn && !self.rtc_negotiated()
    }

    #[cfg(test)]
    pub(in crate::manager) fn set_evpn_ownership_for_test(&mut self, enabled: bool) {
        self.owns_evpn = enabled;
    }

    fn record_otc_blocked<S: std::hash::BuildHasher>(
        &mut self,
        prefixes: &HashSet<Prefix, S>,
        blocked: &[Route],
        checkpoint: &mut impl FnMut(),
    ) {
        if !self.otc_blocked.is_empty() {
            for prefix in prefixes {
                checkpoint();
                match &mut self.otc_blocked {
                    OtcBlocked::Ordinary(map) => map.remove(prefix),
                    OtcBlocked::Optional(map) => map.remove(prefix),
                };
            }
        }
        if let OtcBlocked::Ordinary(map) = &mut self.otc_blocked {
            let capacity = map.len().saturating_add(blocked.len());
            ensure_map_capacity_with_checkpoint(map, capacity, checkpoint);
        }
        for route in blocked {
            checkpoint();
            // Both staging paths record at most one path-0 winner per scoped prefix.
            debug_assert_eq!(route.path_id, 0);
            debug_assert!(prefixes.contains(&route.prefix));
            let prior = match &mut self.otc_blocked {
                OtcBlocked::Ordinary(map) => map.insert(route.prefix, route.clone()),
                OtcBlocked::Optional(map) => map.insert(route.prefix, route.clone()),
            };
            debug_assert!(prior.is_none());
        }
    }

    #[cfg(test)]
    pub(in crate::manager) fn otc_blocked_for_member(
        &self,
        member: PeerId,
        prefixes: Option<&HashSet<Prefix>>,
    ) -> Vec<Route> {
        self.otc_blocked_for_member_with_checkpoint(member, None, prefixes, &mut || {})
    }

    /// The first otherwise-permitted path for each member supplies its OTC
    /// diagnostic, even when another path occupies its advertised slot.
    pub(in crate::manager) fn otc_blocked_for_member_with_checkpoint(
        &self,
        member: PeerId,
        rs_control: Option<(u32, u32)>,
        prefixes: Option<&HashSet<Prefix>>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<Route> {
        let diagnostic = |head: &Route| {
            let list = self
                .per_client_best
                .then(|| self.rs_fallback.get(&head.prefix))
                .flatten();
            let Some(list) = list else {
                return (head.peer != member).then(|| head.clone());
            };
            if list.diagnostic_head == release_fallback::DiagnosticHead::Marked
                && head.peer != member
            {
                return Some(head.clone());
            }
            if list.diagnostic_head == release_fallback::DiagnosticHead::Winner {
                let winner = self.table.get(&head.prefix, 0)?;
                let (communities, large) = self.source_control((head.prefix, 0));
                if winner.peer != member
                    && !super::distribution::rs_control::rs_control_suppressed(
                        communities,
                        large,
                        rs_control,
                    )
                {
                    return None;
                }
            }
            let first = list.first_before_otc(member, rs_control)?;
            list.blocks(first).then(|| first.route.clone())
        };
        match prefixes {
            Some(scope) if scope.len() <= self.otc_blocked.capacity() => scope
                .iter()
                .inspect(|_| checkpoint())
                .filter_map(|prefix| self.otc_blocked.get(prefix))
                .filter_map(diagnostic)
                .collect(),
            _ => self
                .otc_blocked
                .values()
                .inspect(|_| checkpoint())
                .filter(|route| prefixes.is_none_or(|scope| scope.contains(&route.prefix)))
                .filter_map(diagnostic)
                .collect(),
        }
    }

    fn count_slot(prefix: &Prefix) -> usize {
        match prefix {
            Prefix::V4(_) => 0,
            Prefix::V6(_) => 1,
        }
    }

    fn vpn_count_slot(key: &VpnRouteKey) -> usize {
        match key.prefix.family() {
            VpnAddressFamily::V4 => 2,
            VpnAddressFamily::V6 => 3,
        }
    }

    fn dec_source_slot(&mut self, peer: PeerId, slot: usize) {
        let Some(counts) = self.source_counts.get_mut(&peer) else {
            return;
        };
        let decremented = counts[slot] > 0;
        if decremented {
            counts[slot] -= 1;
        }
        let empty = counts.iter().all(|&n| n == 0);
        if decremented {
            self.family_totals[slot] -= 1;
        }
        if empty {
            self.source_counts.remove(&peer);
        }
    }

    fn inc_source_slot(&mut self, peer: PeerId, slot: usize) {
        self.source_counts.entry(peer).or_default()[slot] += 1;
        self.family_totals[slot] += 1;
    }

    fn dec_source(&mut self, peer: PeerId, prefix: &Prefix) {
        self.dec_source_slot(peer, Self::count_slot(prefix));
    }

    fn inc_source(&mut self, peer: PeerId, prefix: &Prefix) {
        self.inc_source_slot(peer, Self::count_slot(prefix));
    }

    fn insert_source_attrs(&mut self, key: (Prefix, u32), attrs: &Arc<AttrSet>) {
        #[cfg(feature = "bench-internals")]
        let observation = match &self.source_attrs {
            PolicyRows::Sharded(map) if tracing::enabled!(target: "rustbgpd_rib::map_growth", tracing::Level::TRACE) => {
                Some((map.capacity(), std::time::Instant::now()))
            }
            _ => None,
        };
        self.source_attrs.insert(key, Arc::clone(attrs));
        #[cfg(test)]
        super::slice_timing::record_work("group_source_writes", 1);
        #[cfg(feature = "bench-internals")]
        if let (Some((before, started)), PolicyRows::Sharded(map)) =
            (observation, &self.source_attrs)
        {
            let after = map.capacity();
            if after != before {
                tracing::trace!(target: "rustbgpd_rib::map_growth", map = "source_attrs", before, after,
                    entries = self.source_attrs.len(), elapsed_us = started.elapsed().as_micros(),
                    "update-group map capacity changed");
            }
        }
    }

    /// Record a write about to change what [`Self::inventory_log`] tracks at
    /// `key`. The first one keeps the slab handle from before all of them.
    /// The control index reads the same rows, so it is no longer exact.
    fn log_inventory_write(&mut self, key: (Prefix, u32)) {
        self.rs_index_proof = None;
        if let Some(log) = &mut self.inventory_log {
            log.get_or_insert_with(key, || self.table.handle(&key.0, key.1));
        }
    }

    /// Commit one staged delta into the group table, keeping the
    /// source-count and next-hop-override residue in sync.
    fn apply_delta(&mut self, delta: &GroupDelta) {
        // Only insertions and removals invalidate the pool's inverse positions.
        // Attribute edits and source flips keep the same key and slot; capture
        // subtracts today's sources, never a previous member's exclusions.
        let key = (delta.prefix, delta.path_id);
        self.log_inventory_write(key);
        if delta.path_id == 0
            && let Some(writes) = &mut self.cohort_writes
        {
            writes.note(delta.prefix);
        }
        if let Some((route, nh)) = &delta.new {
            debug_assert_eq!(
                delta.policy_label.as_deref(),
                self.permit_policy_label.as_deref(),
                "staged Permit attribution must match the immutable chain default"
            );
            if !self.source_control_passthrough {
                match &delta.source_attrs {
                    Some(attrs) => {
                        self.insert_source_attrs(key, attrs);
                    }
                    None => {
                        self.source_attrs.remove(&key);
                    }
                }
            }
            #[cfg(feature = "bench-internals")]
            let observation = table_growth_observation(&self.table);
            let old_peer = self
                .table
                .insert_with_next_hop(route.clone(), nh.clone(), &mut || {});
            self.table.set_local_export_source(key, delta.local_source);
            #[cfg(feature = "bench-internals")]
            observe_table_growth(&self.table, "commit", observation);
            if old_peer != Some(route.peer) {
                if let Some(old_peer) = old_peer {
                    self.dec_source(old_peer, &delta.prefix);
                } else {
                    self.recovery_keys_current = false;
                }
                self.inc_source(route.peer, &delta.prefix);
            }
        } else {
            if let Some(old_peer) = self
                .table
                .withdraw_returning_peer(&delta.prefix, delta.path_id)
            {
                self.recovery_keys_current = false;
                self.dec_source(old_peer, &delta.prefix);
            }
            if !self.source_control_passthrough {
                self.source_attrs.remove(&key);
            }
        }
    }

    /// Commit one recomputed exception-lane entry (ADR-0126 Decision
    /// 6: the lane is rebuilt from scratch every pass, so the commit
    /// is an unconditional replace-or-remove — equality suppression
    /// gates only the [`LaneDelta`] encoding, never the residue).
    /// Keeps `lane_counts` in sync: the incoming entry's winner-source
    /// row increments, the outgoing entry's decrements — so a
    /// winner-source flip under an unchanged runner-up moves the count
    /// even though no [`LaneDelta`] was encoded.
    fn apply_lane(&mut self, prefix: Prefix, entry: Option<RunnerUp>) {
        let slot = Self::count_slot(&prefix);
        let outgoing = match entry {
            Some(entry) => {
                self.lane_counts.entry(entry.winner_source).or_default()[slot] += 1;
                self.runner_up.insert(prefix, entry)
            }
            None => self.runner_up.remove(&prefix),
        };
        if let Some(old) = outgoing {
            let Some(counts) = self.lane_counts.get_mut(&old.winner_source) else {
                return;
            };
            counts[slot] = counts[slot].saturating_sub(1);
            if counts.iter().all(|&n| n == 0) {
                self.lane_counts.remove(&old.winner_source);
            }
        }
    }

    /// Received (pre-policy) extended communities for a staged VPN route, used
    /// by every RFC 4684 RT-Constrain reader on this group.
    pub(in crate::manager) fn vpn_rt_ecs<'a>(
        &'a self,
        route: &'a VpnRibRoute,
    ) -> &'a [rustbgpd_wire::ExtendedCommunity] {
        if self.vpn_rt_passthrough {
            return route.extended_communities();
        }
        self.vpn_source_attrs.get(&route.nlri.key()).map_or_else(
            || route.extended_communities(),
            |attrs| attrs.extended_communities(),
        )
    }

    /// Commit one staged VPN delta into the group table's VPN maps,
    /// keeping the source counts, pre-policy RT attributes, and label residue
    /// in sync. The VPN sibling of [`Self::apply_delta`]; `path_id` fixed at 0.
    /// Return the displaced row for the members' prior visibility checks.
    fn apply_vpn_delta(&mut self, delta: &VpnGroupDelta) -> Option<VpnRibRoute> {
        let old = if let Some(route) = &delta.new {
            self.table.insert_vpn_with(route.clone(), Clone::clone)
        } else {
            self.table.take_vpn(&VpnRibRouteKey {
                nlri_key: delta.key,
                path_id: 0,
            })
        };
        let slot = Self::vpn_count_slot(&delta.key);
        if let Some(route) = &old {
            self.dec_source_slot(route.peer, slot);
        }
        if let Some(route) = &delta.new {
            debug_assert_eq!(
                delta.policy_label.as_deref(),
                self.permit_policy_label.as_deref(),
                "staged VPN Permit attribution must match the immutable chain default"
            );
            self.inc_source_slot(route.peer, slot);
            if !self.vpn_rt_passthrough {
                match &delta.new_source_attrs {
                    Some(attrs) if attrs.extended_communities() != route.extended_communities() => {
                        self.vpn_source_attrs.insert(delta.key, Arc::clone(attrs));
                    }
                    _ => {
                        self.vpn_source_attrs.remove(&delta.key);
                    }
                }
            }
        } else if !self.vpn_rt_passthrough {
            self.vpn_source_attrs.remove(&delta.key);
        }
        old
    }

    /// The next-hop-override flag staged for a table entry.
    pub(in crate::manager) fn nh_override(&self, key: (Prefix, u32)) -> Option<NextHopAction> {
        self.table.next_hop_override(&key.0, key.1).cloned()
    }

    pub(in crate::manager) fn nh_override_with_handle(
        &self,
        key: (Prefix, u32),
        handle: Option<u32>,
    ) -> Option<NextHopAction> {
        self.table
            .next_hop_override_with_handle(&key.0, key.1, handle)
            .cloned()
    }

    /// The members whose wire slot at `key` may differ from `adv(m)`, or
    /// `None` when none can: a member's slot only moves when its `adv(m)`
    /// entry (the staged winner, or the lane entry toward the winner's
    /// source) is suppressed toward it, which needs a suppression form
    /// naming its ASN or the route server's (`0:PEER`, `0:RS`,
    /// `RS:0:PEER`) or the announce-to-none large form (`RS:0:0`). A
    /// suppressible lane entry always comes with a fallback list, so a
    /// prefix without a suppressible winner or a fallback list needs none.
    fn rs_targets(&self, key: (Prefix, u32)) -> Option<RsTargets> {
        #[cfg(test)]
        super::slice_timing::record_work("pcb_rs_index_keys", 1);
        self.rs_targets_uncounted(key)
    }

    /// [`Self::rs_targets`] without the test work tally, for test-only checks.
    fn rs_targets_uncounted(&self, key: (Prefix, u32)) -> Option<RsTargets> {
        self.table.get(&key.0, key.1)?;
        let (communities, large) = self.source_control(key);
        let fallback = key.1 == 0 && self.rs_fallback.contains_key(&key.0);
        if !fallback && !payload::may_suppress(communities, large) {
            return None;
        }
        let mut targets = RsTargets::default();
        targets.record(communities, large);
        if key.1 == 0
            && let Some(entry) = self.runner_up.get(&key.0)
        {
            let (communities, large) = source_control_input(entry.source_attrs.as_ref());
            targets.record(communities, large);
        }
        Some(targets)
    }

    /// Record (or drop) `key`'s targets in [`Self::rs_tagged`] and its
    /// lookup indexes.
    fn set_rs_targets(&mut self, key: (Prefix, u32), targets: Option<RsTargets>) {
        if let Some(old) = self.rs_tagged.remove(&key) {
            for asn in old.asns {
                self.remove_rs_named_target(key, asn);
            }
            if old.all {
                self.rs_all.remove(&key);
            }
        }
        if let Some(targets) = targets {
            for &asn in &targets.asns {
                self.rs_named.insert_index_key(asn, key);
            }
            if targets.all {
                self.rs_all.insert(key, ());
            }
            self.rs_tagged.insert(key, targets);
        }
    }

    fn remove_rs_named_target(&mut self, key: (Prefix, u32), asn: u32) {
        if let Some(keys) = self.rs_named.get_mut(&asn) {
            keys.remove(&key);
            if keys.is_empty() {
                self.rs_named.remove(&asn);
            }
        }
    }

    /// Retire the control index, one checkpoint per entry: at a full-table
    /// tagging it is as large as the table.
    fn clear_rs_index(&mut self, checkpoint: &mut impl FnMut()) {
        // An empty index is exact for no table with a tagged row.
        self.rs_index_proof = None;
        self.rs_tagged.release(checkpoint);
        self.rs_named
            .release_with(checkpoint, |(_, mut keys), checkpoint| {
                keys.release(checkpoint);
            });
        self.rs_all.release(checkpoint);
    }

    /// `member`'s wire slot at `key` minus its `adv(m)` slot, both after
    /// the RFC 9234 backstop: `-1`, `0` or `1`. The presence of
    /// [`Self::adv_entry_post_backstop_for`] minus that of
    /// [`Self::adv_entry_post_backstop`], from one lookup of each input:
    /// seeding runs this once per member per key that names it.
    fn rs_slot_adjust(&self, member: PeerId, rs_control: (u32, u32), key: (Prefix, u32)) -> i64 {
        let Some(staged) = self.table.get(&key.0, key.1) else {
            return 0;
        };
        // Presence only: the slot's next-hop and local-source residue
        // never decide it.
        let winner = AdvEntry {
            route: staged,
            local_source: None,
            nh: None,
            source_attrs: if self.source_control_passthrough {
                None
            } else {
                self.source_attrs.get(&key)
            },
            policy_label: None,
        };
        let lane = self
            .per_client_best
            .then(|| self.runner_up.get(&key.0))
            .flatten();
        let fallback = (self.per_client_best && key.1 == 0)
            .then(|| self.rs_fallback.get(&key.0))
            .flatten();
        let resolved = payload::resolve_member_slot(
            #[cfg(test)]
            true,
            member,
            Some(rs_control),
            winner,
            lane,
            fallback,
            |entry| self.source_control_for_route(entry.route, entry.source_attrs),
        );
        let raw = if staged.peer == member {
            lane.map(RunnerUp::adv_entry)
        } else {
            Some(winner)
        };
        let delivered = |slot: Option<AdvEntry<'_>>| {
            slot.is_some_and(|entry| {
                !super::distribution::otc_egress_blocked(entry.route, self.local_role)
            })
        };
        i64::from(delivered(resolved)) - i64::from(delivered(raw))
    }

    /// Add (`sign` = 1) or remove (`-1`) the rs-control count correction of
    /// `keys` that are in [`Self::rs_tagged`], for the rs-control members
    /// each key's control communities can name.
    fn rs_adjust_keys(&mut self, keys: &[(Prefix, u32)], sign: i64, checkpoint: &mut impl FnMut()) {
        let members: Vec<_> = self
            .rs_members
            .iter()
            .map(|(member, rs)| (*member, *rs))
            .collect();
        for &key in keys {
            checkpoint();
            let Some(targets) = self.rs_tagged.get(&key) else {
                continue;
            };
            let named: Vec<_> = members
                .iter()
                .filter(|(_, rs)| targets.names(*rs))
                .copied()
                .collect();
            let slot = Self::count_slot(&key.0);
            for (member, rs) in named {
                checkpoint();
                let adjust = self.rs_slot_adjust(member, rs, key);
                if adjust != 0 {
                    self.rs_count_adjust.entry(member).or_default()[slot] += sign * adjust;
                }
            }
        }
    }

    /// Remove the touched keys' rs-control count corrections before a
    /// staging commit rewrites them. A no-op without rs-control members.
    pub(super) fn rs_adjust_before_commit(
        &mut self,
        keys: &[(Prefix, u32)],
        checkpoint: &mut impl FnMut(),
    ) {
        if !self.rs_members.is_empty() {
            self.rs_adjust_keys(keys, -1, checkpoint);
        }
    }

    /// Re-index the touched keys after a staging commit and add back their
    /// rs-control count corrections. A no-op without rs-control members.
    pub(super) fn rs_adjust_after_commit(
        &mut self,
        keys: &[(Prefix, u32)],
        checkpoint: &mut impl FnMut(),
    ) {
        if self.rs_members.is_empty() {
            return;
        }
        self.reindex_rs_keys(keys, checkpoint);
        self.rs_adjust_keys(keys, 1, checkpoint);
    }

    fn reindex_rs_keys(&mut self, keys: &[(Prefix, u32)], checkpoint: &mut impl FnMut()) {
        for &key in keys {
            checkpoint();
            let targets = self.rs_targets(key);
            self.set_rs_targets(key, targets);
        }
    }

    /// Subtract or restore this page's RS-control count correction around a
    /// release batch. Return whether the indexed tags required a page visit.
    /// Grouped unicast owns a single-best slot at path ID zero.
    pub(in crate::manager) fn adjust_release_rs_members(
        &mut self,
        members: &[PeerId],
        prefixes: &HashSet<Prefix>,
        sign: i64,
    ) -> bool {
        if self.rs_tagged.is_empty() {
            return false;
        }
        for member in members {
            let Some(&rs) = self.rs_members.get(member) else {
                continue;
            };
            for &prefix in prefixes {
                #[cfg(test)]
                crate::manager::source_departure::inspect_receiver_row();
                let key = (prefix, 0);
                if self
                    .rs_tagged
                    .get(&key)
                    .is_some_and(|targets| targets.names(rs))
                {
                    let adjustment = self.rs_slot_adjust(*member, rs, key);
                    if adjustment != 0 {
                        self.rs_count_adjust.entry(*member).or_default()
                            [Self::count_slot(&prefix)] += sign * adjustment;
                    }
                }
            }
        }
        true
    }

    /// Register an rs-control member and seed its count correction. The
    /// first one indexes the table (O(table), riding the join's replay);
    /// every one then resolves only the keys whose control communities can
    /// name it ([`Self::rs_named`], [`Self::rs_all`]).
    pub(in crate::manager) fn add_rs_member(
        &mut self,
        member: PeerId,
        rs_control: (u32, u32),
        checkpoint: &mut impl FnMut(),
    ) {
        // A paced founder already indexed and counted each published prefix.
        if self.rs_members.get(&member) == Some(&rs_control) {
            return;
        }
        // Consume an exact index; otherwise the first member builds it.
        if self.rs_members.is_empty() && self.rs_index_proof.take().is_some() {
            #[cfg(test)]
            assert_eq!(
                self.rs_index_rows(),
                self.fresh_rs_index_rows(),
                "a prestaged control index must equal a fresh build"
            );
        } else if self.rs_members.is_empty() {
            self.clear_rs_index(checkpoint);
            let keys: Vec<(Prefix, u32)> = self
                .table
                .iter()
                .map(|route| {
                    checkpoint();
                    (route.prefix, route.path_id)
                })
                .collect();
            for key in keys {
                checkpoint();
                let targets = self.rs_targets(key);
                self.set_rs_targets(key, targets);
            }
        }
        self.rs_members.insert(member, rs_control);
        let visits = self.rs_posting_count(rs_control);
        let mut keys = Vec::with_capacity(visits);
        self.visit_rs_member_keys(rs_control, &mut *checkpoint, |key| keys.push(key));
        #[cfg(test)]
        crate::manager::slice_timing::record_work("rs_member_install", visits + keys.len());
        let mut adjust = [0_i64; 2];
        for key in keys {
            checkpoint();
            adjust[Self::count_slot(&key.0)] += self.rs_slot_adjust(member, rs_control, key);
        }
        if adjust == [0; 2] {
            self.rs_count_adjust.remove(&member);
        } else {
            self.rs_count_adjust.insert(member, adjust);
        }
    }

    /// Visit each possible control exception once. Checkpoint duplicates
    /// too: the same key can appear in all three posting lists.
    pub(in crate::manager) fn visit_rs_member_keys(
        &self,
        (rs, member): (u32, u32),
        mut checkpoint: impl FnMut(),
        mut visit: impl FnMut((Prefix, u32)),
    ) {
        let by_member = self.rs_named.get(&member);
        for &key in self.rs_all.keys() {
            checkpoint();
            visit(key);
        }
        if let Some(keys) = by_member {
            for &key in keys.keys() {
                checkpoint();
                if !self.rs_all.contains_key(&key) {
                    visit(key);
                }
            }
        }
        if rs != member
            && let Some(keys) = self.rs_named.get(&rs)
        {
            for &key in keys.keys() {
                checkpoint();
                if !self.rs_all.contains_key(&key)
                    && !by_member.is_some_and(|keys| keys.contains_key(&key))
                {
                    visit(key);
                }
            }
        }
    }

    /// How `member`'s wire slot at `key` changes when it moves here from
    /// `source`, with RFC 7947 control resolved and applied on both sides.
    fn rs_slot_change(
        &self,
        source: &Self,
        member: PeerId,
        (prefix, path_id): (Prefix, u32),
        rs: (u32, u32),
    ) -> SlotChange {
        let old = source.adv_entry_for(member, &prefix, path_id, Some(rs));
        let Some(new) = self.adv_entry_for(member, &prefix, path_id, Some(rs)) else {
            return old.map_or(SlotChange::Same, |_| SlotChange::Withdraw);
        };
        let route = self.rewritten_entry_route(new, Some(rs));
        if old.is_some_and(|old| {
            old.nh == new.nh
                && old.local_source == new.local_source
                && routes_equal(&source.rewritten_entry_route(old, Some(rs)), &route)
        }) {
            return SlotChange::Same;
        }
        SlotChange::Announce(Box::new((route, new.nh.cloned())))
    }

    /// The control-index entries [`Self::rs_member_changes`] visits, or
    /// `None` when a table has no index to find them with.
    pub(in crate::manager) fn rs_change_visits(
        &self,
        source: &Self,
        rs: (u32, u32),
    ) -> Option<usize> {
        let indexed = |group: &Self| !group.rs_members.is_empty() || group.rs_index_proof.is_some();
        (indexed(self) && indexed(source))
            .then(|| self.rs_posting_count(rs) + source.rs_posting_count(rs))
    }

    /// The corrections `member` needs beside the shared rows of a move here
    /// from `source`: each prefix where control communities can hide a
    /// winner or lane entry from it. A slot holding the staged winner rides
    /// the shared rows, a key missing here the shared withdrawals, and the
    /// member's own winners the inventory's supplement.
    pub(in crate::manager) fn rs_member_changes(
        &self,
        source: &Self,
        member: PeerId,
        rs: (u32, u32),
        checkpoint: &mut impl FnMut(),
    ) -> BatchedMemberSupplement {
        let mut changes = BatchedMemberSupplement::default();
        let mut visit = |key: (Prefix, u32)| {
            #[cfg(test)]
            super::slice_timing::record_work("rs_member_changes", 1);
            let Some(winner) = self.table.get(&key.0, key.1) else {
                return;
            };
            if winner.peer == member
                || self
                    .adv_entry_for(member, &key.0, key.1, Some(rs))
                    .is_some_and(|slot| std::ptr::eq(slot.route, winner))
            {
                return;
            }
            match self.rs_slot_change(source, member, key, rs) {
                SlotChange::Same => {}
                SlotChange::Announce(row) => changes.push(*row),
                SlotChange::Withdraw => changes.withdraw.push(key),
            }
        };
        self.visit_rs_member_keys(rs, &mut *checkpoint, &mut visit);
        source.visit_rs_member_keys(rs, &mut *checkpoint, |key| {
            if !self
                .rs_tagged
                .get(&key)
                .is_some_and(|targets| targets.names(rs))
            {
                visit(key);
            }
        });
        changes
    }

    /// Visit the staged rows RFC 7947 control hides from `member`, found
    /// through the control index. None for a member without control.
    fn visit_suppressed_rows(
        &self,
        member: PeerId,
        checkpoint: impl FnMut(),
        mut visit: impl FnMut((Prefix, u32)),
    ) {
        let Some(&rs_control) = self.rs_members.get(&member) else {
            return;
        };
        self.visit_rs_member_keys(rs_control, checkpoint, |key| {
            if self.adv_entry(member, &key.0, key.1).is_some()
                && self
                    .adv_entry_for(member, &key.0, key.1, Some(rs_control))
                    .is_none()
            {
                visit(key);
            }
        });
    }

    pub(in crate::manager) fn rs_posting_count(&self, (rs, member): (u32, u32)) -> usize {
        let named = |asn| self.rs_named.get(&asn).map_or(0, PolicyRows::len);
        self.rs_all.len() + named(member) + if rs == member { 0 } else { named(rs) }
    }

    /// The keys [`Self::add_rs_member`] would visit for `member`, duplicates
    /// included, plus the table when it is the first member to index it.
    /// O(1): a paced caller charges a member's install against its page.
    pub(in crate::manager) fn rs_member_visits(
        &self,
        member: PeerId,
        rs_control: (u32, u32),
    ) -> usize {
        if self.rs_members.get(&member) == Some(&rs_control) {
            return 0;
        }
        let index = if self.rs_members.is_empty() && self.rs_index_proof.is_none() {
            self.table.len()
        } else {
            0
        };
        self.rs_posting_count(rs_control) + index
    }

    /// Drop a leaving member's rs-control state. When all members are moving,
    /// the emptied source's retirement owns the index.
    fn remove_rs_member(
        &mut self,
        member: PeerId,
        retire_with_table: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        self.rs_members.remove(&member);
        self.rs_count_adjust.remove(&member);
        if self.rs_members.is_empty()
            && !retire_with_table
            && self.rs_index_proof != Some(RsIndexProof::Founder)
        {
            self.clear_rs_index(checkpoint);
        }
    }

    /// The control index is a superset of suppression targets for both
    /// winners and source-specific runners-up. No index is not evidence
    /// of an empty set (e.g. an occupied transparent-only destination).
    pub(in crate::manager) fn may_need_rs_fallback(&self, (rs, member): (u32, u32)) -> bool {
        (self.rs_members.is_empty() && self.rs_index_proof.is_none())
            || !self.rs_all.is_empty()
            || self.rs_named.contains_key(&rs)
            || self.rs_named.contains_key(&member)
    }

    /// Build the first controlled join's index before testing any mover.
    /// The authoritative fence excludes writes through the last reservation.
    pub(in crate::manager) fn index_batched_destination(&mut self, checkpoint: &mut impl FnMut()) {
        if self.members.is_empty() && self.rs_index_proof.is_none() {
            self.begin_prestaged_rs_index(checkpoint);
            self.index_prestaged_rs_slots(0..self.table.unicast_slot_count(), checkpoint);
            self.seal_prestaged_rs_index(&[], checkpoint);
        }
    }

    /// After a fenced inventory, skip the first member's table walk only
    /// when every source control input is known empty. Passthrough groups
    /// read the staged routes instead, so an empty side map proves nothing.
    pub(in crate::manager) fn seal_empty_rs_index(&mut self) {
        if self.members.is_empty()
            && self.rs_members.is_empty()
            && self.rs_index_proof.is_none()
            && !self.source_control_passthrough
            && self.source_attrs.is_empty()
            && self.rs_fallback.is_empty()
            && self.rs_tagged.is_empty()
        {
            self.rs_index_proof = Some(RsIndexProof::Sealed);
        }
    }

    /// Index `slots` of a memberless destination's table during the
    /// unfenced prestaged inventory walk. The walk's key log covers every
    /// later write, and the fenced take re-indexes those keys.
    pub(super) fn index_prestaged_rs_slots(
        &mut self,
        slots: std::ops::Range<usize>,
        checkpoint: &mut impl FnMut(),
    ) {
        debug_assert!(self.members.is_empty() && self.rs_members.is_empty());
        if self.rs_index_proof == Some(RsIndexProof::Founder) {
            return;
        }
        for slot in slots {
            checkpoint();
            let Some(route) = self.table.unicast_slot(slot) else {
                continue;
            };
            let key = (route.prefix, route.path_id);
            let targets = self.rs_targets(key);
            self.set_rs_targets(key, targets);
        }
    }

    /// A writer that takes over a paced founder inherits its live index.
    pub(super) fn begin_prestaged_rs_index(&mut self, checkpoint: &mut impl FnMut()) {
        if self.rs_index_proof != Some(RsIndexProof::Founder) {
            self.clear_rs_index(checkpoint);
        }
    }

    /// Re-index the keys logged since the walk began and mark the index
    /// exact for the first rs-control member. Only the fenced take calls this.
    pub(super) fn seal_prestaged_rs_index(
        &mut self,
        logged: &[(Prefix, u32)],
        checkpoint: &mut impl FnMut(),
    ) {
        debug_assert!(self.members.is_empty() && self.rs_members.is_empty());
        if self.rs_index_proof != Some(RsIndexProof::Founder) {
            self.reindex_rs_keys(logged, checkpoint);
            self.rs_index_proof = Some(RsIndexProof::Sealed);
        }
    }

    /// Whether the slot's paged retirement
    /// ([`OptionalGroupRetirement::retire_page`]) can take this memberless
    /// table: plain unicast with no OTC residue.
    pub(in crate::manager) fn retires_in_pages(&self) -> bool {
        !self.stages_vpn() && !self.owns_evpn_routes() && self.otc_blocked.is_empty()
    }

    /// Withdraw a prestaged control index's claim to be exact.
    pub(in crate::manager) fn invalidate_prestaged_rs_index(&mut self) {
        if self.rs_index_proof == Some(RsIndexProof::Sealed) {
            self.rs_index_proof = None;
        }
    }

    #[cfg(test)]
    pub(in crate::manager) fn prestaged_rs_index_current(&self) -> bool {
        self.rs_index_proof.is_some()
    }

    /// Whether `member` is registered as an rs-control member of this group.
    #[cfg(test)]
    pub(in crate::manager) fn rs_member_installed_for_test(&self, member: PeerId) -> bool {
        self.rs_members.contains_key(&member)
    }

    /// The control index as `(key, named ASNs, announce-to-none)` rows in key
    /// order, after checking that both lookup indexes agree with it.
    #[cfg(test)]
    pub(in crate::manager) fn rs_index_rows(&self) -> Vec<((Prefix, u32), Vec<u32>, bool)> {
        let mut rows: Vec<_> = self
            .rs_tagged
            .iter()
            .map(|(key, targets)| (*key, targets.asns.to_vec(), targets.all))
            .collect();
        rows.sort_by_key(|row| row.0);
        let mut named: Vec<(u32, (Prefix, u32))> = self
            .rs_named
            .iter()
            .flat_map(|(asn, keys)| keys.keys().map(|key| (*asn, *key)).collect::<Vec<_>>())
            .collect();
        named.sort_unstable();
        let mut expected: Vec<_> = rows
            .iter()
            .flat_map(|(key, asns, _)| asns.iter().map(|asn| (*asn, *key)))
            .collect();
        expected.sort_unstable();
        assert_eq!(named, expected, "rs_named disagrees with rs_tagged");
        let mut all: Vec<_> = self.rs_all.keys().copied().collect();
        all.sort_unstable();
        let expected: Vec<_> = rows.iter().filter(|row| row.2).map(|row| row.0).collect();
        assert_eq!(all, expected, "rs_all disagrees with rs_tagged");
        rows
    }

    /// The rows a first-member build of the current table would index.
    #[cfg(test)]
    pub(in crate::manager) fn fresh_rs_index_rows(&self) -> Vec<((Prefix, u32), Vec<u32>, bool)> {
        let mut rows: Vec<_> = self
            .table
            .iter()
            .filter_map(|route| {
                let key = (route.prefix, route.path_id);
                self.rs_targets_uncounted(key)
                    .map(|targets| (key, targets.asns.to_vec(), targets.all))
            })
            .collect();
        rows.sort_by_key(|row| row.0);
        rows
    }

    /// Whether any member enforces RFC 7947 control communities.
    pub(super) fn has_rs_members(&self) -> bool {
        !self.rs_members.is_empty()
    }

    /// The rs-control count correction for `member` per family `[v4, v6]`.
    fn rs_adjust_for(&self, member: PeerId) -> [i64; 2] {
        self.rs_count_adjust
            .get(&member)
            .copied()
            .unwrap_or_default()
    }

    /// Commit a prefix's recomputed RFC 7947 fallback list
    /// ([`Self::rs_fallback`]) alongside its lane.
    fn apply_rs_fallback(&mut self, prefix: Prefix, fallback: Option<RsFallback>) {
        match fallback {
            Some(fallback) => {
                self.rs_fallback.insert(prefix, fallback);
            }
            // The common case: no tagged prefix anywhere in the group.
            None if self.rs_fallback.is_empty() => {}
            None => {
                self.rs_fallback.remove(&prefix);
            }
        }
    }

    /// TEST ONLY: overwrite the captured SOURCE attributes of `key`, to
    /// stage a generation whose source control differs from its sibling's.
    #[cfg(test)]
    pub(in crate::manager) fn set_source_attrs_for_test(
        &mut self,
        key: (Prefix, u32),
        attributes: Arc<AttrSet>,
    ) {
        self.source_attrs.insert(key, attributes);
    }

    /// RFC 7947 control-decision input for a staged table entry: either the
    /// source snapshot required by a modifying policy or the staged route for
    /// a policy proven to preserve source-control communities.
    pub(in crate::manager) fn source_control(
        &self,
        key: (Prefix, u32),
    ) -> (&[u32], &[LargeCommunity]) {
        if self.source_control_passthrough {
            return self.table.get(&key.0, key.1).map_or((&[], &[]), |route| {
                (route.communities(), route.large_communities())
            });
        }
        source_control_input(self.source_attrs.get(&key))
    }

    /// RFC 7947 input for a resolved staged or exception-lane entry.
    /// Passthrough groups read the post-policy route because the immutable
    /// compiled-policy classification proves its source control partitions
    /// unchanged; modifying groups retain the historical source snapshot.
    pub(in crate::manager) fn source_control_for_route<'a>(
        &self,
        route: &'a Route,
        source_attrs: Option<&'a Arc<AttrSet>>,
    ) -> (&'a [u32], &'a [LargeCommunity]) {
        if self.source_control_passthrough {
            (route.communities(), route.large_communities())
        } else {
            source_control_input(source_attrs)
        }
    }

    /// Tag-only transition check for a pass that staged NO delta for
    /// `prefix` (the post-policy route was equality-suppressed): if the
    /// key stays staged while the SOURCE control communities changed —
    /// a difference policy erased post-policy — rs-control members'
    /// suppress/prepend verdicts may flip even though the shared wire
    /// form did not, so the pass records an [`RsTagTransition`].
    fn rs_tag_transition_with_staged(
        &self,
        prefix: Prefix,
        staged: Option<&Route>,
        staged_handle: Option<u32>,
        source_attrs: Option<&Arc<AttrSet>>,
    ) -> Option<RsTagTransition> {
        if self.source_control_passthrough {
            return None;
        }
        let staged = staged?;
        let key = (prefix, 0);
        let prior = self.source_attrs.get(&key);
        (source_control_input(source_attrs) != source_control_input(prior)).then(|| {
            RsTagTransition {
                prefix,
                path_id: 0,
                route: staged.clone(),
                nh: self.nh_override_with_handle(key, staged_handle),
                prior_source_attrs: prior.cloned(),
                source_attrs: source_attrs.cloned(),
            }
        })
    }

    /// Commit a pass's tag-only transitions into the source-attribute
    /// residue (the delta-borne updates ride [`Self::apply_delta`]).
    fn commit_rs_transitions(
        &mut self,
        transitions: &[RsTagTransition],
        checkpoint: &mut impl FnMut(),
    ) {
        if self.source_control_passthrough {
            debug_assert!(transitions.is_empty());
            return;
        }
        for transition in transitions {
            checkpoint();
            let key = (transition.prefix, transition.path_id);
            self.log_inventory_write(key);
            if transition.path_id == 0
                && let Some(writes) = &mut self.cohort_writes
            {
                writes.note(transition.prefix);
            }
            match &transition.source_attrs {
                Some(attrs) => {
                    self.insert_source_attrs(key, attrs);
                }
                None => {
                    self.source_attrs.remove(&key);
                }
            }
        }
    }

    /// Whether `member` still holds this key: [`Self::adv_entry`] resolves a
    /// slot that its rs-control context does not suppress. Without that
    /// context only the slot's presence matters, so the entry's next-hop and
    /// source attributes are not resolved.
    pub(in crate::manager) fn member_retains(
        &self,
        member: PeerId,
        prefix: &Prefix,
        path_id: u32,
        rs_control: Option<(u32, u32)>,
    ) -> bool {
        if rs_control.is_none() {
            return self.table.get(prefix, path_id).is_some_and(|staged| {
                staged.peer != member
                    || (self.per_client_best && self.runner_up.contains_key(prefix))
            });
        }
        self.adv_entry_for(member, prefix, path_id, rs_control)
            .is_some()
    }

    /// What decides [`Self::member_retains`] for every member at a key that
    /// leaves the table, from one search per key instead of one per member.
    /// `None` where the table has no row. `rs_control` says whether a member
    /// uses RFC 7947 control communities.
    pub(in crate::manager) fn withdrawn_slot(
        &self,
        prefix: &Prefix,
        path_id: u32,
        rs_control: bool,
    ) -> Option<WithdrawnSlot> {
        let staged = self.table.get(prefix, path_id)?;
        let lane = self
            .per_client_best
            .then(|| self.runner_up.get(prefix))
            .flatten();
        let controlled = |route: &Route, source_attrs: Option<&Arc<AttrSet>>| {
            let (standard, large) = self.source_control_for_route(route, source_attrs);
            may_suppress(standard, large)
        };
        let rs_search = rs_control
            && ((self.per_client_best && self.rs_fallback.contains_key(prefix))
                || controlled(staged, self.source_attrs.get(&(*prefix, path_id)))
                || lane.is_some_and(|lane| {
                    let entry = lane.adv_entry();
                    controlled(entry.route, entry.source_attrs)
                }));
        Some(WithdrawnSlot {
            without: lane.is_none().then_some(staged.peer),
            rs_search,
        })
    }

    /// [`Self::member_retains`] from the key's [`WithdrawnSlot`]. It searches
    /// again only for a control member at a key where a control community can
    /// suppress a path.
    pub(in crate::manager) fn member_retained(
        &self,
        slot: Option<WithdrawnSlot>,
        member: PeerId,
        (prefix, path_id): &(Prefix, u32),
        rs_control: Option<(u32, u32)>,
    ) -> bool {
        let retained = slot.is_some_and(|slot| {
            if slot.rs_search && rs_control.is_some() {
                #[cfg(test)]
                crate::manager::slice_timing::record_work("withdrawn_row_search", 1);
                self.member_retains(member, prefix, *path_id, rs_control)
            } else {
                slot.without != Some(member)
            }
        });
        #[cfg(test)]
        assert_eq!(
            retained,
            self.member_retains(member, prefix, *path_id, rs_control),
            "{prefix} of {member}"
        );
        retained
    }

    /// At most the fallback rows an RS-control member's resolved `slot` at
    /// `prefix` searched: none where the winner serves the member, and none
    /// in a single-best group, whose slots never search them.
    pub(in crate::manager) fn rs_fallback_searched(
        &self,
        prefix: &Prefix,
        slot: Option<&AdvEntry<'_>>,
    ) -> usize {
        if !self.per_client_best {
            return 0;
        }
        let winner = self.table.get(prefix, 0);
        if slot.is_some_and(|entry| winner.is_some_and(|winner| std::ptr::eq(entry.route, winner)))
        {
            return 0;
        }
        self.rs_fallback.get(prefix).map_or(0, |rows| rows.len())
    }

    pub(in crate::manager) fn runner_up_count(&self) -> usize {
        self.runner_up.len()
    }

    /// The member's wire slot at one staged key: [`Self::adv_entry`] with
    /// RFC 7947 control applied for an `rs_control_communities` member
    /// (`rs_control` = `(rs_asn, member_asn)`). A suppressed slot resolves
    /// to nothing, except that a per-client-best group falls back to the
    /// member's best eligible candidate ([`Self::rs_fallback`]), as the
    /// per-peer path selects it.
    pub(in crate::manager) fn adv_entry_for(
        &self,
        member: PeerId,
        prefix: &Prefix,
        path_id: u32,
        rs_control: Option<(u32, u32)>,
    ) -> Option<AdvEntry<'_>> {
        self.member_slot(
            #[cfg(test)]
            false,
            member,
            prefix,
            path_id,
            rs_control,
        )
    }

    /// The staged winner at `prefix`, path ID zero, before any member's
    /// split horizon or RFC 7947 control: the slot every member it serves
    /// shares.
    pub(in crate::manager) fn replay_winner(&self, prefix: &Prefix) -> Option<AdvEntry<'_>> {
        let staged = self.table.get(prefix, 0)?;
        Some(self.staged_entry(staged, prefix, 0))
    }

    /// [`Self::adv_entry_for`] at path ID zero for the paced initial
    /// replay, whose fallback searches tests count.
    pub(in crate::manager) fn replay_slot(
        &self,
        member: PeerId,
        prefix: &Prefix,
        rs_control: Option<(u32, u32)>,
    ) -> Option<AdvEntry<'_>> {
        self.member_slot(
            #[cfg(test)]
            true,
            member,
            prefix,
            0,
            rs_control,
        )
    }

    fn member_slot(
        &self,
        #[cfg(test)] counting_index: bool,
        member: PeerId,
        prefix: &Prefix,
        path_id: u32,
        rs_control: Option<(u32, u32)>,
    ) -> Option<AdvEntry<'_>> {
        let staged = self.table.get(prefix, path_id)?;
        let winner = self.staged_entry(staged, prefix, path_id);
        payload::resolve_member_slot(
            #[cfg(test)]
            counting_index,
            member,
            rs_control,
            winner,
            self.per_client_best
                .then(|| self.runner_up.get(prefix))
                .flatten(),
            (self.per_client_best && path_id == 0 && rs_control.is_some())
                .then(|| self.rs_fallback.get(prefix))
                .flatten(),
            |entry| self.source_control_for_route(entry.route, entry.source_attrs),
        )
    }

    /// [`Self::adv_entry_for`] minus the RFC 9234 backstop's outcome, as
    /// [`Self::adv_entry_post_backstop`].
    pub(in crate::manager) fn adv_entry_post_backstop_for(
        &self,
        member: PeerId,
        prefix: &Prefix,
        path_id: u32,
        rs_control: Option<(u32, u32)>,
    ) -> Option<AdvEntry<'_>> {
        self.adv_entry_for(member, prefix, path_id, rs_control)
            .filter(|entry| !super::distribution::otc_egress_blocked(entry.route, self.local_role))
    }

    /// RFC 7947: prepend from the source tags, scrub the post-policy route.
    pub(in crate::manager) fn rewritten_entry_route(
        &self,
        entry: AdvEntry<'_>,
        rs: Option<(u32, u32)>,
    ) -> Route {
        let (_, large) = self.source_control_for_route(entry.route, entry.source_attrs);
        let mut route = entry.route.clone();
        super::distribution::rs_control::rs_control_route_rewrite(&mut route, large, rs);
        route
    }

    /// A retained key can still require withdrawal if the writer's new
    /// profile rejects the announcement (e.g. GSHUT exceeds its ceiling).
    pub(in crate::manager) fn entry_fits_writer(
        &self,
        entry: AdvEntry<'_>,
        rs: Option<(u32, u32)>,
        writer: &dyn crate::update::ExactExportSnapshot,
    ) -> bool {
        let rewritten = rs.map(|rs| self.rewritten_entry_route(entry, Some(rs)));
        let route = rewritten.as_ref().unwrap_or(entry.route);
        writer
            .probe_announcement(crate::update::ExactExportCandidate::Unicast {
                route,
                next_hop_override: entry.nh,
            })
            .is_ok()
    }

    fn staged_entry<'a>(
        &'a self,
        staged: &'a Route,
        prefix: &Prefix,
        path_id: u32,
    ) -> AdvEntry<'a> {
        AdvEntry {
            route: staged,
            local_source: self.table.local_export_source(prefix, path_id),
            nh: self.table.next_hop_override(prefix, path_id),
            source_attrs: if self.source_control_passthrough {
                None
            } else {
                self.source_attrs.get(&(*prefix, path_id))
            },
            policy_label: self.permit_policy_label.as_ref(),
        }
    }

    /// The single ADR-0126 Decision 4 derivation of a member's
    /// advertised slot — `adv(m)` at one staged key:
    ///
    /// > adv(m) = for each prefix: `w` (the staged entry) if
    /// > `source(w) ≠ m`; else `r` (the lane entry) if the lane holds
    /// > one; else nothing — always at `path_id 0`.
    ///
    /// Decision 6's "no second bookkeeping path to diverge" is a code
    /// claim on this method: every read seam — queries, counts,
    /// counter replay — routes through this ONE definition instead of
    /// restating the `peer == member ⇒ skip` rule inline. For a plain
    /// group the lane is empty by construction AND gated off by
    /// `per_client_best`, so this reduces exactly to the historical
    /// skip rule. Meaningful for grouped unicast only (`path_id 0`);
    /// the VPN maps are an ADR-0126 non-goal.
    pub(in crate::manager) fn adv_entry(
        &self,
        member: PeerId,
        prefix: &Prefix,
        path_id: u32,
    ) -> Option<AdvEntry<'_>> {
        let staged = self.table.get(prefix, path_id)?;
        if staged.peer != member {
            return Some(self.staged_entry(staged, prefix, path_id));
        }
        if !self.per_client_best {
            return None;
        }
        self.runner_up.get(prefix).map(RunnerUp::adv_entry)
    }

    /// [`Self::adv_entry`] minus the RFC 9234 pre-commit backstop's
    /// outcome: `None` when the resolved slot's route is OTC-blocked
    /// toward this group (`local_role` is group-uniform, so one
    /// verdict covers every member). Operator-facing surfaces — the
    /// advertised-route queries and the count synthesis's rejection
    /// overlays — read this form: the backstop strips a blocked route
    /// from every emission, so the ungrouped path's Adj-RIB-Out never
    /// holds it and reported state must not either. Enforcement and
    /// replay seams keep reading [`Self::adv_entry`]: their emissions
    /// pass through the backstop itself. A plain group's staged
    /// entries are never blocked (its in-walk gate rejects them), so
    /// this reduces to `adv_entry` there.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the definitional slot the count fold tests check; \
                      `rs_slot_adjust` inlines it to share its lookups"
        )
    )]
    pub(in crate::manager) fn adv_entry_post_backstop(
        &self,
        member: PeerId,
        prefix: &Prefix,
        path_id: u32,
    ) -> Option<AdvEntry<'_>> {
        self.adv_entry(member, prefix, path_id)
            .filter(|entry| !super::distribution::otc_egress_blocked(entry.route, self.local_role))
    }

    /// Group table minus the member's own routes, plus eligible lane substitutions.
    pub(in crate::manager) fn advertised_count_for(&self, member: PeerId) -> usize {
        let own = self
            .source_counts
            .get(&member)
            .map_or(0, |counts| counts[0] + counts[1]);
        let lane = self
            .lane_counts
            .get(&member)
            .map_or(0, |counts| counts[0] + counts[1]);
        let rs = self.rs_adjust_for(member);
        let count = self.table.len().saturating_sub(own) + lane;
        usize::try_from(i64::try_from(count).unwrap_or(i64::MAX) + rs[0] + rs[1]).unwrap_or(0)
    }

    /// Number of VPN routes `member` currently has advertised. Non-RTC
    /// group: the group VPN table minus the member's own-sourced entries,
    /// O(1). RTC group: the maintained per-member counter (Φ makes the
    /// count non-derivable from `source_counts`).
    pub(in crate::manager) fn vpn_advertised_count_for(&self, member: PeerId) -> usize {
        if self.rtc_negotiated() {
            return self
                .vpn_member_counts
                .get(&member)
                .map_or(0, |counts| counts.iter().sum::<i64>().max(0))
                .try_into()
                .unwrap_or(0);
        }
        let own = self
            .source_counts
            .get(&member)
            .map_or(0, |counts| counts[2] + counts[3]);
        self.table.vpn_len().saturating_sub(own)
    }

    pub(in crate::manager) fn vpn_denials(&self) -> impl Iterator<Item = &VpnDenialRecord> {
        self.vpn_policy_denied.values()
    }

    pub(in crate::manager) fn vpn_permit_label(&self) -> Option<&PolicyLabel> {
        self.permit_policy_label.as_ref()
    }

    /// Recompute (and store) a member's advertised VPN counts from the
    /// group table under its current Φ — the resync/join seam that makes
    /// the incremental counters exact again after a dirty window. O(VPN
    /// table); resyncs and joins are rare. No-op for non-RTC groups.
    pub(in crate::manager) fn recompute_vpn_member_counts(
        &mut self,
        member: PeerId,
        filter: Option<&RtcMembership>,
        checkpoint: &mut impl FnMut(),
    ) {
        if !self.rtc_negotiated() {
            return;
        }
        let counts = self.vpn_member_counts_from_table(member, filter, checkpoint);
        self.vpn_member_counts.insert(member, counts);
    }

    /// A member's advertised VPN counts recomputed from the table (the
    /// invariant reference the incremental counters are checked against).
    pub(in crate::manager) fn vpn_member_counts_from_table(
        &self,
        member: PeerId,
        filter: Option<&RtcMembership>,
        checkpoint: &mut impl FnMut(),
    ) -> [i64; 2] {
        let mut counts = [0i64; 2];
        for route in self.table.iter_vpn() {
            checkpoint();
            if route.peer != member && rt_passes(filter, self.vpn_rt_ecs(route)) {
                counts[Self::vpn_count_slot(&route.nlri.key()) - 2] += 1;
            }
        }
        counts
    }

    /// Apply an incremental per-member count delta (an emit seam's
    /// matrix output). No-op for non-RTC groups (O(1) synthesis).
    pub(in crate::manager) fn apply_vpn_member_count_delta(
        &mut self,
        member: PeerId,
        delta: [i64; 2],
    ) {
        if !self.rtc_negotiated() || delta == [0, 0] {
            return;
        }
        let counts = self.vpn_member_counts.entry(member).or_default();
        counts[0] += delta[0];
        counts[1] += delta[1];
    }

    /// Staged unicast slots sourced by anyone but `member`, plus the
    /// member's lane substitutions, optionally limited to one unicast
    /// family: exactly the `adv(m)` permit slots without RS control. A
    /// plain group has no lane.
    pub(in crate::manager) fn unicast_permit_count(
        &self,
        member: PeerId,
        family: Option<(Afi, Safi)>,
    ) -> u64 {
        let own = self.source_counts.get(&member).copied().unwrap_or_default();
        let lane = self.lane_counts.get(&member).copied().unwrap_or_default();
        [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
            .into_iter()
            .enumerate()
            .filter(|(_, slot_family)| family.is_none_or(|family| family == *slot_family))
            .map(|(slot, _)| {
                (self.family_totals[slot].saturating_sub(own[slot]) + lane[slot]) as u64
            })
            .sum()
    }

    /// Per-family synthesized advertised counts for a member (BMP RFC
    /// 8671 stat type 17 input): table minus own-sourced plus the
    /// member's eligible lane substitutions, per unicast slot (ADR-0126
    /// Decision 4). Zero-count families omitted.
    pub(in crate::manager) fn family_counts_for(&self, member: PeerId) -> Vec<((Afi, Safi), u64)> {
        const FAMILIES: [(Afi, Safi); 4] = [
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
        ];
        let totals = self.family_totals;
        let own = self.source_counts.get(&member).copied().unwrap_or_default();
        let lane = self.lane_counts.get(&member).copied().unwrap_or_default();
        let rs = self.rs_adjust_for(member);
        // RTC group: the VPN slots come from the maintained per-member
        // counters (Φ-filtered), not the table synthesis.
        let rtc_vpn = self.rtc_negotiated().then(|| {
            self.vpn_member_counts
                .get(&member)
                .copied()
                .unwrap_or([0; 2])
        });
        FAMILIES
            .iter()
            .enumerate()
            .filter_map(|(slot, &family)| {
                let count = match (slot, rtc_vpn) {
                    (2 | 3, Some(counts)) => counts[slot - 2].max(0).unsigned_abs(),
                    (0 | 1, _) => {
                        let synthesized = totals[slot].saturating_sub(own[slot]) + lane[slot];
                        u64::try_from(i64::try_from(synthesized).unwrap_or(i64::MAX) + rs[slot])
                            .unwrap_or(0)
                    }
                    _ => totals[slot].saturating_sub(own[slot]) as u64,
                };
                (count > 0).then_some((family, count))
            })
            .collect()
    }

    /// Snapshot of `member`'s advertised unicast view — `adv(m)` per
    /// staged key ([`Self::adv_entry`], ADR-0126 Decision 4) — the
    /// baseline for a regroup's one-shot diff. A substituted slot
    /// records the LANE entry's wire form (rs-decided and rewritten
    /// from the lane's captured source attributes, exactly how staged
    /// entries are recorded), or the destination-side diff would
    /// compare wire state to a route the member never received.
    #[cfg(test)]
    fn member_view_snapshot(
        &self,
        member: PeerId,
        rs_control: Option<(u32, u32)>,
        rejected: &HashSet<ExactExportKey>,
    ) -> FastMap<(Prefix, u32), Route> {
        self.member_view_snapshot_with_checkpoint(member, rs_control, rejected, &mut |_| {})
            .unicast
    }

    fn member_view_snapshot_with_checkpoint(
        &self,
        member: PeerId,
        rs_control: Option<(u32, u32)>,
        rejected: &HashSet<ExactExportKey>,
        checkpoint: &mut impl FnMut(bool),
    ) -> RegroupBaseline {
        use super::distribution::rs_control::rs_control_route_rewrite;
        checkpoint(true);
        let mut snapshot =
            FastMap::with_capacity_and_hasher(self.table.len(), FastState::default());
        let mut next_hop_overrides = FastMap::default();
        for staged in self.table.iter() {
            checkpoint(false);
            #[cfg(test)]
            crate::manager::tests::grouped_move_work::count("baseline table rows", 1);
            let key = (staged.prefix, staged.path_id);
            // The substitution shares the staged slot's key, so the
            // member-local rejection overlay applies identically.
            if rejected.contains(&ExactExportKey::Unicast(key.0, key.1)) {
                continue;
            }
            // A key whose SOURCE communities suppress every eligible
            // candidate toward the member was never on its wire — the
            // snapshot records true wire state, not the shared table.
            let Some(entry) =
                self.adv_entry_for(member, &staged.prefix, staged.path_id, rs_control)
            else {
                continue;
            };
            let (_, large_communities) =
                self.source_control_for_route(entry.route, entry.source_attrs);
            let mut route = entry.route.clone();
            rs_control_route_rewrite(&mut route, large_communities, rs_control);
            if let Some(action) = entry.nh {
                if next_hop_overrides.capacity() == 0 {
                    // Every override is a table override or a lane entry's,
                    // so this bound stays near the override count when
                    // policy sets a next hop on only a few routes.
                    checkpoint(true);
                    next_hop_overrides.reserve(
                        // A fallback slot (rs-control) can carry an
                        // override on a prefix with no lane entry.
                        (self.table.next_hop_override_count()
                            + self.runner_up.len()
                            + self.rs_fallback.len())
                        .min(self.table.len()),
                    );
                    checkpoint(true);
                }
                debug_assert!(next_hop_overrides.len() < next_hop_overrides.capacity());
                next_hop_overrides.insert(key, action.clone());
            }
            #[cfg(test)]
            crate::manager::tests::grouped_move_work::count("baseline row insertions", 1);
            snapshot.insert(key, route);
        }
        checkpoint(true);
        RegroupBaseline {
            unicast: snapshot,
            next_hop_overrides,
            vpn: FastMap::default(),
        }
    }

    /// VPN sibling of [`Self::member_view_snapshot_with_checkpoint`], filtered by the
    /// member's Φ at snapshot time — the true advertised set (design
    /// §2.4). Empty when the group does not stage VPN (the substrate's
    /// VPN maps stay unused).
    #[cfg(test)]
    fn member_vpn_view_snapshot(
        &self,
        member: PeerId,
        filter: Option<&RtcMembership>,
        rejected: &HashSet<ExactExportKey>,
    ) -> FastMap<VpnRouteKey, VpnRibRoute> {
        self.member_vpn_view_snapshot_with_checkpoint(member, filter, rejected, &mut |_| {})
    }

    fn member_vpn_view_snapshot_with_checkpoint(
        &self,
        member: PeerId,
        filter: Option<&RtcMembership>,
        rejected: &HashSet<ExactExportKey>,
        checkpoint: &mut impl FnMut(bool),
    ) -> FastMap<VpnRouteKey, VpnRibRoute> {
        checkpoint(true);
        let mut snapshot =
            FastMap::with_capacity_and_hasher(self.table.vpn_len(), FastState::default());
        for route in self.table.iter_vpn().filter(|route| {
            checkpoint(false);
            route.peer != member
                && rt_passes(filter, self.vpn_rt_ecs(route))
                && !rejected.contains(&ExactExportKey::Vpn(route.key()))
        }) {
            snapshot.insert(route.nlri.key(), route.clone());
        }
        checkpoint(true);
        snapshot
    }

    /// Replace the denials of `prefix` and return the old ones. `newest` is
    /// the number of those that the old ones lack, zero for none. The caller
    /// pages the totals of both with [`Self::count_denial`] and
    /// [`Self::uncount_denial`].
    pub(in crate::manager) fn set_release_denials(
        &mut self,
        prefix: Prefix,
        denials: GroupDenials,
        newest: Option<u64>,
    ) -> GroupDenials {
        debug_assert!(
            self.per_client_best,
            "only PCB release pages denial histories"
        );
        let family = usize::from(matches!(prefix, Prefix::V6(_)));
        if newest == Some(0) {
            self.unnumbered_denials[family] = true;
        } else if let Some(newest) = newest {
            debug_assert!(self.newest_denial[family] < newest, "numbers only rise");
            self.newest_denial[family] = newest;
        }
        self.denials_ended += 1;
        let old = if denials.len() == 0 {
            self.policy_filtered.remove(&prefix)
        } else {
            self.policy_filtered.insert(prefix, denials)
        };
        old.unwrap_or_default()
    }

    pub(in crate::manager) fn count_denial(
        &mut self,
        prefix: &Prefix,
        source: PeerId,
        label: Option<PolicyLabel>,
    ) {
        self.denial_counts.add(prefix, source, label);
    }

    pub(in crate::manager) fn uncount_denial(
        &mut self,
        prefix: &Prefix,
        source: PeerId,
        label: Option<PolicyLabel>,
    ) {
        self.denial_counts.remove(prefix, source, label);
    }

    /// The stored number of a path that stays denied.
    pub(in crate::manager) fn kept_denial_number(
        &self,
        prefix: &Prefix,
        path: &(PeerId, u32),
    ) -> Option<u64> {
        Some(self.policy_filtered.get(prefix)?.get(path)?.number)
    }

    pub(in crate::manager) fn denial_number(&self, denial: &Denial) -> u64 {
        denial.number_or(self.installed_denials)
    }

    pub(in crate::manager) fn installed_denials(&self) -> u64 {
        self.installed_denials
    }

    pub(in crate::manager) fn denials_ended(&self) -> u64 {
        self.denials_ended
    }

    pub(in crate::manager) fn newest_denial(&self) -> [u64; 2] {
        self.newest_denial
    }

    /// The first client joins: number what the table denies.
    fn install_denials(&mut self, numbers: &mut DenialsTold) {
        self.installed_denials = numbers.take_number();
        for index in 0..2 {
            // A comparison that was given up can leave some numbers behind.
            let unknown =
                self.newest_denial[index] == 0 && self.denials_after(index, None).next().is_some();
            if self.unnumbered_denials[index] || unknown {
                self.newest_denial[index] = self.installed_denials;
            }
        }
        self.unnumbered_denials = [false; 2];
    }

    /// Take the denied paths with their numbers out of a table that has no
    /// clients left or is about to lose the last one.
    pub(in crate::manager) fn take_numbered_denials(&mut self) -> NumberedDenials {
        NumberedDenials {
            paths: std::mem::take(&mut self.policy_filtered),
            installed: self.installed_denials,
            retiring: None,
        }
    }

    /// The number of the denied `path` of `prefix`.
    pub(in crate::manager) fn path_number(
        &self,
        prefix: &Prefix,
        path: &(PeerId, u32),
    ) -> Option<u64> {
        let denial = self.policy_filtered.get(prefix)?.get(path)?;
        Some(self.denial_number(denial))
    }

    /// Each denial has the number of the old table, whose newest are
    /// `newest`, or none. `new` tells for which families there are some
    /// without.
    pub(in crate::manager) fn denials_inherited(&mut self, newest: [u64; 2], new: [bool; 2]) {
        debug_assert!(self.members.is_empty());
        self.newest_denial = newest;
        self.unnumbered_denials = new;
    }

    /// Refresh the persistent group-verdict denial set for one staging
    /// pass: entries for staged prefixes are replaced by the pass's
    /// denials. A path that stays denied keeps its number, the others get
    /// `number`, or none if it is zero. Returns the new denials.
    fn record_policy_filtered<S>(
        &mut self,
        staged: &HashSet<Prefix, S>,
        current: &[(PolicyFilteredRouteKey, Option<PolicyLabel>)],
        number: u64,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<PolicyFilteredRouteKey> {
        let mut replaced: FastMap<Prefix, GroupDenials> = FastMap::default();
        let mut new = Vec::new();
        let mut kept_paths = 0;
        for (key, label) in current {
            checkpoint();
            let path = (key.source_peer, key.path_id);
            let row = self.policy_filtered.entry(key.prefix).or_default();
            let prior = replaced
                .entry(key.prefix)
                .or_insert_with(|| std::mem::take(row));
            let kept = prior.get(&path).map(|denial| denial.number);
            let denial = Denial {
                label: label.clone(),
                number: kept.unwrap_or(number),
            };
            let old = row.insert(path, denial);
            kept_paths += usize::from(kept.is_some() && old.is_none());
            if kept.is_none() && old.is_none() {
                new.push(*key);
                let family = usize::from(matches!(key.prefix, Prefix::V6(_)));
                if number == 0 {
                    self.unnumbered_denials[family] = true;
                } else {
                    self.newest_denial[family] = number;
                }
            }
            if let Some(old) = old {
                self.denial_counts
                    .remove(&key.prefix, key.source_peer, old.label);
            }
            self.denial_counts
                .add(&key.prefix, key.source_peer, label.clone());
            #[cfg(test)]
            super::slice_timing::record_work("group_denials_written", 1);
        }
        for prefix in staged {
            checkpoint();
            if !self.policy_filtered.is_empty()
                && !replaced.contains_key(prefix)
                && let Some(denials) = self.policy_filtered.remove(prefix)
            {
                replaced.insert(*prefix, denials);
            }
        }
        let prior_paths: usize = replaced.values().map(GroupDenials::len).sum();
        self.denials_ended += u64::from(prior_paths > kept_paths);
        for (prefix, denials) in replaced {
            #[cfg(test)]
            super::slice_timing::record_work("group_denials_removed", denials.len());
            if self.logs_denials {
                let now = self.policy_filtered.get(&prefix);
                let same = now.map_or(0, GroupDenials::len) == denials.len()
                    && now
                        .into_iter()
                        .flat_map(GroupDenials::iter)
                        .inspect(|_| checkpoint())
                        .all(|(path, _)| denials.get(path).is_some());
                if !same {
                    self.log_inventory_write((prefix, 0));
                }
            }
            self.denial_counts
                .retire_prefix(&prefix, denials, checkpoint);
        }
        new
    }

    /// The counter rows of a shared move into this table, from its totals.
    /// A chain attributes every permit, runner-up entries included, to one
    /// label.
    fn batched_transition_counters(&self) -> BatchedTransitionCounters {
        let mut counters = BatchedTransitionCounters::default();
        let label = &self.permit_policy_label;
        let permits = |rows: usize| FastMap::from_iter([(label.clone(), rows as u64)]);
        let staged = self.family_totals[0] + self.family_totals[1];
        if staged != 0 {
            counters.permit_totals = permits(staged);
        }
        for (&source, counts) in &self.source_counts {
            counters
                .permit_by_source
                .insert(source, permits(counts[0] + counts[1]));
        }
        for (&winner, counts) in &self.lane_counts {
            counters
                .lane_by_winner_source
                .insert(winner, permits(counts[0] + counts[1]));
        }
        // Both families can have a label.
        for ((_, label), (total, sources)) in &self.denial_counts.labels {
            *counters.deny_totals.entry(label.clone()).or_default() += total;
            for (&source, &denied) in sources {
                let rows = counters.deny_by_source.entry(source).or_default();
                *rows.entry(label.clone()).or_default() += denied;
            }
        }
        counters
    }

    /// How many paths of `prefix` the group's policy denies.
    pub(in crate::manager) fn denied_paths(&self, prefix: &Prefix) -> usize {
        self.policy_filtered
            .get(prefix)
            .map_or(0, GroupDenials::len)
    }

    #[cfg(test)]
    pub(in crate::manager) fn assert_denial_counts(&self) {
        let mut walked = policy_rows::DenialCounts::default();
        for (prefix, denials) in &self.policy_filtered {
            for ((source, _), denial) in denials.iter() {
                walked.add(prefix, *source, denial.label.clone());
            }
        }
        assert_eq!(
            self.denial_counts.labels, walked.labels,
            "the denial totals differ from the denied paths"
        );
    }

    /// Each prefix's winner, runner-up, fallback list and denied paths.
    #[cfg(test)]
    pub(in crate::manager) fn rows_for_test(&self) -> BTreeMap<Prefix, Vec<String>> {
        let entry = |entry: AdvEntry<'_>| {
            format!(
                "{:?}",
                (
                    (entry.route.peer, entry.route.peer_router_id),
                    (entry.route.next_hop, entry.route.path_id, entry.nh),
                    &*entry.route.attributes,
                    (entry.source_attrs, entry.policy_label, entry.local_source),
                )
            )
        };
        let mut rows: BTreeMap<Prefix, Vec<String>> = BTreeMap::new();
        for route in self.table.iter() {
            let prefix = route.prefix;
            let key = (prefix, route.path_id);
            let row = AdvEntry {
                route,
                local_source: self.table.local_export_source(&prefix, route.path_id),
                nh: self.table.next_hop_override(&prefix, route.path_id),
                source_attrs: self.source_attrs.get(&key),
                policy_label: self.permit_policy_label.as_ref(),
            };
            rows.entry(prefix)
                .or_default()
                .push(format!("winner {}", entry(row)));
        }
        for (prefix, lane) in self.runner_up.iter() {
            rows.entry(*prefix).or_default().push(format!(
                "runner-up {:?} {}",
                lane.winner_source,
                entry(lane.adv_entry())
            ));
        }
        for (prefix, list) in self.rs_fallback.iter() {
            for row in list.iter() {
                rows.entry(*prefix)
                    .or_default()
                    .push(format!("then {}", entry(row.adv_entry())));
            }
        }
        for (prefix, denials) in &self.policy_filtered {
            let mut denied: Vec<_> = denials
                .iter()
                .map(|(path, denial)| (*path, denial.label.clone()))
                .collect();
            denied.sort_unstable();
            rows.entry(*prefix)
                .or_default()
                .push(format!("denied {denied:?}"));
        }
        rows
    }

    /// Stored denials and fallback candidates that staging `prefix` replaces.
    pub(in crate::manager) fn release_history_len(&self, prefix: &Prefix) -> usize {
        self.denied_paths(prefix) + self.rs_fallback.get(prefix).map_or(0, |list| list.len())
    }

    pub(in crate::manager) fn small_release_history(&self, prefix: &Prefix, limit: usize) -> bool {
        self.policy_filtered
            .get(prefix)
            .is_none_or(|paths| paths.len() <= limit)
            && self
                .rs_fallback
                .get(prefix)
                .is_none_or(|paths| paths.len() <= limit)
    }

    /// The only group keys that can contribute to a member's diagnostic
    /// history. Shared route assembly walks the table itself, not this scope.
    pub(in crate::manager) fn diagnostic_prefixes(&self) -> impl Iterator<Item = Prefix> + '_ {
        self.policy_filtered
            .iter()
            .map(|(&prefix, _)| prefix)
            .chain(self.otc_blocked.values().map(|route| route.prefix))
    }

    pub(in crate::manager) fn diagnostic_prefix_bound(&self) -> usize {
        self.policy_filtered.len() + self.otc_blocked.storage_shape().0
    }

    pub(in crate::manager) fn has_policy_filtered_routes(&self) -> bool {
        !self.policy_filtered.is_empty()
    }

    /// The denied paths of one family behind `after`, in prefix order.
    pub(in crate::manager) fn denials_after(
        &self,
        index: usize,
        after: Option<Prefix>,
    ) -> impl Iterator<Item = (&Prefix, &GroupDenials)> {
        denials_after(&self.policy_filtered, index, after)
    }

    pub(in crate::manager) fn last_denied(&self, index: usize) -> Option<Prefix> {
        last_denied(&self.policy_filtered, index)
    }

    /// Whether any group denial falls in `prefixes`, walking the smaller side.
    pub(in crate::manager) fn has_policy_filtered_in(&self, prefixes: &HashSet<Prefix>) -> bool {
        if prefixes.len() <= self.policy_filtered.len() {
            prefixes
                .iter()
                .any(|prefix| self.policy_filtered.contains_key(prefix))
        } else {
            self.policy_filtered
                .iter()
                .any(|(prefix, _)| prefixes.contains(prefix))
        }
    }

    /// The denied paths of `prefixes`, without those that `member` sent itself.
    #[cfg(test)]
    pub(in crate::manager) fn policy_filtered_for_member(
        &self,
        member: PeerId,
        prefixes: &HashSet<Prefix>,
    ) -> Vec<PolicyFilteredRouteKey> {
        prefixes
            .iter()
            .filter_map(|prefix| Some((*prefix, self.policy_filtered.get(prefix)?)))
            .flat_map(|(prefix, denials)| {
                (denials.iter().map(|(key, _)| key))
                    .filter(|(source_peer, _)| *source_peer != member)
                    .map(move |&(source_peer, path_id)| PolicyFilteredRouteKey {
                        target_peer: member,
                        source_peer,
                        prefix,
                        path_id,
                    })
            })
            .collect()
    }
}

pub(in crate::manager) use rustbgpd_telemetry::reason_labels::UpdateGroupRecoveryFallbackCause as RecoveryFallbackCause;

impl RibManager {
    /// Expand named peers through their entry source and destination groups.
    /// Several movers in the same group must enumerate its members only once.
    pub(in crate::manager) fn replacement_summary_scope(
        &self,
        moves: impl IntoIterator<Item = (PeerId, Option<usize>)>,
    ) -> super::replacement_summaries::ReplacementSummaryScope {
        #[cfg(test)]
        let _phase = super::grouped_move_work::enter("summary scope");
        let mut scope = super::replacement_summaries::ReplacementSummaryScope::default();
        if self.summary_rx.is_none() || self.unicast_release_partial() {
            return scope;
        }
        for (peer, destination) in moves {
            #[cfg(test)]
            super::grouped_move_work::count("summary movers", 1);

            scope.peers.insert(peer);
            scope.groups.extend(self.grouped_member_of(peer));
            scope.groups.extend(destination);
            self.replacement_checkpoint(false);
        }
        for gid in &scope.groups {
            #[cfg(test)]
            super::grouped_move_work::count("summary distinct groups", 1);

            if let Some(group) = self.group_ribs.get(gid) {
                for &peer in &group.members {
                    #[cfg(test)]
                    super::grouped_move_work::count("summary group members", 1);

                    scope.peers.insert(peer);
                    self.replacement_checkpoint(false);
                }
            }
        }
        scope
    }

    /// The group id a registered peer is a member of, if any.
    pub(in crate::manager) fn grouped_member_of(&self, peer: PeerId) -> Option<usize> {
        match self.update_groups.members.get(&peer) {
            Some(GroupMembership::Grouped(id)) => Some(*id),
            _ => None,
        }
    }

    /// Whether `peer`'s outbound channel can never accept another update:
    /// the peer is deregistered, or its session receiver has been dropped
    /// (the session is gone). A full-but-open channel is NOT gone — it
    /// drains and the ordinary dirty resync retries it.
    pub(in crate::manager) fn outbound_channel_gone(&self, peer: PeerId) -> bool {
        self.outbound_peers
            .get(&peer)
            .is_none_or(tokio::sync::mpsc::Sender::is_closed)
    }

    /// Whether an open writer cannot admit a send, including a reload hold.
    pub(in crate::manager) fn outbound_channel_full(&self, peer: PeerId) -> bool {
        self.outbound_peers
            .get(&peer)
            .is_some_and(|sender| sender.capacity() == 0 || self.export_reload_held(peer))
    }

    pub(in crate::manager) fn group_recovery_fallback(
        &self,
        peer: PeerId,
    ) -> Option<RecoveryFallbackCause> {
        let session = *self.outbound_session_ids.get(&peer)?;
        let sender = self.outbound_peers.get(&peer)?;
        self.live_sessions
            .get(&peer)?
            .iter()
            .rev()
            .find(|record| record.session_id == session && record.outbound_tx.same_channel(sender))?
            .group_recovery_fallback
    }

    /// Whether this peer reads a fallback now, or would read back one that a
    /// refusal records now: the newest live record is its current outbound
    /// registration.
    pub(in crate::manager) fn group_recovery_fallback_durable(&self, peer: PeerId) -> bool {
        if self.group_recovery_fallback(peer).is_some() {
            return true;
        }
        let (Some(session), Some(sender)) = (
            self.outbound_session_ids.get(&peer),
            self.outbound_peers.get(&peer),
        ) else {
            return false;
        };
        self.live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .is_some_and(|record| {
                record.session_id == *session && record.outbound_tx.same_channel(sender)
            })
    }

    pub(in crate::manager) fn set_group_recovery_fallback(
        &mut self,
        peer: PeerId,
        cause: RecoveryFallbackCause,
    ) {
        if self.start_group_recovery_fallback(peer, cause) {
            warn!(%peer, cause = cause.as_str(), "update-group recovery lacks complete admitted proof; retaining conservative withdrawal duties");
        }
    }

    fn start_group_recovery_fallback(
        &mut self,
        peer: PeerId,
        cause: RecoveryFallbackCause,
    ) -> bool {
        if self.group_recovery_fallback(peer).is_some() {
            return false;
        }
        self.metrics.record_update_group_recovery_fallback(cause);
        if let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
        {
            record.group_recovery_fallback = Some(cause);
            return true;
        }
        false
    }

    pub(in crate::manager) fn record_group_recovery_refusal(
        &mut self,
        peer: PeerId,
        error: admitted_recovery::Failure,
        mark_dirty_on_refusal: bool,
    ) {
        #[cfg(feature = "bench-internals")]
        super::bench_support::record_group_capture_refusal(error);
        // A refused capture runs before the group table changes, so the counts
        // are still exact. A member that joined clean inside a hold has none
        // yet, and without them a new blackhole can wait for the release.
        if mark_dirty_on_refusal
            && self.selection_deferred_any()
            && self.stored_admitted_counts(peer).is_none()
            && let Some(counts) = self.clean_admitted_counts(peer)
        {
            self.set_initial_group_admitted_counts(peer, counts);
        }
        if self.start_group_recovery_fallback(peer, error.cause) {
            warn!(%peer, limiting_peer = ?error.limiting_peer,
                cause = error.cause.as_str(), attempted_peer_bytes = error.attempted_peer_bytes,
                attempted_daemon_bytes = error.attempted_daemon_bytes,
                "could not reserve admitted keys for update-group recovery");
        }
        if mark_dirty_on_refusal {
            self.mark_outbound_dirty_inner(peer, false);
        }
        self.refresh_group_recovery_gauges();
    }

    pub(in crate::manager) fn refresh_group_recovery_gauges(&self) {
        self.metrics.set_update_group_recovery_entries(
            i64::try_from(self.pending_group_admitted.entries()).unwrap_or(i64::MAX),
        );
        self.metrics.set_update_group_recovery_bytes(
            i64::try_from(self.pending_group_admitted.bytes()).unwrap_or(i64::MAX),
        );
        self.metrics.set_update_group_recovery_peak_bytes(
            i64::try_from(self.pending_group_admitted.peak_bytes()).unwrap_or(i64::MAX),
        );
    }

    /// Capture the actual OLD admitted projection before any desired mutation.
    /// A dirty member without proof must retain fallback, never reconstruct
    /// from its already-advanced desired table.
    pub(in crate::manager) fn capture_group_admitted_keys(&mut self, peer: PeerId) -> bool {
        self.capture_group_admitted_keys_inner(peer, true)
    }

    /// A proof refusal does not mean this send missed an update. Its caller
    /// retains fallback until admission succeeds or schedules the actual retry.
    pub(in crate::manager) fn capture_group_admitted_keys_for_send(
        &mut self,
        peer: PeerId,
    ) -> bool {
        self.capture_group_admitted_keys_inner(peer, false)
    }

    /// Capture a dirty private peer's admitted OLD as it joins a group, as a
    /// clean private joiner's capture does. A private Adj-RIB-Out commits
    /// only after its send succeeds (the commit reserves the writer before it
    /// changes the table), so while the peer is dirty its table still names
    /// exactly the unicast and VPN rows the peer was sent. A dirty member's group view, by contrast,
    /// advances before its send, which is why
    /// [`Self::capture_group_admitted_keys`] skips dirty peers. Without this
    /// proof the new member falls back, and inside a selection hold a
    /// fallback member's resync is refused while a withdrawal it cannot prove
    /// stays frozen, so its RTBH rows wait for the release. Candidate
    /// withdrawals an earlier dirty leave carried are on the wire but in
    /// neither record, and a regroup baseline the capture would prefer may
    /// predate rows the private session sent since, so a peer holding either
    /// keeps the fallback.
    pub(in crate::manager) fn seed_dirty_private_join_proof(&mut self, peer: PeerId) {
        if !self.dirty_peers.contains(&peer) || !self.private_table_is_actual_old(peer) {
            return;
        }
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                manager.capture_group_admitted_keys_with_readiness(peer, true, false)
            })
        });
    }

    /// The peer is private and its Adj-RIB-Out alone names what this writer
    /// was sent: no proof, refusal, residue or baseline owns part of it.
    fn private_table_is_actual_old(&self, peer: PeerId) -> bool {
        !(self.grouped_member_of(peer).is_some()
            || self.pending_extra_withdraws.contains_key(&peer)
            || self.pending_regroup_baseline.contains_key(&peer)
            || self.pending_group_admitted.contains_record(peer)
            || self.group_recovery_fallback(peer).is_some()
            || self.outbound_channel_gone(peer)
            || self.private_common_admission_incomplete(peer))
    }

    /// The admitted receipt a private peer takes into a group during
    /// selection deferral. A session that registered
    /// private inside the hold has no receipt, and the join clears the
    /// bodies that could still supply one. `None` when the table is not the
    /// whole wire. The caller stores it without parking the member's resync:
    /// the resync still owes whatever the new group changes, and a send that
    /// nothing counts clears the receipt.
    pub(in crate::manager) fn private_join_receipt(&self, peer: PeerId) -> Option<[usize; 8]> {
        let held = self.selection_receiver_held_families(peer).contains(&true);
        if !held || !self.private_table_is_actual_old(peer) {
            return None;
        }
        Some(
            self.adj_ribs_out
                .get(&peer)
                .map_or([0; 8], AdjRibOut::admitted_counts),
        )
    }

    /// No proof, fallback or dirt yet, and a live channel: a capture owns
    /// this member's next episode. Also used to decide that a limit raise or
    /// removal needs no recovery replay, so loosening this check affects that
    /// decision too.
    pub(super) fn group_capture_fresh(&self, peer: PeerId) -> bool {
        !(self.pending_group_admitted.contains_record(peer)
            || self.group_recovery_fallback(peer).is_some()
            || self.dirty_peers.contains(&peer)
            || self.outbound_channel_gone(peer))
    }

    fn capture_group_admitted_keys_inner(
        &mut self,
        peer: PeerId,
        mark_dirty_on_refusal: bool,
    ) -> bool {
        if !self.group_capture_fresh(peer) {
            return false;
        }
        // Ingest can capture OLD before its peer-boundary readiness drain.
        // Activate the interior checkpoints without admitting other work.
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                manager.capture_group_admitted_keys_with_readiness(
                    peer,
                    mark_dirty_on_refusal,
                    false,
                )
            })
        })
    }

    /// [`Self::capture_group_admitted_keys`] for each of `peers`, returning
    /// the members captured. Members of one group whose projections differ
    /// only by [`Self::shared_capture_group`]'s per-member exclusions share
    /// two walks of the group table; every other member is captured alone.
    pub(in crate::manager) fn capture_group_admitted_keys_batch(
        &mut self,
        peers: &[PeerId],
    ) -> Vec<PeerId> {
        self.capture_group_admitted_keys_batch_inner(peers, true)
    }

    /// The same for [`Self::capture_group_admitted_keys_for_send`].
    pub(in crate::manager) fn capture_group_admitted_keys_batch_for_send(
        &mut self,
        peers: &[PeerId],
    ) -> Vec<PeerId> {
        self.capture_group_admitted_keys_batch_inner(peers, false)
    }

    fn capture_group_admitted_keys_batch_inner(
        &mut self,
        peers: &[PeerId],
        mark_dirty_on_refusal: bool,
    ) -> Vec<PeerId> {
        let mut captured = Vec::new();
        let mut cohorts: Vec<(usize, Vec<PeerId>)> = Vec::new();
        let mut cohort_of: HashMap<usize, usize> = HashMap::new();
        for &peer in peers {
            match self.shared_capture_group(peer) {
                Some(gid) => {
                    let cohort = *cohort_of.entry(gid).or_insert_with(|| {
                        cohorts.push((gid, Vec::new()));
                        cohorts.len() - 1
                    });
                    cohorts[cohort].1.push(peer);
                }
                None => {
                    if self.capture_group_admitted_keys_inner(peer, mark_dirty_on_refusal) {
                        captured.push(peer);
                    }
                }
            }
        }
        for (gid, members) in cohorts {
            if let [peer] = members[..] {
                // A lone shared-capture candidate needs no cohort walk if
                // split horizon is its only per-member exclusion.
                let plain = !self.peer_rs_control.contains_key(&peer)
                    && !self.group_ribs[&gid].per_client_best;
                if super::with_executor_handoff(|| {
                    self.with_replacement_readiness(|manager| {
                        manager.capture_group_admitted_keys_with_readiness(
                            peer,
                            mark_dirty_on_refusal,
                            plain,
                        )
                    })
                }) {
                    captured.push(peer);
                }
                continue;
            }
            let served = super::with_executor_handoff(|| {
                self.with_replacement_readiness(|manager| {
                    manager.capture_group_cohort_with_readiness(
                        gid,
                        &members,
                        mark_dirty_on_refusal,
                    )
                })
            });
            captured.extend(served);
        }
        captured
    }

    /// The group whose cohort capture can serve `peer`. Its group projection
    /// ([`Self::capture_begun_group_admitted_keys`]) must equal the group's
    /// member-independent projection minus the rows it sources (those without
    /// a runner-up in a per-client-best lane) and, with
    /// RFC 7947 control, the control-indexed rows suppressed toward it.
    /// Every other per-member input sends it to its own capture: a regroup
    /// baseline, a lane whose runner-up can pass where OTC blocks the best
    /// route, VPN rows (RT filter), an
    /// exact-export rejection, an outbound prefix limit, or a control
    /// context the group's index does not hold.
    pub(super) fn shared_capture_group(&self, peer: PeerId) -> Option<usize> {
        if !self.group_capture_fresh(peer) || self.pending_regroup_baseline.contains_key(&peer) {
            return None;
        }
        let gid = self.grouped_member_of(peer)?;
        let group = self.group_ribs.get(&gid)?;
        let rs_control = self
            .peer_rs_control
            .get(&peer)
            .copied()
            .zip(self.peer_asn.get(&peer).copied());
        let otc_lane =
            group.per_client_best && super::distribution::otc_role_blocks(group.local_role);
        (!otc_lane
            && !group.stages_vpn()
            && group.table.vpn_len() == 0
            && self
                .peer_unexportable
                .get(&peer)
                .is_none_or(HashSet::is_empty)
            && !self.outbound_prefix_limits.contains_key(&peer)
            && group.rs_members.get(&peer).copied() == rs_control)
            .then_some(gid)
    }

    fn group_capture_checkpoint(&self) -> impl FnMut(bool, Option<&Self>) + use<> {
        let readiness = self.replacement_readiness.clone();
        #[cfg(test)]
        let observer = self.replacement_readiness_test_hook.clone();
        move |force, live| {
            #[cfg(test)]
            if force && let Some(observer) = &observer {
                observer("common_capture");
            }
            super::checkpoint_with_summary_reader(
                &readiness,
                cfg!(test).then_some("capture_group_admitted"),
                force,
                live,
            );
        }
    }

    /// One cohort capture of `members` (two or more, all fresh, all passing
    /// [`Self::shared_capture_group`] for `gid`), with each member that the
    /// shared pool cannot represent captured alone. Returns the captured.
    #[expect(
        clippy::too_many_lines,
        reason = "the cohort's begin, projection, capture, seal and per-member fallback stay one actor transaction"
    )]
    fn capture_group_cohort_with_readiness(
        &mut self,
        gid: usize,
        members: &[PeerId],
        mark_dirty_on_refusal: bool,
    ) -> Vec<PeerId> {
        use admitted_recovery::Key;
        let mut checkpoint = self.group_capture_checkpoint();
        let mut begun = Vec::with_capacity(members.len());
        for &peer in members {
            match self.with_summary_recovery_ledger(None, |ledger, _, _, live| {
                ledger.begin_capture_with_checkpoint(peer, &mut |force| checkpoint(force, live))
            }) {
                Ok(_) => begun.push(peer),
                Err(error) => {
                    self.record_group_recovery_refusal(peer, error, mark_dirty_on_refusal);
                }
            }
        }
        #[cfg(feature = "bench-internals")]
        let mut bench_draft = None;
        #[cfg(feature = "bench-internals")]
        let mut bench_slots = 0;
        #[cfg(test)]
        let projections = std::cell::Cell::new(0_usize);
        #[cfg(test)]
        let target_checks = std::cell::Cell::new(0_usize);
        #[cfg(test)]
        let row_observer = self.replacement_readiness_test_hook.clone();
        let Some(capture) =
            self.with_summary_recovery_ledger(Some(gid), |ledger, group, _, live| {
                let group = group?;
                #[cfg(feature = "bench-internals")]
                {
                    bench_slots = group.table.unicast_slot_count();
                    bench_draft = Some(super::bench_support::GroupCaptureDraft::begin(
                        group.recovery_snapshot,
                        bench_slots,
                    ));
                }
                let index: HashMap<PeerId, usize> = begun
                    .iter()
                    .enumerate()
                    .map(|(member, &peer)| (peer, member))
                    .collect();
                let controlled: Vec<(usize, PeerId, (u32, u32))> = begun
                    .iter()
                    .enumerate()
                    .filter_map(|(member, &peer)| {
                        let rs = group.rs_members.get(&peer).copied()?;
                        Some((member, peer, rs))
                    })
                    .collect();
                // Control members by each ASN a target can name them by
                // (`RsTargets::names`): their own and the route server's.
                let mut named: HashMap<u32, Vec<usize>> = HashMap::new();
                for (position, &(_, _, (rs_asn, member_asn))) in controlled.iter().enumerate() {
                    named.entry(member_asn).or_default().push(position);
                    if rs_asn != member_asn {
                        named.entry(rs_asn).or_default().push(position);
                    }
                }
                let local_role = group.local_role;
                // A member that is not the row's source keeps the staged route at its
                // own key, unless RFC 7947 control suppresses it toward that member:
                // only `rs_tagged` rows can, and only for members their targets name.
                let project = |staged: &Route| {
                    #[cfg(test)]
                    {
                        projections.set(projections.get() + 1);
                        if let Some(observer) = &row_observer {
                            observer("capture_old_cohort_key");
                        }
                    }
                    (!super::distribution::otc_egress_blocked(staged, local_role))
                        .then_some(Key::Unicast(staged.prefix, staged.path_id))
                };
                let exclude = |staged: &Route, excluded: &mut dyn FnMut(usize)| {
                    if let Some(&member) = index.get(&staged.peer)
                        && (!group.per_client_best
                            || group
                                .adv_entry_post_backstop_for(
                                    staged.peer,
                                    &staged.prefix,
                                    staged.path_id,
                                    group.rs_members.get(&staged.peer).copied(),
                                )
                                .is_none())
                    {
                        excluded(member);
                    }
                    if controlled.is_empty() {
                        return;
                    }
                    let key = (staged.prefix, staged.path_id);
                    let Some(targets) = group.rs_tagged.get(&key) else {
                        return;
                    };
                    // Visit only the members the row's targets name, each once.
                    let mut candidates = smallvec::SmallVec::<[usize; 8]>::new();
                    if targets.all {
                        candidates.extend(0..controlled.len());
                    } else {
                        for asn in &targets.asns {
                            candidates.extend(named.get(asn).into_iter().flatten().copied());
                        }
                        candidates.sort_unstable();
                        candidates.dedup();
                    }
                    for position in candidates {
                        #[cfg(test)]
                        target_checks.set(target_checks.get() + 1);
                        let (member, peer, rs) = controlled[position];
                        if peer != staged.peer
                            && group
                                .adv_entry_post_backstop_for(peer, &key.0, key.1, Some(rs))
                                .is_none()
                        {
                            excluded(member);
                        }
                    }
                };
                Some(ledger.capture_cohort_old_with_checkpoint(
                    &begun,
                    group.recovery_snapshot,
                    &group.table,
                    project,
                    exclude,
                    &mut |force| checkpoint(force, live),
                ))
            })
        else {
            return begun
                .into_iter()
                .filter(|&peer| {
                    self.capture_begun_group_admitted_keys(peer, mark_dirty_on_refusal, false)
                })
                .collect();
        };
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.group_capture_target_checks += target_checks.get();
            self.adj_rib_out_commit_stats.group_capture_projections += projections.get();
            self.adj_rib_out_commit_stats.group_table_captures += capture.shared.len();
        }
        let mut captured = Vec::with_capacity(begun.len());
        for (peer, error) in capture.failed {
            self.record_group_recovery_refusal(peer, error, mark_dirty_on_refusal);
        }
        for peer in capture.shared {
            if let Err(error) = self.with_summary_recovery_ledger(None, |ledger, _, _, live| {
                ledger.seal_capture_with_checkpoint(peer, &mut |force| checkpoint(force, live))
            }) {
                self.record_group_recovery_refusal(peer, error, mark_dirty_on_refusal);
                continue;
            }
            #[cfg(test)]
            self.assert_cohort_proof_matches_own_capture(peer);
            #[cfg(feature = "bench-internals")]
            {
                let draft = bench_draft.take().unwrap_or_else(|| {
                    super::bench_support::GroupCaptureDraft::begin(capture.handle, bench_slots)
                });
                draft.sealed_shared(
                    self.pending_group_admitted
                        .get(&peer)
                        .map_or(0, admitted_recovery::AdmittedKeyView::len),
                    capture.handle,
                    self.pending_group_admitted.bench_peer_charge(peer),
                    self.pending_group_admitted.bytes(),
                );
            }
            captured.push(peer);
        }
        // Like a member's own capture, publish the pool hint once a proof
        // on it is sealed.
        if !captured.is_empty()
            && let Some(group) = self.group_ribs.get_mut(&gid)
            && group.recovery_snapshot != capture.handle
        {
            group.recovery_keys_current = true;
            group.recovery_snapshot = capture.handle;
        }
        self.refresh_group_recovery_gauges();
        for peer in capture.individual {
            if self.capture_begun_group_admitted_keys(peer, mark_dirty_on_refusal, false) {
                captured.push(peer);
            }
        }
        captured
    }

    /// Test oracle: a proof served by a cohort capture equals the member's
    /// own group projection, key for key.
    #[cfg(test)]
    pub(in crate::manager) fn assert_cohort_proof_matches_own_capture(&self, peer: PeerId) {
        use admitted_recovery::Key;
        let group = &self.group_ribs[&self.grouped_member_of(peer).expect("grouped")];
        let rs_control = self
            .peer_rs_control
            .get(&peer)
            .copied()
            .zip(self.peer_asn.get(&peer).copied());
        let rejected = self.peer_unexportable.get(&peer);
        let limits = self.outbound_prefix_limits.get(&peer);
        let mut own: Vec<Key> = group
            .table
            .iter()
            .filter_map(|staged| {
                let route = group
                    .adv_entry_post_backstop_for(peer, &staged.prefix, staged.path_id, rs_control)?
                    .route;
                let key = ExactExportKey::Unicast(route.prefix, route.path_id);
                (!rejected.is_some_and(|keys| keys.contains(&key))
                    && limits.is_none_or(|limits| limits.admits_grouped(&route.prefix)))
                .then_some(Key::Unicast(route.prefix, route.path_id))
            })
            .collect();
        own.sort_unstable();
        own.dedup();
        let mut served: Vec<Key> = self
            .pending_group_admitted
            .get(&peer)
            .expect("sealed proof")
            .iter()
            .map(|key| Key::try_from(&key).expect("unicast key"))
            .collect();
        served.sort_unstable();
        assert_eq!(
            served, own,
            "{peer}: cohort proof differs from its own capture"
        );
    }

    fn capture_group_admitted_keys_with_readiness(
        &mut self,
        peer: PeerId,
        mark_dirty_on_refusal: bool,
        plain: bool,
    ) -> bool {
        let mut checkpoint = self.group_capture_checkpoint();
        if let Err(error) = self.with_summary_recovery_ledger(None, |ledger, _, _, live| {
            ledger.begin_capture_with_checkpoint(peer, &mut |force| checkpoint(force, live))
        }) {
            self.record_group_recovery_refusal(peer, error, mark_dirty_on_refusal);
            return false;
        }
        self.capture_begun_group_admitted_keys(peer, mark_dirty_on_refusal, plain)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keep the fallible old-view capture and its failure publication in one actor transaction"
    )]
    fn capture_begun_group_admitted_keys(
        &mut self,
        peer: PeerId,
        mark_dirty_on_refusal: bool,
        plain: bool,
    ) -> bool {
        use admitted_recovery::Key;
        let gid = self.grouped_member_of(peer);
        let filter = self.member_rt_filter(peer);
        let rs_control = self
            .peer_rs_control
            .get(&peer)
            .copied()
            .zip(self.peer_asn.get(&peer).copied());
        let mut checkpoint = self.group_capture_checkpoint();
        #[cfg(feature = "bench-internals")]
        let mut bench_capture = None;
        let mut snapshot_handle = None;
        #[cfg(test)]
        let projections = std::cell::Cell::new(0_usize);
        #[cfg(test)]
        let mut group_table_capture = false;
        #[cfg(test)]
        let observer = self.replacement_readiness_test_hook.clone();
        let result = if self.pending_regroup_baseline.contains_key(&peer) || gid.is_none() {
            let mut capture = |ledger: &mut admitted_recovery::AdmittedRecovery,
                               base: Option<&RegroupBaseline>,
                               rib: Option<&AdjRibOut>,
                               live: Option<&RibManager>| {
                let mut checkpoint = |force| checkpoint(force, live);
                let count = base.map_or_else(
                    || rib.map_or(0, |rib| rib.len().saturating_add(rib.vpn_len())),
                    |base| base.unicast.len().saturating_add(base.vpn.len()),
                );
                ledger.reserve_capture_with_checkpoint(peer, count, &mut checkpoint)?;
                if let Some(base) = base {
                    for &(prefix, path_id) in base.unicast.keys() {
                        checkpoint(false);
                        ledger.push_capture_with_checkpoint(
                            peer,
                            Key::Unicast(prefix, path_id),
                            &mut checkpoint,
                        )?;
                    }
                    for &key in base.vpn.keys() {
                        checkpoint(false);
                        ledger.push_capture_with_checkpoint(
                            peer,
                            Key::Vpn(key, 0),
                            &mut checkpoint,
                        )?;
                    }
                } else if let Some(rib) = rib {
                    for route in rib.iter() {
                        checkpoint(false);
                        ledger.push_capture_with_checkpoint(
                            peer,
                            Key::Unicast(route.prefix, route.path_id),
                            &mut checkpoint,
                        )?;
                    }
                    for route in rib.iter_vpn() {
                        checkpoint(false);
                        let key = route.key();
                        ledger.push_capture_with_checkpoint(
                            peer,
                            Key::Vpn(key.nlri_key, key.path_id),
                            &mut checkpoint,
                        )?;
                    }
                }
                Ok(())
            };
            if self.replacement_summary_groups.is_some() {
                self.with_summary_recovery_ledger(None, |ledger, _, _, live| {
                    let manager = live.expect("scoped recovery capture");
                    let base = manager.pending_regroup_baseline.get(&peer);
                    let rib = base
                        .is_none()
                        .then(|| manager.adj_ribs_out.get(&peer))
                        .flatten();
                    capture(ledger, base, rib, live)
                })
            } else {
                let base = self.pending_regroup_baseline.get(&peer);
                let rib = base
                    .is_none()
                    .then(|| self.adj_ribs_out.get(&peer))
                    .flatten();
                capture(&mut self.pending_group_admitted, base, rib, None)
            }
        } else {
            let mut capture = |ledger: &mut admitted_recovery::AdmittedRecovery,
                               group: Option<&GroupRibOut>,
                               ribs: &HashMap<PeerId, crate::adj_rib_in::AdjRibIn>,
                               rejected: Option<&HashSet<ExactExportKey>>,
                               limits: Option<
                &super::outbound_prefix_limits::OutboundPrefixLimits,
            >,
                               live: Option<&RibManager>| {
                let Some(group) = group else {
                    return Ok(());
                };
                let mut checkpoint = |force| checkpoint(force, live);
                #[cfg(test)]
                {
                    group_table_capture = true;
                }
                #[cfg(feature = "bench-internals")]
                let bench_draft = super::bench_support::GroupCaptureDraft::begin(
                    group.recovery_snapshot,
                    group.table.unicast_slot_count(),
                );
                let old_filter = filter.as_ref();
                let project_uc = |staged: &Route| {
                    #[cfg(test)]
                    {
                        projections.set(projections.get() + 1);
                        if let Some(observer) = &observer {
                            observer("capture_old_peer_key");
                        }
                    }
                    let entry = group.adv_entry_post_backstop_for(
                        peer,
                        &staged.prefix,
                        staged.path_id,
                        rs_control,
                    )?;
                    let route = entry.route;
                    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
                    (!rejected.is_some_and(|keys| keys.contains(&key))
                        && limits.is_none_or(|limits| limits.admits_grouped(&route.prefix)))
                    .then_some(Key::Unicast(route.prefix, route.path_id))
                };
                let project_vpn = |route: &VpnRibRoute| {
                    #[cfg(test)]
                    projections.set(projections.get() + 1);
                    (group.stages_vpn()
                        && route.peer != peer
                        && rt_passes(old_filter, group.vpn_rt_ecs(route))
                        && !rejected
                            .is_some_and(|keys| keys.contains(&ExactExportKey::Vpn(route.key()))))
                    .then(|| {
                        let key = route.key();
                        Key::Vpn(key.nlri_key, key.path_id)
                    })
                };
                let shortcut = if plain {
                    ledger.capture_plain_old(peer, group, ribs, &mut checkpoint)
                } else {
                    Ok(None)
                };
                let result = match shortcut {
                    Ok(Some(outcome)) => Ok(outcome),
                    // An optional allocation refused once must go straight
                    // to flat capture, not try to build the same pool twice.
                    other => ledger.capture_full_old_with_checkpoint(
                        peer,
                        group.recovery_snapshot,
                        &group.table,
                        other.is_ok(),
                        project_uc,
                        project_vpn,
                        &mut checkpoint,
                    ),
                };
                if let Ok(outcome) = &result {
                    snapshot_handle = outcome.handle;
                }
                #[cfg(feature = "bench-internals")]
                if let Ok(outcome) = &result {
                    bench_capture = Some((bench_draft, *outcome));
                }
                result.map(|_| ())
            };
            if self.replacement_summary_groups.is_some() {
                self.with_summary_recovery_ledger(gid, |ledger, group, _, live| {
                    let manager = live.expect("scoped recovery capture");
                    capture(
                        ledger,
                        group,
                        &manager.ribs,
                        manager.peer_unexportable.get(&peer),
                        manager.outbound_prefix_limits.get(&peer),
                        live,
                    )
                })
            } else {
                capture(
                    &mut self.pending_group_admitted,
                    gid.and_then(|gid| self.group_ribs.get(&gid)),
                    &self.ribs,
                    self.peer_unexportable.get(&peer),
                    self.outbound_prefix_limits.get(&peer),
                    None,
                )
            }
        };
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.group_table_captures += usize::from(group_table_capture);
            self.adj_rib_out_commit_stats.group_capture_projections += projections.get();
        }
        if let (Some(gid), Some(handle)) = (gid, snapshot_handle) {
            let group = self.group_ribs.get_mut(&gid).expect("captured group");
            if group.recovery_snapshot != Some(handle) {
                group.recovery_keys_current = true;
                group.recovery_snapshot = Some(handle);
            }
        }
        if let Err(error) = result {
            self.record_group_recovery_refusal(peer, error, mark_dirty_on_refusal);
            return false;
        }
        if let Err(error) = self.with_summary_recovery_ledger(None, |ledger, _, _, live| {
            ledger.seal_capture_with_checkpoint(peer, &mut |force| checkpoint(force, live))
        }) {
            self.record_group_recovery_refusal(peer, error, mark_dirty_on_refusal);
            return false;
        }
        #[cfg(feature = "bench-internals")]
        if let Some((draft, outcome)) = bench_capture {
            draft.sealed(
                outcome,
                self.pending_group_admitted.bench_peer_charge(peer),
                self.pending_group_admitted.bytes(),
            );
        }
        self.refresh_group_recovery_gauges();
        true
    }

    pub(in crate::manager) fn prepare_empty_group_recovery_admission<A>(
        &mut self,
        peer: PeerId,
        candidates: A,
    ) where
        A: Iterator<Item = Option<admitted_recovery::Key>>,
    {
        use admitted_recovery::Key;
        if self
            .pending_group_admitted
            .initial_replay_sparse_len(peer)
            .is_some()
        {
            return;
        }
        if self
            .pending_group_admitted
            .get(&peer)
            .is_none_or(|proof| !proof.takes_group_pool())
        {
            return;
        }
        let Some(gid) = self.grouped_member_of(peer) else {
            return;
        };
        let handle =
            self.with_summary_recovery_ledger(Some(gid), |ledger, group, readiness, live| {
                let group = group?;
                let mut checkpoint =
                    |force| super::checkpoint_with_summary_reader(readiness, None, force, live);
                let shape = candidates.fold((0, 0), |(count, additions), candidate| {
                    checkpoint(false);
                    let Some(key) = candidate else {
                        return (count, additions);
                    };
                    let present = ledger
                        .candidate_universe_contains(
                            peer,
                            group.recovery_snapshot,
                            &key,
                            &mut checkpoint,
                        )
                        .unwrap_or_else(|| match key {
                            Key::Unicast(prefix, path_id) => {
                                group.table.get(&prefix, path_id).is_some()
                            }
                            Key::Vpn(nlri_key, path_id) => {
                                group.stages_vpn()
                                    && group
                                        .table
                                        .get_vpn(&VpnRibRouteKey { nlri_key, path_id })
                                        .is_some()
                            }
                        });
                    (count + 1, additions + usize::from(!present))
                });
                ledger
                    .share_group_capture_with_checkpoint(
                        peer,
                        group.recovery_snapshot,
                        &group.table,
                        shape,
                        &mut checkpoint,
                    )
                    .ok()
                    .flatten()
            });
        if let Some(handle) = handle {
            let group = self.group_ribs.get_mut(&gid).expect("captured group");
            // An empty proof can already own a different, older pool.
            group.recovery_keys_current &= group.recovery_snapshot == Some(handle);
            group.recovery_snapshot = Some(handle);
        }
    }

    /// Keep actual admission across omitted initial rows or a frozen old view.
    /// Complete family recovery retires this proof independently of marker grace.
    pub(super) fn retain_initial_group_admitted(&self, peer: PeerId) -> bool {
        if self.is_initial_member_replay(peer) {
            return true;
        }
        self.outbound_session_ids
            .get(&peer)
            .is_some_and(|session_id| {
                self.live_sessions.get(&peer).is_some_and(|records| {
                    records.iter().any(|record| {
                        record.session_id == *session_id
                            && (record.selection_initial_pending
                                || record.held_policy_page.iter().any(Option::is_some)
                                || record
                                    .selection_partial_pending
                                    .into_iter()
                                    .any(|held| held))
                            && self
                                .outbound_peers
                                .get(&peer)
                                .is_some_and(|outbound| record.outbound_tx.same_channel(outbound))
                    })
                })
            })
    }

    /// A clean initial join may omit desired group rows without becoming
    /// dirty. Only its exact current-session proof describes admission then.
    pub(super) fn initial_group_admitted(
        &self,
        peer: PeerId,
    ) -> Option<admitted_recovery::AdmittedKeyView<'_>> {
        self.retain_initial_group_admitted(peer)
            .then(|| self.pending_group_admitted.get(&peer))
            .flatten()
    }

    pub(super) fn initial_group_admitted_counts(&self, peer: PeerId) -> Option<[usize; 8]> {
        self.retain_initial_group_admitted(peer)
            .then(|| self.stored_admitted_counts(peer))
            .flatten()
    }

    /// This session's valid counts, also while nothing retains them.
    fn stored_admitted_counts(&self, peer: PeerId) -> Option<[usize; 8]> {
        let session = self.outbound_session_ids.get(&peer)?;
        self.live_sessions
            .get(&peer)?
            .iter()
            .find(|record| record.session_id == *session)
            .and_then(|record| {
                record
                    .selection_initial_admitted_valid
                    .then_some(record.selection_initial_admitted)
            })
    }

    /// Seed once at the exceptional initial replay. Ordinary sends never
    /// walk the proof universe.
    pub(super) fn seed_initial_group_admitted_counts(&mut self, peer: PeerId) {
        let counts = self.count_initial_group_admitted(peer, |force| {
            self.replacement_checkpoint(force);
        });
        if let Some(counts) = counts {
            self.set_initial_group_admitted_counts(peer, counts);
        }
    }

    /// The counts of a client's record, from a walk of all its keys.
    fn count_initial_group_admitted(
        &self,
        peer: PeerId,
        checkpoint: impl FnMut(bool),
    ) -> Option<[usize; 8]> {
        let mut counts = [0; 8];
        let mut previous_prefix = None;
        let admitted = self.initial_group_admitted(peer)?;
        for key in admitted.iter_with_checkpoint(checkpoint) {
            let (slot, host) = match key {
                ExactExportKey::Unicast(prefix, _) => {
                    let slot = usize::from(matches!(prefix, Prefix::V6(_)));
                    if previous_prefix != Some(prefix) {
                        counts[4 + slot] += 1;
                        previous_prefix = Some(prefix);
                    }
                    (slot, is_unicast_host(&prefix))
                }
                ExactExportKey::Vpn(key) => (2 + usize::from(key.afi_safi().0 == Afi::Ipv6), false),
                _ => continue,
            };
            counts[slot] += 1;
            if host {
                counts[6 + slot] += 1;
            }
        }
        Some(counts)
    }

    pub(super) fn set_initial_group_admitted_counts(&mut self, peer: PeerId, counts: [usize; 8]) {
        if let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
        {
            record.selection_initial_admitted = counts;
            record.selection_initial_admitted_valid = true;
        }
    }

    /// A send that nothing counted has changed this writer's rows, so its
    /// receipt no longer describes the wire. Clear it even while no retention
    /// exposes it: a later hold would otherwise read a stale count as proof.
    /// An exact zero survives a send that `adds_rows` none.
    pub(super) fn clear_uncounted_admitted_receipt(&mut self, peer: PeerId, adds_rows: bool) {
        if let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
            && (adds_rows || record.selection_initial_admitted != [0; 8])
        {
            record.selection_initial_admitted = [0; 8];
            record.selection_initial_admitted_valid = false;
        }
    }

    /// [`Self::planned_initial_group_admitted_counts`] for a replay page at
    /// path ID zero, with nothing withdrawn. With `positions` the member may
    /// hold some of the rows, and each one's proof position tells which.
    /// Each other row it does not source is a new key. A grouped unicast
    /// identity is path ID zero, so it is a new prefix too, and no key needs
    /// a lookup.
    pub(super) fn planned_fresh_initial_group_admitted_counts(
        &self,
        peer: PeerId,
        announce: &[Route],
        positions: Option<&[u32]>,
        source_exclusion: Option<PeerId>,
    ) -> Option<[usize; 8]> {
        let mut counts = self.initial_group_admitted_counts(peer)?;
        let admitted = self.initial_group_admitted(peer);
        let held = |at: usize, route: &Route| {
            positions
                .zip(admitted)
                .is_some_and(|(positions, admitted)| {
                    admitted.admitted_at(positions[at], route.prefix)
                })
        };
        #[cfg(test)]
        if let Some(admitted) = admitted {
            admitted_recovery::uncounted(|| {
                for (at, route) in announce.iter().enumerate() {
                    assert!(
                        source_exclusion == Some(route.peer)
                            || held(at, route)
                            || (!admitted.contains(&ExactExportKey::Unicast(route.prefix, 0))
                                && admitted.unicast_prefix_paths(route.prefix, &mut |_| {}) == 0),
                        "{peer} already holds {}, counted as a fresh row",
                        route.prefix
                    );
                }
            });
        }
        for (at, route) in announce.iter().enumerate() {
            self.replacement_checkpoint(false);
            if source_exclusion == Some(route.peer) || held(at, route) {
                continue;
            }
            let slot = usize::from(matches!(route.prefix, Prefix::V6(_)));
            counts[slot] = counts[slot].checked_add(1)?;
            counts[4 + slot] = counts[4 + slot].checked_add(1)?;
            if is_unicast_host(&route.prefix) && counts[6 + slot] != usize::MAX {
                counts[6 + slot] = counts[6 + slot].checked_add(1)?;
            }
        }
        Some(counts)
    }

    /// Unique final ANN/WD identities, with ANN winning same-key overlap.
    /// Withdrawals are sorted by the existing proof-commit preparation.
    pub(super) fn planned_initial_group_admitted_counts(
        &self,
        peer: PeerId,
        announce: &[Route],
        withdraw: &[(Prefix, u32)],
        source_exclusion: Option<PeerId>,
        vpn_announce: &[VpnRibRoute],
        vpn_withdraw: &[VpnRibRouteKey],
    ) -> Option<[usize; 8]> {
        let mut counts = self.initial_group_admitted_counts(peer)?;
        let admitted = self.initial_group_admitted(peer)?;
        let mut prefixes: crate::fast_hash::FastMap<Prefix, (usize, usize)> =
            crate::fast_hash::FastMap::with_capacity_and_hasher(
                announce.len() + withdraw.len(),
                crate::fast_hash::FastState::default(),
            );
        for &(prefix, path_id) in withdraw {
            self.replacement_checkpoint(false);
            if admitted.contains(&ExactExportKey::Unicast(prefix, path_id)) {
                let slot = usize::from(matches!(prefix, Prefix::V6(_)));
                counts[slot] = counts[slot].checked_sub(1)?;
                if is_unicast_host(&prefix) && counts[6 + slot] != usize::MAX {
                    counts[6 + slot] = counts[6 + slot].checked_sub(1)?;
                }
                let entry = prefixes.entry(prefix).or_insert_with(|| {
                    let old = admitted
                        .unicast_prefix_paths(prefix, &mut |_| self.replacement_checkpoint(false));
                    (old, old)
                });
                entry.1 = entry.1.checked_sub(1)?;
            }
        }
        for key in vpn_withdraw {
            self.replacement_checkpoint(false);
            if admitted.contains(&ExactExportKey::Vpn(key.clone())) {
                let slot = 2 + usize::from(key.afi_safi().0 == Afi::Ipv6);
                counts[slot] = counts[slot].checked_sub(1)?;
            }
        }
        for route in announce {
            self.replacement_checkpoint(false);
            if source_exclusion == Some(route.peer) {
                continue;
            }
            let key = (route.prefix, route.path_id);
            if !admitted.contains(&ExactExportKey::Unicast(key.0, key.1))
                || withdraw.binary_search(&key).is_ok()
            {
                let slot = usize::from(matches!(route.prefix, Prefix::V6(_)));
                counts[slot] = counts[slot].checked_add(1)?;
                if is_unicast_host(&route.prefix) && counts[6 + slot] != usize::MAX {
                    counts[6 + slot] = counts[6 + slot].checked_add(1)?;
                }
                let entry = prefixes.entry(route.prefix).or_insert_with(|| {
                    let old = admitted.unicast_prefix_paths(route.prefix, &mut |_| {
                        self.replacement_checkpoint(false);
                    });
                    (old, old)
                });
                entry.1 = entry.1.checked_add(1)?;
            }
        }
        for route in vpn_announce {
            self.replacement_checkpoint(false);
            let key = route.key();
            if !admitted.contains(&ExactExportKey::Vpn(key.clone()))
                || vpn_withdraw
                    .binary_search_by_key(&(key.nlri_key, key.path_id), |key| {
                        (key.nlri_key, key.path_id)
                    })
                    .is_ok()
            {
                let slot = 2 + usize::from(key.afi_safi().0 == Afi::Ipv6);
                counts[slot] = counts[slot].checked_add(1)?;
            }
        }
        for (prefix, (old, new)) in prefixes {
            self.replacement_checkpoint(false);
            let slot = 4 + usize::from(matches!(prefix, Prefix::V6(_)));
            if old == 0 && new != 0 {
                counts[slot] = counts[slot].checked_add(1)?;
            }
            if old != 0 && new == 0 {
                counts[slot] = counts[slot].checked_sub(1)?;
            }
        }
        Some(counts)
    }

    pub(super) fn selection_local_source_changed_for_key(
        &self,
        prefix: &Prefix,
        source: crate::adj_rib_out::LocalExportSource,
    ) -> bool {
        self.ribs
            .get(&PeerId::LOCAL)
            .and_then(|rib| rib.get(prefix, source.path_id))
            .and_then(crate::adj_rib_out::LocalExportSource::from_route)
            != Some(source)
    }

    /// A frozen local source that disappears or loses RTBH eligibility needs
    /// actual-key replay even if another globally selected source is unchanged.
    pub(super) fn selection_local_source_changed(
        &self,
        peer: PeerId,
        prefixes: &HashSet<Prefix>,
    ) -> bool {
        let Some(out) = self.adj_ribs_out.get(&peer) else {
            return false;
        };
        let changed = |prefix, output_id| {
            out.local_export_source(&prefix, output_id)
                .is_some_and(|source| self.selection_local_source_changed_for_key(&prefix, source))
        };
        for &prefix in prefixes {
            self.replacement_checkpoint(false);
            if let Some(proof) = self.initial_group_admitted(peer) {
                let mut any = false;
                proof.visit_unicast_prefix_paths(
                    prefix,
                    &mut |force| self.replacement_checkpoint(force),
                    &mut |path_id| any |= changed(prefix, path_id),
                );
                if any {
                    return true;
                }
            } else if self.add_path_send_max_for_prefix(peer, &prefix) == 0 {
                // A keys-only handoff keeps writer provenance, not bodies.
                if changed(prefix, 0) {
                    return true;
                }
            } else if out.iter_prefix(&prefix).any(|route| {
                self.replacement_checkpoint(false);
                changed(prefix, route.path_id)
            }) {
                return true;
            }
        }
        false
    }

    pub(super) fn selection_partial_caught_up(&self, peer: PeerId) -> bool {
        self.selection_resync_held(peer)
            && self
                .outbound_session_ids
                .get(&peer)
                .and_then(|session| {
                    self.live_sessions
                        .get(&peer)?
                        .iter()
                        .find(|record| record.session_id == *session)
                })
                .is_some_and(|record| record.selection_partial_caught_up)
    }

    /// Whether a dirty or forced resync of `peer` is still to run: one a
    /// selection gate held for a family has caught up for the rest.
    pub(super) fn resync_pending(&self, peer: PeerId) -> bool {
        (self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer))
            && !self.selection_partial_caught_up(peer)
    }

    pub(super) fn set_selection_partial_caught_up(&mut self, peer: PeerId, caught_up: bool) {
        if let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
            && record.selection_partial_caught_up != caught_up
        {
            record.selection_partial_caught_up = caught_up;
            self.refresh_eor_retry(peer);
        }
    }

    pub(super) fn selection_resync_held(&self, peer: PeerId) -> bool {
        let Some(session) = self.outbound_session_ids.get(&peer) else {
            return false;
        };
        let Some(record) = self.live_sessions.get(&peer).and_then(|records| {
            records.iter().find(|record| {
                record.session_id == *session
                    && self
                        .outbound_peers
                        .get(&peer)
                        .is_some_and(|outbound| record.outbound_tx.same_channel(outbound))
            })
        }) else {
            return false;
        };
        record
            .selection_partial_pending
            .into_iter()
            .zip([
                (Afi::Ipv4, Safi::Unicast),
                (Afi::Ipv6, Safi::Unicast),
                (Afi::Ipv4, Safi::MplsVpn),
                (Afi::Ipv6, Safi::MplsVpn),
            ])
            .any(|(pending, family)| pending && self.selection_deferred(family))
    }

    pub(super) fn selection_receiver_held_families(&self, peer: PeerId) -> [bool; 4] {
        [
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
        ]
        .map(|family| {
            self.selection_deferred(family)
                && self
                    .peer_sendable_families
                    .get(&peer)
                    .is_some_and(|families| families.contains(&family))
        })
    }

    /// Both unicast families are negotiated; one is held and the other has
    /// neither a selection hold nor an unfinished release on this writer.
    pub(super) fn has_live_unicast_sibling(&self, peer: PeerId) -> bool {
        let Some(families) = self.peer_sendable_families.get(&peer) else {
            return false;
        };
        let unicast = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        unicast.iter().all(|family| families.contains(family))
            && unicast
                .iter()
                .any(|&family| self.selection_deferred(family))
            && unicast
                .iter()
                .any(|&family| !self.selection_peer_convergence_held(peer, family))
    }

    pub(super) fn private_unicast_admission_incomplete(&self, peer: PeerId) -> bool {
        self.grouped_member_of(peer).is_none()
            && self.retain_initial_group_admitted(peer)
            && self.initial_group_admitted_counts(peer).map_or_else(
                || self.dirty_peers.contains(&peer) && self.group_recovery_fallback(peer).is_some(),
                |counts| {
                    counts[0] + counts[1] != self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::len)
                },
            )
    }

    pub(super) fn private_vpn_admission_incomplete(&self, peer: PeerId) -> bool {
        self.vpn_grouped_member_of(peer).is_none()
            && self.retain_initial_group_admitted(peer)
            && self.initial_group_admitted_counts(peer).map_or_else(
                || self.dirty_peers.contains(&peer) && self.group_recovery_fallback(peer).is_some(),
                |counts| {
                    counts[2] + counts[3]
                        != self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::vpn_len)
                },
            )
    }

    /// A current cache can prove that private bodies still cover every actual row.
    pub(super) fn private_common_admission_complete(&self, peer: PeerId) -> bool {
        self.grouped_member_of(peer).is_none()
            && self.vpn_grouped_member_of(peer).is_none()
            && self
                .initial_group_admitted_counts(peer)
                .is_some_and(|counts| {
                    self.adj_ribs_out.get(&peer).is_some_and(|rib| {
                        let lens = rib.family_lens();
                        lens.unicast == [counts[0], counts[1]] && lens.vpn == [counts[2], counts[3]]
                    })
                })
    }

    pub(super) fn private_common_admission_incomplete(&self, peer: PeerId) -> bool {
        self.private_unicast_admission_incomplete(peer)
            || self.private_vpn_admission_incomplete(peer)
    }

    pub(super) fn actual_unicast_advertised_count(&self, peer: PeerId) -> usize {
        self.initial_group_admitted_counts(peer)
            .map(|counts| counts[0] + counts[1])
            .or_else(|| self.grouped_advertised_count(peer))
            .unwrap_or_else(|| self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::len))
    }

    /// Capture actual admission before dormant-to-active staging can dirty it.
    ///
    /// `woken` has the counts of clean clients that the start of the hold has
    /// marked dirty since.
    pub(super) fn retain_selection_group_admission(
        &mut self,
        newly_held: &HashSet<(Afi, Safi)>,
        woken: &FastMap<PeerId, [usize; 8]>,
    ) {
        let peers: Vec<_> = self
            .outbound_peers
            .keys()
            .inspect(|_| self.replacement_checkpoint(false))
            .copied()
            // A receiver already held for its own families was captured then,
            // or registered into that hold. Capturing it again would make it
            // record every row of its release for another family's hold.
            .filter(|peer| {
                self.peer_sendable_families
                    .get(peer)
                    .is_some_and(|families| {
                        newly_held.iter().any(|family| {
                            matches!(family.1, Safi::Unicast | Safi::MplsVpn)
                                && families.contains(family)
                        })
                    })
            })
            .collect();
        let mut visits = self.frozen_group_local_visit_budget(newly_held);
        // No table or membership changes can interleave with this hook.
        // Host routes are counted in one read for each group, never on a send.
        let mut host_counts = FastMap::default();
        // Members of one group share a walk of its table.
        let (mut live, mut others) = (Vec::new(), Vec::new());
        let mut before = Vec::with_capacity(peers.len());
        for peer in peers {
            self.replacement_checkpoint(false);
            // A writer already dirty here may have missed a replacement before
            // the hold, when no pass recorded its key. Owe each blackholing
            // local row once more, as `defer_unsent_outbound_pass` does.
            if self.dirty_peers.contains(&peer)
                && self.grouped_member_of(peer).is_some()
                && let Some(rib) = self.adj_ribs_out.get(&peer)
            {
                let keys: Vec<_> = rib
                    .local_export_sources()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .filter(|(key, source)| {
                        source.deferral_exempt
                            && newly_held.contains(&super::helpers::prefix_family(&key.0))
                    })
                    .map(|(key, _)| *key)
                    .collect();
                if !keys.is_empty() {
                    self.pending_extra_withdraws
                        .entry(peer)
                        .or_default()
                        .unicast
                        .extend(keys);
                }
            }
            // Freeze known clean counts before a bounded capture can refuse;
            // desired group state may advance after this activation hook.
            let previous = self
                .initial_group_admitted_counts(peer)
                .or_else(|| self.clean_admitted_counts(peer))
                .or_else(|| woken.get(&peer).copied());
            // Taking a snapshot does not miss a send. Keep a clean dual-stack
            // writer on the delta path for its live family. A real refusal to
            // enqueue still marks it dirty and retains its recovery duties.
            if self.has_live_unicast_sibling(peer)
                && self.group_capture_fresh(peer)
                && self.grouped_member_of(peer).is_some()
                && !self.force_outbound_peers.contains(&peer)
                && !self.pending_regroup_baseline.contains_key(&peer)
                && !self.pending_extra_withdraws.contains_key(&peer)
            {
                live.push(peer);
            } else {
                others.push(peer);
            }
            before.push((peer, previous));
        }
        self.capture_group_admitted_keys_batch_for_send(&live);
        self.capture_group_admitted_keys_batch(&others);
        for (peer, previous) in before {
            self.replacement_checkpoint(false);
            self.capture_frozen_group_locals(peer, &mut visits);
            #[cfg(test)]
            if self.grouped_member_of(peer).is_some()
                && !self.dirty_peers.contains(&peer)
                && !self.force_outbound_peers.contains(&peer)
                && !self.pending_regroup_baseline.contains_key(&peer)
                && self.held_policy_mask(peer) == 0
            {
                self.assert_local_sources_match_group(peer);
            }
            self.retain_record_for_held_families(peer);
            // The counts from before the capture describe the same rows, so
            // the record of a client is walked only if there are none.
            if let Some(mut previous) = previous {
                if (previous[6] == usize::MAX || previous[7] == usize::MAX)
                    && let Some(hosts) = self.refused_group_hosts(peer, &mut host_counts)
                {
                    previous[6..].copy_from_slice(&hosts);
                }
                #[cfg(test)]
                if let Some(counts) = self.count_initial_group_admitted(peer, |_| {}) {
                    assert_eq!(previous, counts, "{peer}: counts of the record");
                }
                self.set_initial_group_admitted_counts(peer, previous);
            } else {
                self.seed_initial_group_admitted_counts(peer);
            }
        }
        self.refresh_group_residue_gauge();
    }

    /// The counts of what a clean writer was sent, from its group or private
    /// table. `None` for a writer that missed a send or a move, and for one
    /// whose admission is retained: a hold may have left out rows that its
    /// group has, so only its own counts describe it. A grouped member's host
    /// counts stay unknown: a recount walks the table.
    pub(super) fn clean_admitted_counts(&self, peer: PeerId) -> Option<[usize; 8]> {
        if self.dirty_peers.contains(&peer)
            || self.pending_regroup_baseline.contains_key(&peer)
            || self.retain_initial_group_admitted(peer)
        {
            return None;
        }
        if self.grouped_member_of(peer).is_none() {
            return self.adj_ribs_out.get(&peer).map(AdjRibOut::admitted_counts);
        }
        let uc = self.grouped_advertised_unicast_lens(peer)?;
        let vpn = self.grouped_vpn_advertised_lens(peer).unwrap_or([0; 2]);
        Some([
            uc[0],
            uc[1],
            vpn[0],
            vpn[1],
            uc[0],
            uc[1],
            usize::MAX,
            usize::MAX,
        ])
    }

    pub(super) fn complete_initial_selection_replay(&mut self, peer: PeerId) {
        let was_retained = self.retain_initial_group_admitted(peer);
        let still_held = self.eor.families(peer).any(|family| {
            matches!(
                family,
                (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast | Safi::MplsVpn)
            ) && self.selection_peer_convergence_held(peer, family)
        });
        // A session that sent its marker before the startup hold still needs
        // its actual admitted rows until both release frontiers have passed.
        let release_pending = [Afi::Ipv4, Afi::Ipv6].into_iter().any(|afi| {
            let family = (afi, Safi::Unicast);
            (self.owed_release_open(family)
                || self.release_marker_pending(peer, family)
                || self
                    .held_policy_page(peer, usize::from(afi == Afi::Ipv6))
                    .is_some()
                || self.late_release_join_pending(peer, family))
                && self
                    .peer_sendable_families
                    .get(&peer)
                    .is_some_and(|families| families.contains(&family))
        });
        if !still_held
            && !self.is_initial_member_replay(peer)
            && !release_pending
            && !self.selection_resync_held(peer)
            && let Some(session_id) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session_id)
        {
            record.selection_initial_pending = false;
            record.selection_partial_pending = [false; 4];
            record.selection_partial_caught_up = false;
            record.selection_initial_admitted = [0; 8];
            record.selection_initial_admitted_valid = false;
        }
        if was_retained && !self.retain_initial_group_admitted(peer) {
            self.publish_adj_out_counts(peer);
        }
    }

    /// A staged or released family can owe rows even when another family
    /// still keeps the receiver's partial recovery parked.
    pub(super) fn wake_selection_partial_recovery(&mut self, family: (Afi, Safi)) {
        let peers: Vec<_> = self
            .dirty_peers
            .iter()
            .chain(&self.force_outbound_peers)
            .inspect(|_| self.replacement_checkpoint(false))
            .copied()
            .filter(|peer| {
                self.peer_sendable_families
                    .get(peer)
                    .is_some_and(|families| families.contains(&family))
            })
            .collect();
        for peer in peers {
            self.replacement_checkpoint(false);
            self.set_selection_partial_caught_up(peer, false);
        }
    }

    /// Clean receivers may have no delta at release (for example source-
    /// suppressed rows). Their completed hold still retires its own proof.
    pub(super) fn retire_settled_selection_admission(&mut self) {
        let peers: Vec<_> = self
            .outbound_peers
            .keys()
            .inspect(|_| self.replacement_checkpoint(false))
            .copied()
            .filter(|peer| {
                self.retain_initial_group_admitted(*peer)
                    && !self.dirty_peers.contains(peer)
                    && !self.force_outbound_peers.contains(peer)
                    && !self.selection_resync_held(*peer)
            })
            .collect();
        for peer in peers {
            self.replacement_checkpoint(false);
            self.complete_initial_selection_replay(peer);
            self.retire_completed_initial_group_admitted(peer);
        }
    }

    pub(super) fn retire_completed_initial_group_admitted(&mut self, peer: PeerId) {
        if !self.retain_initial_group_admitted(peer)
            && !self.dirty_peers.contains(&peer)
            && !self.pending_regroup_baseline.contains_key(&peer)
            && self.finish_evpn_recovery(peer)
        {
            self.release_group_admitted_keys(peer);
        }
    }

    /// Publish the unicast and VPN advertised counts of `peer` from its
    /// current tables, then queue a recovery for a blocked family with
    /// headroom. Runs when the last initial-selection hold clears and after
    /// a completed resync. Scans no table.
    fn publish_adj_out_counts(&mut self, peer: PeerId) {
        let private = self.adj_ribs_out.get(&peer).map(AdjRibOut::family_lens);
        let unicast = self
            .grouped_advertised_unicast_lens(peer)
            .unwrap_or_else(|| private.map_or([0; 2], |lens| lens.unicast));
        let vpn = self
            .grouped_vpn_advertised_lens(peer)
            .unwrap_or_else(|| private.map_or([0; 2], |lens| lens.vpn));
        let series = self.peer_series(peer);
        super::helpers::set_adj_rib_out_prefixes(
            &series,
            super::helpers::UNICAST_FAMILIES,
            unicast,
        );
        super::helpers::set_adj_rib_out_prefixes(&series, super::helpers::L3VPN_FAMILIES, vpn);
        self.refresh_outbound_gauges(peer);
        self.recover_outbound_limit_headroom(peer);
    }

    pub(in crate::manager) fn release_group_admitted_keys(&mut self, peer: PeerId) {
        let readiness = self.replacement_readiness.clone();
        self.pending_group_admitted
            .remove_with_checkpoint(&peer, &mut |force| {
                super::replacement_readiness_checkpoint(&readiness, force);
            });
        if let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
        {
            record.group_recovery_fallback = None;
        }
        self.refresh_group_recovery_gauges();
    }

    /// A full channel may drain before the ordinary delta is admitted. Such
    /// speculative capture must neither mark the peer dirty nor outlive a pass.
    pub(in crate::manager) fn release_speculative_group_admitted_keys(&mut self, peers: &[PeerId]) {
        for &peer in peers {
            if !self.dirty_peers.contains(&peer)
                && !self.pending_regroup_baseline.contains_key(&peer)
                && !self.retain_initial_group_admitted(peer)
            {
                self.release_group_admitted_keys(peer);
            }
        }
    }

    /// Record that `peer` missed this distribution pass because its
    /// outbound update was not sent: keep the peer dirty. A grouped member
    /// also records the pass's withdrawals as tombstones, and its
    /// member-scoped withdraws as candidate withdrawal residue, so its resync
    /// can heal only candidates covered by its actual admitted-key proof.
    ///
    /// `deferred_groups` is the pass's record of deferred groups, each with
    /// the member whose deferral copied the withdrawals: a group's tombstones
    /// take them once per pass, and the pass refreshes the residue gauge
    /// once after its member loop when the record is not empty.
    pub(in crate::manager) fn defer_unsent_outbound_pass(
        &mut self,
        peer: PeerId,
        member_of: Option<usize>,
        group_stage: &HashMap<usize, GroupStageOutput>,
        deferred_groups: &mut HashMap<usize, PeerId>,
    ) {
        // Common-family staging has not advanced EVPN. Preserve its actual
        // clean OLD before this missed admission makes the member dirty.
        if !self.dirty_peers.contains(&peer) && self.evpn_grouped_member_of(peer).is_some() {
            self.capture_shared_evpn_admitted(peer);
        }
        if member_of.is_some() && !self.pending_group_admitted.contains_key(&peer) {
            self.set_group_recovery_fallback(peer, RecoveryFallbackCause::MissingProof);
        }
        self.mark_outbound_dirty_inner(peer, false);
        let Some(gid) = member_of else {
            return;
        };
        let Some(stage) = group_stage.get(&gid) else {
            return;
        };
        // Tombstones are retired only when the group has no dirty member, so
        // they still hold this pass's withdrawals while the member that
        // copied them stays dirty: a pass visits each member once. That
        // member can leave the dirty set mid-pass: a closed channel drops it
        // (`drop_gone_dirty_peer`), and a later inline resync of the last
        // dirty member then retires the tombstones. The next deferral copies
        // them again.
        let copied = deferred_groups.get(&gid).is_some_and(|anchor| {
            self.group_ribs
                .get(&gid)
                .is_some_and(|group| group.dirty_members.contains(anchor))
        });
        if !copied {
            if self.group_ribs.contains_key(&gid) {
                self.with_staged_group(gid, |group, readiness, live| {
                    let checkpoint =
                        || super::checkpoint_with_summary_reader(readiness, None, false, live);
                    group.tombstones.extend(stage.withdrawn_keys(&checkpoint));
                });
            }
            deferred_groups.insert(gid, peer);
        }
        // A source-flip member-scoped withdraw (this member is the delta's
        // new source) keeps the key IN the table, invisible to tombstones.
        let mut candidates: Vec<(Prefix, u32)> = stage
            .member_scoped_withdraws(peer, &|| self.replacement_checkpoint(false))
            .collect();
        // The proof can be refused on the retry, after this delta is gone.
        // Provenance then proves presence, not the body. Keep just the missed
        // output key until this writer admits it. A projected key is never
        // withdrawn by the resync's retention guard.
        if self.selection_deferred_any()
            && let Some(rib) = self
                .adj_ribs_out
                .get(&peer)
                .filter(|rib| rib.has_local_export_sources())
        {
            let held = self.selection_receiver_held_families(peer);
            let proven = |key: &(Prefix, u32)| {
                held[usize::from(matches!(key.0, Prefix::V6(_)))]
                    && rib.local_export_source(&key.0, key.1).is_some()
            };
            candidates.extend(
                stage
                    .deltas
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .filter(|delta| {
                        delta
                            .new
                            .as_ref()
                            .is_some_and(|(route, _)| route.peer == PeerId::LOCAL)
                    })
                    .map(|delta| (delta.prefix, delta.path_id))
                    .filter(proven),
            );
            candidates.extend(stage.lane_deltas.iter().filter_map(|delta| {
                self.replacement_checkpoint(false);
                (delta.emit_target == Some(peer)
                    && delta
                        .new
                        .as_ref()
                        .is_some_and(|entry| entry.route.peer == PeerId::LOCAL))
                .then_some((delta.prefix, 0))
                .filter(proven)
            }));
            if !stage.rs_transitions.is_empty()
                && let Some(rs) = self.rs_control_context(peer)
            {
                // A stripped tag can change this member's AS_PATH without a
                // body delta. Resync already derives suppressions as withdraws.
                candidates.extend(stage.rs_transitions.iter().filter_map(|transition| {
                    self.replacement_checkpoint(false);
                    let key = (transition.prefix, transition.path_id);
                    (transition.route.peer == PeerId::LOCAL
                        && proven(&key)
                        && matches!(
                            transition.change_for(peer, rs),
                            payload::RsTagChange::Announce { .. }
                        ))
                    .then_some(key)
                }));
            }
        }
        if !candidates.is_empty() {
            self.pending_extra_withdraws
                .entry(peer)
                .or_default()
                .unicast
                .extend(candidates);
        }
    }

    /// Drop a peer's dirty-resync state because its outbound channel is
    /// gone: the resync timer must not re-arm against a channel that can
    /// never accept — a backlog of dead sessions (e.g. after shutdown tore
    /// the TCP sessions down) would otherwise livelock the actor loop and
    /// block process exit. Session teardown proper stays with the
    /// `PeerDown` path; this only stops the retry.
    pub(in crate::manager) fn drop_gone_dirty_peer(&mut self, peer: PeerId) {
        self.dirty_peers.remove(&peer);
        self.refresh_eor_retry(peer);
        // An evicted receiver's kept debt has a dead position: it goes
        // with the eviction mark.
        if self.owed_row_evicted.contains(&peer)
            || self.held_rebuilds.iter().any(|peers| peers.contains(&peer))
        {
            self.drop_peer_owing(peer);
        }
        self.release_group_admitted_keys(peer);
        if let Some(gid) = self.grouped_member_of(peer)
            && let Some(group) = self.group_ribs.get_mut(&gid)
        {
            group.dirty_members.remove(&peer);
        }
    }

    /// Dataset updates preserve policy identity, so refresh the shared staged
    /// verdicts explicitly. A provable bound distributes only the affected
    /// unicast prefixes and VPN identities to the targets, through the
    /// ordinary incremental passes. Otherwise the same passes carry every
    /// key, once per update group, when the targets' families allow it.
    /// Failing that, mark members dirty before staging: the existing
    /// tombstone and source-flip residue then preserves every owed
    /// withdrawal.
    pub(in crate::manager) fn handle_reevaluate_peer_export_policies(
        &mut self,
        peers: &[PeerId],
        swaps: Option<&[DatasetSwap]>,
        reply: tokio::sync::oneshot::Sender<Result<(), RibCommandError>>,
    ) {
        let result = self.with_replacement_summary_preflight(|manager| {
            let affected =
                manager.replacement_summary_scope(peers.iter().map(|&peer| (peer, None)));
            manager.with_scoped_replacement_summary_reads("reevaluate", affected, |manager| {
                let started = std::time::Instant::now();
                // A deferred PeerUp has no member view, but its group can
                // already have a complete table that any joiner could adopt.
                manager.retire_dataset_founders(swaps);
                let peers: Vec<PeerId> = peers
                    .iter()
                    .copied()
                    .filter(|peer| manager.outbound_peers.contains_key(peer))
                    .collect();
                if peers.is_empty() {
                    // An empty target set would still qualify for the group
                    // pass and scan the whole table for nobody.
                    return Ok(());
                }
                let peers = peers.as_slice();
                let bounded = swaps.and_then(|swaps| manager.dataset_swap_bound(peers, swaps));
                let evaluated = manager.dataset_generations_after(peers, swaps, bounded.is_some());
                let mode = if bounded.is_some() { "delta" } else { "full" };
                let affected = bounded.as_ref().map(|bound| bound.prefixes.len());
                let affected_vpn = bounded.as_ref().map(|bound| bound.vpn.len());
                #[cfg(any(test, feature = "bench-internals"))]
                let group_pass = manager.full_pass_path == super::FullPassPath::Group;
                #[cfg(not(any(test, feature = "bench-internals")))]
                let group_pass = true;
                let mut full_pass = None;
                // Every client that the pass below serves, named or not.
                let mut served = None;
                let result = match bounded {
                    Some(bound) => {
                        // The Loc-RIB best is unchanged, so the VPN identities
                        // ride as forced keys for every target, not only the
                        // non-best readers.
                        if !bound.vpn.is_empty() {
                            manager.log_owed_vpn_rows(&bound.vpn);
                            manager.distribute_vpn_changes(
                                &bound.vpn,
                                &bound.vpn,
                                Some(&bound.targets),
                            );
                        }
                        if !bound.prefixes.is_empty() {
                            manager.distribute_changes_to_targets(&bound.prefixes, &bound.targets);
                        }
                        served = Some(bound.targets);
                        Ok(())
                    }
                    None => {
                        if let Some(targets) = group_pass
                            .then(|| manager.dataset_reevaluation_targets(peers))
                            .flatten()
                        {
                            full_pass = Some("group");
                            manager.reevaluate_full_pass_by_group(&targets);
                            served = Some(targets);
                            Ok(())
                        } else {
                            full_pass = Some("member");
                            manager.reevaluate_peer_export_policies_synchronously(peers, swaps)
                        }
                    }
                };
                let served = served.unwrap_or_else(|| peers.iter().copied().collect());
                for peer in served {
                    manager.unsettle(peer);
                }
                if result.is_ok() {
                    for (gid, generations) in evaluated {
                        if let Some(group) = manager.group_ribs.get_mut(&gid) {
                            group.dataset_generations = generations;
                        }
                    }
                }
                info!(
                    peers = peers.len(),
                    mode,
                    full_pass,
                    affected_prefixes = affected,
                    affected_vpn_keys = affected_vpn,
                    elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "dataset export re-evaluation complete"
                );
                result
            })
        });
        let _ = reply.send(result);
    }

    /// Whether every row of `group` stands for the published contents of the
    /// datasets that its policy reads. The rows of a held family can wait for
    /// the release, which evaluates each of them.
    pub(in crate::manager) fn group_datasets_current(&self, group: &GroupRibOut) -> bool {
        let mut families = group.sendable.iter();
        group.dataset_generations == dataset_generations(group.export_chain.as_ref())
            && (group.dataset_generations.is_empty()
                || !families.any(|&family| self.initial_selection_deferred(family)))
    }

    /// The dataset generations that the tables of `peers` stand for once a
    /// re-evaluation is done. One that is bounded to the routes `swaps` can
    /// change moves only a table that was current before those swaps. A full
    /// one can pass over a table that reads no swapped dataset. Both leave out
    /// the rows of a held family, which its release evaluates: see
    /// [`Self::group_datasets_current`].
    fn dataset_generations_after(
        &self,
        peers: &[PeerId],
        swaps: Option<&[DatasetSwap]>,
        bounded: bool,
    ) -> Vec<(usize, Box<[u64]>)> {
        let groups: BTreeSet<_> = (peers.iter())
            .filter_map(|peer| self.grouped_member_of(*peer))
            .collect();
        (groups.into_iter())
            .filter_map(|gid| {
                let group = (self.group_ribs.get(&gid))
                    .filter(|group| group.reads_swapped_dataset(swaps))?;
                let mut live = dataset_generations(group.export_chain.as_ref());
                if let Some(swaps) = swaps.filter(|_| bounded) {
                    let slots = group
                        .export_chain
                        .as_ref()?
                        .compiled()
                        .referenced_datasets();
                    for ((slot, live), old) in slots.zip(&mut live).zip(&group.dataset_generations)
                    {
                        let swapped = swaps.iter().any(|swap| {
                            Arc::ptr_eq(&swap.handle, &slot.handle) && swap.prior.generation == *old
                        });
                        *live = *old + u64::from(swapped);
                    }
                }
                Some((gid, live))
            })
            .collect()
    }

    /// The re-evaluation targets and the unicast prefixes and VPN
    /// identities whose export verdict `swaps` can change, or `None` when
    /// that set cannot be proved complete and the full pass must run.
    ///
    /// A target's verdict reads a swapped dataset only through
    /// `route.prefix in` / `route.origin-as in` guards, which take the
    /// route's own prefix (a VPN route's inner prefix) and origin AS. So a
    /// key is affected exactly when some candidate for it, or its Loc-RIB
    /// best, answers differently against the prior and current snapshots.
    /// Everything else that could read the dataset falls back: other
    /// probes, a handle the swap does not name, an intervening publication,
    /// families other than unicast and VPN, a deferred VPN selection, and
    /// conditional advertisement.
    pub(in crate::manager) fn dataset_swap_bound(
        &self,
        peers: &[PeerId],
        swaps: &[DatasetSwap],
    ) -> Option<DatasetSwapBound> {
        let targets = self.dataset_reevaluation_targets(peers)?;
        let mut probed = vec![false; swaps.len()];
        for peer in &targets {
            self.replacement_checkpoint(false);
            let Some(chain) = self.export_policy_for(*peer).map(PolicyChain::compiled) else {
                continue;
            };
            for slot in chain.referenced_datasets() {
                for (index, swap) in swaps.iter().enumerate() {
                    if Arc::ptr_eq(&slot.handle, &swap.handle) {
                        if !chain.dataset_probed_by_route_keys_only(&swap.handle) {
                            return None;
                        }
                        probed[index] = true;
                    } else if slot.name == *swap.handle.name() {
                        return None;
                    }
                }
            }
        }
        let mut changed = Vec::new();
        for (swap, _) in swaps.iter().zip(probed).filter(|(_, probed)| *probed) {
            let current = swap.handle.pin();
            if Arc::ptr_eq(&current, &swap.prior) {
                continue;
            }
            if swap.prior.generation.checked_add(1) != Some(current.generation) {
                return None;
            }
            changed.push((Arc::clone(&swap.prior), current));
        }
        let roots = self.dataset_lookup_roots(&changed);
        // Comparing the lists checkpoints once per entry; the lookups and
        // walks below once per root and per visited prefix, slot or route.
        let differs = |prefix: Prefix, as_path: Option<&rustbgpd_wire::AsPath>| {
            let origin = as_path.and_then(rustbgpd_wire::AsPath::origin_asn);
            changed.iter().any(|(prior, current)| {
                prior
                    .data
                    .route_key_verdict_differs(&current.data, prefix, origin)
            })
        };
        let mut prefixes = HashSet::new();
        let mut vpn = HashSet::new();
        if !changed.is_empty() {
            let route_differs = |route: &&Route| differs(route.prefix, route.as_path());
            let vpn_differs = |route: &&VpnRibRoute| differs(route.inner_prefix(), route.as_path());
            for rib in self.ribs.values() {
                if let Some(roots) = &roots {
                    for root in roots {
                        self.replacement_checkpoint(false);
                        prefixes.extend(
                            rib.prefixes_within(root)
                                .inspect(|_| self.replacement_checkpoint(false))
                                .filter(|prefix| differs(*prefix, None)),
                        );
                    }
                } else {
                    prefixes.extend(
                        rib.iter_slots()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .flatten()
                            .filter(route_differs)
                            .map(|route| route.prefix),
                    );
                }
                vpn.extend(
                    rib.iter_vpn_slots()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .flatten()
                        .filter(vpn_differs)
                        .map(|route| route.key().nlri_key),
                );
            }
            if roots.is_none() {
                prefixes.extend(
                    self.loc_rib
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .filter(route_differs)
                        .map(|route| route.prefix),
                );
            }
            vpn.extend(
                self.loc_rib
                    .iter_vpn()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .filter(vpn_differs)
                    .map(|route| route.key().nlri_key),
            );
        }
        Some(DatasetSwapBound {
            targets,
            prefixes,
            vpn,
        })
    }

    /// The prefixes to look under for the unicast routes `changed` can
    /// affect, none covering another, or `None` when the candidate and
    /// Loc-RIB walk must run. A lookup reads route prefixes alone, so every
    /// changed dataset must be a prefix set, and it reads Adj-RIB-In alone,
    /// so every best route must still have a candidate there: a held
    /// selection can keep one whose last candidate has left. Looking under
    /// more roots than the walk has rows would cost more than the walk.
    pub(in crate::manager) fn dataset_lookup_roots(
        &self,
        changed: &[(Arc<DatasetSnapshot>, Arc<DatasetSnapshot>)],
    ) -> Option<Vec<Prefix>> {
        if self.selection_deferred_any() || self.release_owns_selection() {
            return None;
        }
        let rows = self.loc_rib.len()
            + self
                .ribs
                .values()
                .map(AdjRibIn::unicast_slot_count)
                .sum::<usize>();
        let limit = rows / self.ribs.len().max(1);
        let mut roots = Vec::new();
        for (prior, current) in changed {
            let (DatasetData::Prefix(prior), DatasetData::Prefix(current)) =
                (&prior.data, &current.data)
            else {
                return None;
            };
            roots.extend(
                prior
                    .changed_roots(current)
                    .inspect(|_| self.replacement_checkpoint(false))
                    .flatten()
                    .take(limit + 1),
            );
            if roots.len() > limit {
                return None;
            }
        }
        // A covering prefix sorts before everything under it.
        roots.sort_unstable();
        roots.dedup_by(|root, kept| prefix_covers(*kept, *root));
        Some(roots)
    }

    /// The peers a dataset re-evaluation of `peers` must reach (every
    /// member of their update groups), when the ordinary incremental passes
    /// can carry it: every target is registered and sends only unicast and
    /// VPN families, VPN selection is not deferred (a held selection would
    /// release with only best-changed keys staged, dropping the forced
    /// verdicts), and no conditional advertisement is installed. `None`
    /// leaves the per-member full resync.
    fn dataset_reevaluation_targets(&self, peers: &[PeerId]) -> Option<HashSet<PeerId>> {
        if peers
            .iter()
            .any(|peer| !self.outbound_peers.contains_key(peer))
            || self.has_conditional_advertisements()
        {
            return None;
        }
        let mut targets: HashSet<PeerId> = peers.iter().copied().collect();
        for peer in peers {
            if let Some(group) = self
                .grouped_member_of(*peer)
                .and_then(|gid| self.group_ribs.get(&gid))
            {
                targets.extend(group.members.iter().copied());
            }
        }
        let carried =
            super::outbound_owing::OwedFamily::DATASET.map(|family| family.afi_safis()[0]);
        targets
            .iter()
            .all(|peer| {
                self.replacement_checkpoint(false);
                self.peer_sendable_families
                    .get(peer)
                    .is_some_and(|families| {
                        families.iter().all(|family| {
                            carried.contains(family)
                                && (family.1 != Safi::MplsVpn || !self.selection_deferred(*family))
                        })
                    })
            })
            .then_some(targets)
    }

    /// The full re-evaluation as one incremental pass over every key the
    /// targets can hold: each update group re-evaluates its table once and
    /// its clean members receive only the resulting delta, instead of every
    /// member re-sending its whole table through a dirty resync. Eligible
    /// unicast announcements ride one shared payload and encode cell per
    /// group; VPN deltas are emitted and encoded per member. Ungrouped targets re-evaluate
    /// against their own Adj-RIB-Out; dirty and channel-full members keep
    /// their ordinary resync and deferral handling.
    fn reevaluate_full_pass_by_group(&mut self, targets: &HashSet<PeerId>) {
        #[cfg(test)]
        {
            self.dataset_full_table_scans += 1;
        }
        let groups: HashSet<usize> = targets
            .iter()
            .filter_map(|peer| self.grouped_member_of(*peer))
            .collect();
        let mut prefixes: HashSet<Prefix> = self
            .unicast_prefix_peers
            .prefixes
            .keys()
            .inspect(|_| self.replacement_checkpoint(false))
            .copied()
            .collect();
        prefixes.extend(
            self.loc_rib
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .map(|route| route.prefix),
        );
        let mut vpn: HashSet<VpnRouteKey> = self
            .loc_rib
            .iter_vpn()
            .inspect(|_| self.replacement_checkpoint(false))
            .map(|route| route.key().nlri_key)
            .collect();
        for rib in self.ribs.values() {
            vpn.extend(
                rib.iter_vpn_slots()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .flatten()
                    .map(|route| route.key().nlri_key),
            );
        }
        for gid in &groups {
            if let Some(group) = self.group_ribs.get(gid) {
                prefixes.extend(
                    group
                        .table
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .map(|route| route.prefix),
                );
                vpn.extend(
                    group
                        .table
                        .iter_vpn()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .map(|route| route.key().nlri_key),
                );
            }
        }
        for peer in targets {
            if let Some(rib_out) = self.adj_ribs_out.get(peer) {
                prefixes.extend(
                    rib_out
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .map(|route| route.prefix),
                );
                vpn.extend(
                    rib_out
                        .iter_vpn()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .map(|route| route.key().nlri_key),
                );
            }
            if let Some(blocked) = self.peer_otc_blocked.get(peer) {
                prefixes.extend(
                    blocked
                        .keys()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .copied(),
                );
            }
        }
        if !vpn.is_empty() {
            self.log_owed_vpn_rows(&vpn);
            self.distribute_vpn_changes(&vpn, &vpn, Some(targets));
        }
        // The targeted groups retain their entry view between family passes.
        self.replacement_checkpoint_at("dataset_staging", true);
        if !prefixes.is_empty() {
            self.distribute_changes_to_targets(&prefixes, targets);
        }
        self.replacement_checkpoint_at("dataset_staging", true);
        super::retire_hash_set(&mut vpn, &mut || self.replacement_checkpoint(false));
        super::retire_hash_set(&mut prefixes, &mut || self.replacement_checkpoint(false));
    }

    fn reevaluate_peer_export_policies_synchronously(
        &mut self,
        peers: &[PeerId],
        swaps: Option<&[DatasetSwap]>,
    ) -> Result<(), RibCommandError> {
        if let Some(peer) = peers
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .find(|peer| !self.outbound_peers.contains_key(peer))
        {
            return Err(RibCommandError::not_found(format!(
                "peer {peer} not registered for outbound updates"
            )));
        }
        let mut targets: HashSet<_> = peers
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .copied()
            .collect();
        let mut groups: HashSet<_> = peers
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .filter_map(|peer| self.grouped_member_of(*peer))
            .collect();
        // A partially named group keeps its committed table unless this
        // dataset change can affect the group's effective export chain.
        groups.retain(|gid| {
            self.group_ribs.get(gid).is_some_and(|group| {
                (group.members.len() <= targets.len()
                    && group.members.iter().all(|p| {
                        self.replacement_checkpoint(false);
                        targets.contains(p)
                    }))
                    || group.reads_swapped_dataset(swaps)
            })
        });
        for gid in &groups {
            targets.extend(
                self.group_ribs[gid]
                    .members
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .copied(),
            );
        }
        self.restage_export_groups_and_resync(targets, groups);
        Ok(())
    }

    /// Re-evaluate export inputs that changed without a best-path change.
    /// Include every member of each named group in `targets`: capture OLD
    /// before shared staging, then reconcile private and shared families together.
    #[expect(
        clippy::too_many_lines,
        reason = "keep export staging, checkpointed retirement, and trailing distribution in one operation"
    )]
    pub(super) fn restage_export_groups_and_resync(
        &mut self,
        targets: HashSet<PeerId>,
        groups: HashSet<usize>,
    ) {
        let mut evpn_feeds = HashMap::new();
        for &gid in &groups {
            let Some(group) = self
                .group_ribs
                .get(&gid)
                .filter(|group| group.owns_evpn_routes())
            else {
                continue;
            };
            let members: Vec<_> = group.members.iter().copied().collect();
            let mut keys: HashSet<_> = self
                .loc_rib
                .iter_evpn()
                .inspect(|_| self.replacement_checkpoint(false))
                .map(crate::route::EvpnRibRoute::key)
                .collect();
            keys.extend(
                group
                    .table
                    .iter_evpn()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .map(crate::route::EvpnRibRoute::key),
            );
            if self.selection_deferred((Afi::L2Vpn, Safi::Evpn)) {
                crate::manager::retire_hash_set(&mut keys, &mut || {
                    self.replacement_checkpoint(false);
                });
                continue;
            }
            for &peer in &members {
                self.capture_shared_evpn_admitted(peer);
            }
            let mut staged = self.stage_group_evpn_keys(gid, &keys);
            for peer in members {
                if self.complete_feed_deferred(peer) {
                    continue;
                }
                let clean = !self.dirty_peers.contains(&peer)
                    && !self.group_ribs[&gid].dirty_members.contains(&peer);
                if let Some(feed) = self.prepare_complete_evpn_feed_before_deltas(
                    peer,
                    gid,
                    Some(gid),
                    clean,
                    &staged.deltas,
                ) {
                    evpn_feeds.insert(peer, feed);
                }
            }
            // The sparse operation-local payloads now own every changed
            // value needed by the existing trailing mixed transaction.
            staged.retire_with(&mut |force| {
                self.replacement_checkpoint(force);
            });
            crate::manager::retire_hash_set(&mut keys, &mut || self.replacement_checkpoint(false));
        }
        for &peer in &targets {
            self.replacement_checkpoint(false);
            let mut feed = evpn_feeds.remove(&peer);
            if let Some(gid) = self.evpn_grouped_member_of(peer)
                && !groups.contains(&gid)
                && !self.selection_deferred((Afi::L2Vpn, Safi::Evpn))
                && !self.complete_feed_deferred(peer)
            {
                // The shared table stayed put, so it still supplies actual OLD for a clean member.
                let clean = !self.dirty_peers.contains(&peer)
                    && !self.group_ribs[&gid].dirty_members.contains(&peer);
                self.capture_shared_evpn_admitted(peer);
                feed = self.prepare_complete_evpn_feed(peer, gid, Some(gid), clean);
            }
            self.mark_outbound_dirty_with_evpn_feed(peer, &mut feed);
            if let Some(feed) = feed {
                evpn_feeds.insert(peer, feed);
            }
        }
        if !groups.is_empty() {
            let mut prefixes: HashSet<Prefix> = self
                .unicast_prefix_peers
                .prefixes
                .keys()
                .inspect(|_| self.replacement_checkpoint(false))
                .copied()
                .collect();
            prefixes.extend(
                self.loc_rib
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .map(|route| route.prefix),
            );
            let mut vpn_keys: HashSet<_> = self
                .loc_rib
                .iter_vpn()
                .inspect(|_| self.replacement_checkpoint(false))
                .map(VpnRibRoute::key)
                .collect();
            for gid in &groups {
                if let Some(group) = self.group_ribs.get(gid) {
                    prefixes.extend(
                        group
                            .table
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(|route| route.prefix),
                    );
                    vpn_keys.extend(
                        group
                            .table
                            .iter_vpn()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(VpnRibRoute::key),
                    );
                }
            }
            self.record_deferred_unicast(&prefixes);
            self.record_deferred_vpn(&vpn_keys);
            vpn_keys.retain(|key| {
                self.replacement_checkpoint(false);
                !self.selection_deferred(key.afi_safi())
            });
            let vpn_keys: HashSet<_> = vpn_keys
                .into_iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .map(|key| key.nlri_key)
                .collect();
            let mut memo = super::distribution::ExportMemo::default();
            // Staging commits the tables and retains withdrawal residue for
            // dirty members; their resync below consumes that committed state.
            for gid in groups {
                let mut staged = self.stage_group_prefixes(gid, &prefixes, &mut memo);
                self.replacement_checkpoint_at("dataset_staging", true);
                staged.retire_with(&mut |force| {
                    self.replacement_checkpoint(force);
                });
                self.replacement_checkpoint_at("dataset_staging", true);
                if self
                    .group_ribs
                    .get(&gid)
                    .is_some_and(GroupRibOut::stages_vpn)
                {
                    let mut staged = self.stage_group_vpn_keys(gid, &vpn_keys);
                    staged.retire_with(&mut |force| {
                        self.replacement_checkpoint(force);
                    });
                }
            }
            memo.retire_with(&mut || self.replacement_checkpoint(false));
            self.refresh_lane_gauge();
        }
        self.distribute_scoped_resync(targets, evpn_feeds, false);
    }

    /// Mark a peer's outbound channel dirty for the resync timer, and —
    /// for a grouped member — flag it in its group so tombstone
    /// maintenance starts. Every `dirty_peers` insertion site routes
    /// through here — including the send-failure retry path, so this is
    /// where a closed channel (peer gone) is distinguished from a full
    /// one (peer slow): only the latter may re-arm the resync timer.
    ///
    /// Returns `false` for a closed channel, so a caller's "channel full"
    /// warning is not emitted for a session that is already going down.
    pub(in crate::manager) fn mark_outbound_dirty(&mut self, peer: PeerId) -> bool {
        self.mark_outbound_dirty_inner(peer, true)
    }

    pub(in crate::manager) fn mark_outbound_dirty_inner(
        &mut self,
        peer: PeerId,
        capture: bool,
    ) -> bool {
        self.set_selection_partial_caught_up(peer, false);
        if self.outbound_channel_gone(peer) {
            debug!(%peer, "outbound channel closed — dropping dirty state instead of re-marking");
            self.drop_gone_dirty_peer(peer);
            return false;
        }
        // The common capture flag does not waive this family's actual OLD.
        // Existing live feed/proof state excludes post-EVPN-mutation callers.
        self.capture_clean_evpn_before_dirty(peer);
        self.invalidate_evpn_feed_completion(peer);
        if capture && self.grouped_member_of(peer).is_some() {
            self.capture_group_admitted_keys(peer);
        }
        if self.dirty_peers.insert(peer) {
            self.dirty_since.insert(peer, super::DirtyEpisode::start());
            self.refresh_eor_retry(peer);
        }
        if let Some(gid) = self.grouped_member_of(peer)
            && let Some(group) = self.group_ribs.get_mut(&gid)
        {
            group.dirty_members.insert(peer);
        }
        true
    }

    /// Re-derive the withdrawal-residue gauge: group tombstones
    /// (unicast + VPN) plus per-member pending extra withdraws. Called
    /// from EVERY residue mutation site — growth and clear alike, never
    /// behind a clear guard — so a soak slope-gate on the metric can
    /// actually fail (the gate-metric rule). O(groups +
    /// members-with-residue) integer sums over small maps.
    pub(in crate::manager) fn refresh_group_residue_gauge(&self) {
        #[cfg(test)]
        let _phase = super::grouped_move_work::enter("residue gauge");
        let residue = self
            .group_ribs
            .values()
            .inspect(|_| self.replacement_checkpoint(false))
            .map(|group| {
                #[cfg(test)]
                super::grouped_move_work::count("residue table visits", 1);
                group.tombstones.len() + group.vpn_tombstones.len()
            })
            .sum::<usize>()
            + self
                .pending_extra_withdraws
                .values()
                .inspect(|_| self.replacement_checkpoint(false))
                .map(|extras| {
                    #[cfg(test)]
                    super::grouped_move_work::count("residue holder visits", 1);
                    extras.unicast.len() + extras.vpn.len()
                })
                .sum::<usize>();
        self.metrics
            .set_update_group_residue_entries(i64::try_from(residue).unwrap_or(i64::MAX));
    }

    /// A member's resync succeeded (or provably had nothing to send):
    /// drop its regroup residue and its group dirty flag; the last
    /// dirty member syncing clears the tombstones. Also the drain
    /// point for a peer on the per-peer path whose residue rode a
    /// grouped→ungrouped move — the group half is a no-op for it.
    /// Callers must have emitted the pending extra withdraws (or shown
    /// them empty/retained) before calling: this drops them.
    pub(in crate::manager) fn clear_grouped_member_synced(&mut self, peer: PeerId) {
        if !self.finish_evpn_recovery(peer) {
            return;
        }
        // A scoped policy resync can finish a partial join inline, without
        // the dirty tick. A later dirty episode owes no such fallback.
        self.initial_member_replays.settle_one_turn(peer);
        self.complete_initial_selection_replay(peer);
        if self.grouped_member_of(peer).is_none() {
            self.carry_outbound_admitted_across_regroup(peer, false);
        }
        if !self.retain_initial_group_admitted(peer) {
            self.release_group_admitted_keys(peer);
        }
        if let Some(mut baseline) = self.pending_regroup_baseline.remove(&peer) {
            baseline.retire_with(&mut || self.replacement_checkpoint_at("retirement", false));
        }
        if let Some(mut extras) = self.pending_extra_withdraws.remove(&peer) {
            let mut checkpoint = || self.replacement_checkpoint_at("retirement", false);
            super::retire_hash_set(&mut extras.unicast, &mut checkpoint);
            super::retire_hash_set(&mut extras.vpn, &mut checkpoint);
        }
        // A completed resync leaves the member advertising exactly the
        // Φ-filtered table — the seam where the incremental per-member
        // VPN counters (which may have drifted across the dirty window)
        // are made exact again.
        let filter = self.member_rt_filter(peer);
        if let Some(gid) = self.grouped_member_of(peer)
            && self.group_ribs.contains_key(&gid)
        {
            self.with_staged_group(gid, |group, readiness, live| {
                let mut checkpoint = || {
                    super::checkpoint_with_summary_reader(
                        readiness,
                        Some("retirement"),
                        false,
                        live,
                    );
                };
                group.recompute_vpn_member_counts(peer, filter.as_ref(), &mut checkpoint);
                group.dirty_members.remove(&peer);
                if group.dirty_members.is_empty() {
                    super::retire_hash_set(&mut group.tombstones, &mut checkpoint);
                    super::retire_hash_set(&mut group.vpn_tombstones, &mut checkpoint);
                }
            });
        }
        self.refresh_group_residue_gauge();
        // The member counters are exact only now. This resync's own commit,
        // or the hold seam above, published an RT-Constrain member's VPN
        // counts before the recompute.
        if !self.retain_initial_group_admitted(peer) {
            self.publish_adj_out_counts(peer);
        }
    }

    /// Whether `peer` is a grouped member whose VPN advertised state is
    /// group-owned (member of a group that stages VPN — RTC groups
    /// included since v2 slice 2).
    pub(in crate::manager) fn vpn_grouped_member_of(&self, peer: PeerId) -> Option<usize> {
        let gid = self.grouped_member_of(peer)?;
        self.group_ribs
            .get(&gid)
            .is_some_and(GroupRibOut::stages_vpn)
            .then_some(gid)
    }

    /// Whether `peer`'s VPN advertised state is group-owned *whenever
    /// the peer is grouped*: VPN sendable. Pure function of the
    /// session's (fixed) sendable set, so it answers
    /// membership-transition seams before the destination group exists.
    fn peer_vpn_groupable(&self, peer: PeerId) -> bool {
        self.peer_sendable_families
            .get(&peer)
            .is_some_and(|families| families.iter().any(|&(_, safi)| safi == Safi::MplsVpn))
    }

    /// A grouped member's Φ — the RFC 4684 VPN filter resolved from its
    /// RT membership (`Some` iff the peer negotiated SAFI 132, absent
    /// membership ⇒ strict empty; the [`Self::rtc_export_filter`] rule).
    pub(in crate::manager) fn member_rt_filter(&self, peer: PeerId) -> Option<RtcMembership> {
        self.rtc_export_filter(peer, self.peer_sendable_families.get(&peer))
    }

    /// The membership-delta path for a grouped VPN member whose Φ
    /// changed (design §2.3, the RTC hard part): ONE walk of the group
    /// VPN table — old-Φ vs new-Φ per entry — emitting a member-scoped
    /// announce/withdraw delta. ZERO policy evaluations, the table
    /// untouched (it is a pure function of (Loc-RIB, group key); Φ is
    /// member state and cannot touch it by construction). Wire-
    /// equivalent to the per-peer dirty restage, computed directly.
    ///
    /// Called ONLY from [`RibManager::set_rt_membership`] — the single
    /// Φ-write function (design risk 1).
    #[expect(
        clippy::too_many_lines,
        reason = "one membership delta walk compares, stages and retires under the caller's owner"
    )]
    pub(in crate::manager) fn apply_rtc_membership_delta_to_grouped_member(
        &mut self,
        peer: PeerId,
        gid: usize,
        old: &RtcMembership,
        new: &RtcMembership,
    ) {
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || {
            super::replacement_readiness_checkpoint_at(&readiness, "rtc_membership_delta", false);
        };
        // A large membership is compared entry by entry for every staged
        // route, so each comparison yields too.
        let mut matching = || {
            super::replacement_readiness_checkpoint_at(&readiness, "rtc_membership_match", false);
        };
        let mut vpn_announce: Vec<VpnRibRoute> = Vec::new();
        let mut vpn_withdraw: Vec<VpnRibRouteKey> = Vec::new();
        // Keep the wanted counts and policy tally current. No VPN route is
        // on this writer yet, so neither a send nor residue is due.
        let preparing = self.preparing_initial_replay(peer);
        let mut refused_delta = [0isize; 2];
        let rejected = self.peer_unexportable.get(&peer);
        let mut count_delta = [0i64; 2];
        let mut permit_rows: Vec<(Option<String>, PolicyAction, u64)> = Vec::new();
        // A dirty member cannot take the wire delta (its advertised
        // state is behind); its pending resync announces the Φ-passing
        // table under CURRENT Φ, so only the keys LEAVING Φ need a
        // record — they ride the existing candidate withdrawal residue
        // (exact heal, no blanket over-withdraw; the resync's
        // `member_retains` guard drops any key that re-enters Φ before
        // it runs).
        let is_dirty = self
            .group_ribs
            .get(&gid)
            .is_some_and(|group| group.dirty_members.contains(&peer));
        {
            let Some(group) = self.group_ribs.get(&gid) else {
                return;
            };
            for route in group.table.iter_vpn() {
                checkpoint();
                if route.peer == peer {
                    continue;
                }
                let rts = group.vpn_rt_ecs(route);
                let was_visible = old.matches_any_with_checkpoint(rts, &mut matching);
                let visible = new.matches_any_with_checkpoint(rts, &mut matching);
                if was_visible != visible
                    && rejected.is_some_and(|keys| keys.contains(&ExactExportKey::Vpn(route.key())))
                {
                    let slot = GroupRibOut::vpn_count_slot(&route.nlri.key()) - 2;
                    refused_delta[slot] += if visible { 1 } else { -1 };
                }
                match (was_visible, visible) {
                    (false, true) if !is_dirty => {
                        // Newly passing: announce the staged route
                        // verbatim; the per-peer restage would record a
                        // permit eval for it — replay from the staged
                        // label (the join-replay trick; still-passing
                        // keys deliberately record nothing, the
                        // documented counter deviation).
                        let key = route.nlri.key();
                        count_delta[GroupRibOut::vpn_count_slot(&key) - 2] += 1;
                        let label = group.permit_policy_label.clone();
                        bump_counter_row_with_checkpoint(
                            &mut permit_rows,
                            label.as_ref(),
                            PolicyAction::Permit,
                            &mut || checkpoint(),
                        );
                        if !preparing {
                            vpn_announce.push(route.clone());
                        }
                    }
                    (true, false) => {
                        let key = route.nlri.key();
                        count_delta[GroupRibOut::vpn_count_slot(&key) - 2] -= 1;
                        if preparing {
                            continue;
                        }
                        vpn_withdraw.push(VpnRibRouteKey {
                            nlri_key: key,
                            path_id: 0,
                        });
                    }
                    _ => {}
                }
            }
        }
        if let Some(counts) = self
            .group_ribs
            .get_mut(&gid)
            .and_then(|g| g.visible_rejections.get_mut(&peer))
        {
            for (count, delta) in counts[2..].iter_mut().zip(refused_delta) {
                *count = count
                    .checked_add_signed(delta)
                    .expect("refused VPN view delta is exact");
            }
        }
        if is_dirty {
            // VPN may have caught up while a different family is held.
            // Gains need a new pass too, even without extra withdrawals.
            self.set_selection_partial_caught_up(peer, false);
            if !vpn_withdraw.is_empty() {
                self.pending_extra_withdraws
                    .entry(peer)
                    .or_default()
                    .vpn
                    .extend(
                        vpn_withdraw
                            .iter()
                            .inspect(|_| checkpoint())
                            .map(|key| key.nlri_key),
                    );
                self.refresh_group_residue_gauge();
            }
            super::retire_vec(&mut vpn_announce, &mut || checkpoint());
            super::retire_vec(&mut vpn_withdraw, &mut || checkpoint());
            super::retire_vec(&mut permit_rows, &mut || checkpoint());
            self.replacement_checkpoint(true);
            return;
        }
        if !preparing && vpn_announce.is_empty() && vpn_withdraw.is_empty() {
            return;
        }
        if let Some(group) = self.group_ribs.get_mut(&gid) {
            // Optimistic: a failed send marks the member dirty and the
            // resync recompute restores exactness.
            group.apply_vpn_member_count_delta(peer, count_delta);
        }
        if preparing {
            self.bump_export_counters(peer, &permit_rows);
            return;
        }
        let mut withdraw_keys: Vec<VpnRouteKey> = vpn_withdraw
            .iter()
            .inspect(|_| checkpoint())
            .map(|key| key.nlri_key)
            .collect();
        if let Err(failure) = self.try_send_and_commit_outbound_update(
            peer,
            OutboundCommitBatch {
                vpn_announce: vpn_announce.into(),
                vpn_withdraw,
                ..OutboundCommitBatch::default()
            },
        ) {
            warn!(%peer, reason = failure.as_str(), "RTC membership delta not sent — deferred to resync");
            // The v1 dirty machinery takes over: the member's resync
            // announces the Φ-passing table; the narrow's withdraws
            // ride the candidate withdrawal residue. The member still
            // holds what its old membership passed, so the record of its
            // sent keys is captured under that one.
            let current = self.peer_rt_membership.insert(peer, old.clone());
            self.capture_group_admitted_keys(peer);
            self.peer_rt_membership
                .extend(current.map(|current| (peer, current)));
            self.mark_outbound_dirty(peer);
            // An announce-only delta has no withdraw duty to carry: never
            // create an empty residue entry (readers check the key).
            if !withdraw_keys.is_empty() {
                self.pending_extra_withdraws
                    .entry(peer)
                    .or_default()
                    .vpn
                    .extend(withdraw_keys.drain(..).inspect(|_| checkpoint()));
                self.refresh_group_residue_gauge();
            }
        } else {
            self.bump_export_counters(peer, &permit_rows);
        }
        super::retire_vec(&mut withdraw_keys, &mut || checkpoint());
        super::retire_vec(&mut permit_rows, &mut || checkpoint());
        self.replacement_checkpoint(true);
    }

    /// Apply aggregated export-policy verdict rows to a peer's counters
    /// (integer adds — no per-(prefix × peer) prometheus lookups).
    pub(in crate::manager) fn bump_export_counters(
        &mut self,
        peer: PeerId,
        rows: &[(Option<String>, PolicyAction, u64)],
    ) {
        let mut stats = crate::update::NeighborPolicyStats::default();
        let series = self.peer_series(peer);
        for (policy, action, n) in rows {
            self.replacement_checkpoint(false);
            if *n == 0 {
                continue;
            }
            let action_label = match action {
                PolicyAction::Permit => {
                    stats.export_policy_routes_permitted =
                        stats.export_policy_routes_permitted.saturating_add(*n);
                    "permit"
                }
                PolicyAction::Deny => {
                    stats.export_policy_routes_denied =
                        stats.export_policy_routes_denied.saturating_add(*n);
                    "deny"
                }
            };
            series.record_policy_routes_by(
                policy.as_deref().unwrap_or("inline"),
                "export",
                action_label,
                *n,
            );
        }
        super::add_export_tally(&mut self.export_policy_counters, peer, stats);
    }

    fn leave_group(&mut self, gid: usize, peer: PeerId) {
        self.leave_group_without_gauge_refresh(gid, peer);
        self.refresh_group_residue_gauge();
    }

    fn leave_group_without_gauge_refresh(&mut self, gid: usize, peer: PeerId) {
        if self.leave_group_keeping_table(gid, peer, false) {
            self.remove_group_with_readiness(gid);
        }
    }

    /// Leave `gid` and return whether its table is now memberless. The caller
    /// owns the empty table's removal.
    fn leave_group_keeping_table(
        &mut self,
        gid: usize,
        peer: PeerId,
        retire_with_table: bool,
    ) -> bool {
        self.forget_peer_frozen_group_locals(peer);
        self.denials_told.remove(peer);
        if !self.group_ribs.contains_key(&gid) {
            return false;
        }
        let empty = self.with_staged_group(gid, |group, readiness, live| {
            let mut checkpoint =
                || super::checkpoint_with_summary_reader(readiness, None, false, live);
            group.members.remove(&peer);
            group.visible_rejections.remove(&peer);
            group.remove_rs_member(peer, retire_with_table, &mut checkpoint);
            group.vpn_member_counts.remove(&peer);
            group.dirty_members.remove(&peer);
            if group.dirty_members.is_empty() {
                super::retire_hash_set(&mut group.tombstones, &mut checkpoint);
                super::retire_hash_set(&mut group.vpn_tombstones, &mut checkpoint);
            }
            group.members.is_empty()
        });
        let group = self.group_ribs.get_mut(&gid).expect("checked above");
        if empty
            && !group.policy_filtered.is_empty()
            && self.denials_told.needs_table(group.installed_denials())
        {
            self.denials_told.keep_table(group.take_numbered_denials());
        }
        empty
    }

    fn remove_group_with_readiness(&mut self, gid: usize) {
        if let Some(mut group) = self.group_ribs.remove(&gid) {
            group.retire_with(&mut || self.replacement_checkpoint_at("retirement", false));
            self.replacement_checkpoint_at("retirement", true);
            drop(group);
            self.replacement_checkpoint_at("retirement", true);
        }
    }

    /// Drop a departing peer's membership and group state (the
    /// `clear_outbound_peer_state` seam — `PeerDown`, `PeerDeleted`, GR
    /// teardown, and collision replacement all route through it). The seam
    /// removes the peer's `bgp_peer_update_group` series.
    pub(super) fn remove_update_group_member(
        &mut self,
        peer: PeerId,
        private: Option<&mut super::private_departure::PrivateTables>,
    ) {
        use super::initial_member_replay::{PacedFallbackCause, PacedJob};

        let Some(membership) = self.update_groups.members.remove(&peer) else {
            return;
        };
        if let GroupMembership::Grouped(gid) = membership {
            // Only a retiring table can take its control index with it.
            let last = private.is_some()
                && self
                    .group_ribs
                    .get(&gid)
                    .is_some_and(|g| g.members.len() == 1);
            if self.leave_group_keeping_table(gid, peer, last) {
                if let Some(tables) = private
                    && !self.group_ribs[&gid].owns_evpn_routes()
                {
                    let group = self.group_ribs.remove(&gid).expect("memberless group");
                    tables.add_group(group);
                } else {
                    if last {
                        self.note_paced_fallback(
                            PacedJob::SourceRetirement,
                            PacedFallbackCause::IneligibleShape,
                            peer,
                        );
                    }
                    self.remove_group_with_readiness(gid);
                }
            }
        }
        self.refresh_update_group_gauges();
    }

    /// Apply a transport slow-peer flag change (LAN-470,
    /// `slow_peer_isolation`): track the peer in
    /// `slow_isolated_peers` and re-run the membership lifecycle so a
    /// grouped slow peer moves to the per-peer fallback path (and a
    /// recovered one regroups through the ordinary baseline diff).
    /// Same recipe as the export-policy replacement seam: recompute,
    /// mark dirty unless key-stable, distribute.
    pub(super) fn handle_peer_slow_state(&mut self, peer: PeerId, slow: bool) {
        if self.prepare_slow_handoff(peer, slow) {
            return;
        }
        self.apply_slow_state(peer, slow);
    }

    fn apply_slow_state(&mut self, peer: PeerId, slow: bool) {
        self.advance_advertised_pages();
        let changed = if slow {
            self.slow_isolated_peers.insert(peer)
        } else {
            self.slow_isolated_peers.remove(&peer)
        };
        if !changed || !self.update_groups.members.contains_key(&peer) {
            // Duplicate signal, or no outbound registration yet — the
            // set alone steers the eventual registration's classify.
            return;
        }
        info!(
            %peer,
            slow,
            "slow-peer isolation: recomputing update-group membership"
        );
        // The regroup can retire the old group table or build a new one
        // from the whole Loc-RIB, so it takes the readiness lane (with the
        // executor handoff). No policy transition is pending: ingest owner.
        self.with_ingest_readiness(|manager| {
            let before = manager.grouped_member_of(peer);
            let mut evpn_feed = manager.recompute_update_group_for_pass(peer);
            let after = manager.grouped_member_of(peer);
            if before.is_none() && after.is_none() {
                // Nothing that a client with its own table gets depends on
                // the flag. If it is behind, its retry goes on as before.
                return;
            }
            let key_stable = before == after;
            if !key_stable {
                manager.mark_outbound_dirty_with_evpn_feed(peer, &mut evpn_feed);
            }
            manager.distribute_scoped_resync(
                [peer],
                evpn_feed.into_iter().map(|feed| (peer, feed)).collect(),
                true,
            );
        });
    }

    /// Start exporting a family the session withheld at `PeerUp`
    /// ([`RibUpdate::PeerFamilySendable`]). Same recipe as the slow-peer
    /// seam: the sendable set is a group-key input, so regroup, then a dirty
    /// resync diffs the whole Adj-RIB-Out, which announces the family's
    /// routes, followed by its `EoR`. Families already sendable are left
    /// alone, so a repeated or no-op reload sends nothing.
    ///
    /// [`RibUpdate::PeerFamilySendable`]: crate::update::RibUpdate::PeerFamilySendable
    pub(super) fn handle_peer_family_sendable(
        &mut self,
        peer: PeerId,
        session_id: u64,
        family: (Afi, Safi),
        add_path_send_limit: Option<u32>,
    ) {
        // Update the session's retained record even when another session
        // owns the registration: a collision failback reinstalls it from
        // this record, and transport does not resend the unlock.
        let Some(record) = self
            .live_sessions
            .get_mut(&peer)
            .and_then(|sessions| sessions.iter_mut().find(|r| r.session_id == session_id))
        else {
            let _ = self.stale_session_message(
                peer,
                session_id,
                "PeerFamilySendable",
                rustbgpd_telemetry::metrics::StaleSessionMessageKind::FamilySendable,
            );
            return;
        };
        if record.sendable_families.contains(&family) {
            return;
        }
        record.sendable_families.push(family);
        record
            .withheld_families
            .retain(|(withheld, _)| *withheld != family);
        if let Some(limit) = add_path_send_limit {
            record.add_path_send_families.push(family);
            record.add_path_send_limits.insert(family, limit);
        }
        if self.outbound_session_ids.get(&peer) != Some(&session_id)
            || !self.peer_sendable_families.contains_key(&peer)
        {
            return;
        }
        info!(%peer, ?family, "family became sendable mid-session: exporting its table");
        self.advance_advertised_pages();
        self.advance_export_settings();
        self.peer_sendable_families
            .entry(peer)
            .or_default()
            .push(family);
        if let Some(limit) = add_path_send_limit {
            self.peer_add_path_send_families
                .entry(peer)
                .or_default()
                .push(family);
            self.peer_add_path_send_limits
                .entry(peer)
                .or_default()
                .insert(family, limit);
        }
        // An ORF-gated family's table waits for the peer's own refresh.
        // A GR restarter's marker, a stale-holding helper's within its cap,
        // or one a selection, RTC or replay-grace gate still holds, waits
        // for that table. Otherwise the family's honest-empty marker was
        // already sent or queued at `PeerUp` (whatever the writer's
        // capacity), so a second marker before any table would only
        // duplicate it; the refresh supplies the table.
        let orf_gated = self
            .peer_orf_pending
            .get(&peer)
            .is_some_and(|gated| gated.contains(&family));
        if !orf_gated {
            self.owe_eor(peer, family);
        } else if self.orf_initial_eor_follows_table(peer) || self.eor_withheld(peer, family) {
            self.defer_orf_initial_eor(peer, family);
        }
        // The regroup can build a destination table from the whole Loc-RIB,
        // so it takes the readiness lane (with the executor handoff). No
        // policy transition is pending: ingest owner, as the slow-peer seam.
        self.with_ingest_readiness(|manager| {
            let mut evpn_feed = if manager.update_groups.members.contains_key(&peer) {
                manager.recompute_update_group_for_pass(peer)
            } else {
                None
            };
            manager.mark_outbound_dirty_with_evpn_feed(peer, &mut evpn_feed);
            manager.distribute_scoped_resync(
                [peer],
                evpn_feed.into_iter().map(|feed| (peer, feed)).collect(),
                true,
            );
        });
    }

    /// Whether `peer`'s session started as the only neighbor and so never
    /// joins an update group. A waiting registration supplies its own record.
    pub(super) fn started_alone(
        &self,
        peer: PeerId,
        pending: Option<&super::LiveSessionRecord>,
    ) -> bool {
        pending
            .or_else(|| self.live_sessions.get(&peer)?.last())
            .is_some_and(|record| record.sole_neighbor)
    }

    /// Build the classifier input for one peer.
    ///
    /// `with_policy_fingerprint` gates the O(chain-size) planning-identity
    /// digest: runtime classification (registration, policy edits, the
    /// fenced clean-transition phases) passes `false` because runtime group
    /// identity is the interned chain content, not the fingerprint — at IRR
    /// scale rendering the fingerprint per member wedged grouped reloads for
    /// the whole observation window (LAN-886). The observational snapshot
    /// surface passes `true` so live-vs-candidate planning comparisons keep
    /// their chain-content dimension.
    fn update_group_classifier_input(
        &self,
        peer: PeerId,
        chain: Option<&PolicyChain>,
        orf_installed: bool,
        with_policy_fingerprint: bool,
        pending: Option<&super::LiveSessionRecord>,
    ) -> UpdateGroupClassifierInput {
        // These four inputs install only when the pending registration commits.
        let (sendable, llgr, add_path_send, orr_vantage) = match pending {
            Some(record) => (
                Some(&record.sendable_families),
                Some(&record.negotiated_llgr_families),
                !record.add_path_send_families.is_empty()
                    && record.add_path_send_limits.values().any(|&limit| limit > 0),
                record.orr_vantage,
            ),
            None => (
                self.peer_sendable_families.get(&peer),
                self.peer_advertised_llgr_families.get(&peer),
                self.peer_has_any_add_path_send(peer),
                self.peer_orr_vantage.get(&peer).copied(),
            ),
        };
        let mut sendable_families = sendable
            .into_iter()
            .flatten()
            .map(|&(afi, safi)| (afi as u16, safi as u8))
            .collect::<Vec<_>>();
        sendable_families.sort_unstable();
        sendable_families.dedup();
        let mut llgr_families = llgr
            .into_iter()
            .flatten()
            .map(|&(afi, safi)| (afi as u16, safi as u8))
            .collect::<Vec<_>>();
        llgr_families.sort_unstable();
        llgr_families.dedup();
        UpdateGroupClassifierInput {
            sole_neighbor: self.started_alone(peer, pending),
            policy_fingerprint: with_policy_fingerprint
                .then(|| chain.map(|value| value.groupability_fingerprint().to_string()))
                .flatten(),
            policy_provenance: chain.map(|value| value.groupability_provenance().to_string()),
            policy_requires_peer_context: chain.is_some_and(PolicyChain::requires_peer_context),
            target_is_ebgp: self.peer_is_ebgp.get(&peer).copied().unwrap_or(false),
            target_is_rr_client: self.peer_is_rr_client.get(&peer).copied().unwrap_or(false),
            target_local_role: self
                .peer_local_roles
                .get(&peer)
                .copied()
                .flatten()
                .map(BgpRole::to_u8),
            interpret_rfc1997: self.rfc1997_export(peer),
            sendable_families,
            llgr_families,
            // Paths-Limit needs no v2 key dimension today: every Add-Path-send
            // peer is deliberately private (classified `AddPathSend`) and stages
            // with its own exact family-local cap. If Add-Path grouping is
            // introduced, the effective `(AFI, SAFI) -> max` map MUST become part
            // of GroupKey before this disqualifier is relaxed.
            add_path_send,
            per_client_best: self.peer_per_client_best.contains(&peer),
            orr_vantage,
            orf_installed,
            conditional_advertisement: self.peer_has_conditional_advertisements(peer),
        }
    }

    pub(super) fn handle_query_update_group_snapshot(
        &self,
        reply: tokio::sync::oneshot::Sender<UpdateGroupSnapshot>,
    ) {
        send_update_group_snapshot(reply, |reply| {
            let mut peers = self
                .update_groups
                .members
                .keys()
                .copied()
                .collect::<Vec<_>>();
            materialize_update_group_snapshot(reply, &mut peers, |peer| {
                let membership = self
                    .update_groups
                    .members
                    .get(&peer)
                    .expect("snapshot peer collected from update-group membership");
                let chain = self.export_policy_for(peer);
                let orf_negotiated = self
                    .live_sessions
                    .get(&peer)
                    .and_then(|sessions| sessions.last())
                    .is_some_and(|record| !record.negotiated_orf_recv.is_empty());
                let input = self.update_group_classifier_input(
                    peer,
                    chain,
                    orf_negotiated || self.peer_orf_filters.contains_key(&peer),
                    true,
                    None,
                );
                UpdateGroupPeerSnapshot {
                    peer,
                    classification: classify_update_group(input.clone()),
                    input,
                    runtime_membership: membership.label(),
                }
            })
        });
    }

    /// Compare both peers using the current membership and group-key maps.
    pub(super) fn update_group_comparison(
        &self,
        primary: PeerId,
        comparison: PeerId,
    ) -> UpdateGroupPeerComparison {
        compare_update_groups(&self.update_groups.members, primary, comparison, |group| {
            self.update_groups.group_key(group)
        })
    }

    /// Re-derive every update-group gauge from the membership map.
    /// Registered peers are at most low-thousands and this runs only on
    /// lifecycle/config events, so a full recount beats incremental
    /// bookkeeping.
    fn refresh_update_group_gauges(&mut self) {
        #[cfg(test)]
        let _phase = super::grouped_move_work::enter("membership gauge");
        self.reclaim_unused_update_group_policies();
        let mut checkpoint = || self.replacement_checkpoint(false);
        self.replacement_checkpoint(true);
        let mut member_counts: HashMap<usize, i64> =
            HashMap::with_capacity(self.update_groups.members.len());
        self.replacement_checkpoint(true);
        let mut fallback = 0i64;
        // Recomputed for every member on each call, so the per-peer group
        // gauge is refreshed on every membership-change path (join, leave,
        // grouped↔grouped move, grouped↔fallback) — no guard. Peers that
        // left the map are removed at `remove_update_group_member`.
        for (peer, membership) in &self.update_groups.members {
            #[cfg(test)]
            super::grouped_move_work::count("membership gauge visits", 1);

            checkpoint();
            let group_id = if let GroupMembership::Grouped(id) = membership {
                *member_counts.entry(*id).or_default() += 1;
                i64::try_from(*id).unwrap_or(i64::MAX)
            } else {
                fallback += 1;
                rustbgpd_telemetry::BgpMetrics::UPDATE_GROUP_UNGROUPED
            };
            self.peer_series(*peer).set_peer_update_group(group_id);
        }
        self.metrics
            .set_update_groups(i64::try_from(member_counts.len()).unwrap_or(i64::MAX));
        self.metrics.set_update_group_fallback_peers(fallback);
        let mut changed = smallvec::SmallVec::<[(usize, bool); 4]>::new();
        for (&id, group) in &self.update_groups.groups {
            #[cfg(test)]
            super::grouped_move_work::count("group gauge visits", 1);

            checkpoint();
            let count = member_counts.get(&id);
            if let Some(count) = count {
                self.metrics
                    .set_update_group_members(&id.to_string(), *count);
            } else if group.published {
                self.remove_group_series(id);
            }
            if group.published != count.is_some() {
                changed.push((id, count.is_some()));
            }
        }
        self.replacement_checkpoint(true);
        #[cfg(test)]
        super::grouped_move_work::count("member counts allocated slots", member_counts.capacity());
        #[cfg(test)]
        super::grouped_move_work::count("member counts released entries", member_counts.len());
        crate::adj_rib_out::release_hash_map(&mut member_counts, &mut checkpoint);
        self.replacement_checkpoint(true);
        for (id, published) in changed {
            self.update_groups.groups.get_mut(&id).unwrap().published = published;
            self.replacement_checkpoint(false);
        }
        // Group lifecycle (join builds a lane, the last leave drops
        // it) mutates lane state too, so the membership seams refresh
        // the lane gauge alongside the staging seam.
        self.refresh_lane_gauge();
    }

    fn remove_group_series(&self, id: usize) {
        #[cfg(test)]
        super::grouped_move_work::count("group series removals", 1);
        self.metrics.remove_update_group_members(&id.to_string());
    }

    fn retire_group_key(&mut self, id: usize) {
        if let Some(group) = self.update_groups.groups.remove(&id)
            && group.published
        {
            self.remove_group_series(id);
        }
    }

    // Collect only departures, so checkpoints can still answer live summary
    // reads while walking the retained registry.
    fn release_registry_entries(
        &mut self,
        chains: &HashSet<usize>,
        retiring: &HashSet<usize>,
        exclusive: Option<(usize, usize)>,
    ) {
        let mut retired = smallvec::SmallVec::<[usize; 4]>::new();
        for &id in self.update_groups.chains.keys() {
            #[cfg(test)]
            super::grouped_move_work::count("reclaim chain release slots", 1);
            self.replacement_checkpoint(false);
            if !chains.contains(&id) {
                retired.push(id);
            }
        }
        for id in retired.drain(..) {
            self.update_groups.chains.remove(&id);
            self.replacement_checkpoint(false);
        }

        let mut owner = exclusive.map(|(gid, chain)| OptionalChainOwner {
            gid,
            chain,
            other_groups: smallvec::SmallVec::new(),
        });
        for (&id, group) in &self.update_groups.groups {
            #[cfg(test)]
            super::grouped_move_work::count("reclaim group key visits", 1);
            self.replacement_checkpoint(false);
            let Some(chain) = group.key.chain else {
                continue;
            };
            // Neither this sweep nor a later optional eviction may drop a
            // profile that still gates registrations. A declined reload
            // enters its retirement slot immediately after this sweep.
            if retiring.contains(&id) || self.reload_destination_matches(id) {
                continue;
            }
            if !chains.contains(&chain) {
                retired.push(id);
            } else if let Some(owner) = &mut owner
                && chain == owner.chain
                && id != owner.gid
            {
                owner.other_groups.push(id);
            }
        }
        for id in retired {
            self.retire_group_key(id);
            self.replacement_checkpoint(false);
        }
        self.update_groups.optional_chain_owner = owner;
    }

    /// Release only registry ownership. Installed policies and prepared
    /// transition work keep their own strong references until they finish.
    pub(in crate::manager) fn reclaim_unused_update_group_policies(&mut self) {
        #[cfg(test)]
        let _phase = super::grouped_move_work::enter("policy reclamation");
        if self.update_groups.reclamation_deferred {
            return;
        }
        #[cfg(test)]
        super::grouped_move_work::count("full reclaims", 1);
        let group_bound = self
            .group_ribs
            .len()
            .saturating_add(self.update_groups.members.len())
            .saturating_add(5);
        self.replacement_checkpoint(true);
        let mut groups: HashSet<usize> = HashSet::with_capacity(group_bound);
        self.replacement_checkpoint(true);
        groups.extend(
            self.group_ribs
                .keys()
                .inspect(|_| {
                    #[cfg(test)]
                    super::grouped_move_work::count("reclaim table visits", 1);
                    self.replacement_checkpoint(false);
                })
                .copied(),
        );
        groups.extend(self.update_groups.members.values().filter_map(|member| {
            #[cfg(test)]
            super::grouped_move_work::count("reclaim membership visits", 1);

            self.replacement_checkpoint(false);
            if let GroupMembership::Grouped(id) = member {
                Some(*id)
            } else {
                None
            }
        }));
        if let Some(pending) = &self.pending_clean_policy_transition {
            groups.extend(pending.registry_group_ids());
        }
        let prestaged = self
            .pending_destination_prestage
            .as_ref()
            .and_then(super::distribution::DestinationPrestage::owned_destination);
        groups.extend(prestaged);
        groups.extend(self.first_group_build.as_ref().map(|job| job.gid));
        groups.extend(self.prepared_destination);
        self.replacement_checkpoint(true);
        let mut chains: HashSet<usize> = HashSet::with_capacity(groups.len());
        self.replacement_checkpoint(true);
        let optional = prestaged
            .or(self.prepared_destination)
            .filter(|gid| {
                self.group_ribs
                    .get(gid)
                    .is_some_and(|group| group.members.is_empty())
            })
            .and_then(|gid| Some((gid, self.update_groups.group_key(gid)?.chain?)));
        if let Some((gid, _)) = optional {
            groups.remove(&gid);
        }
        chains.extend(groups.drain().filter_map(|id| {
            #[cfg(test)]
            super::grouped_move_work::count("reclaim distinct group visits", 1);

            self.replacement_checkpoint(false);
            self.update_groups.group_key(id).and_then(|key| key.chain)
        }));
        self.replacement_checkpoint(true);
        let exclusive = optional.filter(|(_, chain)| chains.insert(*chain));
        // Reuse the drained set for key-only pins. Detached tables match
        // waiting registrations by profile and their own policy contents,
        // but must not keep the chain available for interning.
        let mut retiring_keys = groups;
        if let Some(owner) = &mut self.optional_destination_retirement {
            for retiring in &mut owner.detached {
                retiring_keys.insert(retiring.gid);
                if retiring.interned_policy.is_none()
                    && let Some(id) = self
                        .update_groups
                        .group_key(retiring.gid)
                        .and_then(|key| key.chain)
                    && !chains.contains(&id)
                {
                    retiring.interned_policy = self.update_groups.chains.remove(&id);
                }
            }
        }
        #[cfg(test)]
        super::grouped_move_work::count("reclaim group capacity freed", retiring_keys.capacity());
        self.replacement_checkpoint(true);
        self.release_registry_entries(&chains, &retiring_keys, exclusive);
        self.metrics.set_update_group_interned_chains(
            i64::try_from(self.update_groups.chains.len()).unwrap_or(i64::MAX),
        );
        self.metrics.set_update_group_keys(
            i64::try_from(self.update_groups.allocated_groups()).unwrap_or(i64::MAX),
        );
        self.replacement_checkpoint(true);
        #[cfg(test)]
        super::grouped_move_work::count("reclaim chain capacity freed", chains.capacity());
        #[cfg(test)]
        super::grouped_move_work::count("reclaim distinct chains", chains.len());
        super::retire_hash_set(&mut chains, &mut || self.replacement_checkpoint(false));
        self.replacement_checkpoint(true);
    }

    pub(in crate::manager) fn take_optional_registry_chain(
        &mut self,
        gid: usize,
    ) -> Option<PolicyChain> {
        let owner = self
            .update_groups
            .optional_chain_owner
            .take_if(|owner| owner.gid == gid)?;
        let chain = self.update_groups.chains.remove(&owner.chain)?;
        // The evicted table itself still gates pending registrations.
        // Its last retirement page releases that key.
        for id in owner.other_groups {
            self.retire_group_key(id);
        }
        self.metrics.set_update_group_interned_chains(
            i64::try_from(self.update_groups.chains.len()).unwrap_or(i64::MAX),
        );
        Some(chain)
    }

    /// Re-derive the ADR-0126 exception-lane gauge: total runner-up
    /// entries across per-client-best groups — the observable for the
    /// design's O(overlapped prefixes) state claim (Decision 9).
    /// Called from every lane mutation seam — the staging commit and
    /// the group-lifecycle refresh — never behind a growth-only guard
    /// (the gate-metric rule). O(groups) integer sums.
    pub(in crate::manager) fn refresh_lane_gauge(&self) {
        #[cfg(test)]
        let _phase = super::grouped_move_work::enter("lane gauge");
        let entries = self
            .group_ribs
            .values()
            .inspect(|_| {
                #[cfg(test)]
                super::grouped_move_work::count("lane table visits", 1);
                self.replacement_checkpoint(false);
            })
            .map(GroupRibOut::runner_up_count)
            .sum::<usize>();
        self.metrics
            .set_update_group_runner_up_entries(i64::try_from(entries).unwrap_or(i64::MAX));
    }

    /// TEST ONLY: answer `RibUpdate::TestQueryVpnAdvertised` — the
    /// peer's advertised VPN view recomputed from manager state, the
    /// oracle invariant checker's window (design §5): for a VPN-grouped
    /// member, `adv(m) = { e ∈ group table : e.peer ≠ m ∧ pass_m(e) }`
    /// under the member's CURRENT Φ; for everyone else, the per-peer
    /// Adj-RIB-Out VPN entries. Also cross-checks the incrementally
    /// maintained per-member VPN counters against the table recompute
    /// (the design §2.4 debug assertion).
    #[cfg(test)]
    pub(super) fn handle_test_query_vpn_advertised(
        &mut self,
        peer: PeerId,
        reply: tokio::sync::oneshot::Sender<Vec<(String, PeerId)>>,
    ) {
        let filter = self.member_rt_filter(peer);
        let view: Vec<(String, PeerId)> = match self
            .vpn_grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid))
        {
            Some(group) => {
                // Counter invariant: incremental == recompute-from-table
                // whenever the member is in sync (a dirty window may
                // legitimately drift until its resync recompute).
                if group.rtc_negotiated() && !group.dirty_members.contains(&peer) {
                    debug_assert_eq!(
                        group
                            .vpn_member_counts
                            .get(&peer)
                            .copied()
                            .unwrap_or_default(),
                        group.vpn_member_counts_from_table(peer, filter.as_ref(), &mut || {}),
                        "per-member VPN counters drifted from the table for {peer}"
                    );
                }
                group
                    .table
                    .iter_vpn()
                    .filter(|route| {
                        route.peer != peer && rt_passes(filter.as_ref(), group.vpn_rt_ecs(route))
                    })
                    .map(|route| (format!("{:?}", route.nlri.key()), route.peer))
                    .collect()
            }
            None => self
                .adj_ribs_out
                .get(&peer)
                .map(|rib_out| {
                    rib_out
                        .iter_vpn()
                        .map(|route| (format!("{:?}", route.nlri.key()), route.peer))
                        .collect()
                })
                .unwrap_or_default(),
        };
        let _ = reply.send(view);
    }

    /// Answer `RibUpdate::QueryPeerUpdateGroup`: the membership label
    /// (`group:N` or the ungrouped reason), or empty for a peer with no
    /// outbound registration.
    pub(super) fn handle_query_peer_update_group(
        &mut self,
        peer: PeerId,
        reply: tokio::sync::oneshot::Sender<String>,
    ) {
        let label = self
            .update_groups
            .membership(peer)
            .map(GroupMembership::label)
            .unwrap_or_default();
        let _ = reply.send(label);
    }

    /// Answer the neighbor API's combined outbound-state query atomically.
    pub(super) fn handle_query_peer_outbound_state(
        &mut self,
        peer: PeerId,
        reply: tokio::sync::oneshot::Sender<crate::update::PeerOutboundState>,
    ) {
        let _ = reply.send(self.peer_outbound_state_with_counts(
            peer,
            &mut super::selection_deferral::WaiterCounts::new(),
        ));
    }

    #[cfg(test)]
    pub(super) fn peer_outbound_state(&self, peer: PeerId) -> crate::update::PeerOutboundState {
        self.peer_outbound_state_with_counts(
            peer,
            &mut super::selection_deferral::WaiterCounts::new(),
        )
    }

    /// Compute the atomically-read outbound projection for one peer.
    pub(super) fn peer_outbound_state_with_counts(
        &self,
        peer: PeerId,
        counts: &mut super::selection_deferral::WaiterCounts,
    ) -> crate::update::PeerOutboundState {
        use crate::update::PeerOutboundState;
        let update_group = self
            .update_groups
            .membership(peer)
            .map(GroupMembership::label)
            .unwrap_or_default();
        let orr_resolved = self
            .peer_orr_vantage
            .get(&peer)
            .is_some_and(|vantage| self.orr.spf.contains_key(vantage));
        let effective_distribution_mode = classify_effective_distribution_mode(
            self.outbound_peers.contains_key(&peer),
            self.peer_has_any_add_path_send(peer),
            self.peer_per_client_best.contains(&peer),
            orr_resolved,
        );
        let outbound_prefix_limits = self.outbound_prefix_limit_rows(peer);
        PeerOutboundState {
            update_group,
            effective_distribution_mode,
            selection_deferral: self
                .selection_deferral
                .as_ref()
                .map_or_else(Vec::new, |selection| {
                    selection.peer_snapshot_with_counts(peer, counts)
                }),
            outbound_prefix_limits,
            // The filter merges memberships that differ only in the origin AS.
            rtc_memberships: self
                .peer_rt_membership
                .contains_key(&peer)
                .then(|| self.ribs.get(&peer).map_or(0, AdjRibIn::rtc_len)),
        }
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "pure classifier mirrors four independent live RIB membership predicates"
)]
fn classify_effective_distribution_mode(
    registered: bool,
    add_path: bool,
    per_client_best: bool,
    orr_resolved: bool,
) -> crate::update::EffectiveDistributionMode {
    use crate::update::EffectiveDistributionMode;

    // This scalar reports the dominant live selection surface. An inactive
    // registration is always UNKNOWN; for an active peer, ADD_PATH outranks
    // PER_CLIENT_BEST, which outranks ORR, then ordinary SINGLE_BEST.
    if !registered {
        EffectiveDistributionMode::Unknown
    } else if add_path {
        EffectiveDistributionMode::AddPath
    } else if per_client_best {
        EffectiveDistributionMode::PerClientBest
    } else if orr_resolved {
        EffectiveDistributionMode::Orr
    } else {
        EffectiveDistributionMode::SingleBest
    }
}

/// What a dataset swap provably changes: the re-evaluation targets and
/// the unicast prefixes and VPN identities whose export verdict differs.
pub(in crate::manager) struct DatasetSwapBound {
    targets: HashSet<PeerId>,
    pub(in crate::manager) prefixes: HashSet<Prefix>,
    vpn: HashSet<VpnRouteKey>,
}

#[cfg(test)]
mod tests;

/// Shared comparison logic for live state and the temporary replacement view.
pub(super) fn compare_update_groups<'a>(
    members: &HashMap<PeerId, GroupMembership>,
    primary: PeerId,
    comparison: PeerId,
    group_key: impl Fn(usize) -> Option<&'a GroupKey>,
) -> UpdateGroupPeerComparison {
    let primary_runtime = members.get(&primary);
    let comparison_runtime = members.get(&comparison);
    let primary_membership = primary_runtime.map_or(
        UpdateGroupComparisonMembership::Unknown,
        GroupMembership::comparison_membership,
    );
    let comparison_membership = comparison_runtime.map_or(
        UpdateGroupComparisonMembership::Unknown,
        GroupMembership::comparison_membership,
    );

    let (verdict, differences) = match (primary_runtime, comparison_runtime) {
        (None, _) | (_, None) => (UpdateGroupComparisonVerdict::Unknown, Vec::new()),
        (Some(GroupMembership::Grouped(left)), Some(GroupMembership::Grouped(right))) => {
            if left == right {
                (UpdateGroupComparisonVerdict::Shared, Vec::new())
            } else {
                match (group_key(*left), group_key(*right)) {
                    (Some(left), Some(right)) => (
                        UpdateGroupComparisonVerdict::Separate,
                        grouped_differences(left, right),
                    ),
                    _ => (UpdateGroupComparisonVerdict::Unknown, Vec::new()),
                }
            }
        }
        (Some(_), Some(_)) => (UpdateGroupComparisonVerdict::Private, Vec::new()),
    };

    UpdateGroupPeerComparison {
        primary_update_group: primary_runtime
            .map(GroupMembership::label)
            .unwrap_or_default(),
        verdict,
        primary_membership,
        comparison_membership,
        differences,
    }
}

impl GroupRibOut {
    pub(in crate::manager) fn evpn_entry(
        &self,
        key: &rustbgpd_wire::EvpnRouteKey,
    ) -> Option<EvpnGroupEntry> {
        Some(EvpnGroupEntry {
            route: self.table.get_evpn(key)?.clone(),
            input: self.evpn_inputs.get(key)?.clone(),
        })
    }

    /// The operation's sorted deltas retain only displaced values. They
    /// must stay alive until every OLD member has consumed its projection.
    pub(in crate::manager) fn evpn_value_before_deltas<'a>(
        &'a self,
        key: &rustbgpd_wire::EvpnRouteKey,
        deltas: &'a [EvpnGroupDelta],
    ) -> Option<(&'a EvpnRibRoute, &'a EvpnGroupInput)> {
        if let Ok(index) = deltas.binary_search_by_key(key, |delta| delta.key) {
            let old = deltas[index].old.as_ref()?;
            return Some((&old.route, &old.input));
        }
        Some((self.table.get_evpn(key)?, self.evpn_inputs.get(key)?))
    }

    pub(in crate::manager) fn evpn_member_projection_before_deltas<'a>(
        &'a self,
        deltas: &'a [EvpnGroupDelta],
        member: PeerId,
        cluster_id: Option<std::net::Ipv4Addr>,
        membership: Option<&'a RtcMembership>,
        rejected: Option<&'a HashSet<ExactExportKey>>,
        mut checkpoint: impl FnMut() + 'a,
    ) -> impl Iterator<Item = &'a EvpnRibRoute> + 'a {
        self.table
            .iter_evpn()
            .map(move |route| self.evpn_value_before_deltas(&route.key(), deltas))
            .chain(deltas.iter().map(|delta| {
                // Removed OLD rows no longer occur in the current table.
                delta
                    .new
                    .is_none()
                    .then_some(delta.old.as_ref())
                    .flatten()
                    .map(|entry| (&entry.route, &entry.input))
            }))
            .filter_map(move |entry| {
                checkpoint();
                let (route, input) = entry?;
                input
                    .eligible(route, member, self, cluster_id, membership, rejected)
                    .then_some(route)
            })
    }

    /// One walk of the table for every member that has no RT-Constrain
    /// filter and no exact-export rejection: each row the group's sessions
    /// may carry, with its source. Such a member's projection is these rows
    /// less the ones it sourced. Checkpoints every visited row.
    pub(in crate::manager) fn evpn_unfiltered_projection<'a>(
        &'a self,
        cluster_id: Option<std::net::Ipv4Addr>,
        mut checkpoint: impl FnMut() + 'a,
    ) -> impl Iterator<Item = (rustbgpd_wire::EvpnRouteKey, PeerId)> + 'a {
        self.table.iter_evpn().filter_map(move |route| {
            checkpoint();
            let key = route.key();
            self.evpn_inputs
                .get(&key)?
                .reflectable(route, self, cluster_id)
                .then_some((key, route.peer))
        })
    }

    /// Borrow the admitted clean-member projection; RTC reads received input.
    #[cfg(test)]
    pub(in crate::manager) fn evpn_member_projection<'a>(
        &'a self,
        member: PeerId,
        cluster_id: Option<std::net::Ipv4Addr>,
        membership: Option<&'a RtcMembership>,
        rejected: Option<&'a HashSet<ExactExportKey>>,
    ) -> impl Iterator<Item = &'a EvpnRibRoute> + 'a {
        self.evpn_member_projection_with_checkpoint(member, cluster_id, membership, rejected, || {})
    }

    /// Checkpoint every visited table row, including rows excluded by the
    /// received-input, source, RTC or exact-rejection projection.
    pub(in crate::manager) fn evpn_member_projection_with_checkpoint<'a>(
        &'a self,
        member: PeerId,
        cluster_id: Option<std::net::Ipv4Addr>,
        membership: Option<&'a RtcMembership>,
        rejected: Option<&'a HashSet<ExactExportKey>>,
        mut checkpoint: impl FnMut() + 'a,
    ) -> impl Iterator<Item = &'a EvpnRibRoute> + 'a {
        self.table
            .iter_evpn()
            .inspect(move |_| checkpoint())
            .filter(move |route| {
                self.evpn_inputs.get(&route.key()).is_some_and(|input| {
                    input.eligible(route, member, self, cluster_id, membership, rejected)
                })
            })
    }

    #[cfg(test)]
    pub(in crate::manager) fn evpn_projection_complete(&self) -> bool {
        self.evpn_projection_complete_with_checkpoint(&mut || {})
    }

    pub(in crate::manager) fn evpn_projection_complete_with_checkpoint(
        &self,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        self.table.evpn_len() == self.evpn_inputs.len()
            && self
                .table
                .iter_evpn()
                .inspect(|_| checkpoint())
                .all(|route| self.evpn_inputs.contains_key(&route.key()))
    }

    /// This pass replaces its keys' denial records without skipping readiness
    /// while inspecting retained rows or inserting new denials.
    pub(in crate::manager) fn replace_evpn_denials_with_checkpoint(
        &mut self,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        denials: impl IntoIterator<Item = (rustbgpd_wire::EvpnRouteKey, VpnDenialRecord)>,
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            self.evpn_policy_denied.remove(key);
        }
        self.evpn_policy_denied
            .extend(denials.into_iter().inspect(|_| checkpoint()));
    }

    pub(in crate::manager) fn apply_evpn_delta(&mut self, delta: &EvpnGroupDelta) {
        if let Some(entry) = &delta.new {
            self.table.insert_evpn(entry.route.clone());
            self.evpn_inputs.insert(delta.key, entry.input.clone());
        } else {
            self.table.remove_evpn(&delta.key);
            self.evpn_inputs.remove(&delta.key);
        }
    }
}
