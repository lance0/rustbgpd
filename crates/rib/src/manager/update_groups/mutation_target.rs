//! Detect a writer that needs the destination of a private registration build.
//! Project its proposed change before the handler changes any installed state.

use std::collections::BTreeMap;
use std::sync::Arc;

use rustbgpd_wire::{Afi, Safi};

use super::RibManager;
use crate::manager::initial_member_replay::PacedFallbackCause;
use crate::update::RibUpdate;
use crate::{PeerEndpoint, PeerId};

#[derive(Clone, Copy)]
enum MembershipChange {
    ClearPolicy,
    RecoverSlowPeer,
    ActivateFamily((Afi, Safi), Option<u32>),
    RemoveConditionalAttachment,
}

enum SlotTarget {
    Held,
    Occupied,
    Cold,
}

impl RibManager {
    /// Why a route-dependent speculative destination cannot take a slot, or
    /// `None` when it can. Checks keep the predicate's short-circuit order.
    #[cfg(test)]
    pub(in crate::manager) fn uncertain_policy_destination_refusal(
        &self,
        source: usize,
    ) -> Option<PacedFallbackCause> {
        self.uncertain_policy_destination_refusal_for(source, false)
    }

    pub(in crate::manager) fn uncertain_policy_destination_refusal_for(
        &self,
        source: usize,
        owns_prepared_slot: bool,
    ) -> Option<PacedFallbackCause> {
        let slot_free = if owns_prepared_slot {
            self.first_group_slot_available_ignoring_prepared()
        } else {
            self.first_group_slot_available()
        };
        if !slot_free {
            return Some(PacedFallbackCause::SlotBusy);
        }
        let Some(group) = self.group_ribs.get(&source) else {
            return Some(PacedFallbackCause::UnpublishedTable);
        };
        // The PCB retirement owner drains ranked alternatives and policy
        // denials, but cannot take a speculative OTC diagnostic map.
        if group.per_client_best && crate::manager::distribution::otc_role_blocks(group.local_role)
        {
            return Some(PacedFallbackCause::IneligibleShape);
        }
        // A changed control-tagged runner-up rejects the entire inventory.
        // Don't build a cold table just to retire it and build it again on
        // handback. Conservatively include non-control communities rather
        // than scanning the lane for each route-server ASN.
        (!group.otc_blocked.is_empty()
            || (group.lanes_with_communities != 0 && group.has_rs_members()))
        .then_some(PacedFallbackCause::InventoryRejected)
    }

    /// A clean transition and the shared authoritative cohort kernel can leave
    /// a new table memberless across polls or a deferred residual walk. Check
    /// their chain-only destinations before the command acquires its fence or
    /// installs any candidate policy. Paced per-peer writes join immediately.
    pub(in crate::manager) fn policy_needs_other_build_slot(
        &mut self,
        update: &RibUpdate,
        held: usize,
    ) -> bool {
        let (replacements, clean) = match crate::manager::intake::operation(update) {
            RibUpdate::ReplacePeerExportPolicies { replacements, .. }
            | RibUpdate::RestorePeerExportPolicies { replacements, .. }
                if replacements.len() >= 2 =>
            {
                (replacements, true)
            }
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } if !reply.is_closed() => (replacements, false),
            RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => {
                (replacements, false)
            }
            _ => return false,
        };
        self.with_replacement_readiness(|manager| {
            // A uniform cohort repeats one source and chain. An occupied
            // destination stays occupied throughout this read-only projection.
            let mut last_occupied = None;
            let mut targets_held = false;
            let mut targets_other = false;
            for replacement in replacements {
                manager.replacement_checkpoint(false);
                let peer = replacement.peer;
                if !manager.outbound_peers.contains_key(&peer)
                    || manager.set_aside_limited_mover(peer, clean)
                {
                    continue;
                }
                let source_policy = (manager.grouped_member_of(peer), &replacement.export_policy);
                if last_occupied == Some(source_policy) {
                    continue;
                }
                match manager.shared_slot_target(replacement, clean, held) {
                    Some(SlotTarget::Cold) => return true,
                    Some(SlotTarget::Held) => targets_held = true,
                    Some(SlotTarget::Occupied) => {
                        targets_other = true;
                        last_occupied = Some(source_policy);
                    }
                    None => {}
                }
                // Clean requires every registered member to agree with its
                // first pair. Any disagreement hands the entire request back.
                if clean {
                    break;
                }
            }
            // The first mismatched authoritative cohort can retire a prepared
            // table that a later cohort in the same command intends to adopt.
            targets_held && targets_other && manager.prepared_destination == Some(held)
        })
    }

    /// Resolve only live table owners. Planning an abandoned write must not
    /// intern its policy or allocate a historical group ID.
    fn shared_slot_target(
        &self,
        replacement: &crate::update::PeerExportPolicyReplacement,
        clean: bool,
        held: usize,
    ) -> Option<SlotTarget> {
        let peer = replacement.peer;
        let source = self.grouped_member_of(peer)?;
        let source_group = self.group_ribs.get(&source)?;
        let source_key = self.update_groups.group_key(source)?;
        let policy = replacement.export_policy.as_ref();
        let ready = if clean {
            self.clean_policy_transition_peer_ready(peer)
        } else {
            self.shared_policy_transition_member_ready(peer)
        };
        if !ready || source_group.export_chain.as_ref() == policy || !source_key.is_unicast_only() {
            return None;
        }
        let input = self.installed_group_classifier_input(peer, policy);
        let mut key = self.group_key_without_chain_id(peer, input, false)?;
        key.chain = source_key.chain;
        if &key != source_key {
            return None;
        }
        key.chain = None;
        if policy.is_none() && self.update_groups.group_key(held) == Some(&key) {
            return Some(SlotTarget::Held);
        }
        for (&gid, group) in &self.group_ribs {
            self.replacement_checkpoint(false);
            if !group.members.is_empty()
                && group.export_chain.as_ref() == policy
                && self.update_groups.group_key(gid).is_some_and(|existing| {
                    key.chain = existing.chain;
                    &key == existing
                })
            {
                return Some(SlotTarget::Occupied);
            }
        }
        // An uncertain cold inventory can speculate only on an idle slot.
        // It cannot evict this holder or postpone the founder's publication.
        // Check each mover conservatively: another eligible source cohort in
        // the same command may still need to build its destination.
        if !clean && !self.cold_shared_inventory_eligible(source_group, &key, policy, &[peer]) {
            return None;
        }
        Some(SlotTarget::Cold)
    }

    pub(in crate::manager) fn mutation_targets_first_group(
        &self,
        update: &RibUpdate,
        gid: usize,
    ) -> bool {
        let targets = |replacements: &[crate::update::PeerExportPolicyReplacement],
                       clean: Option<bool>| {
            replacements.iter().any(|replacement| {
                replacement.export_policy.is_none()
                    && !clean
                        .is_some_and(|clean| self.set_aside_limited_mover(replacement.peer, clean))
                    && self.changed_membership_matches(
                        replacement.peer,
                        gid,
                        MembershipChange::ClearPolicy,
                    )
            })
        };
        match crate::manager::intake::operation(update) {
            RibUpdate::ReplacePeerExportPolicy {
                peer,
                export_policy,
                ..
            } => {
                export_policy.is_none()
                    && self.changed_membership_matches(*peer, gid, MembershipChange::ClearPolicy)
            }
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } => !reply.is_closed() && targets(replacements, Some(false)),
            RibUpdate::ApplyPacedExportPolicies {
                replacements,
                reply,
                ..
            } => !reply.is_closed() && targets(replacements, None),
            RibUpdate::ReplacePeerExportPolicies { replacements, .. }
            | RibUpdate::RestorePeerExportPolicies { replacements, .. } => {
                targets(replacements, Some(true))
            }
            RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => {
                targets(replacements, Some(false))
            }
            RibUpdate::RestorePacedExportPolicies { replacements, .. } => {
                targets(replacements, None)
            }
            RibUpdate::PeerSlowState {
                peer,
                session_id,
                slow: false,
            } => {
                peer.is_live()
                    && self.current_session_id(*peer) == Some(*session_id)
                    && self.slow_isolated_peers.contains(peer)
                    && self.changed_membership_matches(
                        *peer,
                        gid,
                        MembershipChange::RecoverSlowPeer,
                    )
            }
            RibUpdate::PeerFamilySendable {
                peer,
                session_id,
                family,
                add_path_send_limit,
            } => {
                peer.is_live()
                    && self.outbound_session_ids.get(peer) == Some(session_id)
                    && self.peer_sendable_families.contains_key(peer)
                    && self.live_sessions.get(peer).is_some_and(|sessions| {
                        sessions.iter().any(|record| {
                            record.session_id == *session_id
                                && !record.sendable_families.contains(family)
                        })
                    })
                    && self.changed_membership_matches(
                        *peer,
                        gid,
                        MembershipChange::ActivateFamily(*family, *add_path_send_limit),
                    )
            }
            RibUpdate::InstallConditionalAdvertisements { set, .. } => {
                self.removed_attachment_targets(gid, &set.attachments)
            }
            RibUpdate::RestoreConditionalAdvertisements { capture, .. } => {
                self.removed_attachment_targets(gid, &capture.attachments)
            }
            _ => false,
        }
    }

    fn removed_attachment_targets(
        &self,
        gid: usize,
        after: &BTreeMap<PeerEndpoint, Vec<Arc<str>>>,
    ) -> bool {
        self.outbound_peers.keys().copied().any(|peer| {
            self.peer_has_conditional_advertisements(peer)
                && peer
                    .endpoint()
                    .is_some_and(|endpoint| !after.contains_key(&endpoint))
                && self.changed_membership_matches(
                    peer,
                    gid,
                    MembershipChange::RemoveConditionalAttachment,
                )
        })
    }

    fn changed_membership_matches(
        &self,
        peer: PeerId,
        gid: usize,
        change: MembershipChange,
    ) -> bool {
        if !self.outbound_peers.contains_key(&peer)
            || self.grouped_member_of(peer) == Some(gid)
            || (!matches!(change, MembershipChange::ClearPolicy)
                && (!self.update_groups.members.contains_key(&peer)
                    || self.export_policy_for(peer).is_some()))
        {
            return false;
        }
        let mut input = self.installed_group_classifier_input(peer, None);
        match change {
            MembershipChange::ActivateFamily((afi, safi), limit) => {
                input.sendable_families.push((afi as u16, safi as u8));
                if let Some(limit) = limit {
                    input.add_path_send = limit > 0
                        || self
                            .peer_add_path_send_limits
                            .get(&peer)
                            .is_some_and(|limits| limits.values().any(|&existing| existing > 0));
                }
            }
            MembershipChange::RemoveConditionalAttachment => {
                input.conditional_advertisement = false;
            }
            MembershipChange::ClearPolicy | MembershipChange::RecoverSlowPeer => {}
        }
        self.group_key_without_chain_id(
            peer,
            input,
            matches!(change, MembershipChange::RecoverSlowPeer),
        )
        .is_some_and(|key| self.update_groups.group_key(gid) == Some(&key))
    }
}
