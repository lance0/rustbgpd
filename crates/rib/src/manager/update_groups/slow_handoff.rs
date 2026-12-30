//! Slow state changes who owns the advertised rows, not which rows to send.
//! Keep the old owner live until the private view is complete (leaving) or
//! proved equal to the shared view (returning). Never send from scratch.

use super::{AdjRibOut, GroupMembership, GroupRibOut, RibManager, policy_transition};
use crate::PeerId;
use crate::loc_rib::{REGISTRATION_REPAIR_LIMIT, registration_page_rows};
use crate::manager::helpers::unicast_routes_equal;
use crate::manager::initial_member_replay::{PacedFallbackCause as Cause, PacedJob};
use crate::manager::private_departure::PrivateTables;
use rustbgpd_wire::Prefix;

/// One outstanding change per session. A failed copy keeps its place until
/// the scratch table is gone, then takes the ordinary resync path once.
pub(in crate::manager) struct Request {
    peer: PeerId,
    session: u64,
    slow: bool,
    fallback: Option<Cause>,
}

pub(in crate::manager) enum Handoff {
    Preparing(Move),
    Retiring(PrivateTables),
}

pub(in crate::manager) struct Move {
    peer: PeerId,
    session: u64,
    gid: usize,
    /// Only isolation builds another table. Rejoin just compares.
    seed: Option<Box<AdjRibOut>>,
    slots: std::ops::Range<usize>,
    repairs: usize,
}

impl Move {
    fn project(
        &mut self,
        group: &GroupRibOut,
        private: &AdjRibOut,
        key: Prefix,
    ) -> Result<(), Cause> {
        let row = group.replay_slot(self.peer, &key, None);
        if let Some(seed) = &mut self.seed {
            if let Some(row) = row {
                seed.prepare_first_group_insert();
                seed.insert_with_next_hop(row.route.clone(), row.nh.cloned(), &mut || {});
            } else {
                seed.withdraw(&key, 0);
            }
            return Ok(());
        }
        match (row, private.get(&key, 0)) {
            (None, None) => Ok(()),
            (Some(row), Some(old))
                if unicast_routes_equal(
                    row.route,
                    row.nh,
                    old,
                    private.next_hop_override(&key, 0),
                ) =>
            {
                Ok(())
            }
            _ => Err(Cause::ChangeOutsideScan),
        }
    }

    fn advance(&mut self, manager: &mut RibManager) -> Result<bool, Cause> {
        let group = manager
            .group_ribs
            .get_mut(&self.gid)
            .ok_or(Cause::GroupChanged)?;
        let private = manager
            .adj_ribs_out
            .get_mut(&self.peer)
            .ok_or(Cause::GroupChanged)?;
        let writes = group.table.handoff.as_mut().ok_or(Cause::GroupChanged)?;
        let local = private.handoff.as_mut().ok_or(Cause::GroupChanged)?;
        if writes.overflowed() || local.overflowed() {
            return Err(Cause::ScanRepairLimit);
        }
        // A slab handle is stable until withdrawal. Both tables journal
        // replacements, removals and slot reuse, including writes to rows
        // already repaired. Limit the entire tail, not just its queue depth.
        if !self.slots.is_empty() {
            let end = self
                .slots
                .end
                .min(self.slots.start + registration_page_rows());
            for slot in self.slots.start..end {
                #[cfg(test)]
                crate::manager::tests::grouped_move_work::count("handoff slots", 1);
                if let Some(route) = group.table.unicast_slot(slot) {
                    self.project(group, private, route.prefix)?;
                }
            }
            self.slots.start = end;
            return Ok(false);
        }
        let mut keys: Vec<_> = writes.take_repairs(registration_page_rows()).collect();
        keys.extend(local.take_repairs(registration_page_rows() - keys.len()));
        self.repairs += keys.len();
        if self.repairs > REGISTRATION_REPAIR_LIMIT {
            return Err(Cause::ScanRepairLimit);
        }
        #[cfg(test)]
        crate::manager::tests::grouped_move_work::count("handoff repairs", keys.len());
        let full = keys.len() == registration_page_rows();
        for key in keys {
            self.project(group, private, key)?;
        }
        if full {
            return Ok(false);
        }
        // Every projected key matched. Equal cardinality excludes a key
        // found only on the old private side, which would owe a withdrawal.
        if self.seed.as_deref().unwrap_or(private).len() != group.advertised_count_for(self.peer) {
            return Err(Cause::ChangeOutsideScan);
        }
        Ok(true)
    }
}

impl RibManager {
    // Never intern a prospective key or change isolation during lookahead.
    pub(in crate::manager) fn slow_rejoin_key(&self, peer: PeerId) -> Option<super::GroupKey> {
        let input = self.installed_group_classifier_input(peer, self.export_policy_for(peer));
        self.group_key_without_chain_id(peer, input, true)
    }

    fn handoff_group(&self, peer: PeerId, slow: bool) -> Option<usize> {
        let gid = if slow {
            self.grouped_member_of(peer)?
        } else {
            let mut key = self.slow_rejoin_key(peer)?;
            self.update_groups
                .existing_registration_group(&mut key, self.export_policy_for(peer))?
        };
        let group = self.group_ribs.get(&gid)?;
        let private = self.adj_ribs_out.get(&peer)?;
        (group.members.len() > usize::from(slow)
            && group.members.contains(&peer) == slow
            && self.peer_is_ebgp.get(&peer) == Some(&true)
            && !crate::manager::distribution::otc_role_blocks(group.local_role)
            && policy_transition::clean_inventory(group)
            && !group.has_policy_filtered_routes()
            && (!slow || private.is_empty())
            // A policy transition can admit a local route with its only
            // pre-policy identity in the group. GR needs it after a flap.
            && !group.table.has_local_export_sources()
            && !private.has_local_export_sources()
            && self.shared_policy_transition_member_ready(peer)
            && !self.selection_resync_held(peer)
            && !self.retain_initial_group_admitted(peer)
            && !self.outbound_prefix_limits.contains_key(&peer)
            && !self.configured_outbound_limit(peer)
            && !self.peer_rs_control.contains_key(&peer)
            && !self.peer_orf_pending.contains_key(&peer)
            && !self.dirty_peers.contains(&peer)
            && !self.force_outbound_peers.contains(&peer)
            && self.owing(peer).is_none()
            && !self.pending_regroup_baseline.contains_key(&peer)
            && !self.pending_group_admitted.contains_key(&peer)
            && self.group_recovery_fallback(peer).is_none()
            && self
                .peer_unexportable
                .get(&peer)
                .is_none_or(std::collections::HashSet::is_empty)
            && self
                .policy_filtered_routes
                .get(&peer)
                .is_none_or(std::collections::BTreeMap::is_empty)
            && self
                .peer_otc_blocked
                .get(&peer)
                .is_none_or(std::collections::BTreeMap::is_empty))
        .then_some(gid)
    }

    pub(super) fn prepare_slow_handoff(&mut self, peer: PeerId, slow: bool) -> bool {
        if let Some(Handoff::Preparing(job)) = self.slow_handoff.as_deref()
            && job.peer == peer
        {
            if job.seed.is_some() != slow
                || Some(&job.session) != self.outbound_session_ids.get(&peer)
            {
                self.cancel_slow_handoff(peer);
            } else {
                return true;
            }
        }
        // A signal matching the published state cancels the opposite intent,
        // including a resync waiting for its failed copy to retire.
        if self.slow_isolated_peers.contains(&peer) == slow {
            self.waiting_slow.retain(|request| request.peer != peer);
            return true;
        }
        let Some(&session) = self.outbound_session_ids.get(&peer) else {
            return false;
        };
        // A first-group writer replays inside publication. It must consume
        // its destination before the owner releases it and serves later input.
        if !slow
            && self.paced_policy_destination.is_some_and(|gid| {
                self.mutation_targets_first_group(
                    &crate::RibUpdate::PeerSlowState {
                        peer,
                        session_id: session,
                        slow,
                    },
                    gid,
                )
            })
        {
            self.waiting_slow.retain(|r| r.peer != peer);
            return false;
        }
        if self.slow_handoff.is_some() || !self.waiting_slow.is_empty() {
            if !self.waiting_slow.iter().any(|r| r.peer == peer) {
                self.waiting_slow.push_back(Request {
                    peer,
                    session,
                    slow,
                    fallback: None,
                });
            }
            return true;
        }
        self.start_slow_handoff(peer, session, slow)
    }

    fn start_slow_handoff(&mut self, peer: PeerId, session: u64, slow: bool) -> bool {
        // A client that has its own table with or without the mark moves nothing.
        if self.loc_rib.len() < self.initial_member_replay_min_routes()
            || (self.grouped_member_of(peer).is_none()
                && (slow || self.slow_rejoin_key(peer).is_none()))
        {
            return false;
        }
        let Some(gid) = self.handoff_group(peer, slow) else {
            self.note_paced_fallback(PacedJob::GroupedResync, Cause::IneligibleShape, peer);
            return false;
        };
        let group = self.group_ribs.get_mut(&gid).unwrap();
        let slots = 0..group.table.unicast_slot_count();
        let seed = slow.then(|| {
            let mut seed = Box::new(AdjRibOut::new(peer));
            if let Some(chain) = &group.export_chain {
                seed.prepare_handoff_next_hops(chain, slots.end + REGISTRATION_REPAIR_LIMIT);
            }
            seed
        });
        group.table.handoff = Some(Box::default());
        self.adj_ribs_out.get_mut(&peer).unwrap().handoff = Some(Box::default());
        self.slow_handoff = Some(Box::new(Handoff::Preparing(Move {
            peer,
            session,
            gid,
            slots,
            repairs: 0,
            seed,
        })));
        true
    }

    pub(in crate::manager) fn cancel_slow_handoff(&mut self, peer: PeerId) {
        self.waiting_slow.retain(|request| request.peer != peer);
        if matches!(self.slow_handoff.as_deref(), Some(Handoff::Preparing(job)) if job.peer == peer)
        {
            let Handoff::Preparing(job) = *self.slow_handoff.take().unwrap() else {
                unreachable!()
            };
            self.detach_handoff(&job);
            if let Some(seed) = job.seed {
                self.retire_handoff(*seed);
            }
        }
    }

    fn detach_handoff(&mut self, job: &Move) {
        if let Some(group) = self.group_ribs.get_mut(&job.gid) {
            group.table.handoff = None;
        }
        if let Some(private) = self.adj_ribs_out.get_mut(&job.peer) {
            private.handoff = None;
        }
    }

    fn retire_handoff(&mut self, table: AdjRibOut) {
        let mut tables = PrivateTables::default();
        tables.add_outbound(table);
        self.slow_handoff = Some(Box::new(Handoff::Retiring(tables)));
    }

    // A queued recovery can acquire a different destination while waiting.
    // Only a conflicting private build owns that destination. It must also
    // count this waiter toward its ordinary lag limit.
    pub(in crate::manager) fn slow_rejoin_waits_for(&self, gid: usize) -> bool {
        let Some(r) = self.waiting_slow.front() else {
            return false;
        };
        if self.slow_handoff.is_some()
            || r.slow
            || !r.peer.is_live()
            || self.outbound_session_ids.get(&r.peer) != Some(&r.session)
        {
            return false;
        }
        // Writer reservation only recognizes policy-free recoveries. A
        // queued recovery can also reuse a policy-bearing founder. Compare
        // that one retained chain, not the whole registry on every poll.
        let Some(expected) = self.update_groups.group_key(gid) else {
            return false;
        };
        let same_chain = match (expected.chain, self.export_policy_for(r.peer)) {
            (None, None) => true,
            (Some(id), Some(chain)) => self
                .update_groups
                .chains
                .get(&id)
                .is_some_and(|c| c.same_policies(chain)),
            _ => false,
        };
        same_chain
            && self.slow_rejoin_key(r.peer).is_some_and(|mut key| {
                key.chain = expected.chain;
                &key == expected
            })
    }

    pub(in crate::manager) fn slow_handoff_runnable(&self) -> bool {
        self.slow_handoff.is_some()
            || (!self.waiting_slow.is_empty()
                && !self
                    .first_group_build
                    .as_ref()
                    .is_some_and(|job| self.slow_rejoin_waits_for(job.gid)))
    }

    fn resume_slow_request(&mut self) {
        let Request {
            peer,
            session,
            slow,
            fallback,
        } = self.waiting_slow.pop_front().unwrap();
        if !peer.is_live() || self.outbound_session_ids.get(&peer) != Some(&session) {
            return;
        }
        let update = crate::RibUpdate::PeerSlowState {
            peer,
            session_id: session,
            slow,
        };
        let turn = crate::manager::actor_turn::ActorTurn::new(&update, &self.ribs);
        let started = std::time::Instant::now();
        if let Some(cause) = fallback {
            self.note_paced_fallback(PacedJob::GroupedResync, cause, peer);
        } else if self.start_slow_handoff(peer, session, slow) {
            return;
        }
        self.apply_slow_state(peer, slow);
        self.finish_actor_turn(turn, started.elapsed());
    }

    pub(in crate::manager) fn advance_slow_handoff(&mut self) {
        let Some(mut owner) = self.slow_handoff.take() else {
            return self.resume_slow_request();
        };
        let job = match owner.as_mut() {
            Handoff::Retiring(tables) => {
                tables.retire_page(self);
                if !tables.is_empty() {
                    self.slow_handoff = Some(owner);
                }
                return;
            }
            Handoff::Preparing(job) => job,
        };
        let peer = job.peer;
        let slow = job.seed.is_some();
        let result = job.advance(self);
        if result == Ok(false) {
            self.slow_handoff = Some(owner);
            return;
        }
        self.detach_handoff(job);
        let current = self.outbound_session_ids.get(&peer) == Some(&job.session);
        if !current || result.is_err() || self.handoff_group(peer, slow) != Some(job.gid) {
            if let Some(seed) = job.seed.take() {
                self.retire_handoff(*seed);
            }
            if current {
                self.waiting_slow.push_front(Request {
                    peer,
                    session: job.session,
                    slow,
                    fallback: Some(result.err().unwrap_or(Cause::GroupChanged)),
                });
            }
            return;
        }
        self.advance_advertised_pages();
        self.set_selection_partial_caught_up(peer, false);
        if let Some(seed) = job.seed.take() {
            self.slow_isolated_peers.insert(peer);
            self.update_groups
                .members
                .insert(peer, GroupMembership::SlowPeer);
            self.leave_group(job.gid, peer);
            self.adj_ribs_out.insert(peer, *seed);
        } else {
            self.slow_isolated_peers.remove(&peer);
            self.update_groups
                .members
                .insert(peer, GroupMembership::Grouped(job.gid));
            let private = self.adj_ribs_out.remove(&peer).unwrap();
            self.retire_handoff(private);
            self.install_group_member(job.gid, peer);
        }
        self.metrics.record_update_group_regroup();
        self.refresh_update_group_gauges();
        self.refresh_group_residue_gauge();
    }
}
