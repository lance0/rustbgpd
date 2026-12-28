//! Member-local repair for a policy move which committed during unicast selection deferral.
//! The live registration owns two cursors; the existing charged key list is the only proof.
use super::{
    Afi, Arc, ExactExportKey, FastMap, FastSet, LOCAL_PEER, OnReservationRefusal,
    OutboundCommitBatch, OutboundRouteUpdate, PacedFallbackCause, PeerId, Prefix, RibManager, Safi,
    UnicastDistributionResult, prefix_family, rs_control,
};
use crate::adj_rib_out::{AdjRibOut, LocalExportSource, is_unicast_host};
use crate::manager::update_groups::{
    BatchedMemberSupplement, BatchedTransitionInventory, GroupRibOut,
    admitted_recovery::{Key, PoolKeys, SnapshotHandle},
};
use crate::update::{RouteQueryKey, route_query_key};
use rustbgpd_wire::Ipv4Prefix;
use std::net::Ipv4Addr;

/// The injected route behind a row the group sends `peer`, if there is one.
fn announced_local_source(
    group: &GroupRibOut,
    peer: PeerId,
    source: PeerId,
    (prefix, path_id): (Prefix, u32),
    rs: Option<(u32, u32)>,
) -> Option<LocalExportSource> {
    (source == LOCAL_PEER)
        .then(|| group.adv_entry_for(peer, &prefix, path_id, rs))
        .flatten()
        .and_then(|entry| entry.local_source)
}

#[derive(Clone, Copy, Debug)]
pub(in crate::manager) enum HeldPolicyPage {
    Old(Option<Key>),
    Current(Option<RouteQueryKey>),
    /// Unaffected initial-family replay on collision failback. Its ordinary
    /// updates stay admissible while the registration finishes its table.
    CurrentUnheld(Option<RouteQueryKey>),
}

impl HeldPolicyPage {
    pub(in crate::manager) fn holds_policy(self) -> bool {
        !matches!(self, Self::CurrentUnheld(_))
    }
}

impl RibManager {
    pub(in crate::manager) fn held_policy_page(
        &self,
        peer: PeerId,
        index: usize,
    ) -> Option<HeldPolicyPage> {
        let id = self.outbound_session_ids.get(&peer)?;
        let sender = self.outbound_peers.get(&peer)?;
        self.live_sessions
            .get(&peer)?
            .iter()
            .rev()
            .find(|r| r.session_id == *id && r.outbound_tx.same_channel(sender))?
            .held_policy_page[index]
    }

    fn set_held_policy_page(&mut self, peer: PeerId, index: usize, page: Option<HeldPolicyPage>) {
        if let Some(id) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, id)
        {
            record.held_policy_page[index] = page;
        }
        if page.is_none()
            && let Some(since) = self.held_policy_since.get_mut(&peer)
        {
            since[index] = None;
            if since.iter().all(Option::is_none) {
                self.held_policy_since.remove(&peer);
            }
        }
    }

    /// Count `peer` as pending until the last page of a held family, if it was
    /// sent a route there that the hold freezes. Only the release tells which
    /// of these the new policy denies or changes: a table that is built in the
    /// hold has none of them.
    pub(in crate::manager) fn pend_held_policy(&mut self, peer: PeerId, index: usize) {
        let sent = self.initial_group_admitted_counts(peer);
        if sent.is_none_or(|sent| sent[index] > self.sent_local_exempt(peer, index)) {
            let since = self.held_policy_since.entry(peer).or_default();
            since[index].get_or_insert_with(tokio::time::Instant::now);
        }
    }

    /// How many injected routes that no hold freezes `peer` was sent.
    fn sent_local_exempt(&mut self, peer: PeerId, index: usize) -> usize {
        self.with_ingest_readiness(|manager| {
            let rib = manager.adj_ribs_out.get(&peer);
            let sources = rib.into_iter().flat_map(AdjRibOut::local_export_sources);
            let exempt = sources.filter(|((prefix, _), source)| {
                crate::manager::counted_checkpoint(
                    &manager.replacement_readiness,
                    "held_policy_local_route",
                    false,
                );
                source.deferral_exempt && usize::from(matches!(prefix, Prefix::V6(_))) == index
            });
            exempt.count()
        })
    }

    /// Since when `peer` waits for a hold to get the rest of its new policy.
    pub(in crate::manager) fn held_policy_since(
        &self,
        peer: PeerId,
    ) -> Option<tokio::time::Instant> {
        let since = self.held_policy_since.get(&peer)?;
        since.iter().flatten().min().copied()
    }

    /// Those clients, and whether a resync or reload in pages counts them too.
    pub(in crate::manager) fn held_policies(
        &self,
    ) -> impl Iterator<Item = (PeerId, tokio::time::Instant, bool)> + '_ {
        self.held_policy_since.iter().filter_map(|(&peer, since)| {
            let paged = self.resync_reconcile_since(peer);
            let paged = paged.or_else(|| self.private_reload_since(peer));
            let since = since.iter().flatten().min().copied()?;
            Some((peer, since, paged.is_some()))
        })
    }

    pub(in crate::manager) fn held_policy_pending(&self, peer: PeerId) -> bool {
        self.held_policy_queue_active() && (0..2).any(|i| self.held_policy_page(peer, i).is_some())
    }

    // The old policy's withdrawn keys may no longer exist anywhere else.
    // Selection can already be open while this member still owes its sweep.
    pub(super) fn held_policy_needs_old(&self, peer: PeerId) -> bool {
        self.held_policy_queue_active()
            && (0..2)
                .any(|i| matches!(self.held_policy_page(peer, i), Some(HeldPolicyPage::Old(_))))
            && self.pending_group_admitted.contains_key(&peer)
    }

    // The sweep has its own producer. Don't rebuild the same refused table
    // every tick while that producer still needs the exact record.
    pub(in crate::manager) fn held_policy_retry_parked(&self, peer: PeerId) -> bool {
        self.held_policy_needs_old(peer)
            && self.group_recovery_fallback(peer).is_some()
            && !self.outbound_session_ids.get(&peer).is_some_and(|id| {
                self.live_sessions
                    .get(&peer)
                    .and_then(|sessions| sessions.last())
                    .is_some_and(|record| record.session_id == *id && record.held_policy_resync_due)
            })
    }

    /// Let a parked resync of `peer` run once more, or park it again.
    pub(super) fn set_held_policy_resync_due(&mut self, peer: PeerId, due: bool) {
        if let Some(id) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, id)
        {
            record.held_policy_resync_due = due;
        }
    }

    /// This pass can end before it withdraws a deleted blackhole, and a parked
    /// resync would not. A refused resync parks again.
    pub(super) fn unpark_resync_of_deleted_blackhole(
        &mut self,
        peer: PeerId,
        changed: &std::collections::HashSet<Prefix>,
    ) {
        if self.held_policy_retry_parked(peer) && self.selection_local_source_changed(peer, changed)
        {
            self.set_held_policy_resync_due(peer, true);
        }
    }

    pub(in crate::manager) fn held_policy_mask(&self, peer: PeerId) -> usize {
        if !self.selection_deferred_any() && !self.held_policy_queue_active() {
            return 0;
        }
        let held = self.selection_receiver_held_families(peer);
        (0..2).fold(0, |mask, i| {
            mask | (usize::from(
                held[i]
                    || self
                        .held_policy_page(peer, i)
                        .is_some_and(HeldPolicyPage::holds_policy),
            ) << i)
        })
    }

    /// Record what these clean members were sent, as a hold's start does for
    /// a member it finds connected. Each registered inside the hold with no
    /// row to omit; the move they are about to make does omit rows.
    pub(super) fn record_before_held_move(&mut self, peers: &[PeerId]) {
        let mut group_hosts = FastMap::default();
        for peer in self.capture_group_admitted_keys_batch(peers) {
            self.replacement_checkpoint(false);
            // The record is the group's view of a clean member. Take its
            // counts from there rather than from a walk of the record.
            let lens = self.grouped_advertised_unicast_lens(peer);
            let hosts = self.refused_group_hosts(peer, &mut group_hosts);
            if let (Some([v4, v6]), Some([hosts4, hosts6])) = (lens, hosts) {
                self.set_initial_group_admitted_counts(
                    peer,
                    [v4, v6, 0, 0, v4, v6, hosts4, hosts6],
                );
            }
            self.retain_record_for_held_families(peer);
            #[cfg(test)]
            self.assert_admitted_counts_match_record(peer);
        }
    }

    /// A grouped unicast row has path ID zero, so it is a prefix of its own.
    #[cfg(test)]
    fn assert_admitted_counts_match_record(&self, peer: PeerId) {
        let mut counts = [0; 8];
        for key in self.pending_group_admitted.get(&peer).unwrap().iter() {
            let ExactExportKey::Unicast(prefix, 0) = key else {
                panic!("{peer} has {key:?}");
            };
            let slot = usize::from(matches!(prefix, Prefix::V6(_)));
            counts[slot] += 1;
            counts[4 + slot] += 1;
            counts[6 + slot] += usize::from(is_unicast_host(&prefix));
        }
        assert_eq!(self.initial_group_admitted_counts(peer), Some(counts));
    }

    /// [`Self::held_policy_mask`] of a member whose sent routes are not
    /// recorded. A refused record sends the member back on its own.
    pub(super) fn unrecorded_hold_mask(&self, peer: PeerId) -> usize {
        if self.initial_group_admitted(peer).is_some()
            || self.admission_proof_refusal(peer).is_some()
        {
            return 0;
        }
        self.held_policy_mask(peer)
    }

    /// The unicast families of `mask` for which a move into `destination` can
    /// announce a route that a hold keeps back: its table, or the Loc-RIB a
    /// new table is built from, has one. A shared move can only hold it back
    /// for a member whose sent routes are recorded. One that registered inside
    /// the hold with nothing to omit has no such record.
    pub(super) fn held_policy_exposed(&self, destination: usize, mask: usize) -> usize {
        if mask == 0 || !self.selection_deferred_any() {
            return 0;
        }
        let loc_rib = self.loc_rib.family_lens().unicast;
        let destination = self.group_ribs.get(&destination);
        let table = destination.map(|group| &group.table);
        // `apply_batched_group_transition` uses the table of a group that has
        // members as it is. Only published tables get members, and a hold
        // stages none of its routes. Any other table can still be built from
        // the Loc-RIB, which can have routes from before the hold.
        let reused = destination.is_some_and(|group| !group.members.is_empty());
        [Afi::Ipv4, Afi::Ipv6]
            .into_iter()
            .enumerate()
            .filter(|&(index, afi)| {
                let family = (afi, Safi::Unicast);
                mask & (1 << index) != 0
                    && self.selection_deferred(family)
                    && (table.is_some_and(|table| {
                        table
                            .iter_ordered_family_from(None, Some(afi))
                            .take_while(|row| prefix_family(&row.prefix) == family)
                            .inspect(|_| self.replacement_checkpoint(false))
                            .any(|row| {
                                row.peer != LOCAL_PEER
                                    || !table
                                        .local_export_source(&row.prefix, row.path_id)
                                        .is_some_and(|source| source.deferral_exempt)
                            })
                    }) || (!reused
                        && loc_rib[index] != 0
                        && self
                            .loc_rib
                            .iter()
                            .inspect(|_| {
                                self.replacement_checkpoint(false);
                                #[cfg(test)]
                                super::super::slice_timing::record_work("held_policy_exposed", 1);
                            })
                            .any(|row| {
                                prefix_family(&row.prefix) == family
                                    && !crate::manager::helpers::unicast_deferral_exempt(row)
                            })))
            })
            .fold(0, |mask, (index, _)| mask | (1 << index))
    }

    pub(super) fn enroll_held_policy_move(&mut self, peer: PeerId, mask: usize) {
        self.pending_group_admitted.begin_reconcile(peer);
        for index in 0..2 {
            if mask & (1 << index) != 0 {
                self.pend_held_policy(peer, index);
                self.set_held_policy_page(peer, index, Some(HeldPolicyPage::Old(None)));
                self.queue_held_policy_release(peer, index);
            }
        }
    }

    pub(super) fn held_policy_shared_payload(
        &self,
        destination: usize,
        mask: usize,
        all: &BatchedTransitionInventory,
    ) -> BatchedTransitionInventory {
        let can_send = |r: &crate::route::Route| {
            mask & (1 << usize::from(matches!(r.prefix, Prefix::V6(_)))) == 0
                || (r.peer == LOCAL_PEER
                    && self.group_ribs[&destination]
                        .table
                        .local_export_source(&r.prefix, r.path_id)
                        .is_some_and(|s| s.deferral_exempt))
        };
        let (routes, actions): (Vec<_>, Vec<_>) = all
            .announce
            .iter()
            .zip(all.next_hop_override.iter())
            .filter(|(route, _)| {
                self.replacement_checkpoint(false);
                can_send(route)
            })
            .map(|(r, a)| (r.clone(), a.clone()))
            .unzip();
        let mut view = BatchedTransitionInventory::default();
        view.announce = routes.into();
        view.next_hop_override = actions.into();
        view
    }

    /// Without room to record what a first move adds, `peer` keeps no record.
    /// Note the withdrawals its hold keeps back, for its next resync. False
    /// if they are more than a page: then it needs its record.
    pub(super) fn owe_held_withdrawals(
        &mut self,
        peer: PeerId,
        inventory: &BatchedTransitionInventory,
    ) -> bool {
        let Some(proof) = self.initial_group_admitted(peer) else {
            return false;
        };
        let own = inventory.supplements.get(&peer);
        let owed: Vec<(Prefix, u32)> = inventory
            .withdraw
            .iter()
            .chain(own.into_iter().flat_map(|own| &own.withdraw))
            .filter(|&&(prefix, id)| {
                self.replacement_checkpoint(false);
                proof.contains(&ExactExportKey::Unicast(prefix, id))
                    && self.frozen_unicast_withdraw(peer, &prefix, id)
            })
            .take(crate::loc_rib::REGISTRATION_PAGE_SIZE + 1)
            .copied()
            .collect();
        self.owe_withdrawals(peer, owed)
    }

    /// The withdrawals in `batch` of rows that `peer`'s record names.
    pub(super) fn recorded_withdrawals(
        &self,
        peer: PeerId,
        batch: &super::OutboundCommitBatch<'_>,
    ) -> Vec<(Prefix, u32)> {
        let Some(proof) = self.pending_group_admitted.get(&peer) else {
            return Vec::new();
        };
        batch
            .unicast_withdrawals()
            .iter()
            .filter(|&&(prefix, id)| {
                self.replacement_checkpoint(false);
                proof.contains(&ExactExportKey::Unicast(prefix, id))
            })
            .copied()
            .collect()
    }

    /// The blackholes at `peer` that a refused `batch` was to withdraw, or to
    /// replace by a route that is none.
    pub(super) fn refused_blackholes(
        &self,
        peer: PeerId,
        batch: &super::OutboundCommitBatch<'_>,
    ) -> Vec<(Prefix, u32)> {
        let Some(rib) = self
            .adj_ribs_out
            .get(&peer)
            .filter(|rib| rib.has_local_export_sources())
        else {
            return Vec::new();
        };
        let replaced = batch.unicast.announce.iter().filter(|route| {
            self.replacement_checkpoint(false);
            !self
                .exported_local_source(peer, route, &batch.local_sources)
                .is_some_and(|source| source.deferral_exempt)
        });
        batch
            .unicast_withdrawals()
            .iter()
            .copied()
            .chain(replaced.map(|route| (route.prefix, route.path_id)))
            .filter(|(prefix, id)| {
                self.replacement_checkpoint(false);
                rib.local_export_source(prefix, *id)
                    .is_some_and(|source| source.deferral_exempt)
            })
            .collect()
    }

    /// Give up `peer`'s record, which has no room to grow. Note the rows it
    /// names that have left the group's table, for the next resync. False
    /// if they are more than a page: then the record stays.
    pub(super) fn owe_recorded_withdrawals(
        &mut self,
        peer: PeerId,
        failure: super::super::update_groups::admitted_recovery::Failure,
    ) -> bool {
        let rs = self.rs_control_context(peer);
        let Some(proof) = self.pending_group_admitted.get(&peer) else {
            return false;
        };
        // A client without a group noted them when it left the group.
        let group = self
            .grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid));
        let owed: Vec<(Prefix, u32)> = proof
            .iter_with_checkpoint(|force| self.replacement_checkpoint(force))
            .filter_map(|key| match key {
                ExactExportKey::Unicast(prefix, id)
                    if group.is_some_and(|group| !group.member_retains(peer, &prefix, id, rs)) =>
                {
                    Some((prefix, id))
                }
                _ => None,
            })
            .take(crate::loc_rib::REGISTRATION_PAGE_SIZE + 1)
            .collect();
        #[cfg(test)]
        super::super::slice_timing::record_work("owed_record_keys", proof.len());
        if !self.owe_withdrawals(peer, owed) {
            return false;
        }
        self.with_summary_recovery_ledger(None, |ledger, _, readiness, live| {
            ledger.refuse_with_checkpoint(peer, failure, &mut |force| {
                super::super::checkpoint_with_summary_reader(readiness, None, force, live);
            });
        });
        self.refresh_group_recovery_gauges();
        true
    }

    fn owe_withdrawals(&mut self, peer: PeerId, owed: Vec<(Prefix, u32)>) -> bool {
        if owed.len() > crate::loc_rib::REGISTRATION_PAGE_SIZE {
            return false;
        }
        if !owed.is_empty() {
            let extras = self.pending_extra_withdraws.entry(peer).or_default();
            extras.unicast.extend(owed);
        }
        true
    }

    pub(super) fn held_policy_member_payload(
        &self,
        peer: PeerId,
        destination: usize,
        all: &BatchedTransitionInventory,
        view: &mut BatchedTransitionInventory,
        mask: usize,
    ) {
        let Some(lane) = all.supplements.get(&peer) else {
            return;
        };
        let rs = self.rs_control_context(peer);
        let proof = self
            .initial_group_admitted(peer)
            .expect("held policy member has a complete proof");
        let (announce, next_hop_override) = lane
            .rows()
            .filter(|(r, _)| {
                self.replacement_checkpoint(false);
                mask & (1 << usize::from(matches!(r.prefix, Prefix::V6(_)))) == 0
                    || (r.peer == LOCAL_PEER
                        && self.group_ribs[&destination]
                            .adv_entry_for(peer, &r.prefix, r.path_id, rs)
                            .and_then(|entry| entry.local_source)
                            .is_some_and(|s| s.deferral_exempt))
            })
            .map(|(route, next_hop)| (route.clone(), next_hop.cloned()))
            .unzip();
        let withdraw = lane
            .withdraw
            .iter()
            .filter(|&&(p, id)| {
                self.replacement_checkpoint(false);
                proof.contains(&ExactExportKey::Unicast(p, id))
                    && !self.frozen_unicast_withdraw(peer, &p, id)
            })
            .copied()
            .collect();
        let supplement = BatchedMemberSupplement {
            announce,
            next_hop_override,
            encoded: 0,
            withdraw,
        };
        view.supplements.insert(peer, supplement);
    }

    /// Before the OLD sweep finishes, even a released family can be staging
    /// newer choices. The member's own page (removed from the ready set
    /// while executing) is the only ordinary announcement producer.
    pub(super) fn filter_held_policy_release(
        &self,
        peer: PeerId,
        batch: &mut OutboundCommitBatch<'_>,
    ) -> bool {
        if !self.held_policy_queue_active() {
            return false;
        }
        let held = [Afi::Ipv4, Afi::Ipv6].map(|afi| {
            self.late_release_join_pending(peer, (afi, Safi::Unicast))
                && matches!(
                    self.held_policy_page(peer, usize::from(afi == Afi::Ipv6)),
                    Some(HeldPolicyPage::Old(_))
                )
        });
        if !held.contains(&true) || self.initial_group_admitted(peer).is_none() {
            return false;
        }
        let mut suppressed = false;
        let keep = |row: &crate::route::Route| {
            self.replacement_checkpoint(false);
            !held[usize::from(matches!(row.prefix, Prefix::V6(_)))]
                || (row.peer == LOCAL_PEER
                    && self
                        .exported_local_source(peer, row, &batch.local_sources)
                        .is_some_and(|s| s.deferral_exempt))
        };
        if batch.unicast.announce.iter().any(|r| !keep(r)) {
            let keep_rows: Vec<bool> = batch.unicast.announce.iter().map(keep).collect();
            self.withdraw_replaced_exempt_rows(peer, batch, &keep_rows);
            suppressed = true;
            batch
                .unicast
                .retain_keep(&keep_rows, &mut || self.replacement_checkpoint(false));
            batch.shared_group_encode = None;
        }
        let before = batch.unicast_withdrawals().len();
        let can_withdraw = |&(prefix, id): &(Prefix, u32)| {
            self.replacement_checkpoint(false);
            let family = prefix_family(&prefix);
            if !held[usize::from(family.0 == Afi::Ipv6)] {
                return true;
            }
            let actual = self.initial_group_admitted(peer);
            actual.is_none_or(|p| p.contains(&ExactExportKey::Unicast(prefix, id)))
                && ((!self.selection_deferred(family) && !self.owed_release_open(family))
                    || self
                        .adj_ribs_out
                        .get(&peer)
                        .and_then(|rib| rib.local_export_source(&prefix, id))
                        .is_some_and(|s| s.deferral_exempt))
        };
        if let Some(shared) = &batch.shared_withdraw {
            if shared.iter().any(|k| !can_withdraw(k)) {
                batch.withdraw = shared.iter().filter(|k| can_withdraw(k)).copied().collect();
                batch.shared_withdraw = None;
            }
        } else {
            batch.withdraw.retain(can_withdraw);
        }
        suppressed || before != batch.unicast_withdrawals().len()
    }

    /// Up to `limit` of the keys these envelopes add to `peer`'s record. `view`
    /// is the payload members of one hold mask share. It is resolved once for
    /// each pool of records in `pools`, so a member costs no step per row it
    /// already has.
    pub(super) fn held_policy_new_keys<'a>(
        &self,
        peer: PeerId,
        updates: impl Iterator<Item = &'a OutboundRouteUpdate>,
        view: &BatchedTransitionInventory,
        members: &[PeerId],
        pools: &mut FastMap<(SnapshotHandle, usize), PoolKeys>,
        limit: usize,
    ) -> Vec<Key> {
        let proof = self
            .initial_group_admitted(peer)
            .expect("held policy member has a complete proof");
        let key = |row: &crate::route::Route| {
            self.replacement_checkpoint(false);
            #[cfg(test)]
            super::super::slice_timing::record_work("held_policy_announced_rows", 1);
            Key::Unicast(row.prefix, row.path_id)
        };
        let mut new = Vec::new();
        for update in updates {
            let limit = limit - new.len();
            let shared = Arc::ptr_eq(&update.announce, &view.announce)
                && update.announce_source_exclusion == Some(peer);
            if shared && let Some(pool) = self.pending_group_admitted.record_pool(peer) {
                let announced = pools.entry(pool).or_insert_with(|| {
                    let sources: FastSet<PeerId> = members.iter().copied().collect();
                    self.pending_group_admitted.pool_keys(
                        pool,
                        view.announce.iter().map(|row| (key(row), row.peer)),
                        |source| sources.contains(source),
                        &mut |_| {},
                    )
                });
                new.extend(proof.missing(peer, announced, limit, &mut |force| {
                    self.replacement_checkpoint(force);
                }));
                continue;
            }
            new.extend(
                update
                    .announce
                    .iter()
                    .filter(|row| update.announce_source_exclusion != Some(row.peer))
                    .map(key)
                    .filter(|&key| !proof.contains(&key.into()))
                    .take(limit),
            );
        }
        new
    }

    pub(super) fn reserve_held_policy_handoffs(
        &mut self,
        peer: PeerId,
        new: &[Key],
    ) -> Result<bool, super::super::update_groups::admitted_recovery::Failure> {
        self.with_summary_recovery_ledger(None, |ledger, _, ready, live| {
            ledger.reserve_admitted_with_checkpoint(
                peer,
                new.iter().copied(),
                OnReservationRefusal::StopBeforeSend,
                &mut |force| super::super::checkpoint_with_summary_reader(ready, None, force, live),
            )
        })
    }

    /// The writer permit is already owned; this envelope cannot be part of a failed preparation.
    pub(super) fn record_held_policy_handoffs<'a>(
        &mut self,
        peer: PeerId,
        updates: impl Clone + Iterator<Item = &'a OutboundRouteUpdate>,
        new: &[Key],
        refusal: Option<super::super::update_groups::admitted_recovery::Failure>,
    ) {
        let mut counts = self.initial_group_admitted_counts(peer);
        // Both permits are owned. Shared rows exclude their own source and
        // the supplement covers only that source, so the prefix sets are
        // disjoint. Measure both against OLD before a refused growth can
        // discard it, even if only the first envelope needs another key.
        if let (Some(proof), Some(counts)) = (self.initial_group_admitted(peer), counts.as_mut()) {
            // A grouped delta has one output path per prefix. Shared and
            // supplemental keys are disjoint after source exclusion, so no
            // transient prefix map or body snapshot is needed.
            for u in updates.clone() {
                for &(p, id) in &u.withdraw {
                    self.replacement_checkpoint(false);
                    #[cfg(test)]
                    super::super::slice_timing::record_work("held_policy_count_withdrawals", 1);
                    if proof.contains(&ExactExportKey::Unicast(p, id)) {
                        let afi = usize::from(matches!(p, Prefix::V6(_)));
                        counts[afi] -= 1;
                        counts[4 + afi] -= usize::from(
                            proof.unicast_prefix_paths(p, &mut |_| {
                                self.replacement_checkpoint(false);
                            }) == 1,
                        );
                        if is_unicast_host(&p) && counts[6 + afi] != usize::MAX {
                            counts[6 + afi] -= 1;
                        }
                    }
                }
            }
            for key in new {
                self.replacement_checkpoint(false);
                #[cfg(test)]
                super::super::slice_timing::record_work("held_policy_count_candidates", 1);
                let &Key::Unicast(prefix, _) = key else {
                    continue;
                };
                let afi = usize::from(matches!(prefix, Prefix::V6(_)));
                counts[afi] += 1;
                counts[4 + afi] += usize::from(
                    proof.unicast_prefix_paths(prefix, &mut |_| {
                        self.replacement_checkpoint(false);
                    }) == 0,
                );
                if is_unicast_host(&prefix) && counts[6 + afi] != usize::MAX {
                    counts[6 + afi] += 1;
                }
            }
        }
        // Nothing can invalidate the accepted permit between this ledger update
        // and its send. A refused grow only changes this member's recovery.
        let applied = self.with_summary_recovery_ledger(None, |ledger, _, ready, live| {
            let mut checkpoint =
                |force| super::super::checkpoint_with_summary_reader(ready, None, force, live);
            if let Some(error) = refusal {
                ledger.refuse_with_checkpoint(peer, error, &mut checkpoint);
                return Err(error);
            }
            // No envelope withdraws a key that another one announces.
            for u in updates {
                let wd = u.withdraw.iter().map(|&(p, id)| {
                    #[cfg(test)]
                    super::super::slice_timing::record_work(
                        "held_policy_apply_withdrawal_visits",
                        1,
                    );
                    Key::Unicast(p, id)
                });
                ledger.apply_reserved_admitted_with_checkpoint(
                    peer,
                    std::iter::empty(),
                    wd,
                    &mut checkpoint,
                )?;
            }
            ledger.apply_reserved_admitted_with_checkpoint(
                peer,
                new.iter().copied(),
                std::iter::empty(),
                &mut checkpoint,
            )?;
            Ok(())
        });
        if let Err(error) = applied {
            self.record_group_recovery_refusal(peer, error, false);
        }
        if let Some(counts) = counts {
            self.set_initial_group_admitted_counts(peer, counts);
        }
        self.refresh_group_recovery_gauges();
    }

    /// Keep the local provenance of `peer`'s rows as these envelopes change
    /// them. `view` is the payload members of one hold mask share and
    /// `sources` its rows by key, indexed for the first member that needs them.
    pub(super) fn install_held_policy_sources<'a>(
        &mut self,
        peer: PeerId,
        updates: impl Iterator<Item = &'a OutboundRouteUpdate>,
        view: &BatchedTransitionInventory,
        sources: &mut Option<FastMap<(Prefix, u32), PeerId>>,
    ) {
        let Some(gid) = self.grouped_member_of(peer) else {
            return;
        };
        let rs = self.rs_control_context(peer);
        let group = &self.group_ribs[&gid];
        let rib = self.adj_ribs_out.get(&peer);
        let checkpoint = || self.replacement_checkpoint(false);
        let mut withdrawn: Vec<(Prefix, u32)> = Vec::new();
        let mut announced: Vec<((Prefix, u32), Option<LocalExportSource>)> = Vec::new();
        for update in updates {
            withdrawn.extend(&update.withdraw);
            let mut add = |key: (Prefix, u32), source: PeerId| {
                checkpoint();
                if update.announce_source_exclusion != Some(source) {
                    let local = announced_local_source(group, peer, source, key, rs);
                    announced.push((key, local));
                }
            };
            if Arc::ptr_eq(&update.announce, &view.announce) {
                // Only a row injected now, or before, has provenance.
                for key in rib
                    .into_iter()
                    .flat_map(AdjRibOut::local_export_sources)
                    .chain(group.table.local_export_sources())
                    .map(|(&key, _)| key)
                {
                    let sources =
                        sources.get_or_insert_with(|| self.announced_sources(&view.announce));
                    if let Some(&source) = sources.get(&key) {
                        add(key, source);
                    }
                }
            } else {
                for row in update.announce.iter() {
                    add((row.prefix, row.path_id), row.peer);
                }
            }
        }
        // The permit guarantees enqueue, not receipt. If the channel
        // dies first, the GR helper can still hold a withdrawn exemption.
        // An earlier policy change can have denied the exemption without
        // touching the client's own record, so the row announced now can
        // be any other route, an ordinary injected one included.
        let displaced: Vec<(Prefix, u32)> = match rib {
            Some(rib) if self.helper_stale_may_hold(peer) => announced
                .iter()
                .filter(|(_, local)| !local.is_some_and(|source| source.deferral_exempt))
                .map(|(key, _)| key)
                .chain(&withdrawn)
                .inspect(|_| checkpoint())
                .filter(|key| {
                    rib.local_export_source(&key.0, key.1)
                        .is_some_and(|source| source.deferral_exempt)
                })
                .copied()
                .collect(),
            _ => Vec::new(),
        };
        if !displaced.is_empty() {
            self.record_hold_exempt_withdrawn(peer, displaced, "family_commit");
        }
        if let Some(rib) = self.adj_ribs_out.get_mut(&peer) {
            for key in withdrawn {
                rib.set_local_export_source(key, None);
            }
            for (key, local) in announced {
                rib.set_local_export_source(key, local);
            }
        }
    }

    /// One release unit: accepted OLD identities first, then all current rows (including
    /// keys already present). Neither a permit failure nor an intervening poll advances the cursor.
    #[expect(
        clippy::too_many_lines,
        reason = "the two bounded phases share one writer commit and cursor update"
    )]
    pub(in crate::manager) fn advance_held_policy_page(
        &mut self,
        peer: PeerId,
        index: usize,
        page: HeldPolicyPage,
    ) {
        let afi = [Afi::Ipv4, Afi::Ipv6][index];
        let family = (afi, Safi::Unicast);
        let Some(gid) = self.grouped_member_of(peer) else {
            self.set_held_policy_page(peer, index, None);
            self.mark_release_resync(peer, PacedFallbackCause::Ungrouped);
            self.finish_unicast_release_peer(peer, family);
            return;
        };
        let Some(proof) = self.initial_group_admitted(peer) else {
            self.set_held_policy_page(peer, index, None);
            self.mark_release_resync(
                peer,
                self.group_recovery_fallback(peer)
                    .map_or(PacedFallbackCause::MissingProof, Into::into),
            );
            self.finish_unicast_release_peer(peer, family);
            return;
        };
        if self.outbound_channel_full(peer)
            || self.outbound_operation_live(peer)
            || self.unicast_distribution_pending()
        {
            self.park_held_policy_release(peer, index);
            return;
        }
        let rs = self.rs_control_context(peer);
        let group = &self.group_ribs[&gid];
        let mut rows: UnicastDistributionResult = UnicastDistributionResult::default();
        let mut prior = FastSet::default();
        let next = match page {
            HeldPolicyPage::Old(after) => {
                // The record is in key order, IPv4 before IPv6: visit only
                // this family's part of it.
                let before_family = (afi == Afi::Ipv6).then(|| {
                    let last = Ipv4Prefix::new(Ipv4Addr::BROADCAST, 32);
                    Key::Unicast(Prefix::V4(last), u32::MAX)
                });
                let (keys, next, _) = proof.sweep_unicast(
                    after.or(before_family),
                    crate::loc_rib::REGISTRATION_PAGE_SIZE,
                );
                let next = next.filter(
                    |key| matches!(key, Key::Unicast(prefix, _) if prefix_family(prefix) == family),
                );
                let encoder = self.peer_export_encoders.get(&peer).map(|e| e.snapshot());
                for key in keys {
                    self.replacement_checkpoint(false);
                    let Key::Unicast(p, id) = key else { continue };
                    if prefix_family(&p) != family {
                        continue;
                    }
                    let slot = group.adv_entry_post_backstop_for(peer, &p, id, rs);
                    let keep = slot.is_some_and(|entry| {
                        self.outbound_prefix_limits
                            .get(&peer)
                            .is_none_or(|l| l.admits_grouped(&p))
                            && encoder
                                .as_deref()
                                .is_none_or(|s| group.entry_fits_writer(entry, rs, s))
                    });
                    if !keep {
                        rows.withdraw.push((p, id));
                        prior.insert(ExactExportKey::Unicast(p, id));
                    }
                }
                Some(next.map_or(HeldPolicyPage::Current(None), |k| {
                    HeldPolicyPage::Old(Some(k))
                }))
            }
            HeldPolicyPage::Current(after) | HeldPolicyPage::CurrentUnheld(after) => {
                let mut n = 0;
                let mut last = None;
                for staged in group
                    .table
                    .iter_ordered_family_from(after, Some(afi))
                    .take_while(|r| prefix_family(&r.prefix) == family)
                    .take(crate::loc_rib::REGISTRATION_PAGE_SIZE)
                {
                    self.replacement_checkpoint(false);
                    last = Some(route_query_key(staged));
                    n += 1;
                    let Some(entry) = group.adv_entry_for(peer, &staged.prefix, staged.path_id, rs)
                    else {
                        continue;
                    };
                    let (_, large) =
                        group.source_control_for_route(entry.route, entry.source_attrs);
                    let mut row = entry.route.clone();
                    rs_control::rs_control_route_rewrite(&mut row, large, rs);
                    if proof.contains(&ExactExportKey::Unicast(row.prefix, row.path_id)) {
                        prior.insert(ExactExportKey::Unicast(row.prefix, row.path_id));
                    }
                    if let Some(s) = entry.local_source {
                        rows.local_sources.insert((row.prefix, row.path_id), s);
                    }
                    rows.announce.push(row);
                    rows.next_hop_override.push(entry.nh.cloned());
                }
                (n == crate::loc_rib::REGISTRATION_PAGE_SIZE).then_some(if page.holds_policy() {
                    HeldPolicyPage::Current(last)
                } else {
                    HeldPolicyPage::CurrentUnheld(last)
                })
            }
        };
        if !rows.withdraw.is_empty() || !rows.announce.is_empty() {
            let batch = OutboundCommitBatch {
                held_policy_release_page: true,
                force_unicast_replay: true,
                unicast_otc_prechecked: false,
                withdraw: rows.withdraw,
                local_sources: rows.local_sources,
                ..OutboundCommitBatch::with_unicast(
                    rows.announce.into(),
                    rows.next_hop_override.into(),
                )
            };
            if self
                .try_send_and_commit_outbound_update_with_group_prior(peer, batch, prior, None)
                .is_err()
                && (matches!(page, HeldPolicyPage::Old(_)) || !self.held_policy_retry_parked(peer))
            {
                self.park_held_policy_release(peer, index);
                return;
            }
        }
        // A sibling's growth refusal can hand back CURRENT, but OLD must
        // withdraw every denied key, including those beyond the first page.
        if self.group_recovery_fallback(peer).is_some()
            && !matches!(next, Some(HeldPolicyPage::Old(_)))
        {
            self.set_held_policy_page(peer, index, None);
            self.mark_release_resync(
                peer,
                self.group_recovery_fallback(peer)
                    .expect("current fallback")
                    .into(),
            );
            self.finish_unicast_release_peer(peer, family);
            return;
        }
        self.set_held_policy_page(peer, index, next);
        if next.is_some() {
            self.queue_held_policy_release(peer, index);
        } else {
            self.finish_unicast_release_peer(peer, family);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RibUpdate;
    use crate::manager::tests::registration_with_sender;
    use crate::test_support::peer_v4;
    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_wire::{Ipv4Prefix, RouteDistinguisher, VpnPrefix};
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;

    fn registered() -> (RibManager, PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
        let (_tx, rx) = mpsc::channel(1);
        let (_query, query_rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 77, 0, 1));
        let (out, out_rx) = mpsc::channel(8);
        let mut up = registration_with_sender(peer, 0, out);
        if let RibUpdate::PeerUp {
            sendable_families,
            is_ebgp,
            ..
        } = &mut up
        {
            *sendable_families = vec![(Afi::Ipv4, Safi::Unicast)];
            *is_ebgp = false;
        }
        manager.handle_update(up);
        assert!(manager.grouped_member_of(peer).is_some());
        (manager, peer, out_rx)
    }

    fn seed_proof(manager: &mut RibManager, peer: PeerId, keys: &[(Prefix, u32)]) {
        manager.pending_group_admitted.clear();
        manager
            .live_sessions
            .get_mut(&peer)
            .expect("live session")
            .last_mut()
            .expect("registration record")
            .selection_initial_pending = true;
        manager
            .pending_group_admitted
            .begin_capture(peer)
            .expect("capture");
        for &(prefix, path_id) in keys {
            manager
                .pending_group_admitted
                .push_capture(peer, Key::Unicast(prefix, path_id))
                .expect("capture key");
        }
        manager
            .pending_group_admitted
            .seal_capture(peer)
            .expect("seal proof");
        manager.set_initial_group_admitted_counts(peer, [keys.len(), 0, 0, 0, keys.len(), 0, 0, 0]);
        assert!(manager.initial_group_admitted(peer).is_some());
    }

    fn v4(octet: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24))
    }

    #[test]
    fn held_policy_handoffs_skip_unproved_and_non_unicast_keys() {
        let (mut manager, peer, _rx) = registered();
        let present = v4(1);
        let withdrawn = v4(2);
        seed_proof(&mut manager, peer, &[(present, 0), (withdrawn, 0)]);
        let update = OutboundRouteUpdate {
            withdraw: vec![(withdrawn, 0)],
            ..OutboundRouteUpdate::default()
        };
        let vpn = rustbgpd_wire::VpnRouteKey {
            route_distinguisher: RouteDistinguisher([0; 8]),
            prefix: VpnPrefix::v4(Ipv4Addr::new(10, 1, 0, 0), 24).expect("vpn prefix"),
        };
        let new = [Key::Vpn(vpn, 0), Key::Unicast(v4(3), 0)];
        assert!(
            manager
                .reserve_held_policy_handoffs(peer, &new)
                .expect("reserve handoffs")
        );
        manager.record_held_policy_handoffs(peer, std::iter::once(&update), &new, None);
        let proof = manager.initial_group_admitted(peer).expect("proof");
        assert!(proof.contains(&ExactExportKey::Unicast(present, 0)));
        assert!(!proof.contains(&ExactExportKey::Unicast(withdrawn, 0)));
        assert_eq!(
            manager.initial_group_admitted_counts(peer),
            Some([2, 0, 0, 0, 2, 0, 0, 0]),
        );

        let unproved = OutboundRouteUpdate {
            withdraw: vec![(v4(4), 0)],
            ..OutboundRouteUpdate::default()
        };
        manager.record_held_policy_handoffs(peer, std::iter::once(&unproved), &[], None);
        assert!(manager.initial_group_admitted(peer).is_none());
        assert_eq!(
            manager.initial_group_admitted_counts(peer),
            Some([2, 0, 0, 0, 2, 0, 0, 0]),
        );

        let (_tx, rx) = mpsc::channel(1);
        let (_query, query_rx) = mpsc::channel(1);
        let mut absent = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
        let other = peer_v4(Ipv4Addr::new(10, 77, 0, 3));
        absent.record_held_policy_handoffs(other, std::iter::empty(), &[], None);
        assert!(absent.initial_group_admitted_counts(other).is_none());
    }
}
