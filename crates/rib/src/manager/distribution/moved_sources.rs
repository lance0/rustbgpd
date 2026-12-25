//! The local provenance of the clients that a shared policy move sends their
//! new group's table. A later hold reads it, so it must name what the client
//! has now, not what it had before the move.

use std::sync::Arc;

use super::{ExactExportKey, LOCAL_PEER, PeerId, Prefix, RibManager};
use crate::adj_rib_out::{AdjRibOut, SharedLocalSources};
use crate::fast_hash::FastMap;
use crate::manager::HoldWithdrawOwner;
use crate::manager::update_groups::GroupRibOut;

/// What one cohort shares: a table of injected routes with thousands of
/// rows is read once, not once for each client.
pub(super) struct MovedSources {
    shared: Option<Arc<SharedLocalSources>>,
    /// Keys where an injected route is or was behind a client's own route.
    /// In a per-client-best group that client has another route than the
    /// rest.
    behind_own: FastMap<PeerId, Vec<(Prefix, u32)>>,
    /// Exempt rows of the old group that the new one lacks. Each client
    /// keeps those that it had itself: others in the new group, now or
    /// later, never had them.
    withdrawn: Vec<(Prefix, u32)>,
}

impl MovedSources {
    pub(super) fn is_empty(&self) -> bool {
        self.shared.is_none() && self.withdrawn.is_empty()
    }

    /// The injected routes behind `peer`'s own ones.
    pub(super) fn behind_own_rows(&self, peer: PeerId) -> usize {
        self.behind_own.get(&peer).map_or(0, Vec::len)
    }
}

impl RibManager {
    /// Read the injected rows of `destination` once for a cohort that leaves
    /// `source`.
    pub(super) fn moved_sources(&mut self, source: usize, destination: usize) -> MovedSources {
        #[cfg(test)]
        let visit = || {
            super::super::slice_timing::record_work("moved_source", 1);
            self.replacement_checkpoint(false);
        };
        #[cfg(not(test))]
        let visit = || self.replacement_checkpoint(false);
        let (old, new) = (&self.group_ribs[&source], &self.group_ribs[&destination]);
        let injected = self.ribs.get(&LOCAL_PEER);
        let mut shared = SharedLocalSources::default();
        let mut behind_own: FastMap<PeerId, Vec<_>> = FastMap::default();
        for (&key, &local) in new.table.local_export_sources() {
            visit();
            shared.insert(key, local);
        }
        if new.per_client_best {
            let prefixes = injected.map(|rib| rib.release_prefixes_from(None));
            for prefix in prefixes.into_iter().flatten() {
                visit();
                let owner = |group: &GroupRibOut| Some(group.table.get(&prefix, 0)?.peer);
                let (had, has) = (owner(old), owner(new));
                for owner in [has, had.filter(|_| had != has)].into_iter().flatten() {
                    if owner != LOCAL_PEER {
                        behind_own.entry(owner).or_default().push((prefix, 0));
                    }
                }
            }
        }
        let mut withdrawn = Vec::new();
        if self.helper_stale_may_hold_any() {
            withdrawn = old
                .table
                .local_export_sources()
                .inspect(|_| visit())
                .filter(|(key, local)| {
                    local.deferral_exempt
                        && !new
                            .table
                            .local_export_source(&key.0, key.1)
                            .is_some_and(|local| local.deferral_exempt)
                })
                .map(|(&key, _)| key)
                .collect();
        }
        MovedSources {
            shared: (!shared.is_empty()).then(|| Arc::new(shared)),
            behind_own,
            withdrawn,
        }
    }

    /// The withdrawn rows that [`Self::commit_moved_member`] looks up for
    /// `peer`.
    pub(super) fn withdrawn_rows(&self, peer: PeerId, moved: &MovedSources) -> usize {
        if self.helper_stale_may_hold(peer) {
            moved.withdrawn.len()
        } else {
            0
        }
    }

    /// The most ledger rows that a move reads for one client.
    pub(super) fn moved_ledger_rows(&self, source: usize, moved: &MovedSources) -> usize {
        let ledger = HoldWithdrawOwner::Group(source);
        let ledger = self.hold_exempt_withdrawn.get(&ledger);
        moved.withdrawn.len() + ledger.map_or(0, std::collections::BTreeSet::len)
    }

    /// The control communities that can have given `peer` an injected route
    /// instead of its group's. A client without injected routes has none.
    pub(super) fn displacing_controls(&self, peer: PeerId) -> Option<(u32, u32)> {
        let rib = self.adj_ribs_out.get(&peer)?;
        self.rs_control_context(peer)
            .filter(|_| rib.has_local_export_sources())
    }

    /// Move `peer` between the two groups. With `sent`, it was sent every
    /// row of the new one; otherwise a resync brings its record up to date.
    pub(super) fn commit_moved_member(
        &mut self,
        peer: PeerId,
        (source, destination): (usize, usize),
        page_source: bool,
        source_batch: Option<u64>,
        moved: &MovedSources,
        sent: bool,
    ) {
        // Their withdrawal may not reach the client before its session ends.
        // The old group had them, but a control community or the encoder can
        // have kept one from this client.
        if self.withdrawn_rows(peer, moved) > 0 {
            let rib = self.adj_ribs_out.get(&peer);
            let had = moved.withdrawn.iter().filter(|key| {
                #[cfg(test)]
                super::super::slice_timing::record_work("moved_ledger", 1);
                self.replacement_checkpoint(false);
                rib.and_then(|rib| rib.local_export_source(&key.0, key.1))
                    .is_some_and(|local| local.deferral_exempt)
            });
            let had: Vec<_> = had.copied().collect();
            self.record_hold_exempt_withdrawn(HoldWithdrawOwner::Peer(peer), had, "group_leave");
        }
        // A control community can hide the old group's route from the client,
        // which then has an injected one. The new group may have neither.
        let mut displaced = Vec::new();
        if sent
            && let Some(rs) = self.displacing_controls(peer)
            && let Some(rib) = self.adj_ribs_out.get(&peer)
        {
            let checkpoint = || self.replacement_checkpoint(false);
            self.group_ribs[&source].visit_rs_member_keys(rs, checkpoint, |key| {
                if rib.local_export_source(&key.0, key.1).is_some() {
                    displaced.push(key);
                }
            });
        }
        self.commit_clean_policy_transition_member(
            peer,
            source,
            destination,
            page_source,
            source_batch,
        );
        if sent {
            self.install_moved_sources(peer, moved, displaced);
        }
    }

    /// Give `peer`, which was sent every row of its new group, the
    /// provenance of those rows. `keys` can differ from the shared record.
    fn install_moved_sources(
        &mut self,
        peer: PeerId,
        moved: &MovedSources,
        mut keys: Vec<(Prefix, u32)>,
    ) {
        let Some(gid) = self.grouped_member_of(peer) else {
            return;
        };
        let group = &self.group_ribs[&gid];
        let injected = self.ribs.get(&LOCAL_PEER);
        keys.extend(moved.behind_own.get(&peer).into_iter().flatten());
        // A route that the encoder refused never reached the client.
        let refused = self.peer_unexportable.get(&peer);
        for key in refused.into_iter().flatten() {
            self.replacement_checkpoint(false);
            if let &ExactExportKey::Unicast(prefix, path_id) = key
                && group.table.local_export_source(&prefix, path_id).is_some()
            {
                keys.push((prefix, path_id));
            }
        }
        // A control community can withhold the group's route from the client.
        // Its join just walked the same keys.
        let rs = self.rs_control_context(peer);
        if let Some(rs) = rs
            && injected.is_some_and(|rib| !rib.is_empty())
        {
            let checkpoint = || self.replacement_checkpoint(false);
            group.visit_rs_member_keys(rs, checkpoint, |key| {
                if injected.is_some_and(|rib| rib.iter_prefix(&key.0).next().is_some()) {
                    keys.push(key);
                }
            });
        }
        let rib = self.adj_ribs_out.get(&peer);
        if moved.shared.is_none()
            && keys.is_empty()
            && rib.is_none_or(|rib| !rib.has_local_export_sources())
        {
            return;
        }
        let mut withdrawn = Vec::new();
        let mut own = Vec::with_capacity(keys.len());
        for key in keys {
            #[cfg(test)]
            super::super::slice_timing::record_work("moved_source", 1);
            self.replacement_checkpoint(false);
            let local = group
                .adv_entry_for(peer, &key.0, key.1, rs)
                .and_then(|entry| entry.local_source)
                .filter(|_| {
                    !refused
                        .is_some_and(|keys| keys.contains(&ExactExportKey::Unicast(key.0, key.1)))
                });
            if rib
                .and_then(|rib| rib.local_export_source(&key.0, key.1))
                .is_some_and(|old| old.deferral_exempt)
                && !local.is_some_and(|local| local.deferral_exempt)
            {
                withdrawn.push(key);
            }
            own.push((key, local));
        }
        if !withdrawn.is_empty() && self.helper_stale_may_hold(peer) {
            self.record_hold_exempt_withdrawn(
                HoldWithdrawOwner::Peer(peer),
                withdrawn,
                "family_commit",
            );
        }
        let rib = self
            .adj_ribs_out
            .entry(peer)
            .or_insert_with(|| AdjRibOut::new(peer));
        rib.share_local_export_sources(moved.shared.clone());
        for (key, local) in own {
            rib.set_local_export_source(key, local);
        }
        #[cfg(test)]
        self.assert_local_sources_match_group(peer);
    }

    /// A clean client's provenance is that of the rows its group sends it.
    #[cfg(test)]
    pub(in crate::manager) fn assert_local_sources_match_group(&self, peer: PeerId) {
        if self.is_initial_member_replay(peer) {
            return;
        }
        let refused = self.peer_unexportable.get(&peer);
        let group = &self.group_ribs[&self.grouped_member_of(peer).unwrap()];
        let rs = self.rs_control_context(peer);
        let rib = self.adj_ribs_out.get(&peer);
        let recorded = rib.into_iter().flat_map(AdjRibOut::local_export_sources);
        let injected = self.ribs.get(&LOCAL_PEER);
        let injected = injected
            .into_iter()
            .flat_map(crate::adj_rib_in::AdjRibIn::iter);
        let keys: std::collections::BTreeSet<_> = recorded
            .chain(group.table.local_export_sources())
            .map(|(&key, _)| key)
            .chain(injected.map(|route| (route.prefix, 0)))
            .collect();
        for key in keys {
            let wire = ExactExportKey::Unicast(key.0, key.1);
            let entry = group
                .adv_entry_for(peer, &key.0, key.1, rs)
                .filter(|_| !refused.is_some_and(|keys| keys.contains(&wire)));
            assert_eq!(
                rib.and_then(|rib| rib.local_export_source(&key.0, key.1)),
                entry.and_then(|entry| entry.local_source),
                "{peer}: provenance of {key:?}"
            );
        }
    }
}
