//! The local provenance of the clients that a shared policy move sends their
//! new group's table. A later hold reads it, so it must name what the client
//! has now, not what it had before the move.

use std::sync::Arc;

use super::{LOCAL_PEER, PeerId, Prefix, RibManager};
use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::{AdjRibOut, SharedLocalSources};
use crate::fast_hash::FastMap;
use crate::manager::update_groups::GroupRibOut;
use crate::manager::{ExemptKey, HoldWithdrawOwner};

/// What one cohort shares: a table of injected routes with thousands of
/// rows is read once, not once for each client.
pub(super) struct MovedSources {
    shared: Option<Arc<SharedLocalSources>>,
    /// Keys where an injected route is or was behind a client's own route.
    /// In a per-client-best group that client has another route than the
    /// rest.
    behind_own: FastMap<PeerId, Vec<(Prefix, u32)>>,
}

impl RibManager {
    /// Read the injected rows of `destination` once for a cohort that leaves
    /// `source`. The withdrawal of an exempt row may not reach a client
    /// before its session ends, so the destination's ledger keeps it, with
    /// all that the source's ledger has.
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
            for route in injected.into_iter().flat_map(AdjRibIn::iter) {
                visit();
                let owner = |group: &GroupRibOut| Some(group.table.get(&route.prefix, 0)?.peer);
                let (had, has) = (owner(old), owner(new));
                for owner in [has, had.filter(|_| had != has)].into_iter().flatten() {
                    if owner != LOCAL_PEER {
                        let keys = behind_own.entry(owner).or_default();
                        keys.push((route.prefix, 0));
                    }
                }
            }
        }
        if self.helper_stale_may_hold_any() {
            let mut withdrawn: Vec<ExemptKey> = old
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
                .map(|(&key, _)| key.into())
                .collect();
            let ledger = HoldWithdrawOwner::Group(source);
            if let Some(ledger) = self.hold_exempt_withdrawn.get(&ledger) {
                withdrawn.extend(ledger.iter().inspect(|_| visit()).cloned());
            }
            if !withdrawn.is_empty() {
                self.record_hold_exempt_withdrawn(
                    HoldWithdrawOwner::Group(destination),
                    withdrawn,
                    "group_commit",
                );
            }
        }
        MovedSources {
            shared: (!shared.is_empty()).then(|| Arc::new(shared)),
            behind_own,
        }
    }

    /// Give `peer`, which was sent every row of its new group, the
    /// provenance of those rows.
    pub(super) fn install_moved_sources(&mut self, peer: PeerId, moved: &MovedSources) {
        let Some(gid) = self.grouped_member_of(peer) else {
            return;
        };
        let group = &self.group_ribs[&gid];
        let injected = self.ribs.get(&LOCAL_PEER);
        let mut keys = moved.behind_own.get(&peer).cloned().unwrap_or_default();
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
                .and_then(|entry| entry.local_source);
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
        if self.peer_unexportable.contains_key(&peer) || self.is_initial_member_replay(peer) {
            return;
        }
        let group = &self.group_ribs[&self.grouped_member_of(peer).unwrap()];
        let rs = self.rs_control_context(peer);
        let rib = self.adj_ribs_out.get(&peer);
        let recorded = rib.into_iter().flat_map(AdjRibOut::local_export_sources);
        let injected = self.ribs.get(&LOCAL_PEER);
        let injected = injected.into_iter().flat_map(AdjRibIn::iter);
        let keys: std::collections::BTreeSet<_> = recorded
            .chain(group.table.local_export_sources())
            .map(|(&key, _)| key)
            .chain(injected.map(|route| (route.prefix, 0)))
            .collect();
        for key in keys {
            let entry = group.adv_entry_for(peer, &key.0, key.1, rs);
            assert_eq!(
                rib.and_then(|rib| rib.local_export_source(&key.0, key.1)),
                entry.and_then(|entry| entry.local_source),
                "{peer}: provenance of {key:?}"
            );
        }
    }
}
