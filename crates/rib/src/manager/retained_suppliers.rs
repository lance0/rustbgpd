//! Which session supplied each route a peer retains.
//!
//! A route becomes stale only when the session that supplied it ends with
//! retention: at its restart end, or at the `PeerUp` of a replacement that
//! retires it. A later session that reconnects without End-of-RIB can leave
//! some of those routes stale beside its own, and when it ends with
//! retention too, the stale flags and the retention owner no longer tell the
//! generations apart. The bound is recorded at each such mark, before the
//! walk sets the flags: a route still stale then was supplied by the
//! previous mark's session or an earlier one. A route replaced or withdrawn
//! since is no longer stale and drops out of the record at the next mark.

use std::collections::HashSet;

use rustbgpd_wire::{Prefix, Safi};
use tracing::info;

use super::RibManager;
use crate::PeerId;
use crate::update::RetainedEnd;

/// Retained-route provenance for one peer.
#[derive(Debug, Default)]
pub(super) struct StaleSuppliers {
    /// The session whose routes the latest mark made stale. Every stale
    /// route absent from `older` was supplied by it or an earlier session.
    newest: u64,
    /// Unicast routes already stale at the latest mark, grouped by the
    /// newest session that can have supplied them, oldest first. A set per
    /// mark rather than a bound per route: one key costs 24 bytes.
    older: Vec<(u64, HashSet<(Prefix, u32)>)>,
    /// A route was already stale at a mark without a tracked supplier: a
    /// family other than unicast, or one retained before any recorded mark.
    untracked_older: bool,
}

impl RibManager {
    /// Record, before its routes are marked stale, that session `retiring`
    /// is the newest supplier of `peer`'s retained routes.
    ///
    /// Only when a route is already stale does this walk the unicast table,
    /// which happens when a session that reconnected without End-of-RIB
    /// ends with retention again. The mark that follows walks every table.
    pub(super) fn record_retiring_supplier(&mut self, peer: PeerId, retiring: u64) {
        let previous = self.stale_suppliers.remove(&peer);
        let Some(rib) = self.ribs.get(&peer) else {
            return;
        };
        let mut next = StaleSuppliers {
            newest: retiring,
            older: Vec::new(),
            // Session id 0 names an emitter without identity.
            untracked_older: retiring == 0,
        };
        let stale = rib.retained_stale_count();
        if stale != 0 {
            match previous {
                Some(previous) if previous.newest != 0 && previous.newest != retiring => {
                    let unicast: u64 = rib
                        .stale_route_counts()
                        .filter(|((_, safi), _)| *safi == Safi::Unicast)
                        .map(|(_, counts)| counts.total())
                        .sum();
                    next.untracked_older =
                        next.untracked_older || previous.untracked_older || stale != unicast;
                    let tracked: usize = previous.older.iter().map(|(_, keys)| keys.len()).sum();
                    let mut sets: Vec<_> = previous
                        .older
                        .iter()
                        .map(|&(bound, _)| (bound, HashSet::new()))
                        .collect();
                    sets.push((
                        previous.newest,
                        HashSet::with_capacity(
                            usize::try_from(unicast)
                                .unwrap_or(0)
                                .saturating_sub(tracked),
                        ),
                    ));
                    let last = sets.len() - 1;
                    for route in rib.iter() {
                        if route.is_stale || route.is_llgr_stale {
                            let key = (route.prefix, route.path_id);
                            let set = previous
                                .older
                                .iter()
                                .position(|(_, keys)| keys.contains(&key))
                                .unwrap_or(last);
                            sets[set].1.insert(key);
                        }
                    }
                    sets.retain(|(_, keys)| !keys.is_empty());
                    next.older = sets;
                }
                // The same session marked again keeps its record.
                Some(previous) if previous.newest == retiring => next = previous,
                _ => next.untracked_older = true,
            }
        }
        self.stale_suppliers.insert(peer, next);
    }

    /// Drop what no longer describes a retained route: the whole record
    /// once nothing is stale, otherwise every route since replaced,
    /// withdrawn or swept.
    pub(super) fn prune_stale_suppliers(&mut self, peer: PeerId) {
        let Some(suppliers) = self.stale_suppliers.get_mut(&peer) else {
            return;
        };
        match self.ribs.get(&peer) {
            Some(rib) if rib.retained_stale_count() != 0 => {
                for (_, keys) in &mut suppliers.older {
                    keys.retain(|(prefix, path_id)| {
                        rib.get(prefix, *path_id)
                            .is_some_and(|route| route.is_stale || route.is_llgr_stale)
                    });
                }
                suppliers.older.retain(|(_, keys)| !keys.is_empty());
            }
            _ => {
                self.stale_suppliers.remove(&peer);
            }
        }
    }

    /// [`crate::RibUpdate::EndRetainedThrough`]: end the routes `peer`
    /// retains from session `through` or an earlier one.
    pub(super) fn end_retained_through(&mut self, peer: PeerId, through: u64) -> RetainedEnd {
        let stale = self.retained_stale_count(peer);
        if stale == 0 {
            self.stale_suppliers.remove(&peer);
            return RetainedEnd::Nothing;
        }
        let Some(suppliers) = self.stale_suppliers.get(&peer) else {
            return RetainedEnd::Unproven;
        };
        if through == 0 || suppliers.newest == 0 {
            return RetainedEnd::Unproven;
        }
        let keys: Vec<(Prefix, u32)> = if through >= suppliers.newest {
            if self.current_session_id(peer).is_none() {
                // Every route the peer holds is retained and old enough:
                // the teardown its owner's `PeerDown` would apply.
                info!(%peer, through, routes = stale, "ending the retained routes of a retired session");
                let page_versions = self.route_page_versions_snapshot();
                self.peer_down_teardown_inner(peer, true);
                self.prune_after_peer_down();
                self.settle_selection_sessions();
                self.ensure_all_route_pages_advanced(peer, page_versions);
                return RetainedEnd::Ended {
                    routes: usize::try_from(stale).unwrap_or(usize::MAX),
                };
            }
            let Some(rib) = self.ribs.get(&peer) else {
                return RetainedEnd::Nothing;
            };
            let keys: Vec<_> = rib
                .iter()
                .filter(|route| route.is_stale || route.is_llgr_stale)
                .map(|route| (route.prefix, route.path_id))
                .collect();
            if u64::try_from(keys.len()).unwrap_or(u64::MAX) != stale {
                // A live successor's other families: no precise end here.
                return RetainedEnd::Unproven;
            }
            keys
        } else {
            if suppliers.untracked_older {
                return RetainedEnd::Unproven;
            }
            let Some(rib) = self.ribs.get(&peer) else {
                return RetainedEnd::Nothing;
            };
            suppliers
                .older
                .iter()
                .filter(|&&(bound, _)| bound <= through)
                .flat_map(|(_, keys)| keys.iter().copied())
                .filter(|(prefix, path_id)| {
                    rib.get(prefix, *path_id)
                        .is_some_and(|route| route.is_stale || route.is_llgr_stale)
                })
                .collect()
        };
        if keys.is_empty() {
            return RetainedEnd::Nothing;
        }
        info!(%peer, through, routes = keys.len(), "ending the retained routes of a retired session");
        let routes = keys.len();
        self.advance_all_route_pages();
        self.with_selection_readiness(|manager| manager.remove_retained_unicast(peer, keys));
        self.prune_stale_suppliers(peer);
        self.publish_gr_stale_routes(peer);
        self.prune_exact_export_rejections();
        RetainedEnd::Ended { routes }
    }

    /// Remove `keys` from `peer`'s Adj-RIB-In, then re-select and
    /// distribute them, as a stale sweep does.
    fn remove_retained_unicast(&mut self, peer: PeerId, keys: Vec<(Prefix, u32)>) {
        let mut affected = HashSet::with_capacity(keys.len());
        let Some(rib) = self.ribs.get_mut(&peer) else {
            return;
        };
        for (prefix, path_id) in keys {
            if rib.take_route(&prefix, path_id).is_some() {
                affected.insert(prefix);
            }
        }
        let lens = rib.unicast_lens();
        if affected.is_empty() {
            return;
        }
        self.stamp_received_write(peer);
        if let Some(label) = Self::owned_label(peer) {
            super::helpers::set_rib_prefixes(
                &self.metrics,
                &label,
                super::helpers::UNICAST_FAMILIES,
                lens,
            );
        }
        let changed = self.recompute_best(&affected);
        self.distribute_changes(&changed, &affected);
        self.gc_attr_intern_with_checkpoint(&mut || {});
    }
}
