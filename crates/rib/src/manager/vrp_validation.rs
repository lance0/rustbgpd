//! Install one snapshot, then publish complete exact prefixes. A new or
//! replaced route already uses that snapshot; first touch brings its rivals
//! current before ranking. No route references survive an actor turn.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use rustbgpd_rpki::{VrpEntry, VrpTable};
use rustbgpd_wire::Prefix;
use tokio::sync::OwnedSemaphorePermit;

use super::flowspec_validation::prefix_covers;
use super::helpers::{gauge_val, validate_route_rpki, vrp_covering_prefix};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::{PeerId, RibManager, RibUpdate, intake};
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

pub(super) struct VrpWalk {
    _admission: Option<OwnedSemaphorePermit>,
    sources: Vec<(PeerId, usize)>,
    delta: Option<Vec<VrpEntry>>,
    entry: usize,
    after: Option<Prefix>,
    visited: usize,
    slot: usize,
    started: Instant,
    routes: u64,
    changed: u64,
    affected: usize,
}

impl VrpWalk {
    fn reset(&mut self, entry: usize) {
        self.entry = entry;
        self.after = None;
        self.visited = 0;
        self.slot = 0;
    }

    fn page(&mut self, manager: &RibManager) -> HashSet<Prefix> {
        let mut keys = HashSet::new();
        let mut budget = REGISTRATION_PAGE_SIZE;
        while budget > 0
            && let Some(&(peer, end)) = self.sources.last()
        {
            let cover = self.delta.as_ref().and_then(|d| d.get(self.entry));
            let source = manager
                .ribs
                .get(&peer)
                .filter(|_| cover.is_some() || (self.delta.is_none() && self.entry == 0));
            let Some(rib) = source else {
                budget -= 1;
                self.sources.pop();
                self.reset(0);
                continue;
            };
            // Only one live source needs to discover a key. A change of
            // owner itself selects the prefix through the first-touch hook.
            let mut collect = |key| {
                if manager.unicast_prefix_peers.peers(&key).find(|p| {
                    *p == peer
                        || manager
                            .ribs
                            .get(p)
                            .is_some_and(|r| r.iter_prefix(&key).next().is_some())
                }) == Some(peer)
                {
                    keys.insert(key);
                }
            };
            let range = cover.and_then(vrp_covering_prefix);
            if cover.is_some() && range.is_none() {
                budget -= 1;
                self.reset(self.entry + 1);
                continue;
            }
            if let Some(prefix) = range
                && self.visited <= end
            {
                // A miss costs one unit too. Resume strictly after the last
                // prefix, even when its last path disappeared between pages.
                let after = self.after;
                let limit = budget.min(end - self.visited + 1);
                let visit = |key| {
                    collect(key);
                    self.after = Some(key);
                    self.visited += 1;
                    budget -= 1;
                };
                if let Some(last) = after {
                    rib.release_prefixes_from(after)
                        .filter(|p| *p > last)
                        .take_while(|p| prefix_covers(prefix, *p))
                        .take(limit)
                        .for_each(visit);
                } else {
                    rib.prefixes_within(&prefix).take(limit).for_each(visit);
                }
                if budget == 0 {
                    break;
                }
                if self.visited <= end {
                    budget -= 1;
                    self.reset(self.entry + 1);
                    continue;
                }
            }
            // Full scans and a range extended by churn use the fixed slab
            // high-water mark. Holes cost one unit; reused slots are current.
            if range.is_some() && self.slot == 0 {
                manager.note_paced_fallback(PacedJob::VrpValidation, PacedFallbackCause::Lag, peer);
            }
            let stop = end.min(self.slot + budget);
            budget -= stop - self.slot;
            for slot in self.slot..stop {
                if let Some(key) = rib.unicast_slot_prefix(slot)
                    && range.is_none_or(|p| prefix_covers(p, key) && Some(key) > self.after)
                {
                    collect(key);
                }
            }
            self.slot = stop;
            if stop == end {
                self.reset(self.entry + 1);
            }
        }
        keys
    }
}

impl RibManager {
    pub(super) fn vrp_waits(&self, update: &RibUpdate) -> bool {
        (self.vrp_walk.is_some() || self.release_owns_selection())
            && matches!(intake::operation(update), RibUpdate::RpkiCacheUpdate { .. })
    }

    pub(super) fn start_vrp_walk(
        &mut self,
        table: Arc<VrpTable>,
        delta: Option<Vec<VrpEntry>>,
        admission: Option<OwnedSemaphorePermit>,
    ) -> (u64, u64) {
        debug_assert!(self.vrp_walk.is_none() && !self.release_owns_selection());
        self.metrics
            .set_rpki_vrp_count("ipv4", gauge_val(table.v4_count()));
        self.metrics
            .set_rpki_vrp_count("ipv6", gauge_val(table.v6_count()));
        // The first snapshot has no baseline for an incremental walk.
        let delta = self.vrp_table.replace(table).and(delta);
        self.vrp_walk = Some(Box::new(VrpWalk {
            _admission: admission,
            sources: self
                .ribs
                .iter()
                .filter(|(_, rib)| !rib.is_empty())
                .map(|(&p, rib)| (p, rib.unicast_slot_count()))
                .collect(),
            delta,
            entry: 0,
            after: None,
            visited: 0,
            slot: 0,
            started: Instant::now(),
            routes: 0,
            changed: 0,
            affected: 0,
        }));
        self.publish_vrp_page()
    }

    #[cfg(test)]
    pub(super) fn handle_rpki_cache_update(
        &mut self,
        table: Arc<VrpTable>,
        delta: Option<Vec<VrpEntry>>,
    ) -> (u64, u64) {
        let mut counts = self.start_vrp_walk(table, delta, None);
        while self.vrp_walk.is_some() {
            self.advance_all_route_pages_except_flowspec();
            counts = self.publish_vrp_page();
        }
        counts
    }

    pub(super) fn refresh_vrp_prefix(&mut self, prefix: &Prefix) -> (u64, u64) {
        let table = self.vrp_table.as_deref().expect("installed VRP snapshot");
        let mut routes = 0;
        let mut changed = 0;
        for peer in self.unicast_prefix_peers.peers(prefix) {
            let Some(rib) = self.ribs.get_mut(&peer) else {
                continue;
            };
            let before = changed;
            routes += rib.revalidate_rpki_range(
                prefix,
                true,
                |route| validate_route_rpki(route, table, self.local_as),
                |_| changed += 1,
            );
            if changed != before {
                rib.last_unicast_write = self.route_page_table_version;
            }
        }
        if let Some(job) = self.vrp_walk.as_mut() {
            job.routes += routes;
            job.changed += changed;
            job.affected += usize::from(changed != 0);
        }
        (routes, changed)
    }

    pub(super) fn advance_vrp_walk(&mut self) -> bool {
        if self.vrp_walk.is_none()
            || self.accepted_reload_build()
            || !self.pending_route_batches.is_empty()
        {
            return false;
        }
        self.advance_all_route_pages_except_flowspec();
        self.publish_vrp_page();
        true
    }

    fn publish_vrp_page(&mut self) -> (u64, u64) {
        let mut job = self.vrp_walk.take().expect("VRP walk");
        let mut affected = job.page(self);
        affected.retain(|p| {
            let (routes, changed) = self.refresh_vrp_prefix(p);
            job.routes += routes;
            job.changed += changed;
            changed != 0
        });
        job.affected += affected.len();
        if !affected.is_empty() {
            let changed = self.recompute_best(&affected);
            self.distribute_changes(&changed, &affected);
        }
        let counts = (job.routes, job.changed);
        if job.sources.is_empty() {
            tracing::info!(
                vrps = self.vrp_table.as_ref().unwrap().len(),
                mode = if job.delta.is_some() { "delta" } else { "full" },
                routes_revalidated = job.routes,
                changed_routes = job.changed,
                affected_prefixes = job.affected,
                elapsed_ms = u64::try_from(job.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "RPKI cache update re-validation complete"
            );
        } else {
            self.vrp_walk = Some(job);
        }
        counts
    }
}
