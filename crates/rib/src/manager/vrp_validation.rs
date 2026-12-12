//! Install the snapshot, then publish complete exact prefixes. A new or
//! replaced route already uses that snapshot; first touch brings its rivals
//! current before ranking. No route references survive an actor turn.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use rustbgpd_rpki::{AspaTable, VrpEntry, VrpTable};
use rustbgpd_wire::{AspaValidation, Prefix};
use tokio::sync::OwnedSemaphorePermit;

use super::flowspec_validation::prefix_covers;
use super::helpers::{
    AspaInvalidHopSummary, gauge_val, validate_route_aspa_detailed, validate_route_rpki,
    vrp_covering_prefix,
};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::{PeerId, RibManager, RibUpdate, intake};
use crate::fast_hash::AspaAsnSet;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::route::{AspaContextId, AspaContexts, Route};

struct Publication {
    _admission: Option<OwnedSemaphorePermit>,
    started: Instant,
    changed: u64,
    affected: usize,
}

impl Publication {
    fn new(admission: Option<OwnedSemaphorePermit>) -> Self {
        Self {
            _admission: admission,
            started: Instant::now(),
            changed: 0,
            affected: 0,
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

struct AspaScan {
    publication: Publication,
    customers: Option<AspaAsnSet>,
    contexts: AspaContexts,
    scanned: u64,
    revalidated: u64,
    invalid: AspaInvalidHopSummary,
}

impl AspaScan {
    // Only the fixed slot sweep contributes to the diagnostic sample.
    // A busy prefix can be touched arbitrarily often between pages.
    fn verdict(&mut self, route: &Route, table: &AspaTable, sample: bool) -> AspaValidation {
        self.scanned += u64::from(sample);
        if self.customers.as_ref().is_some_and(|changed| {
            route
                .validation_as_path()
                .is_none_or(|path| path.asns().all(|asn| !changed.contains(&asn)))
        }) {
            return route.aspa_state;
        }
        let result = validate_route_aspa_detailed(route, table, &self.contexts);
        if sample {
            self.revalidated += 1;
            if let Some(hop) = result.invalid_hop {
                self.invalid.observe(hop);
            }
        }
        result.state
    }
}

#[derive(Default)]
pub(super) struct ValidationWalk {
    vrp: Option<Publication>,
    aspa: Option<AspaScan>,
    sources: Vec<(PeerId, usize)>,
    delta: Option<Vec<VrpEntry>>,
    entry: usize,
    after: Option<Prefix>,
    visited: usize,
    slot: usize,
    routes: u64,
}

impl ValidationWalk {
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
            let collect = |keys: &mut HashSet<Prefix>, key| {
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
                    collect(&mut keys, key);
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
                let Some(route) = rib.unicast_slot(slot) else {
                    continue;
                };
                if let Some(aspa) = &mut self.aspa {
                    let table = manager.aspa_table.as_deref().expect("installed ASPA table");
                    let changed = aspa.verdict(route, table, true) != route.aspa_state;
                    if self.vrp.is_none() {
                        // A sparse customer change must not probe the announcing
                        // peers of every unaffected prefix.
                        if changed {
                            keys.insert(route.prefix);
                        }
                        continue;
                    }
                }
                if range.is_none_or(|p| {
                    prefix_covers(p, route.prefix) && Some(route.prefix) > self.after
                }) {
                    collect(&mut keys, route.prefix);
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
    pub(super) fn validation_waits(&self, update: &RibUpdate) -> bool {
        let active = self.validation_walk.as_deref();
        let duplicate = match intake::operation(update) {
            RibUpdate::RpkiCacheUpdate { .. } => active.is_some_and(|j| j.vrp.is_some()),
            RibUpdate::AspaTableUpdate { .. } => active.is_some_and(|j| j.aspa.is_some()),
            _ => return false,
        };
        duplicate || self.release_owns_selection()
    }

    // A cross-kind arrival can join once. Recapture live bounds, including
    // sources installed after the first snapshot. Both permits stay here
    // through the last publication; neither forwarder can restart us again.
    fn begin_validation(&mut self) -> &mut ValidationWalk {
        debug_assert!(!self.release_owns_selection());
        let job = self.validation_walk.get_or_insert_with(Box::default);
        job.reset(0);
        job.sources.clear();
        job.sources.extend(
            self.ribs
                .iter()
                .filter(|(_, r)| !r.is_empty())
                .map(|(&p, r)| (p, r.unicast_slot_count())),
        );
        job
    }

    pub(super) fn start_aspa_walk(
        &mut self,
        table: Arc<AspaTable>,
        delta: Option<AspaAsnSet>,
        admission: Option<OwnedSemaphorePermit>,
    ) {
        self.metrics.set_aspa_records(gauge_val(table.len()));
        let customers = self.aspa_table.replace(table).and(delta);
        let job = self.begin_validation();
        debug_assert!(job.aspa.is_none());
        job.delta = None;
        job.aspa = Some(AspaScan {
            publication: Publication::new(admission),
            customers,
            contexts: AspaContextId::snapshot(),
            scanned: 0,
            revalidated: 0,
            invalid: AspaInvalidHopSummary::default(),
        });
        self.publish_validation_page();
    }

    #[cfg(test)]
    pub(super) fn handle_aspa_cache_update(
        &mut self,
        table: Arc<AspaTable>,
        delta: Option<AspaAsnSet>,
    ) {
        self.start_aspa_walk(table, delta, None);
        while self.advance_validation_walk() {}
    }

    pub(super) fn start_vrp_walk(
        &mut self,
        table: Arc<VrpTable>,
        delta: Option<Vec<VrpEntry>>,
        admission: Option<OwnedSemaphorePermit>,
    ) -> (u64, u64) {
        self.metrics
            .set_rpki_vrp_count("ipv4", gauge_val(table.v4_count()));
        self.metrics
            .set_rpki_vrp_count("ipv6", gauge_val(table.v6_count()));
        // The first snapshot has no baseline for an incremental walk.
        let delta = self.vrp_table.replace(table).and(delta);
        let job = self.begin_validation();
        debug_assert!(job.vrp.is_none());
        job.vrp = Some(Publication::new(admission));
        job.routes = 0;
        if let Some(aspa) = &mut job.aspa {
            // Restart the sample, not the number of changes already published.
            aspa.scanned = 0;
            aspa.revalidated = 0;
            aspa.invalid = AspaInvalidHopSummary::default();
        } else {
            job.delta = delta;
        }
        self.publish_validation_page()
    }

    #[cfg(test)]
    pub(super) fn handle_rpki_cache_update(
        &mut self,
        table: Arc<VrpTable>,
        delta: Option<Vec<VrpEntry>>,
    ) -> (u64, u64) {
        let mut counts = self.start_vrp_walk(table, delta, None);
        while self.validation_walk.is_some() {
            self.advance_all_route_pages_except_flowspec();
            counts = self.publish_validation_page();
        }
        counts
    }

    pub(super) fn refresh_validation_prefix(&mut self, prefix: &Prefix) {
        let mut job = self.validation_walk.take().expect("validation pending");
        self.refresh_prefix(&mut job, prefix);
        self.validation_walk = Some(job);
    }

    fn refresh_prefix(&mut self, job: &mut ValidationWalk, prefix: &Prefix) -> bool {
        let table = job.vrp.as_ref().and(self.vrp_table.as_deref());
        let mut changed = 0;
        let mut aspa_changed = 0;
        for peer in self.unicast_prefix_peers.peers(prefix) {
            let Some(rib) = self.ribs.get_mut(&peer) else {
                continue;
            };
            let before = changed + aspa_changed;
            job.routes += rib.revalidate_range(
                prefix,
                true,
                |route| {
                    let state = table.map_or(route.validation_state, |t| {
                        validate_route_rpki(route, t, self.local_as)
                    });
                    let aspa = job.aspa.as_mut().map_or(route.aspa_state, |a| {
                        a.verdict(route, self.aspa_table.as_deref().unwrap(), false)
                    });
                    aspa_changed += u64::from(route.aspa_state != aspa);
                    (state, aspa)
                },
                |_| changed += 1,
            );
            if changed + aspa_changed != before {
                rib.last_unicast_write = self.route_page_table_version;
            }
        }
        if let Some(vrp) = &mut job.vrp {
            vrp.changed += changed;
            vrp.affected += usize::from(changed != 0);
        }
        if let Some(aspa) = &mut job.aspa {
            aspa.publication.changed += aspa_changed;
            aspa.publication.affected += usize::from(aspa_changed != 0);
        }
        changed + aspa_changed != 0
    }

    pub(super) fn advance_validation_walk(&mut self) -> bool {
        if self.validation_walk.is_none()
            || self.accepted_reload_build()
            || !self.pending_route_batches.is_empty()
        {
            return false;
        }
        self.advance_all_route_pages_except_flowspec();
        self.publish_validation_page();
        true
    }

    fn publish_validation_page(&mut self) -> (u64, u64) {
        let mut job = self.validation_walk.take().expect("validation pending");
        let mut affected = job.page(self);
        affected.retain(|p| self.refresh_prefix(&mut job, p));
        if !affected.is_empty() {
            let changed = self.recompute_best(&affected);
            self.distribute_changes(&changed, &affected);
        }
        let counts = (job.routes, job.vrp.as_ref().map_or(0, |v| v.changed));
        if !job.sources.is_empty() {
            self.validation_walk = Some(job);
            return counts;
        }
        if let Some(vrp) = &job.vrp {
            tracing::info!(
                vrps = self.vrp_table.as_ref().unwrap().len(),
                mode = if job.delta.is_some() { "delta" } else { "full" },
                routes_revalidated = job.routes,
                changed_routes = vrp.changed,
                affected_prefixes = vrp.affected,
                elapsed_ms = vrp.elapsed_ms(),
                "RPKI cache update re-validation complete"
            );
        }
        if let Some(a) = &job.aspa {
            tracing::info!(
                records = self.aspa_table.as_ref().unwrap().len(),
                mode = if a.customers.is_some() { "delta" } else { "full" },
                routes_scanned = a.scanned,
                routes_revalidated = a.revalidated,
                changed_routes = a.publication.changed,
                affected_prefixes = a.publication.affected,
                invalid_hop_routes = a.invalid.routes,
                suppressed_routes = a.invalid.suppressed_routes,
                invalid_hops = %a.invalid.render(),
                elapsed_ms = a.publication.elapsed_ms(),
                "ASPA cache update re-validation complete"
            );
        }
        counts
    }
}
