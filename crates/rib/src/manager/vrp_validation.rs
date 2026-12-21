//! Install the snapshot, then publish complete exact prefixes. A new or
//! replaced route already uses that snapshot; first touch brings its rivals
//! current before ranking. No route references survive an actor turn.

use std::collections::HashSet;
use std::collections::hash_set::IntoIter;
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
use super::{PeerId, RibManager, RibUpdate, RoutePageVersion, intake};
use crate::fast_hash::AspaAsnSet;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::route::{AspaContextId, AspaContexts, Route};

#[cfg(test)]
thread_local! {
    // Actual RPKI lookups and ASPA filter visits, including first touch.
    pub(super) static VALIDATION_WORK: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
    // Exact prefixes whose paths the ASPA pass refreshes.
    pub(super) static ASPA_PREFIX_REFRESHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

struct Publication {
    _admission: Option<OwnedSemaphorePermit>,
    started: Instant,
    changed: u64,
    affected: usize,
    revalidated: u64,
}

impl Publication {
    fn new(admission: Option<OwnedSemaphorePermit>) -> Self {
        Self {
            _admission: admission,
            started: Instant::now(),
            changed: 0,
            affected: 0,
            revalidated: 0,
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
    fn path_affected(&self, route: &Route) -> bool {
        let Some(changed) = self.customers.as_ref() else {
            return true;
        };
        route
            .validation_as_path()
            .is_some_and(|path| path.asns().any(|asn| changed.contains(&asn)))
    }

    /// Cheap discovery filter for sparse customer updates. An unchanged route
    /// is still one filter visit, but never reaches exact-prefix refresh.
    fn cheap_filter(&self, route: &Route) -> bool {
        let affected = self.path_affected(route);
        if self.customers.is_some() && !affected {
            #[cfg(test)]
            VALIDATION_WORK.set((VALIDATION_WORK.get().0, VALIDATION_WORK.get().1 + 1));
        }
        affected
    }

    // Only the fixed slot sweep contributes to the diagnostic sample.
    // A busy prefix can be touched arbitrarily often between pages.
    fn verdict(&mut self, route: &Route, table: &AspaTable, sample: bool) -> AspaValidation {
        if !self.path_affected(route) {
            return route.aspa_state;
        }
        #[cfg(test)]
        VALIDATION_WORK.set((VALIDATION_WORK.get().0, VALIDATION_WORK.get().1 + 1));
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
    /// True only inside an intermediate page's synchronous distribution,
    /// never for ordinary route changes admitted between pages.
    pub(super) publishing_page: bool,
    vrp: Option<Publication>,
    aspa: Option<AspaScan>,
    ranges: Discovery,
    sweep: Discovery,
    routes: u64,
}

#[derive(Default)]
struct Discovery {
    sources: Vec<(PeerId, usize)>,
    ready: IntoIter<Prefix>,
    delta: Option<Vec<VrpEntry>>,
    entry: usize,
    after: Option<Prefix>,
    visited: usize,
    slot: usize,
}

impl Discovery {
    // Siblings can span pages. Only the lowest path ID discovers the key;
    // zero is always first. A change of representative between pages
    // refreshes the whole key through first touch.
    fn represents_prefix(rib: &crate::adj_rib_in::AdjRibIn, route: &Route) -> bool {
        route.path_id == 0
            || rib
                .iter_prefix(&route.prefix)
                .next()
                .is_some_and(|first| first.path_id == route.path_id)
    }

    fn pending(&self) -> bool {
        !self.sources.is_empty() || self.ready.len() != 0
    }

    fn reset(&mut self, entry: usize) {
        self.entry = entry;
        self.after = None;
        self.visited = 0;
        self.slot = 0;
    }

    fn discover(&mut self, manager: &RibManager, mut aspa: Option<&mut AspaScan>) {
        if self.ready.len() != 0 {
            return;
        }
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
                if let Some(aspa) = &mut aspa {
                    aspa.scanned = aspa.scanned.saturating_add(1);
                    // The exact-key refresh validates every changed path once.
                    // A sparse customer update only probes prefixes whose
                    // path names a changed customer ASN.
                    let sparse = aspa.customers.is_some();
                    let affected = aspa.cheap_filter(route);
                    if affected && (sparse || Self::represents_prefix(rib, route)) {
                        collect(&mut keys, route.prefix);
                    }
                    continue;
                }
                if range.is_none_or(|p| {
                    prefix_covers(p, route.prefix) && Some(route.prefix) > self.after
                }) && Self::represents_prefix(rib, route)
                {
                    collect(&mut keys, route.prefix);
                }
            }
            self.slot = stop;
            if stop == end {
                self.reset(self.entry + 1);
            }
        }
        self.ready = keys.into_iter();
    }
}

impl RibManager {
    /// Whether the open walk already publishes an update of this kind.
    fn validation_open(&self, update: &RibUpdate) -> bool {
        let active = self.validation_walk.as_deref();
        match intake::operation(update) {
            RibUpdate::RpkiCacheUpdate { .. } => active.is_some_and(|j| j.vrp.is_some()),
            RibUpdate::AspaTableUpdate { .. } => active.is_some_and(|j| j.aspa.is_some()),
            _ => false,
        }
    }

    /// The waiting update of the same kind, which is older than `update`.
    pub(super) fn validation_queued(&self, update: &RibUpdate) -> bool {
        let kind = |u: &RibUpdate| std::mem::discriminant(intake::operation(u));
        self.waiting_validation
            .iter()
            .any(|older| kind(older) == kind(update))
    }

    pub(super) fn validation_waits(&self, update: &RibUpdate) -> bool {
        matches!(
            intake::operation(update),
            RibUpdate::RpkiCacheUpdate { .. } | RibUpdate::AspaTableUpdate { .. }
        ) && (self.release_owns_selection()
            || self.validation_open(update)
            || self.validation_queued(update))
    }

    // A delta keeps its own cursor. Only full VRP and ASPA share a sweep,
    // restarted at most once: both permits stay until the last publication.
    // Each arrival captures its own bounds, including newly joined sources.
    fn begin_validation(&mut self, delta: Option<Vec<VrpEntry>>) -> &mut ValidationWalk {
        debug_assert!(!self.release_owns_selection());
        let job = self.validation_walk.get_or_insert_with(Box::default);
        let scan = if delta.is_some() {
            &mut job.ranges
        } else {
            &mut job.sweep
        };
        scan.reset(0);
        scan.delta = delta;
        scan.ready = IntoIter::default();
        scan.sources.clear();
        scan.sources.extend(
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
        let job = self.begin_validation(None);
        debug_assert!(job.aspa.is_none());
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
        let job = self.begin_validation(delta);
        debug_assert!(job.vrp.is_none());
        job.vrp = Some(Publication::new(admission));
        job.routes = 0;
        if job.ranges.delta.is_none()
            && let Some(aspa) = &mut job.aspa
        {
            // Restart the sample, not the number of changes already published.
            aspa.scanned = 0;
            aspa.revalidated = 0;
            aspa.invalid = AspaInvalidHopSummary::default();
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
            counts = self.publish_validation_page();
        }
        counts
    }

    pub(super) fn refresh_validation_prefix(&mut self, prefix: &Prefix) {
        let mut job = self.validation_walk.take().expect("validation pending");
        self.refresh_prefix(
            &mut job,
            prefix,
            self.route_page_table_version,
            true,
            true,
            false,
        );
        self.validation_walk = Some(job);
    }

    fn refresh_prefix(
        &mut self,
        job: &mut ValidationWalk,
        prefix: &Prefix,
        stamp: Option<RoutePageVersion>,
        validate_vrp: bool,
        validate_aspa: bool,
        sample_aspa: bool,
    ) -> bool {
        let table = if validate_vrp {
            job.vrp.as_ref().and(self.vrp_table.as_deref())
        } else {
            None
        };
        #[cfg(test)]
        if validate_aspa && job.aspa.is_some() {
            ASPA_PREFIX_REFRESHES.set(ASPA_PREFIX_REFRESHES.get() + 1);
        }
        let mut changed = 0;
        let mut aspa_changed = 0;
        let mut visited_routes = 0_u64;
        for peer in self.unicast_prefix_peers.peers(prefix) {
            let Some(rib) = self.ribs.get_mut(&peer) else {
                continue;
            };
            let before = changed + aspa_changed;
            let visited = rib.revalidate_prefix(
                prefix,
                |route| {
                    let state = table.map_or(route.validation_state, |t| {
                        #[cfg(test)]
                        VALIDATION_WORK.set((VALIDATION_WORK.get().0 + 1, VALIDATION_WORK.get().1));
                        validate_route_rpki(route, t, self.local_as)
                    });
                    let aspa = if validate_aspa {
                        job.aspa.as_mut().map_or(route.aspa_state, |a| {
                            a.verdict(route, self.aspa_table.as_deref().unwrap(), sample_aspa)
                        })
                    } else {
                        route.aspa_state
                    };
                    aspa_changed += u64::from(route.aspa_state != aspa);
                    (state, aspa)
                },
                |_| changed += 1,
            );
            job.routes += visited;
            visited_routes = visited_routes.saturating_add(visited);
            if changed + aspa_changed != before {
                rib.last_unicast_write = stamp;
            }
        }
        if let Some(vrp) = &mut job.vrp {
            vrp.changed += changed;
            vrp.affected += usize::from(changed != 0);
            if validate_vrp {
                vrp.revalidated = vrp.revalidated.saturating_add(visited_routes);
            }
        }
        if let Some(aspa) = &mut job.aspa {
            aspa.publication.changed += aspa_changed;
            aspa.publication.affected += usize::from(aspa_changed != 0);
        }
        changed + aspa_changed != 0
    }

    pub(super) fn validation_walk_runnable(&self) -> bool {
        if self.accepted_reload_build() || !self.pending_route_batches.is_empty() {
            return false;
        }
        self.validation_walk.is_some()
            || (!self.release_owns_selection()
                && self
                    .waiting_validation
                    .front()
                    .is_some_and(|cache| !self.validation_open(cache)))
    }

    pub(super) fn advance_validation_walk(&mut self) -> bool {
        if (self.validation_walk.is_none() && self.waiting_validation.is_empty())
            || self.accepted_reload_build()
            || !self.pending_route_batches.is_empty()
        {
            return false;
        }
        if !self.release_owns_selection()
            && self
                .waiting_validation
                .front()
                .is_some_and(|cache| !self.validation_open(cache))
            && let Some(cache) = self.waiting_validation.pop_front()
        {
            self.handle_update(cache);
            return true;
        }
        if self.validation_walk.is_none() {
            return false;
        }
        self.publish_validation_page();
        true
    }

    fn publish_validation_page(&mut self) -> (u64, u64) {
        let mut job = self.validation_walk.take().expect("validation pending");
        let ranges = job.ranges.pending();
        let scan = if ranges {
            job.ranges.discover(self, None);
            &mut job.ranges
        } else {
            job.sweep.discover(self, job.aspa.as_mut());
            &mut job.sweep
        };
        // Discovery bounds slots and holes. Independently charge the live
        // paths at publication, finishing the last exact key atomically.
        let mut keys = std::mem::take(&mut scan.ready);
        let mut stamp = self.route_page_table_version;
        Self::advance_route_page_version(&mut stamp);
        let mut affected = HashSet::new();
        let validate_vrp = ranges || (job.vrp.is_some() && job.ranges.delta.is_none());
        let validate_aspa = job.aspa.is_some();
        let before = job.routes;
        for key in keys.by_ref() {
            if self.refresh_prefix(
                &mut job,
                &key,
                stamp,
                validate_vrp,
                validate_aspa,
                validate_aspa,
            ) {
                affected.insert(key);
            }
            if job.routes - before >= REGISTRATION_PAGE_SIZE as u64 {
                break;
            }
        }
        if ranges {
            job.ranges.ready = keys;
        } else {
            job.sweep.ready = keys;
        }
        let more = job.ranges.pending() || job.sweep.pending();
        let counts = (job.routes, job.vrp.as_ref().map_or(0, |v| v.changed));
        let changed = (!affected.is_empty()).then(|| {
            self.advance_all_route_pages_except_flowspec();
            self.recompute_best(&affected)
        });
        // Only intermediate pages need the hold. On the terminal page a
        // touched condition can apply before this same fanout as usual.
        if more {
            job.publishing_page = changed.is_some();
            self.validation_walk = Some(job);
            if let Some(changed) = changed {
                self.distribute_changes(&changed, &affected);
                self.validation_walk.as_mut().unwrap().publishing_page = false;
            }
            return counts;
        }
        if let Some(changed) = changed {
            self.distribute_changes(&changed, &affected);
        }
        self.finish_validation_conditions();
        if let Some(vrp) = &job.vrp {
            tracing::info!(
                vrps = self.vrp_table.as_ref().unwrap().len(),
                mode = if job.ranges.delta.is_some() {
                    "delta"
                } else {
                    "full"
                },
                // Only paths actually checked against the pending VRP
                // snapshot count; ASPA-only sweep visits do not.
                routes_revalidated = vrp.revalidated,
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
