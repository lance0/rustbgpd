//! Install the snapshot, then publish complete exact prefixes. A new or
//! replaced route already uses that snapshot; first touch brings its rivals
//! current before ranking. No route references survive an actor turn.

mod next_hops;
pub(super) use next_hops::Tracking;
pub use next_hops::{NEXT_HOP_EXPIRY, NextHopUsage, NextHopVerdicts};

use std::collections::HashSet;
use std::collections::hash_set::IntoIter;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

#[cfg(test)]
use rustbgpd_rpki::VrpTable;
use rustbgpd_rpki::{AspaTable, AspaTableUpdate, RpkiTableUpdate, ValidationTableUpdate, VrpEntry};
use rustbgpd_wire::{AspaValidation, Prefix, VpnRouteKey};
use tokio::sync::OwnedSemaphorePermit;

use super::flowspec_validation::prefix_covers;
use super::helpers::{
    AspaInvalidHopSummary, gauge_val, validate_route_aspa_detailed, validate_route_rpki,
    vrp_covering_prefix,
};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::{PeerId, RibManager, RibUpdate, RoutePageVersion, intake};
use crate::fast_hash::FastSet;
use crate::loc_rib::{REGISTRATION_PAGE_SIZE, registration_page_rows};
use crate::route::{AspaContextId, AspaContexts, Route, VpnRibRouteKey};

/// Lookups of one VPN destination in sources that may not have it.
pub(super) const EMPTY_PROBES_PER_PAGE: usize = 8 * REGISTRATION_PAGE_SIZE;

#[cfg(test)]
thread_local! {
    // Actual RPKI lookups and ASPA filter visits, including first touch.
    pub(super) static VALIDATION_WORK: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
    // Exact prefixes whose paths the ASPA pass refreshes.
    pub(super) static ASPA_PREFIX_REFRESHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

struct Publication {
    started: Instant,
    changed: u64,
    affected: usize,
    revalidated: u64,
}

impl Publication {
    fn new() -> Self {
        Self {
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
    /// Looked up for every AS of every route, so not in the published set's
    /// default hasher.
    customers: Option<FastSet<u32>>,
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

    // Only the fixed slot sweep contributes to the diagnostic sample.
    // A busy prefix can be touched arbitrarily often between pages.
    fn verdict(&mut self, route: &Route, table: &AspaTable, sample: bool) -> AspaValidation {
        #[cfg(test)]
        VALIDATION_WORK.set((VALIDATION_WORK.get().0, VALIDATION_WORK.get().1 + 1));
        self.scanned += u64::from(sample);
        if !self.path_affected(route) {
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

/// The walk of one update. A second update waits until it ends.
#[derive(Default)]
pub(super) struct ValidationWalk {
    /// Kept until the last page is published.
    _admission: Option<OwnedSemaphorePermit>,
    /// True only inside an intermediate page's synchronous distribution,
    /// never for ordinary route changes admitted between pages.
    pub(super) publishing_page: bool,
    vrp: Option<Publication>,
    aspa: Option<AspaScan>,
    ranges: Discovery,
    sweep: Discovery,
    /// Present for a reachability pass only. The unicast half uses sweep.
    vpn: Option<Box<Discovery<VpnRouteKey>>>,
    routes: u64,
}

struct Discovery<K = Prefix> {
    sources: Vec<(PeerId, usize)>,
    ready: IntoIter<K>,
    delta: Option<Vec<VrpEntry>>,
    entry: usize,
    after: Option<Prefix>,
    visited: usize,
    slot: usize,
}

impl<K> Default for Discovery<K> {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            ready: IntoIter::default(),
            delta: None,
            entry: 0,
            after: None,
            visited: 0,
            slot: 0,
        }
    }
}

impl<K: std::hash::Hash + Eq> Discovery<K> {
    fn pending(&self) -> bool {
        !self.sources.is_empty() || self.ready.len() != 0
    }

    /// A changed path can be on any source, including a non-representative
    /// Add-Path sibling. Charge holes, vanished sources and duplicate keys.
    fn mismatches(
        &mut self,
        manager: &RibManager,
        mut changed: impl FnMut(&crate::adj_rib_in::AdjRibIn, usize) -> Option<K>,
    ) {
        if self.ready.len() != 0 {
            return;
        }
        let mut budget = registration_page_rows();
        let mut keys = HashSet::new();
        while budget != 0
            && let Some(&(peer, end)) = self.sources.last()
        {
            if let Some(rib) = manager.ribs.get(&peer)
                && self.slot < end
            {
                let stop = end.min(self.slot + budget);
                budget -= stop - self.slot;
                keys.extend((self.slot..stop).filter_map(|slot| changed(rib, slot)));
                self.slot = stop;
            } else {
                budget -= 1;
                self.sources.pop();
                self.slot = 0;
            }
        }
        self.ready = keys.into_iter();
    }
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

    fn reset(&mut self, entry: usize) {
        self.entry = entry;
        self.after = None;
        self.visited = 0;
        self.slot = 0;
    }

    fn discover(&mut self, manager: &RibManager, mut aspa: Option<&mut AspaScan>, full_vrp: bool) {
        if self.ready.len() != 0 {
            return;
        }
        if !full_vrp && let Some(aspa) = aspa.as_mut() {
            let table = manager.aspa_table.as_deref().expect("installed ASPA table");
            self.mismatches(manager, |rib, slot| {
                let r = rib.unicast_slot(slot)?;
                (aspa.verdict(r, table, true) != r.aspa_state).then_some(r.prefix)
            });
            return;
        }
        let mut keys = HashSet::new();
        let mut budget = registration_page_rows();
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
                    let table = manager.aspa_table.as_deref().expect("installed ASPA table");
                    aspa.verdict(route, table, true);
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
    /// A change of the validation tables waits for an older one, waiting or
    /// under way, and for a startup release.
    pub(super) fn validation_waits(&self, update: &RibUpdate) -> bool {
        matches!(
            intake::operation(update),
            RibUpdate::ValidationTables { .. } | RibUpdate::NextHopSnapshot { .. }
        ) && (self.release_owns_selection()
            || self.validation_walk.is_some()
            || self.waiting_validation.is_some())
    }

    pub(super) fn start_next_hop_walk(&mut self, down: Arc<HashSet<IpAddr>>) {
        debug_assert!(!self.release_owns_selection() && self.validation_walk.is_none());
        if self.down_next_hops.is_none() && down.is_empty() {
            return;
        }
        self.down_next_hops = Some(down);
        let mut job = Box::<ValidationWalk>::default();
        let mut vpn = Box::<Discovery<VpnRouteKey>>::default();
        self.next_hop_frontier(&mut job.sweep, &mut vpn);
        job.vpn = Some(vpn);
        self.validation_walk = Some(job);
        self.publish_validation_page();
    }

    fn next_hop_frontier<U, V>(&self, unicast: &mut Discovery<U>, vpn: &mut Discovery<V>) {
        for (&peer, rib) in &self.ribs {
            if !rib.is_empty() {
                unicast.sources.push((peer, rib.unicast_slot_count()));
            }
            if rib.vpn_len() != 0 {
                vpn.sources.push((peer, rib.vpn_slot_count()));
            }
        }
    }

    pub(super) fn refreshing_next_hops(&self) -> bool {
        self.validation_walk
            .as_ref()
            .is_some_and(|walk| walk.vpn.is_some())
    }

    pub(super) fn refresh_vpn_hops(&mut self, key: &VpnRouteKey) -> (u64, bool) {
        let down = self
            .down_next_hops
            .as_deref()
            .expect("installed next-hop snapshot");
        let mut visited = 0;
        let mut changed = false;
        for rib in self.ribs.values_mut() {
            #[cfg(test)]
            super::record_work("next_hop_vpn_sources", 1);
            if rib.vpn_len() == 0 {
                continue;
            }
            rib.refresh_vpn_hops(key, |r| {
                visited += 1;
                let bit = super::next_hop_down(down, r.origin_type, r.next_hop);
                changed |= r.status.next_hop_down() != bit;
                r.status.set_next_hop_down(bit);
            });
        }
        (visited, changed)
    }

    /// Install every table that changed, then publish the first page. Both
    /// tables of one update go in before any route is judged: a page between
    /// them would judge routes with a pair that never existed.
    pub(super) fn start_validation_walk(
        &mut self,
        update: ValidationTableUpdate,
        admission: Option<OwnedSemaphorePermit>,
    ) -> (u64, u64) {
        debug_assert!(!self.release_owns_selection() && self.validation_walk.is_none());
        // The bounds of this moment: a source that joins later, or a route
        // past them, is judged with the new tables when it arrives.
        let sources: Vec<_> = self
            .ribs
            .iter()
            .filter(|(_, r)| !r.is_empty())
            .map(|(&p, r)| (p, r.unicast_slot_count()))
            .collect();
        let mut job = Box::new(ValidationWalk {
            _admission: admission,
            ..ValidationWalk::default()
        });
        if let Some(RpkiTableUpdate { table, delta, .. }) = update.vrps {
            self.metrics
                .set_rpki_vrp_count("ipv4", gauge_val(table.v4_count()));
            self.metrics
                .set_rpki_vrp_count("ipv6", gauge_val(table.v6_count()));
            // The first snapshot has no baseline for an incremental walk.
            job.ranges.delta = self.vrp_table.replace(table).and(delta);
            if job.ranges.delta.is_some() {
                job.ranges.sources.clone_from(&sources);
            } else {
                job.sweep.sources.clone_from(&sources);
            }
            job.vrp = Some(Publication::new());
        }
        if let Some(AspaTableUpdate {
            table,
            changed_customer_asns,
            ..
        }) = update.aspas
        {
            self.metrics.set_aspa_records(gauge_val(table.len()));
            job.aspa = Some(AspaScan {
                publication: Publication::new(),
                customers: self
                    .aspa_table
                    .replace(table)
                    .and(changed_customer_asns)
                    .map(|changed| changed.into_iter().collect()),
                contexts: AspaContextId::snapshot(),
                scanned: 0,
                revalidated: 0,
                invalid: AspaInvalidHopSummary::default(),
            });
            job.sweep.sources = sources;
        }
        self.validation_walk = Some(job);
        self.publish_validation_page()
    }

    #[cfg(test)]
    pub(super) fn start_aspa_walk(
        &mut self,
        table: Arc<AspaTable>,
        changed_customer_asns: Option<HashSet<u32>>,
        admission: Option<OwnedSemaphorePermit>,
    ) {
        let update = AspaTableUpdate::new(table, changed_customer_asns);
        self.start_validation_walk(update.into(), admission);
    }

    #[cfg(test)]
    pub(super) fn handle_aspa_cache_update(
        &mut self,
        table: Arc<AspaTable>,
        delta: Option<HashSet<u32>>,
    ) {
        self.start_aspa_walk(table, delta, None);
        while self.advance_validation_walk() {}
    }

    #[cfg(test)]
    pub(super) fn start_vrp_walk(
        &mut self,
        table: Arc<VrpTable>,
        delta: Option<Vec<VrpEntry>>,
        admission: Option<OwnedSemaphorePermit>,
    ) -> (u64, u64) {
        self.start_validation_walk(RpkiTableUpdate::new(table, delta).into(), admission)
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
        self.refresh_prefix(&mut job, prefix, self.route_page_table_version, true);
        self.validation_walk = Some(job);
    }

    fn refresh_prefix(
        &mut self,
        job: &mut ValidationWalk,
        prefix: &Prefix,
        stamp: Option<RoutePageVersion>,
        validate_vrp: bool,
    ) -> bool {
        let table = if validate_vrp {
            job.vrp.as_ref().and(self.vrp_table.as_deref())
        } else {
            None
        };
        #[cfg(test)]
        if job.aspa.is_some() {
            ASPA_PREFIX_REFRESHES.set(ASPA_PREFIX_REFRESHES.get() + 1);
        }
        let mut changed = 0;
        let mut other_changed = 0;
        let down = job.vpn.as_ref().and(self.down_next_hops.as_deref());
        let mut visited_routes = 0_u64;
        for peer in self.unicast_prefix_peers.peers(prefix) {
            let Some(rib) = self.ribs.get_mut(&peer) else {
                continue;
            };
            let before = changed + other_changed;
            let visited = rib.revalidate_prefix(
                prefix,
                |route| {
                    if let Some(down) = down {
                        let bit = super::next_hop_down(down, route.origin_type, route.next_hop);
                        other_changed += u64::from(route.status.next_hop_down() != bit);
                        route.status.set_next_hop_down(bit);
                    }
                    let state = table.map_or(route.validation_state, |t| {
                        #[cfg(test)]
                        VALIDATION_WORK.set((VALIDATION_WORK.get().0 + 1, VALIDATION_WORK.get().1));
                        validate_route_rpki(route, t, self.local_as)
                    });
                    // A VRP delta may reach this prefix before the sweep.
                    // Bring both verdicts current, but sample only in discovery.
                    let aspa = job.aspa.as_mut().map_or(route.aspa_state, |a| {
                        a.verdict(route, self.aspa_table.as_deref().unwrap(), false)
                    });
                    other_changed += u64::from(route.aspa_state != aspa);
                    (state, aspa)
                },
                |_| changed += 1,
            );
            job.routes += visited;
            visited_routes = visited_routes.saturating_add(visited);
            if changed + other_changed != before {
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
            aspa.publication.changed += other_changed;
            aspa.publication.affected += usize::from(other_changed != 0);
        }
        changed + other_changed != 0
    }

    pub(super) fn validation_walk_runnable(&self) -> bool {
        !self.accepted_reload_build()
            && self.pending_route_batches.is_empty()
            && (self.validation_walk.is_some()
                || self.waiting_validation.is_some() && !self.release_owns_selection()
                || self.next_hop_tracking.as_ref().is_some_and(|t| t.due()))
    }

    pub(super) fn advance_validation_walk(&mut self) -> bool {
        if !self.validation_walk_runnable() {
            return false;
        }
        if self.validation_walk.is_some() {
            self.publish_validation_page();
        } else if !self.release_owns_selection()
            && let Some(update) = self.waiting_validation.take()
        {
            self.handle_update(*update);
        } else {
            return self.advance_tracking();
        }
        true
    }

    fn publish_validation_page(&mut self) -> (u64, u64) {
        let job = self.validation_walk.take().expect("validation pending");
        let hops = job.vpn.is_some();
        let result = if hops && !job.sweep.pending() {
            self.publish_vpn_page(job)
        } else {
            self.publish_unicast_page(job)
        };
        if hops
            && self.validation_walk.is_none()
            && let Some(tracking) = self.next_hop_tracking.as_mut()
        {
            tracking.finished();
        }
        result
    }

    fn publish_vpn_page(&mut self, mut job: Box<ValidationWalk>) -> (u64, u64) {
        let vpn = job.vpn.as_mut().expect("VPN discovery pending");
        let down = self
            .down_next_hops
            .as_deref()
            .expect("installed next-hop snapshot");
        vpn.mismatches(self, |rib, slot| {
            let r = rib.vpn_slot(slot)?;
            (r.status.next_hop_down() != super::next_hop_down(down, r.origin_type, r.next_hop))
                .then(|| r.nlri.key())
        });
        let mut affected = HashSet::new();
        // A sparse key still probes every source. Charge that loop as
        // well as the live siblings and the departure receiver budget.
        // An empty probe costs far less than a route, and a narrow page
        // sends every client as many UPDATEs as there are pages.
        // Finish one destination atomically even if it exceeds a page.
        let width = self
            .vpn_departure_page_rows()
            .min((EMPTY_PROBES_PER_PAGE / self.ribs.len().max(1)).max(1));
        let before = job.routes;
        for key in vpn.ready.by_ref().take(width) {
            let (visited, changed) = self.refresh_vpn_hops(&key);
            job.routes += visited;
            if changed {
                affected.insert(VpnRibRouteKey {
                    nlri_key: key,
                    path_id: 0,
                });
            }
            if job.routes - before >= registration_page_rows() as u64 {
                break;
            }
        }
        let result = (job.routes, 0);
        if !affected.is_empty() {
            self.advance_all_route_pages_except_flowspec();
            self.recompute_vpn_keys(&affected);
        }
        if vpn.pending() {
            self.validation_walk = Some(job);
        } else {
            self.finish_validation_conditions();
        }
        result
    }

    fn publish_unicast_page(&mut self, mut job: Box<ValidationWalk>) -> (u64, u64) {
        let ranges = job.ranges.pending();
        let full_vrp = job.vrp.is_some() && job.ranges.delta.is_none();
        let scan = if ranges {
            job.ranges.discover(self, None, false);
            &mut job.ranges
        } else {
            if job.vpn.is_some() {
                let down = self
                    .down_next_hops
                    .as_deref()
                    .expect("installed next-hop snapshot");
                job.sweep.mismatches(self, |rib, slot| {
                    let r = rib.unicast_slot(slot)?;
                    (r.status.next_hop_down()
                        != super::next_hop_down(down, r.origin_type, r.next_hop))
                    .then_some(r.prefix)
                });
            } else {
                job.sweep.discover(self, job.aspa.as_mut(), full_vrp);
            }
            &mut job.sweep
        };
        // Discovery bounds slots and holes. Independently charge the live
        // paths at publication, finishing the last exact key atomically.
        let mut keys = std::mem::take(&mut scan.ready);
        let mut stamp = self.route_page_table_version;
        Self::advance_route_page_version(&mut stamp);
        let mut affected = HashSet::new();
        let before = job.routes;
        for key in keys.by_ref() {
            if self.refresh_prefix(&mut job, &key, stamp, ranges || full_vrp) {
                affected.insert(key);
            }
            if job.routes - before >= registration_page_rows() as u64 {
                break;
            }
        }
        if ranges {
            job.ranges.ready = keys;
        } else {
            job.sweep.ready = keys;
        }
        let more = job.ranges.pending()
            || job.sweep.pending()
            || job.vpn.as_deref().is_some_and(Discovery::pending);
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
