//! One import consumer, running inside the local SID owner. The broadcast
//! bounds pending RIB changes. Never fetch the next page while kernel writes
//! from the previous page are outstanding.
mod drift;
mod feed;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod timeout;
mod write;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::ops::{
    Bound::{self, Excluded, Unbounded},
    RangeInclusive,
};
use std::time::Duration;

use rustbgpd_api::proto::VrfState;
use rustbgpd_evpn::RouteTarget;
use rustbgpd_evpn_linux::DataplaneError;
use rustbgpd_evpn_linux::linux::srv6::{EncapChange, EncapState, Mode, Route, SidPath, v6_range};
use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, VpnPrefix};
use tokio::time::Instant;

use super::{
    Linux, Prefix, Rib, SID_METRIC, Vrf,
    receipt::{EncapBook, Receipts},
};
use crate::config::{ResolvedSrv6, Srv6Encapsulation, srv6_import::ImportPolicy};

pub(super) const PAGE: usize = 256;
// Bound one turn's sequential proof and probe reads so failed lookups cannot
// hold the owner for a whole page of kernel timeouts.
pub(super) const READ_BUDGET: Duration = Duration::from_secs(1);
// The initial empty Loc-RIB precedes session establishment. An empty scan
// is not an EOR. Keep unmatched restart rows for a bounded replay interval.
const REPLAY: Duration = Duration::from_secs(30);

pub(super) struct Imports {
    feed: feed::Feed,
    drift: drift::Drift,
    tables: BTreeMap<u32, Table>,
    import_key: ImportKey,
    after_table: Bound<u32>,
}

#[derive(Clone, PartialEq, Eq)]
struct ImportKey {
    source: Option<Ipv6Addr>,
    // Sorted. A received SID inside one of these is rejected.
    locators: Vec<Ipv6Prefix>,
    targets: BTreeMap<u32, Vec<RouteTarget>>,
}

fn import_key(plan: &ResolvedSrv6) -> ImportKey {
    let mut targets = BTreeMap::new();
    for vrf in &plan.vrfs {
        if vrf.import_route_targets.is_empty() {
            continue;
        }
        let mut routes = vrf.import_route_targets.clone();
        routes.sort_unstable();
        routes.dedup();
        targets.insert(vrf.table_id, routes);
    }
    let mut locators: Vec<_> = plan.locators.iter().map(|l| l.prefix).collect();
    locators.sort_unstable();
    ImportKey {
        source: plan.source_address,
        locators,
        targets,
    }
}

fn mode_of(encapsulation: Srv6Encapsulation) -> Mode {
    match encapsulation {
        Srv6Encapsulation::Reduced => Mode::EncapRed,
        Srv6Encapsulation::Full => Mode::Encap,
    }
}

fn tables_for(plan: &ResolvedSrv6) -> BTreeMap<u32, Table> {
    let mode = mode_of(plan.encapsulation);
    plan.vrfs
        .iter()
        .enumerate()
        .filter(|(_, vrf)| !vrf.import_route_targets.is_empty())
        .map(|(index, vrf)| (vrf.table_id, Table::new(index, vrf.table_id, mode)))
        .collect()
}

fn desired_tables(plan: &ResolvedSrv6) -> BTreeMap<u32, usize> {
    plan.vrfs
        .iter()
        .enumerate()
        .filter(|(_, vrf)| !vrf.import_route_targets.is_empty())
        .map(|(index, vrf)| (vrf.table_id, index))
        .collect()
}

trait Host: super::receipt::EncapCleanup {
    async fn flush(&mut self, table: &mut Table, stop: Option<&super::CancellationToken>);
    fn encap_events(
        &mut self,
        tables: Vec<u32>,
    ) -> tokio::sync::broadcast::Receiver<Option<EncapChange>>;
}

impl Host for Linux {
    async fn flush(&mut self, table: &mut Table, stop: Option<&super::CancellationToken>) {
        table.flush(self, None, stop).await;
    }

    fn encap_events(
        &mut self,
        tables: Vec<u32>,
    ) -> tokio::sync::broadcast::Receiver<Option<EncapChange>> {
        self.feed.encap_events(SID_METRIC, tables.into_iter())
    }
}

impl write::KernelIo for Linux {
    fn receipts(&self) -> &Receipts {
        &self.receipts
    }

    async fn encap_state(&mut self, route: &Route) -> Result<EncapState, DataplaneError> {
        self.io.encap_state(route).await
    }

    async fn encap_snapshot(
        &mut self,
        table: u32,
    ) -> Result<rustbgpd_evpn_linux::linux::srv6::EncapSnapshot, DataplaneError> {
        self.io.encap_snapshot(table).await
    }

    async fn encap_add(&mut self, route: &Route) -> Result<(), DataplaneError> {
        self.io.encap_add(route).await
    }

    async fn encap_replace_confirmed(
        &mut self,
        old: &Route,
        new: &Route,
    ) -> Result<(), DataplaneError> {
        self.io.encap_replace_confirmed(old, new).await
    }

    async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), DataplaneError> {
        self.io.encap_delete_confirmed(route).await
    }

    async fn sid_path(
        &mut self,
        sid: Ipv6Addr,
        source: Ipv6Addr,
        vrf_index: u32,
    ) -> Result<SidPath, DataplaneError> {
        self.io.sid_path(sid, source, vrf_index).await
    }
}

impl Imports {
    pub(super) fn retain_pending(
        &mut self,
        ids: &mut BTreeSet<u32>,
        old: &ResolvedSrv6,
        kept: &mut ResolvedSrv6,
    ) {
        ids.extend(self.tables.keys().copied());
        kept.vrfs = old
            .vrfs
            .iter()
            .filter(|v| ids.contains(&v.table_id))
            .cloned()
            .collect();
        for (index, vrf) in kept.vrfs.iter_mut().enumerate() {
            if let Some(table) = self.tables.get_mut(&vrf.table_id) {
                table.index = index;
            } else {
                vrf.import_route_targets.clear();
            }
        }
    }

    pub(super) async fn start(
        plan: &ResolvedSrv6,
        rib: &Rib,
        kernel: &mut Linux,
    ) -> Result<Option<Self>, String> {
        Self::start_with(plan, rib, kernel).await
    }

    async fn start_with<H: Host>(
        plan: &ResolvedSrv6,
        rib: &Rib,
        host: &mut H,
    ) -> Result<Option<Self>, String> {
        let tables = tables_for(plan);
        if tables.is_empty() {
            return Ok(None);
        }
        let import_key = import_key(plan);
        let feed = feed::Feed::subscribe(rib, ImportPolicy::new(plan.clone())).await?;
        let events = host.encap_events(tables.keys().copied().collect());
        Ok(Some(Self {
            feed,
            drift: drift::Drift::new(events),
            tables,
            import_key,
            after_table: Unbounded,
        }))
    }

    pub(super) async fn reconfigure(
        current: &mut Option<Self>,
        plan: &ResolvedSrv6,
        rib: &Rib,
        kernel: &mut Linux,
        stop: &super::CancellationToken,
        vrfs: &[Vrf],
    ) -> Result<(), String> {
        Self::reconfigure_with(current, plan, rib, kernel, Some(stop), vrfs).await
    }

    async fn reconfigure_with<H: Host>(
        current: &mut Option<Self>,
        plan: &ResolvedSrv6,
        rib: &Rib,
        host: &mut H,
        stop: Option<&super::CancellationToken>,
        vrfs: &[Vrf],
    ) -> Result<(), String> {
        let mode = mode_of(plan.encapsulation);
        let desired = desired_tables(plan);
        if current.is_none() {
            if desired.is_empty() {
                return Ok(());
            }
            *current = Self::start_with(plan, rib, host).await?;
            return Ok(());
        }
        let imports = current.as_mut().expect("checked present");
        imports.drift.poll(&mut imports.tables);
        let new_key = import_key(plan);
        let removals: Vec<u32> = imports
            .tables
            .keys()
            .copied()
            .filter(|id| !desired.contains_key(id))
            .collect();
        let mut errors = Vec::new();
        let mut removed = false;
        for id in removals {
            let result = {
                let table = imports.tables.get_mut(&id).expect("present removal");
                drain_table(table, host, stop, vrfs).await
            };
            match result {
                Ok(()) => {
                    imports.tables.remove(&id);
                    removed = true;
                }
                Err(error) => {
                    if let Some(table) = imports.tables.get_mut(&id) {
                        table.sweep();
                    }
                    errors.push(error);
                }
            }
        }
        if removed {
            let live: BTreeSet<u32> = imports.tables.keys().copied().collect();
            imports.feed.prune_tables(&live);
        }
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        if desired.is_empty() {
            debug_assert!(imports.tables.is_empty());
            *current = None;
            let _ = host.encap_events(Vec::new());
            return Ok(());
        }
        let mut added = false;
        for (&id, &index) in &desired {
            if let Some(table) = imports.tables.get_mut(&id) {
                table.index = index;
                if table.mode != mode {
                    table.mode = mode;
                    table.sweep();
                }
            } else {
                imports.tables.insert(id, Table::new(index, id, mode));
                added = true;
            }
        }
        let source_changed = imports.import_key.source != new_key.source
            || imports.import_key.locators != new_key.locators;
        let mapping_changed = desired
            .keys()
            .any(|id| imports.import_key.targets.get(id) != new_key.targets.get(id));
        // Removing tables without changing retained VRF import rules
        // updates the policy without restarting the walk; anything else
        // needs a fresh subscribed best-route walk for the new selection.
        let needs_walk = source_changed || mapping_changed || added;
        let policy_changed = imports.import_key != new_key;
        if needs_walk {
            if policy_changed {
                imports.feed.replace_policy(ImportPolicy::new(plan.clone()));
                imports.import_key = new_key;
            } else {
                imports.feed.rewalk();
            }
        } else if policy_changed {
            imports.feed.update_policy(ImportPolicy::new(plan.clone()));
            imports.import_key = new_key;
        }
        if removed || added {
            imports.drift.poll(&mut imports.tables);
            let events = host.encap_events(imports.tables.keys().copied().collect());
            imports.drift = drift::Drift::new(events);
            for table in imports.tables.values_mut() {
                table.sweep();
                table.audit();
            }
        }
        Ok(())
    }

    pub async fn tick(
        &mut self,
        kernel: &mut Linux,
        vrfs: &mut [Vrf],
        stop: &super::CancellationToken,
        live: impl Fn(u32) -> bool,
    ) -> Result<(), String> {
        self.drift.poll(&mut self.tables);
        let rules = match kernel.io.underlay_rules().await {
            Ok(rules) => Some(rules),
            Err(error) => {
                tracing::debug!(%error, "IPv6 rule read failed; keeping the last answer");
                None
            }
        };
        for table in self.tables.values_mut() {
            if stop.is_cancelled() {
                break;
            }
            table.draining = !live(table.id);
            let vrf = &mut vrfs[table.index];
            if table.draining {
                // The failed drain left a sweep behind for an undo.
                vrf.local_changes.clear();
                continue;
            }
            if let Some(rules) = &rules {
                table.set_underlay(rules.sids(vrf.next_hop, &vrf.device));
            }
            let binding = vrf.claims.first().and_then(|c| match c.route {
                Route::Local { ifindex, .. } if vrf.verified => Some((ifindex, c.vrf_index)),
                _ => None,
            });
            let mut notice = None;
            if let Some((dev, vrf_index)) = binding {
                if table.book.is_none()
                    && let Err(reason) = table.recover_book(kernel, vrf_index).await
                {
                    table.set_binding(None, None);
                    table.hold(vrf, Some(reason));
                    continue;
                }
                let source = kernel.io.check_source(vrf.next_hop, dev).await;
                notice = table.check_source((dev, vrf_index), source);
            } else {
                table.set_binding(None, None);
                // The last SID receipt is unlocked once only imports remain.
                if vrf.receipt_binding == super::ReceiptBinding::Replaced
                    && vrf.claims.is_empty()
                    && table.book.is_none()
                    && let Err(reason) = table.release_replaced(kernel, stop).await
                {
                    notice = Some(reason);
                }
            }
            table.hold(vrf, notice);
            for p in vrf.local_changes.drain(..) {
                if table.entries.contains_key(&p) {
                    table.pending.insert(p);
                }
            }
            if table.replay.is_some_and(|until| Instant::now() >= until) {
                table.replay = None;
                table.sweep();
            }
            table.schedule_retry();
            table.probe.get_or_insert(Unbounded);
            table.publish(&mut vrf.status);
        }
        Ok(())
    }

    pub async fn wait(&mut self) -> Result<Option<Vec<rustbgpd_wire::VpnRouteKey>>, String> {
        next_page(&self.tables, self.feed.next()).await
    }
    // False on a stop, which ends the walk between two queries. The owner
    // then drains and never projects again, so a half-read page is not missed.
    async fn project_page(
        &mut self,
        keys: Vec<rustbgpd_wire::VpnRouteKey>,
        rib: &Rib,
        stop: &super::CancellationToken,
    ) -> Result<bool, String> {
        tokio::select! {
            biased;
            () = stop.cancelled() => Ok(false),
            result = self.feed.apply(rib, keys, &mut self.tables) => result.map(|()| true),
        }
    }
    pub async fn advance(
        &mut self,
        keys: Option<Vec<rustbgpd_wire::VpnRouteKey>>,
        rib: &Rib,
        kernel: &mut Linux,
        vrfs: &mut [Vrf],
        stop: &super::CancellationToken,
    ) -> Result<(), String> {
        if !backlogged(&self.tables) {
            for table in self.tables.values_mut() {
                table.promote_retries();
            }
        }
        self.drift.poll(&mut self.tables);
        if let Some(keys) = keys
            && !self.project_page(keys, rib, stop).await?
        {
            return Ok(());
        }
        // A slow table must yield to the owner and resume at its successor.
        let deadline = Instant::now() + READ_BUDGET;
        let after = std::mem::replace(&mut self.after_table, Unbounded);
        for (&id, table) in self.tables.range_mut((after, Unbounded)) {
            if stop.is_cancelled() {
                break;
            }
            if !table.busy() {
                continue;
            }
            let source = vrfs[table.index].next_hop;
            table.probe_page(kernel, source, stop).await;
            if stop.is_cancelled() {
                break;
            }
            table.queue_page();
            let vrf = &mut vrfs[table.index];
            table.flush(kernel, Some(vrf), Some(stop)).await;
            table.publish(&mut vrf.status);
            if Instant::now() >= deadline {
                self.after_table = Excluded(id);
                break;
            }
        }
        tokio::task::yield_now().await;
        Ok(())
    }

    pub async fn drain(&mut self, kernel: &mut Linux, vrfs: &[Vrf]) -> Result<(), String> {
        drain_with(&mut self.tables, kernel, vrfs).await
    }
}

async fn drain_with<H: Host>(
    tables: &mut BTreeMap<u32, Table>,
    host: &mut H,
    vrfs: &[Vrf],
) -> Result<(), String> {
    let mut errors = Vec::new();
    for table in tables.values_mut() {
        if let Err(error) = drain_table(table, host, None, vrfs).await {
            errors.push(error);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

async fn drain_table<H: Host>(
    table: &mut Table,
    host: &mut H,
    stop: Option<&super::CancellationToken>,
    vrfs: &[Vrf],
) -> Result<(), String> {
    // Continue a page interrupted by the read budget before scanning again.
    table.retry.clear();
    table.sweep();
    while table.scan.is_some() || !table.pending.is_empty() {
        table.queue_page();
        host.flush(table, stop).await;
        if stop.is_some_and(super::CancellationToken::is_cancelled) {
            return Err("stopping during VRF removal".into());
        }
        // A live removal gives the owner its turn and continues at the next
        // retry. A planned stop has no retry, and its caller bounds the time.
        if stop.is_some() && !table.pending.is_empty() {
            return Err(format!(
                "table {}: {} imports waiting for a read",
                table.id,
                table.pending.len()
            ));
        }
    }
    if table.counts.installed_routes != 0 {
        return Err(format!(
            "table {}: {} imports not removed",
            table.id, table.counts.installed_routes
        ));
    }
    if !table.unanswered.is_empty() {
        return Err(format!(
            "table {}: {} imports unanswered",
            table.id,
            table.unanswered.len()
        ));
    }
    if table.book.as_ref().is_none_or(EncapBook::has_slots) {
        // Reopen the on-disk book for rows not yet recovered by the owner.
        table.book = None;
        let held = vrfs
            .get(table.index)
            .filter(|v| v.status.table_id == table.id)
            .map_or(&[][..], |v| v.claims.as_slice());
        super::receipt::drain_unbound(table.id, host, stop, held)
            .await
            .map_err(|error| format!("table {}: {error}", table.id))?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Installed {
    row: Route,
    slot: u64,
    vrf_index: u32,
}

#[derive(Default)]
struct Entry {
    sid: Option<Ipv6Addr>,
    installed: Option<Installed>,
    waiting: Option<&'static str>,
    rejected: Vec<&'static str>,
    survivor: bool,
    verify: bool,
    echo_expected: bool,
}

#[derive(Default)]
struct Endpoint {
    // Selected imports with this SID.
    users: usize,
    // Kernel rows with this SID, also those of a write without an answer. One
    // can be there before its import is selected and stay after it has gone.
    rows: usize,
    // Unknown until the first lookup with the current binding succeeds. A
    // failed one never clears it.
    path: Option<SidPath>,
    // The first lookup failed. Leave the next try to the periodic probe.
    failed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetryState {
    Clean,
    Waiting,
    Due,
}

struct Scan {
    after: Bound<VpnPrefix>,
    verify: bool,
    again: bool,
    feed_turn: bool,
}

struct Table {
    // Continue projecting VPN changes for rollback, but never write or
    // backpressure retained tables on behalf of a failed removal.
    draining: bool,
    index: usize,
    id: u32,
    mode: Mode,
    binding: Option<(u32, u32)>,
    source_ok: Option<bool>,
    // SIDs that operator rules never look up in this VRF's table. Unknown
    // until the first rule read; a failed one never clears it.
    underlay: Option<Vec<RangeInclusive<Ipv6Addr>>>,
    retry_state: RetryState,
    book: Option<EncapBook>,
    replay: Option<Instant>,
    shadow_read: crate::kernel_route_notify::absence::Retry,
    recovery_wait: Option<(Instant, String)>,
    notice: Option<String>,
    entries: BTreeMap<VpnPrefix, Entry>,
    endpoints: BTreeMap<Ipv6Addr, Endpoint>,
    pending: BTreeSet<VpnPrefix>,
    retry: BTreeSet<VpnPrefix>,
    // New rows whose write got no answer. They keep their slots, next to the
    // slots of the rows they replace, until a read shows which row exists.
    unanswered: BTreeMap<VpnPrefix, Installed>,
    // SIDs whose last row has gone since the last page.
    freed: BTreeSet<Ipv6Addr>,
    scan: Option<Scan>,
    probe: Option<Bound<Ipv6Addr>>,
    counts: VrfState,
}

fn adjust(counts: &mut BTreeMap<String, u64>, key: &'static str, add: bool) {
    if add {
        *counts.entry(key.into()).or_default() += 1;
    } else {
        let count = counts.get_mut(key).expect("counted reason");
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

impl Table {
    async fn recover_book(&mut self, kernel: &mut Linux, vrf_index: u32) -> Result<(), String> {
        if let Some((until, reason)) = &self.recovery_wait
            && Instant::now() < *until
        {
            return Err(reason.clone());
        }
        let result: Result<(), String> = async {
            let mut book = EncapBook::open(&kernel.receipts, self.id, vrf_index)?;
            if book.has_slots() {
                let rows = kernel
                    .io
                    .encap_snapshot(self.id)
                    .await
                    .map_err(|e| e.to_string())?;
                for (row, slot) in book
                    .recover(rows.rows(), rows.has_ambiguity(SID_METRIC), kernel)
                    .await?
                {
                    self.adopt(row, slot, vrf_index);
                }
                self.replay = Some(Instant::now() + REPLAY);
            }
            self.book = Some(book);
            Ok(())
        }
        .await;
        self.recovery_wait = None;
        result.map_err(|error| {
            let reason = format!("table {}: import recovery: {error}", self.id);
            self.recovery_wait = Some((
                Instant::now() + crate::kernel_route_notify::absence::BACKOFF,
                reason.clone(),
            ));
            reason
        })
    }
    // After a crash no book is open, and the replaced interface never gets
    // one. Its receipts still prove which rows this daemon installed.
    async fn release_replaced(
        &mut self,
        kernel: &mut Linux,
        stop: &super::CancellationToken,
    ) -> Result<(), String> {
        if let Some((until, reason)) = &self.recovery_wait
            && Instant::now() < *until
        {
            return Err(reason.clone());
        }
        self.recovery_wait = None;
        super::receipt::drain_unbound(self.id, kernel, Some(stop), &[])
            .await
            .map_err(|error| {
                let reason = format!("table {}: import cleanup: {error}", self.id);
                let until = Instant::now() + crate::kernel_route_notify::absence::BACKOFF;
                self.recovery_wait = Some((until, reason.clone()));
                reason
            })
    }
    fn new(index: usize, id: u32, mode: Mode) -> Self {
        Self {
            draining: false,
            index,
            id,
            mode,
            binding: None,
            source_ok: None,
            underlay: None,
            retry_state: RetryState::Clean,
            book: None,
            replay: None,
            shadow_read: crate::kernel_route_notify::absence::Retry::default(),
            recovery_wait: None,
            notice: None,
            entries: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            pending: BTreeSet::new(),
            retry: BTreeSet::new(),
            unanswered: BTreeMap::new(),
            freed: BTreeSet::new(),
            scan: None,
            probe: None,
            counts: VrfState::default(),
        }
    }
    fn publish(&self, status: &mut VrfState) {
        let c = &self.counts;
        if !status.waiting_reasons.keys().eq(c.waiting_reasons.keys())
            || !status.rejected_reasons.keys().eq(c.rejected_reasons.keys())
        {
            tracing::info!(vrf=%status.name,waiting=?c.waiting_reasons,rejected=?c.rejected_reasons,"VPN import state changed");
        }
        status.installed_routes = c.installed_routes;
        status.imported_routes = c.imported_routes;
        status.waiting_routes = c.waiting_routes;
        status.rejected_routes = c.rejected_routes;
        status.waiting_reasons.clone_from(&c.waiting_reasons);
        status.rejected_reasons.clone_from(&c.rejected_reasons);
    }
    fn adopt(&mut self, row: Route, slot: u64, vrf_index: u32) {
        let Route::Encap {
            prefix,
            len,
            metric,
            ..
        } = row
        else {
            unreachable!()
        };
        debug_assert_eq!(metric, SID_METRIC);
        let p = match prefix {
            IpAddr::V4(addr) => VpnPrefix::V4 { addr, len },
            IpAddr::V6(addr) => VpnPrefix::V6 { addr, len },
        };
        let entry = self.entries.entry(p).or_default();
        entry.installed = Some(Installed {
            row,
            slot,
            vrf_index,
        });
        entry.survivor = entry.sid.is_none();
        self.counts.installed_routes += 1;
        self.row_added(&row);
    }
    fn select(&mut self, p: VpnPrefix, sid: Option<Ipv6Addr>, rejected: Vec<&'static str>) {
        let mut changed = Vec::new();
        let entry = self.entries.entry(p).or_default();
        entry.survivor = false;
        if entry.sid != sid {
            if let Some(old) = entry.sid {
                self.counts.imported_routes -= 1;
                let endpoint = self.endpoints.get_mut(&old).expect("referenced endpoint");
                endpoint.users -= 1;
                if endpoint.users == 0 && endpoint.rows == 0 {
                    self.endpoints.remove(&old);
                    changed.push(old);
                }
            }
            if let Some(new) = sid {
                let endpoint = self.endpoints.entry(new).or_default();
                if endpoint.users == 0 {
                    changed.push(new);
                }
                endpoint.users += 1;
                self.counts.imported_routes += 1;
            }
            entry.sid = sid;
        }
        for reason in &entry.rejected {
            adjust(&mut self.counts.rejected_reasons, reason, false);
            self.counts.rejected_routes -= 1;
        }
        for reason in &rejected {
            adjust(&mut self.counts.rejected_reasons, reason, true);
            self.counts.rejected_routes += 1;
        }
        entry.rejected = rejected;
        for sid in changed {
            self.requeue_covering(sid);
        }
        let entry = &self.entries[&p];
        if self.draining
            && entry.installed.is_none()
            && entry.sid.is_none()
            && entry.rejected.is_empty()
        {
            // No flush will retire withdrawn candidates while this table is paused.
            self.pending.remove(&p);
            self.outcome(p, None, None);
            return;
        }
        self.pending.insert(p);
    }
    fn row_added(&mut self, row: &Route) {
        if let Route::Encap { sid, .. } = row {
            self.endpoints.entry(*sid).or_default().rows += 1;
        }
    }
    // Only after a read or an answer of the kernel has shown it.
    fn row_gone(&mut self, row: &Route) {
        let Route::Encap { sid, .. } = row else {
            return;
        };
        let endpoint = self.endpoints.get_mut(sid).expect("counted row");
        endpoint.rows -= 1;
        if endpoint.rows == 0 {
            if endpoint.users == 0 {
                self.endpoints.remove(sid);
            }
            self.freed.insert(*sid);
        }
    }
    // A new or unused SID can change whether these imports would hide one.
    fn requeue_covering(&mut self, sid: Ipv6Addr) {
        for len in 0..=128 {
            let addr = *v6_range(sid, len).start();
            let p = VpnPrefix::V6 { addr, len };
            if self.entries.contains_key(&p) {
                self.pending.insert(p);
            }
        }
    }
    fn set_underlay(&mut self, rules: Vec<RangeInclusive<Ipv6Addr>>) {
        if self.underlay.as_ref() != Some(&rules) {
            self.underlay = Some(rules);
            self.sweep();
        }
    }
    // Show why the table waits, and log it once rather than at every probe.
    fn hold(&mut self, vrf: &mut Vrf, notice: Option<String>) {
        if let Some(reason) = &notice {
            vrf.status.ready = false;
            vrf.status.reason.clone_from(reason);
            if self.notice != notice {
                tracing::warn!(vrf=%vrf.status.name,%reason,"SRv6 VPN imports waiting");
            }
        }
        self.notice = notice;
    }
    // Only a completed check can reject a source that worked before.
    fn check_source(
        &mut self,
        binding: (u32, u32),
        result: Result<(), DataplaneError>,
    ) -> Option<String> {
        let (source_ok, notice) = match result {
            Ok(()) => (Some(true), None),
            Err(DataplaneError::InvalidArgument(_)) => (Some(false), None),
            Err(error) => (
                if self.binding == Some(binding) {
                    self.source_ok
                } else {
                    None
                },
                Some(format!("check pending: {error}")),
            ),
        };
        self.set_binding(Some(binding), source_ok);
        notice
    }
    fn set_binding(&mut self, binding: Option<(u32, u32)>, source_ok: Option<bool>) {
        if self.binding != binding {
            // The path of a SID depends on the interface that asks for it.
            for endpoint in self.endpoints.values_mut() {
                endpoint.path = None;
                endpoint.failed = false;
            }
            self.probe = self.probe.map(|_| Unbounded);
        }
        if self.binding != binding || self.source_ok != source_ok {
            self.binding = binding;
            self.source_ok = source_ok;
            self.sweep();
        }
    }
    // A change may cover rows behind the cursor. Finish this pass and
    // coalesce such changes into one more pass. Never rewind it, or changes
    // that keep coming would hide the last rows forever.
    fn sweep(&mut self) {
        let scan = self.scan.get_or_insert(Scan {
            after: Unbounded,
            verify: false,
            again: false,
            feed_turn: false,
        });
        scan.again |= scan.after != Unbounded;
    }
    fn audit(&mut self) {
        self.sweep();
        self.scan.as_mut().expect("started").verify = true;
    }
    fn schedule_retry(&mut self) {
        self.retry_state = if self.retry.is_empty() {
            RetryState::Clean
        } else {
            RetryState::Due
        };
    }
    fn promote_retries(&mut self) {
        if self.retry_state == RetryState::Due {
            self.pending.append(&mut self.retry);
            self.retry_state = RetryState::Waiting;
        }
    }
    fn busy(&self) -> bool {
        !self.draining && (self.scan.is_some() || self.probe.is_some() || !self.pending.is_empty())
    }
    fn queue_page(&mut self) {
        if !self.pending.is_empty() {
            if let Some(scan) = &mut self.scan {
                scan.feed_turn = false;
            }
            return;
        }
        if let Some(scan) = &mut self.scan {
            self.pending.extend(
                self.entries
                    .range((scan.after, Unbounded))
                    .take(PAGE)
                    .map(|(&p, _)| p),
            );
            if scan.verify {
                for p in &self.pending {
                    self.entries.get_mut(p).expect("queued").verify = true;
                }
            }
            scan.feed_turn = true;
            if self.pending.len() == PAGE {
                scan.after = Excluded(*self.pending.last().expect("full page"));
            } else if std::mem::take(&mut scan.again) {
                scan.after = Unbounded;
            } else {
                self.scan = None;
            }
        }
    }
    async fn probe_page(
        &mut self,
        io: &mut impl write::KernelIo,
        source: Ipv6Addr,
        stop: &super::CancellationToken,
    ) {
        let Some(after) = self.probe else { return };
        let Some((_, vrf_index)) = self.binding else {
            self.probe = None;
            return;
        };
        let deadline = Instant::now() + READ_BUDGET;
        let mut seen = 0;
        let mut changed = false;
        let mut interrupted = false;
        for (&sid, state) in self.endpoints.range_mut((after, Unbounded)).take(PAGE) {
            if stop.is_cancelled() || Instant::now() >= deadline {
                interrupted = true;
                break;
            }
            let read = io.sid_path(sid, source, vrf_index);
            let Some(result) = write::read_until_stop(Some(stop), read).await else {
                interrupted = true;
                break;
            };
            if let Ok(path) = result {
                changed |= state.path != Some(path);
                state.path = Some(path);
            }
            seen += 1;
            self.probe = Some(Excluded(sid));
        }
        if !interrupted && seen < PAGE {
            self.probe = None;
        }
        if changed {
            self.sweep();
        }
    }
}

fn local(p: VpnPrefix) -> Prefix {
    match p {
        VpnPrefix::V4 { addr, len } => Prefix::V4(Ipv4Prefix::new(addr, len)),
        VpnPrefix::V6 { addr, len } => Prefix::V6(Ipv6Prefix::new(addr, len)),
    }
}
fn backlogged(tables: &BTreeMap<u32, Table>) -> bool {
    tables
        .values()
        .any(|t| !t.draining && (!t.pending.is_empty() || t.scan.is_some()))
}

// Poll the feed before promoting the failed keys,
// even if a single verification already took longer than a probe period.
async fn next_page<T>(
    tables: &BTreeMap<u32, Table>,
    feed: impl Future<Output = Result<T, String>>,
) -> Result<Option<T>, String> {
    // After a timed-out proof, give a ready withdrawal a turn. Never let
    // this exception stack more than one extra page behind pending work.
    if tables.values().any(|t| {
        !t.draining
            && ((!t.pending.is_empty()
                && (t.retry_state != RetryState::Due || t.pending.len() > PAGE))
                || t.scan.as_ref().is_some_and(|scan| !scan.feed_turn))
    }) {
        return Ok(None);
    }
    tokio::select! {
        biased;
        page = feed => page.map(Some),
        () = std::future::ready(()), if tables.values().any(|t| t.busy() || (!t.draining && t.retry_state == RetryState::Due)) => Ok(None),
    }
}
