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
use std::ops::Bound::{self, Excluded, Unbounded};
use std::time::Duration;

use rustbgpd_api::proto::VrfState;
use rustbgpd_evpn_linux::linux::srv6::{Mode, Route};
use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, VpnPrefix};
use tokio::time::Instant;

use super::receipt::Receipts;
use super::{Linux, Prefix, Rib, SID_METRIC, Vrf, receipt::EncapBook};
use crate::config::{ResolvedSrv6, Srv6Encapsulation, srv6_import::ImportPolicy};
use rustbgpd_evpn_linux::{DataplaneError, linux::srv6::EncapState};

const PAGE: usize = 256;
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

    async fn reachable(&mut self, sid: Ipv6Addr) -> Result<bool, DataplaneError> {
        self.io.reachable(sid).await
    }
}
// The initial empty Loc-RIB precedes session establishment. An empty scan
// is not an EOR. Keep unmatched restart rows for a bounded replay interval.
const REPLAY: Duration = Duration::from_secs(30);

pub(super) struct Imports {
    feed: feed::Feed,
    drift: drift::Drift,
    tables: BTreeMap<u32, Table>,
}

impl Imports {
    pub async fn start(
        config: ResolvedSrv6,
        rib: &Rib,
        dataplane: &super::LinuxDataplane,
    ) -> Result<Option<Self>, String> {
        let mode = match config.encapsulation {
            Srv6Encapsulation::Reduced => Mode::EncapRed,
            Srv6Encapsulation::Full => Mode::Encap,
        };
        let tables: BTreeMap<_, _> = config
            .vrfs
            .iter()
            .enumerate()
            .filter(|(_, v)| !v.import_route_targets.is_empty())
            .map(|(i, v)| (v.table_id, Table::new(i, v.table_id, mode)))
            .collect();
        if tables.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            drift: drift::Drift::new(dataplane.encap_events(SID_METRIC, tables.keys().copied())),
            feed: feed::Feed::subscribe(rib, ImportPolicy::new(config)).await?,
            tables,
        }))
    }

    pub async fn tick(
        &mut self,
        kernel: &mut Linux,
        vrfs: &mut [Vrf],
        stop: &super::CancellationToken,
    ) -> Result<(), String> {
        self.drift.poll(&mut self.tables);
        for table in self.tables.values_mut() {
            if stop.is_cancelled() {
                break;
            }
            let vrf = &mut vrfs[table.index];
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
        for table in self.tables.values_mut() {
            if stop.is_cancelled() {
                break;
            }
            if !table.busy() {
                continue;
            }
            table.probe_page(kernel, stop).await;
            if stop.is_cancelled() {
                break;
            }
            table.queue_page();
            let vrf = &mut vrfs[table.index];
            table.flush(kernel, Some(vrf), Some(stop)).await;
            table.publish(&mut vrf.status);
        }
        tokio::task::yield_now().await;
        Ok(())
    }

    pub async fn drain(&mut self, kernel: &mut Linux) -> Result<(), String> {
        let mut errors = Vec::new();
        for table in self.tables.values_mut() {
            table.pending.clear();
            table.retry.clear();
            table.sweep();
            while table.scan.is_some() {
                table.queue_page();
                table.flush(kernel, None, None).await;
            }
            if table.counts.installed_routes != 0 {
                errors.push(format!(
                    "table {}: {} imports not removed",
                    table.id, table.counts.installed_routes
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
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
    users: usize,
    // Unknown until the first lookup succeeds. A failed one never clears it.
    up: Option<bool>,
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
}

struct Table {
    index: usize,
    id: u32,
    mode: Mode,
    binding: Option<(u32, u32)>,
    source_ok: Option<bool>,
    retry_state: RetryState,
    book: Option<EncapBook>,
    replay: Option<Instant>,
    shadow_read: crate::kernel_route_notify::absence::Retry,
    notice: Option<String>,
    entries: BTreeMap<VpnPrefix, Entry>,
    endpoints: BTreeMap<Ipv6Addr, Endpoint>,
    pending: BTreeSet<VpnPrefix>,
    retry: BTreeSet<VpnPrefix>,
    // New rows whose write got no answer. They keep their slots, next to the
    // slots of the rows they replace, until a read shows which row exists.
    unanswered: BTreeMap<VpnPrefix, Installed>,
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
        let mut book = EncapBook::open(&kernel.receipts, self.id, vrf_index)?;
        if book.has_slots() {
            let rows = kernel
                .io
                .encap_snapshot(self.id)
                .await
                .map_err(|e| e.to_string())?;
            for (row, slot) in book
                .recover(rows.rows(), rows.has_ambiguity(SID_METRIC))
                .await?
            {
                self.adopt(row, slot, vrf_index);
            }
            self.replay = Some(Instant::now() + REPLAY);
        }
        self.book = Some(book);
        Ok(())
    }
    fn new(index: usize, id: u32, mode: Mode) -> Self {
        Self {
            index,
            id,
            mode,
            binding: None,
            source_ok: None,
            retry_state: RetryState::Clean,
            book: None,
            replay: None,
            shadow_read: crate::kernel_route_notify::absence::Retry::default(),
            notice: None,
            entries: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            pending: BTreeSet::new(),
            retry: BTreeSet::new(),
            unanswered: BTreeMap::new(),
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
    }
    fn select(&mut self, p: VpnPrefix, sid: Option<Ipv6Addr>, rejected: Vec<&'static str>) {
        let entry = self.entries.entry(p).or_default();
        entry.survivor = false;
        if entry.sid != sid {
            if let Some(old) = entry.sid {
                self.counts.imported_routes -= 1;
                let endpoint = self.endpoints.get_mut(&old).expect("referenced endpoint");
                endpoint.users -= 1;
                if endpoint.users == 0 {
                    self.endpoints.remove(&old);
                }
            }
            if let Some(new) = sid {
                self.endpoints.entry(new).or_default().users += 1;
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
        self.pending.insert(p);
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
        self.scan.is_some() || self.probe.is_some() || !self.pending.is_empty()
    }
    fn queue_page(&mut self) {
        if !self.pending.is_empty() {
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
            if self.pending.len() == PAGE {
                scan.after = Excluded(*self.pending.last().expect("full page"));
            } else if std::mem::take(&mut scan.again) {
                scan.after = Unbounded;
            } else {
                self.scan = None;
            }
        }
    }
    async fn probe_page(&mut self, io: &mut impl write::KernelIo, stop: &super::CancellationToken) {
        let Some(after) = self.probe else { return };
        let mut seen = 0;
        let mut changed = false;
        for (&sid, state) in self.endpoints.range_mut((after, Unbounded)).take(PAGE) {
            if stop.is_cancelled() {
                break;
            }
            if let Ok(up) = io.reachable(sid).await {
                changed |= state.up != Some(up);
                state.up = Some(up);
            }
            seen += 1;
            self.probe = Some(Excluded(sid));
        }
        if seen < PAGE {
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
        .any(|t| !t.pending.is_empty() || t.scan.is_some())
}

// Never admit a second feed page while the first page is queued. Retry
// passes are different: poll the feed before promoting the failed keys,
// even if a single verification already took longer than a probe period.
async fn next_page<T>(
    tables: &BTreeMap<u32, Table>,
    feed: impl Future<Output = Result<T, String>>,
) -> Result<Option<T>, String> {
    if backlogged(tables) {
        return Ok(None);
    }
    tokio::select! {
        biased;
        page = feed => page.map(Some),
        () = std::future::ready(()), if tables.values().any(|t| t.probe.is_some() || t.retry_state == RetryState::Due) => Ok(None),
    }
}
