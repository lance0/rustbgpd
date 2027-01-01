//! Reserve a page before writing. Never race a timed-out add by freeing its
//! claim: an uncertain ACK requires fresh readback, not a second add.
//! No failure here ends the owner. A failed read keeps the row, and a receipt
//! that cannot be written stops additions but not removals. Both are retried.
use super::super::receipt::Receipts;
use super::{Installed, PAGE, READ_BUDGET, RetryState, SID_METRIC, Table, Vrf, adjust, local};
use rustbgpd_evpn_linux::{
    DataplaneError,
    linux::srv6::{EncapSnapshot, EncapState, Route, SidPath, v6_range},
};
use rustbgpd_wire::VpnPrefix;
use std::net::Ipv6Addr;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(super) trait KernelIo {
    fn receipts(&self) -> &Receipts;
    async fn encap_state(&mut self, route: &Route) -> Result<EncapState, DataplaneError>;
    async fn encap_snapshot(&mut self, table: u32) -> Result<EncapSnapshot, DataplaneError>;
    async fn encap_add(&mut self, route: &Route) -> Result<(), DataplaneError>;
    async fn encap_replace_confirmed(
        &mut self,
        old: &Route,
        new: &Route,
    ) -> Result<(), DataplaneError>;
    async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), DataplaneError>;
    async fn sid_path(
        &mut self,
        sid: Ipv6Addr,
        source: Ipv6Addr,
        vrf_index: u32,
    ) -> Result<SidPath, DataplaneError>;
}

const KERNEL: &str = "kernel_error";
const RECEIPT: &str = "receipt_unavailable";
const HIDDEN: &str = "sid_hidden_by_vrf";

struct Change {
    prefix: VpnPrefix,
    old: Option<Installed>,
    new: Option<Installed>,
    waiting: Option<&'static str>,
}

impl Table {
    // Whether an IPv6 import would answer the lookup of a SID used in this
    // VRF, its own included. Decide this before the add: a lookup shows it
    // only afterwards, and the import would come and go. A SID without an
    // underlay route is not in use, or a bad route could push out a good one.
    // One that a kernel row still has is in use, whatever is selected now.
    fn hides_a_sid(&self, p: VpnPrefix, own: Ipv6Addr) -> Option<bool> {
        let VpnPrefix::V6 { addr, len } = p else {
            return Some(false);
        };
        let covers = v6_range(addr, len);
        let rules = self.underlay.as_ref();
        let exposed = |sid| rules.map(|rules| !rules.iter().any(|range| range.contains(sid)));
        let mut hides = Some(false);
        if covers.contains(&own) {
            hides = exposed(&own);
        }
        for (sid, endpoint) in self.endpoints.range(covers) {
            if hides == Some(true) {
                break;
            }
            match (endpoint.path, exposed(sid)) {
                (_, Some(false)) => (),
                (_, Some(true)) if endpoint.rows != 0 => hides = Some(true),
                (Some(SidPath::Missing), _) if endpoint.rows == 0 => (),
                (None, _) | (_, None) => hides = None,
                (Some(_), Some(true)) => hides = Some(true),
            }
        }
        hides
    }

    pub(super) fn desired(
        &self,
        vrf: &Vrf,
        p: VpnPrefix,
    ) -> Result<Option<(Route, u32)>, &'static str> {
        let entry = &self.entries[&p];
        if vrf.announced.contains(&local(p)) {
            return Err("local_route");
        }
        let Some(sid) = entry.sid else {
            if entry.survivor && self.replay.is_some() {
                let Some((dev, vrf_index)) = self.binding else {
                    return Err("vrf_unavailable");
                };
                if self.source_ok == Some(false) {
                    return Err("source_unavailable");
                }
                let Some(installed) = entry.installed else {
                    return Ok(None);
                };
                let Route::Encap { ifindex, sid, .. } = installed.row else {
                    unreachable!()
                };
                if ifindex != dev || installed.vrf_index != vrf_index {
                    return Ok(None);
                }
                if self.hides_a_sid(p, sid) == Some(true) {
                    return Err(HIDDEN);
                }
                return Ok(Some((installed.row, installed.vrf_index)));
            }
            return Ok(None);
        };
        let Some((dev, vrf_index)) = self.binding else {
            return Err("vrf_unavailable");
        };
        let path = self.endpoints[&sid].path;
        let hides = self.hides_a_sid(p, sid);
        match path {
            Some(SidPath::Missing) => return Err("sid_unreachable"),
            Some(SidPath::Vrf) => return Err(HIDDEN),
            _ if hides == Some(true) => return Err(HIDDEN),
            _ => (),
        }
        let addr = match p {
            VpnPrefix::V4 { addr, .. } => addr.into(),
            VpnPrefix::V6 { addr, .. } => addr.into(),
        };
        let want = (
            Route::encap(addr, p.len(), self.id, sid, self.mode, dev, SID_METRIC),
            vrf_index,
        );
        let installed = entry.installed.map(|i| (i.row, i.vrf_index)) == Some(want);
        // A first interrupted source check after adoption authorizes no new
        // tunnel, but does not invalidate the exact row we just recovered.
        if !self.source_ok.unwrap_or(installed) {
            return Err("source_unavailable");
        }
        if (path.is_none() || hides.is_none()) && !installed {
            return Err("sid_check_pending");
        }
        Ok(Some(want))
    }

    pub(super) fn outcome(
        &mut self,
        p: VpnPrefix,
        installed: Option<Installed>,
        mut waiting: Option<&'static str>,
    ) {
        let entry = self.entries.get_mut(&p).expect("pending entry");
        if entry.sid.is_none() && !matches!(waiting, Some(KERNEL | RECEIPT)) {
            waiting = None;
        }
        self.counts.installed_routes -= u64::from(entry.installed.is_some());
        self.counts.installed_routes += u64::from(installed.is_some());
        entry.installed = installed;
        if entry.waiting != waiting {
            if let Some(old) = entry.waiting {
                adjust(&mut self.counts.waiting_reasons, old, false);
                self.counts.waiting_routes -= 1;
            }
            if let Some(new) = waiting {
                adjust(&mut self.counts.waiting_reasons, new, true);
                self.counts.waiting_routes += 1;
            }
            entry.waiting = waiting;
        }
        if entry.sid.is_none()
            && entry.rejected.is_empty()
            && installed.is_none()
            && !self.unanswered.contains_key(&p)
        {
            self.entries.remove(&p);
            self.retry.remove(&p);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one page keeps its lookups, receipts and writes in one ordered pass"
    )]
    pub(super) async fn flush(
        &mut self,
        kernel: &mut impl KernelIo,
        vrf: Option<&Vrf>,
        stop: Option<&CancellationToken>,
    ) {
        let deadline = Instant::now() + READ_BUDGET;
        let mut changes = Vec::new();
        let mut snapshot = None;
        let mut released = false;
        let mut looked_up = Vec::new();
        let mut writable = match &self.book {
            Some(book) => book.verify(kernel.receipts()),
            None => Ok(()),
        };
        for _ in 0..PAGE {
            if stop.is_some_and(CancellationToken::is_cancelled) || Instant::now() >= deadline {
                break;
            }
            let Some(prefix) = self.pending.pop_first() else {
                break;
            };
            match self
                .prove(kernel, prefix, &mut snapshot, &mut released, stop, deadline)
                .await
            {
                Some(true) => (),
                Some(false) => continue,
                None => {
                    self.pending.insert(prefix);
                    break;
                }
            }
            let entry = &self.entries[&prefix];
            let old = entry.installed;
            if let Some(vrf) = vrf
                && !stop.is_some_and(CancellationToken::is_cancelled)
                && let Some((_, vrf_index)) = self.binding
                && let Some(sid) = entry.sid
                && let Some(endpoint) = self.endpoints.get_mut(&sid)
                && endpoint.path.is_none()
                && !endpoint.failed
            {
                if Instant::now() >= deadline {
                    self.pending.insert(prefix);
                    break;
                }
                let read = kernel.sid_path(sid, vrf.next_hop, vrf_index);
                let Some(path) = read_until_stop(stop, read).await else {
                    self.pending.insert(prefix);
                    break;
                };
                endpoint.path = path.ok();
                endpoint.failed = endpoint.path.is_none();
                looked_up.push(sid);
            }
            let desired = vrf.map_or(Ok(None), |vrf| self.desired(vrf, prefix));
            let waiting = desired.as_ref().err().copied();
            let want = desired.unwrap_or_default();
            if old.map(|i| (i.row, i.vrf_index)) == want {
                self.outcome(prefix, old, waiting);
                continue;
            }
            let book = self
                .book
                .as_mut()
                .expect("only a verified table can have writes");
            if let Some(i) = old
                && let Err(error) = book.check(i.slot, i.row, i.vrf_index)
            {
                self.retry_write(prefix, old, RECEIPT, &error);
                continue;
            }
            let mut change = Change {
                prefix,
                old,
                new: None,
                waiting,
            };
            if let Some((row, vrf_index)) = want {
                if writable.is_ok() {
                    match book.reserve(row, vrf_index) {
                        Ok(slot) => {
                            change.new = Some(Installed {
                                row,
                                slot,
                                vrf_index,
                            });
                        }
                        Err(error) => writable = Err(error),
                    }
                }
                if let Err(error) = &writable
                    && !self.without_receipt(&mut change, error)
                {
                    continue;
                }
            }
            changes.push(change);
        }
        if released {
            self.sync();
        }
        self.write_page(kernel, changes, snapshot, stop).await;
        // Not earlier: this page may hold an unwritten change for one of them.
        let freed = std::mem::take(&mut self.freed);
        if vrf.is_some() {
            looked_up.extend(freed);
        }
        for sid in looked_up {
            self.requeue_covering(sid);
        }
    }

    // Before a change, settle an unanswered write and prove the installed row
    // if asked to. False leaves the prefix to a retry, None means stop.
    async fn prove(
        &mut self,
        kernel: &mut impl KernelIo,
        prefix: VpnPrefix,
        snapshot: &mut Option<EncapSnapshot>,
        released: &mut bool,
        stop: Option<&CancellationToken>,
        deadline: Instant,
    ) -> Option<bool> {
        if let Some(&new) = self.unanswered.get(&prefix) {
            if Instant::now() >= deadline {
                return None;
            }
            let proof = read_until_stop(
                stop,
                matches_row(kernel, new.row, snapshot, &mut self.shadow_read),
            )
            .await?;
            let entry = self.entries.get_mut(&prefix).expect("pending entry");
            let old = entry.installed;
            match proof {
                Ok(landed) => {
                    self.unanswered.remove(&prefix);
                    let mut stale = Some(new);
                    if landed {
                        entry.installed = Some(new);
                        entry.verify = false;
                        self.counts.installed_routes += u64::from(old.is_none());
                        stale = old;
                    }
                    if let Some(stale) = stale {
                        self.row_gone(&stale.row);
                        self.release(stale.slot);
                        *released = true;
                    }
                }
                Err(error) => {
                    self.retry_write(prefix, old, KERNEL, &error);
                    return Some(false);
                }
            }
        }
        let entry = self.entries.get_mut(&prefix).expect("pending entry");
        if entry.verify && Instant::now() >= deadline {
            return None;
        }
        if std::mem::take(&mut entry.verify)
            && let Some(old) = entry.installed
        {
            entry.echo_expected = false;
            let Some(proof) = read_until_stop(
                stop,
                matches_row(kernel, old.row, snapshot, &mut self.shadow_read),
            )
            .await
            else {
                entry.verify = true;
                return None;
            };
            match proof {
                Ok(true) => (),
                Ok(false) => {
                    entry.installed = None;
                    self.counts.installed_routes -= 1;
                    self.row_gone(&old.row);
                    self.release(old.slot);
                    *released = true;
                }
                Err(error) => {
                    entry.verify = true;
                    self.retry_write(prefix, Some(old), KERNEL, &error);
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    fn warn_once(&mut self, error: &impl std::fmt::Display) {
        if self.retry_state == RetryState::Clean {
            self.retry_state = RetryState::Waiting;
            tracing::warn!(table=self.id,%error,"SRv6 import write failed");
        }
    }

    fn retry_write(
        &mut self,
        prefix: VpnPrefix,
        old: Option<Installed>,
        reason: &'static str,
        error: &impl std::fmt::Display,
    ) {
        self.warn_once(error);
        self.retry.insert(prefix);
        self.outcome(prefix, old, Some(reason));
    }

    // Without a receipt nothing may be installed, but a row that is no longer
    // wanted still goes. Returns false when nothing is left to do.
    fn without_receipt(&mut self, change: &mut Change, error: &impl std::fmt::Display) -> bool {
        self.retry_write(change.prefix, change.old, RECEIPT, error);
        change.waiting = Some(RECEIPT);
        change.old.is_some()
    }

    // The slot is free once its row is gone, even if clearing it fails: a
    // stamp without that row authorizes nothing, and recovery removes it.
    fn release(&mut self, slot: u64) {
        let book = self.book.as_mut().expect("reserved slot");
        if let Err(error) = book.release(slot) {
            self.warn_once(&error);
        }
    }

    fn sync(&mut self) {
        let book = self.book.as_mut().expect("reserved slot");
        if let Err(error) = book.sync() {
            self.warn_once(&error);
        }
    }

    async fn write_page(
        &mut self,
        kernel: &mut impl KernelIo,
        mut changes: Vec<Change>,
        mut snapshot: Option<EncapSnapshot>,
        stop: Option<&CancellationToken>,
    ) {
        if changes.iter().any(|c| c.new.is_some())
            && let Err(error) = self.book.as_mut().expect("reserved").sync()
        {
            changes.retain_mut(|change| {
                let Some(after) = change.new.take() else {
                    return true;
                };
                self.release(after.slot);
                self.without_receipt(change, &error)
            });
        }
        // Start after the sync. On a slow disk it can use up the time of the
        // whole turn, and every page would be given back without one write.
        let deadline = Instant::now() + READ_BUDGET;
        let mut cleared = false;
        let mut silent = false;
        for Change {
            prefix,
            old,
            new,
            waiting,
        } in changes
        {
            if silent
                || stop.is_some_and(CancellationToken::is_cancelled)
                || Instant::now() >= deadline
            {
                self.pending.insert(prefix);
                if let Some(after) = new {
                    self.release(after.slot);
                    cleared = true;
                }
                continue;
            }
            let result = match (old, new) {
                (Some(before), after) => {
                    update(
                        kernel,
                        before.row,
                        after,
                        &mut snapshot,
                        &mut self.shadow_read,
                        stop,
                    )
                    .await
                }
                (None, Some(after)) => kernel.encap_add(&after.row).await,
                (None, None) => unreachable!(),
            };
            match result {
                Ok(()) => {
                    if let Some(after) = new {
                        self.row_added(&after.row);
                    }
                    if let Some(before) = old {
                        self.row_gone(&before.row);
                        self.release(before.slot);
                        cleared = true;
                    }
                    self.entries
                        .get_mut(&prefix)
                        .expect("pending")
                        .echo_expected = new.is_some();
                    if waiting == Some(RECEIPT) {
                        self.retry.insert(prefix);
                    } else {
                        self.retry.remove(&prefix);
                    }
                    self.outcome(prefix, new, waiting);
                }
                Err(error) => {
                    let entry = self.entries.get_mut(&prefix).expect("pending");
                    entry.verify = old.is_some();
                    if matches!(error, DataplaneError::Unconfirmed(_)) {
                        // The write may have landed. Keep both reservations
                        // until a read shows which row exists, and leave the
                        // rest of this page to a kernel that answers.
                        if let Some(after) = new {
                            self.row_added(&after.row);
                            self.unanswered.insert(prefix, after);
                        }
                        silent = true;
                    } else if let Some(after) = new {
                        self.release(after.slot);
                        cleared = true;
                    }
                    self.retry_write(prefix, old, KERNEL, &error);
                }
            }
        }
        if cleared {
            self.sync();
        }
    }
}

// No write was sent, so none can be in doubt.
fn unanswered(error: DataplaneError) -> DataplaneError {
    match error {
        DataplaneError::Unconfirmed(reason) => DataplaneError::Unanswered(reason),
        error => error,
    }
}

// FIB_MATCH can select another prefix at the base address, also when the
// installed row has lost its carrier. A
// successful strict dump distinguishes absent, changed and ambiguous keys.
// Keep one snapshot for all such lookups in the page (one write per key).
async fn matches_row(
    io: &mut impl KernelIo,
    row: Route,
    cache: &mut Option<EncapSnapshot>,
    guard: &mut crate::kernel_route_notify::absence::Retry,
) -> Result<bool, DataplaneError> {
    match io.encap_state(&row).await.map_err(unanswered)? {
        EncapState::Exact => Ok(true),
        EncapState::Shadowed => {
            let Route::Encap { table, .. } = row else {
                unreachable!()
            };
            if cache.is_none() {
                *cache = Some(
                    guard
                        .read(|id| id == table, async {
                            io.encap_snapshot(table).await.map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(DataplaneError::Other)?,
                );
            }
            cache.as_ref().expect("table read").matches(&row)
        }
    }
}

async fn update(
    io: &mut impl KernelIo,
    old: Route,
    new: Option<Installed>,
    cache: &mut Option<EncapSnapshot>,
    guard: &mut crate::kernel_route_notify::absence::Retry,
    stop: Option<&CancellationToken>,
) -> Result<(), DataplaneError> {
    let Some(proof) = read_until_stop(stop, matches_row(io, old, cache, guard)).await else {
        return Err(DataplaneError::Other("stopping before import write".into()));
    };
    match (proof?, new) {
        (true, Some(after)) => io.encap_replace_confirmed(&old, &after.row).await,
        (true, None) => io.encap_delete_confirmed(&old).await,
        (false, None) => Ok(()),
        (false, Some(_)) => Err(DataplaneError::Other(
            "SRv6 import changed before replacement".into(),
        )),
    }
}

// Only discard reads. Once a write starts, settle its acknowledgement and
// reservations before honoring cancellation.
pub(super) async fn read_until_stop<T>(
    stop: Option<&CancellationToken>,
    read: impl Future<Output = T>,
) -> Option<T> {
    let Some(stop) = stop else {
        return Some(read.await);
    };
    tokio::select! { biased; () = stop.cancelled() => None, value = read => Some(value) }
}
