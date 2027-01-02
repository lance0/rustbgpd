//! Startup cleanup of receipted `SRv6` state whose VRF or import was removed.
//!
//! Only receipts for the current boot and network namespace are considered;
//! receipts from another boot or namespace are left untouched. Cleanup uses
//! the pinned runtime-state directory, a verified receipt and the full kernel
//! route shape. Import stamps also cover the VRF interface index of the
//! install, which the SID receipt records. A new interface in the same table
//! does not change who installed the old rows. A
//! receipt or row that cannot be proven owned is retained and logged: an
//! unowned conflict does not block unrelated cleanup or active VRFs, and a
//! kernel error leaves the receipt in place so a later call can retry. A SID
//! receipt is kept when import cleanup for its table fails because it can be
//! the only proof of the VRF identity during a retry with a missing
//! device. Encap cleanup shares strict reads across missing stamps and checks
//! each recovered route in its VRF before deletion. A shadowed lookup
//! falls back to the strict table evidence. Without a SID receipt, an encap book is cleaned only when a
//! snapshot row proves a slot under the current VRF interface.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::sync::Arc;

use rustbgpd_evpn_linux::Dataplane;
use rustbgpd_evpn_linux::linux::srv6::{Behavior, EncapState, LocalState, Route};
use tracing::warn;

use super::super::{Linux, SID_METRIC, SidRead};
use super::{Claim, EncapBook, Receipts};
use crate::config::ResolvedSrv6;

type VrfLinks = BTreeMap<u32, BTreeSet<u32>>;

#[derive(Clone, Copy)]
struct SidReceipt {
    sid: Ipv6Addr,
    behavior: Behavior,
    table: u32,
}

struct Scanned {
    sids: Vec<SidReceipt>,
    encaps: Vec<u32>,
}

struct SidTargets {
    dt4: Option<Ipv6Addr>,
    dt6: Option<Ipv6Addr>,
    dt46: Option<Ipv6Addr>,
}

struct Configured {
    sids: BTreeMap<u32, SidTargets>,
    imports: BTreeSet<u32>,
}

impl Configured {
    fn new(plan: &ResolvedSrv6) -> Self {
        let mut configured = Self {
            sids: BTreeMap::new(),
            imports: BTreeSet::new(),
        };
        for vrf in &plan.vrfs {
            if !vrf.import_route_targets.is_empty() {
                configured.imports.insert(vrf.table_id);
            }
            configured.sids.insert(
                vrf.table_id,
                SidTargets {
                    dt4: vrf.sids.dt4,
                    dt6: vrf.sids.dt6,
                    dt46: vrf.sids.dt46,
                },
            );
        }
        configured
    }

    fn has_sid(&self, item: &SidReceipt) -> bool {
        let Some(sids) = self.sids.get(&item.table) else {
            return false;
        };
        match item.behavior {
            Behavior::Dt4 => sids.dt4 == Some(item.sid),
            Behavior::Dt6 => sids.dt6 == Some(item.sid),
            Behavior::Dt46 => sids.dt46 == Some(item.sid),
        }
    }

    fn has_import(&self, table: u32) -> bool {
        self.imports.contains(&table)
    }
}

fn parse_sid_name(receipts: &Receipts, suffix: &str, name: &str) -> Option<SidReceipt> {
    let mut parts = suffix.split('-');
    let sid_text = parts.next()?;
    let behavior_text = parts.next()?;
    let table_text = parts.next()?;
    let metric_text = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let sid = sid_text.parse::<Ipv6Addr>().ok()?;
    let behavior = match behavior_text {
        "Dt4" => Behavior::Dt4,
        "Dt6" => Behavior::Dt6,
        "Dt46" => Behavior::Dt46,
        _ => return None,
    };
    let table = table_text.parse::<u32>().ok()?;
    let metric = metric_text.parse::<u32>().ok()?;
    if table == 0 || metric != SID_METRIC {
        return None;
    }
    let parsed = SidReceipt {
        sid,
        behavior,
        table,
    };
    (receipts.sid_name(sid, behavior, table) == name).then_some(parsed)
}

fn parse_encap_name(receipts: &Receipts, suffix: &str, name: &str) -> Option<u32> {
    let table = suffix.parse::<u32>().ok()?;
    if table == 0 {
        return None;
    }
    (receipts.encap_name(table) == name).then_some(table)
}

// Each call opens a fresh directory descriptor, so readdir starts at offset 0
// even when has_orphans and cleanup are called back to back.
fn scan_receipts(receipts: &Receipts) -> Result<Scanned, String> {
    let mut directory = super::open_entries(receipts.directory())?;
    let host = receipts.host_identity();
    let sid_prefix = format!(
        "srv6-v1-{}-{}-{}-",
        host.boot_id, host.netns.dev, host.netns.ino
    );
    let encap_prefix = format!(
        "srv6-encap-v1-{}-{}-{}-",
        host.boot_id, host.netns.dev, host.netns.ino
    );
    let mut scanned = Scanned {
        sids: Vec::new(),
        encaps: Vec::new(),
    };
    for entry in directory.iter() {
        let entry = entry.map_err(|error| format!("read SRv6 receipt directory: {error}"))?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if let Some(suffix) = name.strip_prefix(&sid_prefix) {
            if let Some(sid) = parse_sid_name(receipts, suffix, name) {
                scanned.sids.push(sid);
            }
        } else if let Some(suffix) = name.strip_prefix(&encap_prefix)
            && let Some(table) = parse_encap_name(receipts, suffix, name)
        {
            scanned.encaps.push(table);
        }
    }
    Ok(scanned)
}

pub(in crate::srv6_edge) trait EncapCleanup {
    fn receipts(&self) -> &Receipts;
    async fn vrf_links(&mut self) -> Result<VrfLinks, String>;
    async fn encap_snapshot(&mut self, table: u32) -> Result<Vec<Route>, String>;
    async fn encap_state(&mut self, route: &Route) -> Result<EncapState, String>;
    async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), String>;
}

trait CleanupKernel: EncapCleanup + SidRead {
    async fn delete_local(&mut self, route: &Route) -> Result<(), String>;
}

impl CleanupKernel for Linux {
    async fn delete_local(&mut self, route: &Route) -> Result<(), String> {
        self.io.delete(route).await.map_err(|e| e.to_string())
    }
}

impl EncapCleanup for Linux {
    async fn encap_state(&mut self, route: &Route) -> Result<EncapState, String> {
        self.io.encap_state(route).await.map_err(|e| e.to_string())
    }
    fn receipts(&self) -> &Receipts {
        &self.receipts
    }

    async fn vrf_links(&mut self) -> Result<VrfLinks, String> {
        let snapshot = self
            .feed
            .dump_snapshot()
            .await
            .map_err(|error| error.to_string())?;
        if snapshot.link_dump_incomplete {
            return Err("incomplete link inventory while cleaning SRv6 receipts".into());
        }
        let mut links = VrfLinks::new();
        for vrf in snapshot.vrfs.values() {
            if let Some(table) = vrf.table_id
                && table != 0
            {
                links.entry(table).or_default().insert(vrf.ifindex);
            }
        }
        Ok(links)
    }

    async fn encap_snapshot(&mut self, table: u32) -> Result<Vec<Route>, String> {
        let snapshot = self
            .io
            .encap_snapshot(table)
            .await
            .map_err(|e| e.to_string())?;
        if snapshot.has_ambiguity(SID_METRIC) {
            return Err(format!(
                "ambiguous reserved route in table {table}; keeping receipts"
            ));
        }
        Ok(snapshot.rows().collect())
    }

    async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), String> {
        self.io
            .encap_delete_confirmed(route)
            .await
            .map_err(|e| e.to_string())
    }
}

// Only startup receipts enter this set. Retrying a failed table must never
// sweep a receipt created later by an unrelated active VRF.
#[derive(Default)]
pub(in crate::srv6_edge) struct Orphans {
    sids: Vec<SidReceipt>,
    books: BTreeSet<u32>,
    saved: Vec<SidReceipt>,
}

impl Orphans {
    pub(in crate::srv6_edge) fn discover(
        receipts: &Receipts,
        plan: &ResolvedSrv6,
    ) -> Result<Self, String> {
        let configured = Configured::new(plan);
        let scanned = scan_receipts(receipts)?;
        let (sids, saved): (Vec<_>, Vec<_>) = scanned
            .sids
            .into_iter()
            .partition(|s| !configured.has_sid(s));
        // A replacement interface cannot verify stamps made with the old
        // index, even when the table still imports under a different SID.
        let obsolete: BTreeSet<_> = sids.iter().map(|s| s.table).collect();
        let books = scanned
            .encaps
            .into_iter()
            .filter(|t| !configured.has_import(*t) || obsolete.contains(t))
            .collect();
        let mut pending = Self { sids, books, saved };
        pending.prune();
        Ok(pending)
    }

    pub(in crate::srv6_edge) fn is_empty(&self) -> bool {
        self.sids.is_empty() && self.books.is_empty()
    }

    fn prune(&mut self) {
        let tables = self.tables();
        self.saved.retain(|s| tables.contains(&s.table));
    }

    fn tables(&self) -> BTreeSet<u32> {
        self.books
            .iter()
            .copied()
            .chain(self.sids.iter().map(|s| s.table))
            .collect()
    }

    pub(in crate::srv6_edge) fn available(&self, plan: &Arc<ResolvedSrv6>) -> Arc<ResolvedSrv6> {
        if self.is_empty() {
            return plan.clone();
        }
        let tables = self.tables();
        let sids: BTreeSet<_> = self.saved.iter().chain(&self.sids).map(|s| s.sid).collect();
        let mut next = (**plan).clone();
        next.vrfs.retain(|v| {
            !tables.contains(&v.table_id)
                && ![v.sids.dt4, v.sids.dt6, v.sids.dt46]
                    .into_iter()
                    .flatten()
                    .any(|s| sids.contains(&s))
        });
        Arc::new(next)
    }

    pub(in crate::srv6_edge) fn append_status(
        &self,
        rows: &mut Vec<crate::srv6_edge::VrfState>,
        reason: &str,
    ) {
        if self.is_empty() {
            return;
        }
        let mut indices: BTreeMap<_, _> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.table_id, i))
            .collect();
        for table_id in self.tables() {
            let index = *indices.entry(table_id).or_insert_with(|| {
                rows.push(crate::srv6_edge::VrfState {
                    name: format!("table-{table_id}"),
                    table_id,
                    ..Default::default()
                });
                rows.len() - 1
            });
            let row = &mut rows[index];
            row.ready = false;
            row.reason = format!("startup cleanup pending: {reason}");
            row.sids.clear();
        }
        for s in self.saved.iter().chain(&self.sids) {
            rows[indices[&s.table]].sids.push(s.sid.to_string());
        }
    }

    pub(in crate::srv6_edge) async fn retry(
        &mut self,
        kernel: &mut Linux,
        plan: &ResolvedSrv6,
    ) -> Result<(), String> {
        cleanup_with(kernel, plan, self).await
    }
}

async fn cleanup_with(
    kernel: &mut impl CleanupKernel,
    plan: &ResolvedSrv6,
    pending: &mut Orphans,
) -> Result<(), String> {
    if pending.is_empty() {
        return Ok(());
    }
    // A reload may remove a SID which was still configured when its table
    // was blocked. No active VRF owns any of the saved bindings.
    let configured = Configured::new(plan);
    pending
        .sids
        .extend(pending.saved.extract_if(.., |s| !configured.has_sid(s)));
    let links = kernel.vrf_links().await.map_err(|error| {
        format!("SRv6 orphan receipt cleanup: VRF link inventory failed: {error}")
    })?;
    let mut errors = Vec::new();
    pending.books = cleanup_encap_books(
        kernel,
        pending.saved.iter().chain(&pending.sids),
        &pending.books,
        &links,
        &mut errors,
    )
    .await;
    cleanup_sid_receipts(kernel, &mut pending.sids, &pending.books, &mut errors).await;
    pending.prune();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn saved_identities<'a>(
    receipts: &Receipts,
    sids: impl IntoIterator<Item = &'a SidReceipt>,
    tables: &BTreeSet<u32>,
) -> BTreeMap<u32, BTreeSet<u32>> {
    let mut identities: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for item in sids {
        if tables.contains(&item.table)
            && let Ok(Some(claim)) = receipts.open(item.sid, item.behavior, item.table, None)
        {
            identities
                .entry(item.table)
                .or_default()
                .insert(claim.vrf_index);
        }
    }
    identities
}
// A down VRF may never have reached the first import tick. Its on-disk
// slots are still authoritative. Keep the book locked through readback.
pub(in crate::srv6_edge) async fn drain_unbound(
    table: u32,
    kernel: &mut impl EncapCleanup,
    stop: Option<&tokio_util::sync::CancellationToken>,
    held: &[Claim],
) -> Result<(), String> {
    let Some(mut book) = EncapBook::open_existing(kernel.receipts(), table, 0)? else {
        return Ok(());
    };
    if !book.has_slots() {
        return forget_book(kernel, &book);
    }
    let scanned = scan_receipts(kernel.receipts())?;
    let mut saved = saved_identities(kernel.receipts(), &scanned.sids, &BTreeSet::from([table]));
    for claim in held {
        claim.verify(kernel.receipts())?;
        saved.entry(table).or_default().insert(claim.vrf_index);
    }
    let links = kernel.vrf_links().await?;
    let mut rows = kernel.encap_snapshot(table).await?;
    let identity = resolve_identity(table, &links, &saved);
    if !matches!(identity, Identity::Proven(_))
        && no_reserved_rows(kernel, table, &mut rows).await?
    {
        return forget_book(kernel, &book);
    }
    match identity {
        Identity::Proven(index) => book.vrf_index = index,
        Identity::OneOf(indexes) => {
            if !bind_to_rows(&mut book, &rows, &indexes)? {
                return Err("no matching import receipt for the current VRF".into());
            }
        }
        Identity::Conflict(reason) => {
            return Err(reason);
        }
    }
    let index = book.vrf_index;
    let owned = book.recover(rows, false, kernel).await?;
    match delete_owned_book(kernel, book, table, index, owned, stop).await? {
        BookOutcome::Clean => Ok(()),
        BookOutcome::Retained => Err("import receipt changed during drain".into()),
    }
}

// Without one sure index the stamps cannot be checked. Require the same quiet
// rereads as recovery before declaring the reserved metric empty.
async fn no_reserved_rows(
    kernel: &mut impl EncapCleanup,
    table: u32,
    rows: &mut Vec<Route>,
) -> Result<bool, String> {
    let reserved = |rows: &[Route]| {
        rows.iter().any(|row| {
            matches!(
                row,
                Route::Encap {
                    metric: SID_METRIC,
                    ..
                }
            )
        })
    };
    let mut guard = crate::kernel_route_notify::absence::Retry::default();
    for _ in 1..crate::fib::MAX_MISSED_READS {
        if reserved(rows) {
            break;
        }
        tokio::time::sleep(crate::fib::MISSED_READ_PAUSE).await;
        *rows = guard
            .read(|id| id == table, kernel.encap_snapshot(table))
            .await?;
    }
    Ok(!reserved(rows))
}

// A stamp covers the interface index, so a kernel row that matches one tells
// which of the indexes the book belongs to.
fn bind_to_rows(
    book: &mut EncapBook,
    rows: &[Route],
    indexes: &BTreeSet<u32>,
) -> Result<bool, String> {
    let mut found = None;
    for &index in indexes {
        book.vrf_index = index;
        if book.matches_any(rows)? && found.replace(index).is_some() {
            return Err("import receipts match more than one VRF interface".into());
        }
    }
    book.vrf_index = found.unwrap_or_default();
    Ok(found.is_some())
}

enum BookOutcome {
    Clean,
    Retained,
}

async fn cleanup_encap_books<'a>(
    kernel: &mut impl CleanupKernel,
    sids: impl IntoIterator<Item = &'a SidReceipt>,
    books: &BTreeSet<u32>,
    links: &VrfLinks,
    errors: &mut Vec<String>,
) -> BTreeSet<u32> {
    let identities = saved_identities(kernel.receipts(), sids, books);
    let mut unresolved = BTreeSet::new();
    for &table in books {
        let result = match resolve_identity(table, links, &identities) {
            Identity::Proven(index) => {
                process_book(kernel, table, &BTreeSet::from([index]), true).await
            }
            Identity::OneOf(indexes) => process_book(kernel, table, &indexes, false).await,
            Identity::Conflict(reason) => retain_or_forget_empty_book(kernel, table, &reason),
        };
        match result {
            Ok(BookOutcome::Clean) => continue,
            Ok(BookOutcome::Retained) => {}
            Err(error) => errors.push(format!("SRv6 orphan encap table {table}: {error}")),
        }
        unresolved.insert(table);
    }
    unresolved
}

enum Identity {
    Proven(u32),
    /// Only a matching kernel row tells which one.
    OneOf(BTreeSet<u32>),
    Conflict(String),
}

fn resolve_identity(
    table: u32,
    links: &VrfLinks,
    identities: &BTreeMap<u32, BTreeSet<u32>>,
) -> Identity {
    let live = match links.get(&table) {
        None => None,
        Some(indexes) if indexes.len() == 1 => indexes.iter().next().copied(),
        Some(_) => {
            return Identity::Conflict(format!(
                "more than one VRF interface is bound to table {table}"
            ));
        }
    };
    match (live, identities.get(&table)) {
        // The stamps carry the recorded index, also after the interface was
        // deleted and created again. Only rows matching a stamp are removed.
        (_, Some(recorded)) => match recorded.first() {
            Some(&index) if recorded.len() == 1 => Identity::Proven(index),
            // A crash while the SIDs of a deleted interface still retired.
            _ => Identity::OneOf(recorded.clone()),
        },
        (Some(current), None) => Identity::OneOf(BTreeSet::from([current])),
        (None, None) => Identity::Conflict(format!(
            "no VRF interface or receipt identity for table {table}"
        )),
    }
}

async fn process_book(
    kernel: &mut impl CleanupKernel,
    table: u32,
    indexes: &BTreeSet<u32>,
    proven: bool,
) -> Result<BookOutcome, String> {
    let opened = {
        let receipts = kernel.receipts();
        let first = indexes.first().copied().unwrap_or_default();
        EncapBook::open_existing(receipts, table, first)
    };
    let mut book = match opened {
        Ok(Some(book)) => book,
        Ok(None) => return Ok(BookOutcome::Clean),
        Err(error) => {
            warn!(
                table,
                %error,
                "SRv6 orphan encap receipt cannot be verified; ownership evidence retained"
            );
            return Ok(BookOutcome::Retained);
        }
    };
    if !book.has_slots() {
        return forget_book(kernel, &book).map(|()| BookOutcome::Clean);
    }
    let mut rows = kernel
        .encap_snapshot(table)
        .await
        .map_err(|error| format!("snapshot failed: {error}"))?;
    if !proven {
        match bind_to_rows(&mut book, &rows, indexes) {
            Ok(true) => {}
            Ok(false)
                if indexes.len() > 1 && no_reserved_rows(kernel, table, &mut rows).await? =>
            {
                return forget_book(kernel, &book).map(|()| BookOutcome::Clean);
            }
            Ok(false) => {
                warn!(
                    table,
                    "SRv6 orphan encap receipt has no matching kernel row to prove its VRF identity; ownership evidence retained"
                );
                return Ok(BookOutcome::Retained);
            }
            Err(error) => return Err(format!("verify receipt match: {error}")),
        }
    }
    let owned = book
        .recover(rows, false, kernel)
        .await
        .map_err(|error| format!("recover receipt: {error}"))?;
    let index = book.vrf_index;
    delete_owned_book(kernel, book, table, index, owned, None).await
}

async fn delete_owned_book(
    kernel: &mut impl EncapCleanup,
    mut book: EncapBook,
    table: u32,
    vrf_index: u32,
    owned: Vec<(Route, u64)>,
    stop: Option<&tokio_util::sync::CancellationToken>,
) -> Result<BookOutcome, String> {
    let mut conflict = None;
    let mut shadowed = None;
    for (offset, (row, slot)) in owned.into_iter().enumerate() {
        if stop.is_some_and(tokio_util::sync::CancellationToken::is_cancelled) {
            book.sync()?;
            return Err("stopping during VRF removal".into());
        }
        // A matching slot on an open descriptor does not prove the name
        // still refers to this file after the dump or the previous page.
        if offset.is_multiple_of(super::super::imports::PAGE)
            && let Err(error) = book.verify(kernel.receipts())
        {
            conflict = Some(error);
            break;
        }
        if let Err(error) = book.check(slot, row, vrf_index) {
            conflict = Some(error);
            break;
        }
        let result = match kernel.encap_state(&row).await? {
            EncapState::Exact => kernel.encap_delete_confirmed(&row).await,
            EncapState::Shadowed => {
                // Another route, lost carrier or an absent device can hide the key.
                // Demand fresh positive evidence, shared by the whole book.
                if shadowed.is_none() {
                    shadowed = Some(
                        kernel
                            .encap_snapshot(table)
                            .await?
                            .into_iter()
                            .map(|r| super::stamp(r, vrf_index))
                            .collect::<std::collections::HashSet<_>>(),
                    );
                }
                if !shadowed
                    .as_ref()
                    .expect("read above")
                    .contains(&super::stamp(row, vrf_index))
                {
                    return Err("SRv6 import changed after recovery; keeping receipt".into());
                }
                kernel.encap_delete_confirmed(&row).await
            }
        };
        match result {
            Ok(()) => {
                if let Err(error) = book.release(slot) {
                    let _ = book.sync();
                    return Err(format!("release receipt: {error}"));
                }
            }
            Err(error) => {
                let _ = book.sync();
                return Err(format!("delete route failed: {error}"));
            }
        }
    }
    if let Some(error) = conflict {
        if stop.is_some() {
            book.sync()?;
            return Err(error);
        }
        warn!(
            table,
            %error,
            "SRv6 orphan encap ownership changed; ownership evidence retained"
        );
        let _ = book.sync();
        return Ok(BookOutcome::Retained);
    }
    book.sync()
        .map_err(|error| format!("sync receipt: {error}"))?;
    if !book.has_slots() {
        forget_book(kernel, &book)?;
    }
    Ok(BookOutcome::Clean)
}

fn retain_or_forget_empty_book(
    kernel: &mut impl CleanupKernel,
    table: u32,
    reason: &str,
) -> Result<BookOutcome, String> {
    // The VRF index only feeds slot stamps; an empty book owns no kernel row.
    let opened = {
        let receipts = kernel.receipts();
        EncapBook::open_existing(receipts, table, 0)
    };
    match opened {
        Ok(Some(book)) if !book.has_slots() => {
            forget_book(kernel, &book).map(|()| BookOutcome::Clean)
        }
        Ok(Some(_)) => {
            warn!(
                table,
                %reason,
                "SRv6 orphan encap receipt retained: ownership not proven"
            );
            Ok(BookOutcome::Retained)
        }
        Ok(None) => Ok(BookOutcome::Clean),
        Err(error) => {
            warn!(
                table,
                %reason,
                %error,
                "SRv6 orphan encap receipt retained: ownership not proven"
            );
            Ok(BookOutcome::Retained)
        }
    }
}

fn forget_book(kernel: &mut impl EncapCleanup, book: &EncapBook) -> Result<(), String> {
    let receipts = kernel.receipts();
    book.forget(receipts)
        .map_err(|error| format!("remove receipt: {error}"))
}

async fn cleanup_sid_receipts(
    kernel: &mut impl CleanupKernel,
    sids: &mut Vec<SidReceipt>,
    unresolved_tables: &BTreeSet<u32>,
    errors: &mut Vec<String>,
) {
    for i in (0..sids.len()).rev() {
        let item = sids[i];
        if unresolved_tables.contains(&item.table) {
            continue;
        }
        let opened = {
            let receipts = kernel.receipts();
            receipts.open(item.sid, item.behavior, item.table, None)
        };
        let mut claim = match opened {
            Ok(Some(claim)) => claim,
            Ok(None) => {
                sids.swap_remove(i);
                continue;
            }
            Err(error) => {
                warn!(
                    sid = %item.sid,
                    table = item.table,
                    %error,
                    "SRv6 orphan SID receipt cannot be verified; ownership evidence retained"
                );
                continue;
            }
        };
        let state = match super::super::confirm_absence(kernel, &mut claim).await {
            Ok(state) => state,
            Err(error) => {
                errors.push(format!(
                    "SRv6 orphan SID {} table {}: kernel read failed: {error}",
                    item.sid, item.table
                ));
                continue;
            }
        };
        match state {
            LocalState::Missing => {
                if let Err(error) = forget_claim(kernel, &claim) {
                    errors.push(format!(
                        "SRv6 orphan SID {} table {}: {error}",
                        item.sid, item.table
                    ));
                } else {
                    sids.swap_remove(i);
                }
            }
            LocalState::Conflict => {
                warn!(
                    sid = %item.sid,
                    table = item.table,
                    "SRv6 orphan SID conflicts with a kernel route or address; ownership evidence retained"
                );
            }
            LocalState::Exact | LocalState::Offline => {
                match kernel.delete_local(&claim.route).await {
                    Ok(()) => {
                        if let Err(error) = forget_claim(kernel, &claim) {
                            errors.push(format!(
                                "SRv6 orphan SID {} table {}: {error}",
                                item.sid, item.table
                            ));
                        } else {
                            sids.swap_remove(i);
                        }
                    }
                    Err(error) => errors.push(format!(
                        "SRv6 orphan SID {} table {}: delete failed: {error}",
                        item.sid, item.table
                    )),
                }
            }
        }
    }
}

fn forget_claim(kernel: &mut impl CleanupKernel, claim: &Claim) -> Result<(), String> {
    let receipts = kernel.receipts();
    receipts
        .forget(claim)
        .map_err(|error| format!("remove receipt: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PinnedRuntimeStateDirectory;
    use rustbgpd_evpn_linux::linux::srv6::Mode;
    fn has_orphans(receipts: &Receipts, plan: &ResolvedSrv6) -> Result<bool, String> {
        Ok(!Orphans::discover(receipts, plan)?.is_empty())
    }

    async fn cleanup_with(kernel: &mut Fake, plan: &ResolvedSrv6) -> Result<(), String> {
        let mut pending = Orphans::discover(&kernel.receipts, plan)?;
        super::cleanup_with(kernel, plan, &mut pending).await
    }

    const SOURCE: &str = r#"
[global]
asn = 65001
listen_port = 179
router_id = "192.0.2.1"
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
"#;
    const EDGE: &str = r#"
[srv6]
source_address = "fd00:111::1"
underlay_device = "uplink"
[[srv6_locators]]
name = "site"
prefix = "fd00:1:1::/48"
[[vrfs]]
name = "red"
device = "red"
table_id = 10
rd = "65001:10"
export_route_targets = ["65001:10"]
locator = "site"
[[vrfs]]
name = "blue"
device = "blue"
table_id = 11
rd = "65001:11"
export_route_targets = ["65001:11"]
locator = "site"
sid_behavior = "per_family"
"#;

    fn plan(extra: &str) -> ResolvedSrv6 {
        let config: crate::config::Config = toml::from_str(&format!("{SOURCE}{extra}")).unwrap();
        let resolved = config.resolve_srv6().unwrap();
        config.validate_srv6_supported(&resolved).unwrap();
        resolved
    }

    fn imported_plan() -> ResolvedSrv6 {
        plan(&EDGE.replace(
            "export_route_targets = [\"65001:10\"]",
            "export_route_targets = [\"65001:10\"]\nimport_route_targets = [\"65001:11\"]",
        ))
    }

    fn directory(dir: &tempfile::TempDir) -> Arc<PinnedRuntimeStateDirectory> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        Arc::new(PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_rechecks_omitted_imports_together_before_releasing_the_sid() {
        for device in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let receipts = Receipts::new(directory(&dir)).unwrap();
            receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
            let rows: Vec<_> = (0..=255).map(encap_row).collect();
            receipt_encap(&receipts, 3, &rows);
            let mut fake = Fake::new(
                receipts,
                if device {
                    Fake::links_with(&[(10, 3)])
                } else {
                    VrfLinks::new()
                },
            );
            fake.env.insert(10, rows.clone());
            fake.fail.insert("omit_imports");
            let empty = plan("");
            cleanup_with(&mut fake, &empty).await.unwrap();
            assert_eq!(fake.env[&10], []);
            assert_eq!(fake.deleted_encap.len(), rows.len());
            assert_eq!(fake.lookups, rows.len());
            assert_eq!(fake.snapshots, if device { 2 } else { 3 });
            assert!(!has_orphans(&fake.receipts, &empty).unwrap());
        }
    }

    // The old SIDs of a VRF whose interface was created again still retired
    // when the daemon stopped. The imports belong to the new interface.
    #[tokio::test(start_paused = true)]
    async fn orphans_of_two_interfaces_follow_the_index_that_matches_a_row() {
        let old = "fd00:1:2:a::".parse().unwrap();
        // No stamp covers this one.
        let foreign = encap_row(9);
        for (rows, freed) in [
            (vec![encap_row(1)], true),
            (vec![], true),
            (vec![foreign], false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let receipts = Receipts::new(directory(&dir)).unwrap();
            let config = Arc::new(imported_plan());
            receipt_sid(&receipts, old, Behavior::Dt46, 10, 3);
            receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 9);
            receipt_encap(&receipts, 9, &[encap_row(1)]);
            let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 9)]));
            for sid in [old, red_sid()] {
                let local = Route::local(sid, Behavior::Dt46, 10, 7, SID_METRIC);
                fake.locals.push(local);
            }
            fake.env.insert(10, rows.clone());
            let mut pending = Orphans::discover(&fake.receipts, &config).unwrap();
            super::cleanup_with(&mut fake, &config, &mut pending)
                .await
                .unwrap();
            let free = pending.available(&config);
            assert_eq!(free.vrfs.iter().any(|v| v.table_id == 10), freed);
            assert_eq!(fake.deleted_encap, if freed { rows } else { vec![] });
            assert_eq!(fake.deleted_local.len(), usize::from(freed));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_rechecks_omitted_sid_before_forgetting() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        let mut fake = Fake::new(receipts, VrfLinks::new());
        let local = Route::local(red_sid(), Behavior::Dt46, 10, 7, SID_METRIC);
        fake.locals.push(local);
        fake.fail.insert("omit_sid");
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.deleted_local, [local]);
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_interrupted_retry_keeps_stamps_but_three_empty_reads_retire_them() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        let rows: Vec<_> = (0..=255).map(encap_row).collect();
        receipt_encap(&receipts, 3, &rows);
        let mut fake = Fake::new(receipts, VrfLinks::new());
        fake.fail.insert("retry");
        let empty = plan("");
        assert!(cleanup_with(&mut fake, &empty).await.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        let book = EncapBook::open_existing(&fake.receipts, 10, 3)
            .unwrap()
            .unwrap();
        book.check(0, rows[0], 3).unwrap();
        drop(book);
        fake.fail.clear();
        fake.snapshots = 0;
        cleanup_with(&mut fake, &empty).await.unwrap();
        assert_eq!(fake.snapshots, 3);
        assert_eq!(fake.deleted_encap, []);
        assert!(!has_orphans(&fake.receipts, &empty).unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_failed_vrf_lookup_keeps_the_row_and_identity_until_retry() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        let row = encap_row(1);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        fake.env.insert(10, vec![row]);
        fake.fail.insert("lookup");
        let empty = plan("");
        assert!(cleanup_with(&mut fake, &empty).await.is_err());
        assert_eq!(fake.env[&10], [row]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        fake.fail.clear();
        cleanup_with(&mut fake, &empty).await.unwrap();
        assert_eq!(fake.deleted_encap, [row]);
    }

    fn red_sid() -> Ipv6Addr {
        "fd00:1:1:a::".parse().unwrap()
    }

    fn blue_sid() -> Ipv6Addr {
        "fd00:1:1:b::".parse().unwrap()
    }

    fn encap_row(n: u8) -> Route {
        Route::encap(
            [10, 0, n, 0].into(),
            24,
            10,
            red_sid(),
            Mode::EncapRed,
            7,
            SID_METRIC,
        )
    }

    fn receipt_sid(
        receipts: &Receipts,
        sid: Ipv6Addr,
        behavior: Behavior,
        table: u32,
        vrf_index: u32,
    ) {
        let claim = receipts
            .open(sid, behavior, table, Some((7, vrf_index)))
            .unwrap()
            .expect("created receipt");
        drop(claim);
    }

    fn receipt_encap(receipts: &Receipts, vrf_index: u32, rows: &[Route]) {
        let mut book = EncapBook::open(receipts, 10, vrf_index).unwrap();
        for &row in rows {
            book.reserve(row, vrf_index).unwrap();
        }
        book.sync().unwrap();
        drop(book);
    }

    struct Fake {
        receipts: Receipts,
        links: VrfLinks,
        locals: Vec<Route>,
        env: BTreeMap<u32, Vec<Route>>,
        deleted_local: Vec<Route>,
        deleted_encap: Vec<Route>,
        link_calls: usize,
        snapshots: usize,
        lookups: usize,
        fail: BTreeSet<&'static str>,
        revoke: Option<(usize, std::path::PathBuf)>,
    }

    impl Fake {
        fn revoke_if_due(&mut self) {
            if let Some((after, path)) = &self.revoke
                && *after == self.deleted_encap.len()
            {
                std::fs::hard_link(path, path.with_extension("held")).unwrap();
                self.revoke = None;
            }
        }
        fn new(receipts: Receipts, links: VrfLinks) -> Self {
            Self {
                receipts,
                links,
                locals: Vec::new(),
                env: BTreeMap::new(),
                deleted_local: Vec::new(),
                deleted_encap: Vec::new(),
                link_calls: 0,
                snapshots: 0,
                lookups: 0,
                fail: BTreeSet::new(),
                revoke: None,
            }
        }

        fn links_with(pairs: &[(u32, u32)]) -> VrfLinks {
            let mut links = VrfLinks::new();
            for &(table, index) in pairs {
                links.entry(table).or_default().insert(index);
            }
            links
        }
    }

    impl super::SidRead for Fake {
        async fn local_state(&mut self, route: &Route) -> Result<LocalState, String> {
            tokio::task::yield_now().await;
            if self.fail.remove("omit_sid") {
                return Ok(LocalState::Missing);
            }
            if self.fail.contains("local_read") {
                return Err("local read failed".into());
            }
            if self.locals.contains(route) {
                return Ok(LocalState::Exact);
            }
            if self.locals.iter().any(|row| {
                matches!(
                    (row, route),
                    (Route::Local { sid: a, .. }, Route::Local { sid: b, .. }) if a == b
                )
            }) {
                return Ok(LocalState::Conflict);
            }
            Ok(LocalState::Missing)
        }
    }
    impl CleanupKernel for Fake {
        async fn delete_local(&mut self, route: &Route) -> Result<(), String> {
            tokio::task::yield_now().await;
            if self.fail.contains("local_delete") {
                return Err("local delete failed".into());
            }
            self.deleted_local.push(*route);
            self.locals.retain(|row| row != route);
            Ok(())
        }
    }
    impl EncapCleanup for Fake {
        fn encap_state(
            &mut self,
            route: &Route,
        ) -> impl std::future::Future<Output = Result<EncapState, String>> {
            self.lookups += 1;
            if self.fail.contains("lookup") {
                return std::future::ready(Err("lookup failed".into()));
            }
            if self.links.is_empty() {
                return std::future::ready(Ok(EncapState::Shadowed));
            }
            std::future::ready(Ok(if self.env.values().any(|rows| rows.contains(route)) {
                EncapState::Exact
            } else {
                EncapState::Shadowed
            }))
        }
        fn receipts(&self) -> &Receipts {
            &self.receipts
        }

        async fn vrf_links(&mut self) -> Result<VrfLinks, String> {
            tokio::task::yield_now().await;
            self.link_calls += 1;
            if self.fail.contains("links") {
                return Err("link inventory failed".into());
            }
            Ok(self.links.clone())
        }

        async fn encap_snapshot(&mut self, table: u32) -> Result<Vec<Route>, String> {
            tokio::task::yield_now().await;
            self.snapshots += 1;
            if self.fail.remove("omit_imports") {
                return Ok(Vec::new());
            }
            if self.snapshots > 1 && self.fail.contains("retry") {
                return Err("incomplete retry".into());
            }
            self.revoke_if_due();
            if self.fail.contains("snapshot") {
                return Err("snapshot failed".into());
            }
            Ok(self.env.get(&table).cloned().unwrap_or_default())
        }

        async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), String> {
            tokio::task::yield_now().await;
            if self.fail.contains("encap_delete") {
                return Err("encap delete failed".into());
            }
            self.deleted_encap.push(*route);
            self.revoke_if_due();
            for rows in self.env.values_mut() {
                rows.retain(|row| row != route);
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn crash_between_device_loss_and_import_page_keeps_cleanup_identity() {
        for links in [VrfLinks::new(), Fake::links_with(&[(10, 10)])] {
            let dir = tempfile::tempdir().unwrap();
            let receipts = Receipts::new(directory(&dir)).unwrap();
            let row = encap_row(1);
            receipt_encap(&receipts, 9, &[row]);
            crate::srv6_edge::tests::lose_import_device(&dir, imported_plan(), row).await;
            let mut fake = Fake::new(receipts, links);
            fake.env.insert(10, vec![row]);
            cleanup_with(&mut fake, &plan("")).await.unwrap();
            assert_eq!(fake.deleted_encap, [row], "orphan without VRF identity");
            assert!(!has_orphans(&fake.receipts, &plan("")).unwrap());
        }
    }

    #[tokio::test]
    async fn retained_book_preserves_missing_device_identity_until_retry() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        receipt_sid(&receipts, blue_sid(), Behavior::Dt4, 11, 4);
        let row = encap_row(1);
        receipt_encap(&receipts, 3, &[row]);
        let link = dir.path().join("held");
        std::fs::hard_link(dir.path().join(receipts.encap_name(10)), &link).unwrap();
        let mut fake = Fake::new(receipts, VrfLinks::new());
        let blue = Route::local(blue_sid(), Behavior::Dt4, 11, 7, SID_METRIC);
        fake.locals.push(blue);
        fake.env.insert(10, vec![row]);
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.deleted_local, [blue]);
        assert_eq!(fake.env[&10], [row]);
        std::fs::remove_file(link).unwrap();
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.deleted_encap, [row]);
        assert!(!has_orphans(&fake.receipts, &plan("")).unwrap());
    }

    #[tokio::test]
    async fn revoked_book_stops_at_the_next_deletion_page() {
        for after in [0, 256] {
            let dir = tempfile::tempdir().unwrap();
            let receipts = Receipts::new(directory(&dir)).unwrap();
            receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
            let mut rows: Vec<_> = (0..=255).map(encap_row).collect();
            let last = Route::encap(
                [10, 1, 0, 0].into(),
                24,
                10,
                red_sid(),
                Mode::EncapRed,
                7,
                SID_METRIC,
            );
            rows.push(last);
            receipt_encap(&receipts, 3, &rows);
            let path = dir.path().join(receipts.encap_name(10));
            let mut fake = Fake::new(receipts, VrfLinks::new());
            fake.revoke = Some((after, path.clone()));
            fake.env.insert(10, rows);
            let result = cleanup_with(&mut fake, &plan("")).await;
            assert_eq!(fake.deleted_encap.len(), after);
            result.unwrap();
            assert!(fake.env[&10].contains(&last));
            std::fs::remove_file(path.with_extension("held")).unwrap();
            cleanup_with(&mut fake, &plan("")).await.unwrap();
            assert_eq!(fake.env[&10], []);
        }
    }

    #[tokio::test]
    async fn orphan_sid_and_encap_are_cleaned_with_empty_config() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let sid = red_sid();
        receipt_sid(&receipts, sid, Behavior::Dt46, 10, 3);
        let row = encap_row(1);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        let local = Route::local(sid, Behavior::Dt46, 10, 7, SID_METRIC);
        fake.locals.push(local);
        fake.env.insert(10, vec![row]);
        let empty = plan("");
        assert!(has_orphans(&fake.receipts, &empty).unwrap());
        assert!(has_orphans(&fake.receipts, &empty).unwrap());
        cleanup_with(&mut fake, &empty).await.unwrap();
        assert_eq!(fake.deleted_encap, vec![row]);
        assert_eq!(fake.deleted_local, vec![local]);
        assert_eq!(fake.snapshots, 1);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(!has_orphans(&fake.receipts, &empty).unwrap());
    }

    #[tokio::test]
    async fn removed_import_cleans_encap_but_keeps_active_sid() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let sid = red_sid();
        receipt_sid(&receipts, sid, Behavior::Dt46, 10, 3);
        let row = encap_row(2);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        let local = Route::local(sid, Behavior::Dt46, 10, 7, SID_METRIC);
        fake.locals.push(local);
        fake.env.insert(10, vec![row]);
        let current = plan(EDGE);
        assert!(has_orphans(&fake.receipts, &current).unwrap());
        cleanup_with(&mut fake, &current).await.unwrap();
        assert_eq!(fake.deleted_encap, vec![row]);
        assert_eq!(fake.deleted_local, []);
        assert_eq!(fake.locals, vec![local]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(!has_orphans(&fake.receipts, &current).unwrap());
    }

    #[tokio::test]
    async fn active_receipts_and_unused_directory_are_unchanged() {
        let empty_dir = tempfile::tempdir().unwrap();
        let empty_receipts = Receipts::new(directory(&empty_dir)).unwrap();
        assert!(!has_orphans(&empty_receipts, &plan("")).unwrap());

        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let sid = red_sid();
        receipt_sid(&receipts, sid, Behavior::Dt46, 10, 3);
        let row = encap_row(3);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        let local = Route::local(sid, Behavior::Dt46, 10, 7, SID_METRIC);
        fake.locals.push(local);
        fake.env.insert(10, vec![row]);
        let current = imported_plan();
        assert!(!has_orphans(&fake.receipts, &current).unwrap());
        cleanup_with(&mut fake, &current).await.unwrap();
        assert_eq!(fake.link_calls, 0);
        assert_eq!(fake.snapshots, 0);
        assert_eq!(fake.deleted_local, []);
        assert_eq!(fake.deleted_encap, []);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn stale_boot_and_unrelated_entries_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let mut old_host = receipts.host_identity().clone();
        old_host.boot_id = "older-boot".into();
        let old_receipts = receipts.with_host(old_host);
        let claim = old_receipts
            .open(red_sid(), Behavior::Dt46, 10, Some((7, 3)))
            .unwrap()
            .expect("created stale receipt");
        drop(claim);
        std::fs::write(dir.path().join("notes.txt"), b"keep").unwrap();
        let mut fake = Fake::new(receipts, VrfLinks::new());
        let empty = plan("");
        assert!(!has_orphans(&fake.receipts, &empty).unwrap());
        cleanup_with(&mut fake, &empty).await.unwrap();
        assert_eq!(fake.link_calls, 0);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn conflicting_sid_retains_evidence_while_other_orphans_clean() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        receipt_sid(&receipts, blue_sid(), Behavior::Dt4, 11, 4);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3), (11, 4)]));
        let foreign = Route::local(red_sid(), Behavior::Dt46, 10, 7, 100);
        let blue_local = Route::local(blue_sid(), Behavior::Dt4, 11, 7, SID_METRIC);
        fake.locals.push(foreign);
        fake.locals.push(blue_local);
        let empty = plan("");
        assert!(has_orphans(&fake.receipts, &empty).unwrap());
        cleanup_with(&mut fake, &empty).await.unwrap();
        assert_eq!(fake.deleted_local, vec![blue_local]);
        assert_eq!(fake.locals, vec![foreign]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_vrf_interface_releases_only_the_stamped_rows() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let sid = red_sid();
        receipt_sid(&receipts, sid, Behavior::Dt46, 10, 3);
        let row = encap_row(4);
        // A stamp made for another interface index proves nothing here.
        let unproven = encap_row(5);
        let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
        book.reserve(row, 3).unwrap();
        book.reserve(unproven, 4).unwrap();
        book.sync().unwrap();
        drop(book);
        let foreign = encap_row(6);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 4)]));
        let local = Route::local(sid, Behavior::Dt46, 10, 7, SID_METRIC);
        fake.locals.push(local);
        fake.env.insert(10, vec![row, unproven, foreign]);
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.deleted_encap, [row]);
        assert_eq!(fake.deleted_local, [local]);
        assert_eq!(fake.env[&10], [unproven, foreign]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn missing_kernel_rows_forget_receipts_without_deleting() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        let row = encap_row(5);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.deleted_local, []);
        assert_eq!(fake.deleted_encap, []);
        assert_eq!(fake.snapshots, 3);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn encap_without_sid_receipt_needs_a_matching_snapshot_row() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let row = encap_row(6);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.snapshots, 1);
        assert_eq!(fake.deleted_encap, []);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

        fake.env.insert(10, vec![row]);
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.deleted_encap, vec![row]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn foreign_encap_row_is_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        let owned_row = encap_row(8);
        receipt_encap(&receipts, 3, &[owned_row]);
        let foreign = Route::encap(
            [10, 0, 8, 0].into(),
            24,
            10,
            "fd00:1:1:ffff::".parse().unwrap(),
            Mode::Encap,
            7,
            SID_METRIC,
        );
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        fake.env.insert(10, vec![foreign]);
        cleanup_with(&mut fake, &plan("")).await.unwrap();
        assert_eq!(fake.deleted_encap, []);
        assert_eq!(fake.env[&10], vec![foreign]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn kernel_failures_keep_receipts_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let sid = red_sid();
        receipt_sid(&receipts, sid, Behavior::Dt46, 10, 3);
        let row = encap_row(7);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 3)]));
        let local = Route::local(sid, Behavior::Dt46, 10, 7, SID_METRIC);
        fake.locals.push(local);
        fake.env.insert(10, vec![row]);
        let empty = plan("");
        fake.fail.insert("snapshot");
        assert!(cleanup_with(&mut fake, &empty).await.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        assert_eq!(fake.locals, vec![local]);
        assert_eq!(fake.env[&10], vec![row]);
        assert_eq!(fake.deleted_local, []);
        assert_eq!(fake.deleted_encap, []);

        // The VRF device is gone; the retained SID receipt is the only proof
        // of the encap book's VRF identity when the import retry runs.
        fake.links = VrfLinks::new();
        fake.fail.remove("snapshot");
        fake.fail.insert("encap_delete");
        assert!(cleanup_with(&mut fake, &empty).await.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        assert_eq!(fake.locals, vec![local]);
        assert_eq!(fake.env[&10], vec![row]);
        assert_eq!(fake.deleted_local, []);
        assert_eq!(fake.deleted_encap, []);

        fake.fail.remove("encap_delete");
        fake.fail.insert("local_delete");
        assert!(cleanup_with(&mut fake, &empty).await.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(fake.locals, vec![local]);
        assert_eq!(fake.deleted_encap, vec![row]);
        assert_eq!(fake.deleted_local, []);

        fake.fail.remove("local_delete");
        cleanup_with(&mut fake, &empty).await.unwrap();
        assert_eq!(fake.deleted_local, vec![local]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn obsolete_sid_drains_imports_before_rebinding_the_same_table() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, blue_sid(), Behavior::Dt46, 10, 3);
        let row = encap_row(1);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 9)]));
        fake.env.insert(10, vec![row]);
        let current = imported_plan();
        fake.fail.insert("snapshot");
        assert!(cleanup_with(&mut fake, &current).await.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        fake.fail.clear();
        cleanup_with(&mut fake, &current).await.unwrap();
        assert_eq!(fake.deleted_encap, [row]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn unbound_drain_uses_the_locked_identity_after_device_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        let held = receipts
            .open(red_sid(), Behavior::Dt46, 10, Some((7, 3)))
            .unwrap()
            .unwrap();
        let row = encap_row(1);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, Fake::links_with(&[(10, 9)]));
        fake.env.insert(10, vec![row]);
        drain_unbound(10, &mut fake, None, std::slice::from_ref(&held))
            .await
            .unwrap();
        assert_eq!(fake.deleted_encap, [row]);
        held.verify(&fake.receipts).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn unbound_drain_does_not_trust_a_single_empty_dump() {
        for links in [VrfLinks::new(), Fake::links_with(&[(10, 9)])] {
            let dir = tempfile::tempdir().unwrap();
            let receipts = Receipts::new(directory(&dir)).unwrap();
            let row = encap_row(1);
            receipt_encap(&receipts, 3, &[row]);
            let mut fake = Fake::new(receipts, links);
            fake.env.insert(10, vec![row]);
            fake.fail.insert("omit_imports");
            assert!(drain_unbound(10, &mut fake, None, &[]).await.is_err());
            assert_eq!(fake.env[&10], [row]);
            fake.env.clear();
            fake.snapshots = 0;
            drain_unbound(10, &mut fake, None, &[]).await.unwrap();
            assert_eq!(fake.snapshots, crate::fib::MAX_MISSED_READS);
        }
    }

    #[tokio::test]
    async fn unbound_drain_reports_revocation_during_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        let row = encap_row(1);
        receipt_encap(&receipts, 3, &[row]);
        let path = dir.path().join(receipts.encap_name(10));
        let mut fake = Fake::new(receipts, VrfLinks::new());
        fake.revoke = Some((0, path));
        fake.env.insert(10, vec![row]);
        assert!(drain_unbound(10, &mut fake, None, &[]).await.is_err());
        assert_eq!(fake.env[&10], [row]);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_orphan_blocks_only_its_table_and_sid_and_stays_visible_until_clean() {
        let dir = tempfile::tempdir().unwrap();
        let receipts = Receipts::new(directory(&dir)).unwrap();
        receipt_sid(&receipts, red_sid(), Behavior::Dt46, 10, 3);
        let row = encap_row(1);
        receipt_encap(&receipts, 3, &[row]);
        let mut fake = Fake::new(receipts, VrfLinks::new());
        fake.env.insert(10, vec![row]);
        fake.fail.insert("snapshot");
        let empty = plan("");
        let mut pending = Orphans::discover(&fake.receipts, &empty).unwrap();
        assert!(
            super::cleanup_with(&mut fake, &empty, &mut pending)
                .await
                .is_err()
        );
        let mut rows = Vec::new();
        pending.append_status(&mut rows, "snapshot failed");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].table_id, 10);
        assert!(!rows[0].ready && rows[0].reason.contains("snapshot failed"));
        assert_eq!(rows[0].sids, [red_sid().to_string()]);
        let both = Arc::new(imported_plan());
        let available = pending.available(&both);
        assert_eq!(available.vrfs.len(), 1);
        assert_eq!(available.vrfs[0].table_id, 11);
        let mut moved = (*both).clone();
        moved.vrfs[0].table_id = 12;
        assert_eq!(pending.available(&Arc::new(moved)).vrfs.len(), 1);
        fake.fail.clear();
        super::cleanup_with(&mut fake, &both, &mut pending)
            .await
            .unwrap();
        assert_eq!(fake.deleted_encap, [row]);
        assert_eq!(pending.available(&both).vrfs.len(), 2);
        rows.clear();
        pending.append_status(&mut rows, "");
        assert_eq!(rows, []);
    }
    // Cut power after every durable name, kernel add, kernel delete and
    // unlink. Both the confirmed candidate and the timer's rollback must
    // be recoverable from the same disk image, including partial DT4/DT6.
    #[tokio::test(start_paused = true)]
    async fn locator_crash_at_each_write_recovers_either_committed_plan() {
        let original = plan(EDGE);
        let candidate = plan(&EDGE.replace("fd00:1:1::", "fd00:1:2::"));
        let services = |p: &ResolvedSrv6| {
            let s = p.vrfs[1].sids;
            [
                (s.dt4.unwrap(), Behavior::Dt4),
                (s.dt6.unwrap(), Behavior::Dt6),
            ]
        };
        let old = services(&original);
        let new = services(&candidate);
        let row = |(sid, action)| Route::local(sid, action, 11, 7, SID_METRIC);
        for cut in 0..=8 {
            for target in [&original, &candidate] {
                let dir = tempfile::tempdir().unwrap();
                let receipts = Receipts::new(directory(&dir)).unwrap();
                let mut fake = Fake::new(receipts, Fake::links_with(&[(11, 3)]));
                for (i, service) in old.into_iter().rev().enumerate() {
                    if cut < 6 + i * 2 {
                        receipt_sid(&fake.receipts, service.0, service.1, 11, 3);
                    }
                    if cut < 5 + i * 2 {
                        fake.locals.push(row(service));
                    }
                }
                for (i, service) in new.into_iter().enumerate() {
                    if cut > i * 2 {
                        receipt_sid(&fake.receipts, service.0, service.1, 11, 3);
                    }
                    if cut >= 2 + i * 2 {
                        fake.locals.push(row(service));
                    }
                }
                let keep = services(target).map(row);
                let expected: Vec<_> = fake
                    .locals
                    .iter()
                    .copied()
                    .filter(|r| keep.contains(r))
                    .collect();
                cleanup_with(&mut fake, target).await.unwrap();
                assert_eq!(fake.locals, expected, "cut {cut}");
                assert!(!has_orphans(&fake.receipts, target).unwrap());
                for (sid, action) in services(target) {
                    if fake.locals.contains(&row((sid, action))) {
                        assert!(fake.receipts.open(sid, action, 11, None).unwrap().is_some());
                    }
                }
            }
        }
    }
}
