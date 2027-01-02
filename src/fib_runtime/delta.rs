//! The RIB publishes keys, never an authoritative new row. Re-read the
//! selected candidates for just those keys and use the regular FIB diff.
use super::{
    Batch, FibRuntimeConfig, FibRuntimeEvent, FibRuntimeState, FibRuntimeStatus, FibStatusRows,
    FibStatusText, HeldRetry, RIB_QUERY_TIMEOUT, UnicastFib, UnresolvedHolds, apply_plan,
    delta_receipt, filter_drop_sampling, indexed_tables, installed_reason, matches_installed,
    max_install_paths, op_route, persist_owned_state, prefix_addr, query_fib_exact,
    status_for_drop, status_for_route, status_route_key,
};
use crate::fib::{
    FibDrop, FibDropSampling, FibFilterDropKind, FibIntent, FibIntentBuilder, FibKernelRoute,
    FibKernelSnapshot, FibOwnedState, FibPlan, FibRouteKey, FibTableKey,
    MAX_SAMPLED_DROPS_PER_TABLE_REASON, compute_fib_diff,
};
use crate::fib_common::table_allows_prefix;
use crate::kernel_route_notify::{KernelRouteEvent, KernelRouteEventKind};
use crate::route_event_window::RouteEventWindow;
use rustbgpd_rib::RibUpdate;
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::Prefix;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const WINDOW: Duration = Duration::from_millis(25);
const DENIED: &str = FibFilterDropKind::PolicyDenied.reason_label();

/// What the policy rejected in one batch.
struct Denied {
    rows: BTreeMap<FibRouteKey, FibDrop>,
    /// All best routes after the batch, `[IPv4, IPv6]`, if they can be counted.
    best_routes: Option<[usize; 2]>,
}

#[derive(Default)]
pub(super) struct Queue {
    armed: bool,
    excluded: BTreeSet<Prefix>,
    /// For each table with a policy or a limit, its installed and unresolved
    /// routes: those that the limit counts. The policy rejected every other
    /// best route that the status does not show as rejected for another reason,
    /// so nothing needs to remember which ones.
    accounted: BTreeMap<FibTableKey, usize>,
    dirty: BTreeSet<Prefix>,
    deadline: Option<tokio::time::Instant>,
    journal: delta_receipt::Journal,
}

impl Queue {
    pub(super) fn pending(&self) -> bool {
        !self.dirty.is_empty()
    }

    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(super) fn after_pass<F: UnicastFib>(
        &mut self,
        complete: bool,
        fib: &mut F,
        config: &FibRuntimeConfig,
        owned: &FibOwnedState,
        unresolved: &UnresolvedHolds,
        status: &FibStatusRows,
    ) {
        self.reset();
        // The full publication is [rejections, installed, unresolved, failures].
        // Local-origin rows with unspecified next hops, for example, must
        // not force an unrelated remote change to scan the whole table.
        // Never infer absence from a sampled rejection list.
        let installed_end = status
            .len()
            .saturating_sub(unresolved.resolution.blocked.len());
        let Some(rejections) = installed_end.checked_sub(owned.routes.len()) else {
            return;
        };
        if !complete
            || owned.receipt_pending
            || config.tables.is_empty()
            || config.tables.iter().any(|table| {
                // In the main table the rows of other programs, at any metric,
                // and the host's routes to our neighbors decide as well. Only
                // a full pass reads them.
                table.is_main()
                    || config.uses_peer_groups(table)
                // A limit decides together with the restart hold.
                    || (table.max_routes.is_some() && owned.recovery.is_some())
            })
            || !owned.in_flight.is_empty()
            || !unresolved.routes.is_empty()
            || rejections > delta_receipt::DELTA_CAPACITY
            || (!owned.routes.is_empty()
                && (status[rejections].state != FibRuntimeState::Installed
                    || status[installed_end - 1].state != FibRuntimeState::Installed))
            || !fib.delta_current()
        {
            return;
        }
        // A policy rejection is final until the route or the policy changes.
        // During a restart hold it is no answer for a held row, and held rows
        // without a best route would spoil the count below.
        let settled = owned.recovery.is_none();
        if settled {
            self.accounted = config
                .tables
                .iter()
                .filter(|table| table.policy.is_some() || table.max_routes.is_some())
                .map(|table| (table_key(table), 0))
                .collect();
        }
        for row in status.iter().take(rejections) {
            let key = status_route_key(row);
            if row.state != FibRuntimeState::Rejected || owned.routes.contains_key(&key) {
                return;
            }
            if settled && row.reason.as_str() == DENIED {
                continue;
            }
            if row.sampling.is_some() {
                return;
            }
            self.excluded.insert(row.prefix);
        }
        if !self.accounted.is_empty() {
            for key in owned
                .routes
                .keys()
                .chain(unresolved.resolution.blocked.keys())
            {
                if let Some(count) = self.accounted.get_mut(&key.table_key()) {
                    *count += 1;
                }
            }
        }
        self.armed = true;
    }

    /// Our own deletes also arrive on the coalescing drift channel. Only
    /// ignore that hint while every kernel mutation is already accounted for.
    pub(super) fn confirmed_echo<F: UnicastFib>(
        &self,
        event: &KernelRouteEvent,
        fib: &mut F,
    ) -> bool {
        self.armed && event.kind == KernelRouteEventKind::Del && fib.delta_current()
    }

    pub(super) fn enqueue(&mut self, prefix: Option<Prefix>, window: &mut RouteEventWindow) {
        if self.armed
            && let Some(prefix) = prefix
            && !self.excluded.contains(&prefix)
        {
            self.dirty.insert(prefix);
            if self.dirty.len() <= delta_receipt::DELTA_CAPACITY {
                self.deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + WINDOW);
                return;
            }
        }
        self.reset();
        window.changed();
    }

    pub(super) async fn due(&self) {
        match self.deadline {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    /// Take the keys that a batch will read out of the counts.
    fn uncount(
        &mut self,
        dirty: &BTreeSet<Prefix>,
        owned: &FibOwnedState,
        unresolved: &UnresolvedHolds,
    ) {
        for (&table, count) in &mut self.accounted {
            *count -= count_in(table, dirty, |key| {
                owned.routes.contains_key(key) || unresolved.resolution.blocked.contains_key(key)
            });
        }
    }

    /// Count them as they will be after the batch. False asks for a full pass:
    /// a table would exceed its limit.
    fn count(
        &mut self,
        config: &FibRuntimeConfig,
        dirty: &BTreeSet<Prefix>,
        intent: &FibIntent,
        unresolved: &UnresolvedHolds,
    ) -> bool {
        for (&table, count) in &mut self.accounted {
            *count += count_in(table, dirty, |key| {
                intent.routes.contains_key(key)
                    || intent.retained_keys.contains(key)
                    || unresolved.resolution.blocked.contains_key(key)
            });
        }
        config.tables.iter().all(|table| {
            let count = self.accounted.get(&table_key(table));
            table
                .max_routes
                .is_none_or(|limit| count.is_some_and(|&count| count <= limit as usize))
        })
    }

    /// False transfers the entire batch to the next full pass. No further
    /// deltas may use the old proof, even if some writes were confirmed.
    #[expect(
        clippy::too_many_arguments,
        reason = "shares the full pass's actor state and publication channels"
    )]
    pub(super) async fn apply<F: UnicastFib>(
        &mut self,
        config: &FibRuntimeConfig,
        rib: &mpsc::Sender<RibUpdate>,
        fib: &mut F,
        metrics: &BgpMetrics,
        status: &watch::Sender<Arc<FibStatusRows>>,
        events: &broadcast::Sender<FibRuntimeEvent>,
        owned: &mut FibOwnedState,
        unresolved: &mut UnresolvedHolds,
        shutdown: &CancellationToken,
        candidate_changes: Option<&broadcast::Receiver<Option<Prefix>>>,
    ) -> bool {
        self.deadline = None;
        let started = tokio::time::Instant::now();
        let dirty = std::mem::take(&mut self.dirty);
        if !self.armed
            || dirty.is_empty()
            || dirty.len().saturating_mul(config.tables.len()) > delta_receipt::DELTA_CAPACITY
            || !fib.delta_current()
        {
            return false;
        }
        // An unchanged answer writes nothing to the kernel but ends the hold
        // that the status reports.
        let mut answered: Vec<_> = held_keys(config, &dirty, owned).collect();
        answered.extend(blocked_keys(config, &dirty, unresolved));
        self.uncount(&dirty, owned, unresolved);
        let Some((intent, mut plan, mut denied)) = (tokio::select! {
            biased;
            () = shutdown.cancelled() => return false,
            result = project(config, rib, &dirty, owned, &mut unresolved.resolution) => result,
        }) else {
            return false;
        };
        // With more changes waiting, the count can include a route that this
        // batch did not read. The next batch then counts.
        if candidate_changes.is_some_and(|changes| !changes.is_empty()) {
            denied.best_routes = None;
        }
        metrics.record_fib_routes_rejected(DENIED, denied.rows.len() as u64);
        answered.retain(|key| {
            !owned
                .routes
                .get(key)
                .is_some_and(|row| owned.awaits_best(row))
        });
        answered.extend(blocked_keys(config, &dirty, unresolved));
        if !self.count(config, &dirty, &intent, unresolved) {
            return false;
        }
        if plan.ops.is_empty() {
            metrics.set_fib_routes_unresolved(unresolved.resolution.blocked.len());
            return fib.delta_current()
                && self.publish(
                    status,
                    config,
                    owned,
                    unresolved,
                    &dirty,
                    &denied,
                    answered.into_iter(),
                );
        }
        if !fib.delta_current() {
            return false;
        }
        let ops: Vec<_> = plan
            .ops
            .iter()
            .map(|pending| pending.expand(&intent, owned))
            .collect();
        if let Err(error) = self.journal.stage(config, owned, &ops) {
            let path = config.owned_state_path.as_deref();
            if owned.routes.is_empty() && path.is_some_and(|path| !path.exists()) {
                debug!("the first general FIB installation writes a full receipt");
            } else {
                warn!(%error, "general FIB delta needs a full receipt before apply");
            }
            // No request left the actor. Compact even for no-op recovery
            // (old-format base, or a full journal).
            owned.receipt_pending = persist_owned_state(config, owned, metrics).is_err();
            return false;
        }
        let mut outcome = apply_plan(
            config,
            fib,
            metrics,
            owned,
            unresolved,
            &mut plan,
            &intent,
            &BTreeMap::new(),
            &HeldRetry::None,
            events,
            shutdown,
            Batch::Delta,
        )
        .await;
        std::mem::take(&mut outcome.changes).log(started, true);
        if let Err(error) = self.journal.settled(config, owned, &ops) {
            warn!(%error, "general FIB delta could not retire attempted targets");
            owned.receipt_pending = persist_owned_state(config, owned, metrics).is_err();
            return false;
        }
        if shutdown.is_cancelled()
            || outcome.interrupted
            || !outcome.failures.is_empty()
            || !unresolved.routes.is_empty()
            || !owned.in_flight.is_empty()
            || !fib.delta_current()
        {
            return false;
        }
        let keys = ops.iter().map(|op| op_route(op).key).chain(answered);
        self.publish(status, config, owned, unresolved, &dirty, &denied, keys)
    }

    /// Show a finished batch. False asks for a full pass.
    #[expect(
        clippy::too_many_arguments,
        reason = "the batch and the state it changed, as in apply"
    )]
    fn publish(
        &self,
        status: &watch::Sender<Arc<FibStatusRows>>,
        config: &FibRuntimeConfig,
        owned: &FibOwnedState,
        unresolved: &UnresolvedHolds,
        dirty: &BTreeSet<Prefix>,
        denied: &Denied,
        keys: impl Iterator<Item = FibRouteKey>,
    ) -> bool {
        let mut current = status.borrow().clone();
        let Ok(rejections) = self.rejections(&current, config, owned, dirty, denied) else {
            return false;
        };
        let mut keys = keys.peekable();
        if keys.peek().is_none() && rejections.is_none() {
            return true;
        }
        if let Some(rows) = rejections {
            current = Arc::new(current.with_rejections(rows));
        }
        let Some(updated) = patch_status(&current, keys, owned, unresolved) else {
            return false;
        };
        status.send_replace(Arc::new(updated));
        true
    }

    /// The leading status rows after a batch, or `None` if they stay. An error
    /// asks for a full pass: too few examples are left to show.
    fn rejections(
        &self,
        current: &FibStatusRows,
        config: &FibRuntimeConfig,
        owned: &FibOwnedState,
        dirty: &BTreeSet<Prefix>,
        denied: &Denied,
    ) -> Result<Option<Vec<FibRuntimeStatus>>, ()> {
        if self.accounted.is_empty() {
            return Ok(None);
        }
        let tables = indexed_tables(config);
        let (labels, intent) = (BTreeMap::new(), FibIntent::default());
        let mut reasons = BTreeMap::new();
        let mut fresh: BTreeMap<_, _> = denied
            .rows
            .iter()
            .map(|(key, drop)| {
                let devices = &mut BTreeMap::new();
                let row = status_for_drop(
                    &tables,
                    &labels,
                    &mut reasons,
                    devices,
                    &intent,
                    owned,
                    drop,
                );
                (*key, row)
            })
            .collect();
        let old = || {
            current
                .iter()
                .take_while(|row| row.state == FibRuntimeState::Rejected)
        };
        let mut rows = Vec::new();
        // Examples and total of each table.
        let mut shown: BTreeMap<FibTableKey, (usize, usize)> = BTreeMap::new();
        // Routes rejected for another reason. The limit does not count them.
        let mut others: BTreeMap<FibTableKey, usize> = BTreeMap::new();
        for row in old() {
            let key = status_route_key(row);
            if row.reason.as_str() != DENIED {
                *others.entry(key.table_key()).or_default() += 1;
                rows.push(row.clone());
                continue;
            }
            let (examples, total) = shown.entry(key.table_key()).or_default();
            *total = row.sampling.as_ref().map_or(*total + 1, |sampling| {
                usize::try_from(sampling.total_rows).unwrap_or(usize::MAX)
            });
            let row = if dirty.contains(&row.prefix) {
                fresh.remove(&key)
            } else {
                Some(row.clone())
            };
            *examples += usize::from(row.is_some());
            rows.extend(row);
        }
        for (key, row) in fresh {
            let (examples, _) = shown.entry(key.table_key()).or_default();
            if *examples < MAX_SAMPLED_DROPS_PER_TABLE_REASON {
                *examples += 1;
                rows.push(row);
            }
        }
        for (table, accounted) in &self.accounted {
            if tables[table].policy.is_none() {
                continue;
            }
            let (examples, total) = shown.entry(*table).or_default();
            if let Some(best) = denied.best_routes {
                let families = &tables[table].families;
                let has = |name: &str| families.iter().any(|family| family == name);
                let routes = usize::from(has("ipv4_unicast")) * best[0]
                    + usize::from(has("ipv6_unicast")) * best[1];
                let others = others.get(table).copied().unwrap_or_default();
                *total = routes.saturating_sub(accounted + others);
                if *examples < (*total).min(MAX_SAMPLED_DROPS_PER_TABLE_REASON / 2) {
                    return Err(());
                }
            }
            *total = (*total).max(*examples);
        }
        for row in &mut rows {
            if row.reason.as_str() == DENIED {
                let (examples, total) = shown[&status_route_key(row).table_key()];
                let sampling = filter_drop_sampling(&FibDropSampling::new(examples, total as u64));
                if row.sampling != sampling {
                    row.sampling = sampling;
                }
            }
        }
        Ok((!old().eq(&rows)).then_some(rows))
    }
}

fn table_key(table: &super::FibTableConfig) -> FibTableKey {
    FibTableKey {
        table_id: table.table_id,
        metric: table.metric,
    }
}

fn count_in(
    table: FibTableKey,
    dirty: &BTreeSet<Prefix>,
    has: impl Fn(&FibRouteKey) -> bool,
) -> usize {
    dirty
        .iter()
        .filter(|&&prefix| {
            has(&FibRouteKey {
                table_id: table.table_id,
                metric: table.metric,
                prefix,
            })
        })
        .count()
}

fn blocked_keys<'a>(
    config: &'a FibRuntimeConfig,
    dirty: &'a BTreeSet<Prefix>,
    unresolved: &'a UnresolvedHolds,
) -> impl Iterator<Item = FibRouteKey> + 'a {
    config
        .tables
        .iter()
        .filter(|t| t.resolve_via_table.is_some())
        .flat_map(move |table| {
            dirty.iter().filter_map(move |&prefix| {
                let key = FibRouteKey {
                    table_id: table.table_id,
                    metric: table.metric,
                    prefix,
                };
                unresolved
                    .resolution
                    .blocked
                    .contains_key(&key)
                    .then_some(key)
            })
        })
}

fn held_keys<'a>(
    config: &'a FibRuntimeConfig,
    dirty: &'a BTreeSet<Prefix>,
    owned: &'a FibOwnedState,
) -> impl Iterator<Item = FibRouteKey> + 'a {
    let tables = owned.recovery.map_or(&[][..], |_| &config.tables);
    tables.iter().flat_map(move |table| {
        dirty.iter().filter_map(move |&prefix| {
            let key = FibRouteKey {
                table_id: table.table_id,
                metric: table.metric,
                prefix,
            };
            let row = owned.routes.get(&key)?;
            owned.awaits_best(row).then_some(key)
        })
    })
}

async fn project(
    config: &FibRuntimeConfig,
    rib: &mpsc::Sender<RibUpdate>,
    dirty: &BTreeSet<Prefix>,
    owned: &mut FibOwnedState,
    resolution: &mut super::resolution::Resolution,
) -> Option<(FibIntent, FibPlan, Denied)> {
    let mut builder = FibIntentBuilder::new_exact(&config.tables, &BTreeMap::new())
        .with_policies(&config.policies.chains)
        .reporting_denials();
    let mut present = BTreeSet::new();
    let read = query_fib_exact(
        rib,
        dirty.iter().copied().collect(),
        max_install_paths(config),
        config.multipath_relax,
        config.link_bandwidth_weighted,
        tokio::time::Instant::now() + RIB_QUERY_TIMEOUT,
        &mut builder,
        &mut present,
        owned,
    )
    .await
    .ok()?;
    if owned.receipt_pending {
        // An answer changed the saved row although nothing else changes.
        return None;
    }
    let mut intent = builder.finish();
    let mut denials = BTreeMap::new();
    for drop in std::mem::take(&mut intent.drops) {
        match drop.filter_key_and_kind() {
            Some((key, FibFilterDropKind::PolicyDenied)) => denials.insert(key, drop),
            _ => return None,
        };
    }
    // While the restart waits, only a full pass counts rejections.
    if (!denials.is_empty() && owned.recovery.is_some())
        || !intent.filter_drop_totals.is_empty()
        || !intent.frozen_tables.is_empty()
    {
        return None;
    }
    #[cfg(target_os = "linux")]
    resolution.project(config, &mut intent, owned, Some(dirty));
    // No global map walks: these receipts are also exact kernel evidence
    // only while the subscriber remains current. Clones reset pass marks.
    let mut prior = FibOwnedState::default();
    let mut observed = FibKernelSnapshot::default();
    for table in &config.tables {
        for &prefix in dirty {
            let key = FibRouteKey {
                table_id: table.table_id,
                metric: table.metric,
                prefix,
            };
            if present.contains(&prefix)
                && table_allows_prefix(table, prefix)
                && !intent.routes.contains_key(&key)
                && !intent.retained_keys.contains(&key)
                && !denials.contains_key(&key)
                && !resolution.blocked.contains_key(&key)
            {
                return None;
            }
            if let Some(row) = owned.routes.get(&key) {
                if row.held() || (owned.awaits_best(row) && !present.contains(&prefix)) {
                    return None;
                }
                prior.routes.insert(key, row.clone());
                observed.routes.insert(
                    key,
                    FibKernelRoute {
                        protocol: row.protocol,
                        target: row.target.clone(),
                    },
                );
            }
        }
    }
    let plan = compute_fib_diff(&intent, &prior, &observed);
    let denied = Denied {
        rows: denials,
        best_routes: Some(read.best_routes),
    };
    plan.drops.is_empty().then_some((intent, plan, denied))
}

// An armed queue has a rejected prefix followed by sorted installed rows.
// Borrow the published labels even for a one-key change on a large table.
fn installed_in(current: &FibStatusRows, table: FibTableKey) -> Option<&FibRuntimeStatus> {
    let mut lo = 0;
    let mut hi = current.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let row = &current[mid];
        if row.state == FibRuntimeState::Rejected || status_route_key(row).table_key() < table {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    current
        .get(lo)
        .filter(|row| status_route_key(row).table_key() == table)
}

fn patch_status(
    current: &FibStatusRows,
    keys: impl Iterator<Item = FibRouteKey>,
    owned: &FibOwnedState,
    unresolved: &UnresolvedHolds,
) -> Option<FibStatusRows> {
    let mut changes = BTreeMap::new();
    let mut last: Option<FibRuntimeStatus> = None;
    for key in keys {
        let status = owned.routes.get(&key).map(|row| {
            let status = match &last {
                Some(prev) if matches_installed(prev, row, owned) => {
                    FibRuntimeStatus::with_shared_value(key.prefix, Arc::clone(prev.shared_value()))
                }
                _ => {
                    let table = key.table_key();
                    let labels = last
                        .as_ref()
                        .filter(|prev| status_route_key(prev).table_key() == table)
                        .or_else(|| installed_in(current, table));
                    match labels {
                        Some(shared) => super::status_for_route_in(
                            row,
                            shared.table_name.clone(),
                            FibRuntimeState::Installed,
                            Some(&shared.reason)
                                .filter(|text| text.as_str() == installed_reason(row, owned))
                                .cloned()
                                .unwrap_or_else(|| {
                                    FibStatusText::new(installed_reason(row, owned))
                                }),
                        ),
                        None => status_for_route(
                            row,
                            FibRuntimeState::Installed,
                            installed_reason(row, owned),
                        ),
                    }
                }
            };
            last = Some(status.clone());
            status
        });
        changes.insert(
            (
                key.table_id,
                key.metric,
                prefix_addr(key.prefix),
                key.prefix.prefix_len(),
            ),
            status.or_else(|| unresolved.resolution.blocked.get(&key).cloned()),
        );
    }
    if !unresolved.resolution.blocked.is_empty()
        || current
            .get(current.len().saturating_sub(1))
            .is_some_and(|r| r.state == FibRuntimeState::Unresolved)
    {
        current.patch_forwarding(&changes)
    } else {
        current.patch_installed(&changes)
    }
}
