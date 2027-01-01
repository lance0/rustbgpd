//! The RIB publishes keys, never an authoritative new row. Re-read the
//! selected candidates for just those keys and use the regular FIB diff.
use super::{
    Batch, FibRuntimeConfig, FibRuntimeEvent, FibRuntimeState, FibRuntimeStatus, FibStatusRows,
    FibStatusText, HeldRetry, RIB_QUERY_TIMEOUT, UnicastFib, UnresolvedHolds, apply_plan,
    delta_receipt, installed_reason, matches_installed, max_install_paths, op_route,
    persist_owned_state, prefix_addr, query_fib_exact, status_for_route, status_route_key,
};
use crate::fib::{
    FibIntent, FibIntentBuilder, FibKernelRoute, FibKernelSnapshot, FibOwnedState, FibPlan,
    FibRouteKey, compute_fib_diff,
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

#[derive(Default)]
pub(super) struct Queue {
    armed: bool,
    excluded: BTreeSet<Prefix>,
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
        let Some(rejections) = status.len().checked_sub(owned.routes.len()) else {
            return;
        };
        if !complete
            || owned.receipt_pending
            || config.tables.is_empty()
            || config
                .tables
                .iter()
                .any(|table| table.max_routes.is_some() || config.uses_peer_groups(table))
            || !owned.in_flight.is_empty()
            || !unresolved.routes.is_empty()
            || rejections > delta_receipt::DELTA_CAPACITY
            || (!owned.routes.is_empty()
                && (status[rejections].state != FibRuntimeState::Installed
                    || status[status.len() - 1].state != FibRuntimeState::Installed))
            || !fib.delta_current()
        {
            return;
        }
        for row in status.iter().take(rejections) {
            if row.state != FibRuntimeState::Rejected
                || row.sampling.is_some()
                || owned.routes.contains_key(&status_route_key(row))
            {
                return;
            }
            self.excluded.insert(row.prefix);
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
        let Some((intent, mut plan)) = (tokio::select! {
            biased;
            () = shutdown.cancelled() => return false,
            result = project(config, rib, &dirty, owned) => result,
        }) else {
            return false;
        };
        answered.retain(|key| {
            !owned
                .routes
                .get(key)
                .is_some_and(|row| owned.awaits_best(row))
        });
        if plan.ops.is_empty() {
            return fib.delta_current() && publish(status, answered.into_iter(), owned);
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
        publish(
            status,
            ops.iter().map(|op| op_route(op).key).chain(answered),
            owned,
        )
    }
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

fn publish(
    status: &watch::Sender<Arc<FibStatusRows>>,
    keys: impl Iterator<Item = FibRouteKey>,
    owned: &FibOwnedState,
) -> bool {
    let mut keys = keys.peekable();
    if keys.peek().is_none() {
        return true;
    }
    let current = status.borrow().clone();
    let Some(updated) = patch_status(&current, keys, owned) else {
        return false;
    };
    status.send_replace(Arc::new(updated));
    true
}

async fn project(
    config: &FibRuntimeConfig,
    rib: &mpsc::Sender<RibUpdate>,
    dirty: &BTreeSet<Prefix>,
    owned: &mut FibOwnedState,
) -> Option<(FibIntent, FibPlan)> {
    let mut builder = FibIntentBuilder::new_exact(&config.tables, &BTreeMap::new())
        .with_policies(&config.policies.chains);
    let mut present = BTreeSet::new();
    query_fib_exact(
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
    let intent = builder.finish();
    if !intent.drops.is_empty()
        || !intent.filter_drop_totals.is_empty()
        || !intent.frozen_tables.is_empty()
    {
        return None;
    }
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
    plan.drops.is_empty().then_some((intent, plan))
}

// An armed queue has a rejected prefix followed by sorted installed rows.
// Borrow the published labels even for a one-key change on a large table.
fn installed_in(
    current: &FibStatusRows,
    table: crate::fib::FibTableKey,
) -> Option<&FibRuntimeStatus> {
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
            status,
        );
    }
    current.patch_installed(&changes)
}
