//! Reconcile the last committed plan. Retained bindings keep their kernel
//! and RIB ownership; removed bindings surrender it before any new claim.
use super::{Linux, Rib, Route, SidMonitor, Vrf, VrfState, imports::Imports};
use crate::config::{ResolvedSrv6, ResolvedVrf, VrfSids};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::warn;

pub(super) struct Active {
    pub kernel: Linux,
    pub imports: Option<Imports>,
    pub vrfs: Vec<Vrf>,
    pub retired: Vec<Vrf>,
    pub orphans: super::receipt::Orphans,
    plan: Arc<ResolvedSrv6>,
    monitor: SidMonitor,
    claims: Vec<Route>,
}

pub(super) async fn hand_off_conflicts(
    vrfs: &mut [Vrf],
    rd_owners: &std::collections::HashMap<rustbgpd_wire::RouteDistinguisher, u32>,
    rib: &Rib,
) -> Result<(), String> {
    for v in vrfs {
        let table = v.status.table_id;
        v.withdraw_conflicts(rib, |rd| rd_owners.get(&rd).is_some_and(|id| *id != table))
            .await?;
    }
    Ok(())
}

impl Vrf {
    pub(super) fn mark_pending(&self, row: &mut VrfState, reason: &str) {
        row.ready = false;
        row.reason = format!("configuration pending: {reason}");
        row.announced_routes = self.announced_count();
    }

    // A binding in removal still owns its SIDs and, until the published ones
    // have gone, its table. It does not own its RD: the RIB has acknowledged
    // every withdrawal by then.
    fn overlaps(&self, next: &ResolvedVrf) -> bool {
        (self.status.table_id == next.table_id && !self.services.is_empty())
            || self
                .owned_sids()
                .any(|sid| next.sids.addresses().any(|s| s == sid))
    }

    fn only_former(&self) -> bool {
        self.services.is_empty()
    }
}

// A route whose SID belongs to this router is not imported. That holds for
// each SID until it is removed, not only for those of the plan.
pub(super) fn with_owned_locators<'a>(
    plan: &'a ResolvedSrv6,
    vrfs: impl Iterator<Item = &'a Vrf>,
) -> Cow<'a, ResolvedSrv6> {
    let mut all = Cow::Borrowed(plan);
    if plan.vrfs.iter().any(|v| !v.import_route_targets.is_empty()) {
        let mut prefixes: BTreeSet<_> = plan.locators.iter().map(|l| l.prefix).collect();
        // A drained VRF can wait for a former SID under another locator.
        for set in vrfs.flat_map(Vrf::sets).filter(|s| !s.services.is_empty()) {
            if prefixes.insert(set.locator.prefix) {
                all.to_mut().locators.push(set.locator.clone());
            }
        }
    }
    all
}

fn imports_into(plan: &ResolvedSrv6, table: u32) -> bool {
    plan.vrfs
        .iter()
        .any(|v| v.table_id == table && !v.import_route_targets.is_empty())
}

impl Active {
    #[cfg(test)]
    // Keep receipt-only probes independent of host link changes until the test signals loss.
    pub(super) fn control_sid_events(&mut self) -> watch::Sender<()> {
        let (tx, rx) = watch::channel(());
        self.monitor = SidMonitor::new(rx);
        self.monitor.refresh();
        tx
    }

    pub async fn new(
        mut kernel: Linux,
        vrfs: Vec<Vrf>,
        plan: Arc<ResolvedSrv6>,
        rib: &Rib,
    ) -> Result<Self, String> {
        let monitor = Self::monitor(&kernel, &vrfs);
        let imports = Imports::start(&plan, rib, &mut kernel).await?;
        Ok(Self {
            kernel,
            imports,
            vrfs,
            plan,
            monitor,
            claims: Vec::new(),
            retired: Vec::new(),
            orphans: super::receipt::Orphans::default(),
        })
    }

    fn monitor(kernel: &Linux, vrfs: &[Vrf]) -> SidMonitor {
        let sets = vrfs
            .iter()
            .flat_map(|v| std::iter::once(v).chain(v.wanted.as_deref()));
        SidMonitor::new(kernel.feed.local_sid_events(sets.flat_map(Vrf::owned_sids)))
    }

    pub async fn apply_plan(
        &mut self,
        plan: &Arc<ResolvedSrv6>,
        rib: &Rib,
        stop: &CancellationToken,
    ) -> Result<(), String> {
        if self.orphans.is_empty() {
            return self.change(plan, rib, stop).await;
        }
        let cleanup = self.orphans.retry(&mut self.kernel, plan).await;
        let available = self.orphans.available(plan);
        let change = if self.plan != available || !self.retired.is_empty() {
            self.change(&available, rib, stop).await
        } else {
            Ok(())
        };
        cleanup?;
        change?;
        if self.orphans.is_empty() {
            Ok(())
        } else {
            Err(super::receipt::RETAINED.into())
        }
    }

    async fn reconfigure_imports(
        &mut self,
        plan: &ResolvedSrv6,
        rib: &Rib,
        stop: &CancellationToken,
    ) -> Result<(), String> {
        let plan = with_owned_locators(plan, self.vrfs.iter().chain(&self.retired));
        Imports::reconfigure(
            &mut self.imports,
            &plan,
            rib,
            &mut self.kernel,
            stop,
            &self.vrfs,
        )
        .await
    }

    // Compare the next plan with the SIDs that are really published. An
    // earlier edit can still be waiting for its own.
    fn retained(&self, next: &ResolvedSrv6) -> BTreeMap<u32, bool> {
        let published: BTreeMap<_, _> = self
            .vrfs
            .iter()
            .map(|v| (v.status.table_id, v.published_sids()))
            .collect();
        retained_tables(&self.plan, next, |v| {
            published.get(&v.table_id).copied().unwrap_or(v.sids)
        })
    }

    pub async fn change(
        &mut self,
        plan: &Arc<ResolvedSrv6>,
        rib: &Rib,
        stop: &CancellationToken,
    ) -> Result<(), String> {
        // A rapid remove + add can coalesce into one watch value. Never
        // carry a receipt across a change of device, underlay or SID.
        let retained = self.retained(plan);
        for table in self.plan.continuous_tables(plan) {
            if !retained.contains_key(&table)
                && let Some(v) = self.vrfs.iter().find(|v| v.status.table_id == table)
            {
                // The plan output compared the two configurations. It cannot
                // know that the SIDs of the earlier one were never published.
                warn!(vrf=%v.status.name, table, "SRv6 VRF loses traffic: the new SIDs need an address that it still announces");
            }
        }
        let mut kept = (*self.plan).clone();
        kept.vrfs.retain(|v| retained.contains_key(&v.table_id));
        // Imports switched off on a retained VRF drain with the removals.
        for v in &mut kept.vrfs {
            if !imports_into(plan, v.table_id) {
                v.import_route_targets.clear();
            }
        }
        let mut errors = Vec::new();
        let mut refused = false;
        if kept.vrfs != self.plan.vrfs {
            let mut ids: BTreeSet<_> = kept.vrfs.iter().map(|v| v.table_id).collect();
            for vrf in &mut self.vrfs {
                if !ids.contains(&vrf.status.table_id)
                    && let Err(error) = vrf.withdraw_all(rib).await
                {
                    errors.push(format!("{}: {error}", vrf.status.name));
                    ids.insert(vrf.status.table_id);
                }
            }
            refused = !errors.is_empty();
            if refused {
                kept.vrfs = self
                    .plan
                    .vrfs
                    .iter()
                    .filter(|v| ids.contains(&v.table_id))
                    .cloned()
                    .collect();
            }
            if let Err(error) = self.reconfigure_imports(&kept, rib, stop).await {
                errors.push(error);
                // A partial drain leaves failed tables in the import owner.
                // Keep their SIDs and remap the survivors after compaction.
                if let Some(imports) = &mut self.imports {
                    imports.retain_pending(&mut ids, &self.plan, &mut kept);
                }
            }
            self.plan = Arc::new(kept);
            self.retired.extend(
                self.vrfs
                    .extract_if(.., |v| !ids.contains(&v.status.table_id)),
            );
            self.monitor = Self::monitor(&self.kernel, &self.vrfs);
        }
        self.drain_retired(plan, rib, &mut errors).await;
        let mut next = (**plan).clone();
        if !errors.is_empty() {
            // Without the withdrawal, or under another source, nothing of the
            // old plan may mix with the new one.
            if refused
                || self.plan.source_address != plan.source_address
                || self.plan.underlay_device != plan.underlay_device
            {
                return Err(errors.join("; "));
            }
            self.hold_back(&retained, &mut next);
            if next == *self.plan {
                return Err(errors.join("; "));
            }
        }

        // Cross-table RD moves cannot coexist. Withdraw the former
        // publisher before the new one may use the same (RD, prefix).
        let rd_owners: std::collections::HashMap<_, _> = plan
            .vrfs
            .iter()
            .map(|v| (v.rd.expect("validated RD"), v.table_id))
            .collect();
        hand_off_conflicts(&mut self.vrfs, &rd_owners, rib).await?;
        self.reconfigure_imports(&next, rib, stop).await?;
        let mut old: BTreeMap<_, _> = std::mem::take(&mut self.vrfs)
            .into_iter()
            .map(|v| (v.status.table_id, v))
            .collect();
        self.vrfs = Vrf::resolve(next.clone())
            .into_iter()
            .map(|next| match old.remove(&next.status.table_id) {
                Some(mut current) => {
                    // A binding that is still being removed stays as it is.
                    // A new locator can have the name of the one it uses.
                    if retained.contains_key(&current.status.table_id) {
                        current.retarget(next);
                    }
                    current
                }
                None => next,
            })
            .collect();
        self.take_over_former();
        self.plan = Arc::new(next);
        self.monitor = Self::monitor(&self.kernel, &self.vrfs);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    // Retry old and new retirements, only after all withdrawals.
    async fn drain_retired(&mut self, plan: &ResolvedSrv6, rib: &Rib, errors: &mut Vec<String>) {
        let configured = |table| plan.vrfs.iter().any(|v| v.table_id == table);
        for i in (0..self.retired.len()).rev() {
            let vrf = &mut self.retired[i];
            let drained = async {
                vrf.drain_published(&mut self.kernel, rib).await?;
                // Former SIDs do not hold the table.
                vrf.services.clear();
                vrf.remove_former(&mut self.kernel).await
            };
            match drained.await {
                Ok(()) => {
                    self.retired.swap_remove(i);
                }
                // The next VRF on this table takes these over.
                Err(_) if vrf.only_former() && configured(vrf.status.table_id) => {}
                Err(error) => errors.push(format!("{}: {error}", vrf.status.name)),
            }
        }
    }

    // A VRF also removes the former SIDs that an earlier one left on its table.
    fn take_over_former(&mut self) {
        for v in &mut self.vrfs {
            let table = v.status.table_id;
            let left = |r: &mut Vrf| r.status.table_id == table && r.only_former();
            for old in self.retired.extract_if(.., left) {
                for set in old.former {
                    v.add_former(set);
                }
            }
        }
    }

    // No new binding may take a table or SID until its old owner is gone.
    // Keep the old entry of a binding whose imports are still being removed.
    fn hold_back(&self, retained: &BTreeMap<u32, bool>, next: &mut ResolvedSrv6) {
        let removing = |v: &&Vrf| !retained.contains_key(&v.status.table_id);
        next.vrfs.retain(|v| {
            let mut owners = self.vrfs.iter().filter(removing).chain(&self.retired);
            retained.contains_key(&v.table_id) || !owners.any(|owner| owner.overlaps(v))
        });
        for old in &self.plan.vrfs {
            if !retained.contains_key(&old.table_id) {
                next.vrfs.push(old.clone());
            } else if let Some(v) = next.vrfs.iter_mut().find(|v| v.table_id == old.table_id)
                && v.import_route_targets.is_empty()
            {
                v.import_route_targets.clone_from(&old.import_route_targets);
            }
        }
        for old in &self.plan.locators {
            let held = |v: &ResolvedVrf| v.locator.as_ref() == Some(&old.name);
            if next.vrfs.iter().any(held) && !next.locators.iter().any(|l| l.name == old.name) {
                next.locators.push(old.clone());
            }
        }
    }

    pub fn publish_failure(
        &self,
        publish: &watch::Sender<Vec<VrfState>>,
        plan: &ResolvedSrv6,
        reason: &str,
    ) {
        let mut rows = Vec::new();
        for v in self.vrfs.iter().chain(&self.retired) {
            let mut row = v.status.clone();
            let id = row.table_id;
            let old = self.plan.vrfs.iter().find(|v| v.table_id == id);
            if old.is_none() || old != plan.vrfs.iter().find(|v| v.table_id == id) {
                v.mark_pending(&mut row, reason);
            }
            rows.push(row);
        }
        for v in &plan.vrfs {
            if !rows.iter().any(|r| r.table_id == v.table_id) {
                let mut row = VrfState {
                    name: v.name.clone(),
                    table_id: v.table_id,
                    reason: format!("waiting for removal: {reason}"),
                    ..VrfState::default()
                };
                super::fill_vrf_metadata(&mut row, v);
                rows.push(row);
            }
        }
        self.orphans.append_status(&mut rows, reason);
        publish.send_replace(rows);
    }

    pub async fn probe(
        &mut self,
        rib: &Rib,
        shutdown: &CancellationToken,
        pending: Option<&ResolvedSrv6>,
    ) -> Result<(), String> {
        if self.vrfs.is_empty() {
            return Ok(());
        }
        let underlay = self
            .plan
            .underlay_device
            .as_deref()
            .expect("validated underlay");
        let retained = pending.map(|next| self.retained(next));
        let live = |id| retained.as_ref().is_none_or(|ids| ids.contains_key(&id));
        let kernel = &mut self.kernel;
        kernel.quiet = !self.monitor.refresh();
        if !kernel.quiet {
            self.claims.clear();
            self.claims.extend(
                self.vrfs
                    .iter()
                    .filter(|v| live(v.status.table_id))
                    .flat_map(|v| v.claims.iter().map(|c| c.route)),
            );
            kernel.checked = kernel
                .io
                .check_local_sids(self.claims.iter().copied())
                .await
                .map_err(|e| e.to_string());
        }
        let mut released = false;
        for vrf in self.vrfs.iter_mut().filter(|v| live(v.status.table_id)) {
            if shutdown.is_cancelled() {
                break;
            }
            let before: Vec<_> = vrf.sets().map(|s| s.locator.prefix).collect();
            let result = if retained
                .as_ref()
                .and_then(|tables| tables.get(&vrf.status.table_id))
                == Some(&false)
            {
                vrf.withdraw_lost(kernel, underlay, rib).await
            } else {
                vrf.reconcile(kernel, underlay, rib, shutdown).await
            };
            released |= before
                .iter()
                .any(|prefix| vrf.sets().all(|s| s.locator.prefix != *prefix));
            vrf.report(result);
        }
        if released && self.imports.is_some() {
            let plan = Arc::clone(&self.plan);
            self.reconfigure_imports(&plan, rib, shutdown).await?;
        }
        if let Some(imports) = self.imports.as_mut() {
            // A table whose imports are being removed is not live, even if
            // its VRF stays. Installing a route again would undo the drain.
            let live = |id| live(id) && pending.is_none_or(|next| imports_into(next, id));
            imports
                .tick(&mut self.kernel, &mut self.vrfs, shutdown, live)
                .await?;
        }
        Ok(())
    }
}

// A failed change may already have committed a smaller intermediate plan.
// Match by table, not position, against the plan still owning those bindings.
// A retained binding always withdraws what the kernel lost. The value permits
// new announcements only while the RD, export attributes and SID layout agree.
// `published` gives the SIDs that are really announced.
pub(super) fn retained_tables(
    current: &ResolvedSrv6,
    next: &ResolvedSrv6,
    published: impl Fn(&ResolvedVrf) -> VrfSids,
) -> BTreeMap<u32, bool> {
    let continuous = current.continuous_tables_from(next, published);
    let layout = |plan: &ResolvedSrv6, v: &ResolvedVrf| {
        plan.locators
            .iter()
            .find(|l| Some(&l.name) == v.locator.as_ref())
            .map(|l| (l.block_len, l.node_len))
    };
    let wanted: BTreeMap<_, _> = next.vrfs.iter().map(|v| (v.table_id, v)).collect();
    current
        .vrfs
        .iter()
        .filter_map(|v| {
            let n = wanted.get(&v.table_id)?;
            continuous.contains(&v.table_id).then_some((
                v.table_id,
                v.sids == n.sids
                    && v.rd == n.rd
                    && v.export_route_targets == n.export_route_targets
                    && layout(current, v) == layout(next, n),
            ))
        })
        .collect()
}
