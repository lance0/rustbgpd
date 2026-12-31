//! Extra census inputs needed when physical receipts outlive their configuration.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfTable};
use rustbgpd_evpn::{EvpnIpPrefixValue, IpVrfId, MacAddress};

use super::{
    ActorState, L3OpKey, MAX_MISSED_READS, REMOTE_FDB_CONFIRM_BACKOFF_INITIAL,
    REMOTE_FDB_CONFIRM_BACKOFF_MAX, ReconcileActor, insert_l3_scope, l3_op_key,
};
use crate::dataplane::{Dataplane, DataplaneOp};
use crate::group_state::{L3NhgKey, L3RouteKey};
use crate::l3_adoption::{L3AdoptionDump, L3RowKey};
use crate::l3_diff::{L3OwnedState, L3ResolutionReceipt};

#[derive(Clone, Copy)]
pub(super) enum ReceiptSource {
    Written,
    Adopted,
}

/// The dependency that must disappear before a permanent failure goes
/// stale. A group reference is shared across tables for the same prefix;
/// a route itself is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ReceiptKey {
    Route(L3RouteKey),
    Neighbor((u32, IpAddr)),
    Fdb((u32, MacAddress)),
    Group(L3NhgKey, EvpnIpPrefixValue),
}

impl From<L3OpKey> for ReceiptKey {
    fn from(key: L3OpKey) -> Self {
        match key {
            L3OpKey::Route { table_id, prefix } => Self::Route((table_id, prefix)),
            L3OpKey::Neighbor {
                l3vxlan_ifindex,
                next_hop,
            } => Self::Neighbor((l3vxlan_ifindex, next_hop)),
            L3OpKey::Fdb {
                l3vxlan_ifindex,
                router_mac,
            } => Self::Fdb((l3vxlan_ifindex, router_mac)),
            L3OpKey::Group {
                group_key, prefix, ..
            } => Self::Group(group_key, prefix),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ReceiptScope {
    pub(super) owner: IpVrfId,
    pub(super) ifindex: u32,
    pub(super) key: ReceiptKey,
}

impl ReceiptScope {
    pub(super) fn replaced_by_foreign(self, live: &crate::l3_adoption::L3AdoptionDump) -> bool {
        let Some(&(table, ifindex)) = live.verified_scopes.get(&self.owner) else {
            return false;
        };
        if ifindex != self.ifindex {
            return false;
        }
        match self.key {
            // Foreign route evidence only covers the current physical table.
            ReceiptKey::Route((id, prefix)) => {
                id == table
                    && live.foreign_routes.contains(&(self.owner, prefix))
                    && !live.routes.contains_key(&(self.owner, prefix))
            }
            ReceiptKey::Neighbor(slot) => {
                live.foreign_neighbors.contains_key(&slot) && !live.neighbors.contains_key(&slot)
            }
            ReceiptKey::Fdb(slot) => {
                live.foreign_fdb.contains(&slot) && !live.l3vxlan_fdb.contains_key(&slot)
            }
            ReceiptKey::Group(..) => false,
        }
    }
}

/// A route needs observations in its physical table. Resolution rows only
/// need the device binding of their owner, even when they outlive every route.
fn row_scopes<'a, R: 'a, N: 'a, F: 'a>(
    routes: &'a BTreeMap<L3RouteKey, R>,
    neighbors: &'a BTreeMap<(u32, IpAddr), L3ResolutionReceipt<N>>,
    fdb: &'a BTreeMap<(u32, MacAddress), L3ResolutionReceipt<F>>,
    identity: impl Fn(&R) -> (IpVrfId, u32) + 'a,
) -> impl Iterator<Item = ReceiptScope> + 'a {
    routes
        .iter()
        .map(move |(&slot, row)| {
            let (owner, ifindex) = identity(row);
            ReceiptScope {
                owner,
                ifindex,
                key: ReceiptKey::Route(slot),
            }
        })
        .chain(neighbors.iter().map(|(&slot, row)| ReceiptScope {
            owner: row.vrf_id,
            ifindex: slot.0,
            key: ReceiptKey::Neighbor(slot),
        }))
        .chain(fdb.iter().map(|(&slot, row)| ReceiptScope {
            owner: row.vrf_id,
            ifindex: slot.0,
            key: ReceiptKey::Fdb(slot),
        }))
}

/// A projection of outstanding receipts beyond the current definitions, not a
/// configuration history. New writes and startup discovery use current config.
#[derive(Debug, Default)]
pub(super) struct L3CensusIndex {
    /// Device names and the table at departure, only for owners with a receipt.
    pub(super) departed: BTreeMap<IpVrfId, IpVrf>,
    // Each read admits at most one VRF per unbound prior table. A crash
    // receipt and a later write can name different VRFs for the same table.
    // Never let the other phase's receipt select this phase's binding.
    written_prior: BTreeMap<u32, IpVrfId>,
    adopted_prior: BTreeMap<u32, IpVrfId>,
}

impl L3CensusIndex {
    pub(super) fn current_only(&self) -> bool {
        self.departed.is_empty() && self.written_prior.is_empty() && self.adopted_prior.is_empty()
    }

    pub(super) async fn observe(
        &self,
        dataplane: &mut impl crate::Dataplane,
        scope: &IpVrfTable,
        source: ReceiptSource,
    ) -> Option<crate::l3_adoption::L3AdoptionDump> {
        if scope.is_empty() {
            return None;
        }
        let prior = match source {
            ReceiptSource::Written => &self.written_prior,
            ReceiptSource::Adopted => &self.adopted_prior,
        };
        dataplane.dump_l3_adoption_candidates(scope, prior).await
    }

    pub(super) fn tables<'a>(&self, current: &'a IpVrfTable) -> Cow<'a, IpVrfTable> {
        let mut tables = Cow::Borrowed(current);
        for vrf in self.departed.values() {
            insert_l3_scope(tables.to_mut(), vrf);
        }
        tables
    }
}

impl L3OwnedState {
    /// Only a receipt from this run can override the strict adoption rule.
    /// Keep the foreign guard intact for another MAC, protocol or device.
    pub(super) fn recognize_unstamped(&self, live: &mut L3AdoptionDump) {
        for &key in &self.unstamped {
            let receipt = self.kernel_neighbors[&key];
            let vrf_id = receipt.vrf_id;
            if live.matches_unstamped(key, receipt.value)
                && super::l3_verified_identity(vrf_id, None, key.0, live).is_some()
            {
                live.foreign_neighbors.remove(&key);
                live.neighbors.insert(
                    key,
                    crate::l3_adoption::AdoptedL3Neighbor {
                        vrf_id,
                        router_mac: Some(receipt.value),
                    },
                );
            }
        }
    }

    pub(super) fn l3_receipt_scopes(&self) -> impl Iterator<Item = ReceiptScope> + '_ {
        row_scopes(
            &self.installs,
            &self.kernel_neighbors,
            &self.kernel_fdb,
            |r| (r.vrf_id, r.l3vxlan_ifindex),
        )
    }
}

impl L3RowKey {
    /// The kernel row that an op with this key writes or removes.
    pub(super) fn of_op(key: L3OpKey) -> Self {
        match key {
            L3OpKey::Route { table_id, prefix } => Self::Route((table_id, prefix)),
            L3OpKey::Neighbor {
                l3vxlan_ifindex,
                next_hop,
            } => Self::Neighbor((l3vxlan_ifindex, next_hop)),
            L3OpKey::Fdb {
                l3vxlan_ifindex,
                router_mac,
            } => Self::Fdb((l3vxlan_ifindex, router_mac)),
            L3OpKey::Group { group_key, .. } => {
                Self::Fdb((group_key.l3vxlan_ifindex, group_key.router_mac))
            }
        }
    }
}

pub(super) fn is_l3_withdrawal(op: &DataplaneOp) -> bool {
    matches!(
        op,
        DataplaneOp::RemoveRemoteIpRoute { .. }
            | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
            | DataplaneOp::RemoveL3Neighbor { .. }
            | DataplaneOp::RemoveL3VxlanFdb { .. }
            | DataplaneOp::RemoveL3FdbNhg { .. }
    )
}

/// The row that each withdrawal in `ops` removes.
pub(super) fn withdrawn_l3_rows(ops: &[DataplaneOp]) -> Vec<L3RowKey> {
    ops.iter()
        .filter(|op| is_l3_withdrawal(op))
        .filter_map(l3_op_key)
        .map(L3RowKey::of_op)
        .collect()
}

/// Neighbors and router MACs of the routes that `ops` should have removed but
/// that are still on record, without the rows that `ops` writes.
fn resolution_of_standing_routes(ops: &[DataplaneOp], owned: &L3OwnedState) -> BTreeSet<L3RowKey> {
    let mut rows = BTreeSet::new();
    for row in withdrawn_l3_rows(ops) {
        let L3RowKey::Route(key) = row else { continue };
        if let Some(route) = owned.installs.get(&key) {
            let device = route.l3vxlan_ifindex;
            rows.insert(L3RowKey::Fdb((device, route.router_mac)));
            for &next_hop in route.targets.next_hops() {
                rows.insert(L3RowKey::Neighbor((device, next_hop)));
            }
        }
    }
    for op in ops.iter().filter(|op| !is_l3_withdrawal(op)) {
        if let Some(key) = l3_op_key(op) {
            rows.remove(&L3RowKey::of_op(key));
        }
    }
    rows
}

/// Lookups of L3 rows that the last pass left open.
#[derive(Debug, Default)]
pub(super) struct L3Confirm {
    /// When the next pass is due. One timer for all rows: a pass costs a full
    /// read, however many rows it looks up.
    pub(super) followup: Option<Instant>,
    /// Wait after the last pass in which a lookup failed or settled nothing.
    backoff: Option<Duration>,
    /// The first row that had no turn.
    resume: Option<L3RowKey>,
    /// Rows whose last lookup failed.
    failed: BTreeSet<L3RowKey>,
    /// Complete reads in a row that left out a row which no lookup can settle.
    missed: BTreeMap<L3RowKey, u8>,
    /// `foreign_in_lookup` of the last pass, for rows still to be withdrawn.
    foreign: BTreeSet<L3RowKey>,
}

/// Whether `op` removes a neighbor or router MAC that a route still needs:
/// one that `ops` should have removed but that is still on record. `held`
/// keeps those rows. Ask only after the route removals in `ops`.
pub(super) fn resolves_standing_route(
    op: &DataplaneOp,
    ops: &[DataplaneOp],
    owned: &L3OwnedState,
    live: &L3AdoptionDump,
    held: &mut Option<BTreeSet<L3RowKey>>,
) -> bool {
    let [row @ (L3RowKey::Neighbor(_) | L3RowKey::Fdb(_))] =
        withdrawn_l3_rows(std::slice::from_ref(op))[..]
    else {
        return false;
    };
    // A neighbor leaves a MAC before the FDB row of that MAC is written. A
    // foreign FDB row blocks that write.
    if let L3RowKey::Neighbor(key) = row
        && let Some(neighbor) = owned.kernel_neighbors.get(&key)
        && !owned.foreign_fdb.contains(&(key.0, neighbor.value))
        && ops.iter().any(|op| {
            matches!(op, DataplaneOp::AddL3VxlanFdb { l3vxlan_ifindex, router_mac, .. }
                if (*l3vxlan_ifindex, *router_mac) == (key.0, neighbor.value))
        })
    {
        return false;
    }
    live.has_resolution(row)
        && held
            .get_or_insert_with(|| resolution_of_standing_routes(ops, owned))
            .contains(&row)
}

impl L3Confirm {
    /// Set when the next pass is due: after the backoff if a row stayed
    /// `open`, at once if some had no turn.
    fn schedule(&mut self, open: bool, last_backoff: Option<Duration>, at_once: Duration) {
        if open {
            let delay = last_backoff.map_or(REMOTE_FDB_CONFIRM_BACKOFF_INITIAL, |last| {
                (last * 2).min(REMOTE_FDB_CONFIRM_BACKOFF_MAX)
            });
            self.backoff = Some(delay);
            self.followup = Some(Instant::now() + delay);
        } else if self.resume.is_some() {
            self.followup = Some(Instant::now() + at_once);
        }
    }
}

/// What one pass did for the rows of one VRF that the kernel had lost.
#[derive(Default)]
pub(super) struct RestoredL3 {
    pub(super) routes: usize,
    pub(super) neighbors: usize,
    pub(super) failed: usize,
    pub(super) first_error: Option<String>,
}

impl<D: Dataplane + crate::dataplane::NexthopOps> ReconcileActor<D> {
    /// Look up each of `rows` that the full read `live` left out, before the
    /// caller takes it for gone.
    ///
    /// A row that exists is added to `live`. One without a settled answer
    /// goes to `live.unconfirmed`, so its record stays. If the kernel cannot
    /// settle it at all, [`MAX_MISSED_READS`] reads in a row must miss it.
    ///
    /// When a pass reaches its limit, the next one goes on with the first row
    /// that had no turn. Rows whose last lookup failed come last: one that
    /// hangs uses up the time of its pass.
    pub(super) async fn confirm_skipped_l3(
        &mut self,
        live: &mut L3AdoptionDump,
        source: ReceiptSource,
        mut rows: Vec<L3RowKey>,
    ) {
        let (mut table_owners, mut device_owners) = (BTreeMap::new(), BTreeMap::new());
        for (&vrf_id, &(table, device)) in &live.verified_scopes {
            table_owners.insert(table, vrf_id);
            device_owners.insert(device, vrf_id);
        }
        let owner = |row| match row {
            L3RowKey::Route((table, _)) => table_owners.get(&table).copied(),
            L3RowKey::Neighbor((device, _)) | L3RowKey::Fdb((device, _)) => {
                device_owners.get(&device).copied()
            }
        };
        let mut last = std::mem::take(&mut self.state.l3_confirm[source as usize]);
        // What an earlier lookup found holds until another one settles it, a
        // read shows the row, or enough reads missed it. A read that does not
        // verify the VRF settles nothing.
        let shown = |row| owner(row).is_some_and(|vrf_id| live.saw(vrf_id, row));
        let mut foreign = rows.clone();
        foreign.retain(|row| last.foreign.contains(row) && !shown(*row));
        last.foreign = foreign.into_iter().collect();
        live.foreign_in_lookup.clone_from(&last.foreign);
        let mut skipped = BTreeSet::new();
        rows.retain(|&row| {
            let missing = match (owner(row), row) {
                (Some(vrf_id), _) => !live.saw(vrf_id, row),
                // A table without a VRF device, which no lookup reaches.
                (None, L3RowKey::Route(key)) => {
                    live.verified_prior_tables.contains_key(&key.0)
                        && !live.prior_table_routes.contains_key(&key)
                }
                (None, _) => false,
            };
            missing && skipped.insert(row)
        });
        if rows.is_empty() {
            self.state.l3_confirm[source as usize].foreign = last.foreign;
            return;
        }
        last.missed.retain(|row, _| skipped.contains(row));
        if last.backoff.is_some() && last.followup.is_some() {
            live.unconfirmed.extend(skipped);
            self.state.l3_confirm[source as usize] = last;
            return;
        }
        if let Some(at) = rows.iter().position(|&row| Some(row) == last.resume) {
            rows.rotate_left(at);
        }
        last.failed.retain(|row| skipped.contains(row));
        rows.sort_by_key(|row| last.failed.contains(row));

        let mut next = L3Confirm {
            missed: last.missed,
            failed: last.failed,
            ..L3Confirm::default()
        };
        let (mut open, mut warned) = (false, false);
        for row in rows {
            self.state.progress.checkpoint();
            if self.state.lookup_budget.exhausted() {
                next.resume.get_or_insert(row);
                live.unconfirmed.insert(row);
                continue;
            }
            let was_foreign = live.foreign_in_lookup.remove(&row);
            let answer = if let Some(vrf_id) = owner(row) {
                let lookup = self.dataplane.lookup_l3_row(vrf_id, row, live);
                self.state.lookup_budget.spend(lookup).await
            } else {
                Ok(false)
            };
            next.failed.remove(&row);
            match answer {
                Ok(true) => {
                    next.missed.remove(&row);
                    continue;
                }
                Err(error) if !error.is_unsupported_read() => {
                    next.failed.insert(row);
                    if !std::mem::replace(&mut warned, true) {
                        tracing::warn!(
                            %error,
                            ?row,
                            "L3 row lookup failed; keeping the records until one succeeds"
                        );
                    }
                }
                _ => {
                    let missed = next.missed.entry(row).or_default();
                    *missed += 1;
                    if *missed >= MAX_MISSED_READS {
                        next.missed.remove(&row);
                        continue;
                    }
                }
            }
            if was_foreign {
                live.foreign_in_lookup.insert(row);
            }
            open = true;
            live.unconfirmed.insert(row);
        }
        next.schedule(open, last.backoff, self.config.coalesce_window);
        next.foreign.clone_from(&live.foreign_in_lookup);
        self.state.l3_confirm[source as usize] = next;
    }
}

impl ActorState {
    /// Note which recorded routes and neighbors the complete read `live`
    /// does not show.
    ///
    /// A missing route also counts while its VRF is not ready: it forwards
    /// nothing, and the report must not call it installed. A VRF that was
    /// ready in the probe but not in this read waits for the next pass, so
    /// that nothing is written to a device that just went down. Until then,
    /// its lost routes still count as installed.
    pub(super) fn note_missing_l3(
        &mut self,
        live: &L3AdoptionDump,
        ready: &BTreeMap<IpVrfId, u32>,
        ip_vrfs: &IpVrfTable,
    ) {
        let settled: BTreeSet<_> = ip_vrfs
            .iter()
            .filter(|vrf| {
                ready.get(&vrf.id).is_none_or(|&device| {
                    live.verified_scopes.get(&vrf.id) == Some(&(vrf.table_id, device))
                })
            })
            .map(|vrf| vrf.id)
            .collect();
        let owned = &mut self.l3_owned;
        owned.foreign_fdb.clone_from(&live.foreign_fdb);
        let routes = owned.installs.iter();
        let routes = routes.map(|(&key, install)| (install.vrf_id, L3RowKey::Route(key)));
        let neighbors = owned.kernel_neighbors.iter();
        let neighbors = neighbors.map(|(&key, row)| (row.vrf_id, L3RowKey::Neighbor(key)));
        owned.missing = routes
            .chain(neighbors)
            .filter(|&(vrf_id, row)| settled.contains(&vrf_id) && !live.saw(vrf_id, row))
            .map(|(_, row)| row)
            .collect();
    }

    pub(super) fn l3_receipt_scopes(
        &self,
    ) -> impl Iterator<Item = (ReceiptSource, ReceiptScope)> + '_ {
        self.l3_owned
            .l3_receipt_scopes()
            .map(|scope| (ReceiptSource::Written, scope))
            .chain(
                self.pending_l3
                    .as_ref()
                    .map(|p| (ReceiptSource::Written, p.scope)),
            )
            .chain(
                row_scopes(
                    &self.adopted_l3_routes,
                    &self.adopted_l3_neighbors,
                    &self.adopted_l3_fdb,
                    |r| (r.vrf_id, r.l3vxlan_ifindex),
                )
                .map(|scope| (ReceiptSource::Adopted, scope)),
            )
            // A group is an FDB row, not a route. Include displaced rows as well
            // as live references even when there is no remaining route install.
            .chain(
                self.l3_groups
                    .iter_cleanup_refs()
                    .map(|(&(_, prefix), &key)| {
                        (
                            ReceiptSource::Written,
                            ReceiptScope {
                                owner: key.vrf_id,
                                ifindex: key.l3vxlan_ifindex,
                                key: ReceiptKey::Group(key, prefix),
                            },
                        )
                    }),
            )
    }

    /// Whether the ordinary L3 marker window is still open.
    pub(super) fn l3_adoption_open(&self) -> bool {
        self.l3_adoption_reap_after
            .is_none_or(|deadline| Instant::now() < deadline)
    }

    pub(super) fn l3_nhg_adoption_open(&self) -> bool {
        self.l3_nhg_reap_after
            .is_none_or(|deadline| Instant::now() < deadline)
    }

    pub(super) fn remember_l3_releases(&mut self, rows: &[L3RowKey]) {
        if self.l3_adoption_open() {
            self.l3_released.extend(rows);
        } else if self.l3_nhg_adoption_open() {
            self.l3_released
                .extend(rows.iter().filter(|row| matches!(row, L3RowKey::Fdb(_))));
        }
    }

    pub(super) fn needs_l3_census(&self, intent: &rustbgpd_evpn::DataplaneIntent) -> bool {
        // No configured VRFs after a departure: only outstanding receipts
        // can authorize looking for more rows. Never discover new ones there.
        (!intent.ip_vrfs.is_empty()
            && (self.l3_adoption_open()
                || (self.l3_nhg_adoption_open()
                    && self
                        .inventory_retry
                        .next_due_for(super::InventoryRead::L3Nexthops)
                        .is_none())
                || !intent.remote_ip_prefixes.is_empty()))
            || self.l3_receipt_scopes().next().is_some()
    }

    /// Refresh on departure/migration, and until exceptional scopes settle.
    /// Ordinary passes on the current table never walk the receipt maps.
    pub(super) fn refresh_l3_census(&mut self, current: &IpVrfTable) {
        let previous = self.last_ip_vrf_definitions.as_deref();
        let mut departed = std::mem::take(&mut self.l3_census.departed);
        let mut next = L3CensusIndex::default();
        for (source, ReceiptScope { owner, key, .. }) in self.l3_receipt_scopes() {
            let definition = if let Some(vrf) = current.get_by_id(owner) {
                vrf
            } else {
                match next.departed.entry(owner) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        let Some(vrf) = departed
                            .remove(&owner)
                            .or_else(|| previous?.get_by_id(owner).cloned())
                        else {
                            continue;
                        };
                        e.insert(vrf)
                    }
                }
            };
            if let ReceiptKey::Route((table, _)) = key
                && table != definition.table_id
            {
                let prior = match source {
                    ReceiptSource::Written => &mut next.written_prior,
                    ReceiptSource::Adopted => &mut next.adopted_prior,
                };
                prior.entry(table).or_insert(owner);
            }
        }
        self.l3_census = next;
    }
}
