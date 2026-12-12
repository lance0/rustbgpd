//! Extra census inputs needed when physical receipts outlive their configuration.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfTable};
use rustbgpd_evpn::{EvpnIpPrefixValue, IpVrfId, MacAddress};

use super::{
    ActorState, L3OpKey, MAX_MISSED_READS, REMOTE_FDB_CONFIRM_BACKOFF_INITIAL, ReconcileActor,
    insert_l3_scope, l3_op_key,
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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

#[derive(Clone, Copy)]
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
                live.foreign_neighbors.contains(&slot) && !live.neighbors.contains_key(&slot)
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
    pub(super) fn l3_receipt_scopes(&self) -> impl Iterator<Item = ReceiptScope> + '_ {
        row_scopes(
            &self.installs,
            &self.kernel_neighbors,
            &self.kernel_fdb,
            |r| (r.vrf_id, r.l3vxlan_ifindex),
        )
    }
}

/// The row each withdrawal in `ops` removes, with the key of its retry.
pub(super) fn withdrawn_l3_rows(ops: &[DataplaneOp]) -> Vec<(L3RowKey, Option<L3OpKey>)> {
    ops.iter()
        .filter_map(|op| {
            let row = match *op {
                DataplaneOp::RemoveRemoteIpRoute {
                    table_id, prefix, ..
                }
                | DataplaneOp::RemoveRemoteIpRouteEcmp {
                    table_id, prefix, ..
                } => L3RowKey::Route((table_id, prefix)),
                DataplaneOp::RemoveL3Neighbor {
                    l3vxlan_ifindex,
                    next_hop,
                    ..
                } => L3RowKey::Neighbor((l3vxlan_ifindex, next_hop)),
                DataplaneOp::RemoveL3VxlanFdb {
                    l3vxlan_ifindex,
                    router_mac,
                    ..
                }
                | DataplaneOp::RemoveL3FdbNhg {
                    l3vxlan_ifindex,
                    router_mac,
                    ..
                } => L3RowKey::Fdb((l3vxlan_ifindex, router_mac)),
                _ => return None,
            };
            Some((row, l3_op_key(op)))
        })
        .collect()
}

impl<D: Dataplane + crate::dataplane::NexthopOps> ReconcileActor<D> {
    /// Look up each of `rows` that the full read `live` left out, before the
    /// caller takes it for gone.
    ///
    /// A row that exists is added to `live`. One without a settled answer
    /// goes to `live.unconfirmed`, so its record stays. If the kernel cannot
    /// settle it at all, [`MAX_MISSED_READS`] reads in a row must miss it.
    pub(super) async fn confirm_skipped_l3(
        &mut self,
        live: &mut L3AdoptionDump,
        source: ReceiptSource,
        rows: Vec<(L3RowKey, Option<L3OpKey>)>,
    ) {
        let now_ms = self.state.now_ms();
        let before = std::mem::take(&mut self.state.l3_missed_reads[source as usize]);
        let (mut table_owners, mut device_owners) = (BTreeMap::new(), BTreeMap::new());
        for (&vrf_id, &(table, device)) in &live.verified_scopes {
            table_owners.insert(table, vrf_id);
            device_owners.insert(device, vrf_id);
        }
        let mut asked = BTreeSet::new();
        let mut failures = 0;
        for (row, retry) in rows {
            let owner = match row {
                L3RowKey::Route((table, _)) => table_owners.get(&table),
                L3RowKey::Neighbor((device, _)) | L3RowKey::Fdb((device, _)) => {
                    device_owners.get(&device)
                }
            };
            let skipped = match (owner, row) {
                (Some(&vrf_id), _) => !live.saw(vrf_id, row),
                // A table without a VRF device, which no lookup reaches.
                (None, L3RowKey::Route(key)) => {
                    live.verified_prior_tables.contains_key(&key.0)
                        && !live.prior_table_routes.contains_key(&key)
                }
                (None, _) => false,
            };
            if !skipped || !asked.insert(row) {
                continue;
            }
            self.state.progress.checkpoint();
            let mut missed = before.get(&row).copied().unwrap_or(0);
            let waiting = retry
                .and_then(|key| self.state.l3_retry.next_due_for(key))
                .is_some_and(|due| due > now_ms);
            if waiting {
                // Its last lookup settled nothing.
            } else if self.state.lookup_budget.exhausted() {
                let delay = if failures == 0 {
                    self.config.coalesce_window
                } else {
                    REMOTE_FDB_CONFIRM_BACKOFF_INITIAL
                };
                self.state.l3_confirm_followup = Some(tokio::time::Instant::now() + delay);
            } else {
                let answer = if let Some(&vrf_id) = owner {
                    let lookup = self.dataplane.lookup_l3_row(vrf_id, row, live);
                    self.state.lookup_budget.spend(lookup).await
                } else {
                    Ok(false)
                };
                match answer {
                    Ok(true) => continue,
                    // Every retry gets the same answer, so the read has to
                    // decide.
                    Err(error) if error.is_unsupported_read() => continue,
                    Ok(false) if missed + 1 >= MAX_MISSED_READS => continue,
                    Ok(false) => missed += 1,
                    Err(error) => {
                        failures += 1;
                        if failures == 1 {
                            tracing::warn!(
                                %error,
                                ?row,
                                "L3 row lookup failed; keeping the records until one succeeds"
                            );
                        }
                    }
                }
                if let Some(key) = retry {
                    let _ = self.state.l3_retry.record_failure(key, now_ms);
                }
            }
            if missed > 0 {
                self.state.l3_missed_reads[source as usize].insert(row, missed);
            }
            live.unconfirmed.insert(row);
        }
    }
}

impl ActorState {
    pub(super) fn l3_receipt_scopes(
        &self,
    ) -> impl Iterator<Item = (ReceiptSource, ReceiptScope)> + '_ {
        self.l3_owned
            .l3_receipt_scopes()
            .map(|scope| (ReceiptSource::Written, scope))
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

    pub(super) fn needs_l3_census(&self, intent: &rustbgpd_evpn::DataplaneIntent) -> bool {
        // No configured VRFs after a departure: only outstanding receipts
        // can authorize looking for more rows. Never discover new ones there.
        (!intent.ip_vrfs.is_empty()
            && (self.l3_adoption_reap_after.is_none() || !intent.remote_ip_prefixes.is_empty()))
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
