//! Only one unanswered physical mutation can exist. Until the kernel settles
//! it, the old receipts and group references stay in their ordinary owners.
use std::collections::BTreeMap;
use std::net::IpAddr;

use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfTable};
use rustbgpd_evpn::{IpVrfId, MacAddress};

use super::l3_census::ReceiptScope;
use super::{
    ActorState, InventoryRead, L3FdbLookupCache, ReceiptKey, ReconcileActor, cleanup_l3_ref_delta,
    l3_op_key, l3_op_vrf_id, l3_resolution_census_vrf, l3_verified_identity,
    l3_verified_table_owner, own_route_metric,
};
use crate::dataplane::{Dataplane, DataplaneOp};
use crate::group_state::L3NhgKey;
use crate::l3_adoption::{AdoptedL3VxlanFdbTarget, L3AdoptionDump, L3RowKey, PriorTableRoute};
use AdoptedL3VxlanFdbTarget::{NexthopGroup, SingleDst};

#[derive(Debug, PartialEq, Eq)]
enum Value {
    Absent,
    Foreign,
    Route(u32, Vec<IpAddr>),
    Neighbor(MacAddress),
    Fdb(AdoptedL3VxlanFdbTarget),
}

#[derive(Debug)]
pub(super) struct PendingWrite {
    pub(super) scope: ReceiptScope,
    row: L3RowKey,
    before: Option<Value>,
    intended: Value,
    // Only a completed plan operation can establish a new logical claim.
    // Drift, reap and the delete half of a kind switch cannot.
    plan: Option<DataplaneOp>,
    created: Option<(L3NhgKey, u32)>,
}

impl ActorState {
    fn prior_value(&self, vrf_id: IpVrfId, row: L3RowKey) -> Option<Value> {
        let owned = &self.l3_owned;
        match row {
            L3RowKey::Route(key) => owned
                .installs
                .get(&key)
                .map(|r| Value::Route(r.l3vxlan_ifindex, r.targets.next_hops().to_vec()))
                .or_else(|| {
                    self.adopted_l3_routes
                        .get(&key)
                        .map(|r| Value::Route(r.l3vxlan_ifindex, r.next_hops.clone()))
                }),
            L3RowKey::Neighbor(key) => owned
                .kernel_neighbors
                .get(&key)
                .map(|r| r.value)
                .or_else(|| self.adopted_l3_neighbors.get(&key)?.value)
                .map(Value::Neighbor),
            L3RowKey::Fdb(key) => owned
                .kernel_fdb
                .get(&key)
                .map(|r| SingleDst { dst: Some(r.value) })
                .or_else(|| self.adopted_l3_fdb.get(&key).map(|r| r.value))
                .or_else(|| {
                    self.l3_groups
                        .group(&L3NhgKey::new(vrf_id, key.0, key.1))
                        .filter(|g| !g.ref_routes.is_empty() || g.displaced.is_some())
                        .map(|g| NexthopGroup { nh_id: g.id })
                })
                .map(Value::Fdb),
        }
    }

    pub(super) fn hold_l3_op(&mut self, op: &DataplaneOp, cache: &L3FdbLookupCache) {
        let owner = l3_op_vrf_id(op).expect("L3 operation");
        let row = L3RowKey::of_op(l3_op_key(op).expect("L3 operation"));
        let (ifindex, key) = match row {
            L3RowKey::Route(key) => {
                let (DataplaneOp::AddRemoteIpRoute {
                    l3vxlan_ifindex, ..
                }
                | DataplaneOp::AddRemoteIpRouteEcmp {
                    l3vxlan_ifindex, ..
                }
                | DataplaneOp::RemoveRemoteIpRoute {
                    l3vxlan_ifindex, ..
                }
                | DataplaneOp::RemoveRemoteIpRouteEcmp {
                    l3vxlan_ifindex, ..
                }) = op
                else {
                    unreachable!()
                };
                (*l3vxlan_ifindex, ReceiptKey::Route(key))
            }
            L3RowKey::Neighbor(key) => (key.0, ReceiptKey::Neighbor(key)),
            L3RowKey::Fdb(key) => (key.0, ReceiptKey::Fdb(key)),
        };
        let intended = match op {
            _ if cache.switch_delete.is_some() => Value::Absent,
            DataplaneOp::AddRemoteIpRoute { next_hop, .. } => {
                Value::Route(ifindex, vec![*next_hop])
            }
            DataplaneOp::AddRemoteIpRouteEcmp { next_hops, .. } => {
                Value::Route(ifindex, next_hops.clone())
            }
            DataplaneOp::AddL3Neighbor { router_mac, .. } => Value::Neighbor(*router_mac),
            DataplaneOp::AddL3VxlanFdb { next_hop, .. } => Value::Fdb(SingleDst {
                dst: Some(*next_hop),
            }),
            DataplaneOp::InstallL3FdbNhg { group_key, .. } => Value::Fdb(NexthopGroup {
                nh_id: self
                    .l3_groups
                    .group(group_key)
                    .expect("pending group retained")
                    .id,
            }),
            _ => Value::Absent,
        };
        self.pending_l3 = Some(Box::new(PendingWrite {
            scope: ReceiptScope {
                owner,
                ifindex,
                key,
            },
            row,
            before: cache
                .switch_delete
                .map(Value::Fdb)
                .or_else(|| self.prior_value(owner, row)),
            intended,
            plan: cache.switch_delete.is_none().then(|| op.clone()),
            created: cache.created,
        }));
    }

    pub(super) fn hold_l3_fdb(
        &mut self,
        owner: IpVrfId,
        key: (u32, MacAddress),
        target: Option<AdoptedL3VxlanFdbTarget>,
        cache: &L3FdbLookupCache,
    ) {
        let row = L3RowKey::Fdb(key);
        self.pending_l3 = Some(Box::new(PendingWrite {
            scope: ReceiptScope {
                owner,
                ifindex: key.0,
                key: ReceiptKey::Fdb(key),
            },
            row,
            before: cache
                .switch_delete
                .map(Value::Fdb)
                .or_else(|| self.prior_value(owner, row)),
            intended: target
                .filter(|_| cache.switch_delete.is_none())
                .map_or(Value::Absent, Value::Fdb),
            plan: None,
            created: None,
        }));
    }
}

impl PendingWrite {
    // None is inconclusive. In particular a table without a VRF lookup path
    // cannot use repeated dump misses as a substitute for a negative answer.
    async fn observe(
        &self,
        dp: &mut impl Dataplane,
        live: &mut L3AdoptionDump,
        current: &IpVrfTable,
        departed: &BTreeMap<IpVrfId, IpVrf>,
    ) -> Option<Value> {
        let ReceiptScope { owner, ifindex, .. } = self.scope;
        let row = self.row;
        if live.unconfirmed.contains(&row) || live.foreign_in_lookup.contains(&row) {
            return None;
        }
        if live.ifindex_absent(ifindex) && !matches!(row, L3RowKey::Route(_)) {
            return Some(Value::Absent);
        }
        let vrf = if let L3RowKey::Route(key @ (table, _)) = row {
            if live.verified_prior_tables.get(&table) == Some(&owner) {
                l3_verified_identity(owner, Some(table), ifindex, live)?;
                return match live.prior_table_routes.get(&key) {
                    Some(PriorTableRoute::Exact(r)) => self.route(r),
                    Some(PriorTableRoute::Foreign) => Some(Value::Foreign),
                    Some(PriorTableRoute::Unusable) => None,
                    None => {
                        // Do not mix a lookup for the old table with the same
                        // prefix under the VRF's new table. No bound lookup
                        // device means the kernel cannot prove absence.
                        let mut prior = L3AdoptionDump::default();
                        if let Some(&index) = live.vrf_ifindexes.get(&table) {
                            prior.vrf_ifindexes.insert(table, index);
                        }
                        dp.lookup_l3_row(owner, row, &mut prior)
                            .await
                            .ok()?
                            .then_some(())?;
                        if prior.unusable_routes.contains(&(owner, key.1)) {
                            return None;
                        }
                        if let Some(route) = prior.routes.remove(&(owner, key.1)) {
                            let value = self.route(&route);
                            live.prior_table_routes
                                .insert(key, PriorTableRoute::Exact(route));
                            value
                        } else {
                            Some(Value::Absent)
                        }
                    }
                };
            }
            if live.verified_scopes.get(&owner) == Some(&(table, ifindex)) {
                owner
            } else {
                l3_verified_table_owner(table, owner, ifindex, live, current)?
            }
        } else {
            l3_resolution_census_vrf(owner, ifindex, live, departed, current)?
        };
        if !live.saw(vrf, row) {
            dp.lookup_l3_row(vrf, row, live).await.ok()?.then_some(())?;
        }
        match row {
            L3RowKey::Route((_, prefix)) => {
                let key = (vrf, prefix);
                if live.unusable_routes.contains(&key) {
                    return None;
                }
                match (live.routes.get(&key), live.foreign_routes.contains(&key)) {
                    (Some(r), false) => self.route(r),
                    (Some(_), true) => None,
                    (None, true) => Some(Value::Foreign),
                    (None, false) => Some(Value::Absent),
                }
            }
            L3RowKey::Neighbor(key) => match (
                live.neighbors.get(&key),
                live.foreign_neighbors.contains(&key),
            ) {
                (Some(r), false) if r.vrf_id == vrf => r.router_mac.map(Value::Neighbor),
                (Some(_), _) => None,
                (None, true) => Some(Value::Foreign),
                (None, false) => Some(Value::Absent),
            },
            L3RowKey::Fdb(key) => {
                match (live.l3vxlan_fdb.get(&key), live.foreign_fdb.contains(&key)) {
                    (Some(r), false)
                        if r.vrf_id == vrf && !matches!(r.target, SingleDst { dst: None }) =>
                    {
                        Some(Value::Fdb(r.target))
                    }
                    (Some(_), _) => None,
                    (None, true) => Some(Value::Foreign),
                    (None, false) => Some(Value::Absent),
                }
            }
        }
    }

    fn route(&self, r: &crate::l3_adoption::AdoptedL3Route) -> Option<Value> {
        let L3RowKey::Route((table, prefix)) = self.row else {
            unreachable!()
        };
        if r.table_id != table {
            return None;
        }
        if r.metric != own_route_metric(prefix) || r.tos != 0 {
            return Some(Value::Foreign);
        }
        Some(Value::Route(r.l3vxlan_ifindex, r.next_hops.clone()))
    }
}

impl<D: Dataplane + crate::dataplane::NexthopOps> ReconcileActor<D> {
    pub(super) async fn settle_l3(
        &mut self,
        live: &mut L3AdoptionDump,
        current: &IpVrfTable,
    ) -> bool {
        let Some(pending) = &self.state.pending_l3 else {
            return true;
        };
        let Some(seen) = pending
            .observe(
                &mut self.dataplane,
                live,
                current,
                &self.state.l3_census.departed,
            )
            .await
        else {
            tracing::warn!(row = ?pending.row, "unconfirmed L3 write: kernel ownership still unknown; holding L3 changes");
            return false;
        };
        let pending = self.state.pending_l3.take().expect("observed above");
        self.inventory_ready(InventoryRead::L3Write);
        let landed = seen == pending.intended;
        let installed = landed && seen != Value::Absent;
        if !installed && let Some((key, id)) = pending.created {
            self.release_adopted_l3_fdb_nhg(key, id);
        }
        if !landed && pending.before.as_ref() == Some(&seen) {
            return true;
        }
        let row = pending.row;
        if self.state.l3_adoption_open() {
            self.state.l3_released.insert(row);
            // As before, count a first install recovered from the startup
            // census as an adoption, not a second successful write.
            if installed
                && pending.before.is_none()
                && current.get_by_id(pending.scope.owner).is_some()
            {
                let counts = &mut self.state.l3_adoption_since_report;
                match row {
                    L3RowKey::Route(_) => counts.routes_adopted += 1,
                    L3RowKey::Neighbor(_) => counts.neighbors_adopted += 1,
                    L3RowKey::Fdb(_) => counts.l3vxlan_fdb_adopted += 1,
                }
            }
        }
        if installed && let Some(op) = &pending.plan {
            crate::l3_diff::record_l3_success(&mut self.state.l3_owned, op);
            if let DataplaneOp::InstallL3FdbNhg {
                group_key,
                table_id,
                prefix,
                ..
            } = op
                && let Some(delta) = self
                    .state
                    .l3_groups
                    .record_route_ref(*group_key, (*table_id, *prefix))
            {
                cleanup_l3_ref_delta(&mut self.state, delta);
            }
        }
        // A missing or replaced row only retires that physical claim. The
        // ordinary diff decides which dependent rows still have consumers.
        match row {
            L3RowKey::Route(key) => {
                self.state.adopted_l3_routes.remove(&key);
                if !installed {
                    self.state.l3_owned.record_remove(&key);
                }
            }
            L3RowKey::Neighbor(key) => {
                self.state.adopted_l3_neighbors.remove(&key);
                if !installed {
                    self.state.l3_owned.kernel_neighbors.remove(&key);
                }
            }
            L3RowKey::Fdb(key) => {
                if let Some(r) = self.state.adopted_l3_fdb.remove(&key)
                    && let NexthopGroup { nh_id } = r.value
                {
                    self.release_adopted_l3_fdb_nhg(L3NhgKey::new(r.vrf_id, key.0, key.1), nh_id);
                }
                if !installed {
                    self.state.l3_owned.kernel_fdb.remove(&key);
                    if let Some(DataplaneOp::RemoveL3FdbNhg {
                        table_id,
                        prefix,
                        group_key,
                        ..
                    }) = pending.plan
                    {
                        let delta = self
                            .state
                            .l3_groups
                            .record_route_unref_from_group(group_key, (table_id, prefix));
                        cleanup_l3_ref_delta(&mut self.state, delta);
                    }
                }
            }
        }
        true
    }
}
