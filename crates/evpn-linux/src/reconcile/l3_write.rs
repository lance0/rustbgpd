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
    Unstamped(MacAddress),
    Fdb(AdoptedL3VxlanFdbTarget),
}

#[derive(Debug)]
pub(super) struct PendingWrite {
    pub(super) scope: ReceiptScope,
    since: tokio::time::Instant,
    row: L3RowKey,
    original: Option<IpVrf>,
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
                .map(|mac| {
                    if owned.unstamped.contains(&key) {
                        Value::Unstamped(mac)
                    } else {
                        Value::Neighbor(mac)
                    }
                }),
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

    pub(super) fn warn_held_l3(&mut self) {
        let Some(p) = &self.pending_l3 else { return };
        let now = self.now_ms();
        let read = InventoryRead::L3Write;
        let due = self.inventory_retry.next_due_for(read).unwrap_or_default();
        if now >= due {
            let retry_ms = self.inventory_retry.record_failure(read, now) - now;
            let reason = match p.intended {
                Value::Unstamped(_) => "unstamped neighbor ownership unproven",
                Value::Absent if matches!(p.row, L3RowKey::Route(_)) => {
                    "route deletion unproven; lookup requires bound table"
                }
                _ => "no decisive ownership census or lookup",
            };
            tracing::warn!(slot = ?p.scope, operation = ?p.intended, age_ms = ?p.since.elapsed().as_millis(), reason, retry_ms, "L3 write unanswered; holding all L3 changes");
        }
    }

    pub(super) fn hold_l3_op(
        &mut self,
        op: &DataplaneOp,
        cache: &L3FdbLookupCache,
        error: &crate::DataplaneError,
    ) -> bool {
        use crate::DataplaneError::{Unconfirmed, UnconfirmedUnstamped};
        use DataplaneOp::{
            AddRemoteIpRoute, AddRemoteIpRouteEcmp, RemoveRemoteIpRoute, RemoveRemoteIpRouteEcmp,
        };
        // The confirming replace starts from a known row, not from the
        // receipt that preceded the first attempt. Only a lost reply needs
        // settlement; a refusal follows ordinary retry backoff.
        let error = if let crate::DataplaneError::NeighborStampFailed(cause) = error
            && let DataplaneOp::AddL3Neighbor {
                l3vxlan_ifindex,
                next_hop,
                ..
            } = *op
        {
            let key = (l3vxlan_ifindex, next_hop);
            crate::l3_diff::record_l3_success(&mut self.l3_owned, op);
            self.l3_owned.unstamped.insert(key);
            self.adopted_l3_neighbors.remove(&key);
            cause.as_ref()
        } else {
            error
        };
        if !matches!(error, Unconfirmed(_) | UnconfirmedUnstamped(_)) {
            return false;
        }
        let owner = l3_op_vrf_id(op).expect("L3 operation");
        let row = L3RowKey::of_op(l3_op_key(op).expect("L3 operation"));
        let (ifindex, key) = match row {
            L3RowKey::Route(key) => {
                let (AddRemoteIpRoute {
                    l3vxlan_ifindex, ..
                }
                | AddRemoteIpRouteEcmp {
                    l3vxlan_ifindex, ..
                }
                | RemoveRemoteIpRoute {
                    l3vxlan_ifindex, ..
                }
                | RemoveRemoteIpRouteEcmp {
                    l3vxlan_ifindex, ..
                }) = *op
                else {
                    unreachable!()
                };
                (l3vxlan_ifindex, ReceiptKey::Route(key))
            }
            L3RowKey::Neighbor(key) => (key.0, ReceiptKey::Neighbor(key)),
            L3RowKey::Fdb(key) => (key.0, ReceiptKey::Fdb(key)),
        };
        let intended = match op {
            AddRemoteIpRoute { next_hop, .. } => Value::Route(ifindex, vec![*next_hop]),
            AddRemoteIpRouteEcmp { next_hops, .. } => Value::Route(ifindex, next_hops.clone()),
            DataplaneOp::AddL3Neighbor { router_mac, .. } => match error {
                UnconfirmedUnstamped(_) => Value::Unstamped(*router_mac),
                _ => Value::Neighbor(*router_mac),
            },
            DataplaneOp::AddL3VxlanFdb { dst, .. } => Value::Fdb(SingleDst { dst: Some(*dst) }),
            DataplaneOp::InstallL3FdbNhg { group_key, .. } => {
                let group = self.l3_groups.group(group_key).expect("pending group");
                Value::Fdb(NexthopGroup { nh_id: group.id })
            }
            _ => Value::Absent,
        };
        let scope = ReceiptScope {
            owner,
            ifindex,
            key,
        };
        self.hold(scope, row, intended, Some(op), cache);
        true
    }

    pub(super) fn hold_l3_fdb(
        &mut self,
        owner: IpVrfId,
        key: (u32, MacAddress),
        target: Option<AdoptedL3VxlanFdbTarget>,
        cache: &L3FdbLookupCache,
    ) {
        let scope = ReceiptScope {
            owner,
            ifindex: key.0,
            key: ReceiptKey::Fdb(key),
        };
        let intended = target.map_or(Value::Absent, Value::Fdb);
        self.hold(scope, L3RowKey::Fdb(key), intended, None, cache);
    }
    fn hold(
        &mut self,
        scope: ReceiptScope,
        row: L3RowKey,
        intended: Value,
        plan: Option<&DataplaneOp>,
        cache: &L3FdbLookupCache,
    ) {
        let since = tokio::time::Instant::now();
        self.progress.set_l3_hold(Some(since));
        let (before, intended, plan) = match cache.switch_delete {
            Some(old) => (Some(Value::Fdb(old)), Value::Absent, None),
            None => (self.prior_value(scope.owner, row), intended, plan.cloned()),
        };
        self.pending_l3 = Some(Box::new(PendingWrite {
            scope,
            row,
            original: self
                .last_ip_vrf_definitions
                .as_ref()
                .and_then(|t| t.get_by_id(scope.owner))
                .or_else(|| self.l3_census.departed.get(&scope.owner))
                .cloned(),
            since,
            before,
            intended,
            plan,
            created: cache.created,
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
        // Same tenant and table, different device. Verify the old pair
        // separately; never lend its identity to the new configuration.
        let mut original;
        let live = if let Some(old) = &self.original
            && let Some(now) = current.get_by_id(owner)
            && now.table_id == old.table_id
            && now.l3vxlan_device != old.l3vxlan_device
            && !live.ifindex_absent(ifindex)
            && live.verified_scopes.get(&owner) != Some(&(old.table_id, ifindex))
        {
            let mut scope = IpVrfTable::new();
            super::insert_l3_scope(&mut scope, old);
            original = dp
                .dump_l3_adoption_candidates(&scope, &BTreeMap::new())
                .await?;
            &mut original
        } else {
            live
        };
        // Deleting a link removes its routes, but a replacement may have
        // left the old route on another device. Require proof for both.
        if live.ifindex_absent(ifindex) {
            if let Some(Value::Route(old, _)) = &self.before
                && !live.ifindex_absent(*old)
            {
                return None;
            }
            return Some(Value::Absent);
        }
        let unconfirmed = live.unconfirmed.contains(&row);
        if (unconfirmed && !matches!(row, L3RowKey::Route(_)))
            || live.foreign_in_lookup.contains(&row)
        {
            return None;
        }
        let vrf = if let L3RowKey::Route(key @ (table, _)) = row {
            if live.verified_prior_tables.get(&table) == Some(&owner) {
                l3_verified_identity(owner, Some(table), ifindex, live)?;
                return match live.prior_table_routes.get(&key) {
                    Some(PriorTableRoute::Exact(r)) => self.route(r),
                    Some(PriorTableRoute::Foreign) => Self::foreign_route(key.1, unconfirmed),
                    // Prior tables are unbound by definition. A missing row
                    // has no table-qualified lookup path to prove absence.
                    Some(PriorTableRoute::Unusable) | None => None,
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
                    (Some(_), true) if !unconfirmed => None,
                    (Some(r), _) => self.route(r),
                    (None, true) => Self::foreign_route(prefix, unconfirmed),
                    (None, false) if unconfirmed => None,
                    (None, false) => Some(Value::Absent),
                }
            }
            L3RowKey::Neighbor(key) => self.neighbor(live, vrf, key),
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

    fn neighbor(&self, live: &L3AdoptionDump, vrf: IpVrfId, key: (u32, IpAddr)) -> Option<Value> {
        if let Some(Value::Unstamped(mac)) = self.before
            && live.matches_unstamped(key, mac)
        {
            return Some(Value::Unstamped(mac));
        }
        match (
            live.neighbors.get(&key),
            live.foreign_neighbors.contains_key(&key),
        ) {
            (None, true)
                if let Value::Unstamped(mac) = self.intended
                    && let Some(m) = live.unstamped_neighbors.get(&key)
                    && m.is_none_or(|v| v == mac || self.before == Some(Value::Neighbor(v))) =>
            {
                None
            }
            (Some(r), false) if r.vrf_id == vrf => r.router_mac.map(Value::Neighbor),
            (Some(_), _) => None,
            (None, true) => Some(Value::Foreign),
            (None, false) => Some(Value::Absent),
        }
    }

    // IPv4 aliases can share even the same priority and TOS.
    fn foreign_route(prefix: rustbgpd_evpn::EvpnIpPrefixValue, unconfirmed: bool) -> Option<Value> {
        (!unconfirmed && matches!(prefix, rustbgpd_evpn::EvpnIpPrefixValue::V6(_)))
            .then_some(Value::Foreign)
    }

    fn route(&self, r: &crate::l3_adoption::AdoptedL3Route) -> Option<Value> {
        let L3RowKey::Route((table, prefix)) = self.row else {
            unreachable!()
        };
        if r.table_id != table || r.metric != own_route_metric(prefix) || r.tos != 0 {
            return None;
        }
        let value = Value::Route(r.l3vxlan_ifindex, r.next_hops.clone());
        (value == self.intended
            || self.before.as_ref() == Some(&value)
            || matches!(prefix, rustbgpd_evpn::EvpnIpPrefixValue::V6(_)))
        .then_some(value)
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
        let departed = &self.state.l3_census.departed;
        let Some(seen) = pending
            .observe(&mut self.dataplane, live, current, departed)
            .await
        else {
            return false;
        };
        let pending = self.state.pending_l3.take().expect("observed above");
        self.state.progress.set_l3_hold(None);
        self.inventory_ready(InventoryRead::L3Write);
        // An unchanged unmarked row proves only the earlier ACK, even if
        // a later unstamped retry also lost its reply.
        let landed = seen == pending.intended && !matches!(seen, Value::Unstamped(_));
        let installed = landed && seen != Value::Absent;
        if !installed && let Some((key, id)) = pending.created {
            self.release_adopted_l3_fdb_nhg(key, id);
        }
        if !landed && pending.before.as_ref() == Some(&seen) {
            return true;
        }
        let row = pending.row;
        self.state.remember_l3_releases(&[row]);
        if self.state.l3_adoption_open() {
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
                    self.state.l3_owned.unstamped.remove(&key);
                    self.state.l3_owned.kernel_neighbors.remove(&key);
                }
            }
            L3RowKey::Fdb(key) => {
                if !installed {
                    self.state.l3_owned.kernel_fdb.remove(&key);
                }
                if let Some(super::L3OpKey::Group {
                    group_key,
                    table_id,
                    prefix,
                }) = pending.plan.as_ref().and_then(l3_op_key)
                {
                    let groups = &mut self.state.l3_groups;
                    let route = (table_id, prefix);
                    let delta = if installed {
                        groups.record_route_ref(group_key, route)
                    } else if pending.intended == Value::Absent {
                        Some(groups.record_route_unref_from_group(group_key, route))
                    } else {
                        None
                    };
                    if let Some(delta) = delta {
                        cleanup_l3_ref_delta(&mut self.state, delta);
                    }
                }
                // Transfer the claim first: an adopted group starts without route refs.
                if let Some(r) = self.state.adopted_l3_fdb.remove(&key)
                    && let NexthopGroup { nh_id } = r.value
                {
                    self.release_adopted_l3_fdb_nhg(L3NhgKey::new(r.vrf_id, key.0, key.1), nh_id);
                }
            }
        }
        true
    }
}
