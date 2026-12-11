//! Extra census inputs needed when physical receipts outlive their configuration.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::IpAddr;

use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfTable};
use rustbgpd_evpn::{EvpnIpPrefixValue, IpVrfId, MacAddress};

use super::{ActorState, L3OpKey, insert_l3_scope};
use crate::group_state::{L3NhgKey, L3RouteKey};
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
