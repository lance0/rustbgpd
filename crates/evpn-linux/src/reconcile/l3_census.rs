//! Extra census inputs needed when physical receipts outlive their configuration.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::IpAddr;

use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfTable};
use rustbgpd_evpn::{IpVrfId, MacAddress};

use super::{ActorState, insert_l3_scope};
use crate::group_state::L3RouteKey;
use crate::l3_diff::L3ResolutionReceipt;

#[derive(Clone, Copy)]
pub(super) enum ReceiptSource {
    Written,
    Adopted,
}

/// A route needs observations in its physical table. Resolution rows only
/// need the device binding of their owner, even when they outlive every route.
fn row_scopes<'a, R: 'a, N: 'a, F: 'a>(
    routes: &'a BTreeMap<L3RouteKey, R>,
    neighbors: &'a BTreeMap<(u32, IpAddr), L3ResolutionReceipt<N>>,
    fdb: &'a BTreeMap<(u32, MacAddress), L3ResolutionReceipt<F>>,
    owner: impl Fn(&R) -> IpVrfId + 'a,
) -> impl Iterator<Item = (IpVrfId, Option<u32>)> + 'a {
    routes
        .iter()
        .map(move |(&(table, _), row)| (owner(row), Some(table)))
        .chain(neighbors.values().map(|row| (row.vrf_id, None)))
        .chain(fdb.values().map(|row| (row.vrf_id, None)))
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

impl ActorState {
    fn l3_receipt_scopes(
        &self,
    ) -> impl Iterator<Item = (ReceiptSource, IpVrfId, Option<u32>)> + '_ {
        let owned = &self.l3_owned;
        row_scopes(
            &owned.installs,
            &owned.kernel_neighbors,
            &owned.kernel_fdb,
            |r| r.vrf_id,
        )
        .map(|(id, table)| (ReceiptSource::Written, id, table))
        .chain(
            row_scopes(
                &self.adopted_l3_routes,
                &self.adopted_l3_neighbors,
                &self.adopted_l3_fdb,
                |r| r.vrf_id,
            )
            .map(|(id, table)| (ReceiptSource::Adopted, id, table)),
        )
        // A group is an FDB row, not a route. Include displaced rows as well
        // as live references even when there is no remaining route install.
        .chain(
            self.l3_groups
                .iter_cleanup_refs()
                .map(|(_, key)| (ReceiptSource::Written, key.vrf_id, None)),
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
        for (source, owner, table) in self.l3_receipt_scopes() {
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
            if let Some(table) = table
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
