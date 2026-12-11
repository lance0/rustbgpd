//! ADR-0079 L3 adoption-sweep types.
//!
//! The EVPN symmetric-IRB install pipeline (Gate 9 slice 6c) tracks
//! ownership of three kernel objects — per-prefix VRF routes, shared
//! L3 neighbors, shared L3VXLAN FDB rows — purely in memory
//! ([`crate::l3_diff::L3OwnedState`]). After an unclean restart that
//! record is gone, but every row we wrote carries a kernel-preserved
//! ownership marker (the ADR-0079 marker table):
//!
//! - **VRF routes**: `RTPROT_BGP` + `RTNH_F_ONLINK` in a configured
//!   `[[evpn_ip_vrfs]]` `table_id` (write side:
//!   `linux::l3::build_ip_route_message`).
//! - **L3 neighbors**: `NUD_PERMANENT` + `NTF_EXT_LEARNED` on a
//!   managed L3VXLAN device (write side:
//!   `linux::l3::apply_add_l3_neighbor`).
//! - **L3VXLAN FDB rows**: `NUD_NOARP | NUD_PERMANENT` state with
//!   `NTF_SELF | NTF_EXT_LEARNED` flags on a managed L3VXLAN device
//!   (write side: `linux::l3::apply_add_l3vxlan_fdb`).
//!
//! [`crate::Dataplane::dump_l3_adoption_candidates`] walks the kernel
//! for marker-matching rows; the reconcile actor adopts them so they
//! keep forwarding, lets a still-desired prefix re-claim them
//! implicitly (every L3 add applies with netlink replace semantics, so
//! the re-install *is* the claim), and reaps whatever stays unclaimed
//! after the deferral.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rustbgpd_evpn::{EvpnIpPrefixValue, IpVrfId, MacAddress};

/// One adopted crash-leftover VRF route — everything the eventual
/// `RemoveRemoteIpRoute` op needs, captured at dump time because the
/// kernel row (not the intent, which may no longer carry the prefix)
/// is the only authority on its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptedL3Route {
    /// Kernel route table the row lives in (the configured IP-VRF
    /// `table_id` that matched at dump time).
    pub table_id: u32,
    /// Output device — the IP-VRF's L3VXLAN ifindex.
    pub l3vxlan_ifindex: u32,
    /// Representative gateway — the remote VTEP next-hop. For ECMP
    /// rows this is the first deterministic member.
    pub next_hop: IpAddr,
    /// Full gateway set. Scalar rows carry exactly one element;
    /// ECMP rows carry every onlink next-hop.
    pub next_hops: Vec<IpAddr>,
}

/// One adopted neighbor on a managed L3VXLAN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptedL3Neighbor {
    /// Owning IP-VRF, inferred from the managed L3VXLAN ifindex.
    pub vrf_id: IpVrfId,
    /// Observed six-byte `NDA_LLADDR`, if present.
    pub router_mac: Option<MacAddress>,
}

/// One adopted crash-leftover L3VXLAN FDB row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptedL3VxlanFdb {
    /// Owning IP-VRF, inferred from the managed L3VXLAN ifindex.
    pub vrf_id: IpVrfId,
    /// Kernel target shape for the row.
    pub target: AdoptedL3VxlanFdbTarget,
}

/// Kernel target shape for an adopted L3VXLAN FDB row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptedL3VxlanFdbTarget {
    /// Legacy scalar row (`NDA_DST`) pointing at one remote VTEP.
    SingleDst {
        /// Observed remote VTEP, or `None` for an absent or unreadable `NDA_DST`.
        dst: Option<IpAddr>,
    },
    /// All-active row (`NDA_NH_ID`) pointing at an L3 FDB nexthop
    /// group.
    NexthopGroup {
        /// Kernel nexthop group ID carried in `NDA_NH_ID`.
        nh_id: u32,
    },
}

/// One route key observed in an admitted same-VRF prior table — a
/// `table_id` the VRF's definition has since migrated away from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriorTableRoute {
    /// Full marker row: every identity a symmetric remove needs.
    Exact(AdoptedL3Route),
    /// Marker matched but the row lacks a gateway, output device or
    /// destination, or more than one row shares the key. Not proof of
    /// absence.
    Unusable,
    /// Another writer's row at this key. Positive evidence the old row
    /// is gone; never deleted.
    Foreign,
}

/// Marker-matching kernel L3 state surfaced by one
/// [`crate::Dataplane::dump_l3_adoption_candidates`] call.
///
/// Keys mirror the [`crate::l3_diff::L3OwnedState`] shape so the
/// reconcile actor can subtract already-owned rows with plain map
/// lookups. Values record the observed forwarding state alongside
/// the identity needed for removal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L3AdoptionDump {
    /// `(table_id, L3VXLAN ifindex)` for each IP-VRF whose configured
    /// topology was ready in this dump's link inventory. A missing scope
    /// cannot establish that its route or neighbor was absent.
    pub verified_scopes: BTreeMap<IpVrfId, (u32, u32)>,
    /// `(vrf_id, prefix)` → everything `RemoveRemoteIpRoute` needs.
    pub routes: BTreeMap<(IpVrfId, EvpnIpPrefixValue), AdoptedL3Route>,
    /// Marked routes whose forwarding value is missing or ambiguous.
    /// Their absence from `routes` is not proof of withdrawal.
    pub unusable_routes: BTreeSet<(IpVrfId, EvpnIpPrefixValue)>,
    /// Same-VRF prior tables this census actually covered, keyed by the
    /// prior `table_id`. A table is admitted only when no current
    /// config or kernel VRF device claims it and the VRF's current
    /// definition has a verified scope. A key absent from
    /// `prior_table_routes` proves absence only for a table listed
    /// here.
    pub verified_prior_tables: BTreeMap<u32, IpVrfId>,
    /// `(prior table_id, prefix)` → observation. Keyed by table so the
    /// same prefix on the old and current tables cannot collide with
    /// `routes`.
    pub prior_table_routes: BTreeMap<(u32, EvpnIpPrefixValue), PriorTableRoute>,
    /// `(l3vxlan_ifindex, next_hop)` → observed neighbor.
    pub neighbors: BTreeMap<(u32, IpAddr), AdoptedL3Neighbor>,
    /// `(l3vxlan_ifindex, router_mac)` → adopted FDB row identity.
    pub l3vxlan_fdb: BTreeMap<(u32, MacAddress), AdoptedL3VxlanFdb>,
    /// LAN-283 foreign-state visibility: `(vrf_id, prefix)` keys in a
    /// configured IP-VRF table whose route row does NOT carry our
    /// marker pair — another writer's state. The reconcile actor
    /// blocks replaces over these keys and never deletes them.
    pub foreign_routes: BTreeSet<(IpVrfId, EvpnIpPrefixValue)>,
    /// Foreign `(l3vxlan_ifindex, next_hop)` neighbor keys on managed
    /// L3VXLAN devices: rows programmed by another agent (permanent /
    /// noarp state without our markers, or a non-BGP `NDA_PROTOCOL`
    /// stamp). Transient kernel-dynamic ARP/ND cache entries are NOT
    /// classified foreign — our control-plane replace of a volatile
    /// cache entry is normal operation.
    pub foreign_neighbors: BTreeSet<(u32, IpAddr)>,
    /// Foreign `(l3vxlan_ifindex, router_mac)` FDB keys on managed
    /// L3VXLAN devices — any row that is not marker-matching (managed
    /// L3VXLANs run `nolearning`, so every row was programmed by
    /// someone).
    pub foreign_fdb: BTreeSet<(u32, MacAddress)>,
}

impl L3AdoptionDump {
    /// True when no marker rows were observed in any of the three
    /// kernel surfaces (foreign rows do not count — they are never
    /// adoption candidates).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.neighbors.is_empty() && self.l3vxlan_fdb.is_empty()
    }

    /// Admit same-VRF prior route tables for this census.
    ///
    /// A table is admitted only when no current IP-VRF definition and
    /// no observed kernel VRF device claims it, and the VRF's current
    /// definition already has a verified scope in this dump. The
    /// predicate closures keep the callers from cloning a table set.
    /// Call this after building `verified_scopes`; matching rows are
    /// then routed into `prior_table_routes`.
    pub(crate) fn admit_prior_tables(
        &mut self,
        prior_tables: &BTreeMap<u32, IpVrfId>,
        scope_claims_table: impl Fn(u32) -> bool,
        kernel_binds_table: impl Fn(u32) -> bool,
    ) {
        if prior_tables.is_empty() {
            return;
        }
        for (&table_id, &vrf_id) in prior_tables {
            if scope_claims_table(table_id)
                || kernel_binds_table(table_id)
                || !self.verified_scopes.contains_key(&vrf_id)
            {
                continue;
            }
            self.verified_prior_tables.insert(table_id, vrf_id);
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "the test helper constructs a fixed valid VNI"
)]
mod tests {
    use super::*;

    fn vrf(id: u32) -> IpVrfId {
        IpVrfId::new(id).unwrap()
    }

    fn ready_dump(id: IpVrfId) -> L3AdoptionDump {
        let mut dump = L3AdoptionDump::default();
        dump.verified_scopes.insert(id, (301, 42));
        dump
    }

    #[test]
    fn unclaimed_prior_table_with_ready_vrf_is_admitted() {
        let id = vrf(101);
        let prior = BTreeMap::from([(201, id)]);
        let mut dump = ready_dump(id);
        dump.admit_prior_tables(&prior, |_| false, |_| false);
        assert_eq!(dump.verified_prior_tables, prior);
    }

    #[test]
    fn prior_table_claimed_by_current_config_is_not_admitted() {
        let id = vrf(101);
        let mut dump = ready_dump(id);
        dump.admit_prior_tables(&BTreeMap::from([(201, id)]), |t| t == 201, |_| false);
        assert!(dump.verified_prior_tables.is_empty());
    }

    #[test]
    fn prior_table_bound_by_a_kernel_vrf_device_is_not_admitted() {
        let id = vrf(101);
        let mut dump = ready_dump(id);
        dump.admit_prior_tables(&BTreeMap::from([(201, id)]), |_| false, |t| t == 201);
        assert!(dump.verified_prior_tables.is_empty());
    }

    #[test]
    fn prior_table_without_a_ready_current_vrf_is_not_admitted() {
        let mut dump = L3AdoptionDump::default();
        dump.admit_prior_tables(&BTreeMap::from([(201, vrf(101))]), |_| false, |_| false);
        assert!(dump.verified_prior_tables.is_empty());
    }

    #[test]
    fn empty_prior_tables_scan_nothing() {
        let mut dump = L3AdoptionDump::default();
        dump.admit_prior_tables(
            &BTreeMap::new(),
            |_| panic!("empty prior set must not scan current config"),
            |_| panic!("empty prior set must not scan kernel VRFs"),
        );
        assert!(dump.verified_prior_tables.is_empty());
    }
}
