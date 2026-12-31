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

use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfKernelSnapshot};
use rustbgpd_evpn::{EvpnIpPrefixValue, IpVrfId, MacAddress};

/// One adopted crash-leftover VRF route — everything the eventual
/// `RemoveRemoteIpRoute` op needs, captured at dump time because the
/// kernel row (not the intent, which may no longer carry the prefix)
/// is the only authority on its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptedL3Route {
    /// Kernel route metric. Our IPv4 writes use 0; IPv6 uses the kernel
    /// default 1024. A different value is another route at the same key.
    pub metric: u32,
    /// IPv4 TOS. Our writes use 0.
    pub tos: u8,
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

/// Tunnel destination of a scalar L3VXLAN FDB row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct L3FdbDst {
    /// Remote VTEP (`NDA_DST`).
    pub vtep: IpAddr,
    /// VNI of the frame (`NDA_VNI`) if it is not the VNI of the device.
    pub vni: Option<u32>,
}

impl From<IpAddr> for L3FdbDst {
    fn from(vtep: IpAddr) -> Self {
        Self { vtep, vni: None }
    }
}

/// Kernel target shape for an adopted L3VXLAN FDB row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptedL3VxlanFdbTarget {
    /// Legacy scalar row (`NDA_DST`) pointing at one remote VTEP.
    SingleDst {
        /// Observed destination, or `None` for an absent or unreadable `NDA_DST`.
        dst: Option<L3FdbDst>,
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

/// The key of one L3 row of any of the three kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum L3RowKey {
    /// `(table_id, prefix)`.
    Route((u32, EvpnIpPrefixValue)),
    /// `(l3vxlan_ifindex, next_hop)`.
    Neighbor((u32, IpAddr)),
    /// `(l3vxlan_ifindex, router_mac)`.
    Fdb((u32, MacAddress)),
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
    /// Cleanup-authorization scope: `(table_id, L3VXLAN ifindex)` for
    /// each IP-VRF whose configured device identity the link inventory
    /// verified. A missing scope cannot establish that its route or
    /// neighbor was absent.
    ///
    /// This is deliberately not the readiness verdict: it checks only
    /// the facts a symmetric delete needs (device kind, VRF table,
    /// VNI, master association) and ignores forwarding values such as
    /// the router MAC or local VTEP, which an operator may edit while
    /// the kernel devices still carry the previous ones. Readiness
    /// stays current-config-only in
    /// [`crate::Dataplane::probe_ip_vrfs`].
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
    /// Every interface index the census's link dump observed, across
    /// all link kinds (not just VRF / VXLAN), or `None` when this
    /// census carries no link inventory. `Some` is proof the dump was
    /// complete: only a successful link dump publishes it, and a
    /// failed or truncated dump fails the whole census instead.
    /// Absence from a `Some` set therefore means no device exists at
    /// that ifindex; a link that exists but is unmanaged or
    /// unverified still appears here.
    pub complete_link_ifindexes: Option<BTreeSet<u32>>,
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
    /// cache entry is normal operation. The value is the MAC in the row.
    pub foreign_neighbors: BTreeMap<(u32, IpAddr), Option<MacAddress>>,
    /// Still foreign for adoption. A running actor can compare these permanent
    /// rows with an acknowledged unmarked write or an unanswered one.
    pub unstamped_neighbors: BTreeMap<(u32, IpAddr), Option<MacAddress>>,
    /// Foreign `(l3vxlan_ifindex, router_mac)` FDB keys on managed
    /// L3VXLAN devices — any row that is not marker-matching (managed
    /// L3VXLANs run `nolearning`, so every row was programmed by
    /// someone).
    pub foreign_fdb: BTreeSet<(u32, MacAddress)>,
    /// `table_id` → ifindex of the VRF device, for each verified scope.
    pub vrf_ifindexes: BTreeMap<u32, u32>,
    /// Rows this read could not confirm, including a foreign route that
    /// can coexist with our metric and TOS. Their absence proves nothing.
    pub unconfirmed: BTreeSet<L3RowKey>,
    /// Routes of another program that this read left out and a lookup found.
    /// Like `foreign_routes`, they block a replace. But one of ours with a
    /// worse metric can stand behind them, so they say nothing about a
    /// record.
    pub foreign_in_lookup: BTreeSet<L3RowKey>,
}

/// Metric of a destination-only EVPN route written without an explicit priority.
pub(crate) fn own_route_metric(prefix: EvpnIpPrefixValue) -> u32 {
    match prefix {
        EvpnIpPrefixValue::V6(_) => 1024,
        EvpnIpPrefixValue::V4(_) => 0,
    }
}

impl L3AdoptionDump {
    pub(crate) fn matches_unstamped(&self, key: (u32, IpAddr), mac: MacAddress) -> bool {
        self.unstamped_neighbors.get(&key) == Some(&Some(mac))
            && self.foreign_neighbors.get(&key) == Some(&Some(mac))
            && !self.neighbors.contains_key(&key)
    }

    // A foreign row still blocks replacement. If it can coexist with our
    // write, it cannot settle that write, even in a verified prior table.
    pub(crate) fn check_foreign_slot(
        &mut self,
        table: u32,
        prefix: EvpnIpPrefixValue,
        metric: u32,
        tos: u8,
    ) {
        if metric != own_route_metric(prefix) || tos != 0 {
            self.unconfirmed.insert(L3RowKey::Route((table, prefix)));
        }
    }

    /// True when no marker rows were observed in any of the three
    /// kernel surfaces (foreign rows do not count — they are never
    /// adoption candidates).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.neighbors.is_empty() && self.l3vxlan_fdb.is_empty()
    }

    /// Whether this read has a row of `vrf_id` at `row`, ours or foreign.
    pub(crate) fn saw(&self, vrf_id: IpVrfId, row: L3RowKey) -> bool {
        match row {
            L3RowKey::Route((_, prefix)) => {
                let key = (vrf_id, prefix);
                self.routes.contains_key(&key)
                    || self.unusable_routes.contains(&key)
                    || self.foreign_routes.contains(&key)
            }
            L3RowKey::Neighbor(key) => {
                self.neighbors.contains_key(&key) || self.foreign_neighbors.contains_key(&key)
            }
            L3RowKey::Fdb(key) => {
                self.l3vxlan_fdb.contains_key(&key) || self.foreign_fdb.contains(&key)
            }
        }
    }

    /// Whether this read has a marked neighbor or router MAC at `row`.
    pub(crate) fn has_resolution(&self, row: L3RowKey) -> bool {
        match row {
            L3RowKey::Route(_) => false,
            L3RowKey::Neighbor(key) => self.neighbors.contains_key(&key),
            L3RowKey::Fdb(key) => self.l3vxlan_fdb.contains_key(&key),
        }
    }

    /// True only when this census's complete link inventory proves no
    /// device exists at `ifindex`.
    ///
    /// `None` (the zero-scope short-circuit, or any caller that never
    /// populated the inventory) proves nothing: a receipt whose
    /// device is merely unverified must not be treated as gone.
    #[must_use]
    pub fn ifindex_absent(&self, ifindex: u32) -> bool {
        self.complete_link_ifindexes
            .as_ref()
            .is_some_and(|links| !links.contains(&ifindex))
    }

    /// Admit same-VRF prior route tables for this census.
    ///
    /// A table is admitted only when no current IP-VRF definition and
    /// no observed kernel VRF device claims it, and the VRF's current
    /// definition already has a verified cleanup identity in this
    /// dump. The predicate closures keep the callers from cloning a
    /// table set.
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

/// True when `table_id` is a usable Linux table id (non-zero) and any
/// observed VRF binding names it.
///
/// Shared by the kernel-observation census and the in-memory fake so
/// prior-table admission cannot drift between them.
pub(crate) fn prior_table_bound(table_id: u32, mut bindings: impl Iterator<Item = u32>) -> bool {
    table_id != 0 && bindings.any(|bound| bound == table_id)
}

/// Cleanup-authorization scope for one IP-VRF: the `(table_id,
/// L3VXLAN ifindex)` an exact symmetric delete may target.
///
/// Drive this from the physical identity a delete needs, not from the
/// readiness predicate. Readiness also compares the kernel L3VXLAN's
/// router MAC and local VTEP with configuration; those are forwarding
/// values an operator may edit before reprogramming the kernel. Such
/// a same-ID edit must not strand cleanup of rows this daemon
/// installed, so the cleanup identity is:
///
/// - the observed VRF device's `IFLA_VRF_TABLE` equals the configured
///   `table_id` (a table bound to anything else would misattribute
///   the delete);
/// - the observed L3VXLAN's VNI equals the configured L3VNI (another
///   tenant's device is never verified);
/// - that L3VXLAN is enslaved to exactly this VRF device (a missing or
///   different master is a misbound device, not a cleanup target);
/// - both devices are administratively up, preserving the census's
///   device-presence guard. Only the forwarding-value comparisons are
///   omitted, because an operator edit can precede the kernel
///   reprogramming without changing the device identity.
///
/// Callers still require a matching marker row of our exact value
/// before removing anything.
#[must_use]
pub(crate) fn cleanup_scope(vrf: &IpVrf, snapshot: &IpVrfKernelSnapshot) -> Option<(u32, u32)> {
    let vrf_obs = snapshot.vrf?;
    let l3_obs = snapshot.l3vxlan?;
    if !vrf_obs.up
        || !l3_obs.up
        || vrf_obs.table_id != vrf.table_id
        || l3_obs.vni != vrf.id.as_u32()
        || l3_obs.master_ifindex != Some(vrf_obs.ifindex)
    {
        return None;
    }
    Some((vrf_obs.table_id, l3_obs.ifindex))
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

    #[test]
    fn ifindex_absence_needs_a_complete_link_inventory() {
        let mut dump = L3AdoptionDump::default();
        assert!(
            !dump.ifindex_absent(42),
            "no inventory proves nothing; an unverified device is not absent"
        );
        dump.complete_link_ifindexes = Some(BTreeSet::from([41, 43]));
        assert!(dump.ifindex_absent(42));
        assert!(!dump.ifindex_absent(43), "a live link is never absent");
    }

    #[test]
    fn prior_table_binding_ignores_table_zero_and_matches_any_owner() {
        assert!(!prior_table_bound(0, [0].into_iter()));
        assert!(prior_table_bound(201, [201, 301].into_iter()));
        assert!(!prior_table_bound(201, [301].into_iter()));
    }

    fn cleanup_vrf() -> IpVrf {
        IpVrf::new(
            "tenant-blue".to_string(),
            vrf(5000),
            "65000:5000".parse().unwrap(),
            vec!["65000:5000".parse().unwrap()],
            "10.0.0.1".parse().unwrap(),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            "vrf-blue".to_string(),
            "vni5000".to_string(),
            5000,
        )
        .unwrap()
    }

    fn cleanup_snapshot() -> IpVrfKernelSnapshot {
        IpVrfKernelSnapshot {
            vrf: Some(rustbgpd_evpn::ip_vrf::VrfObservation {
                ifindex: 11,
                up: true,
                table_id: 5000,
            }),
            l3vxlan: Some(rustbgpd_evpn::ip_vrf::L3VxlanObservation {
                ifindex: 12,
                up: true,
                vni: 5000,
                local_vtep_ip: Some("10.0.0.1".parse().unwrap()),
                master_ifindex: Some(11),
                mac: Some(MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])),
            }),
        }
    }

    #[test]
    fn cleanup_scope_ignores_router_mac_and_local_vtep() {
        let mut snapshot = cleanup_snapshot();
        let l3 = snapshot.l3vxlan.as_mut().unwrap();
        l3.mac = Some(MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]));
        l3.local_vtep_ip = Some("10.0.0.99".parse().unwrap());
        assert_eq!(cleanup_scope(&cleanup_vrf(), &snapshot), Some((5000, 12)));
    }

    #[test]
    fn cleanup_scope_requires_both_devices_up() {
        let mut down_vrf = cleanup_snapshot();
        down_vrf.vrf.as_mut().unwrap().up = false;
        assert_eq!(cleanup_scope(&cleanup_vrf(), &down_vrf), None);

        let mut down_l3 = cleanup_snapshot();
        down_l3.l3vxlan.as_mut().unwrap().up = false;
        assert_eq!(cleanup_scope(&cleanup_vrf(), &down_l3), None);
    }

    #[test]
    fn cleanup_scope_rejects_a_wrong_table() {
        let mut snapshot = cleanup_snapshot();
        snapshot.vrf.as_mut().unwrap().table_id = 5001;
        assert_eq!(cleanup_scope(&cleanup_vrf(), &snapshot), None);
    }

    #[test]
    fn cleanup_scope_rejects_a_wrong_vni() {
        let mut snapshot = cleanup_snapshot();
        snapshot.l3vxlan.as_mut().unwrap().vni = 5001;
        assert_eq!(cleanup_scope(&cleanup_vrf(), &snapshot), None);
    }

    #[test]
    fn cleanup_scope_rejects_missing_or_misbound_devices() {
        let mut missing_vrf = cleanup_snapshot();
        missing_vrf.vrf = None;
        assert_eq!(cleanup_scope(&cleanup_vrf(), &missing_vrf), None);

        let mut missing_l3 = cleanup_snapshot();
        missing_l3.l3vxlan = None;
        assert_eq!(cleanup_scope(&cleanup_vrf(), &missing_l3), None);

        let mut unmastered = cleanup_snapshot();
        unmastered.l3vxlan.as_mut().unwrap().master_ifindex = None;
        assert_eq!(cleanup_scope(&cleanup_vrf(), &unmastered), None);

        let mut other_master = cleanup_snapshot();
        other_master.l3vxlan.as_mut().unwrap().master_ifindex = Some(13);
        assert_eq!(cleanup_scope(&cleanup_vrf(), &other_master), None);
    }
}
