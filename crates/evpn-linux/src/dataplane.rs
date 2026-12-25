//! [`Dataplane`] trait — the abstract interface the reconcile actor
//! drives.
//!
//! Two implementations exist:
//!
//! - [`crate::InMemoryDataplane`] (Phase 2) — the test fake. All
//!   platforms.
//! - `LinuxDataplane` (Phase 4, behind `cfg(target_os = "linux")`) —
//!   the real netlink impl.
//!
//! The actor is generic over `D: Dataplane`, so the same `tokio::select!`
//! loop drives both impls. Diff-loop unit tests live in `src/diff.rs`
//! and don't touch this trait at all (they're pure functions over
//! [`KernelSnapshot`] + [`rustbgpd_evpn::RemoteMacTable`]).
//!
//! ## Native `async fn` in trait
//!
//! Workspace MSRV is Rust 1.95, so `async fn` in trait is stable. The
//! actor is generic over `D: Dataplane`, so we don't need
//! `dyn Dataplane` and don't need the `async-trait` macro. Trait
//! methods return RPITIT (`-> impl Future + Send`) implicitly via the
//! `async fn` syntax.
//!
//! ## Reference
//!
//! - ADR-0054 §3 (kernel observation surface)
//! - ADR-0054 §6 (reconcile-on-event plus periodic full resync)

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use rustbgpd_evpn::ip_vrf::{IpVrfRouteDump, IpVrfStatus, IpVrfTable};
use rustbgpd_evpn::{EvpnInstanceId, EvpnInstanceTable, IpVrfId, LocalMacObservation, MacAddress};
#[cfg_attr(not(test), allow(unused_imports))]
use tokio::sync::mpsc;

use crate::error::{DataplaneError, ProbeError};
use crate::snapshot::{InstanceProbes, KernelFdbEntry, KernelSnapshot};

/// Single dataplane operation the actor asks the implementation to
/// apply.
///
/// One-to-one with [`rustbgpd_evpn::DataplaneOpKind`] but carries the
/// `(VNI, MAC)` key inline so the trait method signature is uniform.
/// The reconcile actor translates between the two when emitting
/// reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataplaneOp {
    /// Add an owned bridge-master row toward the local ES after checking conflicts.
    AddPeerSyncFdb {
        /// EVPN instance.
        vni: EvpnInstanceId,
        /// Peer-learned host MAC.
        mac: MacAddress,
        /// Local bridge VLAN.
        vlan: Option<u16>,
        /// Bound local Ethernet Segment port.
        ifindex: u32,
    },
    /// Remove a peer-sync row after revalidating its ownership marker.
    RemovePeerSyncFdb {
        /// EVPN instance.
        vni: EvpnInstanceId,
        /// Peer-learned host MAC.
        mac: MacAddress,
        /// Local bridge VLAN.
        vlan: Option<u16>,
        /// Port on which the row was installed.
        ifindex: u32,
    },
    /// Program a fresh remote-MAC FDB entry for `(vni, mac)` pointing
    /// at `dst`. Implementations should set `NTF_EXT_LEARNED` and
    /// route through the bridge/master path per ADR-0054 §5.
    AddRemoteFdb {
        /// EVPN instance identifying the bridge / VXLAN port.
        vni: EvpnInstanceId,
        /// MAC the entry programs.
        mac: MacAddress,
        /// Local Linux bridge VLAN attribution for ADR-0089
        /// VLAN-aware instances. `None` preserves the legacy
        /// non-VLAN-aware FDB wire shape.
        vlan: Option<u16>,
        /// Remote VTEP destination IP.
        dst: IpAddr,
    },
    /// Update an existing remote-MAC entry to a new VTEP destination
    /// (mobility — same MAC, different remote VTEP).
    UpdateRemoteFdb {
        /// EVPN instance identifying the bridge / VXLAN port.
        vni: EvpnInstanceId,
        /// MAC the entry programs.
        mac: MacAddress,
        /// Local Linux bridge VLAN attribution for ADR-0089
        /// VLAN-aware instances. `None` preserves the legacy
        /// non-VLAN-aware FDB wire shape.
        vlan: Option<u16>,
        /// New remote VTEP destination IP.
        dst: IpAddr,
    },
    /// Withdraw a previously-programmed remote-MAC entry. The
    /// implementation must only act on entries it owns
    /// (`NTF_EXT_LEARNED`); the actor's [`crate::OwnedSet`] makes that
    /// a structural property by iterating only owned keys at the diff
    /// level.
    RemoveRemoteFdb {
        /// EVPN instance the withdrawal targets.
        vni: EvpnInstanceId,
        /// MAC the entry programmed.
        mac: MacAddress,
        /// Local Linux bridge VLAN attribution for the row to remove.
        /// Keeps VLAN-aware deletes scoped to the configured bridge
        /// VLAN instead of matching another VLAN's row.
        vlan: Option<u16>,
        /// Last VTEP destination this daemon wrote for the row, when the
        /// expected row is a plain destination entry. The implementation
        /// reads the live row first and leaves it alone when it carries a
        /// different destination or a nexthop group. A write whose reply
        /// was lost blocks the next FDB pass until a snapshot settles it,
        /// so this is the settled value when the operation is emitted.
        dst: Option<IpAddr>,
        /// Nexthop-group ID this daemon expects, when the row is a group
        /// entry. Mutually exclusive with `dst` in emitted operations.
        nh_id: Option<u32>,
    },
    /// Append one remote VTEP to the instance's all-zero-MAC
    /// ingress-replication entry on its VXLAN port (`bridge fdb append
    /// 00:00:00:00:00:00 dev vxlanX dst REMOTE self extern_learn`), so
    /// BUM traffic is head-end replicated to it. SVD ports carry the VNI
    /// as `NDA_SRC_VNI`.
    AddFloodFdb {
        /// EVPN instance identifying the VXLAN port.
        vni: EvpnInstanceId,
        /// Remote VTEP from a received Type 3 IMET route.
        dst: IpAddr,
    },
    /// Remove one remote VTEP from the instance's zero-MAC entry,
    /// leaving every other destination in place.
    RemoveFloodFdb {
        /// EVPN instance identifying the VXLAN port.
        vni: EvpnInstanceId,
        /// Remote VTEP to stop replicating to.
        dst: IpAddr,
    },
    /// Apply the per-port flood-flag triplet to a CE-facing bridge
    /// port (Gate 8b BUM-suppression primitive). Realized in
    /// [`crate::LinuxDataplane`] via a single `RTM_NEWLINK`
    /// (sent through `rtnetlink::LinkHandle::set_port`) carrying
    /// `IFLA_LINKINFO` with `IFLA_INFO_PORT_KIND = "bridge"` and
    /// `IFLA_INFO_PORT_DATA` holding the
    /// `IFLA_BRPORT_UNICAST_FLOOD` / `IFLA_BRPORT_MCAST_FLOOD` /
    /// `IFLA_BRPORT_BCAST_FLOOD` triplet. Implementations failing
    /// to apply the triplet surface
    /// [`DataplaneError::KernelTooOld`] (`EOPNOTSUPP`),
    /// [`DataplaneError::PermissionDenied`] (`EPERM` / `EACCES`),
    /// [`DataplaneError::LinkNotFound`] (`ENODEV` — stale
    /// ifindex), [`DataplaneError::InvalidArgument`]
    /// (caller-side guard, e.g. ifindex 0), or
    /// [`DataplaneError::Other`] (catch-all that the actor's
    /// backoff retries). The reconcile actor records the failure
    /// and the operator sees it via
    /// [`rustbgpd_evpn::DataplaneReport::failed`].
    SetBumPortFlags {
        /// CE-facing bridge port ifindex.
        ifindex: u32,
        /// Desired flag triplet for this port.
        flags: crate::bum_filter::BumPortFlags,
    },
    /// Apply the single-active AC gate: set the bound AC bridge
    /// port's `IFLA_BRPORT_STATE` to `BR_STATE_DISABLED` (`blocked`)
    /// or `BR_STATE_FORWARDING`. Realized in `crate::LinuxDataplane`
    /// via `RTM_SETLINK`/`AF_BRIDGE` + nested `IFLA_PROTINFO` — the
    /// `bridge link set ... state` wire shape, deliberately NOT the
    /// [`Self::SetBumPortFlags`] `set_port` shape, whose
    /// `NETDEV_CHANGE` side effect makes the bridge's carrier check
    /// instantly re-enable a just-disabled oper-up port (see
    /// `linux::ac_gate` module docs). The message carries **only**
    /// the state attribute so the flood-flag triplet on the same
    /// port is never clobbered (the kernel's `br_setport` applies
    /// only the attributes present). Failure classification:
    /// [`DataplaneError::PermissionDenied`] (`EPERM` / `EACCES`),
    /// [`DataplaneError::LinkNotFound`] (`ENODEV` — stale ifindex),
    /// [`DataplaneError::InvalidArgument`] (`EOPNOTSUPP` / `EINVAL` —
    /// the ifindex is not a bridge port, e.g. the bound link was
    /// unenslaved between snapshot and apply), or
    /// [`DataplaneError::Other`] for the actor's backoff.
    SetAcPortState {
        /// Bound AC bridge-port ifindex.
        ifindex: u32,
        /// `true` → `BR_STATE_DISABLED`; `false` →
        /// `BR_STATE_FORWARDING`.
        blocked: bool,
    },
    /// Create a configured ADR-0091 managed bridge and stamp it with
    /// its durable `IFLA_ALT_IFNAME` ownership marker. Implementations
    /// must treat an already-present exact stamp as idempotent success
    /// after a fresh link dump confirms the link is the expected bridge.
    CreateManagedBridge {
        /// Linux bridge name.
        name: String,
        /// Desired protected `vlan_filtering` value.
        vlan_filtering: bool,
        /// Durable rustbgpd ownership stamp for this bridge.
        ownership_stamp: String,
    },
    /// Delete a rustbgpd-stamped bridge that is no longer configured.
    /// Implementations must first confirm the live link still carries
    /// the exact expected ownership stamp and is a bridge.
    RemoveManagedBridge {
        /// Linux bridge name.
        name: String,
        /// Durable rustbgpd ownership stamp expected on the bridge.
        ownership_stamp: String,
    },
    /// Create a configured ADR-0091 managed fixed-VNI VXLAN and stamp
    /// it with its durable `IFLA_ALT_IFNAME` ownership marker.
    /// Implementations must treat an already-present exact stamp as
    /// idempotent success only after a fresh link dump confirms the link
    /// is the expected fixed-VNI VXLAN with matching protected
    /// attributes.
    CreateManagedVxlan {
        /// Linux VXLAN link name.
        name: String,
        /// Desired protected VXLAN attributes.
        spec: rustbgpd_evpn::ManagedVxlanNetdevSpec,
        /// Durable rustbgpd ownership stamp for this VXLAN.
        ownership_stamp: String,
    },
    /// Delete a rustbgpd-stamped fixed-VNI VXLAN that is no longer
    /// configured. Implementations must first confirm the live link
    /// still carries the exact expected ownership stamp and is a VXLAN.
    RemoveManagedVxlan {
        /// Linux VXLAN link name.
        name: String,
        /// Durable rustbgpd ownership stamp expected on the VXLAN.
        ownership_stamp: String,
    },
    /// Create a configured ADR-0091 managed collect-metadata / SVD VXLAN and
    /// stamp it with its durable `IFLA_ALT_IFNAME` ownership marker.
    /// Implementations must treat an already-present exact stamp as idempotent
    /// success only after a fresh link dump confirms the link is the expected
    /// SVD VXLAN with matching protected attributes and derived VNI mappings.
    CreateManagedSvdVxlan {
        /// Linux VXLAN link name.
        name: String,
        /// Desired protected SVD VXLAN attributes and derived VLAN/VNI bindings.
        spec: rustbgpd_evpn::ManagedSvdVxlanNetdevSpec,
        /// Durable rustbgpd ownership stamp for this SVD VXLAN.
        ownership_stamp: String,
    },
    /// Delete a rustbgpd-stamped collect-metadata / SVD VXLAN that is no longer
    /// configured. Implementations must first confirm the live link still
    /// carries the exact expected ownership stamp and is an SVD VXLAN.
    RemoveManagedSvdVxlan {
        /// Linux VXLAN link name.
        name: String,
        /// Durable rustbgpd ownership stamp expected on the SVD VXLAN.
        ownership_stamp: String,
    },
    /// Create a configured ADR-0091 managed VRF and stamp it with
    /// its durable `IFLA_ALT_IFNAME` ownership marker.
    /// Implementations must treat an already-present exact stamp as
    /// idempotent success only after a fresh link dump confirms the link
    /// is the expected VRF with matching protected attributes.
    CreateManagedVrf {
        /// Linux VRF link name.
        name: String,
        /// Desired protected VRF attributes.
        spec: rustbgpd_evpn::ManagedVrfNetdevSpec,
        /// Durable rustbgpd ownership stamp for this VRF.
        ownership_stamp: String,
    },
    /// Delete a rustbgpd-stamped VRF that is no longer configured.
    /// Implementations must first confirm the live link still carries
    /// the exact expected ownership stamp and is a VRF.
    RemoveManagedVrf {
        /// Linux VRF link name.
        name: String,
        /// Durable rustbgpd ownership stamp expected on the VRF.
        ownership_stamp: String,
    },
    /// Create a configured ADR-0091 managed L3 VXLAN and stamp it with
    /// its durable `IFLA_ALT_IFNAME` ownership marker.
    /// Implementations must treat an already-present exact stamp as
    /// idempotent success only after a fresh link dump confirms the link
    /// is the expected fixed-VNI L3 VXLAN with matching protected
    /// attributes.
    CreateManagedL3Vxlan {
        /// Linux L3 VXLAN link name.
        name: String,
        /// Desired protected L3 VXLAN attributes.
        spec: rustbgpd_evpn::ManagedL3VxlanNetdevSpec,
        /// Durable rustbgpd ownership stamp for this L3 VXLAN.
        ownership_stamp: String,
    },
    /// Delete a rustbgpd-stamped L3 VXLAN that is no longer configured.
    /// Implementations must first confirm the live link still carries
    /// the exact expected ownership stamp and is a VXLAN.
    RemoveManagedL3Vxlan {
        /// Linux L3 VXLAN link name.
        name: String,
        /// Durable rustbgpd ownership stamp expected on the L3 VXLAN.
        ownership_stamp: String,
    },
    /// Create a configured ADR-0091 managed VLAN upper and stamp it
    /// with its durable `IFLA_ALT_IFNAME` ownership marker.
    /// Implementations must treat an already-present exact stamp as
    /// idempotent success only after a fresh link dump confirms the link
    /// is the expected VLAN upper with matching lower bridge and VLAN id.
    CreateManagedVlanUpper {
        /// Linux VLAN upper link name.
        name: String,
        /// Desired protected VLAN upper attributes.
        spec: rustbgpd_evpn::ManagedVlanUpperNetdevSpec,
        /// Durable rustbgpd ownership stamp for this VLAN upper.
        ownership_stamp: String,
    },
    /// Delete a rustbgpd-stamped VLAN upper that is no longer configured.
    /// Implementations must first confirm the live link still carries the
    /// exact expected ownership stamp and is a VLAN upper.
    RemoveManagedVlanUpper {
        /// Linux VLAN upper link name.
        name: String,
        /// Durable rustbgpd ownership stamp expected on the VLAN upper.
        ownership_stamp: String,
    },
    /// Install a remote IP-prefix route into the IP-VRF's
    /// `table_id`. Gate 9 symmetric IRB / slice 6c. The Linux
    /// implementation in `crate::linux::l3` sets `RTPROT_BGP` and
    /// `RTNH_F_ONLINK` on the kernel route.
    AddRemoteIpRoute {
        /// IP-VRF the prefix belongs to (for accounting).
        vrf_id: IpVrfId,
        /// Prefix to install.
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
        /// Kernel VRF route table id.
        table_id: u32,
        /// L3 VXLAN ifindex the route uses as output device.
        l3vxlan_ifindex: u32,
        /// Remote VTEP next-hop (must match `prefix`'s family;
        /// slice 6c does not implement cross-family `RTA_VIA`).
        next_hop: IpAddr,
        /// Remote PE's router MAC. Not consumed by the kernel
        /// route-add itself (the kernel resolves the inner DMAC via
        /// the L3 neighbor table), but carried on the op so the
        /// reconcile actor's apply loop can correlate this route
        /// with the `(l3vxlan_ifindex, router_mac)` FDB prerequisite
        /// for fail-stop gating: a route install must not proceed
        /// when its prerequisite resolution-add failed in the same
        /// pass, or the kernel would forward to an unresolved path.
        router_mac: MacAddress,
    },
    /// Remove a remote IP-prefix route previously installed by
    /// [`Self::AddRemoteIpRoute`].
    RemoveRemoteIpRoute {
        /// IP-VRF the prefix belongs to.
        vrf_id: IpVrfId,
        /// Prefix to remove.
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
        /// Kernel VRF route table id (needed because the kernel
        /// matches on table for delete).
        table_id: u32,
        /// L3 VXLAN ifindex (matched as part of the delete key).
        l3vxlan_ifindex: u32,
        /// Remote VTEP next-hop.
        next_hop: IpAddr,
    },
    /// Add (or replace) a permanent ARP/ND entry on the L3 VXLAN
    /// device mapping `next_hop` → `router_mac`. The kernel
    /// consults this when building the inner Ethernet header
    /// during symmetric-IRB encapsulation. Refcounted by the
    /// reconcile actor across all owned prefixes sharing the
    /// `(l3vxlan_ifindex, next_hop)` pair.
    AddL3Neighbor {
        /// IP-VRF the entry serves (for accounting / observability).
        vrf_id: IpVrfId,
        /// L3 VXLAN ifindex (the dev the entry lives on).
        l3vxlan_ifindex: u32,
        /// Remote VTEP IP (the neighbor's address).
        next_hop: IpAddr,
        /// Remote PE's router MAC (the link-layer address).
        router_mac: MacAddress,
    },
    /// Remove an L3 neighbor entry. Only emitted when no remaining
    /// owned route still references the `(l3vxlan_ifindex, next_hop)`
    /// pair.
    RemoveL3Neighbor {
        /// IP-VRF the entry served (for accounting).
        vrf_id: IpVrfId,
        /// L3 VXLAN ifindex.
        l3vxlan_ifindex: u32,
        /// Remote VTEP IP whose neighbor row is being removed.
        next_hop: IpAddr,
    },
    /// Add (or replace) the FDB row on the L3 VXLAN device that
    /// maps `router_mac` → `dst`. Sets only `NTF_SELF`
    /// (L3VXLANs aren't bridge ports). Refcounted by the reconcile
    /// actor across all owned prefixes sharing the
    /// `(l3vxlan_ifindex, router_mac)` pair.
    AddL3VxlanFdb {
        /// IP-VRF the entry serves.
        vrf_id: IpVrfId,
        /// L3 VXLAN ifindex.
        l3vxlan_ifindex: u32,
        /// Inner destination MAC: remote PE's router MAC or a gateway host.
        router_mac: MacAddress,
        /// Remote VTEP and, for a gateway host, its L2VNI.
        dst: crate::l3_adoption::L3FdbDst,
    },
    /// Remove an L3VXLAN FDB row.
    RemoveL3VxlanFdb {
        /// IP-VRF the entry served.
        vrf_id: IpVrfId,
        /// L3 VXLAN ifindex.
        l3vxlan_ifindex: u32,
        /// Remote PE's router MAC.
        router_mac: MacAddress,
    },
    /// Install an all-active ESI overlay-index Type 5 route into the
    /// IP-VRF's `table_id` as route-level ECMP over the L3 VXLAN
    /// device. The reconcile actor only emits this after the
    /// companion L3 neighbor rows and L3VXLAN FDB-NHG row are in
    /// place, so forwarding has a complete recursive path.
    AddRemoteIpRouteEcmp {
        /// IP-VRF the prefix belongs to.
        vrf_id: IpVrfId,
        /// Prefix to install.
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
        /// Kernel VRF route table id.
        table_id: u32,
        /// L3 VXLAN ifindex every ECMP next-hop uses as output
        /// device.
        l3vxlan_ifindex: u32,
        /// Canonical sorted+deduped remote VTEP next-hops.
        next_hops: Vec<IpAddr>,
        /// Remote PE Router MAC used by the prerequisite L3VXLAN
        /// FDB-NHG row.
        router_mac: MacAddress,
    },
    /// Remove an all-active ECMP route previously installed by
    /// [`Self::AddRemoteIpRouteEcmp`].
    RemoveRemoteIpRouteEcmp {
        /// IP-VRF the prefix belongs to.
        vrf_id: IpVrfId,
        /// Prefix to remove.
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
        /// Kernel VRF route table id.
        table_id: u32,
        /// L3 VXLAN ifindex every ECMP next-hop uses as output
        /// device.
        l3vxlan_ifindex: u32,
        /// Canonical sorted+deduped remote VTEP next-hops.
        next_hops: Vec<IpAddr>,
    },
    /// Install or replace the L3VXLAN Router-MAC FDB-NHG path for an
    /// all-active ESI overlay-index Type 5 target set. The reconcile
    /// actor's coordinator decomposes this into per-VTEP L3 FDB
    /// nexthops, an L3 FDB nexthop group, and a direct L3VXLAN FDB
    /// row with `NDA_NH_ID`.
    InstallL3FdbNhg {
        /// IP-VRF the group serves.
        vrf_id: IpVrfId,
        /// Kernel VRF table of the physical route receipt that
        /// references this group.
        table_id: u32,
        /// Route whose all-active target set references this group.
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
        /// Dataplane-owned group identity.
        group_key: crate::group_state::L3NhgKey,
        /// Remote PE Router MAC programmed in the L3VXLAN FDB row.
        router_mac: MacAddress,
        /// L3 VXLAN ifindex where the Router-MAC FDB row lives.
        l3vxlan_ifindex: u32,
        /// Canonical sorted+deduped remote VTEP members.
        members: Vec<IpAddr>,
    },
    /// Remove one all-active route's reference to an L3 FDB-NHG
    /// group and garbage-collect the group/member objects if it was
    /// the last route using them.
    RemoveL3FdbNhg {
        /// IP-VRF the group served.
        vrf_id: IpVrfId,
        /// Kernel VRF table of the physical route receipt whose
        /// reference is being released.
        table_id: u32,
        /// Route whose all-active target set referenced this group.
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
        /// Dataplane-owned group identity.
        group_key: crate::group_state::L3NhgKey,
        /// Remote PE Router MAC programmed in the L3VXLAN FDB row.
        router_mac: MacAddress,
        /// L3 VXLAN ifindex where the Router-MAC FDB row lives.
        l3vxlan_ifindex: u32,
    },
    /// Install an FDB-NHG row for `(vni, mac)` pointing at the kernel
    /// nexthop group keyed by `group_key`. The reconcile actor's
    /// coordinator decomposes this into the actual netlink sequence:
    /// per-VTEP member adds (for any members not yet installed), the
    /// group add (or `NLM_F_REPLACE` if the group already exists with
    /// a different member set), and the FDB-row install with
    /// `NDA_NH_ID`. ADR-0059 §5 invariants 1+3 dictate the order:
    /// members → group → FDB row.
    InstallFdbNhg {
        /// EVPN instance the FDB row belongs to.
        vni: EvpnInstanceId,
        /// MAC the entry programs.
        mac: MacAddress,
        /// Local Linux bridge VLAN attribution for ADR-0089
        /// VLAN-aware instances. `None` preserves the legacy
        /// non-VLAN-aware FDB-NHG wire shape.
        vlan: Option<u16>,
        /// Dataplane-owned group identity `(VNI, ESI, EthernetTag)`.
        /// ADR-0059 §7's `share_l2_nhg` knob defaults off, so the
        /// key includes VNI in slice 3 — two L2VNIs sharing the same
        /// `(ESI, EthernetTag)` get separate kernel groups.
        group_key: crate::group_state::AliasGroupKey,
        /// Canonical sorted+deduped member VTEP IPs. Produced by
        /// [`rustbgpd_evpn::group_members`] on the slice 1
        /// `RemoteMacEntry`. Exactly one member (the active PE) for
        /// ADR-0083 single-active groups.
        members: Vec<IpAddr>,
        /// ADR-0083 single-active backup PE. The coordinator
        /// pre-creates this per-VTEP fdb nexthop and pins it with the
        /// `GroupOwnedMap` standby ref class — it is **not** a group
        /// member (the kernel hashes over all members; single-active
        /// means exactly one egress forwards). `None` for all-active
        /// aliasing groups.
        standby: Option<IpAddr>,
        /// ADR-0083 row-shape conversion: `true` when the kernel
        /// currently holds a single-dst (`NDA_DST`) row at this
        /// `(vni, mac)` that must be deleted before the `NDA_NH_ID`
        /// install — the kernel rejects the in-place conversion with
        /// `-EOPNOTSUPP` ("Cannot replace an existing non nexthop
        /// fdb with a nexthop", `vxlan_fdb_update_existing`). The
        /// coordinator performs the delete→add **per row** inside
        /// this one op so the forwarding gap stays per-MAC, never
        /// batch-delete-then-batch-add.
        convert_from_dst: bool,
    },
    /// Update an existing FDB nexthop group's member set in place.
    /// The reconcile actor emits this when the same `group_key` has
    /// different members than `last_applied`. Applies as a single
    /// `RTM_NEWNEXTHOP` with `NLM_F_CREATE | NLM_F_REPLACE` on the
    /// same `nh_id`; FDB rows referencing the group keep pointing at
    /// the same ID, no forwarding gap. ADR-0059 §5 invariant 3.
    UpdateFdbNhgMembers {
        /// Dataplane-owned group identity.
        group_key: crate::group_state::AliasGroupKey,
        /// New canonical member set.
        members: Vec<IpAddr>,
        /// ADR-0083 single-active backup PE (see
        /// [`Self::InstallFdbNhg::standby`]). The diff emits this op
        /// when the member set *or* the standby drifted; the
        /// coordinator re-pins / GCs the standby NH accordingly.
        standby: Option<IpAddr>,
    },
    /// Remove an FDB-NHG row for `(vni, mac)`. The reconcile actor's
    /// coordinator consults its `GroupOwnedMap` refcount: if this MAC
    /// is the last referrer to the group, the coordinator follows up
    /// by removing the group and unref'ing per-VTEP members. ADR-0059
    /// §5 invariant 2 dictates the order: FDB row → group → members.
    RemoveFdbNhg {
        /// EVPN instance the FDB row belonged to.
        vni: EvpnInstanceId,
        /// MAC the entry programmed.
        mac: MacAddress,
        /// Local Linux bridge VLAN attribution for the row to remove.
        /// Keeps VLAN-aware deletes scoped to the configured bridge
        /// VLAN instead of matching another VLAN's row.
        vlan: Option<u16>,
        /// Dataplane-owned group identity (needed so the coordinator
        /// knows which group to unref without re-deriving it from
        /// owned state).
        group_key: crate::group_state::AliasGroupKey,
    },
}

/// Where a VXLAN SELF leg sends traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfTarget {
    /// One remote VTEP (`NDA_DST`).
    Vtep(IpAddr),
    /// A kernel nexthop group (`NDA_NH_ID`).
    Group(u32),
}

/// One SELF-leg action chosen by [`plan_self_leg`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelfLegAction {
    /// The post-condition already holds; no kernel write.
    Done,
    /// Create the missing SELF leg at this target.
    Create(SelfTarget),
    /// Replace the repaired SELF leg with this target.
    Replace(SelfTarget),
    /// Remove the repaired SELF leg carrying this target.
    Delete(SelfTarget),
}

/// Shared guard for [`Dataplane::apply_remote_self`].
///
/// `observed` is the merged row at `(vni, vlan, mac)` from a fresh
/// dump. A master-only row may be repaired only with `NTF_MASTER` and
/// ownership-compatible evidence (`extern_learn`, no foreign stamp); a
/// self leg may be retargeted or withdrawn only at the exact `expected`
/// target and with the repair-only shape. Everything else fails closed:
/// a foreign row or a pair-managed self leg is not this path's to change.
pub(crate) fn plan_self_leg(
    vni: EvpnInstanceId,
    mac: MacAddress,
    observed: Option<&KernelFdbEntry>,
    expected: Option<SelfTarget>,
    desired: Option<SelfTarget>,
) -> Result<SelfLegAction, DataplaneError> {
    if expected.is_none() && desired.is_none() {
        return Err(DataplaneError::InvalidArgument(format!(
            "self-only FDB maintenance for {mac} in VNI {vni} needs an expected \
             or a desired target"
        )));
    }
    let conflict = || DataplaneError::LocalMacConflict { vni, mac };
    let Some(observed) = observed else {
        return if desired.is_some() {
            // The pair vanished: the normal diff installs it, not this path.
            Err(DataplaneError::Other(format!(
                "VXLAN self leg for {mac} in VNI {vni}: no bridge-master row; \
                 retrying after the next dump"
            )))
        } else {
            // Withdrawal is idempotent once the row is gone.
            Ok(SelfLegAction::Done)
        };
    };
    let found = observed.self_target();
    match (expected, desired) {
        (None, None) => unreachable!("rejected before the observation"),
        (None, Some(target)) => {
            if found.is_some() || !observed.flags.master || !observed.is_extern_learned() {
                return Err(conflict());
            }
            Ok(SelfLegAction::Create(target))
        }
        (Some(expected), Some(target)) => {
            if found != Some(expected) || !observed.is_repaired_self() {
                return Err(conflict());
            }
            Ok(if expected == target {
                SelfLegAction::Done
            } else {
                SelfLegAction::Replace(target)
            })
        }
        (Some(expected), None) => match found {
            Some(found) if found == expected && observed.is_repaired_self() => {
                Ok(SelfLegAction::Delete(expected))
            }
            Some(_) => Err(conflict()),
            None => Ok(SelfLegAction::Done),
        },
    }
}

/// Whether one of the MAC's bridge rows blocks a new SELF leg: an operator made
/// it static, or it is not a row that the leg may complete. `rows` are the
/// MAC's rows from a fresh read. Without a VLAN, the write concerns them all.
pub(crate) fn bridge_row_blocks_self<'a>(
    mut rows: impl Iterator<Item = &'a KernelFdbEntry>,
    vlan: Option<u16>,
) -> bool {
    rows.any(|row| {
        (vlan.is_none() || row.vlan == vlan)
            && (row.flags.is_static_or_permanent() || !row.is_extern_learned())
    })
}

/// Kernel-side notifications the actor consumes through
/// [`Dataplane::next_event`]. Phase 2 only emits a small subset; Phase 4
/// extends with the full `RTNLGRP_LINK` / `RTNLGRP_NEIGH` event set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    /// Some FDB or link state changed — wake the reconcile loop. The
    /// next dump will surface what changed; we don't carry deltas
    /// because the reconcile is level-triggered (ADR-0054 §6).
    KernelStateChanged,
    /// Local MAC observation flowing upward to the domain layer.
    /// Phase 2 doesn't act on these; the reconcile actor forwards
    /// them through [`crate::Dataplane::next_event`] verbatim and the
    /// daemon will route them in Phase 5.
    LocalMacObservation(rustbgpd_evpn::LocalMacObservation),
}

/// Outcome of programming a remote MAC or Router MAC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdbApplyOutcome {
    /// The operation succeeded or the withdrawn row was already absent.
    Applied,
    /// The guarded delete spared a replacement. Give up this key.
    Preserved,
}

/// Outcome of checking an adopted FDB row immediately before deletion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReapOutcome {
    /// The matching row was removed.
    Removed,
    /// The adopted row no longer exists at that key.
    Replaced,
    /// Intent changed during revalidation; leave ownership for the next pass.
    Deferred,
}

/// The kernel's answer about one route that a full read left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePresence {
    /// The VRF's own table still has this exact prefix, as a route that a
    /// full read would report.
    Present,
    /// The VRF's own table has only a less specific route, or none.
    Gone,
    /// Anything else: another table answered, a more specific route or one
    /// that a full read filters out hides the prefix, the kernel returned
    /// an error, or no answer came in time.
    Unproven,
}

/// Trait the reconcile actor drives.
///
/// Implementations own the kernel-state side of the boundary —
/// netlink sockets, internal state, retry queues. The actor never
/// touches netlink directly; everything goes through this trait.
pub trait Dataplane: Send {
    /// Probe each instance against the kernel-observed topology and
    /// produce per-instance `Ready` / `NotReady` / `Unbound` results.
    /// The actor calls this on every reconcile pass so probe outcomes
    /// reflect current kernel state.
    ///
    /// Returns [`ProbeError`] when the kernel topology could not be
    /// observed well enough to produce verdicts. That is not a
    /// `NotReady` verdict for every instance: `NotReady` means the
    /// kernel reported a topology that does not match the instance,
    /// which justifies withdrawing what we own for it. A failed probe
    /// means the actor has no evidence either way, so it must skip the
    /// pass, preserve the last accepted verdicts, and drain nothing.
    fn probe(
        &mut self,
        instances: &EvpnInstanceTable,
    ) -> impl Future<Output = Result<InstanceProbes, ProbeError>> + Send;

    /// Probe each configured IP-VRF against the kernel-observed
    /// topology and produce per-VRF [`IpVrfStatus`] verdicts (Gate 9,
    /// ADR-0058 §3). Intended to be called on every reconcile pass so
    /// readiness reflects current kernel state; the call site itself
    /// lives with the rest of the reconcile-actor wiring (intent
    /// plumbing slice).
    ///
    /// Only a complete inventory can prove a device missing. On error,
    /// preserve the last verdicts and skip L3 planning, reap and apply.
    /// Implementations without IP-VRF support return an empty inventory.
    fn probe_ip_vrfs(
        &mut self,
        _ip_vrfs: &IpVrfTable,
    ) -> impl Future<Output = Result<HashMap<IpVrfId, IpVrfStatus>, DataplaneError>> + Send {
        async { Ok(HashMap::new()) }
    }

    /// Dump every kernel route in each configured IP-VRF's
    /// `table_id`, classify it, and produce per-VRF observations the
    /// daemon's L3 originator (slice 6b) can subscribe to. Counters
    /// for filtered routes ride alongside on
    /// [`IpVrfRouteDump::filter_counts`].
    ///
    /// Return the cause on failure so the actor can warn and retry. Its
    /// report then carries `None`, preserving the last observation rather
    /// than withdrawing every Type 5 route. Implementations without route
    /// observation support return a successful empty dump.
    fn dump_ip_vrf_routes(
        &mut self,
        _ip_vrfs: &IpVrfTable,
    ) -> impl Future<Output = Result<IpVrfRouteDump, DataplaneError>> + Send {
        async { Ok(IpVrfRouteDump::default()) }
    }

    /// Ask the kernel for one route that [`Self::dump_ip_vrf_routes`] left
    /// out.
    fn lookup_ip_vrf_route(
        &mut self,
        vrf_ifindex: u32,
        l3vxlan_ifindex: u32,
        table_id: u32,
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
    ) -> impl Future<Output = RoutePresence> + Send;

    /// Dump crash-leftover L3 kernel state that carries our ADR-0079
    /// ownership markers: `proto bgp` + onlink routes in configured
    /// IP-VRF tables, `NUD_PERMANENT` + `extern_learn` neighbors on
    /// managed L3VXLAN devices, and `extern_learn` L3VXLAN FDB rows.
    /// The reconcile actor's one-shot L3 adoption sweep consumes this
    /// to adopt rows whose in-memory ownership record died with a
    /// previous process; re-claim happens implicitly through the
    /// replace-semantics L3 apply path, and the deferred reap re-dumps
    /// through the same method to confirm a row is still ours before
    /// removing it.
    ///
    /// Returns `None` on any sub-dump failure — the caller must retry
    /// on a later pass rather than latch onto a partial kernel view (a
    /// partial view could mis-classify a still-marked row as vanished
    /// and silently drop it from the reap set).
    ///
    /// `prior_tables` maps a same-VRF prior route `table_id` (one the
    /// VRF's definition has since migrated away from) to that VRF.
    /// Rows found there are recorded separately from `routes` so a
    /// prefix present on both the old and current table cannot
    /// collide; the census admits a table only when no current config
    /// or kernel VRF device claims it and the VRF's current definition
    /// is ready. An empty map means today's behavior with no extra
    /// scan.
    ///
    /// Default returns `Some(L3AdoptionDump::default())` —
    /// implementations without Gate 9 L3 support observe zero marker
    /// rows, so the sweep adopts nothing and the trait extension stays
    /// non-breaking.
    fn dump_l3_adoption_candidates(
        &mut self,
        _ip_vrfs: &IpVrfTable,
        _prior_tables: &BTreeMap<u32, IpVrfId>,
    ) -> impl Future<Output = Option<crate::l3_adoption::L3AdoptionDump>> + Send {
        async { Some(crate::l3_adoption::L3AdoptionDump::default()) }
    }

    /// Dump the current kernel FDB + link inventory.
    fn dump_snapshot(
        &mut self,
    ) -> impl Future<Output = Result<KernelSnapshot, DataplaneError>> + Send;

    /// Apply one [`DataplaneOp`]. Errors are returned per-op so the
    /// actor can record `applied` vs `failed` granularly.
    fn apply(
        &mut self,
        op: &DataplaneOp,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// After the final read, check the adopted destination and `current` before
    /// submitting the delete. `None` denotes a bridge-master-only leftover.
    fn reap_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        vlan: Option<u16>,
        mac: MacAddress,
        dst: Option<IpAddr>,
        current: impl FnOnce() -> bool + Send,
    ) -> impl Future<Output = Result<ReapOutcome, DataplaneError>> + Send;

    /// Like [`Self::apply`] for a single-destination remote MAC, but report
    /// a guarded delete that encountered another writer's replacement.
    fn apply_remote_fdb(
        &mut self,
        op: &DataplaneOp,
    ) -> impl Future<Output = Result<FdbApplyOutcome, DataplaneError>> + Send {
        async move { self.apply(op).await.map(|()| FdbApplyOutcome::Applied) }
    }

    /// Repair, retarget, or withdraw the VXLAN `NTF_SELF` leg of one
    /// remote-MAC pair without writing, adopting, stamping, or deleting
    /// the bridge-master leg.
    ///
    /// `expected` is the target the caller last installed on the self
    /// leg, `desired` the one it must have afterwards: `(None, Some)`
    /// repairs a missing self leg over a master-only row, `(Some, Some)`
    /// retargets it (the kernel refuses a change between a VTEP and a
    /// group in place), and `(Some, None)` withdraws exactly that leg. `(None, None)` is
    /// [`DataplaneError::InvalidArgument`].
    ///
    /// Implementations program the leg as `NTF_SELF | NTF_EXT_LEARNED`
    /// with `NUD_NOARP` and without `NUD_PERMANENT`, so later dumps keep
    /// it distinguishable from a full-pair write (see
    /// [`crate::snapshot::KernelFdbEntry::is_repaired_self`]).
    /// `plan_self_leg` carries the guard both implementations use.
    fn apply_remote_self(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        expected: Option<SelfTarget>,
        desired: Option<SelfTarget>,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// Wait for the next kernel event, or shutdown signal. Returning
    /// `None` is the implementation's request that the actor should
    /// no longer call this method (e.g., the netlink subscription
    /// closed). The actor falls back to its periodic dump cadence in
    /// that case.
    fn next_event(&mut self) -> impl Future<Output = Option<KernelEvent>> + Send;

    /// Take ownership of the upward `LocalMacObservation` channel
    /// receiver, if the implementation surfaces one.
    ///
    /// Called **once** at construction time by the daemon; subsequent
    /// calls return `None`. The originator (`src/evpn_originator.rs`)
    /// owns the receiver for its lifetime, running its own
    /// `tokio::select!` loop on it independently of the reconcile
    /// actor's `next_event()` loop.
    ///
    /// A dedicated channel is intentionally **not** routed through
    /// [`KernelEvent::LocalMacObservation`] + the reconcile actor —
    /// that path would couple the originator's channel layout to the
    /// reconcile actor and force the actor to outlive the originator.
    /// Splitting the upward observation flow at the trait boundary
    /// keeps the two consumers independent (ADR-0054 §1's "narrow
    /// interface" rule).
    ///
    /// Implementations that do not surface local MAC observations
    /// (e.g., `LinuxDataplane` until `RTNLGRP_NEIGH` subscription
    /// lands in Phase D-real) return `None`. The originator treats
    /// `None` as "no live observation feed available" and stays
    /// quiescent.
    fn take_local_mac_rx(&mut self) -> Option<mpsc::Receiver<LocalMacObservation>> {
        // Default impl returns None — implementations override only
        // when they actually surface observations. This keeps the
        // trait extension non-breaking for downstream impls.
        None
    }

    /// Confirm one L2 remote FDB entry `(vni, vlan, mac)` with keyed kernel
    /// lookups (`bridge fdb get` for both the bridge-master leg and the VXLAN
    /// self leg, merged into one [`crate::snapshot::KernelFdbEntry`]).
    ///
    /// Full `AF_BRIDGE` FDB dumps can silently omit a live VXLAN row when
    /// another row is deleted during the dump, finishing with a clean
    /// `NLMSG_DONE` and no `NLM_F_DUMP_INTR`. The actor calls this before
    /// relinquishing ownership or retiring a receipt based on a missing or
    /// partial dump row.
    ///
    /// With the all-zero MAC and no VLAN, this reads the instance's flood
    /// entry. The kernel names only its first destination, but the ownership
    /// marker belongs to the whole entry.
    fn lookup_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
    ) -> impl Future<Output = Result<Option<crate::snapshot::KernelFdbEntry>, DataplaneError>> + Send;

    /// Confirm a suspect remote row. Ordinary mobility may replace a dynamic
    /// local learn, but only two negative reads clear a surrendered key.
    fn confirm_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        _surrendered: bool,
    ) -> impl Future<Output = Result<Option<crate::snapshot::KernelFdbEntry>, DataplaneError>> + Send
    {
        self.lookup_remote_fdb(vni, mac, vlan)
    }

    /// Install the route of `op`, a [`DataplaneOp::AddRemoteIpRoute`] or
    /// [`DataplaneOp::AddRemoteIpRouteEcmp`], unless a route already holds
    /// its key. `Ok(false)`: there is one, and it stays as it is.
    fn add_missing_ip_route(
        &mut self,
        op: &DataplaneOp,
    ) -> impl Future<Output = Result<bool, DataplaneError>> + Send;

    /// Ask the kernel for one row that
    /// [`Self::dump_l3_adoption_candidates`] left out, and add it to `live`
    /// if it exists. `vrf_id` is the VRF whose verified scope has the row's
    /// table or device. `Ok(false)` means that the answer settles nothing.
    fn lookup_l3_row(
        &mut self,
        vrf_id: rustbgpd_evpn::ip_vrf::IpVrfId,
        row: crate::l3_adoption::L3RowKey,
        live: &mut crate::l3_adoption::L3AdoptionDump,
    ) -> impl Future<Output = Result<bool, DataplaneError>> + Send;

    /// Confirm one L3VXLAN Router-MAC FDB row with a keyed kernel lookup
    /// (`bridge fdb get <router_mac> dev <l3vxlan> self`).
    ///
    /// Full `AF_BRIDGE` FDB dumps can silently omit a live row when another
    /// row is deleted during the dump, finishing with a clean `NLMSG_DONE`
    /// and no `NLM_F_DUMP_INTR`. Drift recovery calls this before repairing
    /// or reporting a row that looked missing or mismatched in the dump.
    fn lookup_l3_vxlan_fdb(
        &mut self,
        vrf_id: IpVrfId,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    ) -> impl Future<Output = Result<L3VxlanFdbLookup, DataplaneError>> + Send;
}

/// Result of one keyed `RTM_GETNEIGH` lookup on an L3VXLAN device for
/// `(l3vxlan_ifindex, router_mac)`, confirming whether a Router-MAC FDB row
/// that looked absent or drifted in a full dump is genuinely absent or
/// mismatched in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L3VxlanFdbLookup {
    /// Kernel returned `ENOENT` — the row is genuinely absent.
    Absent,
    /// Kernel returned a row carrying our L3 ownership markers.
    Owned(crate::l3_adoption::AdoptedL3VxlanFdbTarget),
    /// Kernel returned a row without our ownership markers (foreign).
    Foreign,
}

/// Sibling trait providing the ADR-0059 FDB nexthop group surface.
///
/// Separate from [`Dataplane`] because:
///
/// 1. The high-level `DataplaneOp::InstallFdbNhg` / `UpdateFdbNhgMembers`
///    / `RemoveFdbNhg` ops require allocator + refcount state owned by
///    the reconcile actor — they don't route through `apply()` because
///    the actor needs to allocate IDs, consult its `GroupOwnedMap`,
///    and decide per-VTEP-NH lifecycle before any netlink call.
/// 2. The reconcile actor's coordinator calls these low-level methods
///    directly, in the ADR-0059 §5 invariant 1+2 order (members →
///    group → FDB row on install; FDB row → group → members on
///    teardown).
/// 3. `LinuxDataplane` implements via the slice-2 `NexthopSocket` plus
///    `linux::fdb_nhg`. `InMemoryDataplane` implements via recording
///    so the actor's coordinator is unit-testable without netlink.
pub trait NexthopOps: Send {
    /// Install one per-VTEP FDB nexthop. `id` is pre-allocated by the
    /// caller (the reconcile actor's `NhIdAllocator`).
    fn add_nexthop_member(
        &mut self,
        id: u32,
        gateway: IpAddr,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// Install an FDB nexthop group naming the per-VTEP `member_ids`.
    /// Uses `NLM_F_CREATE | NLM_F_REPLACE` so the same call serves
    /// both create and replace (atomic alias-set update — ADR-0059 §5
    /// invariant 3).
    fn add_nexthop_group(
        &mut self,
        id: u32,
        member_ids: &[u32],
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// Remove a nexthop by ID. Idempotent: ENOENT is treated as ACK
    /// (the slice-2 `NexthopSocket::del` handles this).
    fn del_nexthop(&mut self, id: u32) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// Install a bridge FDB row for `(vni, mac)` pointing at the
    /// kernel nexthop group via `NDA_NH_ID`. CVE-2025-39851 guard at
    /// the impl: refuse install if the target L2VXLAN does not have
    /// learning disabled.
    fn install_fdb_nhg_row(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        nh_id: u32,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// Remove the bridge FDB row for `(vni, mac)` if it uses `nh_id`
    /// (`None`: a plain row). A missing row counts as removed. Report a
    /// different nexthop as [`FdbApplyOutcome::Preserved`] so a conversion
    /// cannot overwrite the row the delete spared.
    fn remove_fdb_nhg_row(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        nh_id: Option<u32>,
    ) -> impl Future<Output = Result<FdbApplyOutcome, DataplaneError>> + Send;

    /// Install an L3VXLAN FDB row for `router_mac` that points at an
    /// L3 FDB nexthop group via `NDA_NH_ID`. Unlike the L2 helper,
    /// this is keyed directly by the L3VXLAN ifindex and carries only
    /// the `self`/extern-learn FDB shape.
    fn install_l3_fdb_nhg_row(
        &mut self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
        nh_id: u32,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// Remove the L3VXLAN FDB-NHG row for `router_mac`.
    fn remove_l3_fdb_nhg_row(
        &mut self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send;

    /// Dump rustbgpd-owned L2 FDB-NHG kernel nexthops (filtered by
    /// the `0x3000_0000` / `0x4000_0000` tag bits). Used at startup
    /// for allocator collision avoidance (ADR-0059 review callout
    /// #3 / slice 3 startup adoption).
    fn dump_owned_nexthops(
        &mut self,
    ) -> impl Future<Output = Result<Vec<KernelNexthop>, DataplaneError>> + Send;

    /// Dump rustbgpd-owned L3VXLAN FDB-NHG kernel nexthops (filtered
    /// by the `0x5000_0000` / `0x6000_0000` tag bits). This is the
    /// all-active ESI Type-5 substrate surface; it is intentionally
    /// separate from [`Self::dump_owned_nexthops`] so the existing
    /// L2 startup adoption path cannot adopt or reap L3 IDs.
    fn dump_owned_l3_nexthops(
        &mut self,
    ) -> impl Future<Output = Result<Vec<KernelNexthop>, DataplaneError>> + Send {
        async { Ok(Vec::new()) }
    }

    /// Census the kernel-side FDB nexthop references used to gate
    /// garbage collection of tagged nexthops.
    ///
    /// One batched call returns both halves of the live picture:
    /// [`FdbNexthopReferences::fdb_ids`] is every direct `NDA_NH_ID`
    /// observed on a fresh host-wide `AF_BRIDGE` dump, before
    /// VNI/VLAN/MAC attribution, so rows on unassignable ports, rows
    /// belonging to other VNIs, and L3VXLAN self rows all count.
    /// [`FdbNexthopReferences::groups`] is every FDB nexthop group
    /// currently in the kernel with its members. Foreign-owned and
    /// non-rustbgpd-range IDs are included: an object another writer
    /// still references must never be deleted just because our
    /// allocator does not know about it.
    ///
    /// Both halves are always fetched: no FDB row naming a group does
    /// not mean the group is gone. The caller protects every
    /// `fdb_ids` entry, deletes the groups it decided to collect,
    /// removes the groups whose delete the kernel acknowledged, and
    /// only then may
    /// delete members absent from every remaining group. That order
    /// keeps a member alive when its group delete failed, while a
    /// group nobody references stays collectible.
    ///
    /// Failure is all-or-nothing. A missing, interrupted, overrun,
    /// truncated, unterminated, or timed-out dump returns `Err`; it
    /// never yields a partial view. Callers must skip every deletion
    /// for that pass.
    fn fdb_nexthop_references(
        &mut self,
    ) -> impl Future<Output = Result<FdbNexthopReferences, DataplaneError>> + Send;
}

/// Kernel-side FDB nexthop references, for the garbage-collection gate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FdbNexthopReferences {
    /// Every `NDA_NH_ID` observed on a live `AF_BRIDGE` row, with no
    /// VNI / VLAN / MAC attribution filter. Covers the VXLAN-self and
    /// bridge-master legs, unknown ports, other VNIs, and L3VXLAN
    /// self rows.
    pub fdb_ids: BTreeSet<u32>,
    /// Every FDB nexthop group currently in the kernel, mapped to its
    /// member IDs, whether or not an FDB row still names it. The
    /// caller drops groups it successfully deleted before using this
    /// map to protect members.
    pub groups: BTreeMap<u32, Vec<u32>>,
}

/// One nexthop entry surfaced by [`NexthopOps::dump_owned_nexthops`]
/// or [`NexthopOps::dump_owned_l3_nexthops`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelNexthop {
    /// Tagged kernel nexthop ID (one of rustbgpd's L2 or L3 NHID
    /// ownership ranges).
    pub id: u32,
    /// Kind: per-VTEP (single gateway) or group (list of member IDs).
    pub kind: KernelNexthopKind,
}

/// Discriminator for [`KernelNexthop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelNexthopKind {
    /// Per-VTEP FDB nexthop with a gateway IP.
    Member { gateway: IpAddr },
    /// FDB nexthop group naming a set of per-VTEP member IDs.
    Group { member_ids: Vec<u32> },
    /// LAN-290: the ID sits inside a rustbgpd-reserved NHID range but
    /// the kernel object is not shaped like anything rustbgpd writes
    /// (missing `NHA_FDB`, a group object under a member tag, a
    /// member/gateway object under a group tag, or neither gateway
    /// nor group). rustbgpd never produces this shape, so it is
    /// evidence a co-resident netlink writer violated the reserved
    /// NHID range contract (see `docs/how-to/deployment.md`). The reconcile
    /// actor fails closed on these: the ID is reserved in the
    /// allocator so it can never be handed out (and thus never
    /// `NLM_F_REPLACE`-clobbered), and the object is excluded from
    /// adoption and from every reap/delete path.
    ShapeConflict,
}

#[cfg(test)]
mod tests {
    use super::{SelfLegAction, SelfTarget, plan_self_leg};
    use crate::snapshot::{KernelFdbEntry, KernelFdbFlags};
    use rustbgpd_evpn::{EvpnInstanceId, MacAddress};
    use std::net::{IpAddr, Ipv4Addr};

    fn vni() -> EvpnInstanceId {
        EvpnInstanceId::new(100).unwrap()
    }

    fn mac() -> MacAddress {
        MacAddress::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01])
    }

    fn target(last: u8) -> SelfTarget {
        SelfTarget::Vtep(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
    }

    fn entry(flags: KernelFdbFlags, dst: Option<IpAddr>, nh_id: Option<u32>) -> KernelFdbEntry {
        KernelFdbEntry {
            mac: mac(),
            vlan: None,
            dst,
            nh_id,
            protocol: None,
            flags,
        }
    }

    fn master(extern_learn: bool) -> KernelFdbEntry {
        entry(
            KernelFdbFlags {
                extern_learn,
                master: true,
                ..Default::default()
            },
            None,
            None,
        )
    }

    fn repaired(dst: SelfTarget) -> KernelFdbEntry {
        let (dst, nh_id) = match dst {
            SelfTarget::Vtep(ip) => (Some(ip), None),
            SelfTarget::Group(id) => (None, Some(id)),
        };
        entry(
            KernelFdbFlags {
                extern_learn: true,
                noarp: true,
                self_repair: true,
                self_flag: true,
                ..Default::default()
            },
            dst,
            nh_id,
        )
    }

    fn full_pair() -> KernelFdbEntry {
        entry(
            KernelFdbFlags {
                extern_learn: true,
                permanent: true,
                noarp: true,
                master: true,
                self_flag: true,
                ..Default::default()
            },
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            None,
        )
    }

    #[test]
    #[expect(
        clippy::type_complexity,
        reason = "the table spells every observed/expected/desired axis in one place"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "the table spells every observed/expected/desired axis in one place"
    )]
    #[expect(
        clippy::match_same_arms,
        reason = "conflict and other must each accept only their own error kind"
    )]
    fn plan_self_leg_table_matches_the_documented_post_conditions() {
        #[derive(Debug)]
        enum Want {
            Action(SelfLegAction),
            Conflict,
            Other,
        }
        let a = Some(target(2));
        let b = Some(target(3));
        let group = Some(SelfTarget::Group(7));
        let cases: Vec<(
            &str,
            Option<KernelFdbEntry>,
            Option<SelfTarget>,
            Option<SelfTarget>,
            Want,
        )> = vec![
            ("none, create", None, None, a, Want::Other),
            (
                "nothing withdraw",
                None,
                a,
                None,
                Want::Action(SelfLegAction::Done),
            ),
            (
                "master create",
                Some(master(true)),
                None,
                a,
                Want::Action(SelfLegAction::Create(target(2))),
            ),
            (
                "master group",
                Some(master(true)),
                None,
                group,
                Want::Action(SelfLegAction::Create(SelfTarget::Group(7))),
            ),
            (
                "master no extern_learn",
                Some(master(false)),
                None,
                a,
                Want::Conflict,
            ),
            (
                "repaired same",
                Some(repaired(target(2))),
                a,
                a,
                Want::Action(SelfLegAction::Done),
            ),
            (
                "repaired rekey",
                Some(repaired(target(2))),
                a,
                b,
                Want::Action(SelfLegAction::Replace(target(3))),
            ),
            (
                "repaired other",
                Some(repaired(target(3))),
                a,
                a,
                Want::Conflict,
            ),
            (
                "repaired group",
                Some(repaired(SelfTarget::Group(7))),
                group,
                group,
                Want::Action(SelfLegAction::Done),
            ),
            ("full pair", Some(full_pair()), a, a, Want::Conflict),
            (
                "full pair withdraw",
                Some(full_pair()),
                a,
                None,
                Want::Conflict,
            ),
            (
                "repaired withdraw",
                Some(repaired(target(2))),
                a,
                None,
                Want::Action(SelfLegAction::Delete(target(2))),
            ),
            (
                "repaired withdraw other",
                Some(repaired(target(3))),
                a,
                None,
                Want::Conflict,
            ),
            (
                "master withdraw",
                Some(master(true)),
                a,
                None,
                Want::Action(SelfLegAction::Done),
            ),
            (
                "untracked repaired, create A",
                Some(repaired(target(2))),
                None,
                a,
                Want::Conflict,
            ),
            (
                "untracked repaired, create B",
                Some(repaired(target(2))),
                None,
                b,
                Want::Conflict,
            ),
            (
                "full pair, create A",
                Some(full_pair()),
                None,
                a,
                Want::Conflict,
            ),
            (
                "group instead of destination",
                Some(repaired(SelfTarget::Group(7))),
                a,
                a,
                Want::Conflict,
            ),
            (
                "group instead of destination, withdraw",
                Some(repaired(SelfTarget::Group(7))),
                a,
                None,
                Want::Conflict,
            ),
            (
                "destination instead of group",
                Some(repaired(target(2))),
                group,
                group,
                Want::Conflict,
            ),
            (
                "group withdraw",
                Some(repaired(SelfTarget::Group(7))),
                group,
                None,
                Want::Action(SelfLegAction::Delete(SelfTarget::Group(7))),
            ),
            (
                "group rekey",
                Some(repaired(SelfTarget::Group(7))),
                group,
                a,
                Want::Action(SelfLegAction::Replace(target(2))),
            ),
            ("master expected", Some(master(true)), a, a, Want::Conflict),
            ("nothing, create B", None, a, b, Want::Other),
        ];
        for (name, observed, expected, desired, want) in cases {
            let actual = plan_self_leg(vni(), mac(), observed.as_ref(), expected, desired);
            match (want, actual) {
                (Want::Action(expected), Ok(actual)) => assert_eq!(actual, expected, "{name}"),
                (
                    Want::Conflict,
                    Err(crate::dataplane::DataplaneError::LocalMacConflict { .. }),
                ) => {}
                (Want::Other, Err(crate::dataplane::DataplaneError::Other(_))) => {}
                (want, actual) => panic!("{name}: want {want:?}, got {actual:?}"),
            }
        }
        assert!(matches!(
            plan_self_leg(vni(), mac(), None, None, None),
            Err(crate::dataplane::DataplaneError::InvalidArgument(_))
        ));
        assert!(matches!(
            plan_self_leg(vni(), mac(), Some(&master(true)), None, None),
            Err(crate::dataplane::DataplaneError::InvalidArgument(_))
        ));
        assert!(matches!(
            plan_self_leg(vni(), mac(), None, None, a),
            Err(crate::dataplane::DataplaneError::Other(_))
        ));
    }
}
