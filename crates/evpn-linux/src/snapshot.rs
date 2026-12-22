//! Kernel-side snapshot types — the dataplane actor's view of the world.
//!
//! [`KernelSnapshot`] is what the dataplane crate dumps from netlink (or
//! constructs in tests via [`crate::InMemoryDataplane`]). The diff
//! function compares it against the desired [`rustbgpd_evpn::RemoteMacTable`]
//! and the [`OwnedSet`] of previously-applied entries to compute a
//! [`crate::Plan`] of operations.
//!
//! ## Foreign-entry preservation
//!
//! ADR-0054 §5/§6/§7 require the diff loop to never delete entries it
//! didn't program. The mechanism is structural: the delete pass
//! iterates [`OwnedSet`], not the snapshot, so kernel-learned local
//! MACs and operator-static FDB entries are invisible to deletion.
//! The snapshot still needs to surface flag information so the diff
//! pass can recognize *update* opportunities on entries we own and
//! *skip* operations on entries we don't.
//! Attributable local static master rows are included for that protection;
//! dynamic local learns remain outside the remote-programming snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use rustbgpd_evpn::{EvpnInstanceId, MacAddress, ManagedSvdVxlanBinding};

/// `RTPROT_BGP` (186) — the daemon's kernel ownership identity, shared
/// with every route we install (`rtm_protocol`) and, per ADR-0082, the
/// `NDA_PROTOCOL` stamp on every FDB/neighbor install. Kept as a raw
/// `u8` here because the snapshot types are platform-independent (the
/// netlink crates are Linux-only deps).
pub(crate) const RTPROT_BGP: u8 = 186;

/// Bridge / VXLAN link inventory entry.
///
/// Holds the fields the diff loop, per-instance probe and managed-netdev
/// classifier need.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelLinkInfo {
    /// Kernel ifindex of the bridge device.
    pub ifindex: u32,
    /// Administrative link-up state (`IFF_UP`). A down bridge forwards
    /// nothing, so readiness and managed-netdev status fail on `false`.
    pub up: bool,
    /// Bridge name (e.g., `"br100"`).
    pub bridge_name: String,
    /// `true` if the bridge has `vlan_filtering=1`. Legacy L2VNIs still
    /// reject VLAN-aware bridges; ADR-0089 L2VNIs with `bridge_vlan`
    /// validate an explicit local VLAN/VNI binding before reporting
    /// `Ready`.
    pub vlan_filtering: bool,
    /// Linux alternative interface names observed through
    /// `IFLA_PROP_LIST/IFLA_ALT_IFNAME`. ADR-0091 uses an
    /// `rustbgpd:*` altname as the durable ownership stamp for
    /// managed netdev adoption.
    pub altnames: Vec<String>,
    /// VXLAN port attached to the bridge for this instance's VNI, if
    /// exactly one is found. `None` indicates a missing or ambiguous
    /// VXLAN port and reports the instance `NotReady`.
    pub vxlan: Option<KernelVxlanInfo>,
    /// Collect-metadata / SVD VXLAN ports attached to the bridge. These
    /// can satisfy ADR-0089 readiness when a configured `bridge_vlan`
    /// maps unambiguously to the instance VNI via bridge VLAN tunnel
    /// inventory; FDB programming then carries explicit `NDA_SRC_VNI`.
    pub svd_vxlan_ports: Vec<KernelSvdVxlanInfo>,
    /// Non-VXLAN bridge-member ifindexes observed under this bridge.
    /// These are the CE-facing candidates Gate 8b will target for
    /// BUM suppression once the kernel primitive is selected.
    pub ce_port_ifindexes: Vec<u32>,
    /// VLAN membership observed on the bridge device itself via
    /// `IFLA_AF_SPEC(AF_BRIDGE)`. Used by ADR-0089 readiness for
    /// `bridge_vlan` instances and kept as diagnostics for the remaining
    /// VLAN-aware follow-ups.
    pub vlans: Vec<KernelBridgeVlanInfo>,
    /// VLAN tunnel mappings observed on the bridge device itself.
    /// Future VLAN-aware support will decide whether these are desired
    /// state; today they are diagnostics only.
    pub vlan_tunnels: Vec<KernelBridgeVlanTunnelInfo>,
    /// VLAN membership/tunnel inventory for bridge-member links that carry
    /// at least one VLAN or tunnel row (members with neither are omitted).
    /// This includes VXLAN and non-VXLAN members so future code can reason
    /// about the VLAN-aware topology without changing the existing AC-gate
    /// `bridge_ports` map.
    pub port_vlan_inventory: Vec<KernelBridgePortVlanInfo>,
}

/// Parsed Linux bridge VLAN flags kept as raw booleans so the snapshot
/// layer remains independent of the netlink crate's bitflags type.
#[allow(
    clippy::struct_excessive_bools,
    reason = "bridge VLAN flags mirror independent kernel flag bits"
)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct KernelBridgeVlanFlags {
    /// `BRIDGE_VLAN_INFO_MASTER` / crate `Controller`: operation or row
    /// applies to the bridge device.
    pub controller: bool,
    /// VLAN is the ingress untagged PVID.
    pub pvid: bool,
    /// VLAN egresses untagged.
    pub untagged: bool,
    /// Start of a compressed VLAN range.
    pub range_begin: bool,
    /// End of a compressed VLAN range.
    pub range_end: bool,
    /// Global bridge VLAN entry.
    pub bridge_entry: bool,
    /// Kernel row carries options only.
    pub only_options: bool,
}

/// One `IFLA_BRIDGE_VLAN_INFO` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelBridgeVlanInfo {
    /// VLAN identifier.
    pub vid: u16,
    /// Kernel flags for this row.
    pub flags: KernelBridgeVlanFlags,
}

/// Return whether a Linux bridge VLAN row list contains `vlan`.
///
/// Linux may compress contiguous VLAN membership rows into a
/// `range_begin` / `range_end` pair. This helper preserves that
/// interpretation for both the readiness probe and the link inventory
/// snapshot path.
#[must_use]
pub(crate) fn vlan_rows_contain(rows: &[KernelBridgeVlanInfo], vlan: u16) -> bool {
    let mut range_start = None;
    for row in rows {
        if row.flags.range_begin {
            range_start = Some(row.vid);
            if row.vid == vlan {
                return true;
            }
            continue;
        }
        if row.flags.range_end {
            if let Some(start) = range_start.take()
                && start <= vlan
                && vlan <= row.vid
            {
                return true;
            }
            if row.vid == vlan {
                return true;
            }
            continue;
        }
        if row.vid == vlan {
            return true;
        }
    }
    false
}

/// Usable VLAN members of one unambiguously observed peer-sync port.
/// Expand compressed ranges once per port, never by scanning every VLAN per MAC.
pub(crate) fn peer_sync_vlan_members(
    bridge: &KernelLinkInfo,
    ifindex: u32,
) -> Option<BTreeSet<u16>> {
    let mut ports = bridge
        .port_vlan_inventory
        .iter()
        .filter(|port| port.ifindex == ifindex);
    let port = ports.next()?;
    if ports.next().is_some() {
        return None;
    }
    let mut members = BTreeSet::new();
    let mut range_start = None;
    for row in port
        .vlans
        .iter()
        .filter(|row| !row.flags.only_options && !row.flags.bridge_entry)
    {
        if !(1..=4094).contains(&row.vid) {
            return None;
        }
        if row.flags.range_begin {
            if range_start.replace(row.vid).is_some() || row.flags.range_end {
                return None;
            }
        } else if row.flags.range_end {
            let start = range_start.take()?;
            if start > row.vid {
                return None;
            }
            members.extend(start..=row.vid);
        } else {
            if range_start.is_some() {
                return None;
            }
            members.insert(row.vid);
        }
    }
    range_start.is_none().then_some(members)
}

/// One `IFLA_BRIDGE_VLAN_TUNNEL_INFO` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBridgeVlanTunnelInfo {
    /// Tunnel ID / VNI, when the kernel reported it.
    pub tunnel_id: Option<u32>,
    /// VLAN identifier, when the kernel reported it.
    pub vid: Option<u16>,
    /// Kernel flags for this tunnel row.
    pub flags: KernelBridgeVlanFlags,
}

/// Expand the kernel's compressed VID/VNI ranges before comparing or pruning.
pub(crate) fn svd_tunnel_bindings(
    rows: &[KernelBridgeVlanTunnelInfo],
) -> Option<Vec<ManagedSvdVxlanBinding>> {
    let mut bindings = Vec::new();
    visit_svd_tunnel_ranges(rows, |first_vid, last_vid, first_vni| {
        for bridge_vlan in first_vid..=last_vid {
            #[cfg(test)]
            let previous_capacity = bindings.capacity();
            bindings.push(ManagedSvdVxlanBinding {
                bridge_vlan,
                vni: first_vni + u32::from(bridge_vlan - first_vid),
            });
            #[cfg(test)]
            record_svd_tunnel_work(|work| {
                work.expanded_bindings += 1;
                work.allocation_growths += usize::from(bindings.capacity() != previous_capacity);
            });
        }
    })?;
    Some(bindings)
}

/// Match one binding without expanding ranges; malformed trailing rows still reject it.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn svd_tunnel_binding_matches(
    rows: &[KernelBridgeVlanTunnelInfo],
    bridge_vlan: u16,
    want_vni: u32,
) -> bool {
    let mut matches = false;
    let valid = visit_svd_tunnel_ranges(rows, |first_vid, last_vid, first_vni| {
        if (first_vid..=last_vid).contains(&bridge_vlan) {
            matches |= first_vni.checked_add(u32::from(bridge_vlan - first_vid)) == Some(want_vni);
        }
    });
    valid.is_some() && matches
}

fn visit_svd_tunnel_ranges(
    rows: &[KernelBridgeVlanTunnelInfo],
    mut visit: impl FnMut(u16, u16, u32),
) -> Option<()> {
    let mut start = None;
    for row in rows {
        #[cfg(test)]
        record_svd_tunnel_work(|work| work.raw_rows += 1);
        let (vid, vni) = (row.vid?, row.tunnel_id?);
        if !(1..=4094).contains(&vid) {
            return None;
        }
        if row.flags.range_begin {
            if row.flags.range_end || start.replace((vid, vni)).is_some() {
                return None;
            }
        } else if row.flags.range_end {
            let (first_vid, first_vni) = start.take()?;
            if vid < first_vid || first_vni.checked_add(u32::from(vid - first_vid))? != vni {
                return None;
            }
            #[cfg(test)]
            record_svd_tunnel_work(|work| work.ranges += 1);
            visit(first_vid, vid, first_vni);
        } else {
            if start.is_some() {
                return None;
            }
            #[cfg(test)]
            record_svd_tunnel_work(|work| work.ranges += 1);
            visit(vid, vid, vni);
        }
    }
    start.is_none().then_some(())
}

/// Whether an SVD port carries exactly `bindings`, as both port VLANs and
/// tunnel mappings, and the bridge holds every binding's VLAN.
///
/// `bindings` must be strictly vid-sorted, as config resolution produces
/// them; any other order fails closed. Work is linear in the inventory rows
/// plus `bindings`: VLAN rows fill a bitset and compressed tunnel ranges are
/// matched in place, never expanded into a vector.
pub(crate) fn svd_vlan_bindings_present(
    bridge_vlans: &[KernelBridgeVlanInfo],
    ports: &[KernelBridgePortVlanInfo],
    vxlan_ifindex: u32,
    vxlan_name: &str,
    bindings: &[ManagedSvdVxlanBinding],
) -> bool {
    if !bindings
        .windows(2)
        .all(|pair| pair[0].bridge_vlan < pair[1].bridge_vlan)
        || bindings
            .iter()
            .any(|binding| !(1..=4094).contains(&binding.bridge_vlan))
    {
        return false;
    }
    let Some(port) = ports.iter().find(|port| {
        port.is_vxlan && (port.ifindex == vxlan_ifindex || port.name.as_deref() == Some(vxlan_name))
    }) else {
        return false;
    };
    let mut desired = VlanBits::default();
    for binding in bindings {
        desired.insert_range(binding.bridge_vlan, binding.bridge_vlan);
    }
    if VlanBits::from_rows(&port.vlans) != desired
        || !desired.is_subset(&VlanBits::from_rows(bridge_vlans))
    {
        return false;
    }
    let mut seen = VlanBits::default();
    let mut covered = 0usize;
    let mut exact = true;
    let valid = visit_svd_tunnel_ranges(&port.vlan_tunnels, |first_vid, last_vid, first_vni| {
        if !exact {
            return;
        }
        let start = bindings.partition_point(|binding| binding.bridge_vlan < first_vid);
        for (offset, vid) in (first_vid..=last_vid).enumerate() {
            covered += 1;
            exact &= seen.insert(vid)
                && bindings.get(start + offset).is_some_and(|binding| {
                    binding.bridge_vlan == vid
                        && first_vni.checked_add(u32::from(vid - first_vid)) == Some(binding.vni)
                });
            if !exact {
                return;
            }
        }
    });
    valid.is_some() && exact && covered == bindings.len()
}

/// Membership of VLANs `1..=4094` as a 4096-bit set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VlanBits([u64; 64]);

impl Default for VlanBits {
    fn default() -> Self {
        Self([0; 64])
    }
}

impl VlanBits {
    /// Same row interpretation as [`vlan_rows_contain`], restricted to `1..=4094`.
    fn from_rows(rows: &[KernelBridgeVlanInfo]) -> Self {
        let mut bits = Self::default();
        let mut range_start = None;
        for row in rows {
            if row.flags.range_begin {
                range_start = Some(row.vid);
            } else if row.flags.range_end
                && let Some(start) = range_start.take()
            {
                bits.insert_range(start, row.vid);
            }
            bits.insert_range(row.vid, row.vid);
        }
        bits
    }

    fn insert_range(&mut self, first: u16, last: u16) {
        let (mut vid, last) = (usize::from(first.max(1)), usize::from(last.min(4094)));
        while vid <= last {
            let bit = vid % 64;
            let span = (64 - bit).min(last - vid + 1);
            self.0[vid / 64] |= (u64::MAX >> (64 - span)) << bit;
            vid += span;
        }
    }

    /// Insert one VLAN; `false` when it was already present.
    fn insert(&mut self, vid: u16) -> bool {
        let (word, mask) = (usize::from(vid) / 64, 1u64 << (vid % 64));
        let fresh = self.0[word] & mask == 0;
        self.0[word] |= mask;
        fresh
    }

    fn is_subset(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0)
            .all(|(mine, theirs)| mine & !theirs == 0)
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SvdTunnelWork {
    pub(crate) raw_rows: usize,
    pub(crate) ranges: usize,
    pub(crate) expanded_bindings: usize,
    pub(crate) allocation_growths: usize,
}

#[cfg(test)]
thread_local! {
    static SVD_TUNNEL_WORK: std::cell::Cell<SvdTunnelWork> = const {
        std::cell::Cell::new(SvdTunnelWork { raw_rows: 0, ranges: 0, expanded_bindings: 0, allocation_growths: 0 })
    };
}

#[cfg(test)]
fn record_svd_tunnel_work(update: impl FnOnce(&mut SvdTunnelWork)) {
    SVD_TUNNEL_WORK.with(|cell| {
        let mut work = cell.get();
        update(&mut work);
        cell.set(work);
    });
}

#[cfg(test)]
pub(crate) fn measure_svd_tunnel_work(f: impl FnOnce() -> bool) -> (bool, SvdTunnelWork) {
    SVD_TUNNEL_WORK.with(|cell| cell.set(SvdTunnelWork::default()));
    let result = f();
    (result, SVD_TUNNEL_WORK.with(std::cell::Cell::get))
}

/// VLAN inventory observed on one bridge-member link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBridgePortVlanInfo {
    /// Kernel ifindex of the member link.
    pub ifindex: u32,
    /// Link name if the kernel reported one.
    pub name: Option<String>,
    /// `true` when this member is a VXLAN device.
    pub is_vxlan: bool,
    /// VLAN membership rows for this member.
    pub vlans: Vec<KernelBridgeVlanInfo>,
    /// VLAN tunnel mappings for this member.
    pub vlan_tunnels: Vec<KernelBridgeVlanTunnelInfo>,
}

/// One non-VXLAN bridge port observed in the kernel link inventory,
/// keyed by link name in [`KernelSnapshot::bridge_ports`]. The AC-gate
/// resolver uses this to turn an ADR-0085 `interface` binding into a
/// concrete ifindex + the *observed* port state — the gate diffs
/// desired against observed (not against a remembered plan) because
/// the kernel rewrites the state underneath us: `br_port_carrier_check`
/// re-enables a `BR_STATE_DISABLED` port the moment carrier returns,
/// so a remembered-plan diff would silently leave a non-DF AC
/// forwarding after a carrier flap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBridgePortInfo {
    /// Kernel ifindex of the port.
    pub ifindex: u32,
    /// Kernel ifindex of its bridge (`IFLA_MASTER`).
    pub bridge: u32,
    /// Observed `IFLA_BRPORT_STATE` scalar (`BR_STATE_*`: 0 disabled,
    /// 1 listening, 2 learning, 3 forwarding, 4 blocking). `None`
    /// when the kernel dump did not report port state.
    pub state: Option<u8>,
    /// Observed `IFLA_BRPORT_{UNICAST,MCAST,BCAST}_FLOOD` triplet from the
    /// same `IFLA_INFO_PORT_DATA` slave info. Any unreported attribute stays
    /// `None` so older kernels do not trigger endless rewrites.
    pub flood_flags: crate::bum_filter::ObservedBumPortFlags,
}

/// Properties of a VXLAN port that the probe verifies before treating
/// the instance as Ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVxlanInfo {
    /// Kernel ifindex of the VXLAN port itself (not the bridge). The
    /// FDB program path targets this ifindex with `NTF_MASTER` so the
    /// bridge owns the entry — `bridge fdb add MAC dev vxlanX master
    /// dst REMOTE` shape.
    pub ifindex: u32,
    /// Administrative link-up state (`IFF_UP`). The probe reports the
    /// instance `NotReady` when the VXLAN port is down.
    pub up: bool,
    /// Configured VNI on the VXLAN port. The probe checks this matches
    /// the instance VNI.
    pub vni: u32,
    /// Local source IP the VXLAN port encapsulates from. The probe
    /// checks this matches `EvpnInstance::local_vtep_ip`.
    pub local_ip: IpAddr,
    /// Whether `IFLA_VXLAN_LEARNING` was observed in the netlink dump
    /// at all. `None` means the kernel didn't report it (older kernel
    /// or unusual driver) — the probe must fail closed in that case
    /// rather than assume `nolearning`.
    pub learning_disabled: Option<bool>,
}

/// One VXLAN link observed by name in the kernel link dump.
///
/// This is wider than [`KernelVxlanInfo`]: managed-netdev status must
/// report same-name / stamped VXLAN links even when they are not attached
/// to a bridge or when protected attributes are missing/mismatched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVxlanLinkInfo {
    /// Kernel ifindex of the VXLAN link.
    pub ifindex: u32,
    /// Linux link name.
    pub name: String,
    /// Linux alternative interface names observed on the VXLAN.
    pub altnames: Vec<String>,
    /// Administrative link-up state.
    pub up: bool,
    /// Fixed VNI when reported. `None` for malformed devices that do not
    /// carry one fixed VNI; some kernels echo `Some(0)` for
    /// collect-metadata devices, so use [`KernelVxlanLinkInfo::has_no_fixed_vni`]
    /// when checking SVD suitability.
    pub vni: Option<u32>,
    /// Local source IP when reported.
    pub local_ip: Option<IpAddr>,
    /// UDP destination port when reported.
    pub dstport: Option<u16>,
    /// Inverted `IFLA_VXLAN_LEARNING` state. `Some(true)` means
    /// `nolearning`.
    pub learning_disabled: Option<bool>,
    /// `true` for collect-metadata / external VXLAN devices.
    pub collect_metadata: bool,
    /// `true` when VNI filtering is enabled on the VXLAN.
    pub vnifilter: bool,
    /// Observed bridge master by name, if the master is a bridge present in
    /// the same link snapshot.
    pub bridge: Option<String>,
    /// Observed master device by name, if the master is present in the same
    /// link snapshot. L3VXLAN managed status uses this to verify VRF
    /// attachment without overloading the bridge-specific field.
    pub master: Option<String>,
    /// Link-layer address reported on the VXLAN device.
    pub mac: Option<MacAddress>,
}

impl KernelVxlanLinkInfo {
    /// True when the link is usable as collect-metadata / SVD VXLAN rather
    /// than carrying one fixed VNI. Some kernels echo `IFLA_VXLAN_ID = 0`
    /// for external VXLAN devices, so SVD callers treat `None` and
    /// collect-metadata `Some(0)` as the same no-fixed-VNI state.
    #[must_use]
    pub fn has_no_fixed_vni(&self) -> bool {
        self.vni.is_none() || (self.collect_metadata && self.vni == Some(0))
    }
}

/// One VRF link observed by name in the kernel link dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVrfLinkInfo {
    /// Kernel ifindex of the VRF link.
    pub ifindex: u32,
    /// Linux link name.
    pub name: String,
    /// Linux alternative interface names observed on the VRF.
    pub altnames: Vec<String>,
    /// Administrative link-up state.
    pub up: bool,
    /// VRF route table id from `IFLA_VRF_TABLE`, when reported.
    pub table_id: Option<u32>,
}

/// One Linux VLAN upper link observed by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVlanUpperLinkInfo {
    /// Kernel ifindex of the VLAN upper link.
    pub ifindex: u32,
    /// Linux link name.
    pub name: String,
    /// Linux alternative interface names observed on the VLAN upper.
    pub altnames: Vec<String>,
    /// Administrative link-up state.
    pub up: bool,
    /// Observed parent/lower link name, if the lower ifindex was present in
    /// the same dump.
    pub bridge: Option<String>,
    /// Observed parent/lower ifindex from `IFLA_LINK`.
    pub lower_ifindex: Option<u32>,
    /// Observed VLAN id from `IFLA_VLAN_ID`.
    pub vlan: Option<u16>,
}

/// Properties of a collect-metadata / Single VXLAN Device (SVD) port.
///
/// SVD VXLAN devices carry multiple VNIs over one ifindex, so they
/// intentionally do not fit the fixed-VNI [`KernelVxlanInfo`] model.
/// ADR-0089 readiness selects them only through an explicit
/// `(bridge_vlan, tunnel_id/VNI)` binding, and FDB programming must
/// include `NDA_SRC_VNI` so one ifindex never implies one VNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelSvdVxlanInfo {
    /// Kernel ifindex of the VXLAN port itself.
    pub ifindex: u32,
    /// Administrative link-up state (`IFF_UP`).
    pub up: bool,
    /// `VXLAN_F_VNIFILTER` / `ip link ... vnifilter` state.
    pub vnifilter: bool,
    /// Local source IP when the kernel reports one. Normal external /
    /// collect-metadata VXLAN devices may omit this because metadata
    /// supplies tunnel attributes per packet or per programmed FDB row.
    pub local_ip: Option<IpAddr>,
    /// Observed `IFLA_VXLAN_LEARNING` value, inverted to match
    /// [`KernelVxlanInfo`]. `None` means the kernel did not report it.
    pub learning_disabled: Option<bool>,
}

/// One bridge FDB entry as observed in the kernel.
///
/// Ownership flags are preserved so the diff loop can distinguish
/// rustbgpd-programmed entries (`extern_learn` set) from
/// kernel-learned local entries (dynamic, no `extern_learn`) from
/// operator-static entries (`static`/`permanent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFdbEntry {
    /// MAC address the entry covers.
    pub mac: MacAddress,
    /// Linux bridge VLAN carried by `NDA_VLAN`, when the kernel row
    /// is scoped to a VLAN-aware bridge domain. `None` is the legacy
    /// non-VLAN-aware FDB shape.
    pub vlan: Option<u16>,
    /// Remote VTEP destination if the entry is a tunnel-encap entry,
    /// `None` for bridge-port-local entries and for FDB rows that
    /// point at an FDB nexthop group via `nh_id`.
    pub dst: Option<IpAddr>,
    /// Kernel nexthop ID this FDB row references (`NDA_NH_ID`), for
    /// ADR-0059 aliasing-ECMP rows. `None` when the row carries
    /// `NDA_DST` instead (single-VTEP rows). Mutually exclusive with
    /// `dst` per `vxlan_fdb_parse` kernel rules.
    pub nh_id: Option<u32>,
    /// `NDA_PROTOCOL` ownership stamp (`rtm_protocol` value space) if
    /// the kernel echoed one back. Mainline `AF_BRIDGE` FDB does not
    /// store the attribute (`rtnl_fdb_add` parses with a NULL policy
    /// and drops it), so on current kernels this is always `None`;
    /// once kernel support lands, the stamp rustbgpd already writes
    /// starts round-tripping and the ADR-0082 prefer-mode check in
    /// [`Self::is_extern_learned`] becomes effective with no flag day.
    pub protocol: Option<u8>,
    /// Coarse-grained ownership flags.
    pub flags: KernelFdbFlags,
}

impl KernelFdbEntry {
    /// `true` if this entry carries rustbgpd's ownership markers:
    /// `extern_learn` set, and — when the kernel reports an
    /// `NDA_PROTOCOL` value — that value equal to `RTPROT_BGP`.
    /// Foreign entries (kernel-learned, operator-static) lack the
    /// flag; a row stamped with another controller's protocol value
    /// (e.g. zebra's 11) is provably not ours regardless of flags
    /// (ADR-0082 prefer mode). Protocol absence keeps the flag-based
    /// rule — current kernels never return the attribute for FDB rows.
    #[must_use]
    pub fn is_extern_learned(&self) -> bool {
        self.flags.extern_learn && self.protocol.is_none_or(|p| p == RTPROT_BGP)
    }

    /// `true` when the observed row still carries the shape this daemon
    /// adopted for `dst`: ownership proof through
    /// [`Self::is_owned_remote`], the same exact destination, no nexthop
    /// alias, and — for a bridge-master-only adoption — the master leg
    /// without a SELF row.
    ///
    /// A bridge-master-only row matches only when it carries positive
    /// ownership evidence (the `NDA_PROTOCOL` stamp); an unstamped master
    /// is another controller's leg and the reap must preserve it. A
    /// repair-only SELF leg is a veto signal in `is_owned_remote`, so it
    /// never matches an adoption either.
    pub(crate) fn matches_adopted(&self, dst: Option<IpAddr>) -> bool {
        self.is_owned_remote()
            && self.nh_id.is_none()
            && self.dst == dst
            && (dst.is_some() || (self.flags.master && !self.flags.self_flag))
    }

    /// A remote FDB row with no VXLAN destination or nexthop ID may be
    /// another controller's bridge-master leg. Its marker alone is not
    /// evidence of ownership. Local peer-sync entries have a separate contract.
    ///
    /// A repair-only SELF leg vetoes combined ownership outright: the
    /// self-only path deliberately leaves the bridge-master leg
    /// unproven, so a merged row carrying that leg must never let the
    /// actor adopt or reap the pair, whatever the master leg looks
    /// like. See [`KernelFdbFlags::self_repair`].
    pub(crate) fn is_owned_remote(&self) -> bool {
        !self.flags.self_repair
            && self.is_extern_learned()
            && (self.dst.is_some() || self.nh_id.is_some() || self.protocol == Some(RTPROT_BGP))
    }

    /// Where the SELF leg sends traffic. `None` for a lone bridge-master leg.
    pub(crate) fn self_target(&self) -> Option<crate::dataplane::SelfTarget> {
        use crate::dataplane::SelfTarget;
        self.nh_id
            .map(SelfTarget::Group)
            .or(self.dst.map(SelfTarget::Vtep))
    }

    /// Whether this row is the one a withdrawal expected at `dst` or
    /// `nh_id`. A destination caller never owns a nexthop-group row, and a
    /// group caller never owns a destination row; a row with neither is a
    /// bridge-only leftover.
    #[must_use]
    pub(crate) fn matches_removal(&self, dst: Option<IpAddr>, nh_id: Option<u32>) -> bool {
        match (dst, nh_id) {
            (Some(want), None) => {
                self.nh_id.is_none() && self.dst.is_none_or(|found| found == want)
            }
            (None, Some(want)) => {
                self.dst.is_none() && self.nh_id.is_none_or(|found| found == want)
            }
            (None, None) => self.dst.is_none() && self.nh_id.is_none(),
            (Some(_), Some(_)) => false,
        }
    }

    /// `true` when this row forwards through something other than
    /// `nh_id` (`None` is a plain row). A lone bridge-master leg names
    /// nothing and never differs.
    pub(crate) fn differs_from_nexthop(&self, nh_id: Option<u32>) -> bool {
        self.nh_id != nh_id && (self.nh_id.is_some() || self.dst.is_some())
    }

    /// `true` when the observed SELF leg is the repair-only shape (see
    /// [`KernelFdbFlags::self_repair`]).
    ///
    /// That leg is maintained only through
    /// [`crate::Dataplane::apply_remote_self`], which re-proves the
    /// exact current destination before it updates or withdraws the
    /// leg. It is a veto signal, never positive ownership proof for an
    /// untracked row: it cannot make an unstamped bridge-master leg
    /// adoptable or reapable.
    #[must_use]
    pub fn is_repaired_self(&self) -> bool {
        self.flags.self_repair && self.self_target().is_some()
    }

    /// `true` if this entry is dynamic (no static/permanent flags) and
    /// not externally-learned — i.e., the kernel learned it from
    /// data-plane traffic. Diff loop treats these as foreign and
    /// preserves them.
    #[must_use]
    pub fn is_kernel_learned_local(&self) -> bool {
        !self.flags.extern_learn && !self.flags.is_static_or_permanent() && self.dst.is_none()
    }
}

/// Foreign rows indexed by the scope a bridge FDB mutation can affect.
/// Build once per observation batch, rather than scanning every row per MAC.
#[derive(Default)]
pub(crate) struct ForeignFdbEntries {
    exact: BTreeSet<(EvpnInstanceId, Option<u16>, MacAddress)>,
    unscoped: BTreeSet<(EvpnInstanceId, MacAddress)>,
}

impl ForeignFdbEntries {
    pub(crate) fn new<'a>(
        rows: impl Iterator<Item = ((EvpnInstanceId, MacAddress), &'a KernelFdbEntry)>,
    ) -> Self {
        let mut foreign = Self::default();
        for ((vni, mac), row) in rows {
            if !row.is_owned_remote() {
                foreign.insert(vni, row.vlan, mac);
            }
        }
        foreign
    }

    pub(crate) fn insert(&mut self, vni: EvpnInstanceId, vlan: Option<u16>, mac: MacAddress) {
        self.exact.insert((vni, vlan, mac));
        self.unscoped.insert((vni, mac));
    }

    pub(crate) fn contains(&self, vni: EvpnInstanceId, mac: MacAddress, vlan: Option<u16>) -> bool {
        // An omitted NDA_VLAN also visits the bridge port's VLAN memberships.
        if vlan.is_none() {
            self.unscoped.contains(&(vni, mac))
        } else {
            self.exact.contains(&(vni, vlan, mac))
        }
    }
}

/// All-zero MAC: the VXLAN driver's default-destination (flood) entry.
pub(crate) const ZERO_MAC: MacAddress = MacAddress::new([0; 6]);

/// One instance's all-zero-MAC ingress-replication entry on its VXLAN
/// port, as observed in the kernel.
///
/// The VXLAN driver keeps one flags/state set per zero-MAC entry and
/// shares it across every appended remote, so ownership is per entry,
/// not per destination: an operator `bridge fdb append` without
/// `extern_learn` clears the marker for the whole entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelFloodEntry {
    /// Remote VTEP destinations appended to the entry.
    pub dsts: BTreeSet<IpAddr>,
    /// `true` when every observed row carries rustbgpd's ownership
    /// markers (see [`KernelFdbEntry::is_extern_learned`]).
    pub owned: bool,
}

/// Coarse-grained FDB-entry ownership flags.
///
/// The Phase 4 netlink impl populates these from the netlink
/// `NeighbourFlags` (`NTF_*`) and `NeighbourState` (`NUD_*`) fields.
/// Phase 2 wires only what the diff loop reads. Each field maps 1:1 to
/// a kernel flag bit, so refactoring into a state enum would lose the
/// direct correspondence we need at the netlink boundary.
#[allow(
    clippy::struct_excessive_bools,
    reason = "FDB flags mirror independent kernel flag bits"
)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelFdbFlags {
    /// `NTF_EXT_LEARNED` — set by rustbgpd on entries it programs.
    pub extern_learn: bool,
    /// `NUD_PERMANENT` — operator manually set the entry; never
    /// auto-aged. We never delete these.
    pub permanent: bool,
    /// `NUD_NOARP` (used as a "static" marker for FDB entries) — same
    /// as permanent for our purposes, but distinct on the wire.
    pub noarp: bool,
    /// `NTF_MASTER` — bridge-owned entry (vs. `NTF_SELF` device-local).
    /// rustbgpd's remote-MAC entries are always `master`-routed.
    pub master: bool,
    /// `NTF_SELF` — device-local entry. The full-pair write sets it
    /// together with `NTF_MASTER`; the self-only repair path
    /// ([`crate::Dataplane::apply_remote_self`]) sets it alone.
    pub self_flag: bool,
    /// The observed SELF leg uses the repair-only shape:
    /// `NTF_EXT_LEARNED` with `NUD_NOARP` and without
    /// `NUD_PERMANENT`. Set per raw row while decoding a dump and
    /// unioned across an entry's legs.
    ///
    /// Linux stores that combination for a `self`-only write (it dumps
    /// as `... self extern_learn static`) and `NUD_NOARP |
    /// NUD_PERMANENT` for the self leg of a full-pair write (dumped as
    /// `... permanent`), so the two shapes stay distinguishable across
    /// fresh dumps and restarts. The bit is a veto, never proof: see
    /// `KernelFdbEntry::is_owned_remote` and
    /// [`KernelFdbEntry::is_repaired_self`].
    pub self_repair: bool,
}

impl KernelFdbFlags {
    /// `true` if any "operator-set, never auto-age" flag is set.
    #[must_use]
    pub fn is_static_or_permanent(self) -> bool {
        self.permanent || self.noarp
    }
}

/// Per-instance readiness probe results — what the dataplane actor's
/// link/probe pass discovered about the operator-built bridge/VXLAN
/// topology.
///
/// Instances missing from the probe map default to `NotReady` in the
/// diff loop (treated as "we have not validated this instance yet").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstanceProbes {
    by_vni: BTreeMap<EvpnInstanceId, InstanceProbe>,
    bridge_macs: BTreeMap<EvpnInstanceId, MacAddress>,
    resolved_targets: BTreeSet<EvpnInstanceId>,
}

impl InstanceProbes {
    /// Empty probe map — every instance defaults to `NotReady`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one instance's probe result.
    pub fn insert(&mut self, vni: EvpnInstanceId, probe: InstanceProbe) {
        self.by_vni.insert(vni, probe);
    }

    pub(crate) fn remove(&mut self, vni: EvpnInstanceId) {
        self.by_vni.remove(&vni);
        self.bridge_macs.remove(&vni);
        self.resolved_targets.remove(&vni);
    }

    /// Record whether this probe could resolve the instance's VXLAN target,
    /// independent of the instance readiness verdict.
    pub(crate) fn set_target_resolved(&mut self, vni: EvpnInstanceId, resolved: bool) {
        if resolved {
            self.resolved_targets.insert(vni);
        } else {
            self.resolved_targets.remove(&vni);
        }
    }

    /// `true` when this probe resolved a bridge-attached VXLAN target for
    /// the instance, whether or not the instance is ready.
    #[must_use]
    pub fn target_resolved(&self, vni: EvpnInstanceId) -> bool {
        self.resolved_targets.contains(&vni)
    }

    /// Record the kernel-reported bridge MAC for one instance. Surfaced
    /// to the daemon on `InstanceDataplaneStatus.bridge_mac` for the
    /// SVI-MAC origination path (RFC 9135 §6.1) — Linux observes,
    /// daemon decides whether to originate.
    pub fn set_bridge_mac(&mut self, vni: EvpnInstanceId, mac: MacAddress) {
        self.bridge_macs.insert(vni, mac);
    }

    /// `true` if the instance has been probed and passed all checks.
    #[must_use]
    pub fn is_ready(&self, vni: EvpnInstanceId) -> bool {
        matches!(self.by_vni.get(&vni), Some(InstanceProbe::Ready))
    }

    /// Look up a single probe.
    #[must_use]
    pub fn get(&self, vni: EvpnInstanceId) -> Option<&InstanceProbe> {
        self.by_vni.get(&vni)
    }

    /// Look up the bridge MAC for one instance, if the dataplane saw
    /// a six-octet link-layer address on the bridge.
    #[must_use]
    pub fn bridge_mac(&self, vni: EvpnInstanceId) -> Option<MacAddress> {
        self.bridge_macs.get(&vni).copied()
    }

    /// Iterate probe results in deterministic VNI ascending order.
    pub fn iter(&self) -> impl Iterator<Item = (EvpnInstanceId, &InstanceProbe)> {
        self.by_vni.iter().map(|(&vni, p)| (vni, p))
    }
}

/// Outcome of probing one EVPN instance against the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceProbe {
    /// All probe checks passed. Remote MACs for this instance can be
    /// programmed.
    Ready,
    /// Probe failed. The accompanying message is operator-facing.
    NotReady {
        /// Why the probe failed (e.g., "bridge br100 not found", "VXLAN
        /// VNI mismatch: expected 100, found 200", "configure
        /// `bridge_vlan` for VLAN-aware bridge br100").
        reason: String,
    },
    /// Instance has `bridge = None` — no probe applies.
    Unbound,
}

/// An occupied name is not a stable identity across link replacement.
/// Linux retains even unmodelled kinds (dummy, veth, …) from GETLINK.
/// Typed fixtures supply the equivalent identity without netlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkIdentity {
    Unspecified,
    Bridge(u32),
    Vxlan(u32),
    Vrf(u32),
    Vlan(u32),
    #[cfg(target_os = "linux")]
    Kernel(u32, Option<netlink_packet_route::link::InfoKind>),
}

pub(crate) type LinkInventory = Arc<HashMap<String, LinkIdentity>>;

/// Snapshot of every kernel FDB entry the dataplane is interested in,
/// keyed by `(VNI, VLAN, MAC)`. The Linux netlink dump attributes VXLAN
/// rows through the port's VNI or explicit VNI metadata for SVD ports.
/// Unmarked local static master rows use the link cache's bridge-port
/// VNI/VLAN attribution so ownership checks can preserve them.
/// VLAN is Linux attribution only: EVPN route identity remains
/// `(VNI, MAC)` with Ethernet Tag ID `0`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelSnapshot {
    /// Local bridge master rows, including dynamic learns and peer-sync rows.
    /// Kept separate so remote mobility retains its existing takeover behavior.
    pub local_fdb: BTreeMap<(EvpnInstanceId, Option<u16>, MacAddress), (u32, KernelFdbEntry)>,
    fdb: BTreeMap<(EvpnInstanceId, Option<u16>, MacAddress), KernelFdbEntry>,
    /// Rows in `fdb`, by `(VNI, MAC, VLAN)`, that only a bridge without VLAN
    /// filtering makes, as copies of an entry without a VLAN. They are here if
    /// this read did not show that entry, or if the copy is static and the
    /// entry has no VXLAN row.
    pub vlan_copies: BTreeSet<(EvpnInstanceId, MacAddress, u16)>,
    /// All-zero-MAC ingress-replication entries per VNI. Kept apart from
    /// `fdb`: one zero-MAC entry holds many destinations, which the
    /// `(VNI, VLAN, MAC)` map would collapse into one.
    flood: BTreeMap<EvpnInstanceId, KernelFloodEntry>,
    /// Every kernel link name observed in the dump, independent of
    /// link kind. This lets managed-netdev status report a same-name
    /// non-bridge collision separately from a genuinely absent bridge.
    pub(crate) link_names: LinkInventory,
    /// Slaves of each master, plus local uppers that depend on a bridge.
    pub(crate) master_slaves: Arc<HashMap<String, Vec<String>>>,
    /// Per-bridge link info, indexed by bridge name. Used by the probe
    /// pass; the diff function itself does not read this.
    pub links: BTreeMap<String, KernelLinkInfo>,
    /// BUM uses bridge membership even when there is no single fixed VNI.
    /// Keep it separate from the legacy FDB and peer-sync port index.
    pub(crate) bum_vlans: BTreeMap<String, BumVlans>,
    /// VXLAN links by name. Used by ADR-0091 managed-netdev status and
    /// lifecycle to classify desired VXLAN rows and rustbgpd-stamped VXLAN
    /// orphans independently of bridge readiness.
    pub vxlans: BTreeMap<String, KernelVxlanLinkInfo>,
    /// VRF links by name. Used by ADR-0091 managed-netdev status substrate
    /// to classify desired VRF rows before lifecycle create/delete lands.
    pub vrfs: BTreeMap<String, KernelVrfLinkInfo>,
    /// VLAN upper links by name. Used by ADR-0091 managed-netdev status and
    /// lifecycle to classify desired VLAN upper rows and rustbgpd-stamped
    /// VLAN upper orphans independently of local-MAC attribution readiness.
    pub vlan_uppers: BTreeMap<String, KernelVlanUpperLinkInfo>,
    /// Non-VXLAN bridge ports by link name, with observed
    /// `IFLA_BRPORT_STATE` and `IFLA_BRPORT_*_FLOOD`. Consumed by the
    /// single-active AC-gate resolver (`crate::ac_gate`) and unconfirmed
    /// BUM-flag settlement.
    pub bridge_ports: BTreeMap<String, KernelBridgePortInfo>,
    /// `true` when the kernel flagged `NLM_F_DUMP_INTR` on the final link
    /// inventory read. A partial link dump must never settle unconfirmed port
    /// writes or drop missing ports as deleted.
    pub link_dump_incomplete: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BumVlans {
    pub ports: Vec<u32>,
    pub configured: BTreeSet<u16>,
    /// VNI -> (bridge VID, VXLAN ifindex) for unambiguous targets only.
    pub targets: BTreeMap<u32, (u16, u32)>,
    pub stale: bool,
}

impl KernelSnapshot {
    pub(crate) fn hold_bum_port(&self, port: u32) -> bool {
        self.bum_vlans
            .values()
            .any(|v| v.stale && v.ports.contains(&port))
    }

    /// Whether `ifindex` is the bridge port `name` in the bridge with ifindex
    /// `bridge`.
    pub(crate) fn shows_port(&self, ifindex: u32, name: &str, bridge: u32) -> bool {
        let port = self.bridge_ports.get(name);
        port.is_some_and(|port| (port.ifindex, port.bridge) == (ifindex, bridge))
    }

    /// Empty snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or overwrite) a kernel FDB entry.
    pub fn insert_fdb(&mut self, vni: EvpnInstanceId, entry: KernelFdbEntry) {
        self.fdb.insert((vni, entry.vlan, entry.mac), entry);
    }

    /// Remove a legacy non-VLAN-aware FDB entry, returning the previous
    /// value if any. Used by older tests and by legacy apply paths.
    pub fn remove_fdb(&mut self, vni: EvpnInstanceId, mac: MacAddress) -> Option<KernelFdbEntry> {
        self.remove_fdb_in_vlan(vni, mac, None)
    }

    /// Remove an FDB entry in the requested Linux VLAN scope.
    pub fn remove_fdb_in_vlan(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
    ) -> Option<KernelFdbEntry> {
        self.fdb.remove(&(vni, vlan, mac))
    }

    /// Remove the VLAN copies of one entry from the FDB rows. A static copy
    /// next to a lone bridge entry stays, because it blocks the MAC.
    pub(crate) fn remove_vlan_copies(&mut self, vni: EvpnInstanceId, mac: MacAddress) {
        let lone = self
            .find_fdb(vni, mac)
            .is_some_and(|row| row.self_target().is_none());
        for vlan in self.copied_vlans(vni, mac).collect::<Vec<_>>() {
            let row = self.find_fdb_in_vlan(vni, mac, Some(vlan));
            if lone && row.is_some_and(|row| row.flags.is_static_or_permanent()) {
                continue;
            }
            self.vlan_copies.remove(&(vni, mac, vlan));
            self.remove_fdb_in_vlan(vni, mac, Some(vlan));
        }
    }

    /// VLANs with a copy of this one entry. Every confirmed MAC asks, so this
    /// must not visit the copies of other MACs.
    fn copied_vlans(&self, vni: EvpnInstanceId, mac: MacAddress) -> impl Iterator<Item = u16> {
        self.vlan_copies
            .range((vni, mac, 0)..=(vni, mac, u16::MAX))
            .map(|&(_, _, vlan)| vlan)
    }

    /// Look up a legacy non-VLAN-aware FDB entry.
    #[must_use]
    pub fn find_fdb(&self, vni: EvpnInstanceId, mac: MacAddress) -> Option<&KernelFdbEntry> {
        self.find_fdb_in_vlan(vni, mac, None)
    }

    /// Look up a single FDB entry in the requested Linux VLAN scope.
    #[must_use]
    pub fn find_fdb_in_vlan(
        &self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
    ) -> Option<&KernelFdbEntry> {
        self.fdb.get(&(vni, vlan, mac))
    }

    /// Iterate FDB entries in deterministic `(VNI, VLAN, MAC)` order.
    /// The returned key keeps the legacy `(VNI, MAC)` shape; callers
    /// that need VLAN attribution read it from [`KernelFdbEntry::vlan`].
    pub fn iter_fdb(
        &self,
    ) -> impl Iterator<Item = ((EvpnInstanceId, MacAddress), &KernelFdbEntry)> {
        self.fdb
            .iter()
            .map(|(&(vni, _vlan, mac), entry)| ((vni, mac), entry))
    }

    /// Number of FDB entries in the snapshot.
    #[must_use]
    pub fn fdb_len(&self) -> usize {
        self.fdb.len()
    }

    /// Record one zero-MAC flood row. `owned` is the row's ownership
    /// marker; the entry stays owned only while every row carries it.
    pub fn insert_flood_row(&mut self, vni: EvpnInstanceId, dst: IpAddr, owned: bool) {
        let entry = self.flood.entry(vni).or_insert_with(|| KernelFloodEntry {
            dsts: BTreeSet::new(),
            owned: true,
        });
        entry.dsts.insert(dst);
        entry.owned &= owned;
    }

    /// Add the flood row that a keyed lookup returned.
    pub(crate) fn insert_flood_answer(&mut self, vni: EvpnInstanceId, row: &KernelFdbEntry) {
        if let Some(dst) = row.dst {
            self.insert_flood_row(vni, dst, row.is_extern_learned());
        }
    }

    /// Remove one zero-MAC flood destination, dropping the entry with
    /// its last destination.
    pub fn remove_flood_row(&mut self, vni: EvpnInstanceId, dst: IpAddr) {
        if let Some(entry) = self.flood.get_mut(&vni) {
            entry.dsts.remove(&dst);
            if entry.dsts.is_empty() {
                self.flood.remove(&vni);
            }
        }
    }

    /// The zero-MAC flood entry for one VNI, if the kernel has one.
    #[must_use]
    pub fn flood(&self, vni: EvpnInstanceId) -> Option<&KernelFloodEntry> {
        self.flood.get(&vni)
    }

    /// Iterate zero-MAC flood entries in ascending VNI order.
    pub fn iter_flood(&self) -> impl Iterator<Item = (EvpnInstanceId, &KernelFloodEntry)> {
        self.flood.iter().map(|(&vni, entry)| (vni, entry))
    }

    /// Replace the bridge inventory while preserving names of
    /// non-bridge/non-VXLAN links already recorded via
    /// [`Self::set_link_names`].
    pub fn set_links(&mut self, links: BTreeMap<String, KernelLinkInfo>) {
        for name in self.links.keys() {
            Arc::make_mut(&mut self.link_names).remove(name);
        }
        Arc::make_mut(&mut self.link_names).extend(
            links
                .iter()
                .map(|(n, l)| (n.clone(), LinkIdentity::Bridge(l.ifindex))),
        );
        self.links = links;
    }

    /// Add a single bridge to the link inventory (test convenience).
    pub fn insert_link(&mut self, info: KernelLinkInfo) {
        Arc::make_mut(&mut self.link_names)
            .insert(info.bridge_name.clone(), LinkIdentity::Bridge(info.ifindex));
        self.links.insert(info.bridge_name.clone(), info);
    }

    /// Replace the VXLAN inventory while preserving names of
    /// non-bridge/non-VXLAN links already recorded via
    /// [`Self::set_link_names`].
    pub fn set_vxlans(&mut self, vxlans: BTreeMap<String, KernelVxlanLinkInfo>) {
        for name in self.vxlans.keys() {
            Arc::make_mut(&mut self.link_names).remove(name);
        }
        Arc::make_mut(&mut self.link_names).extend(
            vxlans
                .iter()
                .map(|(n, l)| (n.clone(), LinkIdentity::Vxlan(l.ifindex))),
        );
        self.vxlans = vxlans;
    }

    /// Add a single VXLAN link to the inventory.
    pub fn insert_vxlan(&mut self, info: KernelVxlanLinkInfo) {
        Arc::make_mut(&mut self.link_names)
            .insert(info.name.clone(), LinkIdentity::Vxlan(info.ifindex));
        self.vxlans.insert(info.name.clone(), info);
    }

    /// Replace the VRF inventory while preserving names of non-VRF links
    /// already recorded via [`Self::set_link_names`].
    pub fn set_vrfs(&mut self, vrfs: BTreeMap<String, KernelVrfLinkInfo>) {
        for name in self.vrfs.keys() {
            Arc::make_mut(&mut self.link_names).remove(name);
        }
        Arc::make_mut(&mut self.link_names).extend(
            vrfs.iter()
                .map(|(n, l)| (n.clone(), LinkIdentity::Vrf(l.ifindex))),
        );
        self.vrfs = vrfs;
    }

    /// Add a single VRF link to the inventory.
    pub fn insert_vrf(&mut self, info: KernelVrfLinkInfo) {
        Arc::make_mut(&mut self.link_names)
            .insert(info.name.clone(), LinkIdentity::Vrf(info.ifindex));
        self.vrfs.insert(info.name.clone(), info);
    }

    /// Replace the VLAN upper inventory while preserving names of
    /// non-VLAN-upper links already recorded via [`Self::set_link_names`].
    pub fn set_vlan_uppers(&mut self, vlan_uppers: BTreeMap<String, KernelVlanUpperLinkInfo>) {
        for name in self.vlan_uppers.keys() {
            Arc::make_mut(&mut self.link_names).remove(name);
        }
        Arc::make_mut(&mut self.link_names).extend(
            vlan_uppers
                .iter()
                .map(|(n, l)| (n.clone(), LinkIdentity::Vlan(l.ifindex))),
        );
        self.vlan_uppers = vlan_uppers;
    }

    /// Add a single VLAN upper link to the inventory.
    pub fn insert_vlan_upper(&mut self, info: KernelVlanUpperLinkInfo) {
        Arc::make_mut(&mut self.link_names)
            .insert(info.name.clone(), LinkIdentity::Vlan(info.ifindex));
        self.vlan_uppers.insert(info.name.clone(), info);
    }

    /// Remove a bridge from the link inventory, returning the previous
    /// value if any.
    pub fn remove_link(&mut self, name: &str) -> Option<KernelLinkInfo> {
        Arc::make_mut(&mut self.link_names).remove(name);
        self.links.remove(name)
    }

    /// Remove a VXLAN from the link inventory, returning the previous
    /// value if any.
    pub fn remove_vxlan(&mut self, name: &str) -> Option<KernelVxlanLinkInfo> {
        Arc::make_mut(&mut self.link_names).remove(name);
        self.vxlans.remove(name)
    }

    /// Remove a VRF from the link inventory, returning the previous
    /// value if any.
    pub fn remove_vrf(&mut self, name: &str) -> Option<KernelVrfLinkInfo> {
        Arc::make_mut(&mut self.link_names).remove(name);
        self.vrfs.remove(name)
    }

    /// Remove a VLAN upper from the link inventory, returning the previous
    /// value if any.
    pub fn remove_vlan_upper(&mut self, name: &str) -> Option<KernelVlanUpperLinkInfo> {
        Arc::make_mut(&mut self.link_names).remove(name);
        self.vlan_uppers.remove(name)
    }

    /// Replace the all-link-name inventory wholesale.
    pub fn set_link_names(&mut self, link_names: BTreeSet<String>) {
        self.link_names = Arc::new(
            link_names
                .into_iter()
                .map(|n| (n, LinkIdentity::Unspecified))
                .collect(),
        );
    }

    /// Add a single non-bridge link name to the inventory.
    pub fn insert_link_name(&mut self, name: impl Into<String>) {
        Arc::make_mut(&mut self.link_names).insert(name.into(), LinkIdentity::Unspecified);
    }

    /// `true` if the kernel reported a link with this name, regardless
    /// of link kind.
    #[must_use]
    pub fn link_name_exists(&self, name: &str) -> bool {
        self.link_names.contains_key(name)
    }

    /// Add (or overwrite) one named bridge port. Used by tests staging
    /// AC-gate state.
    pub fn insert_bridge_port(&mut self, name: &str, ifindex: u32, state: Option<u8>) {
        self.insert_bridge_port_with_flags(
            name,
            ifindex,
            state,
            crate::bum_filter::ObservedBumPortFlags::default(),
        );
    }

    /// Record a non-VXLAN bridge port with its observed port state and BUM
    /// flood flags, for tests that need no particular bridge.
    pub fn insert_bridge_port_with_flags(
        &mut self,
        name: &str,
        ifindex: u32,
        state: Option<u8>,
        flood_flags: crate::bum_filter::ObservedBumPortFlags,
    ) {
        self.bridge_ports.insert(
            name.to_string(),
            KernelBridgePortInfo {
                ifindex,
                bridge: 0,
                state,
                flood_flags,
            },
        );
    }
}

/// Set of `(VNI, MAC)` keys rustbgpd has successfully programmed and
/// has not yet successfully removed.
///
/// The diff loop's delete pass iterates *this* set rather than the
/// kernel snapshot — that's how foreign-entry preservation becomes a
/// structural invariant. An entry is added on successful apply and
/// removed on successful withdraw.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnedSet {
    /// Peer-sync local rows successfully installed, keyed by VNI, VLAN and MAC.
    pub(crate) peer_sync: BTreeMap<(EvpnInstanceId, Option<u16>, MacAddress), u32>,
    entries: BTreeMap<(EvpnInstanceId, MacAddress), OwnedEntry>,
    /// Zero-MAC ingress-replication rows we appended, per `(VNI, dst)`.
    /// Not counted by [`Self::len`] / [`Self::keys`], which describe the
    /// unicast `(VNI, MAC)` rows.
    flood: BTreeSet<(EvpnInstanceId, IpAddr)>,
    /// Keys given up while the actor still adopts rows; `None` otherwise.
    pub(crate) released: Option<ReleasedKeys>,
}

/// Keys at which this process wrote a row that it no longer owns. What
/// stands there now is not the previous daemon's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReleasedKeys {
    pub(crate) macs: BTreeSet<(EvpnInstanceId, MacAddress)>,
    pub(crate) flood: BTreeSet<(EvpnInstanceId, IpAddr)>,
}

impl OwnedSet {
    /// Drop the peer-sync rows for which `keep` is false.
    pub(crate) fn retain_peer_sync(
        &mut self,
        keep: impl Fn(&(EvpnInstanceId, Option<u16>, MacAddress), u32) -> bool,
    ) {
        let released = &mut self.released;
        self.peer_sync.retain(|key, port| {
            let keep = keep(key, *port);
            if !keep && let Some(released) = released {
                released.macs.insert((key.0, key.2));
            }
            keep
        });
    }

    /// Drop a peer-sync row on successful removal or relinquish.
    pub(crate) fn release_peer_sync(
        &mut self,
        key: &(EvpnInstanceId, Option<u16>, MacAddress),
    ) -> bool {
        if let Some(released) = &mut self.released {
            released.macs.insert((key.0, key.2));
        }
        self.peer_sync.remove(key).is_some()
    }

    /// Record a successful flood-row append.
    pub fn record_flood_applied(&mut self, vni: EvpnInstanceId, dst: IpAddr) {
        self.flood.insert((vni, dst));
    }

    /// Drop a flood row on successful removal or relinquish.
    pub fn record_flood_withdrawn(&mut self, vni: EvpnInstanceId, dst: IpAddr) -> bool {
        if let Some(released) = &mut self.released {
            released.flood.insert((vni, dst));
        }
        self.flood.remove(&(vni, dst))
    }

    /// `true` if we appended `(vni, dst)` and have not removed it.
    #[must_use]
    pub fn owns_flood(&self, vni: EvpnInstanceId, dst: IpAddr) -> bool {
        self.flood.contains(&(vni, dst))
    }

    /// Iterate owned flood rows in ascending `(VNI, dst)` order.
    pub fn iter_flood(&self) -> impl Iterator<Item = (EvpnInstanceId, IpAddr)> + '_ {
        self.flood.iter().copied()
    }

    /// Iterate only the flood rows of `vni`, without scanning other VNIs.
    pub fn iter_flood_vni(
        &self,
        vni: EvpnInstanceId,
    ) -> impl Iterator<Item = (EvpnInstanceId, IpAddr)> + '_ {
        self.flood
            .range((vni, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))..)
            .take_while(move |(row_vni, _)| *row_vni == vni)
            .map(|&(vni, dst)| (vni, dst))
    }

    /// Empty owned set — the actor's startup state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries currently considered programmed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` if no entries are programmed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a successful program / update for `(vni, mac)`.
    pub fn record_applied(&mut self, vni: EvpnInstanceId, mac: MacAddress, entry: OwnedEntry) {
        self.entries.insert((vni, mac), entry);
    }

    /// Drop an entry on successful withdraw.
    pub fn record_withdrawn(&mut self, vni: EvpnInstanceId, mac: MacAddress) -> Option<OwnedEntry> {
        if let Some(released) = &mut self.released {
            released.macs.insert((vni, mac));
        }
        self.entries.remove(&(vni, mac))
    }

    /// `true` if the actor previously programmed this `(vni, mac)`
    /// and hasn't since withdrawn it.
    #[must_use]
    pub fn contains(&self, vni: EvpnInstanceId, mac: MacAddress) -> bool {
        self.entries.contains_key(&(vni, mac))
    }

    /// Look up the recorded entry for an owned `(vni, mac)`.
    #[must_use]
    pub fn get(&self, vni: EvpnInstanceId, mac: MacAddress) -> Option<&OwnedEntry> {
        self.entries.get(&(vni, mac))
    }

    /// Iterate the owned set in deterministic `(VNI, MAC)` ascending
    /// order. The delete pass uses this iterator.
    pub fn iter(&self) -> impl Iterator<Item = (&(EvpnInstanceId, MacAddress), &OwnedEntry)> {
        self.entries.iter()
    }

    /// Set of all currently-owned `(vni, mac)` keys. Test helper.
    #[must_use]
    pub fn keys(&self) -> BTreeSet<(EvpnInstanceId, MacAddress)> {
        self.entries.keys().copied().collect()
    }
}

/// What rustbgpd remembers about each entry it programmed.
///
/// The kind variant lets the diff loop distinguish single-dst entries
/// (which carry an applied VTEP IP + mobility sequence) from FDB-NHG
/// entries (which carry the alias group identity instead). Invalid
/// states like `dst=X AND group_key=Some(...)` are unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedEntry {
    /// Linux bridge VLAN the row was programmed with. `None` is the
    /// legacy non-VLAN-aware FDB shape.
    pub vlan: Option<u16>,
    pub kind: OwnedEntryKind,
}

/// Variant payload for an [`OwnedEntry`]. ADR-0059 slice 3 distinguishes
/// single-VTEP FDB rows (`SingleDst`) from FDB-NHG rows (`FdbNhg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedEntryKind {
    /// Single-VTEP FDB row programmed via `RTM_NEWNEIGH` with `NDA_DST`.
    SingleDst {
        /// VTEP IP we last successfully programmed for this `(vni, mac)`.
        dst: IpAddr,
        /// Mobility sequence recorded at apply time, if the route
        /// carried one. Lets a stale lower-seq snapshot avoid
        /// triggering pointless updates.
        mobility_seq: Option<u32>,
    },
    /// FDB-NHG row programmed via `RTM_NEWNEIGH` with `NDA_NH_ID`. The
    /// `group_key` identifies the Linux-owned `(VNI, ESI, EthernetTag)`
    /// tuple whose kernel `nh_id` this FDB row references. Mobility
    /// for multi-homed entries lives at the projection layer (which
    /// picks the winning Type 2 for a given MAC) — the group key
    /// reflects whatever that winning Type 2 carries.
    FdbNhg {
        group_key: crate::group_state::AliasGroupKey,
    },
}

impl OwnedEntry {
    /// Convenience constructor for a single-VTEP entry. Existing
    /// pre-slice-3 callers use this shape; FDB-NHG callers construct
    /// `OwnedEntry { kind: FdbNhg { ... } }` directly.
    #[must_use]
    pub fn single_dst(dst: IpAddr, mobility_seq: Option<u32>) -> Self {
        Self {
            vlan: None,
            kind: OwnedEntryKind::SingleDst { dst, mobility_seq },
        }
    }

    /// Convenience constructor for a VLAN-scoped single-VTEP entry.
    #[must_use]
    pub fn single_dst_in_vlan(dst: IpAddr, mobility_seq: Option<u32>, vlan: Option<u16>) -> Self {
        Self {
            vlan,
            kind: OwnedEntryKind::SingleDst { dst, mobility_seq },
        }
    }

    /// Convenience constructor for an FDB-NHG entry.
    #[must_use]
    pub fn fdb_nhg(group_key: crate::group_state::AliasGroupKey) -> Self {
        Self {
            vlan: None,
            kind: OwnedEntryKind::FdbNhg { group_key },
        }
    }

    /// Convenience constructor for a VLAN-scoped FDB-NHG entry.
    #[must_use]
    pub fn fdb_nhg_in_vlan(
        group_key: crate::group_state::AliasGroupKey,
        vlan: Option<u16>,
    ) -> Self {
        Self {
            vlan,
            kind: OwnedEntryKind::FdbNhg { group_key },
        }
    }

    /// Last-applied destination if this entry is a single-dst one.
    /// `None` for FDB-NHG entries.
    #[must_use]
    pub fn last_applied_dst(&self) -> Option<IpAddr> {
        match self.kind {
            OwnedEntryKind::SingleDst { dst, .. } => Some(dst),
            OwnedEntryKind::FdbNhg { .. } => None,
        }
    }

    /// Last-applied mobility sequence if this entry is a single-dst
    /// one. `None` for FDB-NHG entries (mobility is decided at the
    /// projection layer for those).
    #[must_use]
    pub fn last_applied_seq(&self) -> Option<u32> {
        match self.kind {
            OwnedEntryKind::SingleDst { mobility_seq, .. } => mobility_seq,
            OwnedEntryKind::FdbNhg { .. } => None,
        }
    }

    /// Alias group key if this entry is FDB-NHG. `None` for single-dst.
    #[must_use]
    pub fn group_key(&self) -> Option<crate::group_state::AliasGroupKey> {
        match self.kind {
            OwnedEntryKind::SingleDst { .. } => None,
            OwnedEntryKind::FdbNhg { group_key } => Some(group_key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).unwrap()
    }
    fn mac(b: u8) -> MacAddress {
        MacAddress::new([b; 6])
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn svd_tunnel_bindings_expands_ranges_and_refuses_incomplete_inventory() {
        let row = |vid, vni, range_begin, range_end| KernelBridgeVlanTunnelInfo {
            vid: Some(vid),
            tunnel_id: Some(vni),
            flags: KernelBridgeVlanFlags {
                range_begin,
                range_end,
                ..Default::default()
            },
        };
        let begin = row(10, 100, true, false);
        let end = row(12, 102, false, true);
        let rows = [begin.clone(), end];
        assert!(svd_tunnel_binding_matches(&rows, 11, 101));
        assert_eq!(
            svd_tunnel_bindings(&rows),
            Some(vec![
                ManagedSvdVxlanBinding {
                    bridge_vlan: 10,
                    vni: 100
                },
                ManagedSvdVxlanBinding {
                    bridge_vlan: 11,
                    vni: 101
                },
                ManagedSvdVxlanBinding {
                    bridge_vlan: 12,
                    vni: 102
                },
            ])
        );
        assert_eq!(svd_tunnel_bindings(std::slice::from_ref(&begin)), None);
        assert_eq!(
            svd_tunnel_bindings(&[begin.clone(), row(12, 103, false, true)]),
            None
        );
        assert_eq!(svd_tunnel_bindings(&[row(12, 102, false, true)]), None);
        assert_eq!(svd_tunnel_bindings(&[begin, row(9, 99, false, true)]), None);
        assert_eq!(svd_tunnel_bindings(&[row(0, 100, false, false)]), None);
    }

    #[test]
    fn svd_vlan_bindings_present_matches_full_range_without_expansion() {
        let flags = |range_begin, range_end| KernelBridgeVlanFlags {
            range_begin,
            range_end,
            ..Default::default()
        };
        let vlan = |vid, begin, end| KernelBridgeVlanInfo {
            vid,
            flags: flags(begin, end),
        };
        let tunnel = |vid, vni, begin, end| KernelBridgeVlanTunnelInfo {
            vid: Some(vid),
            tunnel_id: Some(vni),
            flags: flags(begin, end),
        };
        let full = [vlan(1, true, false), vlan(4094, false, true)];
        let bindings: Vec<_> = (1..=4094)
            .map(|bridge_vlan| ManagedSvdVxlanBinding {
                bridge_vlan,
                vni: 10_000 + u32::from(bridge_vlan),
            })
            .collect();
        let mut port = KernelBridgePortVlanInfo {
            ifindex: 42,
            name: Some("vxsvd".to_string()),
            is_vxlan: true,
            vlans: full.to_vec(),
            vlan_tunnels: vec![
                tunnel(1, 10_001, true, false),
                tunnel(4094, 14_094, false, true),
            ],
        };
        let present = |port: &KernelBridgePortVlanInfo, bindings: &[ManagedSvdVxlanBinding]| {
            measure_svd_tunnel_work(|| {
                svd_vlan_bindings_present(&full, std::slice::from_ref(port), 42, "vxsvd", bindings)
            })
        };

        let (ok, work) = present(&port, &bindings);
        assert!(ok);
        assert_eq!(
            (
                work.raw_rows,
                work.ranges,
                work.expanded_bindings,
                work.allocation_growths
            ),
            (2, 1, 0, 0)
        );
        let mut reversed = bindings.clone();
        reversed.reverse();
        assert!(
            !present(&port, &reversed).0,
            "unsorted bindings fail closed"
        );
        port.vlan_tunnels[1] = tunnel(4093, 14_093, false, true);
        assert!(!present(&port, &bindings).0, "missing mapping");
        port.vlan_tunnels.push(tunnel(7, 10_007, false, false));
        assert!(
            !present(&port, &bindings).0,
            "a duplicate mapping must not stand in for the missing one"
        );
        port.vlan_tunnels.pop();
        port.vlan_tunnels[1] = tunnel(4094, 14_094, false, true);
        port.vlans = vec![vlan(1, true, false), vlan(4093, false, true)];
        assert!(!present(&port, &bindings).0, "missing port VLAN");
        port.vlans = full.to_vec();
        assert!(
            !present(&port, &bindings[1..]).0,
            "extra port VLAN and mapping"
        );
    }

    #[test]
    fn vlan_rows_contain_handles_single_rows_and_ranges() {
        let rows = [
            KernelBridgeVlanInfo {
                vid: 10,
                flags: KernelBridgeVlanFlags::default(),
            },
            KernelBridgeVlanInfo {
                vid: 20,
                flags: KernelBridgeVlanFlags {
                    range_begin: true,
                    ..Default::default()
                },
            },
            KernelBridgeVlanInfo {
                vid: 25,
                flags: KernelBridgeVlanFlags {
                    range_end: true,
                    ..Default::default()
                },
            },
            KernelBridgeVlanInfo {
                vid: 30,
                flags: KernelBridgeVlanFlags {
                    range_end: true,
                    ..Default::default()
                },
            },
        ];

        assert!(vlan_rows_contain(&rows, 10));
        assert!(vlan_rows_contain(&rows, 20));
        assert!(vlan_rows_contain(&rows, 23));
        assert!(vlan_rows_contain(&rows, 25));
        assert!(vlan_rows_contain(&rows, 30));
        assert!(!vlan_rows_contain(&rows, 19));
        assert!(!vlan_rows_contain(&rows, 26));
    }

    #[test]
    fn peer_sync_vlan_members_requires_unambiguous_valid_inventory() {
        let row = |vid, range_begin, range_end| KernelBridgeVlanInfo {
            vid,
            flags: KernelBridgeVlanFlags {
                range_begin,
                range_end,
                ..Default::default()
            },
        };
        let mut bridge = KernelLinkInfo {
            ifindex: 10,
            up: true,
            bridge_name: "br100".into(),
            vlan_filtering: false,
            altnames: Vec::new(),
            vxlan: None,
            svd_vxlan_ports: Vec::new(),
            ce_port_ifindexes: vec![12],
            vlans: Vec::new(),
            vlan_tunnels: Vec::new(),
            port_vlan_inventory: Vec::new(),
        };
        assert_eq!(peer_sync_vlan_members(&bridge, 12), None);
        bridge.port_vlan_inventory.push(KernelBridgePortVlanInfo {
            ifindex: 12,
            name: Some("es0".into()),
            is_vxlan: false,
            vlans: vec![
                row(1, false, false),
                row(20, true, false),
                row(22, false, true),
            ],
            vlan_tunnels: Vec::new(),
        });
        assert_eq!(
            peer_sync_vlan_members(&bridge, 12),
            Some(BTreeSet::from([1, 20, 21, 22]))
        );
        for flags in [
            KernelBridgeVlanFlags {
                only_options: true,
                ..Default::default()
            },
            KernelBridgeVlanFlags {
                bridge_entry: true,
                ..Default::default()
            },
        ] {
            bridge.port_vlan_inventory[0]
                .vlans
                .push(KernelBridgeVlanInfo { vid: 0, flags });
        }
        assert_eq!(
            peer_sync_vlan_members(&bridge, 12),
            Some(BTreeSet::from([1, 20, 21, 22]))
        );
        bridge
            .port_vlan_inventory
            .push(bridge.port_vlan_inventory[0].clone());
        assert_eq!(peer_sync_vlan_members(&bridge, 12), None);
        bridge.port_vlan_inventory.pop();
        for invalid in [
            vec![row(0, false, false)],
            vec![row(4095, false, false)],
            vec![row(1, false, true)],
            vec![row(1, true, false)],
            vec![row(1, true, true)],
            vec![row(20, true, false), row(10, false, true)],
            vec![row(10, true, false), row(20, true, false)],
            vec![row(10, true, false), row(20, false, false)],
        ] {
            bridge.port_vlan_inventory[0].vlans = invalid;
            assert_eq!(peer_sync_vlan_members(&bridge, 12), None);
        }
    }

    #[test]
    fn flood_range_visits_each_entry_once() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let other = EvpnInstanceId::new(200).unwrap();
        for size in [3usize, 50] {
            let mut owned = OwnedSet::new();
            for i in 0..size {
                let last = u8::try_from(i).unwrap();
                owned
                    .record_flood_applied(vni, IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last)));
                owned.record_flood_applied(
                    other,
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, last)),
                );
            }
            let visited: Vec<_> = owned.iter_flood_vni(vni).collect();
            assert_eq!(visited.len(), size);
            assert!(visited.iter().all(|(row_vni, _)| *row_vni == vni));
        }
    }

    /// The work for one MAC does not grow with the copies of other MACs.
    #[test]
    fn vlan_copies_of_one_mac_are_found_without_visiting_others() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let mut snapshot = KernelSnapshot::default();
        for m in 1..=200 {
            snapshot
                .vlan_copies
                .extend([(vni, mac(m), 1), (vni, mac(m), 7)]);
        }
        assert_eq!(snapshot.copied_vlans(vni, mac(9)).count(), 2);
        snapshot.remove_vlan_copies(vni, mac(9));
        assert_eq!(snapshot.copied_vlans(vni, mac(9)).count(), 0);
        assert_eq!(snapshot.vlan_copies.len(), 398);
    }

    #[test]
    fn extern_learned_classification() {
        let entry = KernelFdbEntry {
            mac: mac(1),
            vlan: None,
            dst: Some(ip("10.0.0.2")),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        };
        assert!(entry.is_extern_learned());
        assert!(!entry.is_kernel_learned_local());
    }

    #[test]
    fn kernel_learned_local_classification() {
        // No extern_learn, no static/permanent, no dst (bridge-port
        // local) — the kernel learned this from data-plane traffic.
        let entry = KernelFdbEntry {
            mac: mac(2),
            vlan: None,
            dst: None,
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags::default(),
        };
        assert!(!entry.is_extern_learned());
        assert!(entry.is_kernel_learned_local());
    }

    #[test]
    fn foreign_protocol_stamp_disqualifies_extern_learn() {
        // ADR-0082 prefer mode: a kernel-echoed NDA_PROTOCOL value
        // other than RTPROT_BGP proves another controller owns the
        // row (zebra stamps 11), so `extern_learn` alone no longer
        // claims it. Our own stamp (186) keeps the classification.
        let mut entry = KernelFdbEntry {
            mac: mac(1),
            vlan: None,
            dst: Some(ip("10.0.0.2")),
            nh_id: None,
            protocol: Some(11), // RTPROT_ZEBRA
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        };
        assert!(!entry.is_extern_learned());
        assert!(!entry.is_kernel_learned_local());

        entry.protocol = Some(186); // RTPROT_BGP — ours
        assert!(entry.is_extern_learned());
    }

    #[test]
    fn operator_static_is_neither_ours_nor_kernel_learned() {
        let entry = KernelFdbEntry {
            mac: mac(3),
            vlan: None,
            dst: None,
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                permanent: true,
                ..Default::default()
            },
        };
        assert!(!entry.is_extern_learned());
        assert!(!entry.is_kernel_learned_local());
    }

    #[test]
    fn instance_probe_ready_lookup() {
        let mut probes = InstanceProbes::new();
        probes.insert(vni(100), InstanceProbe::Ready);
        probes.insert(
            vni(200),
            InstanceProbe::NotReady {
                reason: "bridge missing".into(),
            },
        );
        assert!(probes.is_ready(vni(100)));
        assert!(!probes.is_ready(vni(200)));
        assert!(!probes.is_ready(vni(300))); // unprobed = not ready
    }

    #[test]
    fn owned_set_round_trip() {
        let mut owned = OwnedSet::new();
        assert!(owned.is_empty());
        owned.record_applied(
            vni(100),
            mac(1),
            OwnedEntry::single_dst(ip("10.0.0.2"), Some(0)),
        );
        assert!(owned.contains(vni(100), mac(1)));
        assert_eq!(owned.len(), 1);
        let prev = owned.record_withdrawn(vni(100), mac(1)).unwrap();
        assert_eq!(prev.last_applied_dst(), Some(ip("10.0.0.2")));
        assert!(owned.is_empty());
    }

    #[test]
    fn snapshot_round_trip() {
        let mut snap = KernelSnapshot::new();
        snap.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ip("10.0.0.2")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    extern_learn: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let entry = snap.find_fdb(vni(100), mac(1)).unwrap();
        assert_eq!(entry.dst, Some(ip("10.0.0.2")));
        assert_eq!(snap.fdb_len(), 1);
        assert!(snap.find_fdb(vni(100), mac(2)).is_none());
    }

    #[test]
    fn typed_link_inventory_preserves_non_typed_link_names() {
        let mut snap = KernelSnapshot::new();
        snap.set_link_names(BTreeSet::from([
            "br100".to_string(),
            "vxlan100".to_string(),
            "brdummy".to_string(),
        ]));

        snap.set_vxlans(BTreeMap::from([(
            "vxlan100".to_string(),
            KernelVxlanLinkInfo {
                ifindex: 20,
                name: "vxlan100".to_string(),
                altnames: Vec::new(),
                up: true,
                vni: Some(100),
                local_ip: Some(ip("10.0.0.1")),
                dstport: Some(4789),
                learning_disabled: Some(true),
                collect_metadata: false,
                vnifilter: false,
                bridge: Some("br100".to_string()),
                master: Some("br100".to_string()),
                mac: None,
            },
        )]));
        snap.set_links(BTreeMap::from([(
            "br100".to_string(),
            KernelLinkInfo {
                ifindex: 10,
                up: true,
                bridge_name: "br100".to_string(),
                vlan_filtering: true,
                altnames: Vec::new(),
                vxlan: None,
                svd_vxlan_ports: Vec::new(),
                ce_port_ifindexes: Vec::new(),
                vlans: Vec::new(),
                vlan_tunnels: Vec::new(),
                port_vlan_inventory: Vec::new(),
            },
        )]));

        assert!(snap.link_name_exists("br100"));
        assert!(snap.link_name_exists("vxlan100"));
        assert!(snap.link_name_exists("brdummy"));
        assert!(snap.links.contains_key("br100"));
        assert!(snap.vxlans.contains_key("vxlan100"));
    }

    #[test]
    fn snapshot_iteration_is_vni_ascending() {
        let mut snap = KernelSnapshot::new();
        for v in [300u32, 100, 200] {
            snap.insert_fdb(
                vni(v),
                KernelFdbEntry {
                    mac: mac(1),
                    vlan: None,
                    dst: Some(ip("10.0.0.2")),
                    nh_id: None,
                    protocol: None,
                    flags: KernelFdbFlags::default(),
                },
            );
        }
        let order: Vec<u32> = snap.iter_fdb().map(|((v, _), _)| v.as_u32()).collect();
        assert_eq!(order, vec![100, 200, 300]);
    }
}
