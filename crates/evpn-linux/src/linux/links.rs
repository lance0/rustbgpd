//! Bridge + VXLAN link inventory via `rtnetlink::LinkHandle::get`.
//!
//! Walks every netlink-reported link, filters to bridges and VXLAN
//! ports, and indexes them so the per-instance probe can resolve a
//! bridge name to ifindex / VLAN-aware state / attached VXLAN
//! attributes (VNI, local IP, learning mode) without re-querying.
//!
//! ADR-0054 §3 narrows what this module surfaces: bridge VLAN
//! filtering state, VXLAN VNI / local IP / learning, and the link
//! membership relationships. Statistics, MTU, neighbor tables, etc.
//! are out of scope.

use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::net::IpAddr;

use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::link::{
    AfSpecBridge, BridgeVlanInfo, BridgeVlanInfoFlags, BridgeVlanTunnelInfo, InfoBridge,
    InfoBridgePort, InfoData, InfoKind, InfoPortData, InfoVlan, InfoVrf, InfoVxlan, LinkAttribute,
    LinkExtentMask, LinkFlags, LinkInfo, LinkMessage, Prop,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::Handle;

use rustbgpd_evpn::{EvpnInstanceId, EvpnInstanceTable, MacAddress};

use super::netlink_request::collect_dump_message;
use crate::error::DataplaneError;
use crate::local_hosts::HostBinding;
use crate::snapshot::{
    KernelBridgePortVlanInfo, KernelBridgeVlanFlags, KernelBridgeVlanInfo,
    KernelBridgeVlanTunnelInfo, KernelSvdVxlanInfo, KernelVlanUpperLinkInfo, KernelVrfLinkInfo,
    KernelVxlanInfo, KernelVxlanLinkInfo, vlan_rows_contain,
};

/// One bridge link the inventory cared about.
#[derive(Debug, Clone, Default)]
pub(crate) struct BridgeLink {
    /// Kernel ifindex of the bridge. Used by the `RTNLGRP_LINK`
    /// reconcile-wake classifier (`notify::classify_link_event`) to
    /// recognize changes on — or enslavements to — a managed bridge.
    pub ifindex: u32,
    /// Administrative link-up state (`IFF_UP`).
    pub up: bool,
    /// Bridge link-layer (MAC) address, when the kernel reports one.
    /// Captured for SVI-MAC origination (RFC 9135 §6.1) — the daemon
    /// surfaces this on `InstanceDataplaneStatus.bridge_mac` so the
    /// SVI task can originate Type 2 routes for the bridge's own
    /// address without reaching back into this internal cache.
    pub mac: Option<MacAddress>,
    /// Linux alternative interface names observed on the bridge.
    pub altnames: Vec<String>,
    /// `true` when the bridge has `vlan_filtering=1`. Legacy instances
    /// still reject this shape; ADR-0089 instances with `bridge_vlan`
    /// validate the bridge/VXLAN VLAN inventory before reporting Ready.
    pub vlan_filtering: bool,
    /// VXLAN port attached to this bridge whose VNI matches the
    /// instance, if exactly one exists. `None` indicates either no
    /// VXLAN port or multiple competing ports — `probe` reports the
    /// instance `NotReady` in that case. The presence of multiple
    /// ports is detected by [`Self::vxlan_attach_count`], not by
    /// [`Option<KernelVxlanInfo>`] alone.
    pub vxlan: Option<KernelVxlanInfo>,
    /// Every VXLAN member attached to this bridge. Legacy
    /// VLAN-unaware readiness still uses [`Self::vxlan`] plus
    /// [`Self::vxlan_attach_count`] to require exactly one VXLAN
    /// port; ADR-0089 VLAN-aware readiness selects the member whose
    /// VNI matches the instance and then verifies VLAN membership on
    /// that specific port.
    pub vxlan_ports: Vec<KernelVxlanInfo>,
    /// Collect-metadata / SVD VXLAN members attached to this bridge.
    /// These can become Ready for `bridge_vlan` instances only when
    /// the bridge VLAN tunnel inventory maps the configured VLAN to
    /// the instance VNI unambiguously; runtime FDB programming then
    /// targets this shared ifindex with an explicit `NDA_SRC_VNI`.
    pub svd_vxlan_ports: Vec<KernelSvdVxlanInfo>,
    /// Number of VXLAN ports attached to this bridge. Legacy
    /// VLAN-unaware readiness still requires exactly one; ADR-0089
    /// VLAN-aware readiness allows multiple VXLAN ports on a bridge
    /// when each configured VNI has exactly one matching VLAN member.
    pub vxlan_attach_count: u32,
    /// Non-VXLAN bridge-member ifindexes. These are CE-facing
    /// candidates for Gate 8b BUM enforcement.
    pub ce_port_ifindexes: Vec<u32>,
    /// Every non-VXLAN member, also one without VLAN rows or a resolved VNI.
    pub port_ifindexes: Vec<u32>,
    /// VLAN membership observed on the bridge device itself.
    pub vlans: Vec<KernelBridgeVlanInfo>,
    /// VLAN tunnel mappings observed on the bridge device itself.
    pub vlan_tunnels: Vec<KernelBridgeVlanTunnelInfo>,
    /// VLAN membership/tunnel inventory for each bridge member that has at
    /// least one VLAN or tunnel row (members with neither are omitted),
    /// including VXLAN members. Read-only ADR-0088 substrate.
    pub port_vlan_inventory: Vec<KernelBridgePortVlanInfo>,
}

/// Per-VXLAN port slice, before being attached to a bridge.
#[derive(Debug, Clone)]
enum VxlanPort {
    Fixed(FixedVxlanPort),
    Svd(SvdVxlanPort),
}

/// Per fixed-VNI VXLAN port slice, before being attached to a bridge.
#[derive(Debug, Clone)]
struct FixedVxlanPort {
    /// Bridge-master ifindex this VXLAN port slaves to (`IFLA_MASTER`
    /// in netlink terms; we read it from the Controller attribute on
    /// the link message). `None` means the VXLAN device is unparented
    /// and unusable for EVPN.
    master: Option<u32>,
    info: KernelVxlanInfo,
}

/// Per collect-metadata VXLAN port slice, before being attached to a bridge.
#[derive(Debug, Clone)]
struct SvdVxlanPort {
    /// Bridge-master ifindex this VXLAN port slaves to.
    master: Option<u32>,
    info: KernelSvdVxlanInfo,
}

#[derive(Debug, Clone)]
struct ParsedVxlanLink {
    master: Option<u32>,
    info: KernelVxlanLinkInfo,
}

/// VLAN upper device (`br0.10`) before config-driven attribution.
#[derive(Debug, Clone)]
struct VlanUpperLink {
    ifindex: u32,
    name: String,
    altnames: Vec<String>,
    up: bool,
    /// A remote lower is visible for status only, never local attribution.
    lower_ifindex: Option<u32>,
    vlan: u16,
}

/// Result of one link inventory pass. Built fresh on every dump and
/// stored on the [`crate::LinuxDataplane`] so probe + diff see
/// consistent state.
#[derive(Debug, Clone, Default)]
pub(crate) struct LinkCache {
    /// Every link name reported by the kernel in this dump, regardless
    /// of link kind. Managed-netdev status and lifecycle code use this
    /// to distinguish "bridge is absent" from "the desired bridge name
    /// is already occupied by a non-bridge link."
    pub all_link_names: crate::snapshot::LinkInventory,
    /// Bridges by name. Empty if no bridges exist on the host.
    pub bridges: HashMap<String, BridgeLink>,
    /// VXLAN links by name, including unattached links. Managed-netdev
    /// status uses this to classify desired VXLAN rows and stamped
    /// leftovers independently of bridge readiness.
    pub vxlan_links: HashMap<String, KernelVxlanLinkInfo>,
    /// VRF links by name. Managed-netdev status uses this to classify desired
    /// VRF rows and stamped leftovers independently of IP-VRF readiness.
    pub vrfs: HashMap<String, KernelVrfLinkInfo>,
    /// VXLAN ifindex -> EVPN VNI back-reference. Populated alongside
    /// the bridge inventory so the FDB dump can derive the VNI of an
    /// FDB entry from `msg.header.ifindex` (which is the *VXLAN*
    /// ifindex for bridge FDB entries, not the bridge itself).
    pub vxlan_ifindex_to_vni: HashMap<u32, u32>,
    /// Collect-metadata VXLAN ifindexes. These do not imply one VNI per
    /// ifindex; FDB parsing uses an explicit `NDA_VNI` / `NDA_SRC_VNI`
    /// attribute for rows on these ports.
    pub svd_vxlan_ifindexes: HashSet<u32>,
    /// **Non-VXLAN** bridge port ifindex -> VNI of the bridge it is
    /// enslaved to, without the ports of a bridge other than the one
    /// configured for that VNI. Used by the
    /// `RTNLGRP_NEIGH` subscriber to classify a local-MAC observation
    /// (bridge fdb on a real port) into the right `EvpnInstanceId`.
    /// VXLAN ports are intentionally excluded — those carry remote
    /// MACs reached via VXLAN, not local kernel learns.
    pub bridge_port_to_vni: HashMap<u32, u32>,
    /// Configured `(bridge_name, bridge_vlan) -> VNI` bindings used to
    /// rebuild the VLAN-aware local-MAC attribution maps after a fresh
    /// link dump. `None` means the config attempted an ambiguous duplicate
    /// binding and must fail closed for observation purposes.
    pub local_mac_vlan_bindings: HashMap<(String, u16), Option<u32>>,
    /// Bridge configured for a VNI, and whether the instance names a VLAN on
    /// it. A VNI without a configured bridge has no entry, and any bridge
    /// counts.
    pub(crate) configured_bridges: HashMap<u32, std::sync::Arc<HostBinding>>,
    /// VLAN-aware non-VXLAN bridge-port attribution:
    /// `(port_ifindex, bridge_vlan) -> VNI`. Populated only from
    /// configured `bridge_vlan` instances whose observed topology has
    /// exactly one matching VXLAN member carrying the same VLAN.
    pub bridge_port_vlan_to_vni: HashMap<(u32, u16), u32>,
    /// Non-VXLAN bridge ports on bridges with at least one configured
    /// `bridge_vlan` binding. These ports must never fall back to legacy
    /// ifindex-only classification; if the VLAN-specific map has no entry,
    /// observation fails closed.
    pub bridge_ports_requiring_vlan_attribution: HashSet<u32>,
    /// Observed VLAN upper devices keyed by `(lower_bridge_ifindex, VLAN)`.
    /// `None` means duplicate uppers were observed for the same lower/VLAN
    /// pair, so MAC+IP attribution must fail closed for that pair.
    pub(crate) vlan_upper_links: HashMap<(u32, u16), Option<u32>>,
    /// Named VLAN upper links observed in this dump. Managed-netdev status
    /// and lifecycle use this wider shape; MAC+IP attribution keeps using the
    /// compact `(lower_ifindex, vlan) -> ifindex` map above.
    pub vlan_upper_link_infos: HashMap<String, KernelVlanUpperLinkInfo>,
    /// `AF_INET` / `AF_INET6` neighbour attribution for VLAN upper devices:
    /// `vlan_upper_ifindex -> VNI`. Populated only after the configured
    /// `bridge_vlan` binding and observed bridge/VXLAN VLAN membership agree.
    pub ip_neighbour_vlan_upper_to_vni: HashMap<u32, u32>,
    /// VLAN-aware VXLAN-port attribution for remote-takeover echoes:
    /// `(vxlan_ifindex, bridge_vlan) -> VNI`. This prevents a remote row
    /// in one bridge VLAN from withdrawing a local claim in another VNI.
    pub vxlan_port_vlan_to_vni: HashMap<(u32, u16), u32>,
    /// VXLAN ports on bridges with at least one configured `bridge_vlan`
    /// binding. Mirrors `bridge_ports_requiring_vlan_attribution` for
    /// remote-takeover echo classification.
    pub vxlan_ports_requiring_vlan_attribution: HashSet<u32>,
    /// Non-VXLAN ports of **any** known bridge, by link name, with
    /// the observed `IFLA_BRPORT_STATE` from the port's
    /// `IFLA_INFO_PORT_DATA` slave info. Unlike `bridge_port_to_vni`
    /// this map does NOT require the bridge to have a resolved VNI —
    /// the AC-gate resolver must find a bound AC even while the
    /// bridge topology is otherwise `NotReady` (e.g. mid-bring-up),
    /// so a non-DF port is never silently left forwarding.
    pub bridge_ports_by_name: HashMap<String, crate::snapshot::KernelBridgePortInfo>,
    /// Deletion guard: slaves of each master, plus local uppers on bridges.
    /// Uppers are not bridge ports and must not enter MAC attribution.
    pub master_slaves_by_name: std::sync::Arc<HashMap<String, Vec<String>>>,
    /// `None` when the optional `AF_BRIDGE` VLAN/tunnel extension dump
    /// completed; `Some(error)` when it failed or, for a pass inventory,
    /// left out a VLAN-aware bridge or its port. Legacy topology checks
    /// never read VLAN rows, so a kernel that refuses the extension
    /// mask keeps working. A bound VLAN-aware (ADR-0089) or SVD
    /// instance's readiness does depend on them, so the probe treats
    /// this as unknown evidence rather than an empty VLAN setup.
    pub vlan_inventory_error: Option<String>,
    /// Links whose VLAN row the last list lacked, so that an older one
    /// stands in. It can prove that a VLAN is there, not that it is
    /// missing.
    pub older_vlan_rows: HashSet<u32>,
    /// `true` when the final link dump still carried `NLM_F_DUMP_INTR`.
    pub link_dump_interrupted: bool,
}

/// Kernel target for programming one remote-MAC FDB row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FdbVxlanTarget {
    /// VXLAN device ifindex to use as `ndm_ifindex`.
    pub ifindex: u32,
    /// Explicit `NDA_SRC_VNI` required by collect-metadata / SVD
    /// VXLAN devices. `None` means a traditional fixed-VNI VXLAN
    /// device where the ifindex itself identifies the VNI.
    pub source_vni: Option<EvpnInstanceId>,
    /// Observed VXLAN learning state for the CVE-2025-39851 guard.
    pub learning_disabled: Option<bool>,
    /// Ifindex of the bridge the VXLAN was enslaved to in the cache;
    /// [`confirm_fdb_vxlan_target`] requires the live device to still be
    /// enslaved to it, because the write carries the bridge-master flag.
    pub bridge_ifindex: u32,
    /// For an SVD target, the bridge VLAN whose tunnel mapping selected
    /// it; [`confirm_fdb_vxlan_target`] re-checks the mapping.
    pub svd_binding: Option<SvdBinding>,
}

/// The bridge VLAN through which an SVD VXLAN was selected for a VNI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SvdBinding {
    /// Bridge VLAN mapped to the VNI by the port's VLAN tunnel row.
    pub bridge_vlan: u16,
}

fn find_unique_vxlan_for_vni(
    cache: &LinkCache,
    vni: EvpnInstanceId,
) -> Result<Option<(&KernelVxlanInfo, u32)>, DataplaneError> {
    let raw = vni.as_u32();
    let mut found = None;
    let mut found_bridge = None;

    for bridge in cache.bridges.values() {
        if bridge.vxlan_ports.is_empty() {
            if let Some(vxlan) = bridge.vxlan.as_ref().filter(|vxlan| vxlan.vni == raw) {
                record_vxlan_match(&mut found, vxlan, vni)?;
                found_bridge.get_or_insert(bridge.ifindex);
            }
            continue;
        }
        for vxlan in bridge.vxlan_ports.iter().filter(|vxlan| vxlan.vni == raw) {
            record_vxlan_match(&mut found, vxlan, vni)?;
            found_bridge.get_or_insert(bridge.ifindex);
        }
    }

    if found.is_some_and(|port| port.local_ip.is_unspecified()) {
        return Err(DataplaneError::InvalidArgument(format!(
            "fixed VXLAN port for VNI {vni} has no local address"
        )));
    }
    Ok(found.zip(found_bridge))
}

/// Resolve the kernel FDB programming target for `vni`.
///
/// Traditional fixed-VNI VXLAN devices are selected by their configured
/// VNI. SVD / collect-metadata VXLAN devices are selected only through
/// explicit `bridge_vlan` configuration plus bridge VLAN tunnel
/// inventory. If both shapes match, or if multiple SVD ports match, the
/// topology is ambiguous and programming fails closed.
pub(crate) fn unique_fdb_vxlan_target_for_vni(
    cache: &LinkCache,
    vni: EvpnInstanceId,
) -> Result<FdbVxlanTarget, DataplaneError> {
    let fixed = find_unique_vxlan_for_vni(cache, vni)?;
    let svd = find_unique_svd_vxlan_target_for_vni(cache, vni)?;

    match (fixed, svd) {
        (
            Some((fixed, _)),
            Some(SvdVxlanTarget {
                ifindex: svd_ifindex,
                ..
            }),
        ) if fixed.ifindex != svd_ifindex => Err(DataplaneError::InvalidArgument(format!(
            "ambiguous VXLAN target for VNI {vni}: fixed-VNI ifindex {} and SVD ifindex {svd_ifindex} both match",
            fixed.ifindex
        ))),
        (Some((fixed, bridge_ifindex)), _) => Ok(FdbVxlanTarget {
            ifindex: fixed.ifindex,
            source_vni: None,
            learning_disabled: fixed.learning_disabled,
            bridge_ifindex,
            svd_binding: None,
        }),
        (None, Some(svd)) => Ok(FdbVxlanTarget {
            ifindex: svd.ifindex,
            source_vni: Some(vni),
            learning_disabled: svd.learning_disabled,
            bridge_ifindex: svd.bridge_ifindex,
            svd_binding: Some(svd.binding),
        }),
        (None, None) => Err(DataplaneError::LinkNotFound {
            name: format!("VXLAN target for VNI {vni}"),
        }),
    }
}

/// Re-read the target VXLAN from the kernel before an FDB write.
///
/// The target comes from the link cache taken at the start of the
/// reconcile pass. If that VXLAN was deleted and its ifindex recycled by
/// another device in between, writing to the cached ifindex would put
/// the row for `vni` on the wrong device. One `RTM_GETLINK` by index
/// confirms the ifindex still names a VXLAN of the cached shape: the
/// same learning state, and the same fixed VNI or collect-metadata for an
/// SVD target. An SVD target
/// must also still be enslaved to the same bridge, and that bridge's VLAN
/// tunnel inventory must still map its bridge VLAN to `vni` on this port.
/// A metadata VXLAN that merely reuses the ifindex carries no such
/// binding. Otherwise the op fails transiently and retries after the next
/// dump.
pub(crate) async fn confirm_fdb_vxlan_target(
    fdb_request: &mut super::request::FdbRequest,
    target: FdbVxlanTarget,
    vni: EvpnInstanceId,
    deadline: tokio::time::Instant,
) -> Result<(), DataplaneError> {
    let stale = |detail: &str| {
        DataplaneError::Other(format!(
            "VXLAN target ifindex {} for VNI {vni} changed since the last link dump \
             ({detail}); retrying after the next dump",
            target.ifindex
        ))
    };
    let Some(msg) = fdb_request.lookup_link(target.ifindex, deadline).await? else {
        return Err(stale("link gone"));
    };
    let (kind, name) = link_kind_and_name(&msg);
    if kind != Some(InfoKind::Vxlan) {
        return Err(stale("no longer a VXLAN device"));
    }
    let parsed = parse_vxlan_link(&msg, name.unwrap_or_default());
    let live = parsed.info;
    // The CVE-2025-39851 FDB-NHG guard reads the cached learning state, so
    // a replacement whose learning state differs must not pass as the
    // cached device.
    if live.learning_disabled != target.learning_disabled {
        return Err(stale("learning state changed"));
    }
    if parsed.master != Some(target.bridge_ifindex) {
        return Err(stale("no longer enslaved to the cached bridge"));
    }
    let Some(binding) = target.svd_binding else {
        return if !live.collect_metadata && live.vni == Some(vni.as_u32()) {
            Ok(())
        } else {
            Err(stale("now a different VXLAN"))
        };
    };
    if !live.collect_metadata {
        return Err(stale("no longer a collect-metadata VXLAN"));
    }
    // Read only this port's VLAN database: the AF_BRIDGE link dump would
    // return every port in the namespace on each row written.
    let Ok(entries) = tokio::time::timeout_at(
        deadline,
        super::vlan_tunnel::dump_port_vlans(target.ifindex),
    )
    .await
    else {
        return Err(DataplaneError::Unanswered(format!(
            "VXLAN target VLAN database read for ifindex {} did not finish before its deadline; \
             retrying after the next link dump",
            target.ifindex
        )));
    };
    let entries = entries?;
    if super::vlan_tunnel::entries_map_vlan_to_tunnel(&entries, binding.bridge_vlan, vni.as_u32()) {
        Ok(())
    } else {
        Err(stale(
            "bridge VLAN tunnel no longer maps the VNI on this port",
        ))
    }
}

fn record_vxlan_match<'a>(
    found: &mut Option<&'a KernelVxlanInfo>,
    candidate: &'a KernelVxlanInfo,
    vni: EvpnInstanceId,
) -> Result<(), DataplaneError> {
    match *found {
        None => {
            *found = Some(candidate);
            Ok(())
        }
        Some(existing) if existing.ifindex == candidate.ifindex => Ok(()),
        Some(existing) => Err(DataplaneError::InvalidArgument(format!(
            "ambiguous VXLAN port for VNI {vni}: ifindexes {} and {} both match",
            existing.ifindex, candidate.ifindex
        ))),
    }
}

#[derive(Debug, Clone, Copy)]
struct SvdVxlanTarget {
    ifindex: u32,
    learning_disabled: Option<bool>,
    bridge_ifindex: u32,
    binding: SvdBinding,
}

fn find_unique_svd_vxlan_target_for_vni(
    cache: &LinkCache,
    vni: EvpnInstanceId,
) -> Result<Option<SvdVxlanTarget>, DataplaneError> {
    let raw = vni.as_u32();
    let mut found = None;
    for ((bridge_name, bridge_vlan), bound_vni) in &cache.local_mac_vlan_bindings {
        if *bound_vni != Some(raw) {
            continue;
        }
        let Some(bridge) = cache.bridges.get(bridge_name) else {
            continue;
        };
        if !bridge.vlan_filtering || !vlan_rows_contain(&bridge.vlans, *bridge_vlan) {
            continue;
        }
        for svd in matching_svd_vxlan_ports(bridge, *bridge_vlan, raw) {
            let candidate = SvdVxlanTarget {
                ifindex: svd.ifindex,
                learning_disabled: svd.learning_disabled,
                bridge_ifindex: bridge.ifindex,
                binding: SvdBinding {
                    bridge_vlan: *bridge_vlan,
                },
            };
            record_svd_match(&mut found, candidate, vni)?;
        }
    }
    Ok(found)
}

fn record_svd_match(
    found: &mut Option<SvdVxlanTarget>,
    candidate: SvdVxlanTarget,
    vni: EvpnInstanceId,
) -> Result<(), DataplaneError> {
    match *found {
        None => {
            *found = Some(candidate);
            Ok(())
        }
        Some(existing) if existing.ifindex == candidate.ifindex => Ok(()),
        Some(existing) => Err(DataplaneError::InvalidArgument(format!(
            "ambiguous SVD VXLAN target for VNI {vni}: ifindexes {} and {} both match",
            existing.ifindex, candidate.ifindex
        ))),
    }
}

/// SVD / collect-metadata VXLAN ports whose bridge VLAN tunnel
/// inventory maps `bridge_vlan` to `want_vni`.
pub(crate) fn matching_svd_vxlan_ports(
    bridge: &BridgeLink,
    bridge_vlan: u16,
    want_vni: u32,
) -> Vec<&KernelSvdVxlanInfo> {
    bridge
        .svd_vxlan_ports
        .iter()
        .filter(|svd| {
            bridge
                .port_vlan_inventory
                .iter()
                .any(|row| svd_inventory_matches(row, svd, bridge_vlan, want_vni))
        })
        .collect()
}

/// Return whether one bridge-member VLAN row proves that `svd`
/// carries `bridge_vlan` with tunnel ID / VNI `want_vni`.
pub(crate) fn svd_inventory_matches(
    row: &KernelBridgePortVlanInfo,
    svd: &KernelSvdVxlanInfo,
    bridge_vlan: u16,
    want_vni: u32,
) -> bool {
    row.is_vxlan
        && row.ifindex == svd.ifindex
        && vlan_rows_contain(&row.vlans, bridge_vlan)
        && crate::snapshot::svd_tunnel_binding_matches(&row.vlan_tunnels, bridge_vlan, want_vni)
}

impl LinkCache {
    /// Bridge ifindex that holds `port` in this inventory.
    ///
    /// Used by the unscoped FDB guard to enumerate the live VLAN
    /// membership of every port on the bridge whose rows can be
    /// attributed to the programmed VNI.
    pub(crate) fn bridge_for_port(&self, port: u32) -> Option<u32> {
        self.bridges
            .values()
            .find(|bridge| {
                bridge.ce_port_ifindexes.contains(&port)
                    || bridge
                        .port_vlan_inventory
                        .iter()
                        .any(|row| row.ifindex == port)
                    || bridge.vxlan_ports.iter().any(|vxlan| vxlan.ifindex == port)
                    || bridge
                        .svd_vxlan_ports
                        .iter()
                        .any(|vxlan| vxlan.ifindex == port)
                    || bridge
                        .vxlan
                        .as_ref()
                        .is_some_and(|vxlan| vxlan.ifindex == port)
            })
            .map(|bridge| bridge.ifindex)
    }

    /// Resolve `AF_INET` / `AF_INET6` neighbor `ifindex` to its EVPN VNI:
    /// validated VLAN upper first, else the configured non-filtering bridge.
    pub(super) fn ip_neighbour_vni(&self, ifindex: u32) -> Option<u32> {
        self.ip_neighbour_vlan_upper_to_vni
            .get(&ifindex)
            .copied()
            .or_else(|| {
                let mut bridges = self.bridges.iter();
                let (name, bridge) = bridges.find(|(_, bridge)| bridge.ifindex == ifindex)?;
                self.ip_bridge_vni(name, bridge)
            })
    }

    /// VNI whose IPs are in the neighbor entries of the bridge itself. The
    /// VNI alone does not decide: another bridge can carry it too.
    fn ip_bridge_vni(&self, name: &str, bridge: &BridgeLink) -> Option<u32> {
        let vni = bridge
            .vxlan
            .as_ref()
            .filter(|_| !bridge.vlan_filtering)?
            .vni;
        // With a configured VLAN, a VLAN interface holds the IPs instead.
        self.configured_bridges
            .get(&vni)
            .is_none_or(|binding| binding.bridge == name && binding.vlan.is_none())
            .then_some(vni)
    }

    /// Resolve a non-VXLAN bridge port to its EVPN VNI, honoring the
    /// instance's configured bridge. VLAN-aware ports keep their binding map.
    pub(super) fn bridge_port_vni(&self, ifindex: u32, vlan: Option<u16>) -> Option<u32> {
        if self
            .bridge_ports_requiring_vlan_attribution
            .contains(&ifindex)
        {
            return vlan.and_then(|vid| self.bridge_port_vlan_to_vni.get(&(ifindex, vid)).copied());
        }
        self.bridge_port_to_vni.get(&ifindex).copied()
    }

    /// Devices `(optional_bridge_name, ifindex)` holding `AF_INET`/`AF_INET6`
    /// neighbors for `instance`. Several bridges can have the VNI if the
    /// instance names none.
    pub(super) fn ip_neighbour_devices(
        &self,
        instance: &rustbgpd_evpn::EvpnInstance,
    ) -> Vec<(Option<&str>, u32)> {
        let vni = instance.id.as_u32();
        if instance.bridge_vlan.is_some() {
            let uppers = self.ip_neighbour_vlan_upper_to_vni.iter();
            return uppers
                .filter(|&(_, &mapped)| mapped == vni)
                .map(|(&ifindex, _)| (None, ifindex))
                .collect();
        }
        self.bridges
            .iter()
            .filter(|&(name, b)| {
                instance.bridge.as_ref().is_none_or(|own| own == name)
                    && !b.vlan_filtering
                    && b.vxlan.as_ref().is_some_and(|v| v.vni == vni)
            })
            .map(|(name, b)| (Some(name.as_str()), b.ifindex))
            .collect()
    }

    fn ip_neighbour_bridges(&self) -> std::collections::BTreeMap<u32, u32> {
        self.bridges
            .iter()
            .filter_map(|(name, bridge)| Some((bridge.ifindex, self.ip_bridge_vni(name, bridge)?)))
            .collect()
    }

    /// Whether both inventories assign every bridge FDB and IP neighbor row
    /// to the same VNI and role.
    pub(crate) fn attributes_hosts_like(&self, other: &Self) -> bool {
        self.configured_bridges == other.configured_bridges
            && self.bridge_port_to_vni == other.bridge_port_to_vni
            && self.bridge_port_vlan_to_vni == other.bridge_port_vlan_to_vni
            && self.bridge_ports_requiring_vlan_attribution
                == other.bridge_ports_requiring_vlan_attribution
            && self.vxlan_ifindex_to_vni == other.vxlan_ifindex_to_vni
            && self.vxlan_port_vlan_to_vni == other.vxlan_port_vlan_to_vni
            && self.vxlan_ports_requiring_vlan_attribution
                == other.vxlan_ports_requiring_vlan_attribution
            && self.ip_neighbour_vlan_upper_to_vni == other.ip_neighbour_vlan_upper_to_vni
            && self.ip_neighbour_bridges() == other.ip_neighbour_bridges()
    }

    /// Rebuild VLAN-aware local-MAC attribution from the configured EVPN
    /// instances. The raw link inventory is intentionally not enough:
    /// a Linux port may carry default or extra VLANs that rustbgpd did
    /// not bind to an L2VNI. Only explicit `bridge_vlan` config creates
    /// an observation map entry.
    pub(crate) fn bind_local_mac_vlan_attribution(&mut self, instances: &EvpnInstanceTable) {
        self.set_host_bindings(instances);
        self.rebuild_local_mac_vlan_attribution();
    }

    pub(super) fn set_host_bindings(&mut self, instances: &EvpnInstanceTable) {
        self.local_mac_vlan_bindings.clear();
        self.configured_bridges.clear();
        for inst in instances.iter() {
            if let Some(bridge) = &inst.bridge {
                self.configured_bridges.insert(
                    inst.id.as_u32(),
                    std::sync::Arc::new(HostBinding {
                        bridge: bridge.clone(),
                        vlan: inst.bridge_vlan,
                    }),
                );
            }
            let (Some(bridge), Some(bridge_vlan)) = (&inst.bridge, inst.bridge_vlan) else {
                continue;
            };
            insert_unique_binding(
                &mut self.local_mac_vlan_bindings,
                (bridge.clone(), bridge_vlan.as_u16()),
                inst.id.as_u32(),
            );
        }
    }

    /// The older VLAN row that alone keeps `vlan` on `bridge` from reaching
    /// a VXLAN port for `vni`. The VLAN can be back since that row was read.
    ///
    /// `None` if the VLAN does reach one, or if the last list or the links
    /// themselves already show that it doesn't. A port that isn't `usable`
    /// doesn't count.
    pub(super) fn older_row_hiding(
        &self,
        bridge: &BridgeLink,
        vlan: u16,
        vni: u32,
        usable: impl Fn(u32) -> bool,
    ) -> Option<String> {
        let older = |ifindex: &u32| self.older_vlan_rows.contains(ifindex);
        let on_bridge = vlan_rows_contain(&bridge.vlans, vlan);
        if !bridge.vlan_filtering || !(on_bridge || older(&bridge.ifindex)) {
            return None;
        }
        let fixed = bridge.vxlan_ports.iter().filter(|port| port.vni == vni);
        let fixed: Vec<u32> = fixed.map(|port| port.ifindex).collect();
        let mapped = matching_svd_vxlan_ports(bridge, vlan, vni);
        let port = match (fixed.as_slice(), mapped.as_slice()) {
            ([], []) => {
                let mut svd = bridge.svd_vxlan_ports.iter().map(|port| port.ifindex);
                Some(svd.find(|port| older(port) && usable(*port))?)
            }
            ([], [svd]) if usable(svd.ifindex) => None,
            ([port], []) if usable(*port) => {
                let mut rows = bridge.port_vlan_inventory.iter();
                let carries =
                    rows.any(|row| row.ifindex == *port && vlan_rows_contain(&row.vlans, vlan));
                if !carries && !older(port) {
                    return None;
                }
                (!carries).then_some(*port)
            }
            // Not usable, or several ports for one VNI: no row can settle that.
            _ => return None,
        };
        let ifindex = if on_bridge { port? } else { bridge.ifindex };
        Some(format!("the VLAN row for ifindex {ifindex} is out of date"))
    }

    /// Like [`older_row_hiding`](Self::older_row_hiding), for every
    /// configured binding. Without the binding, live local FDB rows would be
    /// left out.
    pub(super) fn older_row_hiding_a_binding(&self) -> Option<String> {
        self.local_mac_vlan_bindings
            .iter()
            .find_map(|((bridge, vlan), vni)| {
                self.older_row_hiding(self.bridges.get(bridge)?, *vlan, (*vni)?, |_| true)
            })
    }

    /// Carry the last configured bindings across a fresh link dump.
    pub(crate) fn inherit_local_mac_vlan_attribution_from(&mut self, previous: &Self) {
        self.local_mac_vlan_bindings
            .clone_from(&previous.local_mac_vlan_bindings);
        self.configured_bridges
            .clone_from(&previous.configured_bridges);
        self.rebuild_local_mac_vlan_attribution();
    }

    pub(super) fn rebuild_local_mac_vlan_attribution(&mut self) {
        let mut bridge_port_vlan_to_vni = HashMap::new();
        let mut vxlan_port_vlan_to_vni = HashMap::new();
        let mut ip_neighbour_vlan_upper_to_vni = HashMap::new();
        let mut bridge_ports_requiring_vlan_attribution = HashSet::new();
        let mut vxlan_ports_requiring_vlan_attribution = HashSet::new();
        let mut bridge_port_to_vni = HashMap::new();
        for (name, bridge) in &self.bridges {
            let Some(vxlan) = &bridge.vxlan else {
                continue;
            };
            if self
                .configured_bridges
                .get(&vxlan.vni)
                .is_some_and(|binding| binding.bridge != *name)
            {
                continue;
            }
            for port in &bridge.ce_port_ifindexes {
                bridge_port_to_vni.insert(*port, vxlan.vni);
            }
        }
        self.bridge_port_to_vni = bridge_port_to_vni;
        for ((bridge_name, vlan), vni) in &self.local_mac_vlan_bindings {
            let Some(bridge) = self.bridges.get(bridge_name) else {
                continue;
            };
            for port in &bridge.port_vlan_inventory {
                if port.is_vxlan {
                    vxlan_ports_requiring_vlan_attribution.insert(port.ifindex);
                } else {
                    bridge_ports_requiring_vlan_attribution.insert(port.ifindex);
                }
            }
            for ifindex in &bridge.ce_port_ifindexes {
                bridge_ports_requiring_vlan_attribution.insert(*ifindex);
            }
            for vxlan in &bridge.vxlan_ports {
                vxlan_ports_requiring_vlan_attribution.insert(vxlan.ifindex);
            }
            let Some(vni) = *vni else {
                continue;
            };
            if !bridge.vlan_filtering || !vlan_rows_contain(&bridge.vlans, *vlan) {
                continue;
            }
            let mut vxlan_ifindex = None;
            let matching_vxlan: Vec<_> = bridge
                .vxlan_ports
                .iter()
                .filter(|port| port.vni == vni)
                .collect();
            if let [vxlan] = matching_vxlan.as_slice()
                && let Some(vxlan_inventory) = bridge
                    .port_vlan_inventory
                    .iter()
                    .find(|row| row.is_vxlan && row.ifindex == vxlan.ifindex)
                && vlan_rows_contain(&vxlan_inventory.vlans, *vlan)
            {
                vxlan_ifindex = Some(vxlan.ifindex);
            }
            let matching_svd = matching_svd_vxlan_ports(bridge, *vlan, vni);
            if let [svd] = matching_svd.as_slice() {
                if vxlan_ifindex.is_some() {
                    continue;
                }
                vxlan_ifindex = Some(svd.ifindex);
            }
            let Some(vxlan_ifindex) = vxlan_ifindex else {
                continue;
            };
            vxlan_port_vlan_to_vni.insert((vxlan_ifindex, *vlan), vni);
            if let Some(Some(vlan_upper_ifindex)) =
                self.vlan_upper_links.get(&(bridge.ifindex, *vlan))
            {
                ip_neighbour_vlan_upper_to_vni.insert(*vlan_upper_ifindex, vni);
            }
            for row in &bridge.port_vlan_inventory {
                if row.is_vxlan || !vlan_rows_contain(&row.vlans, *vlan) {
                    continue;
                }
                bridge_port_vlan_to_vni.insert((row.ifindex, *vlan), vni);
            }
        }
        self.bridge_port_vlan_to_vni = bridge_port_vlan_to_vni;
        self.bridge_ports_requiring_vlan_attribution = bridge_ports_requiring_vlan_attribution;
        self.ip_neighbour_vlan_upper_to_vni = ip_neighbour_vlan_upper_to_vni;
        self.vxlan_port_vlan_to_vni = vxlan_port_vlan_to_vni;
        self.vxlan_ports_requiring_vlan_attribution = vxlan_ports_requiring_vlan_attribution;
    }
}

fn insert_unique_binding(
    bindings: &mut HashMap<(String, u16), Option<u32>>,
    key: (String, u16),
    vni: u32,
) {
    match bindings.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(Some(vni));
        }
        Entry::Occupied(mut entry) => {
            if *entry.get() != Some(vni) {
                entry.insert(None);
            }
        }
    }
}

fn insert_unique_ifindex_binding(
    bindings: &mut HashMap<(u32, u16), Option<u32>>,
    key: (u32, u16),
    ifindex: u32,
) {
    match bindings.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(Some(ifindex));
        }
        Entry::Occupied(mut entry) => {
            if *entry.get() != Some(ifindex) {
                entry.insert(None);
            }
        }
    }
}

type BridgeVlanInventory =
    HashMap<u32, (Vec<KernelBridgeVlanInfo>, Vec<KernelBridgeVlanTunnelInfo>)>;

#[derive(Default)]
struct LinkDumpState {
    bridges: HashMap<String, BridgeLink>,
    all_link_names: HashMap<String, crate::snapshot::LinkIdentity>,
    link_ifindex_to_name: HashMap<u32, String>,
    bridge_ifindex_to_name: HashMap<u32, String>,
    vrfs: HashMap<String, KernelVrfLinkInfo>,
    vxlan_ports: Vec<VxlanPort>,
    vxlan_links: HashMap<String, (KernelVxlanLinkInfo, Option<u32>)>,
    vlan_upper_links: HashMap<(u32, u16), Option<u32>>,
    vlan_upper_link_infos: HashMap<String, VlanUpperLink>,
    all_enslaved: Vec<EnslavedLink>,
    local_uppers: Vec<(u32, u32)>,
}

async fn dump_bridge_vlan_inventory_optional(
    handle: &Handle,
) -> (BridgeVlanInventory, Option<String>) {
    match read_link_list(handle, "bridge VLAN", bridge_vlan_query()).await {
        Ok(rows) => {
            let mut inventory = BridgeVlanInventory::default();
            for row in &rows {
                record_bridge_vlan_rows(row, &mut inventory);
            }
            (inventory, None)
        }
        Err(e) => {
            // Best-effort: a kernel that refuses the extension mask (or any
            // dump error) leaves us with no VLAN-aware substrate this pass.
            // Legacy topology checks never read it, but a bound VLAN-aware
            // instance's probe must not read the empty result as "the VLAN
            // does not exist" — the probe sees the error and treats the
            // verdict as unknown. Log so an unexpected refusal stays
            // diagnosable.
            tracing::debug!(error = %e, "bridge VLAN inventory dump unavailable; continuing without VLAN-aware substrate");
            (BridgeVlanInventory::default(), Some(e.to_string()))
        }
    }
}

/// Walk every netlink-reported link and build the inventory cache.
///
/// Two-pass: pass 1 captures bridges with their VLAN-filtering state;
/// pass 2 captures VXLAN ports and stitches them onto their master
/// bridge. Two passes are necessary because the link list is
/// kernel-ordered and a VXLAN port can appear before its master
/// bridge.
pub(crate) async fn dump_links(handle: &Handle) -> Result<LinkCache, DataplaneError> {
    let mut state = LinkDumpState::default();
    // The AF_BRIDGE filtered dump carries bridge VLAN/tunnel extension
    // rows, but on real kernels it is not a substitute for the normal
    // RTM_GETLINK walk: VXLAN InfoData/learning attributes can be absent
    // there. Keep this diagnostic substrate optional so a kernel that
    // refuses the extension mask does not break existing readiness; the
    // error rides along for the probe to judge whether it matters.
    let (vlan_inventory, vlan_inventory_error) = dump_bridge_vlan_inventory_optional(handle).await;

    for link in &read_links(handle).await? {
        record_link_message(link, &vlan_inventory, &mut state);
    }

    Ok(finish_link_dump(state, vlan_inventory_error))
}

/// How often one reader reads a list before it settles for a set the
/// kernel kept interrupting.
const LINK_READS: usize = 3;

/// Every link, for a reader that takes a missing one for removed.
///
/// When another link goes away during a dump, kernels before 6.9 can leave
/// a live one out, and flag the dump as interrupted. Such a list is read
/// again at once. A clean one decides alone. If none is clean, older lists
/// fill the gaps of the last one: waiting for a clean list could take
/// forever while links keep changing. A link removed in between can then
/// still be listed, and its event or the next read corrects that.
///
/// The connection behind `handle` must forward `NLMSG_DONE`.
///
/// # Errors
/// [`DataplaneError::Other`] when the kernel refuses a dump or does not
/// complete it in time.
pub async fn read_links(handle: &Handle) -> Result<Vec<LinkMessage>, DataplaneError> {
    read_link_list(handle, "link", LinkMessage::default()).await
}

/// Every link, for a reader that must not miss a live one: like
/// [`read_links`], but a list the kernel interrupted every time is an error.
/// All of its reads can leave out the same link, and no event follows for a
/// link that did not change.
///
/// # Errors
/// As for [`read_links`], and when no list was clean.
pub async fn read_every_link(handle: &Handle) -> Result<Vec<LinkMessage>, DataplaneError> {
    let query = RouteNetlinkMessage::GetLink(LinkMessage::default());
    read_list(handle, "link", query, link_row, None).await
}

async fn read_link_list(
    handle: &Handle,
    label: &str,
    query: LinkMessage,
) -> Result<Vec<LinkMessage>, DataplaneError> {
    let query = RouteNetlinkMessage::GetLink(query);
    read_list(handle, label, query, link_row, Some(fill_missing_links)).await
}

/// Every interface address, read like [`read_every_link`]: when an address
/// goes away during a dump, the kernel can leave out a live one.
///
/// # Errors
/// As for [`read_every_link`].
pub async fn read_addresses(handle: &Handle) -> Result<Vec<AddressMessage>, DataplaneError> {
    let query = RouteNetlinkMessage::GetAddress(AddressMessage::default());
    read_list(handle, "address", query, address_row, None).await
}

fn link_row(message: &RouteNetlinkMessage) -> Option<&LinkMessage> {
    match message {
        RouteNetlinkMessage::NewLink(link) => Some(link),
        _ => None,
    }
}

fn address_row(message: &RouteNetlinkMessage) -> Option<&AddressMessage> {
    match message {
        RouteNetlinkMessage::NewAddress(address) => Some(address),
        _ => None,
    }
}

/// Adds what only the earlier lists have to the newest one.
type Fill<T> = fn(&mut Vec<T>, Vec<T>);

/// Read one list up to [`LINK_READS`] times with one deadline. `fill` adds
/// what only the earlier lists have. Without it, the kernel interrupting every
/// read is an error.
async fn read_list<T: Clone>(
    handle: &Handle,
    label: &str,
    query: RouteNetlinkMessage,
    row: fn(&RouteNetlinkMessage) -> Option<&T>,
    fill: Option<Fill<T>>,
) -> Result<Vec<T>, DataplaneError> {
    let deadline = tokio::time::Instant::now() + super::request::DUMP_TIMEOUT;
    let mut older = Vec::new();
    let mut reads = 1;
    loop {
        let (mut rows, mut interrupted) = (Vec::new(), false);
        tokio::time::timeout_at(
            deadline,
            collect_dump_message(
                handle,
                label,
                query.clone().into(),
                |message| row(message).is_some(),
                Some(&mut interrupted),
                &mut rows,
                |message, rows| rows.extend(row(message).cloned()),
            ),
        )
        .await
        .map_err(|_| DataplaneError::Other(format!("{label} dump timed out")))?
        .map_err(|error| DataplaneError::Other(error.to_string()))?;
        if !interrupted {
            return Ok(rows);
        }
        if let Some(fill) = fill {
            fill(&mut rows, older);
        }
        if reads == LINK_READS {
            tracing::debug!(label, reads, "kernel list kept changing");
            return if fill.is_some() {
                Ok(rows)
            } else {
                Err(DataplaneError::Other(format!(
                    "kernel interrupted {reads} {label} dumps in a row"
                )))
            };
        }
        reads += 1;
        older = rows;
    }
}

/// Ask for the VLANs of every bridge port.
fn bridge_vlan_query() -> LinkMessage {
    let mut query = LinkMessage::default();
    query.header.interface_family = AddressFamily::Bridge;
    query.attributes = vec![LinkAttribute::ExtMask(vec![
        LinkExtentMask::BrvlanCompressed,
    ])];
    query
}

/// Link inventory for one reconcile pass, read on the request socket with
/// one deadline.
///
/// When another link goes away during a dump, the kernel can leave a live
/// one out. It flags that for the link dump, though recent kernels also
/// raise the flag when nothing was lost. It never flags it for the bridge
/// VLAN dump. So an interrupted or incomplete pair is read again at once.
/// A clean, complete pair decides alone.
///
/// If no pair is clean, older reads fill the gaps of the last one. A link
/// that no link list shows but every VLAN list names was lost, which is an
/// error; without those VLAN rows it counts as gone. Waiting for a clean
/// read instead would stall every update while links keep changing.
///
/// A VLAN list that is still incomplete, or that the kernel refused, is
/// reported as `vlan_inventory_error`, as in [`dump_links`]. An older row
/// fills a gap, but doesn't show that a VLAN is missing: see
/// [`LinkCache::older_row_hiding`]. Without any row, a bridge or VXLAN port
/// always counts as a gap. Any other port counts only if the last link list
/// and an older one show it. Otherwise it came or went between two lists.
pub(super) async fn dump_pass_links(
    request: &mut super::request::FdbRequest,
) -> Result<LinkCache, DataplaneError> {
    let deadline = tokio::time::Instant::now() + super::request::DUMP_TIMEOUT;
    let mut older_vlans = BridgeVlanInventory::default();
    let mut older_links: Vec<LinkMessage> = Vec::new();
    // Links that every VLAN list so far names.
    let mut always_listed: Option<HashSet<u32>> = None;
    let mut reads = 1;
    loop {
        let (mut rows, mut interrupted) = (Vec::new(), false);
        let refused = match request
            .dump_links(
                "bridge VLAN",
                bridge_vlan_query(),
                deadline,
                &mut interrupted,
                &mut rows,
            )
            .await
        {
            Ok(()) => None,
            Err(err @ DataplaneError::Unconfirmed(_)) => return Err(err),
            Err(err) => Some(err),
        };
        let mut vlans = BridgeVlanInventory::default();
        let mut listed = HashSet::new();
        if refused.is_none() {
            for row in &rows {
                record_bridge_vlan_rows(row, &mut vlans);
            }
            listed = vlans.keys().copied().collect();
            always_listed = Some(match always_listed {
                Some(before) => &before & &listed,
                None => listed.clone(),
            });
            for (ifindex, row) in older_vlans {
                vlans.entry(ifindex).or_insert(row);
            }
        }

        let mut links = Vec::new();
        request
            .dump_links(
                "link",
                LinkMessage::default(),
                deadline,
                &mut interrupted,
                &mut links,
            )
            .await
            .map_err(preserve_unconfirmed)?;
        let last = reads == LINK_READS;
        let known: HashSet<u32> = older_links.iter().map(|link| link.header.index).collect();
        let newest: HashSet<u32> = links.iter().map(|link| link.header.index).collect();
        if interrupted {
            fill_missing_links(&mut links, older_links);
        }

        let mut state = LinkDumpState::default();
        for link in &links {
            record_link_message(link, &vlans, &mut state);
        }
        let vlan_gap = match &refused {
            Some(error) => Some(error.to_string()),
            None => missing_vlan_row(&state, &listed, |ifindex, other_port| {
                let stayed = known.contains(&ifindex) && newest.contains(&ifindex);
                !last || !vlans.contains_key(&ifindex) && (stayed || !other_port)
            }),
        };
        let complete = !interrupted && (refused.is_some() || vlan_gap.is_none());
        if complete || last {
            if interrupted || vlan_gap.is_some() {
                tracing::debug!(
                    reads,
                    interrupted,
                    ?vlan_gap,
                    "kernel link lists kept changing"
                );
            }
            // Every VLAN list names it, so it was lost, not removed.
            if interrupted
                && let Some(lost) = always_listed
                    .iter()
                    .flatten()
                    .find(|&ifindex| !known.contains(ifindex) && !newest.contains(ifindex))
            {
                return Err(DataplaneError::Other(format!(
                    "{reads} interrupted link dumps in a row left out ifindex {lost}"
                )));
            }
            let older = vlans.into_keys().filter(|link| !listed.contains(link));
            let older_vlan_rows = older.collect();
            return Ok(LinkCache {
                older_vlan_rows,
                link_dump_interrupted: interrupted,
                ..finish_link_dump(state, vlan_gap)
            });
        }
        reads += 1;
        older_vlans = vlans;
        older_links = links;
    }
}

/// Add the links of an earlier read that the newest one lacks. A name that
/// moved to a new link belongs to the newest.
fn fill_missing_links(newest: &mut Vec<LinkMessage>, older: Vec<LinkMessage>) {
    let seen: HashSet<u32> = newest.iter().map(|link| link.header.index).collect();
    let names: HashSet<String> = newest
        .iter()
        .filter_map(|link| link_kind_and_name(link).1)
        .collect();
    newest.extend(older.into_iter().filter(|link| {
        !seen.contains(&link.header.index)
            && link_kind_and_name(link)
                .1
                .is_none_or(|name| !names.contains(&name))
    }));
}

/// A bridge with VLAN filtering, or one of its ports, that the link dump
/// lists but the bridge VLAN dump does not.
///
/// The kernel sends a row for each of them, with or without VLANs, but can
/// leave one out when another link goes away during the dump, and doesn't
/// flag that. Reading the gap as "no VLANs" would withdraw live MACs.
///
/// `counts` decides about a missing row. Its second argument is false for a
/// bridge or a VXLAN port.
fn missing_vlan_row(
    state: &LinkDumpState,
    listed: &HashSet<u32>,
    counts: impl Fn(u32, bool) -> bool,
) -> Option<String> {
    let filtering: HashSet<u32> = state
        .bridges
        .values()
        .filter(|bridge| bridge.vlan_filtering)
        .map(|bridge| bridge.ifindex)
        .collect();
    let ports = state
        .all_enslaved
        .iter()
        .filter(|link| filtering.contains(&link.master))
        .map(|link| (link.ifindex, !link.is_vxlan));
    filtering
        .iter()
        .map(|&ifindex| (ifindex, false))
        .chain(ports)
        .find(|&(ifindex, other_port)| !listed.contains(&ifindex) && counts(ifindex, other_port))
        .map(|(ifindex, _)| format!("the bridge VLAN dump has no row for ifindex {ifindex}"))
}

/// A missed port in a truncated dump could let DELLINK detach operator
/// interfaces. Require a clean DONE before authorizing a bridge removal.
/// The ordinary link dump includes both `IFLA_MASTER` and VLAN `IFLA_LINK`;
/// no `AF_BRIDGE` extension dump is needed.
pub(super) async fn bridge_reap_inventory(
    request: &mut super::request::FdbRequest,
) -> Result<LinkCache, DataplaneError> {
    let mut state = LinkDumpState::default();
    let vlans = BridgeVlanInventory::default();
    request
        .dump(
            "bridge reap links",
            RouteNetlinkMessage::GetLink(LinkMessage::default()).into(),
            |row| matches!(row, RouteNetlinkMessage::NewLink(_)),
            tokio::time::Instant::now() + super::request::DUMP_TIMEOUT,
            &mut state,
            |row, state| {
                if let RouteNetlinkMessage::NewLink(msg) = row {
                    record_link_message(msg, &vlans, state);
                }
            },
        )
        .await
        .map_err(preserve_unconfirmed)?;
    Ok(finish_link_dump(state, None))
}

fn preserve_unconfirmed(err: DataplaneError) -> DataplaneError {
    if matches!(err, DataplaneError::Unconfirmed(_)) {
        err
    } else {
        DataplaneError::Other(err.to_string())
    }
}

#[cfg(feature = "fuzz-support")]
pub(super) fn fuzz_build_link_cache(links: &[LinkMessage], vlan_rows: &[LinkMessage]) -> LinkCache {
    let mut vlans = BridgeVlanInventory::default();
    for msg in vlan_rows {
        record_bridge_vlan_rows(msg, &mut vlans);
    }
    let mut state = LinkDumpState::default();
    for msg in links {
        record_link_message(msg, &vlans, &mut state);
    }
    finish_link_dump(state, None)
}

fn finish_link_dump(state: LinkDumpState, vlan_inventory_error: Option<String>) -> LinkCache {
    let LinkDumpState {
        mut bridges,
        all_link_names,
        link_ifindex_to_name,
        bridge_ifindex_to_name,
        vrfs,
        vxlan_ports,
        vxlan_links,
        vlan_upper_links,
        vlan_upper_link_infos,
        all_enslaved,
        local_uppers,
    } = state;

    let (vxlan_ifindex_to_vni, svd_vxlan_ifindexes) =
        attach_vxlan_ports(vxlan_ports, &bridge_ifindex_to_name, &mut bridges);
    let vxlan_links =
        attach_vxlan_link_status(vxlan_links, &bridge_ifindex_to_name, &link_ifindex_to_name);
    let vlan_upper_link_infos =
        attach_vlan_upper_link_status(vlan_upper_link_infos, &bridge_ifindex_to_name);

    let master_slaves_by_name = index_master_slaves(
        &all_enslaved,
        &link_ifindex_to_name,
        &bridge_ifindex_to_name,
        local_uppers,
    );
    let bridge_ports_by_name =
        index_bridge_ports(&all_enslaved, &bridge_ifindex_to_name, &mut bridges);

    let mut cache = LinkCache {
        all_link_names: all_link_names.into(),
        bridges,
        vxlan_links,
        vrfs,
        vxlan_ifindex_to_vni,
        svd_vxlan_ifindexes,
        bridge_port_to_vni: HashMap::new(),
        local_mac_vlan_bindings: HashMap::new(),
        configured_bridges: HashMap::new(),
        bridge_port_vlan_to_vni: HashMap::new(),
        bridge_ports_requiring_vlan_attribution: HashSet::new(),
        vlan_upper_links,
        vlan_upper_link_infos,
        ip_neighbour_vlan_upper_to_vni: HashMap::new(),
        vxlan_port_vlan_to_vni: HashMap::new(),
        vxlan_ports_requiring_vlan_attribution: HashSet::new(),
        bridge_ports_by_name,
        master_slaves_by_name: master_slaves_by_name.into(),
        vlan_inventory_error,
        older_vlan_rows: HashSet::new(),
        link_dump_interrupted: false,
    };
    cache.rebuild_local_mac_vlan_attribution();
    cache
}

fn record_link_message(
    msg: &LinkMessage,
    vlan_inventory: &BridgeVlanInventory,
    state: &mut LinkDumpState,
) {
    let (kind, name) = link_kind_and_name(msg);
    if let Some(name) = &name {
        state.all_link_names.insert(
            name.clone(),
            crate::snapshot::LinkIdentity::Kernel(msg.header.index, kind.clone()),
        );
        state
            .link_ifindex_to_name
            .insert(msg.header.index, name.clone());
    }

    let (bridge_vlans, vlan_tunnels) = vlan_inventory
        .get(&msg.header.index)
        .cloned()
        .unwrap_or_else(|| extract_bridge_vlan_inventory(msg));
    let ifindex = msg.header.index;
    if let Some(lower) = local_lower_ifindex(msg) {
        state.local_uppers.push((lower, ifindex));
    }
    if let Some(master) = extract_controller(msg) {
        state.all_enslaved.push(EnslavedLink {
            ifindex,
            master,
            is_vxlan: matches!(&kind, Some(InfoKind::Vxlan)),
            name: name.clone(),
            brport_state: extract_bridge_port_state(msg),
            brport_flood_flags: extract_bridge_port_flood_flags(msg),
            vlans: bridge_vlans.clone(),
            vlan_tunnels: vlan_tunnels.clone(),
        });
    }

    match kind {
        Some(InfoKind::Bridge) => {
            if let Some(name) = name {
                record_bridge_link(
                    msg,
                    name,
                    bridge_vlans,
                    vlan_tunnels,
                    &mut state.bridges,
                    &mut state.bridge_ifindex_to_name,
                );
            }
        }
        Some(InfoKind::Vxlan) => {
            if let Some(name) = name {
                record_named_vxlan_link(msg, name, &mut state.vxlan_ports, &mut state.vxlan_links);
            } else if let Some(port) = parse_vxlan_port(msg) {
                state.vxlan_ports.push(port);
            }
        }
        Some(InfoKind::Vrf) => {
            if let Some(name) = name {
                state.vrfs.insert(name.clone(), parse_vrf_link(msg, name));
            }
        }
        Some(InfoKind::Vlan) => {
            record_vlan_upper_link(
                msg,
                &mut state.vlan_upper_links,
                &mut state.vlan_upper_link_infos,
            );
        }
        _ => {}
    }
}

fn record_bridge_link(
    msg: &LinkMessage,
    name: String,
    bridge_vlans: Vec<KernelBridgeVlanInfo>,
    vlan_tunnels: Vec<KernelBridgeVlanTunnelInfo>,
    bridges: &mut HashMap<String, BridgeLink>,
    bridge_ifindex_to_name: &mut HashMap<u32, String>,
) {
    let ifindex = msg.header.index;
    bridges.insert(
        name.clone(),
        BridgeLink {
            ifindex,
            up: msg.header.flags.contains(LinkFlags::Up),
            mac: extract_link_mac(msg),
            altnames: extract_altnames(msg),
            vlan_filtering: bridge_vlan_filtering(msg),
            vxlan: None,
            vxlan_ports: Vec::new(),
            svd_vxlan_ports: Vec::new(),
            vxlan_attach_count: 0,
            ce_port_ifindexes: Vec::new(),
            port_ifindexes: Vec::new(),
            vlans: bridge_vlans,
            vlan_tunnels,
            port_vlan_inventory: Vec::new(),
        },
    );
    bridge_ifindex_to_name.insert(ifindex, name);
}

fn record_named_vxlan_link(
    msg: &LinkMessage,
    name: String,
    vxlan_ports: &mut Vec<VxlanPort>,
    vxlan_links: &mut HashMap<String, (KernelVxlanLinkInfo, Option<u32>)>,
) {
    let parsed = parse_vxlan_link(msg, name);
    if let Some(port) = parsed_vxlan_to_port(&parsed) {
        vxlan_ports.push(port);
    }
    vxlan_links.insert(parsed.info.name.clone(), (parsed.info, parsed.master));
}

fn record_vlan_upper_link(
    msg: &LinkMessage,
    vlan_upper_links: &mut HashMap<(u32, u16), Option<u32>>,
    vlan_upper_link_infos: &mut HashMap<String, VlanUpperLink>,
) {
    if let Some(upper) = parse_vlan_upper_link(msg) {
        if let Some(lower) = upper.lower_ifindex {
            insert_unique_ifindex_binding(vlan_upper_links, (lower, upper.vlan), upper.ifindex);
        }
        vlan_upper_link_infos.insert(upper.name.clone(), upper);
    }
}

fn attach_vlan_upper_link_status(
    vlan_upper_links: HashMap<String, VlanUpperLink>,
    bridge_ifindex_to_name: &HashMap<u32, String>,
) -> HashMap<String, KernelVlanUpperLinkInfo> {
    vlan_upper_links
        .into_iter()
        .map(|(name, link)| {
            let bridge = link
                .lower_ifindex
                .and_then(|idx| bridge_ifindex_to_name.get(&idx))
                .cloned();
            (
                name.clone(),
                KernelVlanUpperLinkInfo {
                    ifindex: link.ifindex,
                    name,
                    altnames: link.altnames,
                    up: link.up,
                    bridge,
                    lower_ifindex: link.lower_ifindex,
                    vlan: Some(link.vlan),
                },
            )
        })
        .collect()
}

fn attach_vxlan_link_status(
    vxlan_links: HashMap<String, (KernelVxlanLinkInfo, Option<u32>)>,
    bridge_ifindex_to_name: &HashMap<u32, String>,
    link_ifindex_to_name: &HashMap<u32, String>,
) -> HashMap<String, KernelVxlanLinkInfo> {
    vxlan_links
        .into_iter()
        .map(|(name, (mut link, master))| {
            link.bridge = master.and_then(|idx| bridge_ifindex_to_name.get(&idx).cloned());
            link.master = master.and_then(|idx| link_ifindex_to_name.get(&idx).cloned());
            (name, link)
        })
        .collect()
}

fn attach_vxlan_ports(
    vxlan_ports: Vec<VxlanPort>,
    bridge_ifindex_to_name: &HashMap<u32, String>,
    bridges: &mut HashMap<String, BridgeLink>,
) -> (HashMap<u32, u32>, HashSet<u32>) {
    let mut vxlan_ifindex_to_vni = HashMap::new();
    let mut svd_vxlan_ifindexes = HashSet::new();
    for vxlan in vxlan_ports {
        match vxlan {
            VxlanPort::Fixed(vxlan) => {
                attach_fixed_vxlan(
                    vxlan,
                    bridge_ifindex_to_name,
                    bridges,
                    &mut vxlan_ifindex_to_vni,
                );
            }
            VxlanPort::Svd(vxlan) => {
                if let Some(ifindex) = attach_svd_vxlan(vxlan, bridge_ifindex_to_name, bridges) {
                    svd_vxlan_ifindexes.insert(ifindex);
                }
            }
        }
    }
    (vxlan_ifindex_to_vni, svd_vxlan_ifindexes)
}

fn attach_fixed_vxlan(
    vxlan: FixedVxlanPort,
    bridge_ifindex_to_name: &HashMap<u32, String>,
    bridges: &mut HashMap<String, BridgeLink>,
    vxlan_ifindex_to_vni: &mut HashMap<u32, u32>,
) {
    let Some(master_idx) = vxlan.master else {
        return;
    };
    let Some(bridge_name) = bridge_ifindex_to_name.get(&master_idx) else {
        return;
    };
    let Some(bridge) = bridges.get_mut(bridge_name) else {
        return;
    };
    bridge.vxlan_attach_count = bridge.vxlan_attach_count.saturating_add(1);
    vxlan_ifindex_to_vni.insert(vxlan.info.ifindex, vxlan.info.vni);
    bridge.vxlan_ports.push(vxlan.info.clone());
    // Keep the legacy single-port slot only while the bridge has one
    // VXLAN member. VLAN-aware probing uses `vxlan_ports` to select the
    // member matching the configured VNI.
    if bridge.vxlan_attach_count == 1 && !vxlan.info.local_ip.is_unspecified() {
        bridge.vxlan = Some(vxlan.info);
    } else {
        // Clear the legacy slot so non-VLAN-aware probing reports NotReady
        // instead of guessing.
        bridge.vxlan = None;
    }
}

fn attach_svd_vxlan(
    vxlan: SvdVxlanPort,
    bridge_ifindex_to_name: &HashMap<u32, String>,
    bridges: &mut HashMap<String, BridgeLink>,
) -> Option<u32> {
    let master_idx = vxlan.master?;
    let bridge_name = bridge_ifindex_to_name.get(&master_idx)?;
    let bridge = bridges.get_mut(bridge_name)?;
    let ifindex = vxlan.info.ifindex;
    bridge.vxlan_attach_count = bridge.vxlan_attach_count.saturating_add(1);
    bridge.svd_vxlan_ports.push(vxlan.info);
    // SVD does not satisfy the legacy fixed-VNI slot.
    bridge.vxlan = None;
    Some(ifindex)
}

/// Keep every listed link, also one without VLANs. A driver can add a
/// second, empty row for the same port; it must not replace the bridge's.
fn record_bridge_vlan_rows(msg: &LinkMessage, inventory: &mut BridgeVlanInventory) {
    let rows = extract_bridge_vlan_inventory(msg);
    let entry = inventory.entry(msg.header.index).or_default();
    if !rows.0.is_empty() || !rows.1.is_empty() {
        *entry = rows;
    }
}

/// One enslaved link from the dump's first pass — the raw material
/// for [`index_bridge_ports`].
#[derive(Clone)]
struct EnslavedLink {
    ifindex: u32,
    master: u32,
    is_vxlan: bool,
    name: Option<String>,
    brport_state: Option<u8>,
    brport_flood_flags: crate::bum_filter::ObservedBumPortFlags,
    vlans: Vec<KernelBridgeVlanInfo>,
    vlan_tunnels: Vec<KernelBridgeVlanTunnelInfo>,
}

/// Build `bridge_ports_by_name` from the enslaved-links list, and fill
/// each bridge's `ce_port_ifindexes`.
///
/// `ce_port_ifindexes` only includes non-VXLAN slaves whose master
/// bridge has a resolved VNI (exactly one VXLAN port attached) —
/// bridges without a VNI are EVPN-managed-but-unready and we should
/// not mis-classify their MAC observations. `bridge_ports_by_name`
/// is broader: any named non-VXLAN port of a known bridge is an
/// AC-gate candidate, VNI-resolved or not (see the field docs).
fn index_bridge_ports(
    all_enslaved: &[EnslavedLink],
    bridge_ifindex_to_name: &HashMap<u32, String>,
    bridges: &mut HashMap<String, BridgeLink>,
) -> HashMap<String, crate::snapshot::KernelBridgePortInfo> {
    let mut bridge_ports_by_name: HashMap<String, crate::snapshot::KernelBridgePortInfo> =
        HashMap::new();
    for port in all_enslaved {
        let Some(bridge_name) = bridge_ifindex_to_name.get(&port.master) else {
            continue;
        };
        if (!port.vlans.is_empty() || !port.vlan_tunnels.is_empty())
            && let Some(bridge) = bridges.get_mut(bridge_name)
        {
            bridge.port_vlan_inventory.push(KernelBridgePortVlanInfo {
                ifindex: port.ifindex,
                name: port.name.clone(),
                is_vxlan: port.is_vxlan,
                vlans: port.vlans.clone(),
                vlan_tunnels: port.vlan_tunnels.clone(),
            });
        }
        if port.is_vxlan {
            continue;
        }
        if let Some(name) = port.name.clone() {
            bridge_ports_by_name.insert(
                name,
                crate::snapshot::KernelBridgePortInfo {
                    ifindex: port.ifindex,
                    bridge: port.master,
                    state: port.brport_state,
                    flood_flags: port.brport_flood_flags,
                },
            );
        }
        if let Some(bridge) = bridges.get_mut(bridge_name) {
            bridge.port_ifindexes.push(port.ifindex);
            if bridge.vxlan.is_some() {
                bridge.ce_port_ifindexes.push(port.ifindex);
            }
        }
    }
    for bridge in bridges.values_mut() {
        bridge.ce_port_ifindexes.sort_unstable();
        bridge.ce_port_ifindexes.dedup();
        bridge
            .port_vlan_inventory
            .sort_by(|a, b| (a.ifindex, &a.name).cmp(&(b.ifindex, &b.name)));
    }
    bridge_ports_by_name
}

fn index_master_slaves(
    all_enslaved: &[EnslavedLink],
    link_ifindex_to_name: &HashMap<u32, String>,
    bridges: &HashMap<u32, String>,
    local_uppers: Vec<(u32, u32)>,
) -> HashMap<String, Vec<String>> {
    let mut by_master: HashMap<String, Vec<String>> = HashMap::new();
    for link in all_enslaved {
        let Some(master_name) = link_ifindex_to_name.get(&link.master) else {
            continue;
        };
        let slave_name = link
            .name
            .clone()
            .unwrap_or_else(|| format!("ifindex:{}", link.ifindex));
        by_master
            .entry(master_name.clone())
            .or_default()
            .push(slave_name);
    }
    for (lower, upper) in local_uppers {
        if let Some(bridge) = bridges.get(&lower) {
            let name = link_ifindex_to_name
                .get(&upper)
                .cloned()
                .unwrap_or_else(|| format!("ifindex:{upper}"));
            by_master.entry(bridge.clone()).or_default().push(name);
        }
    }
    for names in by_master.values_mut() {
        names.sort();
        names.dedup();
    }
    by_master
}

/// Extract the Controller (master) ifindex attribute, if present.
fn extract_controller(msg: &LinkMessage) -> Option<u32> {
    for attr in &msg.attributes {
        if let LinkAttribute::Controller(idx) = attr {
            return Some(*idx);
        }
    }
    None
}

/// Extract the link-layer (MAC) address attribute, if the kernel
/// reports one and it is exactly six octets. Other lengths (Infiniband
/// LL is 20 bytes, IP-over-IP tunnels report empty) are silently
/// dropped — the bridge will simply have no `bridge_mac` on its
/// status row.
fn extract_link_mac(msg: &LinkMessage) -> Option<MacAddress> {
    for attr in &msg.attributes {
        if let LinkAttribute::Address(bytes) = attr
            && let Ok(arr) = <[u8; 6]>::try_from(bytes.as_slice())
        {
            return Some(MacAddress::new(arr));
        }
    }
    None
}

/// Extract Linux alternative interface names from
/// `IFLA_PROP_LIST/IFLA_ALT_IFNAME`.
#[must_use]
pub fn extract_altnames(msg: &LinkMessage) -> Vec<String> {
    let mut altnames = Vec::new();
    for attr in &msg.attributes {
        if let LinkAttribute::PropList(props) = attr {
            for prop in props {
                if let Prop::AltIfName(name) = prop {
                    altnames.push(name.clone());
                }
            }
        }
    }
    altnames.sort();
    altnames.dedup();
    altnames
}

/// Extract the observed `IFLA_BRPORT_STATE` from the link's
/// `IFLA_INFO_PORT_DATA` slave info, if the kernel reported bridge
/// port data. Kept as the raw `BR_STATE_*` scalar — the snapshot
/// types are platform-independent and the parser keeps scalars, not
/// crate enums.
fn extract_bridge_port_state(msg: &LinkMessage) -> Option<u8> {
    for attr in &msg.attributes {
        if let LinkAttribute::LinkInfo(infos) = attr {
            for info in infos {
                if let LinkInfo::PortData(InfoPortData::BridgePort(ports)) = info {
                    for port in ports {
                        if let InfoBridgePort::State(state) = port {
                            return Some(u8::from(*state));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extract the observed `IFLA_BRPORT_{UNICAST,MCAST,BCAST}_FLOOD` triplet
/// from the link's `IFLA_INFO_PORT_DATA` slave info. Any flag the kernel did
/// not report stays `None`.
pub(super) fn extract_bridge_port_flood_flags(
    msg: &LinkMessage,
) -> crate::bum_filter::ObservedBumPortFlags {
    let mut flags = crate::bum_filter::ObservedBumPortFlags::default();
    for attr in &msg.attributes {
        if let LinkAttribute::LinkInfo(infos) = attr {
            for info in infos {
                if let LinkInfo::PortData(InfoPortData::BridgePort(ports)) = info {
                    for port in ports {
                        match port {
                            InfoBridgePort::UnicastFlood(value) => {
                                flags.unicast_flood = Some(*value);
                            }
                            InfoBridgePort::MulticastFlood(value) => {
                                flags.multicast_flood = Some(*value);
                            }
                            InfoBridgePort::BroadcastFlood(value) => {
                                flags.broadcast_flood = Some(*value);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    flags
}

fn extract_bridge_vlan_inventory(
    msg: &LinkMessage,
) -> (Vec<KernelBridgeVlanInfo>, Vec<KernelBridgeVlanTunnelInfo>) {
    let mut vlans = Vec::new();
    let mut vlan_tunnels = Vec::new();
    for attr in &msg.attributes {
        if let LinkAttribute::AfSpecBridge(items) = attr {
            for item in items {
                match item {
                    AfSpecBridge::VlanInfo(info) => {
                        vlans.push(kernel_bridge_vlan_info(*info));
                    }
                    AfSpecBridge::VlanTunnelInfo(items) => {
                        vlan_tunnels.push(kernel_bridge_vlan_tunnel_info(items));
                    }
                    _ => {}
                }
            }
        }
    }
    // Sort keys must be total — these vectors participate in snapshot `Eq`
    // comparisons, so any field that distinguishes two rows (every flag bit,
    // not just the range/pvid/untagged subset) has to be in the key, or the
    // ordering stays dependent on netlink arrival order and churns the snapshot.
    vlans.sort_by_key(|v| (v.vid, v.flags));
    vlan_tunnels.sort_by_key(|v| (v.vid, v.tunnel_id, v.flags));
    (vlans, vlan_tunnels)
}

fn kernel_bridge_vlan_info(info: BridgeVlanInfo) -> KernelBridgeVlanInfo {
    KernelBridgeVlanInfo {
        vid: info.vid,
        flags: kernel_bridge_vlan_flags(info.flags),
    }
}

fn kernel_bridge_vlan_tunnel_info(items: &[BridgeVlanTunnelInfo]) -> KernelBridgeVlanTunnelInfo {
    let mut tunnel_id = None;
    let mut vid = None;
    let mut flags = KernelBridgeVlanFlags::default();
    for item in items {
        match item {
            BridgeVlanTunnelInfo::Id(id) => tunnel_id = Some(*id),
            BridgeVlanTunnelInfo::Vid(v) => vid = Some(*v),
            BridgeVlanTunnelInfo::Flags(f) => flags = kernel_bridge_vlan_flags(*f),
            _ => {}
        }
    }
    KernelBridgeVlanTunnelInfo {
        tunnel_id,
        vid,
        flags,
    }
}

fn kernel_bridge_vlan_flags(flags: BridgeVlanInfoFlags) -> KernelBridgeVlanFlags {
    KernelBridgeVlanFlags {
        controller: flags.contains(BridgeVlanInfoFlags::Controller),
        pvid: flags.contains(BridgeVlanInfoFlags::Pvid),
        untagged: flags.contains(BridgeVlanInfoFlags::Untagged),
        range_begin: flags.contains(BridgeVlanInfoFlags::RangeBegin),
        range_end: flags.contains(BridgeVlanInfoFlags::RangeEnd),
        bridge_entry: flags.contains(BridgeVlanInfoFlags::Brentry),
        only_options: flags.contains(BridgeVlanInfoFlags::OnlyOpts),
    }
}

fn link_kind_and_name(msg: &LinkMessage) -> (Option<InfoKind>, Option<String>) {
    let mut name = None;
    let mut kind = None;
    for attr in &msg.attributes {
        match attr {
            LinkAttribute::IfName(n) => name = Some(n.clone()),
            LinkAttribute::LinkInfo(infos) => {
                for info in infos {
                    if let LinkInfo::Kind(k) = info {
                        kind = Some(k.clone());
                    }
                }
            }
            _ => {}
        }
    }
    (kind, name)
}

fn bridge_vlan_filtering(msg: &LinkMessage) -> bool {
    for attr in &msg.attributes {
        if let LinkAttribute::LinkInfo(infos) = attr {
            for info in infos {
                if let LinkInfo::Data(InfoData::Bridge(brs)) = info {
                    for br in brs {
                        if let InfoBridge::VlanFiltering(v) = br {
                            return *v;
                        }
                    }
                }
            }
        }
    }
    false
}

fn parse_vxlan_port(msg: &LinkMessage) -> Option<VxlanPort> {
    let name = link_kind_and_name(msg).1.unwrap_or_default();
    let parsed = parse_vxlan_link(msg, name);
    parsed_vxlan_to_port(&parsed)
}

fn parsed_vxlan_to_port(parsed: &ParsedVxlanLink) -> Option<VxlanPort> {
    let link = &parsed.info;
    if link.collect_metadata {
        return Some(VxlanPort::Svd(SvdVxlanPort {
            master: parsed.master,
            info: KernelSvdVxlanInfo {
                ifindex: link.ifindex,
                up: link.up,
                vnifilter: link.vnifilter,
                local_ip: link.local_ip,
                learning_disabled: link.learning_disabled,
            },
        }));
    }

    Some(VxlanPort::Fixed(FixedVxlanPort {
        master: parsed.master,
        info: KernelVxlanInfo {
            ifindex: link.ifindex,
            up: link.up,
            vni: link.vni?,
            // Linux omits LOCAL for a wildcard. It still counts as a VNI member.
            local_ip: link
                .local_ip
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            learning_disabled: link.learning_disabled,
        },
    }))
}

fn parse_vxlan_link(msg: &LinkMessage, name: String) -> ParsedVxlanLink {
    let ifindex = msg.header.index;
    let mut master = None;
    let mut vni: Option<u32> = None;
    let mut local: Option<IpAddr> = None;
    let mut dstport = None;
    let mut collect_metadata = false;
    let mut vnifilter = false;
    // None until we observe IFLA_VXLAN_LEARNING. Probe fails closed
    // on `None` so a kernel that omits the attribute doesn't quietly
    // pass the readiness check.
    let mut learning_disabled: Option<bool> = None;

    for attr in &msg.attributes {
        match attr {
            LinkAttribute::Controller(idx) => master = Some(*idx),
            LinkAttribute::LinkInfo(infos) => {
                for info in infos {
                    if let LinkInfo::Data(InfoData::Vxlan(items)) = info {
                        for item in items {
                            match item {
                                InfoVxlan::Id(v) => vni = Some(*v),
                                InfoVxlan::Local(addr) => {
                                    local = Some(IpAddr::V4(*addr));
                                }
                                InfoVxlan::Local6(addr) => {
                                    local = Some(IpAddr::V6(*addr));
                                }
                                InfoVxlan::Learning(b) => learning_disabled = Some(!*b),
                                InfoVxlan::CollectMetadata(b) => collect_metadata = *b,
                                InfoVxlan::Vnifilter(b) => vnifilter = *b,
                                InfoVxlan::Port(port) => dstport = Some(*port),
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    ParsedVxlanLink {
        master,
        info: KernelVxlanLinkInfo {
            ifindex,
            name,
            altnames: extract_altnames(msg),
            up: msg.header.flags.contains(LinkFlags::Up),
            vni,
            local_ip: local,
            dstport,
            learning_disabled,
            collect_metadata,
            vnifilter,
            bridge: None,
            master: None,
            mac: extract_link_mac(msg),
        },
    }
}

fn parse_vrf_link(msg: &LinkMessage, name: String) -> KernelVrfLinkInfo {
    KernelVrfLinkInfo {
        ifindex: msg.header.index,
        name,
        altnames: extract_altnames(msg),
        up: msg.header.flags.contains(LinkFlags::Up),
        table_id: extract_vrf_table_id(msg),
    }
}

fn extract_vrf_table_id(msg: &LinkMessage) -> Option<u32> {
    for attr in &msg.attributes {
        if let LinkAttribute::LinkInfo(infos) = attr {
            for info in infos {
                if let LinkInfo::Data(InfoData::Vrf(items)) = info {
                    for item in items {
                        if let InfoVrf::TableId(id) = item {
                            return Some(*id);
                        }
                    }
                }
            }
        }
    }
    None
}

fn local_lower_ifindex(msg: &LinkMessage) -> Option<u32> {
    let mut lower = None;
    for attr in &msg.attributes {
        match attr {
            LinkAttribute::Link(idx) if *idx != 0 && *idx != msg.header.index => lower = Some(*idx),
            // IFLA_LINK is an index in the other namespace, even if the
            // same number happens to identify one of our bridges.
            LinkAttribute::LinkNetNsId(_) => return None,
            _ => {}
        }
    }
    lower
}

fn parse_vlan_upper_link(msg: &LinkMessage) -> Option<VlanUpperLink> {
    let ifindex = msg.header.index;
    let lower_ifindex = local_lower_ifindex(msg);
    if lower_ifindex.is_none()
        && !msg
            .attributes
            .iter()
            .any(|a| matches!(a, LinkAttribute::LinkNetNsId(_)))
    {
        return None;
    }
    let name = link_kind_and_name(msg).1?;
    let mut vlan = None;

    for attr in &msg.attributes {
        if let LinkAttribute::LinkInfo(infos) = attr {
            for info in infos {
                if let LinkInfo::Data(InfoData::Vlan(items)) = info {
                    for item in items {
                        if let InfoVlan::Id(id) = item {
                            vlan = Some(*id);
                        }
                    }
                }
            }
        }
    }

    Some(VlanUpperLink {
        ifindex,
        name,
        altnames: extract_altnames(msg),
        up: msg.header.flags.contains(LinkFlags::Up),
        lower_ifindex,
        vlan: vlan?,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;
    use crate::snapshot::KernelVxlanInfo;
    use netlink_packet_route::link::LinkMessage;
    use rustbgpd_evpn::{
        BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, RouteDistinguisher,
    };

    fn synthesize_link_msg(addr: Vec<u8>) -> LinkMessage {
        let mut msg = LinkMessage::default();
        msg.attributes.push(LinkAttribute::Address(addr));
        msg
    }

    fn vlan_row(vid: u16) -> KernelBridgeVlanInfo {
        KernelBridgeVlanInfo {
            vid,
            flags: KernelBridgeVlanFlags::default(),
        }
    }

    fn vni(raw: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(raw).unwrap()
    }

    fn instance(vni: u32, bridge: &str, vlan: u16) -> EvpnInstance {
        EvpnInstance::new(
            EvpnInstanceId::new(vni).unwrap(),
            format!("65000:{vni}")
                .parse::<RouteDistinguisher>()
                .unwrap(),
            vec![format!("65000:{vni}").parse().unwrap()],
            "10.0.0.1".parse().unwrap(),
            Some(bridge.to_string()),
            false,
        )
        .unwrap()
        .with_bridge_vlan(Some(BridgeVlan::new(u32::from(vlan)).unwrap()))
    }

    #[test]
    fn extract_link_mac_captures_six_octet_address() {
        let bytes = vec![0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let msg = synthesize_link_msg(bytes.clone());
        let mac = extract_link_mac(&msg).expect("six-octet address must yield Some");
        assert_eq!(mac.octets(), [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    }

    #[test]
    fn extract_link_mac_drops_non_six_octet_addresses() {
        // Infiniband-shaped 20-byte LL address — silently ignored
        // rather than half-decoded.
        let msg = synthesize_link_msg(vec![0u8; 20]);
        assert!(extract_link_mac(&msg).is_none());
        // Empty address (some IP-over-IP tunnels) — also dropped.
        let msg = synthesize_link_msg(vec![]);
        assert!(extract_link_mac(&msg).is_none());
    }

    #[test]
    fn extract_link_mac_returns_none_when_no_address_attribute() {
        let msg = LinkMessage::default();
        assert!(extract_link_mac(&msg).is_none());
    }

    #[test]
    fn extract_bridge_port_state_reads_port_data_scalar() {
        use netlink_packet_route::link::{BridgePortState, InfoPortKind};

        let mut msg = LinkMessage::default();
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::PortKind(InfoPortKind::Bridge),
            LinkInfo::PortData(InfoPortData::BridgePort(vec![InfoBridgePort::State(
                BridgePortState::Disabled,
            )])),
        ]));
        assert_eq!(extract_bridge_port_state(&msg), Some(0));

        let mut msg = LinkMessage::default();
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::PortKind(InfoPortKind::Bridge),
            LinkInfo::PortData(InfoPortData::BridgePort(vec![InfoBridgePort::State(
                BridgePortState::Forwarding,
            )])),
        ]));
        assert_eq!(extract_bridge_port_state(&msg), Some(3));
    }

    #[test]
    fn extract_bridge_port_state_none_without_port_data() {
        let msg = LinkMessage::default();
        assert!(extract_bridge_port_state(&msg).is_none());
    }

    #[test]
    fn extract_bridge_port_flood_flags_reads_full_and_partial_triplets() {
        use netlink_packet_route::link::InfoPortKind;

        let mut full = LinkMessage::default();
        full.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::PortKind(InfoPortKind::Bridge),
            LinkInfo::PortData(InfoPortData::BridgePort(vec![
                InfoBridgePort::UnicastFlood(false),
                InfoBridgePort::MulticastFlood(false),
                InfoBridgePort::BroadcastFlood(false),
            ])),
        ]));
        assert_eq!(
            extract_bridge_port_flood_flags(&full),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::suppress_all()
            )
        );

        let mut partial = LinkMessage::default();
        partial.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::PortKind(InfoPortKind::Bridge),
            LinkInfo::PortData(InfoPortData::BridgePort(vec![
                InfoBridgePort::UnicastFlood(true),
                InfoBridgePort::MulticastFlood(false),
            ])),
        ]));
        assert_eq!(
            extract_bridge_port_flood_flags(&partial),
            crate::bum_filter::ObservedBumPortFlags {
                unicast_flood: Some(true),
                multicast_flood: Some(false),
                broadcast_flood: None,
            }
        );

        assert_eq!(
            extract_bridge_port_flood_flags(&LinkMessage::default()),
            crate::bum_filter::ObservedBumPortFlags::default()
        );
    }

    #[test]
    fn extract_bridge_vlan_inventory_reads_vlan_and_tunnel_rows() {
        let mut msg = LinkMessage::default();
        msg.attributes.push(LinkAttribute::AfSpecBridge(vec![
            AfSpecBridge::VlanInfo(BridgeVlanInfo {
                flags: BridgeVlanInfoFlags::Pvid | BridgeVlanInfoFlags::Untagged,
                vid: 100,
            }),
            AfSpecBridge::VlanTunnelInfo(vec![
                BridgeVlanTunnelInfo::Id(5000),
                BridgeVlanTunnelInfo::Vid(100),
                BridgeVlanTunnelInfo::Flags(BridgeVlanInfoFlags::Untagged),
            ]),
        ]));

        let (vlans, tunnels) = extract_bridge_vlan_inventory(&msg);

        assert_eq!(vlans.len(), 1);
        assert_eq!(vlans[0].vid, 100);
        assert!(vlans[0].flags.pvid);
        assert!(vlans[0].flags.untagged);
        assert_eq!(tunnels.len(), 1);
        assert_eq!(tunnels[0].tunnel_id, Some(5000));
        assert_eq!(tunnels[0].vid, Some(100));
        assert!(tunnels[0].flags.untagged);
    }

    #[test]
    fn parse_vxlan_port_captures_fixed_vni_device() {
        let mut msg = LinkMessage::default();
        msg.header.index = 20;
        msg.header.flags.insert(LinkFlags::Up);
        msg.attributes.push(LinkAttribute::Address(vec![
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        ]));
        msg.attributes
            .push(LinkAttribute::IfName("vxlan100".to_string()));
        msg.attributes.push(LinkAttribute::PropList(vec![
            Prop::AltIfName("rustbgpd:vxlan:leaf-1:vxlan100".to_string()),
            Prop::AltIfName("operator-alias".to_string()),
        ]));
        msg.attributes.push(LinkAttribute::Controller(10));
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vxlan),
            LinkInfo::Data(InfoData::Vxlan(vec![
                InfoVxlan::Id(100),
                InfoVxlan::Local("10.0.0.1".parse().unwrap()),
                InfoVxlan::Port(4789),
                InfoVxlan::Learning(false),
            ])),
        ]));

        let parsed = parse_vxlan_link(&msg, "vxlan100".to_string());
        assert_eq!(parsed.master, Some(10));
        assert_eq!(parsed.info.ifindex, 20);
        assert_eq!(parsed.info.name, "vxlan100");
        assert_eq!(
            parsed.info.altnames,
            vec![
                "operator-alias".to_string(),
                "rustbgpd:vxlan:leaf-1:vxlan100".to_string()
            ]
        );
        assert_eq!(parsed.info.vni, Some(100));
        assert_eq!(
            parsed.info.local_ip,
            Some("10.0.0.1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(parsed.info.dstport, Some(4789));
        assert_eq!(parsed.info.learning_disabled, Some(true));
        assert!(!parsed.info.collect_metadata);
        assert!(!parsed.info.vnifilter);
        assert!(parsed.info.up);
        assert_eq!(
            parsed.info.mac,
            Some(MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]))
        );

        let Some(VxlanPort::Fixed(port)) = parse_vxlan_port(&msg) else {
            panic!("expected fixed VXLAN port");
        };
        assert_eq!(port.master, Some(10));
        assert_eq!(port.info.ifindex, 20);
        assert_eq!(port.info.vni, 100);
        assert_eq!(port.info.local_ip, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(port.info.learning_disabled, Some(true));
        assert!(port.info.up);

        // LAN-2894: the probe's view of the port carries admin-down too.
        msg.header.flags.remove(LinkFlags::Up);
        let Some(VxlanPort::Fixed(port)) = parse_vxlan_port(&msg) else {
            panic!("expected fixed VXLAN port");
        };
        assert!(!port.info.up);
    }

    #[test]
    fn record_bridge_link_captures_admin_state() {
        let mut msg = LinkMessage::default();
        msg.header.index = 10;
        let mut bridges = HashMap::new();
        let mut by_ifindex = HashMap::new();
        record_bridge_link(
            &msg,
            "br-down".to_string(),
            Vec::new(),
            Vec::new(),
            &mut bridges,
            &mut by_ifindex,
        );
        msg.header.flags.insert(LinkFlags::Up);
        record_bridge_link(
            &msg,
            "br-up".to_string(),
            Vec::new(),
            Vec::new(),
            &mut bridges,
            &mut by_ifindex,
        );
        assert!(!bridges["br-down"].up);
        assert!(bridges["br-up"].up);
    }

    #[test]
    fn parse_vrf_link_captures_table_stamp_and_up_state() {
        let mut msg = LinkMessage::default();
        msg.header.index = 50;
        msg.header.flags.insert(LinkFlags::Up);
        msg.attributes
            .push(LinkAttribute::IfName("vrf100".to_string()));
        msg.attributes.push(LinkAttribute::PropList(vec![
            Prop::AltIfName("operator-alias".to_string()),
            Prop::AltIfName("rustbgpd:vrf:leaf-1:vrf100".to_string()),
        ]));
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vrf),
            LinkInfo::Data(InfoData::Vrf(vec![InfoVrf::TableId(5000)])),
        ]));

        let parsed = parse_vrf_link(&msg, "vrf100".to_string());

        assert_eq!(parsed.ifindex, 50);
        assert_eq!(parsed.name, "vrf100");
        assert_eq!(
            parsed.altnames,
            vec![
                "operator-alias".to_string(),
                "rustbgpd:vrf:leaf-1:vrf100".to_string(),
            ]
        );
        assert!(parsed.up);
        assert_eq!(parsed.table_id, Some(5000));
    }

    #[test]
    fn parse_vxlan_port_captures_collect_metadata_without_fixed_vni() {
        let mut msg = LinkMessage::default();
        msg.header.index = 30;
        msg.attributes.push(LinkAttribute::Controller(10));
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vxlan),
            LinkInfo::Data(InfoData::Vxlan(vec![
                InfoVxlan::CollectMetadata(true),
                InfoVxlan::Vnifilter(true),
                InfoVxlan::Learning(false),
            ])),
        ]));

        let Some(VxlanPort::Svd(port)) = parse_vxlan_port(&msg) else {
            panic!("expected SVD VXLAN port");
        };
        assert_eq!(port.master, Some(10));
        assert_eq!(port.info.ifindex, 30);
        assert!(port.info.vnifilter);
        assert_eq!(port.info.local_ip, None);
        assert_eq!(port.info.learning_disabled, Some(true));
        assert!(!port.info.up, "no IFF_UP in the message");
    }

    #[test]
    fn parse_vlan_upper_link_captures_lower_ifindex_and_vlan_id() {
        let mut msg = LinkMessage::default();
        msg.header.index = 110;
        msg.header.flags.insert(LinkFlags::Up);
        msg.attributes
            .push(LinkAttribute::IfName("br100.20".to_string()));
        msg.attributes.push(LinkAttribute::PropList(vec![
            Prop::AltIfName("operator-alias".to_string()),
            Prop::AltIfName("rustbgpd:vlan-upper:leaf-1:br100.20".to_string()),
        ]));
        msg.attributes.push(LinkAttribute::Link(10));
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vlan),
            LinkInfo::Data(InfoData::Vlan(vec![InfoVlan::Id(20)])),
        ]));

        let upper = parse_vlan_upper_link(&msg).expect("vlan upper");

        assert_eq!(upper.ifindex, 110);
        assert_eq!(upper.name, "br100.20");
        assert_eq!(
            upper.altnames,
            vec![
                "operator-alias".to_string(),
                "rustbgpd:vlan-upper:leaf-1:br100.20".to_string(),
            ]
        );
        assert!(upper.up);
        assert_eq!(upper.lower_ifindex, Some(10));
        assert_eq!(upper.vlan, 20);

        // If the upper was moved here, 10 identifies a device elsewhere.
        msg.attributes.push(LinkAttribute::LinkNetNsId(1));
        let mut dump = LinkDumpState::default();
        dump.bridge_ifindex_to_name.insert(10, "br100".into());
        record_link_message(&msg, &HashMap::new(), &mut dump);
        let cache = finish_link_dump(dump, None);
        let moved = &cache.vlan_upper_link_infos["br100.20"];
        assert_eq!(moved.ifindex, 110);
        assert_eq!(moved.vlan, Some(20));
        assert!(moved.up);
        assert_eq!(moved.altnames, upper.altnames);
        assert_eq!(moved.lower_ifindex, None);
        assert_eq!(moved.bridge, None);
        assert!(cache.vlan_upper_links.is_empty());
        assert!(cache.master_slaves_by_name.is_empty());
    }

    #[test]
    fn parse_vlan_upper_link_drops_without_lower_or_vlan() {
        let mut without_lower = LinkMessage::default();
        without_lower.header.index = 110;
        without_lower
            .attributes
            .push(LinkAttribute::IfName("br100.20".to_string()));
        without_lower.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vlan),
            LinkInfo::Data(InfoData::Vlan(vec![InfoVlan::Id(20)])),
        ]));
        assert!(parse_vlan_upper_link(&without_lower).is_none());

        let mut without_vlan = LinkMessage::default();
        without_vlan.header.index = 111;
        without_vlan
            .attributes
            .push(LinkAttribute::IfName("br100.20".to_string()));
        without_vlan.attributes.push(LinkAttribute::Link(10));
        without_vlan
            .attributes
            .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
                InfoKind::Vlan,
            )]));
        assert!(parse_vlan_upper_link(&without_vlan).is_none());
    }

    #[test]
    fn wildcard_fixed_member_prevents_legacy_attribution_and_duplicate_selection() {
        for wildcard_first in [false, true] {
            let mut state = LinkDumpState::default();
            state.bridges.insert(
                "br0".into(),
                BridgeLink {
                    ifindex: 10,
                    up: true,
                    ..BridgeLink::default()
                },
            );
            state.bridge_ifindex_to_name.insert(10, "br0".into());
            for wildcard in [wildcard_first, !wildcard_first] {
                let mut msg = LinkMessage::default();
                msg.header.index = if wildcard { 21 } else { 20 };
                msg.attributes.push(LinkAttribute::Controller(10));
                let mut attrs = vec![
                    InfoVxlan::Id(100),
                    InfoVxlan::Port(if wildcard { 4790 } else { 4789 }),
                ];
                if !wildcard {
                    attrs.push(InfoVxlan::Local("10.0.0.1".parse().unwrap()));
                }
                msg.attributes.push(LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(InfoKind::Vxlan),
                    LinkInfo::Data(InfoData::Vxlan(attrs)),
                ]));
                record_named_vxlan_link(
                    &msg,
                    format!("vx{}", msg.header.index),
                    &mut state.vxlan_ports,
                    &mut state.vxlan_links,
                );
            }
            let cache = finish_link_dump(state, None);
            let bridge = &cache.bridges["br0"];
            assert_eq!(bridge.vxlan_attach_count, 2);
            assert!(bridge.vxlan.is_none());
            assert!(matches!(
                unique_fdb_vxlan_target_for_vni(&cache, vni(100)),
                Err(DataplaneError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn attach_vxlan_ports_indexes_only_bridge_attached_svd_ports() {
        let mut bridges = HashMap::new();
        bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                ..BridgeLink::default()
            },
        );
        let mut bridge_ifindex_to_name = HashMap::new();
        bridge_ifindex_to_name.insert(10, "br100".to_string());

        let svd_info = |ifindex| KernelSvdVxlanInfo {
            ifindex,
            up: true,
            vnifilter: true,
            local_ip: None,
            learning_disabled: Some(true),
        };
        let (_, svd_ifindexes) = attach_vxlan_ports(
            vec![
                VxlanPort::Svd(SvdVxlanPort {
                    master: None,
                    info: svd_info(20),
                }),
                VxlanPort::Svd(SvdVxlanPort {
                    master: Some(99),
                    info: svd_info(21),
                }),
                VxlanPort::Svd(SvdVxlanPort {
                    master: Some(10),
                    info: svd_info(22),
                }),
            ],
            &bridge_ifindex_to_name,
            &mut bridges,
        );

        assert_eq!(svd_ifindexes, HashSet::from([22]));
        let bridge = bridges.get("br100").unwrap();
        assert_eq!(bridge.vxlan_attach_count, 1);
        assert_eq!(bridge.svd_vxlan_ports.len(), 1);
        assert_eq!(bridge.svd_vxlan_ports[0].ifindex, 22);
    }

    #[test]
    fn index_bridge_ports_keeps_vlan_inventory_read_only() {
        let mut bridges = HashMap::new();
        bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vxlan_attach_count: 1,
                vxlan: Some(KernelVxlanInfo {
                    ifindex: 20,
                    up: true,
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    learning_disabled: Some(true),
                }),
                ..BridgeLink::default()
            },
        );
        let mut bridge_ifindex_to_name = HashMap::new();
        bridge_ifindex_to_name.insert(10, "br100".to_string());

        let bridge_ports_by_name = index_bridge_ports(
            &[
                EnslavedLink {
                    ifindex: 20,
                    master: 10,
                    is_vxlan: true,
                    name: Some("vxlan100".to_string()),
                    brport_state: None,
                    brport_flood_flags: crate::bum_filter::ObservedBumPortFlags::default(),
                    vlans: vec![KernelBridgeVlanInfo {
                        vid: 100,
                        flags: KernelBridgeVlanFlags {
                            untagged: true,
                            ..KernelBridgeVlanFlags::default()
                        },
                    }],
                    vlan_tunnels: vec![KernelBridgeVlanTunnelInfo {
                        tunnel_id: Some(5000),
                        vid: Some(100),
                        flags: KernelBridgeVlanFlags::default(),
                    }],
                },
                EnslavedLink {
                    ifindex: 30,
                    master: 10,
                    is_vxlan: false,
                    name: Some("swp1".to_string()),
                    brport_state: Some(3),
                    brport_flood_flags: crate::bum_filter::ObservedBumPortFlags::default(),
                    vlans: vec![KernelBridgeVlanInfo {
                        vid: 100,
                        flags: KernelBridgeVlanFlags {
                            pvid: true,
                            untagged: true,
                            ..KernelBridgeVlanFlags::default()
                        },
                    }],
                    vlan_tunnels: Vec::new(),
                },
            ],
            &bridge_ifindex_to_name,
            &mut bridges,
        );

        assert_eq!(bridges["br100"].ce_port_ifindexes, [30]);
        assert_eq!(bridges["br100"].port_ifindexes, [30]);
        assert!(bridge_ports_by_name.contains_key("swp1"));
        assert!(!bridge_ports_by_name.contains_key("vxlan100"));
        let inventory = &bridges["br100"].port_vlan_inventory;
        assert_eq!(inventory.len(), 2);
        assert!(
            inventory
                .iter()
                .any(|row| row.is_vxlan && row.ifindex == 20)
        );
        assert!(
            inventory
                .iter()
                .any(|row| !row.is_vxlan && row.ifindex == 30)
        );
    }

    #[test]
    fn bind_local_mac_vlan_attribution_uses_configured_bridge_vlans_only() {
        let mut cache = LinkCache::default();
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vlan_filtering: true,
                vxlan_ports: vec![
                    KernelVxlanInfo {
                        ifindex: 20,
                        up: true,
                        vni: 100,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        learning_disabled: Some(true),
                    },
                    KernelVxlanInfo {
                        ifindex: 21,
                        up: true,
                        vni: 200,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        learning_disabled: Some(true),
                    },
                ],
                vxlan_attach_count: 2,
                vlans: vec![vlan_row(10), vlan_row(20), vlan_row(99)],
                port_vlan_inventory: vec![
                    KernelBridgePortVlanInfo {
                        ifindex: 20,
                        name: Some("vxlan100".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(10), vlan_row(99)],
                        vlan_tunnels: Vec::new(),
                    },
                    KernelBridgePortVlanInfo {
                        ifindex: 21,
                        name: Some("vxlan200".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(20)],
                        vlan_tunnels: Vec::new(),
                    },
                    KernelBridgePortVlanInfo {
                        ifindex: 30,
                        name: Some("swp1".to_string()),
                        is_vxlan: false,
                        vlans: vec![vlan_row(10), vlan_row(20), vlan_row(99)],
                        vlan_tunnels: Vec::new(),
                    },
                ],
                ..BridgeLink::default()
            },
        );
        let mut instances = EvpnInstanceTable::new();
        instances.insert(instance(100, "br100", 10)).unwrap();
        instances.insert(instance(200, "br100", 20)).unwrap();

        cache.bind_local_mac_vlan_attribution(&instances);

        assert_eq!(cache.bridge_port_vlan_to_vni.get(&(30, 10)), Some(&100));
        assert_eq!(cache.bridge_port_vlan_to_vni.get(&(30, 20)), Some(&200));
        assert!(cache.ip_neighbour_vlan_upper_to_vni.is_empty());
        assert!(cache.bridge_ports_requiring_vlan_attribution.contains(&30));
        assert!(
            !cache.bridge_port_vlan_to_vni.contains_key(&(30, 99)),
            "extra topology VLAN without configured bridge_vlan must not become observable"
        );
        assert_eq!(cache.vxlan_port_vlan_to_vni.get(&(20, 10)), Some(&100));
        assert_eq!(cache.vxlan_port_vlan_to_vni.get(&(21, 20)), Some(&200));
        assert!(cache.vxlan_ports_requiring_vlan_attribution.contains(&20));
        assert!(cache.vxlan_ports_requiring_vlan_attribution.contains(&21));
        assert!(!cache.vxlan_port_vlan_to_vni.contains_key(&(20, 99)));
    }

    #[test]
    fn bind_local_mac_vlan_attribution_indexes_vlan_upper_devices() {
        let mut cache = LinkCache::default();
        cache.vlan_upper_links.insert((10, 10), Some(110));
        cache.vlan_upper_links.insert((10, 20), Some(120));
        cache.vlan_upper_links.insert((10, 99), Some(199));
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vlan_filtering: true,
                vxlan_ports: vec![
                    KernelVxlanInfo {
                        ifindex: 20,
                        up: true,
                        vni: 100,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        learning_disabled: Some(true),
                    },
                    KernelVxlanInfo {
                        ifindex: 21,
                        up: true,
                        vni: 200,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        learning_disabled: Some(true),
                    },
                ],
                vxlan_attach_count: 2,
                vlans: vec![vlan_row(10), vlan_row(20), vlan_row(99)],
                port_vlan_inventory: vec![
                    KernelBridgePortVlanInfo {
                        ifindex: 20,
                        name: Some("vxlan100".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(10)],
                        vlan_tunnels: Vec::new(),
                    },
                    KernelBridgePortVlanInfo {
                        ifindex: 21,
                        name: Some("vxlan200".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(20)],
                        vlan_tunnels: Vec::new(),
                    },
                ],
                ..BridgeLink::default()
            },
        );
        let mut instances = EvpnInstanceTable::new();
        instances.insert(instance(100, "br100", 10)).unwrap();
        instances.insert(instance(200, "br100", 20)).unwrap();

        cache.bind_local_mac_vlan_attribution(&instances);

        assert_eq!(cache.ip_neighbour_vlan_upper_to_vni.get(&110), Some(&100));
        assert_eq!(cache.ip_neighbour_vlan_upper_to_vni.get(&120), Some(&200));
        assert!(
            !cache.ip_neighbour_vlan_upper_to_vni.contains_key(&199),
            "unconfigured VLAN upper must not become MAC+IP-attributable"
        );
    }

    #[test]
    fn bind_local_mac_vlan_attribution_drops_duplicate_config_binding() {
        let mut cache = LinkCache::default();
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vlan_filtering: true,
                vxlan_ports: vec![KernelVxlanInfo {
                    ifindex: 20,
                    up: true,
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    learning_disabled: Some(true),
                }],
                vxlan_attach_count: 1,
                vlans: vec![vlan_row(10)],
                port_vlan_inventory: vec![
                    KernelBridgePortVlanInfo {
                        ifindex: 20,
                        name: Some("vxlan100".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(10)],
                        vlan_tunnels: Vec::new(),
                    },
                    KernelBridgePortVlanInfo {
                        ifindex: 30,
                        name: Some("swp1".to_string()),
                        is_vxlan: false,
                        vlans: vec![vlan_row(10)],
                        vlan_tunnels: Vec::new(),
                    },
                ],
                ..BridgeLink::default()
            },
        );
        let mut instances = EvpnInstanceTable::new();
        instances.insert(instance(100, "br100", 10)).unwrap();
        instances.insert(instance(200, "br100", 10)).unwrap();

        cache.bind_local_mac_vlan_attribution(&instances);

        assert!(cache.bridge_port_vlan_to_vni.is_empty());
        assert!(cache.vxlan_port_vlan_to_vni.is_empty());
        assert!(cache.bridge_ports_requiring_vlan_attribution.contains(&30));
        assert!(cache.vxlan_ports_requiring_vlan_attribution.contains(&20));
        assert!(cache.ip_neighbour_vlan_upper_to_vni.is_empty());
    }

    #[test]
    fn bind_local_mac_vlan_attribution_drops_duplicate_vlan_upper_device() {
        let mut cache = LinkCache::default();
        cache.vlan_upper_links.insert((10, 10), None);
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vlan_filtering: true,
                vxlan_ports: vec![KernelVxlanInfo {
                    ifindex: 20,
                    up: true,
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    learning_disabled: Some(true),
                }],
                vxlan_attach_count: 1,
                vlans: vec![vlan_row(10)],
                port_vlan_inventory: vec![KernelBridgePortVlanInfo {
                    ifindex: 20,
                    name: Some("vxlan100".to_string()),
                    is_vxlan: true,
                    vlans: vec![vlan_row(10)],
                    vlan_tunnels: Vec::new(),
                }],
                ..BridgeLink::default()
            },
        );
        let mut instances = EvpnInstanceTable::new();
        instances.insert(instance(100, "br100", 10)).unwrap();

        cache.bind_local_mac_vlan_attribution(&instances);

        assert!(cache.ip_neighbour_vlan_upper_to_vni.is_empty());
    }

    #[test]
    fn svd_single_binding_lookup_work_is_bounded_by_raw_ranges() {
        use crate::snapshot::{measure_svd_tunnel_work, svd_tunnel_bindings};
        let svd = KernelSvdVxlanInfo {
            ifindex: 40,
            up: true,
            vnifilter: true,
            local_ip: None,
            learning_disabled: Some(true),
        };
        let begin = KernelBridgeVlanFlags {
            range_begin: true,
            ..KernelBridgeVlanFlags::default()
        };
        let end = KernelBridgeVlanFlags {
            range_end: true,
            ..KernelBridgeVlanFlags::default()
        };
        let mut row = KernelBridgePortVlanInfo {
            ifindex: 40,
            name: Some("vxlan-svd".to_string()),
            is_vxlan: true,
            vlans: vec![
                KernelBridgeVlanInfo {
                    vid: 1,
                    flags: begin,
                },
                KernelBridgeVlanInfo {
                    vid: 4094,
                    flags: end,
                },
            ],
            vlan_tunnels: vec![
                KernelBridgeVlanTunnelInfo {
                    vid: Some(1),
                    tunnel_id: Some(100),
                    flags: begin,
                },
                KernelBridgeVlanTunnelInfo {
                    vid: Some(4094),
                    tunnel_id: Some(4193),
                    flags: end,
                },
            ],
        };
        let (matched, work) =
            measure_svd_tunnel_work(|| svd_inventory_matches(&row, &svd, 2000, 2099));
        assert!(matched);
        assert_eq!(work.raw_rows, 2, "{work:?}");
        assert_eq!(work.ranges, 1, "{work:?}");
        assert_eq!(work.expanded_bindings, 0, "{work:?}");
        assert_eq!(work.allocation_growths, 0, "{work:?}");

        // Calibrate both materialization counters against the real collecting path.
        let (valid, work) =
            measure_svd_tunnel_work(|| svd_tunnel_bindings(&row.vlan_tunnels).is_some());
        assert!(valid);
        assert_eq!(work.raw_rows, 2);
        assert_eq!(work.ranges, 1);
        assert_eq!(work.expanded_bindings, 4094);
        assert!(work.allocation_growths > 0);

        row.vlan_tunnels.push(KernelBridgeVlanTunnelInfo {
            vid: Some(1),
            tunnel_id: None,
            flags: KernelBridgeVlanFlags::default(),
        });
        let (matched, work) =
            measure_svd_tunnel_work(|| svd_inventory_matches(&row, &svd, 2000, 2099));
        assert!(!matched, "a matched range must not hide a malformed tail");
        assert_eq!(work.raw_rows, 3, "{work:?}");
        assert_eq!(work.ranges, 1, "{work:?}");
        assert_eq!(work.expanded_bindings, 0, "{work:?}");
        assert_eq!(work.allocation_growths, 0, "{work:?}");
    }

    #[test]
    fn svd_inventory_matches_compressed_range_and_rejects_invalid_bindings() {
        let svd = KernelSvdVxlanInfo {
            ifindex: 40,
            up: true,
            vnifilter: true,
            local_ip: None,
            learning_disabled: Some(true),
        };
        let begin = KernelBridgeVlanFlags {
            range_begin: true,
            ..KernelBridgeVlanFlags::default()
        };
        let end = KernelBridgeVlanFlags {
            range_end: true,
            ..KernelBridgeVlanFlags::default()
        };
        let mut row = KernelBridgePortVlanInfo {
            ifindex: 40,
            name: Some("vxlan-svd".to_string()),
            is_vxlan: true,
            vlans: vec![
                KernelBridgeVlanInfo {
                    vid: 10,
                    flags: begin,
                },
                KernelBridgeVlanInfo {
                    vid: 12,
                    flags: end,
                },
            ],
            vlan_tunnels: vec![
                KernelBridgeVlanTunnelInfo {
                    vid: Some(10),
                    tunnel_id: Some(100),
                    flags: begin,
                },
                KernelBridgeVlanTunnelInfo {
                    vid: Some(12),
                    tunnel_id: Some(102),
                    flags: end,
                },
            ],
        };
        for (vid, vni) in [(10, 100), (11, 101), (12, 102)] {
            assert!(svd_inventory_matches(&row, &svd, vid, vni), "{vid}/{vni}");
        }
        assert!(!svd_inventory_matches(&row, &svd, 11, 102));
        assert!(!svd_inventory_matches(&row, &svd, 13, 103));
        row.ifindex = 41;
        assert!(!svd_inventory_matches(&row, &svd, 11, 101));
        row.ifindex = 40;
        row.is_vxlan = false;
        assert!(!svd_inventory_matches(&row, &svd, 11, 101));
        row.is_vxlan = true;
        row.vlan_tunnels[1].tunnel_id = Some(103);
        assert!(
            !svd_inventory_matches(&row, &svd, 10, 100),
            "malformed range must fail closed"
        );
        row.vlan_tunnels[1].tunnel_id = Some(102);
        row.vlan_tunnels.pop();
        assert!(
            !svd_inventory_matches(&row, &svd, 10, 100),
            "incomplete range must fail closed"
        );
    }

    #[test]
    fn unique_fdb_vxlan_target_resolves_svd_binding() {
        let mut cache = LinkCache::default();
        cache.svd_vxlan_ifindexes.insert(40);
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vlan_filtering: true,
                svd_vxlan_ports: vec![KernelSvdVxlanInfo {
                    ifindex: 40,
                    up: true,
                    vnifilter: true,
                    local_ip: None,
                    learning_disabled: Some(true),
                }],
                vxlan_attach_count: 1,
                vlans: vec![vlan_row(10), vlan_row(11), vlan_row(12)],
                port_vlan_inventory: vec![
                    KernelBridgePortVlanInfo {
                        ifindex: 40,
                        name: Some("vxlan-svd".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(10), vlan_row(11), vlan_row(12)],
                        vlan_tunnels: vec![
                            KernelBridgeVlanTunnelInfo {
                                tunnel_id: Some(100),
                                vid: Some(10),
                                flags: KernelBridgeVlanFlags {
                                    range_begin: true,
                                    ..KernelBridgeVlanFlags::default()
                                },
                            },
                            KernelBridgeVlanTunnelInfo {
                                tunnel_id: Some(102),
                                vid: Some(12),
                                flags: KernelBridgeVlanFlags {
                                    range_end: true,
                                    ..KernelBridgeVlanFlags::default()
                                },
                            },
                        ],
                    },
                    KernelBridgePortVlanInfo {
                        ifindex: 30,
                        name: Some("swp1".to_string()),
                        is_vxlan: false,
                        vlans: vec![vlan_row(10), vlan_row(11), vlan_row(12)],
                        vlan_tunnels: Vec::new(),
                    },
                ],
                ..BridgeLink::default()
            },
        );
        let mut instances = EvpnInstanceTable::new();
        for (raw_vni, vid) in [(100, 10), (101, 11), (102, 12)] {
            instances.insert(instance(raw_vni, "br100", vid)).unwrap();
        }
        cache.bind_local_mac_vlan_attribution(&instances);

        for (raw_vni, vid) in [(100, 10), (101, 11), (102, 12)] {
            let target = unique_fdb_vxlan_target_for_vni(&cache, vni(raw_vni)).unwrap();
            assert_eq!(target.ifindex, 40);
            assert_eq!(target.source_vni, Some(vni(raw_vni)));
            assert_eq!(target.learning_disabled, Some(true));
            assert_eq!(
                cache.bridge_port_vlan_to_vni.get(&(30, vid)),
                Some(&raw_vni)
            );
            assert_eq!(cache.vxlan_port_vlan_to_vni.get(&(40, vid)), Some(&raw_vni));
        }
    }

    #[test]
    fn unique_fdb_vxlan_target_rejects_fixed_and_svd_ambiguity() {
        let mut cache = LinkCache::default();
        cache.vxlan_ifindex_to_vni.insert(20, 100);
        cache.svd_vxlan_ifindexes.insert(40);
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vlan_filtering: true,
                vxlan_ports: vec![KernelVxlanInfo {
                    ifindex: 20,
                    up: true,
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    learning_disabled: Some(true),
                }],
                svd_vxlan_ports: vec![KernelSvdVxlanInfo {
                    ifindex: 40,
                    up: true,
                    vnifilter: true,
                    local_ip: None,
                    learning_disabled: Some(true),
                }],
                vxlan_attach_count: 2,
                vlans: vec![vlan_row(10)],
                port_vlan_inventory: vec![
                    KernelBridgePortVlanInfo {
                        ifindex: 20,
                        name: Some("vxlan100".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(10)],
                        vlan_tunnels: Vec::new(),
                    },
                    KernelBridgePortVlanInfo {
                        ifindex: 40,
                        name: Some("vxlan-svd".to_string()),
                        is_vxlan: true,
                        vlans: vec![vlan_row(10)],
                        vlan_tunnels: vec![KernelBridgeVlanTunnelInfo {
                            tunnel_id: Some(100),
                            vid: Some(10),
                            flags: KernelBridgeVlanFlags::default(),
                        }],
                    },
                ],
                ..BridgeLink::default()
            },
        );
        let mut instances = EvpnInstanceTable::new();
        instances.insert(instance(100, "br100", 10)).unwrap();
        cache.bind_local_mac_vlan_attribution(&instances);

        let err = unique_fdb_vxlan_target_for_vni(&cache, vni(100)).unwrap_err();
        assert!(
            matches!(err, DataplaneError::InvalidArgument(_)),
            "ambiguous fixed+SVD topology must fail closed: {err:?}"
        );
    }
}

/// The inventory of one pass, read from a scripted kernel.
#[cfg(test)]
mod pass_inventory_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NetlinkPayload,
    };
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::neighbour::{NeighbourAttribute, NeighbourFlags, NeighbourMessage};
    use rustbgpd_evpn::{BridgeVlan, EvpnInstance, RouteDistinguisher, RouteTarget};

    use super::super::LinuxDataplane;
    use super::super::probe::{check_vlan_evidence, probe_instances};
    use super::super::request::{DUMP_TIMEOUT, FdbRequest};
    use super::super::scripted_socket;
    use super::*;
    use crate::{Dataplane, InstanceProbe, ProbeError};

    const BRIDGE: u32 = 10;
    const VXLAN: u32 = 11;
    const VLAN: u16 = 10;

    /// What the kernel answers during one read of both lists.
    #[derive(Clone, Default)]
    struct Lists {
        /// `None` refuses the VLAN list.
        vlan_rows: Option<Vec<LinkMessage>>,
        links: Vec<LinkMessage>,
        /// The kernel flags the link list as interrupted.
        interrupted: bool,
    }

    /// A kernel that answers `reads` in turn; the last one repeats. Its FDB
    /// holds one local MAC on port 12. Also returns how many reads it took.
    fn kernel(reads: Vec<Lists>) -> (FdbRequest, Arc<AtomicUsize>) {
        let taken = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&taken);
        let request = FdbRequest::from_handle(scripted_socket::handle(move |request| {
            if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetNeighbour(_)) =
                &request.payload
            {
                let mut row = NeighbourMessage::default();
                row.header.family = AddressFamily::Bridge;
                row.header.ifindex = 12;
                row.header.flags = NeighbourFlags::Controller;
                row.attributes = vec![
                    NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1]),
                    NeighbourAttribute::Vlan(VLAN),
                ];
                return scripted_socket::dump((
                    vec![RouteNetlinkMessage::NewNeighbour(row)],
                    false,
                ));
            }
            let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(get)) = &request.payload
            else {
                panic!("unexpected request: {request:?}");
            };
            let lists = &reads[count.load(Ordering::Relaxed).min(reads.len() - 1)];
            let mut flags = NLM_F_MULTIPART;
            let rows = if get.header.interface_family == AddressFamily::Bridge {
                assert_eq!(
                    get.attributes,
                    [LinkAttribute::ExtMask(vec![
                        LinkExtentMask::BrvlanCompressed
                    ])]
                );
                let Some(rows) = &lists.vlan_rows else {
                    let mut refused = ErrorMessage::default();
                    refused.code = std::num::NonZeroI32::new(-libc::EOPNOTSUPP);
                    return vec![(NetlinkPayload::Error(refused), 0)];
                };
                rows
            } else {
                count.fetch_add(1, Ordering::Relaxed);
                if lists.interrupted {
                    flags |= NLM_F_DUMP_INTR;
                }
                &lists.links
            };
            rows.iter()
                .map(|row| NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(row.clone())))
                .chain([NetlinkPayload::Done(DoneMessage::default())])
                .map(|payload| (payload, flags))
                .collect()
        }));
        (request, taken)
    }

    /// Inventory of one pass over `reads`, and how many reads it took.
    async fn pass(reads: Vec<Lists>) -> (Result<LinkCache, DataplaneError>, usize) {
        let (mut request, taken) = kernel(reads);
        let cache = dump_pass_links(&mut request).await;
        (cache, taken.load(Ordering::Relaxed))
    }

    async fn pass_ok(reads: Vec<Lists>) -> LinkCache {
        pass(reads).await.0.unwrap()
    }

    fn vlan_row(ifindex: u32, vlans: &[u16]) -> LinkMessage {
        let mut row = LinkMessage::default();
        row.header.interface_family = AddressFamily::Bridge;
        row.header.index = ifindex;
        if !vlans.is_empty() {
            row.attributes.push(LinkAttribute::AfSpecBridge(
                vlans
                    .iter()
                    .map(|&vid| {
                        AfSpecBridge::VlanInfo(BridgeVlanInfo {
                            flags: BridgeVlanInfoFlags::empty(),
                            vid,
                        })
                    })
                    .collect(),
            ));
        }
        row
    }

    fn link(ifindex: u32, name: &str, attributes: Vec<LinkAttribute>) -> LinkMessage {
        let mut link = LinkMessage::default();
        link.header.index = ifindex;
        link.header.flags = LinkFlags::Up;
        link.attributes = attributes;
        link.attributes.push(LinkAttribute::IfName(name.into()));
        link
    }

    fn bridge(ifindex: u32, name: &str, filtering: bool) -> LinkMessage {
        link(
            ifindex,
            name,
            vec![LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Bridge),
                LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::VlanFiltering(filtering)])),
            ])],
        )
    }

    fn port(ifindex: u32, name: &str, master: u32) -> LinkMessage {
        link(ifindex, name, vec![LinkAttribute::Controller(master)])
    }

    fn vxlan() -> LinkMessage {
        link(
            VXLAN,
            "vx100",
            vec![
                LinkAttribute::Controller(BRIDGE),
                LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(InfoKind::Vxlan),
                    LinkInfo::Data(InfoData::Vxlan(vec![
                        InfoVxlan::Id(100),
                        InfoVxlan::Local("10.0.0.1".parse().unwrap()),
                        InfoVxlan::Learning(false),
                    ])),
                ]),
            ],
        )
    }

    /// A filtering bridge with one VXLAN port, both carrying the VLAN.
    fn healthy() -> Lists {
        Lists {
            vlan_rows: Some(vec![vlan_row(BRIDGE, &[VLAN]), vlan_row(VXLAN, &[VLAN])]),
            links: vec![bridge(BRIDGE, "br0", true), vxlan()],
            interrupted: false,
        }
    }

    fn without_vlan_row(ifindex: u32) -> Lists {
        let mut lists = healthy();
        let rows = lists.vlan_rows.as_mut().unwrap();
        rows.retain(|row| row.header.index != ifindex);
        lists
    }

    /// An interrupted read that lost the VXLAN port.
    fn interrupted_without_vxlan() -> Lists {
        let mut lists = healthy();
        lists.links.pop();
        lists.interrupted = true;
        lists
    }

    fn instances() -> EvpnInstanceTable {
        let instance = EvpnInstance::new(
            EvpnInstanceId::new(100).unwrap(),
            RouteDistinguisher::new([0; 8]),
            vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: 100,
            }],
            "10.0.0.1".parse().unwrap(),
            Some("br0".into()),
            false,
        )
        .unwrap()
        .with_bridge_vlan(Some(BridgeVlan::new(u32::from(VLAN)).unwrap()));
        let mut instances = EvpnInstanceTable::new();
        instances.insert(instance).unwrap();
        instances
    }

    /// The verdict of one VLAN-aware instance, as the probe decides it.
    fn verdict(cache: &LinkCache) -> Result<InstanceProbe, ProbeError> {
        let instances = instances();
        let vni = EvpnInstanceId::new(100).unwrap();
        check_vlan_evidence(&instances, cache)?;
        Ok(probe_instances(&instances, cache).get(vni).unwrap().clone())
    }

    fn assert_unknown(cache: &LinkCache, ifindex: u32) {
        match verdict(cache) {
            Err(ProbeError::VlanInventory { reason }) => {
                assert!(reason.ends_with(&format!("ifindex {ifindex}")), "{reason}");
            }
            other => panic!("a missing VLAN row was read as a verdict: {other:?}"),
        }
    }

    fn assert_ready(cache: &LinkCache) {
        let verdict = verdict(cache);
        assert!(matches!(verdict, Ok(InstanceProbe::Ready)), "{verdict:?}");
    }

    fn assert_not_ready(cache: &LinkCache, why: &str) {
        match verdict(cache) {
            Ok(InstanceProbe::NotReady { reason }) if reason.contains(why) => {}
            other => panic!("want {why:?}, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn complete_lists_are_read_once() {
        let (cache, reads) = pass(vec![healthy()]).await;
        assert_ready(&cache.unwrap());
        assert_eq!(reads, 1);
    }

    #[tokio::test]
    async fn vlan_row_missing_once_is_read_again() {
        for ifindex in [BRIDGE, VXLAN] {
            assert_ready(&pass_ok(vec![without_vlan_row(ifindex), healthy()]).await);
        }
    }

    #[tokio::test]
    async fn each_read_can_miss_another_vlan_row() {
        let mut reads = vec![without_vlan_row(VXLAN), without_vlan_row(BRIDGE)];
        for lists in &mut reads {
            lists.links.push(port(12, "swp1", BRIDGE));
        }
        let rows = reads[0].vlan_rows.as_mut().unwrap();
        rows.push(vlan_row(12, &[]));
        assert_ready(&pass_ok(reads.clone()).await);
        // The newest row wins over an older one.
        reads[0] = healthy();
        reads[0].links.push(port(12, "swp1", BRIDGE));
        reads[1] = healthy();
        reads[1].vlan_rows = Some(vec![vlan_row(VXLAN, &[])]);
        assert_not_ready(&pass_ok(reads).await, "has no VLAN inventory");
    }

    /// The VXLAN port had no VLANs during the first read. Its row is
    /// missing from later ones, so its VLANs may be back.
    #[tokio::test]
    async fn older_row_without_vlans_decides_nothing() {
        let mut empty = healthy();
        empty.vlan_rows = Some(vec![vlan_row(BRIDGE, &[VLAN]), vlan_row(VXLAN, &[])]);
        empty.interrupted = true;
        let lost = without_vlan_row(VXLAN);
        let (cache, reads) = pass(vec![empty.clone(), lost.clone(), healthy()]).await;
        assert_ready(&cache.unwrap());
        assert_eq!(reads, LINK_READS);
        let (cache, reads) = pass(vec![empty, lost]).await;
        assert_out_of_date(&cache.unwrap(), VXLAN);
        assert_eq!(reads, LINK_READS);
    }

    /// Interrupted link lists can lose the live VXLAN port too, so being in
    /// only some of them doesn't make it a port that came or went.
    #[tokio::test]
    async fn vxlan_port_without_any_vlan_row_is_unknown() {
        let mut full = without_vlan_row(VXLAN);
        full.interrupted = true;
        let mut lost = full.clone();
        lost.links.pop();
        for reads in [
            [lost.clone(), lost.clone(), full.clone()],
            [full.clone(), full, lost],
        ] {
            assert_unknown(&pass_ok(reads.to_vec()).await, VXLAN);
        }
    }

    #[tokio::test]
    async fn vlan_row_missing_from_every_read_is_unknown() {
        let mut access = healthy();
        access.links.push(port(12, "swp1", BRIDGE));
        for (lists, ifindex) in [
            (without_vlan_row(BRIDGE), BRIDGE),
            (without_vlan_row(VXLAN), VXLAN),
            (access, 12),
        ] {
            let (cache, reads) = pass(vec![lists]).await;
            assert_unknown(&cache.unwrap(), ifindex);
            assert_eq!(reads, LINK_READS);
        }
    }

    /// The VLAN can be back since the older row was read.
    #[tokio::test]
    async fn older_row_without_the_vlan_is_unknown() {
        for (ifindex, row) in [(BRIDGE, 0), (VXLAN, 1)] {
            let mut first = healthy();
            first.interrupted = true;
            first.vlan_rows.as_mut().unwrap()[row] = vlan_row(ifindex, &[VLAN + 1]);
            let without = without_vlan_row(ifindex);
            let cache = pass_ok(vec![first.clone(), without]).await;
            assert_out_of_date(&cache, ifindex);

            // With the VLAN it shows that the instance is ready.
            let mut before = healthy();
            before.interrupted = true;
            assert_ready(&pass_ok(vec![before.clone(), without_vlan_row(ifindex)]).await);

            // The last list itself does decide that the VLAN is missing.
            assert_not_ready(&pass_ok(vec![before, first]).await, "VLAN");
        }
    }

    /// Two reads that leave an older VXLAN row, with `vlan` only.
    fn older_vxlan_row(vlan: u16) -> Vec<Lists> {
        let mut first = healthy();
        first.interrupted = true;
        first.vlan_rows.as_mut().unwrap()[1] = vlan_row(VXLAN, &[vlan]);
        vec![first, without_vlan_row(VXLAN)]
    }

    fn assert_out_of_date(cache: &LinkCache, ifindex: u32) {
        let verdict = verdict(cache);
        let Err(ProbeError::VlanInventory { reason }) = verdict else {
            panic!("an older row decided: {verdict:?}");
        };
        let want = format!("the VLAN row for ifindex {ifindex} is out of date");
        assert_eq!(reason, want);
    }

    /// An older row holds the pass only if it alone makes the instance not
    /// ready. Other evidence still counts.
    #[tokio::test]
    async fn older_row_does_not_hide_another_fault() {
        type Fault = fn(&mut BridgeLink);
        let older = pass_ok(older_vxlan_row(VLAN + 1)).await;
        assert_out_of_date(&older, VXLAN);
        let faults: [(Fault, &str); 4] = [
            (|bridge| bridge.up = false, "br0 is administratively down"),
            (|bridge| bridge.vlans.clear(), "br0 does not carry VLAN"),
            (|bridge| bridge.vxlan_ports[0].up = false, "VXLAN port"),
            (
                // The newest row shows that the instance's own port lacks
                // the VLAN; the older row belongs to another VNI's port.
                |bridge| {
                    let mut own = bridge.vxlan_ports[0].clone();
                    own.ifindex = 13;
                    bridge.vxlan_ports[0].vni = 200;
                    bridge.vxlan_ports.push(own);
                    let mut row = bridge.port_vlan_inventory[0].clone();
                    row.ifindex = 13;
                    bridge.port_vlan_inventory.push(row);
                },
                "ifindex 13 on bridge br0 does not carry VLAN",
            ),
        ];
        for (fault, why) in faults {
            let mut cache = pass_ok(older_vxlan_row(VLAN + 1)).await;
            fault(cache.bridges.get_mut("br0").unwrap());
            assert_not_ready(&cache, why);
        }
        // An older row of the instance's own port still holds the pass.
        let (fault, _) = faults[3];
        let mut cache = pass_ok(older_vxlan_row(VLAN)).await;
        let bridge = cache.bridges.get_mut("br0").unwrap();
        fault(bridge);
        bridge.port_vlan_inventory.pop();
        cache.older_vlan_rows = HashSet::from([13]);
        assert_out_of_date(&cache, 13);
        // The older row has the VLAN, the newest bridge row doesn't.
        let mut cache = pass_ok(older_vxlan_row(VLAN)).await;
        assert_ready(&cache);
        cache.bridges.get_mut("br0").unwrap().vlans.clear();
        assert_not_ready(&cache, "br0 does not carry VLAN");
    }

    fn svd(ifindex: u32, up: bool) -> KernelSvdVxlanInfo {
        KernelSvdVxlanInfo {
            ifindex,
            up,
            vnifilter: true,
            local_ip: None,
            learning_disabled: Some(true),
        }
    }

    /// A port that is down can't make the instance ready, whatever its VLAN
    /// row says. Another port that is up doesn't change that. Neither port
    /// has a mapping for the VNI.
    #[tokio::test]
    async fn older_row_of_a_port_that_is_down_does_not_hold_the_pass() {
        let mut cache = pass_ok(older_vxlan_row(VLAN + 1)).await;
        cache.older_vlan_rows = HashSet::from([13]);
        let bridge = cache.bridges.get_mut("br0").unwrap();
        bridge.vxlan_ports.clear();
        bridge.svd_vxlan_ports = vec![svd(12, true), svd(13, false)];
        assert_not_ready(&cache, "has 0 VXLAN ports");
        // The older row of the port that is up still holds the pass, also
        // behind one that is down.
        cache.older_vlan_rows = HashSet::from([12]);
        assert_out_of_date(&cache, 12);
        cache.older_vlan_rows = HashSet::from([12, 13]);
        let bridge = cache.bridges.get_mut("br0").unwrap();
        bridge.svd_vxlan_ports.reverse();
        assert_out_of_date(&cache, 12);
    }

    /// The instance's fixed-VNI port is down. A collect-metadata port without
    /// a mapping is up.
    #[tokio::test]
    async fn collect_metadata_port_does_not_stand_in_for_the_fixed_one() {
        let mut cache = pass_ok(older_vxlan_row(VLAN + 1)).await;
        let bridge = cache.bridges.get_mut("br0").unwrap();
        bridge.vxlan_ports[0].up = false;
        bridge.svd_vxlan_ports = vec![svd(12, true)];
        assert_not_ready(&cache, "does not carry VLAN");
        cache.bridges.get_mut("br0").unwrap().vxlan_ports[0].up = true;
        assert_out_of_date(&cache, VXLAN);
    }

    /// An older row of the bridge holds the pass if the port that has the
    /// mapping is up.
    #[tokio::test]
    async fn older_bridge_row_needs_the_mapped_port() {
        for up in [true, false] {
            let mut cache = pass_ok(older_vxlan_row(VLAN + 1)).await;
            cache.older_vlan_rows = HashSet::from([BRIDGE]);
            let bridge = cache.bridges.get_mut("br0").unwrap();
            bridge.vlans.clear();
            bridge.vxlan_ports.clear();
            bridge.svd_vxlan_ports = vec![svd(VXLAN, up), svd(12, true)];
            let row = &mut bridge.port_vlan_inventory[0];
            row.vlans[0].vid = VLAN;
            row.vlan_tunnels = vec![mapping()];
            if up {
                assert_out_of_date(&cache, BRIDGE);
            } else {
                assert_not_ready(&cache, "br0 does not carry VLAN");
            }
        }
    }

    fn mapping() -> KernelBridgeVlanTunnelInfo {
        KernelBridgeVlanTunnelInfo {
            vid: Some(VLAN),
            tunnel_id: Some(100),
            flags: KernelBridgeVlanFlags::default(),
        }
    }

    /// With a collect-metadata port, the tunnel mapping can be out of date
    /// as well as the VLAN.
    #[tokio::test]
    async fn older_row_without_the_tunnel_mapping_is_unknown() {
        let mut cache = pass_ok(vec![healthy()]).await;
        let bridge = cache.bridges.get_mut("br0").unwrap();
        bridge.vxlan_ports.clear();
        bridge.svd_vxlan_ports = vec![svd(VXLAN, true)];
        assert_not_ready(&cache, "has 0 VXLAN ports");
        cache.older_vlan_rows.insert(VXLAN);
        assert_out_of_date(&cache, VXLAN);
        cache.bridges.get_mut("br0").unwrap().port_vlan_inventory[0].vlan_tunnels = vec![mapping()];
        assert_ready(&cache);
    }

    /// The snapshot reads its own inventory after the probe. An older row
    /// there would leave out the live local MAC, and with it the ownership
    /// of peer-synced rows.
    #[tokio::test]
    async fn snapshot_does_not_lose_local_macs_to_an_older_row() {
        let without_vlan = |ifindex: u32| {
            let mut first = healthy();
            first.interrupted = true;
            let row = usize::from(ifindex == VXLAN);
            first.vlan_rows.as_mut().unwrap()[row] = vlan_row(ifindex, &[VLAN + 1]);
            first
        };
        let mut unmapped = without_vlan(VXLAN);
        unmapped.interrupted = false;
        for (after_probe, want) in [
            (older_vxlan_row(VLAN), Ok(1)),
            (older_vxlan_row(VLAN + 1), Err(VXLAN)),
            (
                vec![without_vlan(BRIDGE), without_vlan_row(BRIDGE)],
                Err(BRIDGE),
            ),
            // The newest list itself shows that the VLAN is gone.
            (vec![unmapped], Ok(0)),
        ] {
            let mut reads = vec![healthy()];
            reads.extend(after_probe);
            for lists in &mut reads {
                lists.links.push(port(12, "swp1", BRIDGE));
                lists
                    .vlan_rows
                    .as_mut()
                    .unwrap()
                    .push(vlan_row(12, &[VLAN]));
            }
            let mut dataplane = LinuxDataplane::connect().await.unwrap();
            dataplane.fdb_request = kernel(reads).0;
            let probes = dataplane.probe(&instances()).await.unwrap();
            assert!(probes.is_ready(EvpnInstanceId::new(100).unwrap()));
            let snapshot = dataplane.dump_snapshot().await;
            let got = snapshot.map(|s| s.local_fdb.len());
            match want {
                Ok(rows) => assert_eq!(got.unwrap(), rows),
                Err(ifindex) => {
                    let error = got.unwrap_err().to_string();
                    let want = format!("ifindex {ifindex} is out of date");
                    assert!(error.ends_with(&want), "{error}");
                }
            }
        }
    }

    #[tokio::test]
    async fn port_listed_without_vlans_is_not_ready() {
        let mut lists = healthy();
        lists.vlan_rows = Some(vec![vlan_row(BRIDGE, &[VLAN]), vlan_row(VXLAN, &[])]);
        let (cache, reads) = pass(vec![lists]).await;
        assert_not_ready(&cache.unwrap(), "has no VLAN inventory");
        assert_eq!(reads, 1);
    }

    #[tokio::test]
    async fn missing_rows_elsewhere_do_not_matter() {
        let mut lists = healthy();
        lists.links.extend([
            bridge(20, "docker0", false),
            port(21, "veth1", 20),
            link(22, "eth0", vec![]),
        ]);
        let (cache, reads) = pass(vec![lists]).await;
        assert_ready(&cache.unwrap());
        assert_eq!(reads, 1);
    }

    #[tokio::test]
    async fn second_empty_row_keeps_the_vlans() {
        let mut lists = healthy();
        lists.vlan_rows.as_mut().unwrap().push(vlan_row(VXLAN, &[]));
        assert_ready(&pass_ok(vec![lists]).await);
    }

    #[tokio::test]
    async fn refused_vlan_list_is_not_read_again() {
        let mut lists = healthy();
        lists.vlan_rows = None;
        let (cache, reads) = pass(vec![lists]).await;
        assert!(matches!(
            verdict(&cache.unwrap()),
            Err(ProbeError::VlanInventory { .. })
        ));
        assert_eq!(reads, 1);
    }

    #[tokio::test]
    async fn interrupted_link_list_is_read_again() {
        assert_ready(&pass_ok(vec![interrupted_without_vxlan(), healthy()]).await);
    }

    #[tokio::test]
    async fn link_lost_by_one_interrupted_read_is_kept() {
        let mut full = healthy();
        full.interrupted = true;
        let (cache, reads) = pass(vec![full, interrupted_without_vxlan()]).await;
        assert_ready(&cache.unwrap());
        assert_eq!(reads, LINK_READS);
    }

    /// The kernel interrupts every read and always loses the same live
    /// port. Its VLAN rows show that it is there, so nothing is decided.
    #[tokio::test]
    async fn live_port_lost_by_every_interrupted_read_is_unknown() {
        let (cache, reads) = pass(vec![interrupted_without_vxlan()]).await;
        let error = cache.expect_err("a live port was read as gone");
        assert!(error.to_string().ends_with("ifindex 11"), "{error}");
        assert_eq!(reads, LINK_READS);
    }

    #[tokio::test]
    async fn port_gone_during_interrupted_reads_is_not_ready() {
        let mut gone = interrupted_without_vxlan();
        gone.vlan_rows.as_mut().unwrap().pop();
        let cache = pass_ok(vec![gone]).await;
        assert_not_ready(&cache, "has 0 VXLAN ports");
    }

    /// Access ports that come and go between the two lists of each read
    /// say nothing about the ports that stay.
    #[tokio::test]
    async fn short_lived_ports_do_not_hold_the_pass() {
        let removed = |ifindex| {
            let mut lists = healthy();
            lists.interrupted = true;
            lists
                .vlan_rows
                .as_mut()
                .unwrap()
                .push(vlan_row(ifindex, &[VLAN]));
            lists
        };
        assert_ready(&pass_ok(vec![removed(20), removed(21), removed(22)]).await);
        let created = |ifindex| {
            let mut lists = healthy();
            lists.interrupted = true;
            lists.links.push(port(ifindex, "swp1", BRIDGE));
            lists
        };
        assert_ready(&pass_ok(vec![created(20), created(21), created(22)]).await);
    }

    /// A port that only older link lists show, and no VLAN list, came and
    /// went between two reads.
    #[tokio::test]
    async fn port_gone_again_after_one_read_does_not_hold_the_pass() {
        let mut quiet = healthy();
        quiet.interrupted = true;
        let mut created = quiet.clone();
        created.links.push(port(20, "swp1", BRIDGE));
        assert_ready(&pass_ok(vec![created, quiet]).await);
    }

    /// A port deleted and created again under its name, between the lists
    /// of the last read, was not lost: earlier link lists show it.
    #[tokio::test]
    async fn port_replaced_during_the_last_read_does_not_hold_the_pass() {
        let mut old = healthy();
        old.interrupted = true;
        let rows = old.vlan_rows.as_mut().unwrap();
        rows.push(vlan_row(20, &[VLAN]));
        let mut new = old.clone();
        old.links.push(port(20, "swp1", BRIDGE));
        new.links.push(port(21, "swp1", BRIDGE));
        assert_ready(&pass_ok(vec![old.clone(), old, new]).await);
    }

    #[tokio::test]
    async fn clean_read_decides_alone() {
        let mut full = healthy();
        full.interrupted = true;
        let mut gone = healthy();
        gone.links.pop();
        let cache = pass_ok(vec![full, gone]).await;
        assert_not_ready(&cache, "has 0 VXLAN ports");
    }

    #[tokio::test]
    async fn replaced_link_is_not_listed_twice() {
        let mut old = healthy();
        old.interrupted = true;
        let mut new = old.clone();
        new.links[1].header.index = 12;
        new.vlan_rows = Some(vec![vlan_row(BRIDGE, &[VLAN]), vlan_row(12, &[VLAN])]);
        let cache = pass_ok(vec![old, new]).await;
        assert_ready(&cache);
        assert_eq!(cache.vxlan_links["vx100"].ifindex, 12);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_kernel_ends_the_pass_at_one_deadline() {
        let started = tokio::time::Instant::now();
        let mut request = FdbRequest::from_handle(scripted_socket::handle(|_| vec![]));
        let result = tokio::time::timeout(DUMP_TIMEOUT * 4, dump_pass_links(&mut request))
            .await
            .expect("the link reads waited without a limit");
        let err = result.expect_err("silent dump must fail");
        assert!(
            matches!(err, DataplaneError::Unconfirmed(_)),
            "timed-out dump_pass_links must preserve Unconfirmed: {err:?}"
        );
        assert!(err.stops_fdb_pass());
        assert!(started.elapsed() <= DUMP_TIMEOUT + Duration::from_secs(1));
        assert!(request.is_retired());

        // Silence on the second (link) dump after a clean bridge VLAN dump
        // also preserves Unconfirmed.
        let mut request =
            FdbRequest::from_handle(scripted_socket::handle(|msg| match &msg.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query))
                    if query.header.interface_family == AddressFamily::Bridge =>
                {
                    scripted_socket::dump((Vec::new(), false))
                }
                _ => Vec::new(),
            }));
        let err = tokio::time::timeout(DUMP_TIMEOUT * 4, dump_pass_links(&mut request))
            .await
            .expect("link dump waited without a limit")
            .expect_err("silent link dump must fail");
        assert!(
            matches!(err, DataplaneError::Unconfirmed(_)),
            "timed-out link dump must preserve Unconfirmed: {err:?}"
        );
        assert!(err.stops_fdb_pass());
        assert!(request.is_retired());

        // bridge_reap_inventory preserves Unconfirmed too.
        let mut request = FdbRequest::from_handle(scripted_socket::handle(|_| vec![]));
        let err = tokio::time::timeout(DUMP_TIMEOUT * 4, bridge_reap_inventory(&mut request))
            .await
            .expect("bridge_reap_inventory waited without a limit")
            .expect_err("silent bridge_reap_inventory must fail");
        assert!(
            matches!(err, DataplaneError::Unconfirmed(_)),
            "timed-out bridge_reap_inventory must preserve Unconfirmed: {err:?}"
        );
        assert!(err.stops_fdb_pass());
        assert!(request.is_retired());
    }
}

/// Lists read without a request socket, from a scripted kernel.
#[cfg(test)]
mod list_read_tests {
    use std::sync::atomic::Ordering;

    use netlink_packet_core::{ErrorMessage, NetlinkPayload};

    use super::super::request::{DUMP_TIMEOUT, FdbRequest};
    use super::super::scripted_socket::{self, List, dump, lists};
    use super::*;

    fn link(ifindex: u32, name: &str) -> RouteNetlinkMessage {
        let mut link = LinkMessage::default();
        link.header.index = ifindex;
        link.attributes.push(LinkAttribute::IfName(name.into()));
        RouteNetlinkMessage::NewLink(link)
    }

    fn address(ifindex: u32) -> RouteNetlinkMessage {
        let mut address = AddressMessage::default();
        address.header.index = ifindex;
        RouteNetlinkMessage::NewAddress(address)
    }

    /// The links one read of `links` returns, in order, and its dumps.
    async fn read(links: Vec<List>) -> (Vec<(u32, String)>, usize) {
        let (handle, dumps) = lists(links, vec![]);
        let mut links: Vec<_> = read_links(&handle)
            .await
            .unwrap()
            .iter()
            .map(|link| (link.header.index, link_kind_and_name(link).1.unwrap()))
            .collect();
        links.sort();
        (links, dumps.load(Ordering::Relaxed))
    }

    fn named(links: &[(u32, &str)]) -> Vec<(u32, String)> {
        links.iter().map(|&(i, name)| (i, name.into())).collect()
    }

    #[tokio::test]
    async fn an_interrupted_list_is_read_again() {
        let read = read(vec![
            (vec![link(1, "eth1")], true),
            (vec![link(1, "eth1"), link(2, "eth2")], false),
        ])
        .await;
        assert_eq!(read, (named(&[(1, "eth1"), (2, "eth2")]), 2));
    }

    /// A list the kernel vouches for is complete: a link only an earlier
    /// one shows was removed.
    #[tokio::test]
    async fn a_clean_list_decides_alone() {
        let first = (vec![link(1, "eth1"), link(2, "eth2")], true);
        let read = read(vec![first, (vec![link(1, "eth1")], false)]).await;
        assert_eq!(read, (named(&[(1, "eth1")]), 2));
    }

    /// Constant change must not stop the reader, nor hide a link that any
    /// of the lists shows.
    #[tokio::test]
    async fn older_lists_fill_the_gaps_when_the_kernel_keeps_interrupting() {
        let read = read(vec![
            (vec![link(2, "eth2"), link(3, "moved")], true),
            (vec![link(1, "eth1")], true),
            (vec![link(4, "moved")], true),
        ])
        .await;
        assert_eq!(
            read,
            (named(&[(1, "eth1"), (2, "eth2"), (4, "moved")]), 3),
            "a name belongs to the newest link that has it"
        );
    }

    #[tokio::test]
    async fn interrupted_addresses_are_read_again() {
        let (handle, dumps) = lists(
            vec![],
            vec![
                (vec![address(1)], true),
                (vec![address(1), address(2)], false),
            ],
        );
        let read = read_addresses(&handle).await.unwrap();
        assert_eq!((read.len(), dumps.load(Ordering::Relaxed)), (2, 2));
    }

    /// All reads can leave out the same live row, so a reader that must not
    /// miss one gets an error instead of what the lists have in common.
    #[tokio::test]
    async fn lists_the_kernel_keeps_interrupting_are_not_complete() {
        let (handle, dumps) = lists(
            vec![(vec![link(1, "eth1")], true)],
            vec![(vec![address(1)], true)],
        );
        assert!(read_every_link(&handle).await.is_err());
        assert!(read_addresses(&handle).await.is_err());
        assert_eq!(dumps.load(Ordering::Relaxed), 2 * LINK_READS);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_kernel_ends_the_read_at_one_deadline() {
        let started = tokio::time::Instant::now();
        let handle = scripted_socket::handle(|_| vec![]);
        let result = tokio::time::timeout(DUMP_TIMEOUT * 4, read_links(&handle))
            .await
            .expect("the link read waited without a limit");
        assert!(result.is_err());
        assert!(started.elapsed() <= DUMP_TIMEOUT + std::time::Duration::from_secs(1));
    }

    /// All reads share one limit: the kernel answers each in time, but
    /// interrupts every one of them.
    #[tokio::test(start_paused = true)]
    async fn slow_interrupted_reads_share_one_deadline() {
        let slow = || scripted_socket::slow(DUMP_TIMEOUT * 2 / 5, |_| dump((vec![], true)));
        let started = tokio::time::Instant::now();
        assert!(read_links(&slow()).await.is_err());
        assert_eq!(started.elapsed().as_secs(), DUMP_TIMEOUT.as_secs());
        assert!(read_addresses(&slow()).await.is_err());
        let started = tokio::time::Instant::now();
        let mut request = FdbRequest::from_handle(slow());
        assert!(dump_pass_links(&mut request).await.is_err());
        assert_eq!(started.elapsed().as_secs(), DUMP_TIMEOUT.as_secs());
    }

    /// The inventory behind the startup cache and the read before a managed
    /// device changes, with and without a VLAN list.
    #[tokio::test]
    async fn the_handle_inventory_reads_an_interrupted_list_again() {
        for refuse_vlans in [false, true] {
            let mut links = vec![
                (vec![link(1, "eth1"), link(2, "eth2")], false),
                (vec![link(1, "eth1")], true),
            ];
            let handle = scripted_socket::handle(move |request| {
                let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(get)) =
                    &request.payload
                else {
                    panic!("unexpected request: {request:?}");
                };
                if get.header.interface_family != AddressFamily::Bridge {
                    scripted_socket::dump(links.pop().unwrap())
                } else if refuse_vlans {
                    let mut refused = ErrorMessage::default();
                    refused.code = std::num::NonZeroI32::new(-libc::EOPNOTSUPP);
                    vec![(NetlinkPayload::Error(refused), 0)]
                } else {
                    scripted_socket::dump((vec![], false))
                }
            });
            let cache = dump_links(&handle).await.unwrap();
            assert!(cache.all_link_names.contains_key("eth2"));
            assert_eq!(cache.vlan_inventory_error.is_some(), refuse_vlans);
        }
    }
}
