//! Per-instance readiness checks.
//!
//! Walks every [`rustbgpd_evpn::EvpnInstance`] and emits a
//! [`crate::InstanceProbe`] result based on the link cache from
//! [`crate::linux::links`].
//!
//! Per ADR-0054 §4 and ADR-0089 the probe verifies topology before it
//! reports `Ready`:
//!
//! 1. The named bridge exists and is administratively up.
//! 2. Legacy instances (`bridge_vlan = None`) use the historical
//!    one-bridge-one-VXLAN shape and require `vlan_filtering=0`.
//! 3. ADR-0089 instances (`bridge_vlan = Some(VID)`) require
//!    `vlan_filtering=1`, and either:
//!    - a unique fixed-VNI VXLAN member whose VNI matches the instance, or
//!    - a unique collect-metadata / SVD VXLAN member whose bridge VLAN
//!      tunnel mapping ties `VID` to the instance VNI.
//!      The bridge and selected VXLAN member must both carry `VID`.
//! 4. A fixed-VNI member's `local` source IP must match `local_vtep_ip`.
//!    An SVD member may omit `local`, but any reported address must match.
//! 5. The selected VXLAN member must be administratively up.
//! 6. Both shapes require kernel learning to be disabled; SVD also requires
//!    `vnifilter`. A fixed-VNI member with the instance VNI and an SVD member
//!    with the matching VLAN/tunnel mapping are ambiguous before selection.
//!
//! Any failed check produces `NotReady` with an operator-facing
//! reason. Instances with `bridge = None` produce `Unbound` and are
//! excluded from reconcile entirely.

use rustbgpd_evpn::{EvpnInstance, EvpnInstanceTable};

use crate::snapshot::{
    InstanceProbe, InstanceProbes, KernelBridgePortVlanInfo, KernelSvdVxlanInfo, KernelVxlanInfo,
    vlan_rows_contain,
};

use super::links::{
    BridgeLink, LinkCache, matching_svd_vxlan_ports, unique_fdb_vxlan_target_for_vni,
};

pub(crate) fn probe_instances(instances: &EvpnInstanceTable, cache: &LinkCache) -> InstanceProbes {
    let mut probes = InstanceProbes::new();
    for inst in instances.iter() {
        let verdict = probe_one(inst, cache);
        let target_resolved = unique_fdb_vxlan_target_for_vni(cache, inst.id).is_ok();
        probes.insert(inst.id, verdict);
        probes.set_target_resolved(inst.id, target_resolved);
        // Surface the bridge MAC alongside the probe outcome when
        // the kernel reported one. SVI-MAC origination consumes this
        // via `InstanceDataplaneStatus.bridge_mac` rather than
        // re-walking the LinkCache itself (ADR-0054 §1).
        if let Some(bridge_name) = inst.bridge.as_deref()
            && let Some(bridge) = cache.bridges.get(bridge_name)
            && let Some(mac) = bridge.mac
        {
            probes.set_bridge_mac(inst.id, mac);
        }
    }
    probes
}

/// Verdict on the optional `AF_BRIDGE` VLAN/tunnel evidence for this
/// pass.
///
/// Returns `Ok(true)` when a bound VLAN-aware (ADR-0089) or SVD instance
/// requires the extension rows and the dump produced them, `Ok(false)`
/// when no configured instance reads them, and
/// [`crate::ProbeError::VlanInventory`] when one requires evidence the
/// dump could not produce. An empty inventory from a failed extension
/// dump must never be read as "the VLAN does not exist": that would turn
/// missing evidence into an observed `NotReady` and drain owned rows. The
/// same goes for an instance that is not ready by an older VLAN row.
pub(crate) fn check_vlan_evidence(
    instances: &EvpnInstanceTable,
    cache: &LinkCache,
) -> Result<bool, crate::ProbeError> {
    let required = instances.iter().any(|inst| {
        inst.bridge_vlan.is_some()
            && inst
                .bridge
                .as_deref()
                .and_then(|name| cache.bridges.get(name))
                .is_some_and(|bridge| bridge.vlan_filtering)
    });
    if !required {
        return Ok(false);
    }
    match &cache.vlan_inventory_error {
        Some(reason) => Err(crate::ProbeError::VlanInventory {
            reason: reason.clone(),
        }),
        None => match instances.iter().find_map(|inst| older_row(inst, cache)) {
            Some(reason) => Err(crate::ProbeError::VlanInventory { reason }),
            None => Ok(true),
        },
    }
}

/// The older VLAN row that alone makes a VLAN-aware instance not ready. A
/// bridge that is down, or a VXLAN port that isn't usable, decides without it.
fn older_row(inst: &EvpnInstance, cache: &LinkCache) -> Option<String> {
    let name = inst.bridge.as_deref()?;
    let bridge = cache.bridges.get(name).filter(|bridge| bridge.up)?;
    let usable = |ifindex: u32| {
        let fixed = bridge.vxlan_ports.iter();
        let svd = bridge.svd_vxlan_ports.iter();
        fixed
            .filter(|port| port.ifindex == ifindex)
            .map(|port| probe_vxlan_attrs(inst, name, port))
            .chain(
                svd.filter(|port| port.ifindex == ifindex)
                    .map(|port| probe_svd_vxlan_attrs(inst, name, port)),
            )
            .any(|verdict| matches!(verdict, InstanceProbe::Ready))
    };
    let vlan = inst.bridge_vlan?.as_u16();
    cache.older_row_hiding(bridge, vlan, inst.id.as_u32(), usable)
}

fn probe_one(inst: &EvpnInstance, cache: &LinkCache) -> InstanceProbe {
    let Some(bridge_name) = inst.bridge.as_deref() else {
        return InstanceProbe::Unbound;
    };
    let Some(bridge) = cache.bridges.get(bridge_name) else {
        return InstanceProbe::NotReady {
            reason: format!("bridge {bridge_name} not found"),
        };
    };
    if !bridge.up {
        return InstanceProbe::NotReady {
            reason: format!("bridge {bridge_name} is administratively down"),
        };
    }
    if bridge.vlan_filtering {
        if let Some(bridge_vlan) = inst.bridge_vlan {
            return probe_vlan_aware_bridge(inst, bridge_name, bridge, bridge_vlan.as_u16());
        }
        return InstanceProbe::NotReady {
            reason: format!(
                "bridge {bridge_name} is VLAN-aware (vlan_filtering=1); \
                 configure bridge_vlan to enable ADR-0089 VLAN-aware readiness"
            ),
        };
    }
    if let Some(bridge_vlan) = inst.bridge_vlan {
        return InstanceProbe::NotReady {
            reason: format!(
                "instance has bridge_vlan={} but bridge {bridge_name} has vlan_filtering=0",
                bridge_vlan.as_u16()
            ),
        };
    }
    probe_legacy_bridge(inst, bridge_name, bridge)
}

fn probe_legacy_bridge(
    inst: &EvpnInstance,
    bridge_name: &str,
    bridge: &BridgeLink,
) -> InstanceProbe {
    if bridge.vxlan_attach_count != 1 {
        return InstanceProbe::NotReady {
            reason: format!(
                "bridge {bridge_name} has {} VXLAN ports attached \
                 (require exactly 1)",
                bridge.vxlan_attach_count
            ),
        };
    }
    let Some(vxlan) = &bridge.vxlan else {
        return InstanceProbe::NotReady {
            reason: format!(
                "bridge {bridge_name} has a single VXLAN port but \
                 inventory missed its attributes"
            ),
        };
    };
    probe_vxlan_attrs(inst, bridge_name, vxlan)
}

fn probe_vlan_aware_bridge(
    inst: &EvpnInstance,
    bridge_name: &str,
    bridge: &BridgeLink,
    bridge_vlan: u16,
) -> InstanceProbe {
    let want_vni = inst.id.as_u32();
    if !vlan_rows_contain(&bridge.vlans, bridge_vlan) {
        return InstanceProbe::NotReady {
            reason: format!("bridge {bridge_name} does not carry VLAN {bridge_vlan}"),
        };
    }
    let matching: Vec<_> = bridge
        .vxlan_ports
        .iter()
        .filter(|port| port.vni == want_vni)
        .collect();
    let matching_svd = matching_svd_vxlan_ports(bridge, bridge_vlan, want_vni);
    if !matching.is_empty() && !matching_svd.is_empty() {
        return InstanceProbe::NotReady {
            reason: format!(
                "bridge {bridge_name} has both fixed-VNI and collect-metadata VXLAN \
                 targets for bridge_vlan={bridge_vlan}/VNI {want_vni}; require exactly one target"
            ),
        };
    }
    if let [svd] = matching_svd.as_slice() {
        return probe_svd_vxlan_attrs(inst, bridge_name, svd);
    }
    if matching_svd.len() > 1 {
        return InstanceProbe::NotReady {
            reason: format!(
                "bridge {bridge_name} has {} collect-metadata VXLAN ports for \
                 bridge_vlan={bridge_vlan}/VNI {want_vni} (require exactly 1)",
                matching_svd.len()
            ),
        };
    }
    let [port] = matching.as_slice() else {
        return InstanceProbe::NotReady {
            reason: format!(
                "bridge {bridge_name} has {} VXLAN ports for VNI {want_vni} \
                 (require exactly 1 for bridge_vlan={bridge_vlan})",
                matching.len()
            ),
        };
    };
    let Some(port_inventory) = bridge
        .port_vlan_inventory
        .iter()
        .find(|row| row.ifindex == port.ifindex)
    else {
        return InstanceProbe::NotReady {
            reason: format!(
                "VXLAN port ifindex {} on bridge {bridge_name} has no VLAN inventory",
                port.ifindex
            ),
        };
    };
    if !port_vlan_inventory_contains(port_inventory, bridge_vlan) {
        return InstanceProbe::NotReady {
            reason: format!(
                "VXLAN port ifindex {} on bridge {bridge_name} does not carry VLAN {bridge_vlan}",
                port.ifindex
            ),
        };
    }
    probe_vxlan_attrs(inst, bridge_name, port)
}

fn probe_vxlan_attrs(
    inst: &EvpnInstance,
    bridge_name: &str,
    vxlan: &KernelVxlanInfo,
) -> InstanceProbe {
    let want_vni = inst.id.as_u32();
    if !vxlan.up {
        return InstanceProbe::NotReady {
            reason: format!(
                "VXLAN port ifindex {} on bridge {bridge_name} is administratively down",
                vxlan.ifindex
            ),
        };
    }
    if vxlan.vni != want_vni {
        return InstanceProbe::NotReady {
            reason: format!(
                "VXLAN port on bridge {bridge_name} has VNI {} (want {want_vni})",
                vxlan.vni
            ),
        };
    }
    if vxlan.local_ip.is_unspecified() || vxlan.local_ip != inst.local_vtep_ip {
        return InstanceProbe::NotReady {
            reason: format!(
                "VXLAN local IP {} does not match instance local_vtep_ip {}",
                vxlan.local_ip, inst.local_vtep_ip
            ),
        };
    }
    match vxlan.learning_disabled {
        Some(true) => {}
        Some(false) => {
            return InstanceProbe::NotReady {
                reason: format!(
                    "VXLAN port on bridge {bridge_name} has learning enabled; \
                     EVPN requires `nolearning`"
                ),
            };
        }
        None => {
            // Fail closed: kernel didn't report `IFLA_VXLAN_LEARNING`.
            // Older kernel or non-vanilla driver — surface explicitly
            // rather than silently programming.
            return InstanceProbe::NotReady {
                reason: format!(
                    "VXLAN port on bridge {bridge_name} did not report \
                     IFLA_VXLAN_LEARNING; cannot verify nolearning"
                ),
            };
        }
    }
    InstanceProbe::Ready
}

fn probe_svd_vxlan_attrs(
    inst: &EvpnInstance,
    bridge_name: &str,
    svd: &KernelSvdVxlanInfo,
) -> InstanceProbe {
    let want_vni = inst.id.as_u32();
    if !svd.up {
        return InstanceProbe::NotReady {
            reason: format!(
                "collect-metadata VXLAN ifindex {} on bridge {bridge_name} is \
                 administratively down",
                svd.ifindex
            ),
        };
    }
    if !svd.vnifilter {
        return InstanceProbe::NotReady {
            reason: format!(
                "bridge {bridge_name} has collect-metadata VXLAN ifindex {} for \
                 VNI {want_vni}, but vnifilter is disabled",
                svd.ifindex
            ),
        };
    }
    if let Some(local_ip) = svd.local_ip
        && local_ip != inst.local_vtep_ip
    {
        return InstanceProbe::NotReady {
            reason: format!(
                "collect-metadata VXLAN local IP {local_ip} does not match \
                 instance local_vtep_ip {}",
                inst.local_vtep_ip
            ),
        };
    }
    match svd.learning_disabled {
        Some(true) => {}
        Some(false) => {
            return InstanceProbe::NotReady {
                reason: format!(
                    "collect-metadata VXLAN port on bridge {bridge_name} has learning enabled; \
                     EVPN requires `nolearning`"
                ),
            };
        }
        None => {
            return InstanceProbe::NotReady {
                reason: format!(
                    "collect-metadata VXLAN port on bridge {bridge_name} did not report \
                     IFLA_VXLAN_LEARNING; cannot verify nolearning"
                ),
            };
        }
    }
    InstanceProbe::Ready
}

fn port_vlan_inventory_contains(row: &KernelBridgePortVlanInfo, vlan: u16) -> bool {
    vlan_rows_contain(&row.vlans, vlan)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;

    use rustbgpd_evpn::{
        BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, RouteDistinguisher,
        RouteTarget,
    };

    use super::super::links::{BridgeLink, LinkCache};
    use super::*;
    use crate::snapshot::{
        KernelBridgePortVlanInfo, KernelBridgeVlanFlags, KernelBridgeVlanInfo,
        KernelBridgeVlanTunnelInfo, KernelSvdVxlanInfo, KernelVxlanInfo,
    };

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).unwrap()
    }
    fn ipa(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn instance(v: u32, bridge: Option<&str>, vtep: &str) -> EvpnInstance {
        let mut bytes = [0u8; 8];
        bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
        bytes[4..8].copy_from_slice(&v.to_be_bytes());
        EvpnInstance::new(
            vni(v),
            RouteDistinguisher::new(bytes),
            vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: v,
            }],
            ipa(vtep),
            bridge.map(String::from),
            false,
        )
        .unwrap()
    }

    fn instance_with_vlan(v: u32, bridge: &str, vtep: &str, vlan: u16) -> EvpnInstance {
        instance(v, Some(bridge), vtep)
            .with_bridge_vlan(Some(BridgeVlan::new(u32::from(vlan)).unwrap()))
    }

    fn cache_with(name: &str, link: BridgeLink) -> LinkCache {
        let mut bridges = HashMap::new();
        let mut vxlan_to_vni = HashMap::new();
        if let Some(v) = &link.vxlan {
            vxlan_to_vni.insert(v.ifindex, v.vni);
        }
        for v in &link.vxlan_ports {
            vxlan_to_vni.insert(v.ifindex, v.vni);
        }
        bridges.insert(name.to_string(), link);
        let all_link_names =
            HashMap::from([(name.to_string(), crate::snapshot::LinkIdentity::Unspecified)]).into();
        LinkCache {
            all_link_names,
            bridges,
            vxlan_links: HashMap::new(),
            vrfs: HashMap::new(),
            vxlan_ifindex_to_vni: vxlan_to_vni,
            svd_vxlan_ifindexes: HashSet::new(),
            bridge_port_to_vni: HashMap::new(),
            local_mac_vlan_bindings: HashMap::new(),
            configured_bridges: HashMap::new(),
            bridge_port_vlan_to_vni: HashMap::new(),
            bridge_ports_requiring_vlan_attribution: HashSet::new(),
            vlan_upper_links: HashMap::new(),
            vlan_upper_link_infos: HashMap::new(),
            ip_neighbour_vlan_upper_to_vni: HashMap::new(),
            vxlan_port_vlan_to_vni: HashMap::new(),
            vxlan_ports_requiring_vlan_attribution: HashSet::new(),
            bridge_ports_by_name: HashMap::new(),
            master_slaves_by_name: std::sync::Arc::default(),
            vlan_inventory_error: None,
            older_vlan_rows: HashSet::new(),
            link_dump_interrupted: false,
        }
    }

    fn ready_link(vni: u32, local: &str) -> BridgeLink {
        let vxlan = KernelVxlanInfo {
            ifindex: 200,
            up: true,
            vni,
            local_ip: ipa(local),
            learning_disabled: Some(true),
        };
        BridgeLink {
            ifindex: 100,
            up: true,
            mac: None,
            vlan_filtering: false,
            vxlan_attach_count: 1,
            ce_port_ifindexes: Vec::new(),
            vxlan: Some(vxlan.clone()),
            vxlan_ports: vec![vxlan],
            ..BridgeLink::default()
        }
    }

    fn vlan_row(vlan: u16) -> KernelBridgeVlanInfo {
        KernelBridgeVlanInfo {
            vid: vlan,
            flags: KernelBridgeVlanFlags::default(),
        }
    }

    fn vlan_aware_link(vni: u32, bridge_vlan: u16, local: &str) -> BridgeLink {
        let vxlan_port = KernelVxlanInfo {
            ifindex: 200,
            up: true,
            vni,
            local_ip: ipa(local),
            learning_disabled: Some(true),
        };
        BridgeLink {
            ifindex: 100,
            up: true,
            mac: None,
            vlan_filtering: true,
            vxlan: None,
            vxlan_ports: vec![vxlan_port.clone()],
            vxlan_attach_count: 1,
            ce_port_ifindexes: Vec::new(),
            vlans: vec![vlan_row(bridge_vlan)],
            port_vlan_inventory: vec![KernelBridgePortVlanInfo {
                ifindex: vxlan_port.ifindex,
                name: Some("vxlan100".to_string()),
                is_vxlan: true,
                vlans: vec![vlan_row(bridge_vlan)],
                vlan_tunnels: Vec::new(),
            }],
            ..BridgeLink::default()
        }
    }

    fn svd_vlan_aware_link(vni: u32, bridge_vlan: u16, vnifilter: bool) -> BridgeLink {
        let svd = KernelSvdVxlanInfo {
            ifindex: 300,
            up: true,
            vnifilter,
            local_ip: None,
            learning_disabled: Some(true),
        };
        BridgeLink {
            ifindex: 100,
            up: true,
            mac: None,
            vlan_filtering: true,
            vxlan: None,
            svd_vxlan_ports: vec![svd.clone()],
            vxlan_attach_count: 1,
            ce_port_ifindexes: Vec::new(),
            vlans: vec![vlan_row(bridge_vlan)],
            port_vlan_inventory: vec![KernelBridgePortVlanInfo {
                ifindex: svd.ifindex,
                name: Some("vxlan-svd".to_string()),
                is_vxlan: true,
                vlans: vec![vlan_row(bridge_vlan)],
                vlan_tunnels: vec![KernelBridgeVlanTunnelInfo {
                    tunnel_id: Some(vni),
                    vid: Some(bridge_vlan),
                    flags: KernelBridgeVlanFlags::default(),
                }],
            }],
            ..BridgeLink::default()
        }
    }

    #[test]
    fn unbound_instance_when_bridge_is_none() {
        let inst = instance(100, None, "10.0.0.1");
        let cache = LinkCache::default();
        assert_eq!(probe_one(&inst, &cache), InstanceProbe::Unbound);
    }

    #[test]
    fn not_ready_when_bridge_missing() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let cache = LinkCache::default();
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("br100")),
            other => panic!("expected NotReady, got {other:?}"),
        }
    }

    #[test]
    fn ready_when_all_checks_pass() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let cache = cache_with("br100", ready_link(100, "10.0.0.1"));
        assert_eq!(probe_one(&inst, &cache), InstanceProbe::Ready);
    }

    // LAN-2894: an admin-down bridge or VXLAN member forwards nothing, so
    // every remote FDB row would black-hole while the instance read Ready.
    #[test]
    fn not_ready_when_bridge_or_vxlan_member_is_admin_down() {
        let reason_of = |inst: &EvpnInstance, link: BridgeLink| match probe_one(
            inst,
            &cache_with("br100", link),
        ) {
            InstanceProbe::NotReady { reason } => reason,
            other => panic!("expected NotReady, got {other:?}"),
        };
        let legacy = instance(100, Some("br100"), "10.0.0.1");

        let mut link = ready_link(100, "10.0.0.1");
        link.up = false;
        assert!(reason_of(&legacy, link).contains("bridge br100 is administratively down"));

        let mut link = ready_link(100, "10.0.0.1");
        link.vxlan.as_mut().unwrap().up = false;
        assert!(reason_of(&legacy, link).contains("VXLAN port ifindex 200"));

        let vlan_aware = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let mut link = vlan_aware_link(100, 10, "10.0.0.1");
        link.vxlan_ports[0].up = false;
        assert!(reason_of(&vlan_aware, link).contains("administratively down"));

        let mut link = svd_vlan_aware_link(100, 10, true);
        link.svd_vxlan_ports[0].up = false;
        assert!(reason_of(&vlan_aware, link).contains("administratively down"));
    }

    #[test]
    fn not_ready_when_bridge_is_vlan_aware() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let mut link = ready_link(100, "10.0.0.1");
        link.vlan_filtering = true;
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("VLAN-aware")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ready_when_vlan_aware_binding_matches_traditional_vxlan() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let cache = cache_with("br100", vlan_aware_link(100, 10, "10.0.0.1"));
        assert_eq!(probe_one(&inst, &cache), InstanceProbe::Ready);
    }

    #[test]
    fn not_ready_when_bridge_vlan_configured_on_non_vlan_filtering_bridge() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let cache = cache_with("br100", ready_link(100, "10.0.0.1"));
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("vlan_filtering=0")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_vlan_aware_bridge_lacks_bridge_vlan() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let mut link = vlan_aware_link(100, 10, "10.0.0.1");
        link.vlans.clear();
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("does not carry VLAN 10"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_vlan_missing_on_matching_vxlan_port() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let mut link = vlan_aware_link(100, 10, "10.0.0.1");
        link.port_vlan_inventory[0].vlans.clear();
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("does not carry VLAN 10"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_no_matching_vxlan_for_vlan_aware_binding() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let cache = cache_with("br100", vlan_aware_link(200, 10, "10.0.0.1"));
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("0 VXLAN ports")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ready_when_svd_topology_matches_vlan_binding() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let cache = cache_with("br100", svd_vlan_aware_link(100, 10, true));
        assert_eq!(probe_one(&inst, &cache), InstanceProbe::Ready);
    }

    #[test]
    fn svd_local_ip_is_optional_but_must_match_when_reported() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);

        let absent = cache_with("br100", svd_vlan_aware_link(100, 10, true));
        assert_eq!(probe_one(&inst, &absent), InstanceProbe::Ready);

        let mut matching_link = svd_vlan_aware_link(100, 10, true);
        matching_link.svd_vxlan_ports[0].local_ip = Some(ipa("10.0.0.1"));
        let matching = cache_with("br100", matching_link);
        assert_eq!(probe_one(&inst, &matching), InstanceProbe::Ready);

        let mut mismatching_link = svd_vlan_aware_link(100, 10, true);
        mismatching_link.svd_vxlan_ports[0].local_ip = Some(ipa("10.0.0.2"));
        let mismatching = cache_with("br100", mismatching_link);
        match probe_one(&inst, &mismatching) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("local IP 10.0.0.2 does not match"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn evpn_vtep_setup_documents_svd_readiness_contract() {
        const START: &str = "### L2VNI readiness predicates (ADR-0054 §4)";
        const END: &str = "### MAC+IP origination (ARP/ND suppression)";

        let docs = include_str!("../../../../docs/how-to/evpn-vtep-setup.md");
        assert_eq!(docs.matches(START).count(), 1, "unique section start");
        assert_eq!(docs.matches(END).count(), 1, "unique section end");
        let (_, after_start) = docs.split_once(START).expect("readiness section start");
        let (section, _) = after_start.split_once(END).expect("readiness section end");
        let section = section.split_whitespace().collect::<Vec<_>>().join(" ");

        assert_eq!(section.matches("| 2c |").count(), 1, "unique SVD row");
        for clause in [
            "`bridge_vlan` (fixed-VNI)",
            "`bridge_vlan` (SVD / collect-metadata)",
            "maps the configured bridge VLAN to the instance VNI",
            "exactly one matching VXLAN target",
            "`vnifilter`",
            "`nolearning`",
            "SVD `local` is optional; when reported, it equals",
            "any fixed-VNI member has the instance VNI",
            "an SVD member's VLAN/tunnel mapping binds the configured VLAN to that VNI",
            "both target shapes are present",
            "`NotReady`",
            "`[[managed_netdevs.svd_vxlans]]`",
        ] {
            assert!(
                section.contains(clause),
                "missing readiness clause: {clause}"
            );
        }

        let _: fn(&EvpnInstance, &str, &BridgeLink, u16) -> InstanceProbe = probe_vlan_aware_bridge;
    }

    #[test]
    fn not_ready_when_svd_topology_lacks_vnifilter() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let cache = cache_with("br100", svd_vlan_aware_link(100, 10, false));
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("vnifilter is disabled"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_svd_topology_learning_enabled() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let mut link = svd_vlan_aware_link(100, 10, true);
        link.svd_vxlan_ports[0].learning_disabled = Some(false);
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("learning enabled"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_fixed_and_svd_both_match_vlan_binding() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let mut link = svd_vlan_aware_link(100, 10, true);
        link.vxlan_ports.push(KernelVxlanInfo {
            ifindex: 200,
            up: true,
            vni: 100,
            local_ip: ipa("10.0.0.1"),
            learning_disabled: Some(true),
        });
        link.port_vlan_inventory.push(KernelBridgePortVlanInfo {
            ifindex: 200,
            name: Some("vxlan100".to_string()),
            is_vxlan: true,
            vlans: vec![vlan_row(10)],
            vlan_tunnels: Vec::new(),
        });
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("both fixed-VNI and collect-metadata"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn vlan_aware_instance_that_is_ready_resolves_bum_suppression() {
        use rustbgpd_evpn::{
            BumEnforcementReadiness, BumEnforcementTable, DfRole, EthernetSegmentIdentifier,
        };

        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let mut instances = EvpnInstanceTable::new();
        instances.insert(inst.clone()).unwrap();
        let mut shared = vlan_aware_link(100, 10, "10.0.0.1");
        shared.vxlan_ports.push(KernelVxlanInfo {
            ifindex: 201,
            vni: 200,
            ..shared.vxlan_ports[0].clone()
        });
        shared.vxlan_attach_count = 2;
        let mut intent = BumEnforcementTable::new();
        intent.insert(
            EthernetSegmentIdentifier::new([1; 10]),
            inst.id,
            DfRole::NonDf,
            "br100".into(),
        );
        for (mut link, target) in [(shared, 200), (svd_vlan_aware_link(100, 10, true), 300)] {
            link.port_vlan_inventory.push(KernelBridgePortVlanInfo {
                ifindex: 7,
                name: Some("ce7".into()),
                is_vxlan: false,
                vlans: vec![vlan_row(10)],
                vlan_tunnels: vec![],
            });
            link.port_ifindexes.push(7);
            let mut cache = cache_with("br100", link);
            cache.bind_local_mac_vlan_attribution(&instances);
            assert_eq!(probe_one(&inst, &cache), InstanceProbe::Ready);
            let mut snapshot = crate::KernelSnapshot::new();
            super::super::snapshot_vlan_targets(&cache, &mut snapshot);
            snapshot.insert_link(crate::KernelLinkInfo {
                bridge_name: "br100".into(),
                vlan_filtering: true,
                port_vlan_inventory: cache.bridges["br100"].port_vlan_inventory.clone(),
                ..Default::default()
            });
            let rows = crate::build_bum_enforcement_status(&intent, &snapshot);
            let plan = crate::compute_flag_plan(&rows, &snapshot);
            assert_eq!(rows[0].readiness, BumEnforcementReadiness::Ready);
            assert_eq!(rows[0].vxlan_ifindex, Some(target));
            assert_eq!(
                plan,
                [crate::BumPortFlagPlan {
                    ifindex: 7,
                    flags: crate::BumPortFlags::suppress_all()
                }]
            );

            // An uncovered VLAN in a compressed range cannot be suppressed.
            let ce = &mut snapshot.links.get_mut("br100").unwrap().port_vlan_inventory[1];
            ce.vlans[0].flags.range_begin = true;
            ce.vlans.push(vlan_row(12));
            ce.vlans[1].flags.range_end = true;
            let rows = crate::build_bum_enforcement_status(&intent, &snapshot);
            let plan = crate::compute_flag_plan(&rows, &snapshot);
            assert_eq!(
                plan,
                [crate::BumPortFlagPlan {
                    ifindex: 7,
                    flags: crate::BumPortFlags::allow_all()
                }]
            );
            assert!(
                matches!(&rows[0].readiness, BumEnforcementReadiness::NotReady { reason } if reason.contains("VLAN 11"))
            );

            cache.older_vlan_rows.insert(7);
            let mut stale = crate::KernelSnapshot::new();
            super::super::snapshot_vlan_targets(&cache, &mut stale);
            assert!(stale.hold_bum_port(7));
        }
    }

    #[test]
    fn not_ready_when_multiple_matching_vxlan_ports_for_vlan_aware_binding() {
        let inst = instance_with_vlan(100, "br100", "10.0.0.1", 10);
        let mut link = vlan_aware_link(100, 10, "10.0.0.1");
        let mut second = link.vxlan_ports[0].clone();
        second.ifindex = 201;
        link.vxlan_ports.push(second.clone());
        link.vxlan_attach_count = 2;
        link.port_vlan_inventory.push(KernelBridgePortVlanInfo {
            ifindex: second.ifindex,
            name: Some("vxlan100b".to_string()),
            is_vxlan: true,
            vlans: vec![vlan_row(10)],
            vlan_tunnels: Vec::new(),
        });
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("2 VXLAN ports")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_on_vni_mismatch() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let cache = cache_with("br100", ready_link(200, "10.0.0.1"));
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("VNI 200")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_on_local_ip_mismatch() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let cache = cache_with("br100", ready_link(100, "10.0.0.2"));
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("local_vtep_ip")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_learning_enabled() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let mut link = ready_link(100, "10.0.0.1");
        if let Some(v) = link.vxlan.as_mut() {
            v.learning_disabled = Some(false);
        }
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => assert!(reason.contains("learning")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_learning_attribute_missing() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let mut link = ready_link(100, "10.0.0.1");
        if let Some(v) = link.vxlan.as_mut() {
            v.learning_disabled = None;
        }
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("IFLA_VXLAN_LEARNING"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn not_ready_when_two_vxlan_ports_attached() {
        let inst = instance(100, Some("br100"), "10.0.0.1");
        let mut link = ready_link(100, "10.0.0.1");
        link.vxlan_attach_count = 2;
        link.vxlan = None;
        let cache = cache_with("br100", link);
        match probe_one(&inst, &cache) {
            InstanceProbe::NotReady { reason } => {
                assert!(reason.contains("2 VXLAN"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn vlan_evidence_only_required_for_bound_vlan_aware_instances() {
        let mut link = ready_link(100, "10.0.0.1");
        link.vlan_filtering = true;
        let complete = cache_with("br100", link);
        let mut incomplete = complete.clone();
        incomplete.vlan_inventory_error = Some("extension dump failed".into());

        let bound = {
            let mut table = EvpnInstanceTable::new();
            table
                .insert(instance_with_vlan(100, "br100", "10.0.0.1", 10))
                .unwrap();
            table
        };
        assert!(
            matches!(check_vlan_evidence(&bound, &complete), Ok(true)),
            "a bound VLAN-aware instance needs the extension inventory"
        );
        assert!(
            matches!(
                check_vlan_evidence(&bound, &incomplete),
                Err(crate::ProbeError::VlanInventory { .. })
            ),
            "missing VLAN evidence must be a typed probe error, not an empty inventory"
        );

        let legacy = {
            let mut table = EvpnInstanceTable::new();
            table
                .insert(instance(100, Some("br100"), "10.0.0.1"))
                .unwrap();
            table
        };
        assert!(
            matches!(check_vlan_evidence(&legacy, &incomplete), Ok(false)),
            "legacy readiness never reads VLAN rows"
        );

        // A bridge the kernel reports without VLAN filtering is an
        // observed mismatch for a bound instance: NotReady either way,
        // so the missing inventory changes nothing.
        let mut plain = ready_link(100, "10.0.0.1");
        plain.vlan_filtering = false;
        let mut plain = cache_with("br100", plain);
        plain.vlan_inventory_error = Some("extension dump failed".into());
        assert!(matches!(check_vlan_evidence(&bound, &plain), Ok(false)));

        // A missing bridge is also an observed verdict.
        let mut missing = cache_with("other", ready_link(100, "10.0.0.1"));
        missing.vlan_inventory_error = Some("extension dump failed".into());
        assert!(matches!(check_vlan_evidence(&bound, &missing), Ok(false)));
    }

    #[test]
    fn probe_instances_walks_full_table() {
        let mut table = EvpnInstanceTable::new();
        table
            .insert(instance(100, Some("br100"), "10.0.0.1"))
            .unwrap();
        table.insert(instance(200, None, "10.0.0.1")).unwrap();
        let cache = cache_with("br100", ready_link(100, "10.0.0.1"));
        let probes = probe_instances(&table, &cache);
        assert_eq!(probes.get(vni(100)), Some(&InstanceProbe::Ready));
        assert_eq!(probes.get(vni(200)), Some(&InstanceProbe::Unbound));
    }
}
