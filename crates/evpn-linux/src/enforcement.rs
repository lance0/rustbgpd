//! Observable Gate 8b BUM-enforcement plan derivation.
//!
//! This module deliberately does **not** mutate kernel state. It
//! resolves the portable [`rustbgpd_evpn::BumEnforcementTable`] against
//! the current link snapshot so operators and follow-up tests can see
//! exactly which bridge / VXLAN / CE-facing ports would be targeted
//! before we choose the concrete Linux primitive.

use rustbgpd_evpn::{
    BumEnforcementEntry, BumEnforcementReadiness, BumEnforcementStatus, BumEnforcementTable,
    BumForwardingAction,
};

use crate::snapshot::KernelSnapshot;

/// Whether `entry` applies to `ifindex`, a CE-facing port of its bridge.
fn row_applies_to_port(
    entry: &BumEnforcementEntry,
    snapshot: &KernelSnapshot,
    ifindex: u32,
) -> bool {
    entry.port.as_ref().is_none_or(|name| {
        snapshot
            .bridge_ports
            .get(name)
            .is_some_and(|port| port.ifindex == ifindex)
    })
}

/// Whether another segment forwards on `ifindex`. Flood flags cover all VLANs
/// of a port, so a drained segment must not suppress that port.
fn other_segment_forwards(
    intent: &BumEnforcementTable,
    drained: &BumEnforcementEntry,
    snapshot: &KernelSnapshot,
    ifindex: u32,
) -> bool {
    intent.iter().any(|other| {
        other.esi != drained.esi
            && other.bridge == drained.bridge
            && other.action == BumForwardingAction::Allow
            && row_applies_to_port(other, snapshot, ifindex)
    })
}

/// Resolve desired BUM-enforcement rows against the current kernel
/// link inventory.
#[must_use]
pub fn build_bum_enforcement_status(
    intent: &BumEnforcementTable,
    snapshot: &KernelSnapshot,
) -> Vec<BumEnforcementStatus> {
    intent
        .iter()
        .map(|entry| {
            let Some(link) = snapshot.links.get(&entry.bridge) else {
                return BumEnforcementStatus {
                    esi: entry.esi,
                    vni: entry.vni,
                    role: entry.role,
                    action: entry.action,
                    bridge: entry.bridge.clone(),
                    vxlan_ifindex: None,
                    ce_port_ifindexes: Vec::new(),
                    readiness: BumEnforcementReadiness::NotReady {
                        reason: format!("bridge {} not found", entry.bridge),
                    },
                };
            };

            let vxlan_ifindex = link.vxlan.as_ref().map(|v| v.ifindex);
            let mut ce_port_ifindexes = link.ce_port_ifindexes.clone();
            ce_port_ifindexes.retain(|&port| row_applies_to_port(entry, snapshot, port));
            let applicable = ce_port_ifindexes.len();
            if entry.drained {
                ce_port_ifindexes
                    .retain(|&port| !other_segment_forwards(intent, entry, snapshot, port));
            }
            let readiness = if link.vxlan.is_none() {
                BumEnforcementReadiness::NotReady {
                    reason: format!(
                        "bridge {} has no unique VXLAN port for VNI {}",
                        entry.bridge,
                        entry.vni.as_u32()
                    ),
                }
            } else if applicable > 0 && ce_port_ifindexes.is_empty() {
                BumEnforcementReadiness::NotReady {
                    reason: format!(
                        "another segment forwards on the CE-facing ports of bridge {}",
                        entry.bridge
                    ),
                }
            } else if ce_port_ifindexes.is_empty() {
                BumEnforcementReadiness::NotReady {
                    reason: match &entry.port {
                        Some(port) => {
                            format!("{port} is not a CE-facing port of bridge {}", entry.bridge)
                        }
                        None => format!("bridge {} has no CE-facing ports", entry.bridge),
                    },
                }
            } else {
                BumEnforcementReadiness::Ready
            };

            BumEnforcementStatus {
                esi: entry.esi,
                vni: entry.vni,
                role: entry.role,
                action: entry.action,
                bridge: entry.bridge.clone(),
                vxlan_ifindex,
                ce_port_ifindexes,
                readiness,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use rustbgpd_evpn::{BumForwardingAction, DfRole, EthernetSegmentIdentifier, EvpnInstanceId};

    use super::*;
    use crate::snapshot::{KernelLinkInfo, KernelVxlanInfo};

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn esi(seed: u8) -> EthernetSegmentIdentifier {
        EthernetSegmentIdentifier::new([seed; 10])
    }

    #[test]
    fn resolves_ready_non_df_to_suppress_plan() {
        let mut table = BumEnforcementTable::new();
        table.insert(esi(1), vni(100), DfRole::NonDf, "br100".to_string());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ip("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10, 11],
            ..KernelLinkInfo::default()
        });

        let rows = build_bum_enforcement_status(&table, &snapshot);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].action, BumForwardingAction::Suppress);
        assert_eq!(rows[0].vxlan_ifindex, Some(200));
        assert_eq!(rows[0].ce_port_ifindexes, vec![10, 11]);
        assert_eq!(rows[0].readiness, BumEnforcementReadiness::Ready);
    }

    #[test]
    fn df_role_resolves_to_allow_plan() {
        let mut table = BumEnforcementTable::new();
        table.insert(esi(1), vni(100), DfRole::Df, "br100".to_string());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ip("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10],
            ..KernelLinkInfo::default()
        });

        let rows = build_bum_enforcement_status(&table, &snapshot);
        assert_eq!(rows[0].action, BumForwardingAction::Allow);
        assert_eq!(rows[0].readiness, BumEnforcementReadiness::Ready);
    }

    /// A drain suppresses the port of its segment and no other port of the
    /// bridge. A binding that names no port of the bridge changes nothing.
    #[test]
    fn drained_row_covers_the_bound_port_alone() {
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ip("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10, 11],
            ..KernelLinkInfo::default()
        });
        snapshot.insert_bridge_port("bond0", 10, Some(3));
        snapshot.insert_bridge_port("eth1", 11, Some(3));
        // A port of another bridge.
        snapshot.insert_bridge_port("eth2", 12, Some(3));
        for (interface, ports) in [
            (Some("bond0"), vec![10]),
            (Some("eth2"), vec![]),
            (Some("gone"), vec![]),
            (None, vec![10, 11]),
        ] {
            let mut table = BumEnforcementTable::new();
            table.insert_drained(
                esi(1),
                vni(100),
                "br100".to_string(),
                interface.map(str::to_string),
            );
            let rows = build_bum_enforcement_status(&table, &snapshot);
            let suppressed: Vec<_> = crate::compute_flag_plan(&rows)
                .into_iter()
                .filter(|plan| plan.flags == crate::BumPortFlags::suppress_all())
                .map(|plan| plan.ifindex)
                .collect();
            assert_eq!(suppressed, ports, "{interface:?}");
            assert_eq!(
                rows[0].readiness == BumEnforcementReadiness::Ready,
                !ports.is_empty(),
                "{interface:?}"
            );
        }
    }

    /// Flood flags cover every VLAN of a port. A drained segment must not cut
    /// the VLAN that another segment forwards on the same port.
    #[test]
    fn drained_row_gives_way_to_a_forwarding_segment() {
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(KernelLinkInfo {
            bridge_name: "br0".to_string(),
            vlan_filtering: true,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 200,
                local_ip: ip("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10],
            ..KernelLinkInfo::default()
        });
        snapshot.insert_bridge_port("bond0", 10, Some(3));
        for interface in [None, Some("bond0".to_string())] {
            for (role, flags) in [
                (DfRole::Df, crate::BumPortFlags::allow_all()),
                (DfRole::NonDf, crate::BumPortFlags::suppress_all()),
            ] {
                let mut table = BumEnforcementTable::new();
                table.insert_drained(esi(1), vni(100), "br0".to_string(), interface.clone());
                table.insert(esi(2), vni(200), role, "br0".to_string());
                let rows = build_bum_enforcement_status(&table, &snapshot);
                assert_eq!(
                    crate::compute_flag_plan(&rows),
                    [crate::BumPortFlagPlan { ifindex: 10, flags }],
                    "{interface:?} {role:?}"
                );
                assert_eq!(
                    rows[0].readiness == BumEnforcementReadiness::Ready,
                    role == DfRole::NonDf
                );
            }
        }
    }

    #[test]
    fn missing_bridge_reports_not_ready() {
        let mut table = BumEnforcementTable::new();
        table.insert(esi(1), vni(100), DfRole::NonDf, "br100".to_string());

        let rows = build_bum_enforcement_status(&table, &KernelSnapshot::new());
        assert!(matches!(
            rows[0].readiness,
            BumEnforcementReadiness::NotReady { .. }
        ));
        assert_eq!(rows[0].vxlan_ifindex, None);
        assert_eq!(rows[0].ce_port_ifindexes.len(), 0);
    }

    #[test]
    fn missing_ce_ports_reports_not_ready() {
        let mut table = BumEnforcementTable::new();
        table.insert(esi(1), vni(100), DfRole::NonDf, "br100".to_string());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ip("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: Vec::new(),
            ..KernelLinkInfo::default()
        });

        let rows = build_bum_enforcement_status(&table, &snapshot);
        assert!(matches!(
            rows[0].readiness,
            BumEnforcementReadiness::NotReady { .. }
        ));
        assert_eq!(rows[0].vxlan_ifindex, Some(200));
    }

    #[test]
    fn preserves_intent_order_by_esi_then_vni() {
        let mut table = BumEnforcementTable::new();
        table.insert(esi(2), vni(200), DfRole::Df, "br200".to_string());
        table.insert(esi(1), vni(100), DfRole::Df, "br100".to_string());

        let rows = build_bum_enforcement_status(&table, &KernelSnapshot::new());
        assert_eq!(rows[0].esi, esi(1));
        assert_eq!(rows[1].esi, esi(2));
    }
}
