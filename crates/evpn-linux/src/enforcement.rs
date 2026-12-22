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

use crate::snapshot::{KernelLinkInfo, KernelSnapshot};

/// The ports of `bridge` that `entry` applies to: the segment's own port if it
/// is one of them, and otherwise every CE-facing port.
fn row_ports(
    entry: &BumEnforcementEntry,
    snapshot: &KernelSnapshot,
    bridge: &KernelLinkInfo,
) -> Vec<u32> {
    let bound = entry
        .port
        .as_ref()
        .and_then(|name| snapshot.bridge_ports.get(name))
        .map(|port| port.ifindex)
        .filter(|ifindex| bridge.ce_port_ifindexes.contains(ifindex));
    bound.map_or_else(|| bridge.ce_port_ifindexes.clone(), |port| vec![port])
}

/// Whether another segment forwards on `ifindex`. Flood flags cover all VLANs
/// of a port, so a drained segment must not suppress that port.
fn other_segment_forwards(
    intent: &BumEnforcementTable,
    drained: &BumEnforcementEntry,
    snapshot: &KernelSnapshot,
    bridge: &KernelLinkInfo,
    ifindex: u32,
) -> bool {
    intent.iter().any(|other| {
        other.esi != drained.esi
            && other.bridge == drained.bridge
            && other.action == BumForwardingAction::Allow
            && row_ports(other, snapshot, bridge).contains(&ifindex)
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
            let mut ce_port_ifindexes = row_ports(entry, snapshot, link);
            if entry.drained {
                ce_port_ifindexes
                    .retain(|&port| !other_segment_forwards(intent, entry, snapshot, link, port));
            }
            let readiness = if link.vxlan.is_none() {
                BumEnforcementReadiness::NotReady {
                    reason: format!(
                        "bridge {} has no unique VXLAN port for VNI {}",
                        entry.bridge,
                        entry.vni.as_u32()
                    ),
                }
            } else if link.ce_port_ifindexes.is_empty() {
                BumEnforcementReadiness::NotReady {
                    reason: format!("bridge {} has no CE-facing ports", entry.bridge),
                }
            } else if ce_port_ifindexes.is_empty() {
                BumEnforcementReadiness::NotReady {
                    reason: format!(
                        "another segment forwards on the same port of bridge {}",
                        entry.bridge
                    ),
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

    fn two_port_bridge() -> KernelSnapshot {
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(KernelLinkInfo {
            bridge_name: "br0".to_string(),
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
        snapshot.insert_bridge_port("bond1", 11, Some(3));
        // A port of another bridge.
        snapshot.insert_bridge_port("eth2", 12, Some(3));
        snapshot
    }

    fn suppressed_ports(rows: &[BumEnforcementStatus], snapshot: &KernelSnapshot) -> Vec<u32> {
        crate::compute_flag_plan(rows, snapshot)
            .into_iter()
            .filter(|plan| plan.flags == crate::BumPortFlags::suppress_all())
            .map(|plan| plan.ifindex)
            .collect()
    }

    /// A row covers its segment's port and no other port of the bridge. An
    /// interface that is not a port of the bridge selects every port.
    #[test]
    fn row_covers_the_bound_port_alone() {
        let snapshot = two_port_bridge();
        for (interface, ports) in [
            (Some("bond0"), vec![10]),
            (Some("eth2"), vec![10, 11]),
            (Some("gone"), vec![10, 11]),
            (None, vec![10, 11]),
        ] {
            for (role, drained) in [
                (DfRole::Df, false),
                (DfRole::NonDf, false),
                (DfRole::NonDf, true),
            ] {
                let mut table = BumEnforcementTable::new();
                let row = table.insert(esi(1), vni(100), role, "br0".to_string());
                row.port = interface.map(str::to_string);
                row.drained = drained;
                let rows = build_bum_enforcement_status(&table, &snapshot);
                assert_eq!(rows[0].readiness, BumEnforcementReadiness::Ready);
                assert_eq!(rows[0].ce_port_ifindexes, ports, "{interface:?}");
                let suppressed = if role.is_df() { vec![] } else { ports.clone() };
                assert_eq!(
                    suppressed_ports(&rows, &snapshot),
                    suppressed,
                    "{interface:?}"
                );
            }
        }
    }

    /// Flood flags cover every VLAN of a port. A drained segment must not cut
    /// the VLAN that another segment forwards on the same port, but a
    /// forwarder on another port does not end the suppression.
    #[test]
    fn drained_row_gives_way_on_a_shared_port_only() {
        let snapshot = two_port_bridge();
        let named = |name: &str| Some(name.to_string());
        for (drained, other, other_role, suppressed) in [
            (named("bond0"), named("bond0"), DfRole::Df, vec![]),
            (named("bond0"), named("bond1"), DfRole::Df, vec![10]),
            (named("bond0"), None, DfRole::Df, vec![]),
            (None, named("bond1"), DfRole::Df, vec![10]),
            (named("bond0"), named("bond0"), DfRole::NonDf, vec![10]),
        ] {
            let mut table = BumEnforcementTable::new();
            let row = table.insert(esi(1), vni(100), DfRole::NonDf, "br0".to_string());
            row.port.clone_from(&drained);
            row.drained = true;
            table
                .insert(esi(2), vni(200), other_role, "br0".to_string())
                .port
                .clone_from(&other);
            let rows = build_bum_enforcement_status(&table, &snapshot);
            let case = format!("{drained:?} {other:?} {other_role:?}");
            assert_eq!(suppressed_ports(&rows, &snapshot), suppressed, "{case}");
            assert_eq!(
                rows[0].readiness == BumEnforcementReadiness::Ready,
                !suppressed.is_empty(),
                "{case}"
            );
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
