//! Observable Gate 8b BUM-enforcement plan derivation.
//!
//! This module deliberately does **not** mutate kernel state. It
//! resolves the portable [`rustbgpd_evpn::BumEnforcementTable`] against
//! the current link snapshot so operators and follow-up tests can see
//! exactly which bridge / VXLAN / CE-facing ports would be targeted
//! before we choose the concrete Linux primitive.

use std::collections::BTreeSet;

use rustbgpd_evpn::{
    BumEnforcementEntry, BumEnforcementReadiness, BumEnforcementStatus, BumEnforcementTable,
    BumForwardingAction,
};

use crate::snapshot::{KernelLinkInfo, KernelSnapshot};

/// The ports of `bridge` that `entry` applies to: the segment's own port if it
/// is one of them, and otherwise every CE-facing port.
///
/// The error is the name of a link that an interrupted dump does not show at
/// all. It may still be a port of the bridge, so the answer is unknown.
fn row_ports<'a>(
    entry: &'a BumEnforcementEntry,
    snapshot: &KernelSnapshot,
    bridge: &KernelLinkInfo,
) -> Result<Vec<u32>, &'a str> {
    let Some(name) = &entry.port else {
        return Ok(bridge.ce_port_ifindexes.clone());
    };
    match snapshot.bridge_ports.get(name) {
        Some(port) if bridge.ce_port_ifindexes.contains(&port.ifindex) => Ok(vec![port.ifindex]),
        None if snapshot.link_dump_incomplete && !snapshot.link_name_exists(name) => Err(name),
        _ => Ok(bridge.ce_port_ifindexes.clone()),
    }
}

/// The ports that `entry` enforces its action on. Flood flags cover all VLANs
/// of a port, so a drained segment leaves out the ports where another segment
/// forwards.
fn enforced_ports<'a>(
    intent: &'a BumEnforcementTable,
    entry: &'a BumEnforcementEntry,
    snapshot: &KernelSnapshot,
    bridge: &KernelLinkInfo,
) -> Result<Vec<u32>, &'a str> {
    let mut ports = row_ports(entry, snapshot, bridge)?;
    if entry.drained {
        for other in intent.iter().filter(|other| {
            other.esi != entry.esi
                && other.bridge == entry.bridge
                && other.action == BumForwardingAction::Allow
        }) {
            let forwarding = row_ports(other, snapshot, bridge)?;
            ports.retain(|port| !forwarding.contains(port));
        }
    }
    Ok(ports)
}

/// The ports that must be suppressed but whose suppression an interrupted
/// link dump prevents. The link that it lacks can be the port itself, the port
/// of another segment on the bridge, or the bridge. A segment without its own
/// port is listed by its bridge.
pub(crate) fn hidden_blocked_ports(
    intent: &BumEnforcementTable,
    snapshot: &KernelSnapshot,
) -> BTreeSet<String> {
    intent
        .iter()
        .filter(|entry| entry.action == BumForwardingAction::Suppress)
        .filter(|entry| match snapshot.links.get(&entry.bridge) {
            Some(bridge) => enforced_ports(intent, entry, snapshot, bridge).is_err(),
            None => snapshot.link_dump_incomplete && !snapshot.link_name_exists(&entry.bridge),
        })
        .map(|entry| entry.port.as_ref().unwrap_or(&entry.bridge).clone())
        .collect()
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
            let ports = enforced_ports(intent, entry, snapshot, link);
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
            } else if let Err(name) = ports {
                BumEnforcementReadiness::NotReady {
                    reason: format!(
                        "interrupted link dump does not show {name}, which may be a port of \
                         bridge {}",
                        entry.bridge
                    ),
                }
            } else if ports.as_ref().is_ok_and(Vec::is_empty) {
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
                ce_port_ifindexes: ports.unwrap_or_default(),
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

    /// Only an incomplete dump hides ports. A drained row is not applied while
    /// the port of a forwarder is hidden, and no row is while its bridge is.
    #[test]
    fn hidden_blocked_ports_are_those_whose_suppression_is_not_applied() {
        let bridge = || KernelLinkInfo {
            bridge_name: "br100".to_string(),
            ce_port_ifindexes: vec![10],
            ..KernelLinkInfo::default()
        };
        let non_df = DfRole::NonDf;
        for (segments, bridge_shown, incomplete, expected) in [
            (vec![("eth2", non_df, false)], true, true, vec![]),
            (vec![("eth3", non_df, false)], true, true, vec!["eth3"]),
            (vec![("eth3", non_df, false)], true, false, vec![]),
            (vec![("eth3", DfRole::Df, false)], true, true, vec![]),
            (
                vec![("eth2", non_df, true), ("eth3", DfRole::Df, false)],
                true,
                true,
                vec!["eth2"],
            ),
            (vec![("eth2", non_df, false)], false, true, vec!["eth2"]),
            (vec![("eth2", non_df, false)], false, false, vec![]),
            (vec![("", non_df, false)], true, true, vec![]),
            (vec![("", non_df, false)], false, true, vec!["br100"]),
        ] {
            let mut table = BumEnforcementTable::new();
            for (seed, &(port, role, drained)) in (1..).zip(&segments) {
                let row = table.insert(esi(seed), vni(100), role, "br100".to_string());
                row.port = Some(port.to_string()).filter(|port| !port.is_empty());
                row.drained = drained;
            }
            let mut snapshot = KernelSnapshot::new();
            snapshot.link_dump_incomplete = incomplete;
            snapshot.insert_bridge_port("eth2", 10, None);
            snapshot.insert_link_name("eth2");
            if bridge_shown {
                snapshot.insert_link(bridge());
            }
            let hidden = hidden_blocked_ports(&table, &snapshot);
            assert_eq!(
                hidden.into_iter().collect::<Vec<_>>(),
                expected,
                "{segments:?} bridge_shown={bridge_shown} incomplete={incomplete}"
            );
        }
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

    /// An interrupted dump that does not show a segment's link leaves the row
    /// open, and with it each drained row that might have to give way there.
    /// The plan leaves out their ports. A link that the dump shows outside the
    /// bridge still selects every port.
    #[test]
    fn link_missing_from_an_interrupted_dump_leaves_rows_open() {
        let mut snapshot = two_port_bridge();
        snapshot.insert_link_name("bond9");
        let allow = |ifindex| crate::BumPortFlagPlan {
            ifindex,
            flags: crate::BumPortFlags::allow_all(),
        };
        for (interface, incomplete, open) in [
            ("gone", true, true),
            ("gone", false, false),
            ("bond9", true, false),
            ("eth2", true, false),
        ] {
            snapshot.link_dump_incomplete = incomplete;
            let mut table = BumEnforcementTable::new();
            for (seed, port, role) in [
                (1, "bond0", DfRole::NonDf),
                (2, interface, DfRole::Df),
                (3, "bond1", DfRole::Df),
            ] {
                let row = table.insert(esi(seed), vni(100), role, "br0".to_string());
                row.port = Some(port.to_string());
                row.drained = !role.is_df();
            }
            let rows = build_bum_enforcement_status(&table, &snapshot);
            let plan = crate::compute_flag_plan(&rows, &snapshot);
            if open {
                for row in &rows[..2] {
                    assert_eq!(row.ce_port_ifindexes, Vec::<u32>::new());
                    let BumEnforcementReadiness::NotReady { reason } = &row.readiness else {
                        panic!("{row:?}");
                    };
                    assert!(reason.contains("interrupted link dump does not show gone"));
                }
                assert_eq!(plan, [allow(11)]);
            } else {
                // The second segment forwards on every port.
                assert_eq!(rows[1].ce_port_ifindexes, [10, 11], "{interface}");
                assert_eq!(plan, [allow(10), allow(11)], "{interface}");
            }
            assert_eq!(rows[2].readiness, BumEnforcementReadiness::Ready);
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
