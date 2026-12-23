//! Observable Gate 8b BUM-enforcement plan derivation.
//!
//! This module deliberately does **not** mutate kernel state. It
//! resolves the portable [`rustbgpd_evpn::BumEnforcementTable`] against
//! the current link snapshot so operators and follow-up tests can see
//! exactly which bridge / VXLAN / CE-facing ports would be targeted
//! before we choose the concrete Linux primitive.

use std::collections::{BTreeMap, BTreeSet};

use rustbgpd_evpn::{
    BumEnforcementEntry, BumEnforcementReadiness, BumEnforcementStatus, BumEnforcementTable,
    BumForwardingAction, EthernetSegmentIdentifier, EvpnInstanceId,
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
    let ports = snapshot
        .bum_vlans
        .get(&entry.bridge)
        .map_or(&bridge.ce_port_ifindexes, |v| &v.ports);
    let Some(name) = &entry.port else {
        return Ok(ports.clone());
    };
    match snapshot.bridge_ports.get(name) {
        Some(port) if ports.contains(&port.ifindex) => Ok(vec![port.ifindex]),
        None if snapshot.link_dump_incomplete && !snapshot.link_name_exists(name) => Err(name),
        _ => Ok(ports.clone()),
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
    if let Some(vlans) = snapshot.bum_vlans.get(&entry.bridge) {
        // A drained row gives way in the same per-port vote as an
        // elected non-DF. Only a VLAN carried on this port can veto it.
        ports.retain(|port| {
            vlans
                .targets
                .get(&entry.vni.as_u32())
                .is_some_and(|&(vid, _)| {
                    bridge.port_vlan_inventory.iter().any(|p| {
                        p.ifindex == *port
                            && !p.is_vxlan
                            && crate::snapshot::vlan_rows_contain(&p.vlans, vid)
                    })
                })
        });
    } else if bridge.vlan_filtering {
        // No instance has a VLAN here. The row outlived its instance, or the
        // instance names no VLAN and is not ready. The bridge's VLANs still
        // need flooding.
        ports.clear();
    } else if entry.drained {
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
    undecided: &BTreeSet<SegmentService>,
) -> BTreeSet<String> {
    intent
        .iter()
        .filter(|entry| entry.action == BumForwardingAction::Suppress)
        .filter(|entry| match snapshot.links.get(&entry.bridge) {
            Some(_) if snapshot.bum_vlans.contains_key(&entry.bridge) => {
                snapshot.link_dump_incomplete && undecided.contains(&(entry.esi, entry.vni))
            }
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
    resolve_bum_enforcement(intent, snapshot).rows
}

/// One service of one segment.
pub(crate) type SegmentService = (EthernetSegmentIdentifier, EvpnInstanceId);

#[derive(Default)]
pub(crate) struct BumResolution {
    pub rows: Vec<BumEnforcementStatus>,
    /// Ports that must flood although a VLAN on them wants suppression.
    pub refused: BTreeSet<u32>,
    /// Services on VLAN-aware bridges that want suppression on such a port.
    pub flooding: BTreeSet<SegmentService>,
    /// Services on VLAN-aware bridges whose ports or votes the lists of this
    /// pass may not show, or whose bridge they lack. Their ports are left as
    /// they are. One that is known to flood is also in `flooding`.
    pub undecided: BTreeSet<SegmentService>,
    pub extra_vlans: BTreeSet<(u32, u16)>,
}

pub(crate) fn resolve_bum_enforcement(
    intent: &BumEnforcementTable,
    snapshot: &KernelSnapshot,
) -> BumResolution {
    let mut votes = BTreeMap::<u32, Vec<usize>>::new();
    let rows: Vec<_> = intent
        .iter()
        .enumerate()
        .map(|(index, entry)| {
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

            let vlans = snapshot.bum_vlans.get(&entry.bridge);
            let vxlan_ifindex = if let Some(vlans) = vlans {
                vlans
                    .targets
                    .get(&entry.vni.as_u32())
                    .map(|&(_, port)| port)
            } else {
                link.vxlan.as_ref().map(|v| v.ifindex)
            };
            let mut ports = enforced_ports(intent, entry, snapshot, link);
            let readiness = if vlans.is_some_and(|v| v.stale) {
                ports = Ok(Vec::new());
                BumEnforcementReadiness::NotReady {
                    reason: format!("bridge {} VLAN inventory incomplete", entry.bridge),
                }
            } else if vxlan_ifindex.is_none() {
                BumEnforcementReadiness::NotReady {
                    reason: format!(
                        "bridge {} has no unique VXLAN port for VNI {}",
                        entry.bridge,
                        entry.vni.as_u32()
                    ),
                }
            } else if vlans.is_none() && link.ce_port_ifindexes.is_empty() {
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
            } else if link.vlan_filtering && ports.as_ref().is_ok_and(Vec::is_empty) {
                BumEnforcementReadiness::NotReady {
                    reason: format!(
                        "bridge {} has no matching CE port for VNI {}",
                        entry.bridge, entry.vni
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

            let ce_port_ifindexes = ports.unwrap_or_default();
            if vlans.is_some() {
                for &port in &ce_port_ifindexes {
                    votes.entry(port).or_default().push(index);
                }
            }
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
        .collect();
    let mut result = BumResolution {
        undecided: undecided_services(&rows, snapshot),
        rows,
        ..Default::default()
    };
    for (port, indices) in votes {
        result.check_port(intent, snapshot, port, &indices);
    }
    result
}

/// Rows on VLAN-aware or missing bridges that are not ready while an old VLAN
/// row or a missing link can be the reason.
fn undecided_services(
    rows: &[BumEnforcementStatus],
    snapshot: &KernelSnapshot,
) -> BTreeSet<SegmentService> {
    rows.iter()
        .filter(|row| row.readiness != BumEnforcementReadiness::Ready)
        .filter(|row| match snapshot.bum_vlans.get(&row.bridge) {
            Some(vlans) => vlans.stale || snapshot.link_dump_incomplete,
            // The list can lack the bridge itself.
            None => snapshot.link_dump_incomplete && !snapshot.link_name_exists(&row.bridge),
        })
        .map(|row| (row.esi, row.vni))
        .collect()
}

impl BumResolution {
    fn check_port(
        &mut self,
        intent: &BumEnforcementTable,
        snapshot: &KernelSnapshot,
        port: u32,
        indices: &[usize],
    ) {
        let first = &self.rows[indices[0]];
        let bridge = &snapshot.links[&first.bridge];
        let vlans = &snapshot.bum_vlans[&first.bridge];
        let mut suppress = BTreeSet::new();
        let mut bound = true;
        let mut forward = None;
        for &i in indices {
            let row = &self.rows[i];
            let vid = vlans.targets[&row.vni.as_u32()].0;
            if row.action == BumForwardingAction::Allow {
                forward = Some(vid);
            } else {
                suppress.insert(vid);
                bound &= intent
                    .get(row.esi, row.vni)
                    .and_then(|e| e.port.as_ref())
                    .and_then(|name| snapshot.bridge_ports.get(name))
                    .is_some_and(|p| p.ifindex == port);
            }
        }
        if suppress.is_empty() {
            return;
        }
        // An incomplete link list can hide the vote of a VLAN, but not undo one.
        let undecided = snapshot.link_dump_incomplete && forward.is_none();
        let mut known = !undecided;
        let reason = if let Some(members) = crate::snapshot::peer_sync_vlan_members(bridge, port) {
            // Configured VLANs without a vote on this port must still
            // forward. A bound AC also owns its non-EVPN VLANs (often 1).
            let conflict = forward.or_else(|| {
                // One without an instance first: its need is certain.
                let needs = members.difference(&suppress).copied();
                needs
                    .filter(|vid| !bound || vlans.configured.contains(vid))
                    .min_by_key(|vid| vlans.configured.contains(vid))
            });
            let Some(vid) = conflict else {
                self.extra_vlans.extend(
                    members
                        .difference(&vlans.configured)
                        .map(|&vid| (port, vid)),
                );
                return;
            };
            // A VLAN without an instance has no vote that could be hidden.
            known |= !vlans.configured.contains(&vid);
            format!("VLAN {vid} needs flooding; flood flags are port-wide")
        } else {
            "VLAN membership is ambiguous".into()
        };
        if !undecided {
            self.refused.insert(port);
        }
        // The rows that forward get what they want.
        for &i in indices {
            let row = &mut self.rows[i];
            if row.action == BumForwardingAction::Allow {
                continue;
            }
            if undecided {
                self.undecided.insert((row.esi, row.vni));
            }
            if known {
                self.flooding.insert((row.esi, row.vni));
            }
            // Keep any safe dedicated ports even on a partially refused row.
            row.ce_port_ifindexes.retain(|&p| p != port);
            row.readiness = BumEnforcementReadiness::NotReady {
                reason: format!("bridge {} CE port {port}: {reason}", row.bridge),
            };
        }
    }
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
            let hidden = hidden_blocked_ports(&table, &snapshot, &BTreeSet::new());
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

    /// The row of a deleted instance can stay for a moment. Without it no VLAN
    /// of the bridge is configured, and the ones that are left keep flooding.
    #[test]
    fn row_on_a_bridge_without_a_configured_vlan_suppresses_nothing() {
        use crate::snapshot::{BumVlans, KernelBridgePortVlanInfo, KernelBridgeVlanInfo};
        for (filtering, configured, suppressed) in [
            (false, false, vec![10, 11]),
            (true, true, vec![10]),
            (true, false, vec![]),
        ] {
            let mut snapshot = two_port_bridge();
            let bridge = snapshot.links.get_mut("br0").unwrap();
            bridge.vlan_filtering = filtering;
            // The first port takes untagged frames into VLAN 10.
            for (ifindex, vid) in [(10, 10), (11, 1)] {
                let flags = crate::snapshot::KernelBridgeVlanFlags {
                    pvid: true,
                    untagged: true,
                    ..Default::default()
                };
                bridge.port_vlan_inventory.push(KernelBridgePortVlanInfo {
                    ifindex,
                    name: None,
                    is_vxlan: false,
                    vlans: vec![KernelBridgeVlanInfo { vid, flags }],
                    vlan_tunnels: vec![],
                });
            }
            if configured {
                let vlans = BumVlans {
                    ports: vec![10, 11],
                    configured: [10].into(),
                    targets: [(100, (10, 200))].into(),
                    stale: false,
                };
                snapshot.bum_vlans.insert("br0".into(), vlans);
            }
            for drained in [false, true] {
                let mut table = BumEnforcementTable::new();
                table
                    .insert(esi(1), vni(100), DfRole::NonDf, "br0".to_string())
                    .drained = drained;
                let rows = build_bum_enforcement_status(&table, &snapshot);
                assert_eq!(
                    suppressed_ports(&rows, &snapshot),
                    suppressed,
                    "{filtering} {configured} {drained}"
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
