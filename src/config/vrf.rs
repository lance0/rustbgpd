//! Plain VRFs: neighbors and kernel tables inside a `[[vrfs]]` row that is no
//! `SRv6` VPN edge.

use std::net::IpAddr;
use std::sync::Arc;

use rustbgpd_wire::{Afi, Safi};

use super::schema::{FibTableConfig, Neighbor, VrfConfig, VrfSidBehaviorConfig};
use super::{Config, ConfigError};

impl VrfConfig {
    /// A VRF for neighbors and kernel routes of its own: no setting of the
    /// `SRv6` VPN edge is present.
    pub(crate) fn is_plain(&self) -> bool {
        self.locator.is_none()
            && self.rd.is_none()
            && self.import_route_targets.is_empty()
            && self.export_route_targets.is_empty()
            && self.sid_behavior == VrfSidBehaviorConfig::default()
    }
}

impl Config {
    pub(crate) fn plain_vrfs(&self) -> impl Iterator<Item = &VrfConfig> {
        self.vrfs.iter().filter(|vrf| vrf.is_plain())
    }

    pub(crate) fn srv6_vrfs(&self) -> impl Iterator<Item = &VrfConfig> {
        self.vrfs.iter().filter(|vrf| !vrf.is_plain())
    }

    pub(crate) fn plain_vrf(&self, name: &str) -> Option<&VrfConfig> {
        self.plain_vrfs().find(|vrf| vrf.name == name)
    }

    /// Linux device of the plain VRF `name`.
    pub(crate) fn vrf_device(&self, name: Option<&str>) -> Option<Arc<str>> {
        Some(self.plain_vrf(name?)?.device.as_str().into())
    }

    /// The families whose routes the kernel keeps for the neighbors of `vrf`.
    pub(crate) fn kernel_families_of(&self, vrf: Option<&str>) -> Vec<(Afi, Safi)> {
        match vrf {
            None => crate::forwarding_state::configured_kernel_families(self),
            Some(name) => self.plain_vrf(name).map_or_else(Vec::new, |vrf| {
                crate::forwarding_state::fib_families(&self.vrf_fib_tables(vrf))
            }),
        }
    }

    /// [`Self::active_source_for`] within `vrf`: the explicit listen addresses
    /// belong to the global table.
    pub(crate) fn active_source_in(&self, vrf: Option<&str>, remote: IpAddr) -> Option<IpAddr> {
        if vrf.is_some() {
            return None;
        }
        self.active_source_for(remote)
    }

    /// The `[[fib_tables]]` rows of the global route table.
    pub(crate) fn global_fib_tables(&self) -> Vec<FibTableConfig> {
        (self.fib_tables.iter())
            .filter(|table| table.vrf.is_none())
            .cloned()
            .collect()
    }

    /// Replace the rows of [`Self::global_fib_tables`] and keep the others.
    pub(crate) fn set_global_fib_tables(&mut self, tables: Vec<FibTableConfig>) {
        self.fib_tables.retain(|table| table.vrf.is_some());
        self.fib_tables.splice(0..0, tables);
    }

    /// The `[[fib_tables]]` rows of one VRF as its own writer sees them: with
    /// the table ID, and without the VRF, which that writer knows already.
    pub(crate) fn vrf_fib_tables(&self, vrf: &VrfConfig) -> Vec<FibTableConfig> {
        (self.fib_tables.iter())
            .filter(|table| table.vrf.as_ref() == Some(&vrf.name))
            .map(|table| FibTableConfig {
                table_id: vrf.table_id,
                vrf: None,
                ..table.clone()
            })
            .collect()
    }

    /// Why neighbor `neighbor` cannot run in the VRF it names, as the setting
    /// and the reason.
    fn vrf_neighbor_error(&self, neighbor: &Neighbor) -> Option<(&'static str, String)> {
        let name = neighbor.vrf.as_deref()?;
        let Some(vrf) = self.vrfs.iter().find(|vrf| vrf.name == name) else {
            return Some(("vrf", format!("no [[vrfs]] entry is named {name:?}")));
        };
        if !vrf.is_plain() {
            return Some((
                "vrf",
                format!(
                    "VRF {name:?} is an SRv6 VPN edge; a neighbor needs a VRF without locator, \
                     rd, route targets and sid_behavior"
                ),
            ));
        }
        if neighbor.is_interface_only() {
            return Some((
                "interface",
                "a neighbor in a VRF needs an address".to_string(),
            ));
        }
        let group = (neighbor.peer_group.as_ref()).and_then(|name| self.peer_groups.get(name));
        let families = (neighbor.family_address().ok())
            .and_then(|address| Self::resolved_families(neighbor, group, address).ok())
            .unwrap_or_default();
        let inherits = |own: bool, of_group: fn(&super::PeerGroupConfig) -> bool| {
            own || group.is_some_and(of_group)
        };
        let unsupported = [
            (
                "families",
                families
                    .iter()
                    .any(|family| !matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast))),
            ),
            ("tcp_ao", neighbor.tcp_ao.is_some()),
            (
                "bfd",
                inherits(neighbor.bfd.is_some(), |group| group.bfd.is_some()),
            ),
            (
                "orr_vantage",
                inherits(neighbor.orr_vantage.is_some(), |group| {
                    group.orr_vantage.is_some()
                }),
            ),
            (
                "conditional_advertisements",
                inherits(!neighbor.conditional_advertisements.is_empty(), |group| {
                    !group.conditional_advertisements.is_empty()
                }),
            ),
            (
                "max_prefixes_out_ipv4_unicast",
                inherits(neighbor.max_prefixes_out_ipv4_unicast.is_some(), |group| {
                    group.max_prefixes_out_ipv4_unicast.is_some()
                }),
            ),
            (
                "max_prefixes_out_ipv6_unicast",
                inherits(neighbor.max_prefixes_out_ipv6_unicast.is_some(), |group| {
                    group.max_prefixes_out_ipv6_unicast.is_some()
                }),
            ),
        ];
        let (field, _) = unsupported.into_iter().find(|(_, set)| *set)?;
        let reason = if field == "families" {
            "a neighbor in a VRF carries ipv4_unicast and ipv6_unicast only".to_string()
        } else {
            format!("{field} is not supported on a neighbor in a VRF, nor in its peer group")
        };
        Some((field, reason))
    }

    pub(super) fn validate_vrf_members(&self) -> Result<(), ConfigError> {
        for neighbor in self.neighbors.all() {
            if let Some((field, reason)) = self.vrf_neighbor_error(neighbor) {
                return Err(ConfigError::InvalidNeighborConfig {
                    address: neighbor.label(),
                    field: field.to_string(),
                    reason,
                });
            }
        }
        for table in &self.fib_tables {
            let Some(name) = table.vrf.as_deref() else {
                continue;
            };
            if self.plain_vrf(name).is_none() {
                return Err(ConfigError::InvalidFibTable {
                    reason: format!(
                        "name {:?}: vrf {name:?} names no [[vrfs]] entry without SRv6 settings",
                        table.name
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Keep the running plain VRFs and their kernel tables: both start and stop
/// with the daemon. Returns whether the candidate changes one of them.
/// A new neighbor in a VRF that is not running then fails validation.
pub(crate) fn pin_plain_vrfs(new: &mut Config, running: &Config) -> bool {
    let rows = |config: &Config| {
        let mut vrfs: Vec<_> = config.plain_vrfs().cloned().collect();
        vrfs.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let mut tables: Vec<_> = (config.fib_tables.iter())
            .filter(|table| table.vrf.is_some())
            .cloned()
            .collect();
        tables.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        (vrfs, tables)
    };
    let kept = rows(running);
    if rows(new) == kept {
        return false;
    }
    let (vrfs, tables) = kept;
    // An SRv6 row that needs what a running plain row still has waits as well.
    // If it has run before, it stays as it is.
    let taken = |row: &VrfConfig| {
        vrfs.iter().any(|kept| {
            kept.name == row.name || kept.device == row.device || kept.table_id == row.table_id
        })
    };
    let srv6 = new.srv6_vrfs().filter_map(|row| {
        if !taken(row) {
            return Some(row);
        }
        (running.srv6_vrfs()).find(|old| old.name == row.name || old.table_id == row.table_id)
    });
    new.vrfs = srv6.chain(&vrfs).cloned().collect();
    let globals = new.global_fib_tables();
    new.fib_tables = tables;
    new.set_global_fib_tables(globals);
    true
}
