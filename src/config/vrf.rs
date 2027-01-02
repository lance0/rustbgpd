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

/// Give `working`, the configuration a stepwise reload carries along, the VRFs
/// of `new` with their kernel tables. `keep_removed` also leaves it those that
/// `new` removes: their neighbors go in a later step, which can fail.
pub(crate) fn copy_vrfs(working: &mut Config, new: &Config, keep_removed: bool) {
    let in_vrfs = |config: &Config| -> Vec<FibTableConfig> {
        let tables = config.fib_tables.iter();
        tables
            .filter(|table| table.vrf.is_some())
            .cloned()
            .collect()
    };
    let (mut vrfs, mut tables) = (new.vrfs.clone(), in_vrfs(new));
    if keep_removed {
        let removed = |vrf: &&VrfConfig| new.plain_vrf(&vrf.name).is_none();
        vrfs.extend(working.plain_vrfs().filter(removed).cloned());
        for table in in_vrfs(working) {
            if !tables.iter().any(|kept| kept.name == table.name) {
                tables.push(table);
            }
        }
    }
    let globals = working.global_fib_tables();
    working.vrfs = vrfs;
    working.fib_tables = tables;
    working.set_global_fib_tables(globals);
}

/// Let the candidate add and remove plain VRFs. A running one that it changes,
/// or whose name, device or table another row takes, stays as it is with its
/// kernel tables until a restart. So does a running `SRv6` VRF whose new row takes
/// one of these. A plain row can't take them from a running `SRv6` VRF either.
/// Returns whether the candidate adds or removes a plain VRF, and whether it
/// wants anything that has to wait.
///
/// A row that is left out fails the validation of a neighbor that names it.
pub(crate) fn pin_plain_vrfs(new: &mut Config, running: &Config) -> (bool, bool) {
    let claims = |row: &VrfConfig, other: &VrfConfig| {
        other.name == row.name || other.device == row.device || other.table_id == row.table_id
    };
    let (kept, removed): (Vec<_>, Vec<_>) = (running.plain_vrfs().cloned())
        .partition(|running| new.vrfs.iter().any(|row| claims(row, running)));
    let waits = |row: &VrfConfig| {
        kept.iter().any(|running| claims(row, running))
            || row.is_plain() && running.srv6_vrfs().any(|edge| claims(row, edge))
    };
    let is_new = |row: &VrfConfig| row.is_plain() && !waits(row);
    let live = !removed.is_empty() || new.vrfs.iter().any(is_new);

    let wanted_rows: Vec<_> = new.vrfs.iter().filter(|row| waits(row)).cloned().collect();
    let names = |rows: &[VrfConfig], table: &FibTableConfig| {
        (table.vrf.as_ref()).is_some_and(|vrf| rows.iter().any(|row| row.name == *vrf))
    };
    let kept_tables: Vec<_> = (running.fib_tables.iter())
        .filter(|table| names(&kept, table))
        .cloned()
        .collect();
    let wanted_tables: Vec<_> = (new.fib_tables.iter())
        .filter(|table| names(&kept, table) || names(&wanted_rows, table))
        .cloned()
        .collect();
    let same = wanted_rows.len() == kept.len()
        && wanted_rows.iter().all(|row| kept.contains(row))
        && wanted_tables.len() == kept_tables.len()
        && wanted_tables
            .iter()
            .all(|table| kept_tables.contains(table));
    if same {
        return (live, false);
    }
    new.fib_tables
        .retain(|table| !wanted_tables.contains(table));
    new.fib_tables.extend(kept_tables);
    new.vrfs.retain(|row| !wanted_rows.contains(row));
    new.vrfs.extend(kept);
    let edge_waits = |old: &&VrfConfig| {
        let same = |row: &VrfConfig| old.name == row.name || old.table_id == row.table_id;
        (wanted_rows.iter()).any(|row| !row.is_plain() && same(row))
    };
    (new.vrfs).extend(running.srv6_vrfs().filter(edge_waits).cloned());
    (live, true)
}
