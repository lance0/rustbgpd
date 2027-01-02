//! Parsing and validation for the alpha `[[vrfs]]`, `[srv6]` and
//! `[[srv6_locators]]` settings, plus the pure SID function assignment.

use std::collections::HashMap;
use std::net::Ipv6Addr;

use rustbgpd_evpn::RouteTarget;
use rustbgpd_wire::{Ipv6Prefix, RouteDistinguisher};

use super::{
    Config, ConfigError, Srv6Config, Srv6EncapsulationConfig, Srv6LocatorConfig, VrfConfig,
    VrfSidBehaviorConfig,
};

/// Resolved per-VRF SID behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VrfSidBehavior {
    /// One End.DT46 SID serves IPv4 and IPv6.
    Dt46,
    /// Separate End.DT4 and End.DT6 SIDs.
    PerFamily,
}

/// Resolved outer `SRv6` encapsulation flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Srv6Encapsulation {
    /// H.Encaps.Red.
    Reduced,
    /// H.Encaps.
    Full,
}

/// Function numbers assigned to one locator-attached VRF.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VrfSidFunctions {
    /// End.DT4 function number.
    pub dt4: Option<u16>,
    /// End.DT6 function number.
    pub dt6: Option<u16>,
    /// End.DT46 function number.
    pub dt46: Option<u16>,
}

/// Local SIDs derived for one locator-attached VRF.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VrfSids {
    /// End.DT4 SID.
    pub dt4: Option<Ipv6Addr>,
    /// End.DT6 SID.
    pub dt6: Option<Ipv6Addr>,
    /// End.DT46 SID.
    pub dt46: Option<Ipv6Addr>,
}

/// One resolved `SRv6` locator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSrv6Locator {
    /// Configured name.
    pub name: String,
    /// Locator prefix.
    pub prefix: Ipv6Prefix,
    /// Locator block length in bits.
    pub block_len: u8,
    /// Locator node length in bits (`prefix.len() - block_len`).
    pub node_len: u8,
    /// NEXT-CSID compressed-SID layout.
    pub usid: bool,
}

/// One resolved VRF binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVrf {
    /// Configured VRF name.
    pub name: String,
    /// Linux VRF device.
    pub device: String,
    /// Linux route table id.
    pub table_id: u32,
    /// Parsed Route Distinguisher.
    pub rd: Option<RouteDistinguisher>,
    /// Parsed import Route Targets.
    pub import_route_targets: Vec<RouteTarget>,
    /// Parsed export Route Targets.
    pub export_route_targets: Vec<RouteTarget>,
    /// Locator name when one is configured.
    pub locator: Option<String>,
    /// Per-family SID behavior.
    pub sid_behavior: VrfSidBehavior,
    /// Assigned function numbers when a locator is configured.
    pub functions: VrfSidFunctions,
    /// SIDs derived from the locator and function numbers.
    pub sids: VrfSids,
}

/// Resolved `[[vrfs]]`, `[srv6]` and `[[srv6_locators]]` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSrv6 {
    /// Outer `SRv6` source address.
    pub source_address: Option<Ipv6Addr>,
    /// Underlay device carrying outer `SRv6` packets.
    pub underlay_device: Option<String>,
    /// Outer `SRv6` encapsulation flavor.
    pub encapsulation: Srv6Encapsulation,
    /// Resolved locators.
    pub locators: Vec<ResolvedSrv6Locator>,
    /// Resolved VRFs.
    pub vrfs: Vec<ResolvedVrf>,
}

/// Input to the pure SID function assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VrfSidRequest<'a> {
    /// VRF name used in conflict diagnostics.
    pub name: &'a str,
    /// Linux table id the function number is derived from.
    pub table_id: u32,
    /// Per-family SID behavior.
    pub behavior: VrfSidBehavior,
}

/// Assign 16-bit SID function numbers from table ids.
///
/// The function number is derived only from `table_id`, so a VRF keeps its
/// SID when other VRFs are added, removed or reordered. `"dt46"` uses
/// `table_id`; `"per_family"` uses `table_id` for End.DT4 and `table_id + 1`
/// for End.DT6. Any two VRFs needing the same function number, or a number
/// above the 16-bit range, is a configuration error.
///
/// # Errors
///
/// Returns a message naming the conflicting field, VRF and function.
pub fn assign_sid_functions(vrfs: &[VrfSidRequest<'_>]) -> Result<Vec<VrfSidFunctions>, String> {
    let mut used: HashMap<u16, String> = HashMap::new();
    let mut assigned = Vec::with_capacity(vrfs.len());
    let mut claim = |field: &str, function: u32, owner: &str| -> Result<u16, String> {
        let function = u16::try_from(function).map_err(|_| {
            format!(
                "{field}: VRF {owner:?}'s table_id derives function {function}, which exceeds the 16-bit SID function range 1..=65535"
            )
        })?;
        if function == 0 {
            return Err(format!(
                "{field}: VRF {owner:?}'s table_id derives function 0, which is reserved"
            ));
        }
        if let Some(previous) = used.insert(function, owner.to_string()) {
            return Err(format!(
                "{field}: VRF {owner:?} and VRF {previous:?} both use SID function {function}; choose distinct table_ids"
            ));
        }
        Ok(function)
    };
    for request in vrfs {
        let owner = request.name;
        let functions = match request.behavior {
            VrfSidBehavior::Dt46 => VrfSidFunctions {
                dt4: None,
                dt6: None,
                dt46: Some(claim("table_id", request.table_id, owner)?),
            },
            VrfSidBehavior::PerFamily => {
                let dt4 = claim("table_id", request.table_id, owner)?;
                let dt6 = claim(
                    "table_id",
                    request.table_id
                        .checked_add(1)
                        .ok_or_else(|| {
                            format!(
                                "table_id: VRF {owner:?}'s per_family table_id {} cannot be incremented",
                                request.table_id
                            )
                        })?,
                    owner,
                )?;
                VrfSidFunctions {
                    dt4: Some(dt4),
                    dt6: Some(dt6),
                    dt46: None,
                }
            }
        };
        assigned.push(functions);
    }
    Ok(assigned)
}

/// Place `function` (16 bits) after the locator prefix in a 128-bit SID.
#[must_use]
pub fn locator_sid(prefix: Ipv6Prefix, function: u16) -> Option<Ipv6Addr> {
    let shift = 128u16.checked_sub(u16::from(prefix.len) + 16)?;
    Some(Ipv6Addr::from(
        u128::from(prefix.addr) | (u128::from(function) << shift),
    ))
}

fn valid_name(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn usable_interface_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("device must not be empty".to_string());
    }
    if name.len() > 15 || name.contains(['/', '\0']) || name == "." || name == ".." {
        return Err(format!(
            "device {name:?} is not a usable Linux interface name (at most 15 bytes, no '/' or NUL, not '.' or '..')"
        ));
    }
    Ok(())
}

impl Config {
    /// True when any alpha `SRv6` VPN-edge section is configured.
    pub(crate) fn srv6_sections_configured(&self) -> bool {
        !self.vrfs.is_empty() || self.srv6.is_some() || !self.srv6_locators.is_empty()
    }

    /// Check Linux support and VPN edge requirements after resolving the locators.
    pub(crate) fn validate_srv6_supported(
        &self,
        resolved: &ResolvedSrv6,
    ) -> Result<(), ConfigError> {
        validate_srv6_supported_on(self, resolved, cfg!(target_os = "linux"))
    }

    /// Resolve and validate `[[vrfs]]`, `[srv6]` and `[[srv6_locators]]`.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] naming the offending field and problem.
    #[expect(
        clippy::too_many_lines,
        reason = "VRF, locator and global validation share one ordered diagnostic pass"
    )]
    pub fn resolve_srv6(&self) -> Result<ResolvedSrv6, ConfigError> {
        if self.srv6_sections_configured() && !cfg!(target_os = "linux") {
            return Err(ConfigError::InvalidSrv6 {
                reason: srv6_linux_only_reason(),
            });
        }
        let locators = self.resolve_srv6_locators()?;
        let (source_address, underlay_device, encapsulation) = match &self.srv6 {
            Some(cfg) => resolve_srv6_global(cfg)?,
            None => (None, None, Srv6Encapsulation::Reduced),
        };
        if !self.srv6_locators.is_empty() && self.srv6.is_none() {
            return Err(ConfigError::InvalidSrv6 {
                reason: "srv6: [srv6] is required when [[srv6_locators]] is configured".to_string(),
            });
        }
        let mut names = std::collections::HashSet::new();
        let mut devices = std::collections::HashSet::new();
        let mut table_ids: std::collections::HashMap<u32, String> =
            std::collections::HashMap::new();
        for table in self.fib_tables.iter().filter(|table| table.vrf.is_none()) {
            table_ids.insert(
                table.table_id,
                format!("[[fib_tables]] entry {:?}", table.name),
            );
        }
        for vrf in &self.evpn_ip_vrfs {
            table_ids
                .entry(vrf.table_id)
                .or_insert_with(|| format!("[[evpn_ip_vrfs]] entry {:?}", vrf.name));
        }
        let mut parsed = Vec::with_capacity(self.vrfs.len());
        for cfg in &self.vrfs {
            let vrfs = format!("vrfs[{}]", cfg.name);
            if !valid_name(&cfg.name) {
                return Err(ConfigError::InvalidVrf {
                    reason: format!(
                        "{vrfs}.name: name {:?} must match ^[a-zA-Z][a-zA-Z0-9_-]*$",
                        cfg.name
                    ),
                });
            }
            if !names.insert(cfg.name.clone()) {
                return Err(ConfigError::InvalidVrf {
                    reason: format!("{vrfs}.name: duplicate VRF name {:?}", cfg.name),
                });
            }
            usable_interface_name(&cfg.device).map_err(|reason| ConfigError::InvalidVrf {
                reason: format!("{vrfs}.device: {reason}"),
            })?;
            if !devices.insert(cfg.device.clone()) {
                return Err(ConfigError::InvalidVrf {
                    reason: format!("{vrfs}.device: duplicate device {:?}", cfg.device),
                });
            }
            if cfg.table_id == 0 || matches!(cfg.table_id, 252..=255) {
                return Err(ConfigError::InvalidVrf {
                    reason: format!(
                        "{vrfs}.table_id: table {} is reserved; choose an explicit non-reserved table",
                        cfg.table_id
                    ),
                });
            }
            if let Some(other) =
                table_ids.insert(cfg.table_id, format!("[[vrfs]] entry {:?}", cfg.name))
            {
                return Err(ConfigError::InvalidVrf {
                    reason: format!(
                        "{vrfs}.table_id: table_id {} is already used by {other}",
                        cfg.table_id
                    ),
                });
            }
            let rd = match cfg.rd.as_deref() {
                Some(raw) => Some(raw.parse::<RouteDistinguisher>().map_err(|e| {
                    ConfigError::InvalidVrf {
                        reason: format!("{vrfs}.rd: invalid rd {raw:?}: {e}"),
                    }
                })?),
                None => None,
            };
            let import_route_targets = parse_route_targets(
                &cfg.import_route_targets,
                &format!("{vrfs}.import_route_targets"),
                |reason| ConfigError::InvalidVrf { reason },
            )?;
            let export_route_targets = parse_route_targets(
                &cfg.export_route_targets,
                &format!("{vrfs}.export_route_targets"),
                |reason| ConfigError::InvalidVrf { reason },
            )?;
            let sid_behavior = match cfg.sid_behavior {
                VrfSidBehaviorConfig::Dt46 => VrfSidBehavior::Dt46,
                VrfSidBehaviorConfig::PerFamily => VrfSidBehavior::PerFamily,
            };
            if let Some(locator) = &cfg.locator {
                if !locators.iter().any(|entry| entry.name == *locator) {
                    return Err(ConfigError::InvalidVrf {
                        reason: format!(
                            "{vrfs}.locator: locator {locator:?} does not match any declared [[srv6_locators]] entry"
                        ),
                    });
                }
                if self.srv6.is_none() {
                    return Err(ConfigError::InvalidVrf {
                        reason: format!(
                            "{vrfs}.locator: [srv6] is required when a VRF uses a locator"
                        ),
                    });
                }
            }
            // Checked like the others, but no part of the VPN edge.
            if cfg.is_plain() {
                continue;
            }
            parsed.push((
                cfg,
                rd,
                import_route_targets,
                export_route_targets,
                sid_behavior,
            ));
        }
        let requests: Vec<VrfSidRequest<'_>> = parsed
            .iter()
            .filter(|(cfg, ..)| cfg.locator.is_some())
            .map(|(cfg, _, _, _, behavior)| VrfSidRequest {
                name: &cfg.name,
                table_id: cfg.table_id,
                behavior: *behavior,
            })
            .collect();
        let functions =
            assign_sid_functions(&requests).map_err(|reason| ConfigError::InvalidVrf {
                reason: format!("vrfs: {reason}"),
            })?;
        let mut function_iter = functions.into_iter();
        let mut vrfs = Vec::with_capacity(parsed.len());
        for (cfg, rd, import_route_targets, export_route_targets, sid_behavior) in parsed {
            let (functions, sids) = if cfg.locator.is_some() {
                let functions = function_iter
                    .next()
                    .expect("every locator VRF got one assignment");
                let locator = locators
                    .iter()
                    .find(|entry| Some(entry.name.as_str()) == cfg.locator.as_deref())
                    .expect("locator reference validated");
                let sids = VrfSids {
                    dt4: functions.dt4.and_then(|f| locator_sid(locator.prefix, f)),
                    dt6: functions.dt6.and_then(|f| locator_sid(locator.prefix, f)),
                    dt46: functions.dt46.and_then(|f| locator_sid(locator.prefix, f)),
                };
                (functions, sids)
            } else {
                (VrfSidFunctions::default(), VrfSids::default())
            };
            vrfs.push(ResolvedVrf {
                name: cfg.name.clone(),
                device: cfg.device.clone(),
                table_id: cfg.table_id,
                rd,
                import_route_targets,
                export_route_targets,
                locator: cfg.locator.clone(),
                sid_behavior,
                functions,
                sids,
            });
        }
        Ok(ResolvedSrv6 {
            source_address,
            underlay_device,
            encapsulation,
            locators,
            vrfs,
        })
    }

    fn resolve_srv6_locators(&self) -> Result<Vec<ResolvedSrv6Locator>, ConfigError> {
        let mut names = std::collections::HashSet::new();
        let mut locators: Vec<ResolvedSrv6Locator> = Vec::with_capacity(self.srv6_locators.len());
        for cfg in &self.srv6_locators {
            let locator = resolve_srv6_locator(cfg, &mut names)?;
            if let Some(previous) = locators.iter().find(|other| other.prefix == locator.prefix) {
                return Err(ConfigError::InvalidSrv6 {
                    reason: format!(
                        "srv6_locators[{}].prefix: prefix {} duplicates locator {:?}; locators must use distinct prefixes so SIDs are unique",
                        cfg.name, locator.prefix, previous.name
                    ),
                });
            }
            locators.push(locator);
        }
        Ok(locators)
    }
}

fn srv6_linux_only_reason() -> String {
    "[[vrfs]], [srv6] and [[srv6_locators]] are supported on Linux only; remove the SRv6 VPN-edge sections or run rustbgpd on Linux".to_string()
}

pub(crate) fn validate_srv6_supported_on(
    config: &Config,
    resolved: &ResolvedSrv6,
    linux: bool,
) -> Result<(), ConfigError> {
    if !config.srv6_sections_configured() {
        return Ok(());
    }
    if !linux {
        return Err(ConfigError::InvalidSrv6 {
            reason: srv6_linux_only_reason(),
        });
    }
    let mut rds: HashMap<RouteDistinguisher, &str> = HashMap::new();
    for (cfg, vrf) in config.srv6_vrfs().zip(&resolved.vrfs) {
        let field = format!("vrfs[{}]", cfg.name);
        if cfg.locator.is_none() {
            return Err(ConfigError::InvalidVrf {
                reason: format!(
                    "{field}.locator: an SRv6 VPN edge VRF needs a locator, rd, and export_route_targets; a VRF for neighbors only has none of them"
                ),
            });
        }
        let Some(rd) = vrf.rd else {
            return Err(ConfigError::InvalidVrf {
                reason: format!("{field}.rd: an SRv6 VPN edge VRF requires an rd"),
            });
        };
        if let Some(other) = rds.insert(rd, &cfg.name) {
            return Err(ConfigError::InvalidVrf {
                reason: format!(
                    "{field}.rd: route distinguisher {rd} duplicates vrfs[{other}].rd; every VRF needs a unique rd"
                ),
            });
        }
        if vrf.export_route_targets.is_empty() {
            return Err(ConfigError::InvalidVrf {
                reason: format!(
                    "{field}.export_route_targets: at least one export route target is required to announce this VRF's routes"
                ),
            });
        }
    }
    if !resolved.vrfs.is_empty() && resolved.source_address.is_none() {
        return Err(ConfigError::InvalidSrv6 {
            reason: "srv6.source_address: required as the VPN next hop when a [[vrfs]] entry has a locator"
                .to_string(),
        });
    }
    let mut sids: HashMap<Ipv6Addr, String> = HashMap::new();
    for vrf in &resolved.vrfs {
        for (behavior, sid) in [
            ("dt4", vrf.sids.dt4),
            ("dt6", vrf.sids.dt6),
            ("dt46", vrf.sids.dt46),
        ] {
            let Some(sid) = sid else { continue };
            let owner = format!("vrfs[{}].sids.{behavior}", vrf.name);
            if !usable_sid(sid) {
                return Err(ConfigError::InvalidVrf {
                    reason: format!(
                        "{owner}: SID {sid} must be a global or unique-local unicast IPv6 address"
                    ),
                });
            }
            if let Some(previous) = sids.insert(sid, owner.clone()) {
                return Err(ConfigError::InvalidVrf {
                    reason: format!(
                        "{owner}: SID {sid} duplicates {previous}; locators and table_ids must assign distinct SIDs"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn parse_route_targets(
    raw: &[String],
    field: &str,
    error: impl Fn(String) -> ConfigError,
) -> Result<Vec<RouteTarget>, ConfigError> {
    raw.iter()
        .enumerate()
        .map(|(index, value)| {
            value.parse::<RouteTarget>().map_err(|e| {
                error(format!(
                    "{field}[{index}]: invalid route target {value:?}: {e}"
                ))
            })
        })
        .collect()
}

fn usable_sid(address: Ipv6Addr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_loopback()
        && !address.is_unicast_link_local()
        && address.to_ipv4_mapped().is_none()
}

fn resolve_srv6_global(
    cfg: &Srv6Config,
) -> Result<(Option<Ipv6Addr>, Option<String>, Srv6Encapsulation), ConfigError> {
    let address = cfg
        .source_address
        .parse::<Ipv6Addr>()
        .map_err(|e| ConfigError::InvalidSrv6 {
            reason: format!(
                "srv6.source_address: invalid IPv6 address {:?}: {e}",
                cfg.source_address
            ),
        })?;
    if !usable_sid(address) {
        return Err(ConfigError::InvalidSrv6 {
            reason: format!(
                "srv6.source_address: {address} must be a global or unique-local unicast IPv6 address (not unspecified, loopback, link-local, multicast or IPv4-mapped)"
            ),
        });
    }
    usable_interface_name(&cfg.underlay_device).map_err(|reason| ConfigError::InvalidSrv6 {
        reason: format!("srv6.underlay_device: {reason}"),
    })?;
    let encapsulation = match cfg.encapsulation {
        Srv6EncapsulationConfig::Reduced => Srv6Encapsulation::Reduced,
        Srv6EncapsulationConfig::Full => Srv6Encapsulation::Full,
    };
    Ok((
        Some(address),
        Some(cfg.underlay_device.clone()),
        encapsulation,
    ))
}

fn resolve_srv6_locator(
    cfg: &Srv6LocatorConfig,
    names: &mut std::collections::HashSet<String>,
) -> Result<ResolvedSrv6Locator, ConfigError> {
    let field = format!("srv6_locators[{}]", cfg.name);
    if !valid_name(&cfg.name) {
        return Err(ConfigError::InvalidSrv6 {
            reason: format!(
                "{field}.name: name {:?} must match ^[a-zA-Z][a-zA-Z0-9_-]*$",
                cfg.name
            ),
        });
    }
    if !names.insert(cfg.name.clone()) {
        return Err(ConfigError::InvalidSrv6 {
            reason: format!("{field}.name: duplicate locator name {:?}", cfg.name),
        });
    }
    let (addr_text, len_text) =
        cfg.prefix
            .split_once('/')
            .ok_or_else(|| ConfigError::InvalidSrv6 {
                reason: format!(
                    "{field}.prefix: {:?} is not an IPv6 prefix (expected address/len)",
                    cfg.prefix
                ),
            })?;
    let addr = addr_text
        .parse::<Ipv6Addr>()
        .map_err(|e| ConfigError::InvalidSrv6 {
            reason: format!(
                "{field}.prefix: invalid IPv6 address in {:?}: {e}",
                cfg.prefix
            ),
        })?;
    let len = len_text
        .parse::<u8>()
        .map_err(|e| ConfigError::InvalidSrv6 {
            reason: format!(
                "{field}.prefix: invalid prefix length in {:?}: {e}",
                cfg.prefix
            ),
        })?;
    if len > 128 {
        return Err(ConfigError::InvalidSrv6 {
            reason: format!("{field}.prefix: prefix length {len} exceeds 128"),
        });
    }
    let block_len = if cfg.usid {
        if !matches!(len, 48 | 64) {
            return Err(ConfigError::InvalidSrv6 {
                reason: format!("{field}.prefix: usid = true requires a /48 or /64 locator"),
            });
        }
        let block = len - 16;
        if cfg.block_len.is_some_and(|value| value != block) {
            return Err(ConfigError::InvalidSrv6 {
                reason: format!(
                    "{field}.block_len: usid = true requires block_len {block} for /{len} (16-bit node)"
                ),
            });
        }
        // A zero continuation terminates a NEXT-CSID sequence.
        if addr.segments()[usize::from(block / 16)] == 0 {
            return Err(ConfigError::InvalidSrv6 {
                reason: format!("{field}.prefix: usid = true requires a nonzero node"),
            });
        }
        block
    } else {
        cfg.block_len.unwrap_or(32)
    };
    if block_len == 0 || block_len > len {
        return Err(ConfigError::InvalidSrv6 {
            reason: format!(
                "{field}.block_len: {block_len} must be between 1 and the prefix length {len}"
            ),
        });
    }
    if u16::from(len) + 16 > 128 {
        return Err(ConfigError::InvalidSrv6 {
            reason: format!(
                "{field}.prefix: locator prefix /{len} leaves no room for a 16-bit SID function"
            ),
        });
    }
    Ok(ResolvedSrv6Locator {
        name: cfg.name.clone(),
        prefix: Ipv6Prefix::new(addr, len),
        block_len,
        node_len: len - block_len,
        usid: cfg.usid,
    })
}

/// What one `SRv6` VPN-edge section does between the running config and a
/// candidate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Srv6RuntimeChange {
    /// The section did not change.
    #[default]
    Unchanged,
    /// Some part of the section hot-applies.
    Live,
    /// Some part of the section stays pinned until restart.
    Restart,
    /// Live and restart-pinned parts are both present.
    Mixed,
}

impl Srv6RuntimeChange {
    /// True when any part hot-applies.
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Live | Self::Mixed)
    }

    /// True when any part needs a restart.
    #[must_use]
    pub const fn is_restart_required(self) -> bool {
        matches!(self, Self::Restart | Self::Mixed)
    }
}

/// Per-section live and restart-required classification of the three `SRv6`
/// VPN-edge sections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Srv6RuntimeChangeClass {
    /// `[[vrfs]]` class.
    pub vrfs: Srv6RuntimeChange,
    /// `[srv6]` class.
    pub srv6: Srv6RuntimeChange,
    /// `[[srv6_locators]]` class.
    pub srv6_locators: Srv6RuntimeChange,
}

impl Srv6RuntimeChangeClass {
    /// True when any part of the three sections hot-applies.
    #[must_use]
    pub const fn is_live(self) -> bool {
        self.vrfs.is_live() || self.srv6.is_live() || self.srv6_locators.is_live()
    }

    /// True when any part of the three sections needs a restart.
    #[must_use]
    pub const fn is_restart_required(self) -> bool {
        self.vrfs.is_restart_required()
            || self.srv6.is_restart_required()
            || self.srv6_locators.is_restart_required()
    }

    /// Sections with a restart-pinned part, in schema order.
    #[must_use]
    pub fn restart_sections(self) -> Vec<&'static str> {
        let mut sections = Vec::new();
        if self.vrfs.is_restart_required() {
            sections.push("[[vrfs]]");
        }
        if self.srv6.is_restart_required() {
            sections.push("[srv6]");
        }
        if self.srv6_locators.is_restart_required() {
            sections.push("[[srv6_locators]]");
        }
        sections
    }

    /// Sections with a hot-applied part, in schema order.
    #[must_use]
    pub fn reload_sections(self) -> Vec<&'static str> {
        let mut sections = Vec::new();
        if self.vrfs.is_live() {
            sections.push("[[vrfs]]");
        }
        if self.srv6.is_live() {
            sections.push("[srv6]");
        }
        if self.srv6_locators.is_live() {
            sections.push("[[srv6_locators]]");
        }
        sections
    }
}

fn change_class(live: bool, restart: bool) -> Srv6RuntimeChange {
    match (live, restart) {
        (false, false) => Srv6RuntimeChange::Unchanged,
        (true, false) => Srv6RuntimeChange::Live,
        (false, true) => Srv6RuntimeChange::Restart,
        (true, true) => Srv6RuntimeChange::Mixed,
    }
}

fn vrfs_semantically_equal(left: &[VrfConfig], right: &[VrfConfig]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut left: Vec<&VrfConfig> = left.iter().collect();
    let mut right: Vec<&VrfConfig> = right.iter().collect();
    left.sort_by_key(|vrf| vrf.table_id);
    right.sort_by_key(|vrf| vrf.table_id);
    left == right
}

fn locators_semantically_equal(left: &[Srv6LocatorConfig], right: &[Srv6LocatorConfig]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut left: Vec<&Srv6LocatorConfig> = left.iter().collect();
    let mut right: Vec<&Srv6LocatorConfig> = right.iter().collect();
    left.sort_by(|a, b| a.name.cmp(&b.name));
    right.sort_by(|a, b| a.name.cmp(&b.name));
    left == right
}

fn pin_global_srv6(
    current_srv6: Option<&Srv6Config>,
    candidate_srv6: Option<&Srv6Config>,
    has_retained_vrf: bool,
) -> (Option<Srv6Config>, bool, bool) {
    if !has_retained_vrf {
        return (
            candidate_srv6.cloned(),
            candidate_srv6 != current_srv6,
            false,
        );
    }
    match (current_srv6, candidate_srv6) {
        (Some(old), Some(candidate)) => {
            let mut pinned = candidate.clone();
            // The underlay device is the only SRv6 global field that waits
            // for a restart while a VRF table is retained. Device, locator,
            // SID behavior and source address changes hot-apply.
            pinned.underlay_device.clone_from(&old.underlay_device);
            let live = pinned != *old;
            let restart = pinned != *candidate;
            (Some(pinned), live, restart)
        }
        (Some(old), None) => (Some(old.clone()), false, true),
        (None, candidate) => (candidate.cloned(), candidate != current_srv6, false),
    }
}

/// Project the candidate `SRv6` sections onto the running configuration.
/// Device, locator, SID behavior and source address edits hot-apply; only
/// `underlay_device` stays pinned while a VRF table is retained.
pub(crate) fn pin_srv6_runtime_fields(
    new_config: &mut Config,
    current: &Config,
) -> Srv6RuntimeChangeClass {
    let (live, restart) = super::vrf::pin_plain_vrfs(new_config, current);
    let mut change = pin_srv6_edge(new_config, current);
    change.vrfs = change_class(
        change.vrfs.is_live() || live,
        change.vrfs.is_restart_required() || restart,
    );
    change
}

fn pin_srv6_edge(new_config: &mut Config, current: &Config) -> Srv6RuntimeChangeClass {
    if current.vrfs == new_config.vrfs
        && current.srv6 == new_config.srv6
        && current.srv6_locators == new_config.srv6_locators
    {
        return Srv6RuntimeChangeClass::default();
    }
    let tables: std::collections::HashSet<_> = current.srv6_vrfs().map(|v| v.table_id).collect();
    let retained = (new_config.srv6_vrfs()).any(|v| tables.contains(&v.table_id));
    let (pinned, live, restart) =
        pin_global_srv6(current.srv6.as_ref(), new_config.srv6.as_ref(), retained);
    new_config.srv6 = pinned;
    let [vrfs, _, locators] = srv6_sections_changed(current, new_config);
    Srv6RuntimeChangeClass {
        vrfs: change_class(vrfs, false),
        srv6: change_class(live, restart),
        srv6_locators: change_class(locators, false),
    }
}

/// Whether the three sections differ semantically (row order has no effect).
pub(crate) fn srv6_sections_changed(old: &Config, new: &Config) -> [bool; 3] {
    [
        !vrfs_semantically_equal(&old.vrfs, &new.vrfs),
        old.srv6 != new.srv6,
        !locators_semantically_equal(&old.srv6_locators, &new.srv6_locators),
    ]
}

#[path = "srv6_continuity.rs"]
mod continuity;

fn srv6_behavior_name(behavior: VrfSidBehavior) -> &'static str {
    match behavior {
        VrfSidBehavior::Dt46 => "dt46",
        VrfSidBehavior::PerFamily => "per_family",
    }
}

fn srv6_source_label(address: Option<Ipv6Addr>) -> String {
    match address {
        Some(address) => format!("\"{address}\""),
        None => "none".to_string(),
    }
}

/// User-facing lines naming every retained `SRv6` VRF that loses traffic when
/// `old` is replaced by `new` because its device, SID behavior or source
/// address changes. Locator and SID changes that can coexist stay continuous.
pub(crate) fn srv6_traffic_loss_lines(old: &ResolvedSrv6, new: &ResolvedSrv6) -> Vec<String> {
    let continuous = old.continuous_tables(new);
    let source_changed = old.source_address != new.source_address;
    let by_table: HashMap<_, _> = new.vrfs.iter().map(|v| (v.table_id, v)).collect();
    let mut old_vrfs: Vec<&ResolvedVrf> = old.vrfs.iter().collect();
    old_vrfs.sort_by_key(|vrf| vrf.table_id);
    let mut lines = Vec::new();
    for old_vrf in old_vrfs {
        let Some(new_vrf) = by_table.get(&old_vrf.table_id) else {
            continue;
        };
        if continuous.contains(&old_vrf.table_id) {
            continue;
        }
        let mut causes = Vec::new();
        if old_vrf.device != new_vrf.device {
            causes.push(format!(
                "device {:?} -> {:?}",
                old_vrf.device, new_vrf.device
            ));
        }
        if old_vrf.sid_behavior != new_vrf.sid_behavior {
            causes.push(format!(
                "sid_behavior {} -> {}",
                srv6_behavior_name(old_vrf.sid_behavior),
                srv6_behavior_name(new_vrf.sid_behavior)
            ));
        }
        if source_changed {
            causes.push(format!(
                "source_address {} -> {}",
                srv6_source_label(old.source_address),
                srv6_source_label(new.source_address)
            ));
        }
        let cause = if causes.is_empty() {
            "binding cannot stay active across the change".to_string()
        } else {
            causes.join("; ")
        };
        lines.push(format!(
            "SRv6 VRF {:?} (table {}) loses traffic: {cause}.",
            old_vrf.name, old_vrf.table_id
        ));
    }
    lines
}

/// The same lines for two configs, or empty when either side does not resolve.
pub(crate) fn srv6_traffic_loss_lines_for_configs(old: &Config, new: &Config) -> Vec<String> {
    if old.vrfs.is_empty()
        || new.vrfs.is_empty()
        || (old.vrfs == new.vrfs && old.srv6 == new.srv6 && old.srv6_locators == new.srv6_locators)
    {
        return Vec::new();
    }
    let (Ok(old), Ok(new)) = (old.resolve_srv6(), new.resolve_srv6()) else {
        return Vec::new();
    };
    srv6_traffic_loss_lines(&old, &new)
}
