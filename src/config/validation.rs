use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[path = "../rpki_address.rs"]
mod rpki_address;
use rpki_address::{RpkiCacheAddress, parse_rpki_cache_address};
use std::path::Path;

use rustbgpd_api::authz::{LOCAL_OPERATOR_PRINCIPAL, uds_mode_is_owner_only};
use rustbgpd_policy::sets::NeighborSet;
use rustbgpd_rpki::RTR_EXPIRE_MAX_SECS;
use rustbgpd_transport::TCP_AO_MAX_INSPECT_KEYS;

use super::parse::{
    ChainDirection, family_config_error, parse_families, parse_named_policy, parse_neighbor_set,
    parse_policy, peer_group_record, policy_entry_context, resolve_chain_with_store,
};
use super::schema::{
    BmpIdentityConflict, OrrVantage, parse_orr_vantage, validate_orr_vantage_address,
};
use super::schema::{
    MAX_POLICY_CACHE_ENTRIES, ManagedBridgeNetdevConfig, ManagedL3VxlanNetdevConfig,
    ManagedNetdevsConfig, ManagedSvdVxlanNetdevConfig, ManagedVlanUpperNetdevConfig,
    ManagedVrfNetdevConfig, ManagedVxlanNetdevConfig, OverlayIndexModeConfig, Rfc8212PolicySource,
};
use super::{
    ChunkedSetStore, Config, ConfigError, DEFAULT_HOLD_TIME, InboundAdmissionConfig, Neighbor,
    PeerGroupConfig, SecurityConfig, TcpAoConfig, TcpAoKeyringConfig, dynamic_prefixes_intersect,
    is_unicast_nonzero_mac, parse_mac_address, sorted_by_name,
};

/// Remove the disabled family before checking required families against the
/// result. An addressless template with no explicit families defers this check.
fn apply_ipv4_unicast_setting(
    families: &mut Vec<(rustbgpd_wire::Afi, rustbgpd_wire::Safi)>,
    disabled: bool,
) -> Result<(), &'static str> {
    if disabled {
        families
            .retain(|family| *family != (rustbgpd_wire::Afi::Ipv4, rustbgpd_wire::Safi::Unicast));
        if families.is_empty() {
            return Err("disable_ipv4_unicast = true requires at least one \
                        non-ipv4_unicast family (effective families resolve to ipv4_unicast only)");
        }
    }
    Ok(())
}

fn dynamic_family_error(
    index: usize,
    range: &super::DynamicNeighborConfig,
    reason: &str,
) -> ConfigError {
    ConfigError::InvalidDynamicNeighbor {
        reason: format!(
            "dynamic_neighbors[{index}] prefix {:?} via peer_group {:?}: {reason}",
            range.prefix, range.peer_group
        ),
    }
}

/// Canonical key for a dynamic-neighbor prefix: the network address with all
/// host bits masked off, paired with the prefix length. Two ranges with the
/// same key cover the identical address set (e.g. `10.0.0.5/24` and
/// `10.0.0.9/24` both normalize to `10.0.0.0/24`). Shared by config-load
/// validation and the runtime `AddDynamicNeighbor` path so both reject the
/// same duplicates and match deletes consistently. Callers must pass a
/// length already bounds-checked (`<= 32` for v4, `<= 128` for v6).
pub(crate) fn effective_prefix(addr: IpAddr, prefix_len: u8) -> (IpAddr, u8) {
    let masked = match addr {
        IpAddr::V4(v4) => {
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_len)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix_len)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    (masked, prefix_len)
}

/// Parse an `addr/len` prefix and return its effective key (masked network +
/// length), or `None` if it doesn't parse or is out of bounds. Convenience
/// over [`effective_prefix`] for callers that hold the textual form (config
/// persistence apply, runtime delete matching).
pub(crate) fn effective_prefix_str(prefix: &str) -> Option<(IpAddr, u8)> {
    let (addr_s, len_s) = prefix.split_once('/')?;
    let addr: IpAddr = addr_s.parse().ok()?;
    let len: u8 = len_s.parse().ok()?;
    match addr {
        IpAddr::V4(_) if len > 32 => return None,
        IpAddr::V6(_) if len > 128 => return None,
        _ => {}
    }
    Some(effective_prefix(addr, len))
}

/// A legal configuration with a consequence its operator should see.
///
/// Not an error — `Config::load` accepts the config — but reported by
/// `rustbgpd --check`, counted for `--check --strict`, logged once at daemon
/// startup, and logged again when a reload or API config change first
/// introduces it. Each one states the condition (`headline`) and then the
/// consequence and the action that clears it (`detail`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigAdvisory {
    /// The condition, as a single sentence.
    pub(crate) headline: &'static str,
    /// Consequence, then the action. Hard-wrapped for the framed `--check`
    /// block; use [`ConfigAdvisory::one_line`] for a log record.
    pub(crate) detail: std::borrow::Cow<'static, str>,
}

impl ConfigAdvisory {
    /// Headline and detail collapsed onto one line, for `tracing`, where a
    /// record spanning several lines is a parsing hazard.
    pub(crate) fn one_line(&self) -> String {
        let mut out = String::with_capacity(self.headline.len() + self.detail.len() + 1);
        for word in self
            .headline
            .split_whitespace()
            .chain(self.detail.split_whitespace())
        {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
        out
    }
}

#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the independent flags are the closed peer-mode validation tuple"
)]
struct EffectivePeerModes {
    remote_asn: u32,
    route_reflector_client: bool,
    orr_vantage: Option<OrrVantage>,
    route_server_client: bool,
    per_client_best: bool,
    next_hop_ownership: bool,
    remove_private_as: bool,
    as_override: bool,
    role: bool,
    strict_role: bool,
}

impl EffectivePeerModes {
    fn try_for_neighbor(
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
        local_asn: u32,
    ) -> Result<Self, String> {
        Ok(Self {
            remote_asn: neighbor.remote_asn.resolve(local_asn),
            route_reflector_client: neighbor
                .route_reflector_client
                .or_else(|| group.and_then(|g| g.route_reflector_client))
                .unwrap_or(false),
            orr_vantage: neighbor
                .orr_vantage
                .as_deref()
                .or_else(|| group.and_then(|g| g.orr_vantage.as_deref()))
                .map(parse_orr_vantage)
                .transpose()?,
            route_server_client: neighbor
                .route_server_client
                .or_else(|| group.and_then(|g| g.route_server_client))
                .unwrap_or(false),
            per_client_best: neighbor
                .per_client_best
                .or_else(|| group.and_then(|g| g.per_client_best))
                .unwrap_or(false),
            next_hop_ownership: neighbor
                .next_hop_ownership
                .or_else(|| group.and_then(|g| g.next_hop_ownership))
                .is_some(),
            remove_private_as: neighbor.remove_private_as.is_some()
                || group.is_some_and(|g| g.remove_private_as.is_some()),
            as_override: neighbor
                .as_override
                .or_else(|| group.and_then(|g| g.as_override))
                .unwrap_or(false),
            role: neighbor
                .role
                .or_else(|| group.and_then(|g| g.role))
                .is_some(),
            strict_role: neighbor
                .strict_role
                .or_else(|| group.and_then(|g| g.strict_role))
                .unwrap_or(false),
        })
    }

    fn for_dynamic(remote_asn: u32, group: &PeerGroupConfig) -> Self {
        Self {
            remote_asn,
            route_reflector_client: group.route_reflector_client.unwrap_or(false),
            orr_vantage: group
                .orr_vantage
                .as_deref()
                .and_then(|raw| parse_orr_vantage(raw).ok()),
            route_server_client: group.route_server_client.unwrap_or(false),
            per_client_best: group.per_client_best.unwrap_or(false),
            next_hop_ownership: group.next_hop_ownership.is_some(),
            remove_private_as: group.remove_private_as.is_some(),
            as_override: group.as_override.unwrap_or(false),
            role: group.role.is_some(),
            strict_role: group.strict_role.unwrap_or(false),
        }
    }
}

struct EffectiveHoldTimers(u16, Option<u16>, Option<u32>);

impl EffectiveHoldTimers {
    fn for_neighbor(neighbor: &Neighbor, group: Option<&PeerGroupConfig>) -> Self {
        let group_hold = group.and_then(|group| group.hold_time);
        let group_min = group.and_then(|group| group.min_hold_time);
        let group_send = group.and_then(|group| group.send_hold_time);
        Self(
            neighbor
                .hold_time
                .or(group_hold)
                .unwrap_or(DEFAULT_HOLD_TIME),
            neighbor.min_hold_time.or(group_min),
            neighbor.send_hold_time.or(group_send),
        )
    }

    fn for_peer_group(group: &PeerGroupConfig) -> Self {
        let hold_time = group.hold_time.unwrap_or(DEFAULT_HOLD_TIME);
        Self(hold_time, group.min_hold_time, group.send_hold_time)
    }

    fn validate(self) -> Result<(), ConfigError> {
        let Self(hold_time, min_hold_time, send_hold_time) = self;
        if hold_time != 0 && hold_time < 3 {
            return Err(ConfigError::InvalidHoldTime { value: hold_time });
        }
        if let Some(minimum) = min_hold_time {
            if minimum < 3 {
                return Err(ConfigError::InvalidMinHoldTime { value: minimum });
            }
            if hold_time == 0 || minimum > hold_time {
                return Err(ConfigError::InvalidMinHoldTimeForHoldTime { minimum, hold_time });
            }
        }
        // RFC 9687 §4.4: an explicit non-zero SendHoldTime must exceed the
        // effective hold time. The derived default is not represented here
        // and always satisfies this constraint.
        if let Some(value) = send_hold_time
            && value != 0
            && value <= u32::from(hold_time)
        {
            return Err(ConfigError::InvalidSendHoldTime { value, hold_time });
        }
        Ok(())
    }
}

/// `--check` advisory ceiling for `gr_eor_grace_time`: the lower of two common
/// helper stale-route defaults (Junos 300 s; FRR 360 s) less 60 s of margin.
/// A heuristic only: the real limit is the upstream's unadvertised setting.
const EOR_GRACE_ADVISORY_CEILING_SECS: u16 = 240;

/// Default advertised Restart Time when `gr_restart_time` is unset.
const DEFAULT_GR_RESTART_TIME: u16 = 120;

struct EffectiveGracefulRestartTimers {
    enabled: bool,
    restart_time: Option<u16>,
    peer_restart_time_max: Option<u16>,
    stale_routes_time: Option<u64>,
    llgr_stale_time: Option<u32>,
    eor_grace_time: Option<u16>,
    /// Compare the grace window with the default Restart Time when none is
    /// set. A peer group without its own Restart Time leaves that check to
    /// each member, which may set one.
    restart_time_defaulted: bool,
}

impl EffectiveGracefulRestartTimers {
    fn for_neighbor(neighbor: &Neighbor, group: Option<&PeerGroupConfig>) -> Self {
        Self {
            enabled: neighbor
                .graceful_restart
                .or_else(|| group.and_then(|g| g.graceful_restart))
                .unwrap_or(true),
            restart_time: neighbor
                .gr_restart_time
                .or_else(|| group.and_then(|g| g.gr_restart_time)),
            peer_restart_time_max: neighbor
                .gr_peer_restart_time_max
                .or_else(|| group.and_then(|g| g.gr_peer_restart_time_max)),
            stale_routes_time: neighbor
                .gr_stale_routes_time
                .or_else(|| group.and_then(|g| g.gr_stale_routes_time)),
            llgr_stale_time: neighbor
                .llgr_stale_time
                .or_else(|| group.and_then(|g| g.llgr_stale_time)),
            eor_grace_time: neighbor
                .gr_eor_grace_time
                .or_else(|| group.and_then(|g| g.gr_eor_grace_time)),
            restart_time_defaulted: true,
        }
    }

    fn for_peer_group(group: &PeerGroupConfig) -> Self {
        Self {
            enabled: group.graceful_restart.unwrap_or(true),
            restart_time: group.gr_restart_time,
            peer_restart_time_max: group.gr_peer_restart_time_max,
            stale_routes_time: group.gr_stale_routes_time,
            llgr_stale_time: group.llgr_stale_time,
            eor_grace_time: group.gr_eor_grace_time,
            restart_time_defaulted: false,
        }
    }

    fn validate(self) -> Result<(), String> {
        if let Some(t) = self.restart_time
            && t > 4095
        {
            return Err(format!("gr_restart_time {t} exceeds 4095 (12-bit max)"));
        }
        if let Some(0) = self.restart_time
            && self.enabled
        {
            return Err("gr_restart_time must be > 0 when graceful_restart is enabled".to_string());
        }
        if let Some(0) = self.peer_restart_time_max {
            return Err("gr_peer_restart_time_max must be > 0".to_string());
        }
        if let Some(t) = self.peer_restart_time_max
            && t > 4095
        {
            return Err(format!(
                "gr_peer_restart_time_max {t} exceeds 4095 (12-bit max)"
            ));
        }
        if let Some(0) = self.stale_routes_time {
            return Err("gr_stale_routes_time must be > 0".to_string());
        }
        if let Some(t) = self.stale_routes_time
            && t > 3600
        {
            return Err(format!(
                "gr_stale_routes_time {t} exceeds 3600 (1 hour max)"
            ));
        }
        if let Some(t) = self.llgr_stale_time
            && t > 16_777_215
        {
            return Err(format!("llgr_stale_time {t} exceeds 16777215 (24-bit max)"));
        }
        if let Some(grace) = self.eor_grace_time
            && grace > 4095
        {
            return Err(format!(
                "gr_eor_grace_time {grace} exceeds 4095 (12-bit max)"
            ));
        }
        if let Some(grace) = self.eor_grace_time.filter(|grace| *grace > 0) {
            if !self.enabled {
                return Err("gr_eor_grace_time requires graceful_restart".to_string());
            }
            // The hold is part of the restarting-speaker window this daemon
            // advertises; it cannot outlive it.
            let restart_time = self.restart_time.or(self
                .restart_time_defaulted
                .then_some(DEFAULT_GR_RESTART_TIME));
            if let Some(restart_time) = restart_time
                && grace > restart_time
            {
                return Err(format!(
                    "gr_eor_grace_time {grace} exceeds the Restart Time {restart_time} this daemon advertises"
                ));
            }
        }
        Ok(())
    }
}

fn validate_neighbor_local_asn_value(
    subject: &str,
    local_asn: u32,
    global_asn: u32,
) -> Result<(), ConfigError> {
    if local_asn == 0 {
        return Err(ConfigError::InvalidNeighborConfig {
            address: subject.to_string(),
            field: "local_asn".to_string(),
            reason: "must be > 0".to_string(),
        });
    }
    if local_asn == global_asn {
        return Err(ConfigError::InvalidNeighborConfig {
            address: subject.to_string(),
            field: "local_asn".to_string(),
            reason: format!("must differ from global asn ({global_asn})"),
        });
    }
    Ok(())
}

pub(crate) fn format_local_asn_self_prepend_error(
    owner: &str,
    policy: Option<&str>,
    term: Option<&str>,
    local_asn: u32,
    global_asn: u32,
    action: &str,
) -> String {
    let policy_label = policy.map_or_else(
        || "export policy".to_string(),
        |name| format!("export policy {name:?}"),
    );
    let term_label = term.map_or_else(String::new, |t| format!(" term {t:?}"));
    format!(
        "{owner}: {policy_label}{term_label} uses `prepend as self`, which cannot {action} local_asn {local_asn} (`self` resolves to global asn {global_asn} rather than local_asn {local_asn}); prepend an explicit ASN instead"
    )
}

pub(super) fn parse_local_asn_mode(
    address: &str,
    raw: &str,
) -> Result<rustbgpd_fsm::LocalAsnMode, ConfigError> {
    rustbgpd_fsm::LocalAsnMode::parse_str(raw).ok_or_else(|| ConfigError::InvalidNeighborConfig {
        address: address.to_string(),
        field: "local_asn_mode".to_string(),
        reason: format!(
            "unknown local_asn_mode {raw:?}; expected \"replace\", \"keep-global\", or \"prepend-both\""
        ),
    })
}

/// More than ten of our own AS numbers in one path is a real loop.
fn validate_allow_own_as(address: &str, value: Option<u8>) -> Result<(), ConfigError> {
    match value {
        Some(times) if times > 10 => Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "allow_own_as".to_string(),
            reason: format!(
                "allow_own_as {times} is out of range; use 1 to 10, or 0 to refuse such routes"
            ),
        }),
        _ => Ok(()),
    }
}

fn validate_remote_port(address: &str, value: Option<u16>) -> Result<(), ConfigError> {
    match value {
        Some(0) => Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "remote_port".to_string(),
            reason: "remote_port 0 cannot be dialed; use 1 to 65535, or remove it for 179"
                .to_string(),
        }),
        _ => Ok(()),
    }
}

/// 300 seconds is also the longest wait after repeated failures.
fn validate_connect_retry_time(address: &str, value: Option<u16>) -> Result<(), ConfigError> {
    match value {
        Some(secs) if !(1..=300).contains(&secs) => Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "connect_retry_time".to_string(),
            reason: format!(
                "connect_retry_time {secs} is out of range; use 1 to 300 seconds, or \
                 passive = true to never dial"
            ),
        }),
        _ => Ok(()),
    }
}

/// A passive neighbor must be able to reach `local_address`. That its address
/// family has a listener at all is checked for every neighbor. A VRF has its
/// own listener, on every address of the VRF.
fn validate_passive(
    neighbor: &Neighbor,
    group: Option<&PeerGroupConfig>,
    listen_addresses: Option<&[IpAddr]>,
) -> Result<(), ConfigError> {
    let passive = (neighbor.passive).or_else(|| group.and_then(|g| g.passive));
    let local = (neighbor.local_address.as_deref())
        .or_else(|| group.and_then(|g| g.local_address.as_deref()))
        .and_then(|raw| raw.parse::<IpAddr>().ok());
    match (local, listen_addresses) {
        (Some(local), Some(bound))
            if passive == Some(true) && neighbor.vrf.is_none() && !bound.contains(&local) =>
        {
            Err(ConfigError::InvalidNeighborConfig {
                address: neighbor.label(),
                field: "passive".to_string(),
                reason: format!(
                    "passive waits for the neighbor to connect to local_address {local}, but \
                     global.listen_addresses does not listen there; list {local} as its address \
                     of that family, omit it (wildcard), or remove passive"
                ),
            })
        }
        _ => Ok(()),
    }
}

fn is_usable_unicast_local_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && v4 != Ipv4Addr::BROADCAST,
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_multicast()
                && v6.to_ipv4_mapped().is_none()
                && !is_ipv6_link_local_addr(&v6)
        }
    }
}

fn parse_usable_unicast_local_address(value: &str) -> Result<IpAddr, String> {
    let addr = value.parse::<IpAddr>().map_err(|error| error.to_string())?;
    if !is_usable_unicast_local_address(addr) {
        return Err(format!(
            "address {addr} is not a usable unicast local address"
        ));
    }
    Ok(addr)
}

fn validate_local_address(value: &str) -> Result<IpAddr, ConfigError> {
    parse_usable_unicast_local_address(value).map_err(|reason| ConfigError::InvalidLocalAddress {
        value: value.to_string(),
        reason,
    })
}

fn validate_local_ipv6_nexthop(value: &str) -> Result<(), ConfigError> {
    let addr = value
        .parse::<Ipv6Addr>()
        .map_err(|error| ConfigError::InvalidLocalIpv6Nexthop {
            value: value.to_string(),
            reason: error.to_string(),
        })?;
    if !rustbgpd_wire::is_valid_ipv6_nexthop(&addr) {
        return Err(ConfigError::InvalidLocalIpv6Nexthop {
            value: value.to_string(),
            reason:
                "address is not a valid IPv6 next-hop (loopback, link-local, multicast, or unspecified)"
                    .to_string(),
        });
    }
    Ok(())
}

#[derive(Debug)]
enum PeerModeViolation {
    RouteReflector(String),
    RouteServer(String),
    RemovePrivateAs(String),
    Neighbor { field: &'static str, reason: String },
}

impl PeerModeViolation {
    fn into_static_error(self, address: &str) -> ConfigError {
        match self {
            Self::RouteReflector(reason) => ConfigError::InvalidRrConfig { reason },
            Self::RouteServer(reason) => ConfigError::InvalidRouteServerConfig { reason },
            Self::RemovePrivateAs(reason) => ConfigError::InvalidRemovePrivateAs { reason },
            Self::Neighbor { field, reason } => ConfigError::InvalidNeighborConfig {
                address: address.to_string(),
                field: field.to_string(),
                reason,
            },
        }
    }

    fn reason(self) -> String {
        match self {
            Self::RouteReflector(reason)
            | Self::RouteServer(reason)
            | Self::RemovePrivateAs(reason)
            | Self::Neighbor { reason, .. } => reason,
        }
    }
}

fn validate_effective_peer_modes(
    modes: EffectivePeerModes,
    local_asn: u32,
    local_router_id: &str,
    subject: &str,
) -> Result<(), PeerModeViolation> {
    if modes.route_reflector_client && modes.remote_asn != local_asn {
        return Err(PeerModeViolation::RouteReflector(format!(
            "route_reflector_client requires iBGP (remote_asn {} != local asn {})",
            modes.remote_asn, local_asn
        )));
    }

    if let Some(vantage) = modes.orr_vantage {
        if modes.remote_asn != local_asn {
            return Err(PeerModeViolation::RouteReflector(format!(
                "orr_vantage requires iBGP (remote_asn {} != local asn {})",
                modes.remote_asn, local_asn
            )));
        }
        if !modes.route_reflector_client {
            return Err(PeerModeViolation::RouteReflector(format!(
                "orr_vantage on neighbor {subject} requires route_reflector_client = true"
            )));
        }
        // An addressed neighbor checks `peer_address` once its effective
        // modes are known. A dynamic range has no single peer address.
        if let OrrVantage::Address(vantage) = vantage {
            // A vantage equal to the client's own peering address is
            // legal — per RFC 9107 the vantage *is* the client's IGP location,
            // and it is exactly what `"peer_address"` derives. Only a vantage
            // equal to the reflector's own router_id degenerates to plain
            // non-ORR reflection.
            validate_orr_vantage_address(vantage, local_router_id, subject)
                .map_err(PeerModeViolation::RouteReflector)?;
        }
    }

    if modes.route_server_client && modes.remote_asn == local_asn {
        return Err(PeerModeViolation::RouteServer(format!(
            "route_server_client requires eBGP (remote_asn {} == local asn {})",
            modes.remote_asn, local_asn
        )));
    }
    if modes.per_client_best && !modes.route_server_client {
        return Err(PeerModeViolation::RouteServer(format!(
            "per_client_best on neighbor {subject} requires route_server_client = true"
        )));
    }
    if modes.next_hop_ownership && !modes.route_server_client {
        return Err(PeerModeViolation::RouteServer(format!(
            "next_hop_ownership on neighbor {subject} requires route_server_client = true"
        )));
    }
    if modes.strict_role && !modes.role {
        return Err(PeerModeViolation::Neighbor {
            field: "strict_role",
            reason: "strict_role requires role to be configured".to_string(),
        });
    }
    if modes.role && modes.remote_asn == local_asn {
        return Err(PeerModeViolation::Neighbor {
            field: "role",
            reason: format!(
                "BGP Roles require eBGP (remote_asn {} == local asn {})",
                modes.remote_asn, local_asn
            ),
        });
    }
    if modes.remove_private_as && modes.remote_asn == local_asn {
        return Err(PeerModeViolation::RemovePrivateAs(format!(
            "remove_private_as requires eBGP (remote_asn {} == local asn {local_asn})",
            modes.remote_asn
        )));
    }
    if modes.as_override && modes.remote_asn == local_asn {
        return Err(PeerModeViolation::Neighbor {
            field: "as_override",
            reason: format!(
                "as_override requires eBGP (remote_asn {} == local asn {local_asn}); remove it, or \
                 set it to false here to leave the peer group's value",
                modes.remote_asn
            ),
        });
    }
    if modes.as_override && modes.route_server_client {
        return Err(PeerModeViolation::Neighbor {
            field: "as_override",
            reason: "as_override cannot be combined with route_server_client, which sends the \
                     AS_PATH unchanged; remove one of them"
                .to_string(),
        });
    }
    Ok(())
}

/// The settings one static neighbor, or one session of a dynamic range, uses.
struct PeerSession<'a> {
    neighbor: Option<&'a Neighbor>,
    group: Option<&'a PeerGroupConfig>,
    ibgp: bool,
}

/// A key of a neighbor or peer group that another setting can make useless.
/// The readers return `None` when the record leaves the key out or repeats
/// the value of its group, and otherwise whether the value differs from the
/// default. `rbgp config effective` repeats inherited values.
struct InertPeerKey {
    name: &'static str,
    neighbor: fn(&Neighbor, Option<&PeerGroupConfig>) -> Option<bool>,
    group: fn(&PeerGroupConfig) -> Option<bool>,
    works: fn(&PeerSession<'_>) -> bool,
}

/// A neighbor's value, if the neighbor does not have the same from its group.
fn own<'a, T: PartialEq>(value: Option<&'a T>, inherited: Option<&T>) -> Option<&'a T> {
    value.filter(|value| inherited != Some(*value))
}

macro_rules! inert_peer_key {
    ($field:ident, $works:ident $(, default $default:expr)?) => {
        InertPeerKey {
            name: stringify!($field),
            neighbor: |record, group| {
                own(record.$field.as_ref(), group.and_then(|g| g.$field.as_ref()))
                    .map(|_value| true $(&& *_value != $default)?)
            },
            group: |record| record.$field.as_ref().map(|_value| true $(&& *_value != $default)?),
            works: |session| session.$works(),
        }
    };
}

/// Whether any listed key resolves to a value for the session.
macro_rules! any_set {
    ($session:expr, $($field:ident),+) => {
        $session.neighbor.is_some_and(|record| $(record.$field.is_some())||+)
            || $session.group.is_some_and(|record| $(record.$field.is_some())||+)
    };
}

impl PeerSession<'_> {
    fn graceful_restart(&self) -> bool {
        (self.neighbor.and_then(|n| n.graceful_restart))
            .or_else(|| self.group.and_then(|g| g.graceful_restart))
            .unwrap_or(true)
    }

    fn ebgp(&self) -> bool {
        !self.ibgp
    }

    /// Whether we ever open the connection. A dynamic member is only accepted.
    fn dials(&self) -> bool {
        let passive =
            (self.neighbor.and_then(|n| n.passive)).or_else(|| self.group.and_then(|g| g.passive));
        self.neighbor.is_some() && passive != Some(true)
    }

    fn plain_ebgp(&self) -> bool {
        let route_server_client = (self.neighbor.and_then(|n| n.route_server_client))
            .or_else(|| self.group.and_then(|g| g.route_server_client));
        !self.ibgp && route_server_client != Some(true)
    }

    fn add_path(&self) -> Option<&super::AddPathConfig> {
        (self.neighbor.and_then(|n| n.add_path.as_ref()))
            .or_else(|| self.group.and_then(|g| g.add_path.as_ref()))
    }

    fn prefix_limit(&self) -> bool {
        any_set!(
            self,
            max_prefixes,
            max_prefixes_ipv4_unicast,
            max_prefixes_ipv6_unicast,
            max_prefixes_received_ipv4_unicast,
            max_prefixes_received_ipv6_unicast,
            max_prefixes_l3vpn_ipv4_unicast,
            max_prefixes_l3vpn_ipv6_unicast,
            max_prefixes_ipv4_labeled_unicast,
            max_prefixes_ipv6_labeled_unicast,
            max_prefixes_l2vpn_evpn,
            max_prefixes_ipv4_flowspec,
            max_prefixes_ipv6_flowspec,
            max_prefixes_rtc,
            max_prefixes_linkstate,
            max_prefixes_linkstate_vpn
        )
    }

    /// A configured Add-Path `receive_max` also follows `max_prefix_action`,
    /// and its shutdown is the one `max_prefix_restart_seconds` ends.
    fn prefix_or_path_limit(&self) -> bool {
        self.prefix_limit()
            || self
                .add_path()
                .is_some_and(|path| path.receive && path.receive_max.is_some_and(|max| max > 0))
    }
}

/// Headline, reason, and keys of each per-peer inert-setting advisory.
const INERT_PEER_KEYS: [(&str, &str, &[InertPeerKey]); 5] = [
    (
        "Settings for dialing have no effect on a session that is never dialed.",
        "A passive neighbor and a member of a dynamic range only connect to us. Remove\n\
         passive, or these keys.",
        &[inert_peer_key!(remote_port, dials, default super::schema::BGP_PORT)],
    ),
    (
        "Graceful Restart timer keys have no effect while graceful_restart is false.",
        "graceful_restart is false on every session that uses them, so no restart time is\n\
         advertised and no stale routes are kept. Set graceful_restart = true, or remove\n\
         these keys.",
        &[
            inert_peer_key!(gr_restart_time, graceful_restart, default DEFAULT_GR_RESTART_TIME),
            inert_peer_key!(gr_peer_restart_time_max, graceful_restart, default 4095),
            inert_peer_key!(gr_stale_routes_time, graceful_restart, default 360),
            inert_peer_key!(llgr_stale_time, graceful_restart, default 0),
        ],
    ),
    (
        "Max-prefix settings have no effect without a max-prefix limit.",
        "No session that uses them has an inbound prefix limit to apply them to. Set\n\
         max_prefixes or a max_prefixes_<family> limit (max_prefixes_out_* does not\n\
         count), or remove these keys.",
        &[
            inert_peer_key!(max_prefix_action, prefix_or_path_limit, default "shutdown"),
            inert_peer_key!(max_prefix_warning_percent, prefix_limit),
            inert_peer_key!(max_prefix_restart_seconds, prefix_or_path_limit),
        ],
    ),
    (
        "Add-Path path limits have no effect without the matching Add-Path mode.",
        "Its add_path table leaves that direction off. Set send = true for send_max and\n\
         receive = true for receive_max in the same table, or remove the limit.",
        &[
            // A neighbor's add_path table replaces its group's as a whole.
            InertPeerKey {
                name: "send_max",
                neighbor: |n, group| {
                    own(n.add_path.as_ref(), group.and_then(|g| g.add_path.as_ref()))
                        .map(|path| path.send_max.is_some_and(|max| max > 0))
                },
                group: |g| {
                    (g.add_path.as_ref()).map(|path| path.send_max.is_some_and(|max| max > 0))
                },
                works: |session| session.add_path().is_some_and(|path| path.send),
            },
            InertPeerKey {
                name: "receive_max",
                neighbor: |n, group| {
                    own(n.add_path.as_ref(), group.and_then(|g| g.add_path.as_ref()))
                        .map(|path| path.receive_max.is_some_and(|max| max > 0))
                },
                group: |g| {
                    (g.add_path.as_ref()).map(|path| path.receive_max.is_some_and(|max| max > 0))
                },
                works: |session| session.add_path().is_some_and(|path| path.receive),
            },
        ],
    ),
    (
        "Settings for eBGP sessions have no effect on this session type.",
        "The sessions they apply to ignore them. An iBGP session always exchanges\n\
         non-transitive extended communities and the origin validation state, passes\n\
         NO_EXPORT routes, and is not closed when its link goes down. A route-server\n\
         client always exchanges the two kinds of communities. Remove these keys.",
        &[
            inert_peer_key!(
                send_non_transitive_extended_communities, plain_ebgp, default false
            ),
            inert_peer_key!(accept_origin_validation_state, plain_ebgp, default false),
            inert_peer_key!(interpret_rfc1997, ebgp, default true),
            inert_peer_key!(fast_external_failover, ebgp, default true),
        ],
    ),
];

impl Config {
    pub(crate) fn validate_dynamic_peer_modes(
        &self,
        prefix: &str,
        remote_asn: u32,
        group: &PeerGroupConfig,
    ) -> Result<(), String> {
        validate_effective_peer_modes(
            EffectivePeerModes::for_dynamic(remote_asn, group),
            self.global.asn,
            &self.global.router_id,
            prefix,
        )
        .map_err(PeerModeViolation::reason)?;
        if let Some(las) = group.local_asn {
            if remote_asn == self.global.asn {
                return Err(format!(
                    "local_asn ({las}) requires eBGP (remote_asn {remote_asn} == global asn {})",
                    self.global.asn
                ));
            }
            if remote_asn == las {
                return Err(format!(
                    "local_asn ({las}) requires eBGP (remote_asn {remote_asn} == local_asn {las})"
                ));
            }
        }
        if let Some(codes) = &group.discard_path_attributes {
            self.validate_effective_discard(codes, group.route_server_client.unwrap_or(false))?;
        }
        Ok(())
    }

    fn validate_effective_discard(
        &self,
        codes: &std::collections::BTreeSet<u8>,
        route_server_client: bool,
    ) -> Result<(), String> {
        if !codes.is_empty() && !route_server_client {
            return Err("discard_path_attributes requires route_server_client = true".into());
        }
        // RFC 7999 §3.1: discard runs before the BLACKHOLE import rule.
        if self.global.honor_blackhole && codes.contains(&8) {
            return Err(
                "honor_blackhole conflicts with discard_path_attributes containing Communities (8)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Refuse effective dynamic-peer enablement until received-route hooks exist.
    /// Shared by config validation and runtime range admission before mutation.
    pub(crate) fn validate_dynamic_route_flap_dampening(
        &self,
        remote_asn: u32,
        group: &PeerGroupConfig,
    ) -> Result<(), &'static str> {
        let requested = group.route_flap_dampening.unwrap_or_else(|| {
            self.policy
                .route_flap_dampening
                .as_ref()
                .is_some_and(|p| p.apply_to_ebgp)
        });
        if requested && remote_asn != self.global.asn && !group.route_server_client.unwrap_or(false)
        {
            Err("runtime integration is not implemented; effective enablement is unavailable")
        } else {
            Ok(())
        }
    }

    /// Families advertised by a dynamic client after group inheritance.
    pub(crate) fn dynamic_range_families(
        addr: IpAddr,
        group: &PeerGroupConfig,
    ) -> Result<Vec<(rustbgpd_wire::Afi, rustbgpd_wire::Safi)>, String> {
        let mut effective = Self::group_families_for_address(Some(group), addr)?;
        apply_ipv4_unicast_setting(&mut effective, group.disable_ipv4_unicast.unwrap_or(false))?;
        Ok(effective)
    }

    /// Check a dynamic range's effective families: the group's families (or
    /// the default for the range's address family) after `disable_ipv4_unicast`,
    /// which must stay non-empty and cover the group's `required_families`.
    /// Shared by config validation and runtime range admission before mutation.
    pub(crate) fn validate_dynamic_range_families(
        addr: IpAddr,
        group: &PeerGroupConfig,
    ) -> Result<(), String> {
        let disable_ipv4_unicast = group.disable_ipv4_unicast.unwrap_or(false);
        if !disable_ipv4_unicast && group.required_families.is_empty() {
            return Ok(());
        }
        let required = parse_families(&group.required_families)
            .map_err(|reason| format!("invalid required_families: {reason}"))?;
        let effective = Self::dynamic_range_families(addr, group)?;
        if let Some(missing) = required.iter().find(|family| !effective.contains(family)) {
            return Err(format!(
                "required family {:?}/{:?} is not in the effective configured family set",
                missing.0, missing.1
            ));
        }
        Ok(())
    }

    /// One IPv6 link-local address may name a neighbor on each of several
    /// interfaces: the RIB keys every neighbor by its own identity. A few
    /// features still key their state by bare address, so a neighbor that
    /// shares its address with another may not use them; each is rejected
    /// here, at every config entry point (startup, reload, transactions and
    /// the runtime neighbor RPCs), before any effect:
    ///
    /// - BMP: collectors cannot tell same-address sessions apart (a Peer
    ///   Down for one would apply to the other's routes), so any BMP
    ///   collector is refused while such a pair exists.
    /// - BFD: single-hop sessions are keyed by peer address.
    /// - TCP MD5 and TCP-AO: the passive listener keys its keys by peer
    ///   address.
    /// - Per-neighbor `log_level`: its span directive matches the bare
    ///   address, so the pair must agree on it.
    /// - GTSM: the passive listener selects its TTL-security policy by peer
    ///   address, so the pair must agree on the effective `ttl_security`
    ///   and `ttl_security_hops`.
    ///
    /// Interface-only neighbors bound at one learned address are keyed by
    /// interface for the last two, so a group of only those may differ
    /// there (`validate_shared_address_features`).
    fn validate_same_address_neighbors(&self) -> Result<(), ConfigError> {
        let mut by_address: std::collections::BTreeMap<_, Vec<&Neighbor>> =
            std::collections::BTreeMap::new();
        for neighbor in &self.neighbors {
            if let Ok(addr) = neighbor.address.parse::<IpAddr>()
                && neighbor.interface.is_some()
            {
                let table = neighbor.vrf_name();
                by_address.entry((table, addr)).or_default().push(neighbor);
            }
        }
        by_address
            .values()
            .filter(|group| group.len() > 1)
            .try_for_each(|group| self.validate_same_address_group(group))
    }

    fn validate_same_address_group(&self, group: &[&Neighbor]) -> Result<(), ConfigError> {
        // BMP leaves the neighbors of a VRF out.
        if group.iter().all(|neighbor| neighbor.vrf.is_none())
            && self.bmp_identity_conflict() == Some(BmpIdentityConflict::Refuse)
        {
            let names = same_address_names(group);
            return Err(ConfigError::InvalidNeighborConfig {
                address: names.clone(),
                field: "bmp".to_string(),
                reason: format!(
                    "neighbors {names} share one IPv6 link-local address, and BMP \
                     collectors cannot tell their sessions apart; set \
                     on_identity_conflict = \"exclude\" on every [[bmp.collectors]] \
                     entry, remove the collectors, or give each neighbor a distinct \
                     link-local address"
                ),
            });
        }
        self.validate_shared_address_features(group)
    }

    /// The features a group of neighbors sharing one link-local address may
    /// not use, because their state is keyed by the bare address: BFD, TCP
    /// MD5 and TCP-AO, and a differing `log_level` or GTSM policy. Also
    /// checked at runtime admission, where a learned address joins the group.
    ///
    /// When every member is an interface-only neighbor bound at the learned
    /// address, `log_level` and GTSM may differ: its level directive matches
    /// the session's `interface:<name>` label, and its GTSM is the
    /// listener's learned-endpoint selector, keyed by address and arrival
    /// interface. A static member's selector and directive match the bare
    /// address, so any group with one keeps both refusals.
    pub(crate) fn validate_shared_address_features(
        &self,
        group: &[&Neighbor],
    ) -> Result<(), ConfigError> {
        {
            let names = same_address_names(group);
            let refuse = |field: &str, reason: String| ConfigError::InvalidNeighborConfig {
                address: names.clone(),
                field: field.to_string(),
                reason,
            };
            for neighbor in group {
                let group_config = self.peer_group_for_neighbor(neighbor)?;
                let bfd = neighbor
                    .bfd
                    .as_ref()
                    .or_else(|| group_config.and_then(|group| group.bfd.as_ref()));
                if bfd.is_some_and(|bfd| bfd.enabled) {
                    return Err(refuse(
                        "bfd",
                        format!(
                            "neighbors {names} share one IPv6 link-local address; BFD \
                             keys its sessions by peer address and is not supported on \
                             such neighbors"
                        ),
                    ));
                }
                let md5 = neighbor.md5_password.is_some()
                    || group_config.is_some_and(|group| group.md5_password.is_some());
                if md5 || neighbor.tcp_ao.is_some() {
                    return Err(refuse(
                        if md5 { "md5_password" } else { "tcp_ao" },
                        format!(
                            "neighbors {names} share one IPv6 link-local address; the \
                             listener keys TCP MD5 and TCP-AO by peer address, so neither \
                             is supported on such neighbors"
                        ),
                    ));
                }
            }
            if group
                .iter()
                .all(|neighbor| self.is_bound_interface_only(neighbor))
            {
                return Ok(());
            }
            let level = |neighbor: &Neighbor| {
                let group = self.peer_group_for_neighbor(neighbor).ok().flatten();
                neighbor
                    .log_level
                    .clone()
                    .or_else(|| group.and_then(|group| group.log_level.clone()))
            };
            if group
                .iter()
                .any(|neighbor| level(neighbor) != level(group[0]))
            {
                return Err(refuse(
                    "log_level",
                    format!(
                        "neighbors {names} share one IPv6 link-local address, and a \
                         per-neighbor log_level matches the bare address; give them the \
                         same log_level"
                    ),
                ));
            }
            let gtsm = |neighbor: &Neighbor| self.effective_gtsm_hops(neighbor);
            if group
                .iter()
                .any(|neighbor| gtsm(neighbor) != gtsm(group[0]))
            {
                return Err(refuse(
                    "ttl_security",
                    format!(
                        "neighbors {names} share one IPv6 link-local address, and the \
                         listener selects its GTSM policy by peer address; give them the \
                         same effective ttl_security and ttl_security_hops"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// How BMP treats two monitored neighbors at one address: `None`
    /// without collectors, `Exclude` only when every collector excludes,
    /// otherwise `Refuse`.
    pub(crate) fn bmp_identity_conflict(&self) -> Option<BmpIdentityConflict> {
        let collectors = &self.bmp.as_ref()?.collectors;
        if collectors.is_empty() {
            return None;
        }
        Some(
            if collectors
                .iter()
                .all(|collector| collector.on_identity_conflict == BmpIdentityConflict::Exclude)
            {
                BmpIdentityConflict::Exclude
            } else {
                BmpIdentityConflict::Refuse
            },
        )
    }

    /// Whether `record` is an interface-only neighbor bound at a learned
    /// address, as [`Config::neighbor_record`] returns it, rather than a
    /// static `[[neighbors]]` entry.
    fn is_bound_interface_only(&self, record: &Neighbor) -> bool {
        !self
            .neighbors
            .iter()
            .any(|neighbor| super::neighbor_key(neighbor) == super::neighbor_key(record))
            && record
                .interface
                .as_deref()
                .is_some_and(|interface| self.neighbors.interface_only_on(interface).is_some())
    }

    /// A neighbor's effective GTSM hop limit, `None` when GTSM is off,
    /// resolved as `resolve_neighbor` does.
    fn effective_gtsm_hops(&self, neighbor: &Neighbor) -> Option<std::num::NonZeroU8> {
        let group = self.peer_group_for_neighbor(neighbor).ok().flatten();
        neighbor
            .ttl_security
            .or_else(|| group.and_then(|group| group.ttl_security))
            .unwrap_or(false)
            .then(|| {
                neighbor
                    .ttl_security_hops
                    .or_else(|| group.and_then(|group| group.ttl_security_hops))
                    .unwrap_or(std::num::NonZeroU8::MIN)
            })
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        self.validate_inner(true)
    }

    /// Validate without reading credential files: in-memory mutations that
    /// preserve the accepted gRPC credentials, configs that `validate` has
    /// accepted before, and loaded candidates with settings pinned to the
    /// running ones. Loading a config, also for a reload, must use `validate`
    /// instead.
    pub(crate) fn validate_structure(&self) -> Result<(), ConfigError> {
        self.validate_inner(false)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validation keeps related operator diagnostics in one ordered pass"
    )]
    fn validate_inner(&self, read_credentials: bool) -> Result<(), ConfigError> {
        if self.global.asn == 0 {
            return Err(ConfigError::InvalidLocalAsn {
                value: self.global.asn,
            });
        }

        // RFC 6286 section 2.1: the router ID is any non-zero u32.
        let router_id = self.global.router_id.parse::<Ipv4Addr>().map_err(|e| {
            ConfigError::InvalidRouterId {
                value: self.global.router_id.clone(),
                reason: if self.global.router_id.contains('/') {
                    format!("{e}; expected an IPv4 address without a prefix length")
                } else {
                    e.to_string()
                },
            }
        })?;
        if router_id.is_unspecified() {
            return Err(ConfigError::InvalidRouterId {
                value: self.global.router_id.clone(),
                reason: "must be non-zero (RFC 6286 section 2.1)".to_string(),
            });
        }

        validate_listen_addresses(self)?;
        validate_blackhole_discard_limits(self)?;

        // Validate cluster_id if present
        if let Some(ref cid) = self.global.cluster_id {
            cid.parse::<Ipv4Addr>()
                .map_err(|e| ConfigError::InvalidRrConfig {
                    reason: format!("invalid cluster_id {cid:?}: {e}"),
                })?;
        }

        if self.global.runtime_state_dir.trim().is_empty() {
            return Err(ConfigError::InvalidRuntimeStateDir {
                value: self.global.runtime_state_dir.clone(),
                reason: "must not be empty".to_string(),
            });
        }
        let runtime_state_path = Path::new(&self.global.runtime_state_dir);
        if !runtime_state_path.is_absolute() {
            return Err(ConfigError::InvalidRuntimeStateDir {
                value: self.global.runtime_state_dir.clone(),
                reason: "must be absolute".to_string(),
            });
        }
        if runtime_state_path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(ConfigError::InvalidRuntimeStateDir {
                value: self.global.runtime_state_dir.clone(),
                reason: "must not contain '..' components".to_string(),
            });
        }

        validate_reserved_policy_names(self)?;
        for (field, value) in [
            (
                "[policy.explain] cache_size",
                self.policy.explain.cache_size,
            ),
            (
                "[policy.reject_retention] capacity",
                self.policy.reject_retention.capacity,
            ),
        ] {
            if value > MAX_POLICY_CACHE_ENTRIES {
                return Err(ConfigError::InvalidPolicyEntry {
                    reason: format!("{field} = {value} exceeds maximum {MAX_POLICY_CACHE_ENTRIES}"),
                });
            }
        }
        validate_inbound_admission(&self.inbound_admission)?;
        validate_grpc_security(&self.security)?;
        self.validate_no_redacted_secrets()?;

        // Validate prometheus_addr is a valid SocketAddr (if configured)
        if let Some(ref addr) = self.global.telemetry.prometheus_addr {
            addr.parse::<SocketAddr>()
                .map_err(|e| ConfigError::InvalidPrometheusAddr {
                    value: addr.clone(),
                    reason: format!(
                        "{e}; expected an IP:port address such as 127.0.0.1:9179 or [::1]:9179"
                    ),
                })?;
        }

        let telemetry = &self.global.telemetry;
        let tcp = telemetry.grpc_tcp.as_ref().filter(|cfg| cfg.enabled);
        let uds = telemetry.grpc_uds.as_ref().filter(|cfg| cfg.enabled);

        if let Some(cfg) = tcp {
            let addr = cfg
                .address
                .as_ref()
                .ok_or_else(|| ConfigError::InvalidGrpcConfig {
                    reason: "grpc_tcp.address is required when grpc_tcp is enabled".to_string(),
                })?;
            addr.parse::<SocketAddr>()
                .map_err(|e| ConfigError::InvalidGrpcConfig {
                    reason: format!("invalid grpc_tcp.address {addr:?}: {e}"),
                })?;
            validate_grpc_token_file(
                cfg.token_file.as_deref(),
                "grpc_tcp.token_file",
                read_credentials,
            )?;
            // mTLS: all three of cert / key / client_ca must be set
            // together, or none. Partial config rejected.
            let tls_set = [
                cfg.tls_cert_file.as_deref().is_some(),
                cfg.tls_key_file.as_deref().is_some(),
                cfg.tls_client_ca_file.as_deref().is_some(),
            ];
            let tls_count = tls_set.iter().filter(|b| **b).count();
            if tls_count != 0 && tls_count != 3 {
                return Err(ConfigError::InvalidGrpcConfig {
                    reason: "grpc_tcp.tls_cert_file, .tls_key_file, and \
                             .tls_client_ca_file must all be set together \
                             (rustbgpd does not support TLS without mTLS)"
                        .to_string(),
                });
            }
            if tls_count == 3 {
                let cert = cfg
                    .tls_cert_file
                    .as_deref()
                    .expect("tls_count == 3 means all three TLS paths are Some");
                let key = cfg
                    .tls_key_file
                    .as_deref()
                    .expect("tls_count == 3 means all three TLS paths are Some");
                let ca = cfg
                    .tls_client_ca_file
                    .as_deref()
                    .expect("tls_count == 3 means all three TLS paths are Some");
                validate_grpc_pem_file(
                    cert,
                    "grpc_tcp.tls_cert_file",
                    PemKind::Certificate,
                    read_credentials,
                )?;
                validate_grpc_pem_file(
                    key,
                    "grpc_tcp.tls_key_file",
                    PemKind::PrivateKey,
                    read_credentials,
                )?;
                validate_grpc_pem_file(
                    ca,
                    "grpc_tcp.tls_client_ca_file",
                    PemKind::Certificate,
                    read_credentials,
                )?;
            }
            if let Some(crl) = cfg.tls_client_crl_file.as_deref() {
                if tls_count != 3 {
                    return Err(ConfigError::InvalidGrpcConfig {
                        reason: "grpc_tcp.tls_client_crl_file requires tls_cert_file, \
                                 tls_key_file, and tls_client_ca_file"
                            .to_string(),
                    });
                }
                validate_grpc_pem_file(
                    crl,
                    "grpc_tcp.tls_client_crl_file",
                    PemKind::Crl,
                    read_credentials,
                )?;
            }
            validate_grpc_principal(cfg.principal.as_deref(), "grpc_tcp.principal")?;
            if cfg.principal.is_some() && tls_count == 3 {
                return Err(ConfigError::InvalidGrpcConfig {
                    reason: "grpc_tcp.principal is for non-mTLS bearer-token listeners; \
                             mTLS audit principals are derived from the client certificate"
                        .to_string(),
                });
            }
            if cfg.principal.is_some() && cfg.token_file.is_none() {
                return Err(ConfigError::InvalidGrpcConfig {
                    reason: "grpc_tcp.principal requires grpc_tcp.token_file; unauthenticated \
                             TCP listeners must not claim an authenticated principal"
                        .to_string(),
                });
            }
        }

        if let Some(cfg) = uds {
            if let Some(path) = cfg.path.as_deref().map(Path::new) {
                if !path.is_absolute() {
                    return Err(ConfigError::InvalidGrpcConfig {
                        reason: format!("grpc_uds.path {:?} must be absolute", path.display()),
                    });
                }
                if path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
                {
                    return Err(ConfigError::InvalidGrpcConfig {
                        reason: format!(
                            "grpc_uds.path {:?} must not contain '..' components",
                            path.display()
                        ),
                    });
                }
            }
            if cfg.mode > 0o777 {
                return Err(ConfigError::InvalidGrpcConfig {
                    reason: format!("grpc_uds.mode {:o} exceeds 0o777", cfg.mode),
                });
            }
            validate_grpc_token_file(
                cfg.token_file.as_deref(),
                "grpc_uds.token_file",
                read_credentials,
            )?;
            validate_grpc_principal(cfg.principal.as_deref(), "grpc_uds.principal")?;
        }

        // With no explicit grpc_uds table, Config::grpc_listeners() adds the
        // implicit owner-only local socket. Only an explicit grpc_uds table
        // with enabled = false can leave no listener when TCP is also off.
        if telemetry.grpc_uds.is_some() && tcp.is_none() && uds.is_none() {
            return Err(ConfigError::InvalidGrpcConfig {
                reason: "at least one gRPC listener must be enabled".to_string(),
            });
        }
        validate_grpc_tier_enforcement(self)?;

        // Validate MRT config if present
        if let Some(ref mrt) = self.mrt {
            rustbgpd_mrt::writer::validate_file_prefix(&mrt.file_prefix).map_err(|error| {
                ConfigError::InvalidMrtConfig {
                    reason: format!("mrt.file_prefix {:?}: {error}", mrt.file_prefix),
                }
            })?;
            if mrt.output_dir.trim().is_empty() {
                return Err(ConfigError::InvalidMrtConfig {
                    reason: "mrt.output_dir must not be empty".to_string(),
                });
            }
            if mrt.dump_interval == 0 {
                return Err(ConfigError::InvalidMrtConfig {
                    reason: format!("mrt.dump_interval {} must be > 0", mrt.dump_interval),
                });
            }
            if mrt.max_files == Some(0) {
                return Err(ConfigError::InvalidMrtConfig {
                    reason: format!("mrt.max_files {} must be > 0", mrt.max_files.unwrap_or(0)),
                });
            }
        }

        // Eagerly validate all policies at load time. HashMap order is
        // randomized per process; sort namespace keys so the first reported
        // diagnostic is deterministic.
        // Held so that the passes below share them instead of building them again.
        let mut neighbor_sets = Vec::new();
        for (name, set) in sorted_by_name(&self.policy.neighbor_sets) {
            let set = parse_neighbor_set(name, set, &self.peer_groups)?;
            neighbor_sets.push(NeighborSet::shared(set));
        }

        // Chain validation shares chunked stores so each AS-path regex
        // compiles once per chunk rather than once per chain.
        let mut stores = ChunkedSetStore::default();
        for (name, group) in sorted_by_name(&self.peer_groups) {
            validate_peer_group(
                name,
                group,
                &self.dynamic_neighbors,
                &self.policy.definitions,
                &self.policy.rpol,
                &self.policy.dataset_bindings,
                &self.policy.neighbor_sets,
                &self.peer_groups,
                self.global.asn,
                stores.next_store(),
            )?;
            validate_max_prefix_modes(
                &format!("peer_group.{name}"),
                group.max_prefix_action.as_deref(),
                group.max_prefix_restart_seconds.is_some(),
                group.max_prefixes.is_some(),
                group.max_prefix_warning_percent,
            )?;
        }

        // Validate named policy definitions
        for (name, cfg) in sorted_by_name(&self.policy.definitions) {
            parse_named_policy(name, cfg, &self.policy.neighbor_sets, &self.peer_groups)?;
        }

        // Validate global chains
        let store = stores.next_store();
        let _global_import_chain = resolve_chain_with_store(
            &self.policy.import_chain,
            &self.policy.definitions,
            &self.policy.rpol,
            &self.policy.dataset_bindings,
            &self.policy.neighbor_sets,
            &self.peer_groups,
            ChainDirection::Import,
            self.global.asn,
            store,
        )?;
        resolve_chain_with_store(
            &self.policy.export_chain,
            &self.policy.definitions,
            &self.policy.rpol,
            &self.policy.dataset_bindings,
            &self.policy.neighbor_sets,
            &self.peer_groups,
            ChainDirection::Export,
            self.global.asn,
            store,
        )?;

        self.validate_conditional_advertisements(stores.next_store())?;
        if let Some(parameters) = &self.policy.route_flap_dampening {
            rustbgpd_rib::dampening::DampeningParameters::new(
                parameters.half_life,
                parameters.reuse,
                parameters.suppress,
                parameters.max_suppress_time,
            )
            .map_err(|error| ConfigError::InvalidPolicyEntry {
                reason: format!("policy.route_flap_dampening.{error}"),
            })?;
        }
        let mut group_names: Vec<&String> = self.peer_groups.keys().collect();
        group_names.sort();
        for name in group_names {
            self.validate_conditional_advertisement_attachments(
                &format!("peer_group.{name}"),
                &self.peer_groups[name].conditional_advertisements,
            )?;
        }

        // Validate neighbor address/interface identity. Numbered peers remain
        // keyed by bare address; link-local peers are scoped by interface.
        {
            let mut seen = std::collections::HashSet::new();
            for neighbor in &self.neighbors {
                if neighbor.address.is_empty() {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: String::new(),
                        field: "address".to_string(),
                        reason: "address is required unless interface names an \
                                 interface-only neighbor"
                            .to_string(),
                    });
                }
                let addr = neighbor.address.parse::<IpAddr>().map_err(|e| {
                    ConfigError::InvalidNeighborAddress {
                        value: neighbor.label(),
                        reason: if neighbor.address.contains('/') {
                            format!("{e}; expected an IP address without a prefix length")
                        } else {
                            e.to_string()
                        },
                    }
                })?;
                if addr.is_unspecified() {
                    let reason = match addr {
                        IpAddr::V4(_) => "0.0.0.0 is reserved for local injection",
                        IpAddr::V6(_) => ":: is the unspecified IPv6 address",
                    };
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "address".to_string(),
                        reason: format!("{reason}; use the peer's actual address"),
                    });
                }
                // A mapped address can only ever work actively: its passive
                // SYNs arrive as IPv4 and are dropped as unknown. Write the
                // IPv4 form instead.
                if let IpAddr::V6(v6) = addr
                    && let Some(v4) = v6.to_ipv4_mapped()
                {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "address".to_string(),
                        reason: format!(
                            "IPv4-mapped IPv6 address {v6} is not usable as a neighbor; use \
                             the IPv4 form {v4}"
                        ),
                    });
                }
                let is_link_local = matches!(addr, IpAddr::V6(v6) if is_ipv6_link_local_addr(&v6));
                match (&neighbor.interface, is_link_local) {
                    (Some(interface), true) if interface.trim().is_empty() => {
                        return Err(ConfigError::InvalidNeighborConfig {
                            address: neighbor.label(),
                            field: "interface".to_string(),
                            reason: "interface must not be empty".to_string(),
                        });
                    }
                    // No Linux interface name holds whitespace; a padded one
                    // would never match the interface the kernel reports.
                    (Some(interface), true) if interface.contains(char::is_whitespace) => {
                        return Err(ConfigError::InvalidNeighborConfig {
                            address: neighbor.label(),
                            field: "interface".to_string(),
                            reason: "interface must not contain whitespace".to_string(),
                        });
                    }
                    // Names no lookup can find: longer than the kernel holds, or
                    // refused by its `dev_valid_name`. The neighbor would wait
                    // forever. `:` and `%` stay accepted: `eth0:1` looks up
                    // `eth0`, and an alternative name may contain `%`.
                    (Some(interface), true)
                        if interface.len() > 15
                            || interface.contains(['/', '\0'])
                            || interface == "."
                            || interface == ".." =>
                    {
                        return Err(ConfigError::InvalidNeighborConfig {
                            address: neighbor.label(),
                            field: "interface".to_string(),
                            reason: format!(
                                "{interface:?} is not a usable interface name (at most 15 \
                                 bytes, no '/' or NUL, not '.' or '..')"
                            ),
                        });
                    }
                    (Some(_), false) => {
                        return Err(ConfigError::InvalidNeighborConfig {
                            address: neighbor.label(),
                            field: "interface".to_string(),
                            reason: "interface is only valid for IPv6 link-local neighbors"
                                .to_string(),
                        });
                    }
                    (None, true) => {
                        return Err(ConfigError::InvalidNeighborConfig {
                            address: neighbor.label(),
                            field: "interface".to_string(),
                            reason: "IPv6 link-local neighbors require an interface".to_string(),
                        });
                    }
                    _ => {}
                }
                let key = (
                    addr,
                    if is_link_local {
                        neighbor.interface.as_deref()
                    } else {
                        None
                    },
                    neighbor.vrf_name(),
                );
                if !seen.insert(key) {
                    return Err(ConfigError::InvalidNeighborAddress {
                        value: neighbor.label(),
                        reason: "duplicate neighbor address/interface".to_string(),
                    });
                }
            }
        }
        self.validate_same_address_neighbors()?;

        self.validate_interface_only_neighbors()?;

        for neighbor in self.neighbors.all() {
            let remote_asn = neighbor.remote_asn.resolve(self.global.asn);
            if neighbor.remote_asn == super::RemoteAsn::Asn(0) {
                return Err(ConfigError::InvalidNeighborConfig {
                    address: neighbor.label(),
                    field: "remote_asn".to_string(),
                    reason: "must be > 0 for static neighbors".to_string(),
                });
            }

            let group = self.peer_group_for_neighbor(neighbor)?;

            let effective_ttl_security = neighbor
                .ttl_security
                .or_else(|| group.and_then(|group| group.ttl_security))
                .unwrap_or(false);
            if neighbor.ttl_security_hops.is_some() && !effective_ttl_security {
                return Err(ConfigError::InvalidNeighborConfig {
                    address: neighbor.label(),
                    field: "ttl_security_hops".to_string(),
                    reason: "requires effective ttl_security = true".to_string(),
                });
            }

            validate_max_prefix_modes(
                &neighbor.label(),
                neighbor
                    .max_prefix_action
                    .as_deref()
                    .or_else(|| group.and_then(|group| group.max_prefix_action.as_deref())),
                neighbor
                    .max_prefix_restart_seconds
                    .or_else(|| group.and_then(|group| group.max_prefix_restart_seconds))
                    .is_some(),
                neighbor
                    .max_prefixes
                    .or_else(|| group.and_then(|group| group.max_prefixes))
                    .is_some(),
                neighbor
                    .max_prefix_warning_percent
                    .or_else(|| group.and_then(|group| group.max_prefix_warning_percent)),
            )?;
            if let Some(mss) = neighbor.tcp_mss {
                validate_tcp_mss(&neighbor.label(), mss)?;
            }
            validate_admin_down_reason(&neighbor.label(), neighbor.admin_down_reason.as_deref())?;

            if let Some(reason) = neighbor
                .md5_password
                .as_deref()
                .and_then(md5_password_length_error)
            {
                return Err(ConfigError::InvalidNeighborConfig {
                    address: neighbor.label(),
                    field: "md5_password".to_string(),
                    reason: reason.to_string(),
                });
            }
            if let Some(tcp_ao) = &neighbor.tcp_ao {
                if neighbor.md5_password.is_some() {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "tcp_ao".to_string(),
                        reason: "tcp_ao is mutually exclusive with md5_password".to_string(),
                    });
                }
                if group.and_then(|g| g.md5_password.as_ref()).is_some() {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "tcp_ao".to_string(),
                        reason:
                            "tcp_ao is mutually exclusive with inherited peer-group md5_password"
                                .to_string(),
                    });
                }
                validate_tcp_ao_config(&neighbor.label(), tcp_ao)?;
            }

            EffectiveHoldTimers::for_neighbor(neighbor, group).validate()?;

            // Slow-peer backlog threshold is a fraction of the outbound
            // writer buffer: 0 would flag an empty queue and >100 could
            // never fire. Checked on the effective (inherited) value.
            let slow_peer_threshold_pct = neighbor
                .slow_peer_threshold_pct
                .or_else(|| group.and_then(|g| g.slow_peer_threshold_pct));
            if let Some(value) = slow_peer_threshold_pct
                && !(1..=100).contains(&value)
            {
                return Err(ConfigError::InvalidSlowPeerThreshold { value });
            }
            validate_slow_peer_isolation(
                &neighbor.label(),
                neighbor.slow_peer_isolation,
                neighbor.slow_peer_duration,
                group,
            )?;

            validate_allow_own_as(&neighbor.label(), neighbor.allow_own_as)?;
            validate_remote_port(&neighbor.label(), neighbor.remote_port)?;
            validate_connect_retry_time(&neighbor.label(), neighbor.connect_retry_time)?;
            validate_passive(neighbor, group, self.global.listen_addresses.as_deref())?;
            if let Some(las) = neighbor.local_asn {
                validate_neighbor_local_asn_value(&neighbor.label(), las, self.global.asn)?;
            }
            let effective_local_asn = neighbor
                .local_asn
                .or_else(|| group.and_then(|g| g.local_asn));
            if let Some(las) = effective_local_asn {
                if neighbor.remote_asn.is_internal() {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "local_asn".to_string(),
                        reason: format!(
                            "local_asn ({las}) requires eBGP and cannot be used with remote_asn = \"internal\""
                        ),
                    });
                }
                if !neighbor.remote_asn.is_external() {
                    if remote_asn == self.global.asn {
                        return Err(ConfigError::InvalidNeighborConfig {
                            address: neighbor.label(),
                            field: "local_asn".to_string(),
                            reason: format!(
                                "local_asn ({las}) requires eBGP (remote_asn {remote_asn} == global asn {})",
                                self.global.asn
                            ),
                        });
                    }
                    if remote_asn == las {
                        return Err(ConfigError::InvalidNeighborConfig {
                            address: neighbor.label(),
                            field: "local_asn".to_string(),
                            reason: format!(
                                "local_asn ({las}) requires eBGP (remote_asn {remote_asn} == local_asn {las})"
                            ),
                        });
                    }
                }
            }
            if let Some(raw_mode) = neighbor.local_asn_mode.as_deref() {
                let _ = parse_local_asn_mode(&neighbor.label(), raw_mode)?;
                if effective_local_asn.is_none() {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "local_asn_mode".to_string(),
                        reason: "local_asn_mode requires local_asn".to_string(),
                    });
                }
            }
            let effective_local_asn_mode = neighbor
                .local_asn_mode
                .as_deref()
                .or_else(|| group.and_then(|g| g.local_asn_mode.as_deref()))
                .map(|raw| parse_local_asn_mode(&neighbor.label(), raw))
                .transpose()?;
            let effective_rs_client = neighbor
                .route_server_client
                .or_else(|| group.and_then(|g| g.route_server_client))
                .unwrap_or(false);
            if effective_rs_client
                && let Some(mode) = effective_local_asn_mode
                && mode != rustbgpd_fsm::LocalAsnMode::Replace
            {
                return Err(ConfigError::InvalidNeighborConfig {
                    address: neighbor.label(),
                    field: "local_asn_mode".to_string(),
                    reason: format!(
                        "local_asn_mode {:?} cannot be combined with route_server_client; only \"replace\" is allowed",
                        mode.as_str()
                    ),
                });
            }
            if let Some(mode) = neighbor.remove_private_as.as_deref() {
                validate_remove_private_as_mode(mode, None)?;
            }
            let modes = EffectivePeerModes::try_for_neighbor(neighbor, group, self.global.asn)
                .map_err(|reason| ConfigError::InvalidOrrVantage {
                    reason: format!("neighbor {}: {reason}", neighbor.label()),
                })?;
            validate_effective_peer_modes(
                modes,
                self.global.asn,
                &self.global.router_id,
                &neighbor.label(),
            )
            .map_err(|violation| violation.into_static_error(&neighbor.label()))?;
            if matches!(modes.orr_vantage, Some(OrrVantage::PeerAddress))
                && !neighbor.address.is_empty()
            {
                validate_orr_vantage_address(
                    neighbor.family_address()?,
                    &self.global.router_id,
                    &neighbor.label(),
                )
                .map_err(|reason| ConfigError::InvalidOrrVantage { reason })?;
            }

            let dampening = neighbor
                .route_flap_dampening
                .or_else(|| group.and_then(|group| group.route_flap_dampening))
                .unwrap_or_else(|| {
                    self.policy
                        .route_flap_dampening
                        .as_ref()
                        .is_some_and(|p| p.apply_to_ebgp)
                });
            let reason = if neighbor.route_flap_dampening == Some(true)
                && remote_asn == self.global.asn
            {
                Some("cannot be enabled on an iBGP neighbor (RFC 2439 section 5)")
            } else if neighbor.route_flap_dampening == Some(true) && modes.route_server_client {
                Some("cannot be enabled on a route-server client")
            } else if dampening && remote_asn != self.global.asn && !modes.route_server_client {
                Some("runtime integration is not implemented; effective enablement is unavailable")
            } else {
                None
            };
            if let Some(reason) = reason {
                return Err(ConfigError::InvalidNeighborConfig {
                    address: neighbor.label(),
                    field: "route_flap_dampening".to_string(),
                    reason: reason.to_string(),
                });
            }

            let discard_path_attributes = neighbor
                .discard_path_attributes
                .as_ref()
                .or_else(|| group.and_then(|group| group.discard_path_attributes.as_ref()));
            if let Some(codes) = discard_path_attributes
                && !codes.is_empty()
            {
                validate_discard_path_attributes(codes)
                    .and_then(|()| {
                        self.validate_effective_discard(codes, modes.route_server_client)
                    })
                    .map_err(|reason| ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "discard_path_attributes".to_string(),
                        reason,
                    })?;
            }

            // Validate families if explicitly configured
            if !neighbor.families.is_empty() {
                parse_families(&neighbor.families)
                    .map_err(|reason| family_config_error(neighbor.label(), "families", reason))?;
            } else if let Some(group) = group
                && !group.families.is_empty()
            {
                parse_families(&group.families).map_err(|reason| {
                    family_config_error(peer_group_record(neighbor), "families", reason)
                })?;
            }

            // Capability 77 needs the interface scope that only an
            // interface-bound IPv6 link-local neighbor has (identity checked above).
            if neighbor.interface.is_none()
                && neighbor
                    .link_local_next_hop
                    .or_else(|| group.and_then(|g| g.link_local_next_hop))
                    .unwrap_or(false)
            {
                return Err(ConfigError::InvalidNeighborConfig {
                    address: neighbor.label(),
                    field: "link_local_next_hop".to_string(),
                    reason: "link_local_next_hop = true requires an interface-bound IPv6 \
                             link-local neighbor"
                        .to_string(),
                });
            }

            // disable_ipv4_unicast contradicts an effective family set of
            // IPv4 unicast only: the session could never negotiate anything.
            let disable_ipv4_unicast = neighbor
                .disable_ipv4_unicast
                .or_else(|| group.and_then(|g| g.disable_ipv4_unicast))
                .unwrap_or(false);
            let required_families = Self::resolved_required_families(neighbor, group)?;
            if disable_ipv4_unicast || !required_families.is_empty() {
                let peer_addr = neighbor.family_address()?;
                let mut effective = Self::resolved_families(neighbor, group, peer_addr)?;
                apply_ipv4_unicast_setting(&mut effective, disable_ipv4_unicast).map_err(
                    |reason| ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "disable_ipv4_unicast".to_string(),
                        reason: reason.to_string(),
                    },
                )?;
                if let Some(missing) = required_families
                    .iter()
                    .find(|family| !effective.contains(family))
                {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "required_families".to_string(),
                        reason: format!(
                            "required family {:?}/{:?} is not in the effective configured family set",
                            missing.0, missing.1
                        ),
                    });
                }
            }

            // Validate log_level
            validate_log_level(
                neighbor
                    .log_level
                    .as_deref()
                    .or_else(|| group.and_then(|g| g.log_level.as_deref())),
            )?;

            EffectiveGracefulRestartTimers::for_neighbor(neighbor, group)
                .validate()
                .map_err(|reason| ConfigError::InvalidGrConfig { reason })?;

            if let Some(value) = neighbor
                .local_address
                .as_deref()
                .or_else(|| group.and_then(|g| g.local_address.as_deref()))
            {
                if neighbor.is_interface_only() {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "local_address".to_string(),
                        reason: "local_address is not supported on unnumbered (interface-only) neighbors"
                            .to_string(),
                    });
                }
                let peer_addr = neighbor.family_address()?;
                if matches!(peer_addr, IpAddr::V6(v6) if is_ipv6_link_local_addr(&v6))
                    || neighbor.interface.is_some()
                {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "local_address".to_string(),
                        reason: "local_address is not supported for IPv6 link-local neighbors"
                            .to_string(),
                    });
                }
                let local_addr = validate_local_address(value)?;
                if local_addr.is_ipv4() != peer_addr.is_ipv4() {
                    return Err(ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "local_address".to_string(),
                        reason: format!(
                            "local_address {local_addr} must match neighbor {peer_addr} address family"
                        ),
                    });
                }
            }

            if let Some(value) = neighbor
                .local_ipv6_nexthop
                .as_deref()
                .or_else(|| group.and_then(|g| g.local_ipv6_nexthop.as_deref()))
            {
                validate_local_ipv6_nexthop(value)?;
            }

            let _neighbor_import = parse_policy(
                &neighbor.import_policy,
                &self.policy.neighbor_sets,
                &self.peer_groups,
            )
            .map_err(|error| {
                policy_entry_context(
                    error,
                    &format!("neighbor {}: import_policy", neighbor.label()),
                )
            })?;
            parse_policy(
                &neighbor.export_policy,
                &self.policy.neighbor_sets,
                &self.peer_groups,
            )
            .map_err(|error| {
                policy_entry_context(
                    error,
                    &format!("neighbor {}: export_policy", neighbor.label()),
                )
            })?;

            // Inline and chain are mutually exclusive
            if !neighbor.import_policy.is_empty() && !neighbor.import_policy_chain.is_empty() {
                return Err(ConfigError::InvalidPolicyEntry {
                    reason: format!(
                        "neighbor {}: import_policy and import_policy_chain are mutually exclusive",
                        neighbor.label()
                    ),
                });
            }
            if !neighbor.export_policy.is_empty() && !neighbor.export_policy_chain.is_empty() {
                return Err(ConfigError::InvalidPolicyEntry {
                    reason: format!(
                        "neighbor {}: export_policy and export_policy_chain are mutually exclusive",
                        neighbor.label()
                    ),
                });
            }
            let store = stores.next_store();
            let _neighbor_import_chain = resolve_chain_with_store(
                &neighbor.import_policy_chain,
                &self.policy.definitions,
                &self.policy.rpol,
                &self.policy.dataset_bindings,
                &self.policy.neighbor_sets,
                &self.peer_groups,
                ChainDirection::Import,
                self.global.asn,
                store,
            )?;
            resolve_chain_with_store(
                &neighbor.export_policy_chain,
                &self.policy.definitions,
                &self.policy.rpol,
                &self.policy.dataset_bindings,
                &self.policy.neighbor_sets,
                &self.peer_groups,
                ChainDirection::Export,
                self.global.asn,
                store,
            )?;
            self.validate_conditional_advertisement_attachments(
                &neighbor.label(),
                &neighbor.conditional_advertisements,
            )?;
        }

        // Validate RPKI cache server config
        if let Some(ref rpki) = self.rpki {
            let (per_cache, total) = (rpki.max_records_per_cache(), rpki.max_records_total());
            if per_cache == 0 || total == 0 {
                return Err(ConfigError::InvalidRpkiConfig {
                    reason: "max_records_per_cache and max_records_total must be >= 1".to_string(),
                });
            }
            if per_cache > total {
                return Err(ConfigError::InvalidRpkiConfig {
                    reason: format!(
                        "max_records_per_cache ({per_cache}) must be <= max_records_total ({total})"
                    ),
                });
            }
            let mut cache_addresses = HashMap::new();
            for (i, server) in rpki.cache_servers.iter().enumerate() {
                let rpki_address = parse_rpki_cache_address(&server.address).map_err(|reason| {
                    ConfigError::InvalidRpkiConfig {
                        reason: format!(
                            "cache_servers[{i}]: invalid address {:?}: {reason}",
                            server.address
                        ),
                    }
                })?;
                if let Some(previous) = cache_addresses.insert(rpki_address, i) {
                    return Err(ConfigError::InvalidRpkiConfig {
                        reason: format!(
                            "cache_servers[{i}]: duplicate address {:?}; matches cache_servers[{previous}]",
                            server.address
                        ),
                    });
                }
                if server.refresh_interval == 0 {
                    return Err(ConfigError::InvalidRpkiConfig {
                        reason: format!("cache_servers[{i}]: refresh_interval must be > 0"),
                    });
                }
                if server.retry_interval == 0 {
                    return Err(ConfigError::InvalidRpkiConfig {
                        reason: format!("cache_servers[{i}]: retry_interval must be > 0"),
                    });
                }
                if server.expire_interval == 0 {
                    return Err(ConfigError::InvalidRpkiConfig {
                        reason: format!("cache_servers[{i}]: expire_interval must be > 0"),
                    });
                }
                if matches!(rpki_address, RpkiCacheAddress::Named(_)) {
                    if server.md5_password.is_some() {
                        return Err(ConfigError::InvalidRpkiConfig {
                            reason: format!(
                                "cache_servers[{i}]: md5_password is not supported for a DNS \
                                 hostname address; use a numeric IP address"
                            ),
                        });
                    }
                    if server.tcp_ao.is_some() {
                        return Err(ConfigError::InvalidRpkiConfig {
                            reason: format!(
                                "cache_servers[{i}]: tcp_ao is not supported for a DNS hostname \
                                 address; use a numeric IP address"
                            ),
                        });
                    }
                }
                if let Some(reason) = server
                    .md5_password
                    .as_deref()
                    .and_then(md5_password_length_error)
                {
                    return Err(ConfigError::InvalidRpkiConfig {
                        reason: format!("cache_servers[{i}]: {reason}"),
                    });
                }
                if let Some(tcp_ao) = &server.tcp_ao {
                    if server.md5_password.is_some() {
                        return Err(ConfigError::InvalidRpkiConfig {
                            reason: format!(
                                "cache_servers[{i}]: tcp_ao is mutually exclusive with md5_password"
                            ),
                        });
                    }
                    validate_tcp_ao_config(&format!("rpki.cache_servers[{i}]"), tcp_ao).map_err(
                        |e| ConfigError::InvalidRpkiConfig {
                            reason: format!("cache_servers[{i}]: {e}"),
                        },
                    )?;
                }
                if server.expire_interval < server.refresh_interval {
                    return Err(ConfigError::InvalidRpkiConfig {
                        reason: format!(
                            "cache_servers[{i}]: expire_interval ({}) must be >= refresh_interval ({})",
                            server.expire_interval, server.refresh_interval
                        ),
                    });
                }
                if let Some(max) = server.max_expire_interval {
                    if max > RTR_EXPIRE_MAX_SECS {
                        return Err(ConfigError::InvalidRpkiConfig {
                            reason: format!(
                                "cache_servers[{i}]: max_expire_interval ({max}) must be <= \
                                 {RTR_EXPIRE_MAX_SECS} (the RFC 8210 two-day maximum)"
                            ),
                        });
                    }
                    if max <= server.refresh_interval {
                        return Err(ConfigError::InvalidRpkiConfig {
                            reason: format!(
                                "cache_servers[{i}]: max_expire_interval ({max}) must be > \
                                 refresh_interval ({})",
                                server.refresh_interval
                            ),
                        });
                    }
                    if max <= server.retry_interval {
                        return Err(ConfigError::InvalidRpkiConfig {
                            reason: format!(
                                "cache_servers[{i}]: max_expire_interval ({max}) must be > \
                                 retry_interval ({})",
                                server.retry_interval
                            ),
                        });
                    }
                }
            }
        }

        // Validate BMP collector addresses
        if let Some(ref bmp) = self.bmp {
            for (i, collector) in bmp.collectors.iter().enumerate() {
                let address = collector.address.parse::<SocketAddr>().map_err(|e| {
                    ConfigError::InvalidBmpCollector {
                        reason: format!(
                            "collectors[{i}]: invalid address {:?}: {e}",
                            collector.address
                        ),
                    }
                })?;
                if address.port() == 0 {
                    return Err(ConfigError::InvalidBmpCollector {
                        reason: format!(
                            "collectors[{i}]: invalid address {:?}: port must be > 0",
                            collector.address
                        ),
                    });
                }
                if collector.reconnect_interval == 0 {
                    return Err(ConfigError::InvalidBmpCollector {
                        reason: format!("collectors[{i}]: reconnect_interval must be > 0"),
                    });
                }
                if collector.monitor.is_empty() {
                    return Err(ConfigError::InvalidBmpCollector {
                        reason: format!(
                            "collectors[{i}]: monitor must not be empty \
                             (use \"rib_in_pre\", \"rib_in_post\", \"rib_out_post\" or \"loc_rib\")"
                        ),
                    });
                }
                if !matches!(collector.version, 3 | 4) {
                    return Err(ConfigError::InvalidBmpCollector {
                        reason: format!(
                            "collectors[{i}]: version must be 3 or 4 (got {})",
                            collector.version
                        ),
                    });
                }
            }

            // Reject duplicate collector addresses (canonicalize through SocketAddr)
            let mut seen_addrs = std::collections::HashSet::new();
            for (i, collector) in bmp.collectors.iter().enumerate() {
                let canonical: SocketAddr = collector.address.parse().expect("validated above");
                if !seen_addrs.insert(canonical) {
                    return Err(ConfigError::InvalidBmpCollector {
                        reason: format!(
                            "collectors[{i}]: duplicate address {:?}",
                            collector.address
                        ),
                    });
                }
            }
        }

        // Validate the gNMI dial-out section. The semantic checks live in
        // the shared translation the daemon wiring uses, so a config that
        // loads always resolves into runnable dial-out targets — including
        // running each subscription path through the exact validation a
        // dial-in Subscribe request would get.
        super::gnmi_dialout_targets(self)
            .map_err(|reason| ConfigError::InvalidGnmiDialout { reason })?;
        if read_credentials && let Some(section) = &self.gnmi_dialout {
            for target in &section.targets {
                for (path, field, kind) in [
                    (
                        &target.tls_ca_file,
                        "gnmi_dialout.tls_ca_file",
                        PemKind::Certificate,
                    ),
                    (
                        &target.tls_cert_file,
                        "gnmi_dialout.tls_cert_file",
                        PemKind::Certificate,
                    ),
                    (
                        &target.tls_key_file,
                        "gnmi_dialout.tls_key_file",
                        PemKind::PrivateKey,
                    ),
                ] {
                    if let Some(path) = path {
                        validate_grpc_pem_file(path, field, kind, true)?;
                    }
                }
            }
        }

        // Validate dynamic neighbor ranges
        let mut seen_prefixes = std::collections::HashSet::new();
        let mut parsed_dynamic_prefixes = Vec::with_capacity(self.dynamic_neighbors.len());
        for (i, dn) in self.dynamic_neighbors.iter().enumerate() {
            // Prefix must parse as addr/len
            let parts: Vec<&str> = dn.prefix.split('/').collect();
            if parts.len() != 2 {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}]: invalid prefix {:?}: expected addr/len",
                        dn.prefix
                    ),
                });
            }
            let addr: IpAddr =
                parts[0]
                    .parse()
                    .map_err(|e| ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}]: invalid prefix {:?}: {e}",
                            dn.prefix
                        ),
                    })?;
            let len: u8 = parts[1]
                .parse()
                .map_err(|e| ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}]: invalid prefix {:?}: {e}",
                        dn.prefix
                    ),
                })?;
            match addr {
                IpAddr::V4(_) if len > 32 => {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}]: invalid prefix {:?}: IPv4 prefix length must be 0..=32",
                            dn.prefix
                        ),
                    });
                }
                IpAddr::V6(_) if len > 128 => {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}]: invalid prefix {:?}: IPv6 prefix length must be 0..=128",
                            dn.prefix
                        ),
                    });
                }
                _ => {}
            }
            // Reject exact-duplicate effective prefixes. Overlapping ranges of
            // DIFFERENT lengths are allowed (longest-prefix-match resolves
            // them); two ranges covering the IDENTICAL prefix are ambiguous, so
            // fail at config time rather than letting the runtime matcher pick
            // one by declaration order.
            let key = effective_prefix(addr, len);

            // The IPv6 listener is V6ONLY and range matching is family-exact,
            // so a range inside the IPv4-mapped space can never cover a
            // member. Judge the effective network: a shorter prefix that only
            // looks mapped before masking (for example `::ffff:192.0.2.0/0`
            // is `::/0`) is an ordinary IPv6 range.
            if len >= 96
                && let IpAddr::V6(v6) = key.0
                && let Some(v4) = v6.to_ipv4_mapped()
            {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}]: IPv4-mapped IPv6 prefix {:?} is not usable; \
                         use the IPv4 form {v4}/{}",
                        dn.prefix,
                        len - 96
                    ),
                });
            }
            if !seen_prefixes.insert(key) {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}]: duplicate effective prefix {}/{} \
                         (another range already covers it)",
                        key.0, key.1
                    ),
                });
            }
            parsed_dynamic_prefixes.push((key.0, key.1));

            // Peer group must exist
            let Some(group) = self.peer_groups.get(&dn.peer_group) else {
                return Err(ConfigError::UndefinedPeerGroup {
                    name: dn.peer_group.clone(),
                    context: Some(format!("dynamic_neighbors[{i}] ({})", dn.prefix)),
                });
            };

            self.validate_dynamic_peer_modes(&dn.prefix, dn.remote_asn, group)
                .map_err(|reason| ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}] prefix {:?} via peer_group {:?}: {reason}",
                        dn.prefix, dn.peer_group
                    ),
                })?;
            self.validate_dynamic_route_flap_dampening(dn.remote_asn, group)
                .map_err(|reason| ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}] route_flap_dampening via peer_group {:?}: {reason}",
                        dn.peer_group
                    ),
                })?;
            if let Some(raw_local) = group.local_address.as_deref() {
                if is_ipv6_link_local_prefix(key.0, key.1) {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] prefix {:?} via peer_group {:?}: \
                             local_address is not supported for IPv6 link-local prefixes",
                            dn.prefix, dn.peer_group
                        ),
                    });
                }
                let local_addr = validate_local_address(raw_local)?;
                if local_addr.is_ipv4() != addr.is_ipv4() {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] prefix {:?} via peer_group {:?}: \
                             local_address {local_addr} must match prefix address family",
                            dn.prefix, dn.peer_group
                        ),
                    });
                }
                if let Some(listen_addresses) = self.global.listen_addresses.as_ref()
                    && !listen_addresses.contains(&local_addr)
                {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] prefix {:?} via peer_group {:?}: \
                             local_address {local_addr} is not bound by global.listen_addresses; \
                             dynamic neighbors only accept incoming connections, so omit \
                             global.listen_addresses (wildcard) or include {local_addr}",
                            dn.prefix, dn.peer_group
                        ),
                    });
                }
            }

            if group.link_local_next_hop.unwrap_or(false) {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}] prefix {:?} via peer_group {:?}: \
                         link_local_next_hop requires an interface-bound neighbor",
                        dn.prefix, dn.peer_group
                    ),
                });
            }

            let slow_isolation = group.slow_peer_isolation.unwrap_or(false);
            let slow_duration = group
                .slow_peer_duration
                .unwrap_or(rustbgpd_transport::DEFAULT_SLOW_PEER_DURATION_SECS);
            if slow_isolation && slow_duration == 0 {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}] prefix {:?} via peer_group {:?}: \
                         slow_peer_isolation requires slow_peer_duration > 0 \
                         (effective slow_peer_duration = 0)",
                        dn.prefix, dn.peer_group
                    ),
                });
            }

            Self::validate_dynamic_range_families(addr, group)
                .map_err(|reason| dynamic_family_error(i, dn, &reason))?;

            // A range configures its own BFD and never inherits the group's: a
            // range whose peer group enables BFD would otherwise look
            // BFD-protected while its sessions run none.
            if group.bfd.as_ref().is_some_and(|b| b.enabled) {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}]: peer_group {:?} enables BFD, but dynamic \
                         ranges do not inherit BFD from their peer group; set \
                         `bfd = {{ profile = \"...\" }}` on the range instead",
                        dn.peer_group
                    ),
                });
            }
            // Single-hop, non-strict only: a strict range would hold a session
            // that exists only once its connection is accepted, and multihop
            // ranges are out of scope.
            if let Some(bfd) = &dn.bfd {
                if bfd.enabled && (bfd.strict || bfd.multihop) {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}]: bfd.strict and bfd.multihop are not \
                             supported on a dynamic range; its sessions run non-strict \
                             single-hop BFD"
                        ),
                    });
                }
                if !self.bfd_profiles.iter().any(|p| p.name == bfd.profile) {
                    return Err(ConfigError::InvalidBfd {
                        reason: format!(
                            "dynamic_neighbors[{i}] {:?}: bfd.profile {:?} is not defined in \
                             [[bfd_profiles]]",
                            dn.prefix, bfd.profile
                        ),
                    });
                }
            }
            if group.admin_down == Some(true) {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}]: peer_group {:?} sets admin_down, but \
                         admin_down applies to static neighbors only; remove the range \
                         to stop accepting its peers",
                        dn.peer_group
                    ),
                });
            }
            if group.tcp_mss.is_some() {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}]: peer_group {:?} sets tcp_mss, but tcp_mss is \
                         supported for static neighbors only",
                        dn.peer_group
                    ),
                });
            }

            if let Some(tcp_ao) = &dn.tcp_ao {
                if group.md5_password.is_some() {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}]: tcp_ao is mutually exclusive with \
                             md5_password inherited from peer group {:?}; use a group without MD5",
                            dn.peer_group
                        ),
                    });
                }
                validate_tcp_ao_config(&dn.prefix, tcp_ao).map_err(|err| {
                    ConfigError::InvalidDynamicNeighbor {
                        reason: format!("dynamic_neighbors[{i}]: {err}"),
                    }
                })?;
            }
        }

        // A host-length range names exactly one address, which a static
        // neighbor already owns: the range can never accept it, and with MD5
        // on either side both owners share the kernel selector so the range's
        // key shadows the neighbor's. Broader ranges keep longest-prefix
        // ownership and stay allowed.
        // Ranges accept in the global table only: a neighbor in a VRF at a
        // covered address is no part of them.
        let global_neighbors = || (self.neighbors.iter()).filter(|n| n.vrf.is_none());
        for (i, dn) in self.dynamic_neighbors.iter().enumerate() {
            let (network, len) = parsed_dynamic_prefixes[i];
            let host_len = if network.is_ipv4() { 32 } else { 128 };
            if len != host_len {
                continue;
            }
            if let Some(neighbor) = global_neighbors()
                .find(|neighbor| neighbor.address.parse::<IpAddr>().ok() == Some(network))
            {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}] {:?} is a host address already owned by static \
                         neighbor {:?}: the range can never accept it, and with MD5 its kernel \
                         key would shadow the neighbor's. Remove the range or widen its prefix",
                        dn.prefix, neighbor.address
                    ),
                });
            }
        }

        // Interface-only neighbors have no addressed peer to overlap-check,
        // yet their inbound SYNs arrive unsigned from fe80::/10 and are
        // dropped by any covering MD5 or TCP-AO range key with no log. Treat
        // every interface-only neighbor as one unsigned link-local host.
        let interface_only = !self.neighbors.interface_only().is_empty();
        let link_local = (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10);

        // Linux may inherit every covering MKT onto an accepted child. Permit
        // overlapping TCP-AO owners only when their directional ID namespaces
        // are disjoint; the listener then reconciles the complete owned union
        // while static-exact/dynamic-LPM selects Current and RNext ownership.
        // Any AO/plaintext or AO/MD5 overlap remains fail-closed.
        for (i, left) in self.dynamic_neighbors.iter().enumerate() {
            if left.tcp_ao.is_some()
                && interface_only
                && dynamic_prefixes_intersect(parsed_dynamic_prefixes[i], link_local)
            {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}] {:?} carries TCP-AO and intersects fe80::/10, \
                         the link-local space used by interface-only neighbors; interface-only \
                         sessions cannot carry TCP-AO, so their unsigned inbound SYNs would be \
                         dropped. Move the range off link-local",
                        left.prefix
                    ),
                });
            }
            for (j, right) in self.dynamic_neighbors.iter().enumerate().skip(i + 1) {
                if !dynamic_prefixes_intersect(
                    parsed_dynamic_prefixes[i],
                    parsed_dynamic_prefixes[j],
                ) || (left.tcp_ao.is_none() && right.tcp_ao.is_none())
                {
                    continue;
                }
                let (Some(left_ao), Some(right_ao)) = (&left.tcp_ao, &right.tcp_ao) else {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] {:?} and dynamic_neighbors[{j}] {:?} \
                             overlap across a TCP-AO and non-TCP-AO authentication boundary",
                            left.prefix, right.prefix
                        ),
                    });
                };
                if let Some(direction) = tcp_ao_overlap_id_collision(left_ao, right_ao) {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] {:?} and dynamic_neighbors[{j}] {:?} \
                             overlap with a TCP-AO {direction} collision; overlapping owners \
                             require disjoint SendID and RecvID sets",
                            left.prefix, right.prefix
                        ),
                    });
                }
            }

            for neighbor in global_neighbors() {
                let Ok(address) = neighbor.address.parse::<IpAddr>() else {
                    continue;
                };
                let host_prefix = (address, if address.is_ipv4() { 32 } else { 128 });
                if !dynamic_prefixes_intersect(parsed_dynamic_prefixes[i], host_prefix)
                    || (left.tcp_ao.is_none() && neighbor.tcp_ao.is_none())
                {
                    continue;
                }
                let (Some(dynamic_ao), Some(static_ao)) = (&left.tcp_ao, &neighbor.tcp_ao) else {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] TCP-AO boundary {:?} overlaps static \
                             neighbor {:?} across a TCP-AO and non-TCP-AO authentication boundary",
                            left.prefix, neighbor.address
                        ),
                    });
                };
                if let Some(direction) = tcp_ao_overlap_id_collision(dynamic_ao, static_ao) {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] {:?} and static neighbor {:?} overlap \
                             with a TCP-AO {direction} collision; overlapping owners require \
                             disjoint SendID and RecvID sets",
                            left.prefix, neighbor.address
                        ),
                    });
                }
            }
        }

        // Inbound MD5 for a dynamic range is enforced with a prefix-scoped
        // kernel key on the shared listener, and the kernel resolves
        // overlapping keys by longest prefix match. Any address whose
        // accept-time configuration resolves to "no MD5" but whose kernel
        // key lookup resolves to a range key would be silently forced to
        // sign — its legitimate unsigned connection dropped with no
        // counterpart socket ever knowing why. Reject those shapes at load.
        for (i, dn) in self.dynamic_neighbors.iter().enumerate() {
            if dn.tcp_ao.is_some() {
                continue;
            }
            let range_has_md5 = self
                .peer_groups
                .get(&dn.peer_group)
                .is_some_and(|group| group.md5_password.is_some());
            if !range_has_md5 {
                continue;
            }
            if interface_only && dynamic_prefixes_intersect(parsed_dynamic_prefixes[i], link_local)
            {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!(
                        "dynamic_neighbors[{i}] {:?} requires MD5 via peer_group {:?}, but it \
                         intersects fe80::/10, the link-local space used by interface-only \
                         neighbors: their unsigned inbound SYNs would be dropped by the \
                         range's kernel key. Move the range off link-local",
                        dn.prefix, dn.peer_group
                    ),
                });
            }
            for neighbor in global_neighbors() {
                let Ok(address) = neighbor.address.parse::<IpAddr>() else {
                    continue;
                };
                let host_prefix = (address, if address.is_ipv4() { 32 } else { 128 });
                if !dynamic_prefixes_intersect(parsed_dynamic_prefixes[i], host_prefix)
                    || neighbor.tcp_ao.is_some()
                {
                    continue;
                }
                let neighbor_has_md5 = neighbor.md5_password.is_some()
                    || neighbor
                        .peer_group
                        .as_deref()
                        .and_then(|name| self.peer_groups.get(name))
                        .is_some_and(|group| group.md5_password.is_some());
                if !neighbor_has_md5 {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{i}] {:?} requires MD5 via peer_group {:?}, but \
                             static neighbor {:?} inside the range has no md5_password: the \
                             kernel's prefix key would require a signature this neighbor never \
                             sends. Give the neighbor an md5_password or move it outside the \
                             range",
                            dn.prefix, dn.peer_group, neighbor.address
                        ),
                    });
                }
            }
            for (j, other) in self.dynamic_neighbors.iter().enumerate() {
                if i == j
                    || !dynamic_prefixes_intersect(
                        parsed_dynamic_prefixes[i],
                        parsed_dynamic_prefixes[j],
                    )
                {
                    continue;
                }
                let other_has_md5 = other.tcp_ao.is_none()
                    && self
                        .peer_groups
                        .get(&other.peer_group)
                        .is_some_and(|group| group.md5_password.is_some());
                if !other_has_md5 && parsed_dynamic_prefixes[j].1 >= parsed_dynamic_prefixes[i].1 {
                    return Err(ConfigError::InvalidDynamicNeighbor {
                        reason: format!(
                            "dynamic_neighbors[{j}] {:?} has no MD5 but nests inside \
                             MD5-protected dynamic_neighbors[{i}] {:?}: members of the inner \
                             range would resolve to a plaintext peer group while the kernel's \
                             prefix key requires a signature. Protect the inner range or make \
                             the ranges disjoint",
                            other.prefix, dn.prefix
                        ),
                    });
                }
            }
        }

        validate_tcp_ao_listener_capacity(self, &parsed_dynamic_prefixes)?;

        // A zero limit would silently reject every dynamic neighbor; an
        // operator who wants that removes the [[dynamic_neighbors]] ranges
        // instead. There is no upper bound: both consumers are live counter
        // compares (inbound admission and the LRU eviction bound), nothing
        // is pre-allocated.
        if let Some(limit) = self.global.dynamic_neighbor_limit
            && limit == 0
        {
            return Err(ConfigError::InvalidDynamicNeighbor {
                reason: "dynamic_neighbor_limit must be greater than 0".to_string(),
            });
        }

        let mut replay_owners = HashSet::new();
        for owner in &self.global.gr_eor_replay_owners {
            rustbgpd_rib::injection_lease::validate_owner(owner).map_err(|reason| {
                ConfigError::InvalidGrConfig {
                    reason: format!("gr_eor_replay_owners entry {owner:?}: {reason}"),
                }
            })?;
            if !replay_owners.insert(owner.as_str()) {
                return Err(ConfigError::InvalidGrConfig {
                    reason: format!("gr_eor_replay_owners lists {owner:?} twice"),
                });
            }
        }

        // Validate EVPN instances by resolving them — this runs the
        // full per-entry parse plus the table-level uniqueness checks
        // (duplicate VNI, duplicate RD) in one pass. The resolved
        // table is discarded; gRPC and future kernel reconciliation
        // call `resolve_evpn_instances` on demand.
        let _ = self.resolve_evpn_instances()?;
        // Validate Ethernet Segment config at load time as well. The
        // daemon relies on this invariant before spawning the Gate 8
        // orchestrator; invalid ES config must not silently degrade to
        // "orchestrator not spawned".
        let _ = self.resolve_ethernet_segments()?;
        validate_evpn_core_isolation(self)?;
        // Validate EVPN IP-VRF config at load time so an operator who
        // declares a malformed [[evpn_ip_vrfs]] block, a duplicate
        // L3VNI, or an L3VNI that collides with an L2VNI sees the
        // error at startup rather than getting silently degraded
        // behavior once Gate 9 wiring lands. Discards the resolved
        // table; the daemon-side supervisor calls
        // `resolve_evpn_ip_vrfs` on demand.
        let _ = self.resolve_evpn_ip_vrfs()?;
        validate_managed_netdevs(self)?;
        validate_fib_tables(self)?;
        validate_next_hop_tracking(self)?;
        let resolved_srv6 = self.resolve_srv6()?;
        self.validate_srv6_supported(&resolved_srv6)?;
        let _ = self.resolve_networks()?;
        self.validate_vrf_members()?;
        validate_bfd(self)?;
        // Every named chain (global, group, neighbor) already went through
        // `resolve_chain_with_store` above, which charges the same node budget, so only
        // the inherited effective chains remain to be bounded here. The same pass
        // checks each effective export chain against its binding's families.
        self.validate_effective_policy_chains(true)?;

        Ok(())
    }

    /// True when any static neighbor or dynamic range's referenced peer group
    /// has an effective `orr_vantage`, but none has `"linkstate"` or `"linkstate_vpn"` in its
    /// effective `families` — i.e. the BGP-LS topology feed the ORR SPF needs
    /// would be empty. Pure so the warning condition is testable.
    pub(crate) fn orr_vantage_without_linkstate(&self) -> bool {
        let group_of = |neighbor: &super::Neighbor| {
            neighbor
                .peer_group
                .as_deref()
                .and_then(|name| self.peer_groups.get(name))
        };
        let dynamic_groups = || {
            self.dynamic_neighbors
                .iter()
                .filter_map(|range| self.peer_groups.get(&range.peer_group))
        };
        let any_vantage = self.neighbors.all().any(|n| {
            n.orr_vantage
                .as_deref()
                .or_else(|| group_of(n).and_then(|g| g.orr_vantage.as_deref()))
                .is_some()
        }) || dynamic_groups().any(|group| group.orr_vantage.is_some());
        if !any_vantage {
            return false;
        }
        let topology = |f: &String| matches!(f.as_str(), "linkstate" | "linkstate_vpn");
        let static_linkstate = self.neighbors.all().any(|n| {
            let own = &n.families;
            let effective: &[String] = if own.is_empty() {
                group_of(n).map_or(&[], |g| g.families.as_slice())
            } else {
                own.as_slice()
            };
            effective.iter().any(topology)
        });
        let dynamic_linkstate = dynamic_groups().any(|group| group.families.iter().any(topology));
        !(static_linkstate || dynamic_linkstate)
    }

    /// Every advisory this configuration raises, in a stable order.
    ///
    /// Returning them — rather than logging them where they are detected —
    /// is what makes them reach an operator at all. `validate()` runs
    /// inside `Config::load`, which both `--check` and daemon startup call
    /// *before* `init_logging`: a `tracing::warn!` there has no subscriber
    /// installed and is discarded, so a validation-time diagnostic was
    /// invisible on every path except a SIGHUP reload. A returned list is
    /// countable (the `--check --strict` exit code is that count),
    /// printable wherever the caller does have an output channel, and
    /// testable without standing up a subscriber.
    pub(crate) fn advisories(&self) -> Vec<ConfigAdvisory> {
        let mut advisories = Vec::new();

        if self.rfc8212_posture().policy_source == Rfc8212PolicySource::LegacyOmission {
            advisories.push(ConfigAdvisory {
                headline: "rfc8212_secure_default_ready: RFC 8212 policy mode is inherited from legacy omission.",
                detail: "The retained posture is source=legacy_omission, effective=false: RFC 8212 \
                         enforcement remains disabled and missing chains remain permit-all. Choose \
                         exactly one explicit posture: set root config_epoch = 1 and \
                         [global].ebgp_requires_policy = false, or set root config_epoch = 2 and \
                         [global].ebgp_requires_policy = true."
                    .into(),
            });
        }

        // RFC 9107 ORR: a vantage without a BGP-LS feed can never resolve.
        // Legal — linkstate peers may be added later — so it warns rather
        // than rejects.
        if self.orr_vantage_without_linkstate() {
            advisories.push(ConfigAdvisory {
                headline: "orr_vantage is configured but no neighbor negotiates the \
                           \"linkstate\" or \"linkstate_vpn\" family.",
                detail: "The optimal-route-reflection SPF runs on the BGP-LS topology feed, and\n\
                         nothing feeds it: the topology stays permanently empty, every vantage\n\
                         stays unresolved, and best-path selection falls back to the standard\n\
                         IGP-metric comparison for every client — the orr_vantage settings in\n\
                         this config have no effect. Add \"linkstate\" or \"linkstate_vpn\" to the families of the\n\
                         neighbor carrying the BGP-LS feed, or remove orr_vantage from the\n\
                         neighbors and peer groups that set it. See\n\
                         docs/adr/0095-optimal-route-reflection.md."
                    .into(),
            });
        }

        // Legal (the operator may not mean to export IPv6 there), so a warning:
        // the session withholds IPv6 unicast from export for its lifetime.
        let v6_without_next_hop = self.ebgp_ipv6_unicast_without_next_hop();
        if !v6_without_next_hop.is_empty() {
            let neighbors = v6_without_next_hop.join(", ");
            advisories.push(ConfigAdvisory {
                headline: "ipv6_unicast is configured toward eBGP neighbors on IPv4 transport \
                           with no local_ipv6_nexthop.",
                detail: format!(
                    "Neighbors: {neighbors}.\n\
                     The session has no IPv6 next hop to advertise, so every IPv6 unicast route\n\
                     toward these neighbors is withheld from export from session establishment\n\
                     (one WARN per session, counted in bgp_export_family_suppressed_total). Set\n\
                     local_ipv6_nexthop on the neighbor or its peer group (a reload restores the\n\
                     family without a session reset), or remove ipv6_unicast from its families."
                )
                .into(),
            });
        }

        advisories.extend(self.link_local_export_advisory());
        advisories.extend(self.ipv6_next_hop_self_advisory());

        // Conditional: Extended Next Hop, which `--check` cannot see, gives
        // the session an IPv6 next hop instead.
        let v4_on_v6 = self.ebgp_ipv4_unicast_on_ipv6_transport();
        if !v4_on_v6.is_empty() {
            let neighbors = v4_on_v6.join(", ");
            advisories.push(ConfigAdvisory {
                headline: "ipv4_unicast is configured toward eBGP neighbors on IPv6 transport.",
                detail: format!(
                    "Neighbors: {neighbors}.\n\
                     If a neighbor does not negotiate Extended Next Hop for IPv4 unicast, the\n\
                     session has no local IPv4 address to advertise as NEXT_HOP, and every IPv4\n\
                     route that needs one (eBGP next hop, next-hop self, injected routes) is\n\
                     withheld from that neighbor, counted in bgp_exact_export_rejections_total\n\
                     with reason missing_ipv4_next_hop. The router ID is never used instead.\n\
                     Whether the neighbor negotiates it is known only from its OPEN. To send\n\
                     IPv4 routes regardless, set the next hop with an export policy\n\
                     set_next_hop, or peer over IPv4 transport."
                )
                .into(),
            });
        }

        let long_grace = self.eor_grace_above_ceiling();
        if !long_grace.is_empty() {
            let neighbors = long_grace
                .iter()
                .map(|(address, grace)| format!("{address} ({grace} s)"))
                .collect::<Vec<_>>()
                .join(", ");
            advisories.push(ConfigAdvisory {
                headline: "gr_eor_grace_time exceeds the conservative ceiling of 240 seconds.",
                detail: format!(
                    "Neighbors: {neighbors}.\n\
                     This check is a heuristic, not proof that the upstream keeps its stale\n\
                     routes that long. A Graceful Restart helper's stale-route limit is local\n\
                     configuration that the GR capability does not carry (RFC 4724 section 3),\n\
                     so --check cannot read it. Common defaults are 360 s (FRR stalepath-time)\n\
                     and 300 s (Junos stale-routes-time); a helper that gives up first drops\n\
                     every stale route of the family before End-of-RIB is released. Check the\n\
                     upstream's setting and keep the window well below it, a few seconds above\n\
                     the measured controller replay time. Local gr_stale_routes_time is the\n\
                     opposite direction (routes this daemon keeps from its peers) and does not\n\
                     bound this window."
                )
                .into(),
            });
        }

        self.push_inert_peer_key_advisories(&mut advisories);
        self.push_inert_global_key_advisories(&mut advisories);
        self.push_esi_overlay_index_advisory(&mut advisories);
        self.push_unreachable_local_address_advisory(&mut advisories);

        advisories
    }

    /// Append one advisory when static neighbors configure a `local_address`
    /// that explicit `global.listen_addresses` does not bind. Outgoing dials
    /// still work from `local_address`, but incoming connections to it can
    /// never reach the listener.
    fn push_unreachable_local_address_advisory(&self, advisories: &mut Vec<ConfigAdvisory>) {
        let Some(listen_addresses) = self.global.listen_addresses.as_ref() else {
            return;
        };
        let mut unreachable = Vec::new();
        // A VRF has its own listener, on every address of the VRF.
        for neighbor in self.neighbors.iter().filter(|n| n.vrf.is_none()) {
            let group = self.peer_group_for_neighbor(neighbor).ok().flatten();
            let Some(raw) = neighbor
                .local_address
                .as_deref()
                .or_else(|| group.and_then(|g| g.local_address.as_deref()))
            else {
                continue;
            };
            let Ok(local_addr) = raw.parse::<IpAddr>() else {
                continue;
            };
            if !listen_addresses.contains(&local_addr) {
                unreachable.push(format!(
                    "{} (local_address = {local_addr})",
                    neighbor.label()
                ));
            }
        }
        if !unreachable.is_empty() {
            advisories.push(ConfigAdvisory {
                headline: "neighbor local_address is not bound by global.listen_addresses.",
                detail: format!(
                    "Neighbors: {}.\n\
                     Because global.listen_addresses binds only explicit addresses, incoming\n\
                     connections to those local_address endpoints cannot reach the BGP listener\n\
                     (outgoing connections still dial from local_address). Omit\n\
                     global.listen_addresses to listen on wildcard 0.0.0.0 and ::, or include\n\
                     the neighbor's local_address in global.listen_addresses.",
                    unreachable.join(", ")
                )
                .into(),
            });
        }
    }

    /// Append one advisory that names the IP-VRFs with
    /// `overlay_index_mode = "esi"`.
    fn push_esi_overlay_index_advisory(&self, advisories: &mut Vec<ConfigAdvisory>) {
        let esi_vrfs = self
            .evpn_ip_vrfs
            .iter()
            .filter(|vrf| vrf.overlay_index_mode == OverlayIndexModeConfig::Esi)
            .map(|vrf| vrf.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if !esi_vrfs.is_empty() {
            advisories.push(ConfigAdvisory {
                headline: "overlay_index_mode = \"esi\" originates routes that no known receiver forwards.",
                detail: format!(
                    "IP-VRFs: {esi_vrfs}.\n\
                     Their EVPN Type 5 routes carry an Ethernet Segment as overlay index\n\
                     (RFC 9136 section 4.3). No receiver that was tested, or found\n\
                     documented, forwards traffic to such a prefix; rustbgpd itself keeps\n\
                     the route in the BGP table and does not install it. Use\n\
                     \"interface_less\" or \"gateway_ip\" unless you know that your receivers\n\
                     resolve it."
                )
                .into(),
            });
        }
    }

    fn push_inert_peer_key_advisories(&self, advisories: &mut Vec<ConfigAdvisory>) {
        for (headline, reason, keys) in INERT_PEER_KEYS {
            let mut report = |target: String, inert: Vec<&str>| {
                if !inert.is_empty() {
                    advisories.push(ConfigAdvisory {
                        headline,
                        detail: format!("{target} sets {}.\n{reason}", inert.join(", ")).into(),
                    });
                }
            };
            let mut groups: Vec<_> = self.peer_groups.iter().collect();
            groups.sort_unstable_by_key(|(name, _)| *name);
            for (name, group) in groups {
                let members = (self.neighbors.all())
                    .filter(|neighbor| neighbor.peer_group.as_ref() == Some(name))
                    .map(|neighbor| self.peer_session(neighbor));
                let ranges = (self.dynamic_neighbors.iter())
                    .filter(|range| range.peer_group == *name)
                    .map(|range| PeerSession {
                        neighbor: None,
                        group: Some(group),
                        ibgp: range.remote_asn == self.global.asn,
                    });
                let sessions: Vec<_> = members.chain(ranges).collect();
                let inert = keys.iter().filter(|key| {
                    let mut inheriting = (sessions.iter())
                        .filter(|session| {
                            session
                                .neighbor
                                .is_none_or(|n| (key.neighbor)(n, Some(group)).is_none())
                        })
                        .peekable();
                    (key.group)(group) == Some(true)
                        && inheriting.peek().is_some()
                        && inheriting.all(|session| !(key.works)(session))
                });
                report(
                    format!("Peer group {name:?}"),
                    inert.map(|key| key.name).collect(),
                );
            }
            for neighbor in self.neighbors.all() {
                let session = self.peer_session(neighbor);
                let inert = keys.iter().filter(|key| {
                    (key.neighbor)(neighbor, session.group) == Some(true) && !(key.works)(&session)
                });
                report(
                    format!("Neighbor {}", neighbor.label()),
                    inert.map(|key| key.name).collect(),
                );
            }
        }
    }

    fn peer_session<'a>(&'a self, neighbor: &'a Neighbor) -> PeerSession<'a> {
        PeerSession {
            neighbor: Some(neighbor),
            group: (neighbor.peer_group.as_ref()).and_then(|name| self.peer_groups.get(name)),
            ibgp: neighbor.remote_asn.resolve(self.global.asn) == self.global.asn,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one flat list of settings and the setting each one needs"
    )]
    fn push_inert_global_key_advisories(&self, advisories: &mut Vec<ConfigAdvisory>) {
        let global = &self.global;
        let mut report = |headline: &'static str, keys: &[(&str, bool)], reason: &str| {
            let set: Vec<_> = keys
                .iter()
                .filter_map(|(key, set)| set.then_some(*key))
                .collect();
            if !set.is_empty() {
                let detail = format!("The file sets {}.\n{reason}", set.join(", ")).into();
                advisories.push(ConfigAdvisory { headline, detail });
            }
        };
        if !global.honor_blackhole || !global.install_blackhole_discard {
            report(
                "Blackhole discard settings have no effect unless honor_blackhole and install_blackhole_discard are true.",
                &[
                    (
                        "install_blackhole_discard",
                        global.install_blackhole_discard,
                    ),
                    (
                        "allow_blackhole_broad_prefixes",
                        global.allow_blackhole_broad_prefixes,
                    ),
                    (
                        "blackhole_discard_max_active",
                        global.blackhole_discard_max_active.is_some(),
                    ),
                    (
                        "blackhole_discard_install_rate_per_minute",
                        global.blackhole_discard_install_rate_per_minute.is_some(),
                    ),
                    (
                        "blackhole_discard_install_burst",
                        global.blackhole_discard_install_burst.is_some(),
                    ),
                ],
                "The daemon installs kernel discard routes only with both, for routes that it\n\
                 honors as blackhole requests. Set both to true in [global], or remove these\n\
                 keys.",
            );
        }
        let ecmp = (self.fib_tables.iter())
            .flat_map(|table| {
                [table.maximum_paths_ebgp, table.maximum_paths_ibgp]
                    .map(|paths| paths.or(table.maximum_paths))
            })
            .any(|paths| paths.is_some_and(|paths| paths > 1));
        if !ecmp {
            report(
                "Multipath settings have no effect while no FIB table installs more than one path.",
                &[
                    ("multipath_relax", global.multipath_relax),
                    ("link_bandwidth_weighted", global.link_bandwidth_weighted),
                ],
                "They choose and weight the next hops that a [[fib_tables]] entry installs in the\n\
                 kernel, not the paths advertised to peers. Set maximum_paths above 1 on a FIB\n\
                 table, and each maximum_paths_ebgp or maximum_paths_ibgp that overrides it,\n\
                 or remove these keys.",
            );
        }
        let admission = &self.inbound_admission;
        if !admission.enabled {
            let default = super::InboundAdmissionConfig::default();
            report(
                "[inbound_admission] settings have no effect while enabled is false.",
                &[
                    (
                        "rate_per_minute",
                        admission.rate_per_minute != default.rate_per_minute,
                    ),
                    ("burst", admission.burst != default.burst),
                    (
                        "v4_aggregation_len",
                        admission.v4_aggregation_len != default.v4_aggregation_len,
                    ),
                    (
                        "v6_aggregation_len",
                        admission.v6_aggregation_len != default.v6_aggregation_len,
                    ),
                    (
                        "table_capacity",
                        admission.table_capacity != default.table_capacity,
                    ),
                ],
                "Inbound connections are not rate-limited. Set enabled = true in\n\
                 [inbound_admission], or remove these keys.",
            );
        }
        if let Some(rpki) = self
            .rpki
            .as_ref()
            .filter(|rpki| rpki.cache_servers.is_empty())
        {
            report(
                "[rpki] record limits have no effect without a cache server.",
                &[
                    (
                        "max_records_per_cache",
                        rpki.max_records_per_cache()
                            != rustbgpd_rpki::DEFAULT_MAX_CACHE_RECORDS as u64,
                    ),
                    (
                        "max_records_total",
                        rpki.max_records_total() != rustbgpd_rpki::DEFAULT_MAX_TOTAL_RECORDS as u64,
                    ),
                ],
                "No RPKI data is loaded, so there is nothing to limit. Add an\n\
                 [[rpki.cache_servers]] entry, or remove these keys.",
            );
        }
        if let Some(tcp) = (global.telemetry.grpc_tcp.as_ref())
            .filter(|tcp| !tcp.enabled || tcp.tls_cert_file.is_none())
        {
            report(
                "tls_expiry_warning_seconds has no effect without a gRPC TCP listener that uses TLS.",
                &[(
                    "tls_expiry_warning_seconds",
                    tcp.tls_expiry_warning_seconds > 0,
                )],
                "No certificate is in use whose expiry could be checked. In\n\
                 [global.telemetry.grpc_tcp], set enabled = true with tls_cert_file, tls_key_file,\n\
                 and tls_client_ca_file, or remove tls_expiry_warning_seconds.",
            );
        }
    }

    /// Static neighbors whose effective `gr_eor_grace_time` exceeds
    /// [`EOR_GRACE_ADVISORY_CEILING_SECS`], with that value.
    pub(crate) fn eor_grace_above_ceiling(&self) -> Vec<(String, u16)> {
        self.neighbors
            .all()
            .filter_map(|neighbor| {
                let grace = neighbor.gr_eor_grace_time.or_else(|| {
                    neighbor
                        .peer_group
                        .as_deref()
                        .and_then(|name| self.peer_groups.get(name))
                        .and_then(|group| group.gr_eor_grace_time)
                })?;
                (grace > EOR_GRACE_ADVISORY_CEILING_SECS).then(|| (neighbor.label(), grace))
            })
            .collect()
    }

    /// Static eBGP neighbors on IPv4 transport that negotiate `ipv6_unicast`
    /// with no `local_ipv6_nexthop`. The session cannot derive an IPv6 next
    /// hop, so it withholds the family from export. Route-server clients are
    /// exempt (they keep the received next hop), and so is a neighbor whose
    /// export chain denies everything, such as a route collector's.
    pub(crate) fn ebgp_ipv6_unicast_without_next_hop(&self) -> Vec<String> {
        self.exporting_neighbors(|neighbor| {
            let tc = &neighbor.transport_config;
            sends_own_next_hop(tc) && ipv6_unicast_without_address(tc)
        })
    }

    /// Capability 77 depends on the peer's OPEN. Warn only when we cannot offer it.
    fn link_local_export_advisory(&self) -> Option<ConfigAdvisory> {
        if !self.neighbors.all().any(|n| n.interface.is_some()) {
            return None;
        }
        let peers = self.exporting_neighbors(|neighbor| {
            let tc = &neighbor.transport_config;
            tc.peer_interface.is_some()
                && sends_own_next_hop(tc)
                && !tc.peer.link_local_next_hop
                && tc.local_ipv6_nexthop.is_none()
                && tc
                    .peer
                    .families
                    .contains(&(rustbgpd_wire::Afi::Ipv6, rustbgpd_wire::Safi::Unicast))
        });
        (!peers.is_empty()).then(|| ConfigAdvisory {
            headline: "No usable IPv6 next hop for link-local eBGP neighbors.",
            detail: format!(
                "Neighbors: {}.\n\
                 If negotiated, ipv6_unicast is withheld from export. Set local_ipv6_nexthop\n\
                 to a reachable local IPv6 address, or set link_local_next_hop = true\n\
                 if both ends support Link-Local Next Hop (capability 77).",
                peers.join(", ")
            )
            .into(),
        })
    }

    /// The same missing address on a session that keeps the received next hop
    /// matters only when export policy asks for next-hop self.
    fn ipv6_next_hop_self_advisory(&self) -> Option<ConfigAdvisory> {
        let neighbors = self.ipv6_next_hop_self_without_address();
        if neighbors.is_empty() {
            return None;
        }
        let neighbors = neighbors.join(", ");
        Some(ConfigAdvisory {
            headline: "export policy sets next-hop self on ipv6_unicast routes toward \
                       neighbors on IPv4 transport with no local_ipv6_nexthop.",
            detail: format!(
                "Neighbors: {neighbors}.\n\
                 The session has no IPv6 address to advertise, so each IPv6 route the action\n\
                 applies to is withheld from that neighbor, counted in\n\
                 bgp_exact_export_rejections_total with reason missing_ipv6_next_hop. Set\n\
                 local_ipv6_nexthop on the neighbor or its peer group, or restrict the policy\n\
                 entry to an IPv4 prefix."
            )
            .into(),
        })
    }

    /// Static iBGP neighbors and route-server clients on IPv4 transport that
    /// negotiate `ipv6_unicast`, have no `local_ipv6_nexthop`, and whose TOML
    /// export policy sends an ordinary IPv6 route with next-hop self.
    fn ipv6_next_hop_self_without_address(&self) -> Vec<String> {
        self.exporting_neighbors(|neighbor| {
            let tc = &neighbor.transport_config;
            !sends_own_next_hop(tc)
                && ipv6_unicast_without_address(tc)
                && sends_ordinary_ipv6_route_with_self(neighbor)
        })
    }

    /// Static eBGP neighbors on IPv6 transport that negotiate `ipv4_unicast`.
    /// Without Extended Next Hop such a session has no local IPv4 address,
    /// so IPv4 routes that need one are refused. Route-server clients keep
    /// the received next hop and are exempt, as is an export-nothing chain.
    /// Interface-bound (link-local) neighbors are exempt too: without
    /// Extended Next Hop they withhold IPv4 unicast for another reason.
    pub(crate) fn ebgp_ipv4_unicast_on_ipv6_transport(&self) -> Vec<String> {
        self.exporting_neighbors(|neighbor| {
            let tc = &neighbor.transport_config;
            sends_own_next_hop(tc)
                && tc.remote_addr.is_ipv6()
                && tc.peer_interface.is_none()
                && tc
                    .peer
                    .effective_families()
                    .contains(&(rustbgpd_wire::Afi::Ipv4, rustbgpd_wire::Safi::Unicast))
        })
    }

    /// Names of static neighbors that match `filter`, other than those
    /// whose export chain denies everything.
    fn exporting_neighbors(
        &self,
        filter: impl Fn(&super::ResolvedNeighbor) -> bool,
    ) -> Vec<String> {
        // A chain stops at the first Deny, so one TOML member that can only
        // deny makes the whole chain export nothing.
        let exports_nothing = |chain: &rustbgpd_policy::PolicyChain| {
            chain.policies.iter().any(|member| {
                member.rpol.is_none()
                    && member.policy.default_action == rustbgpd_policy::PolicyAction::Deny
                    && member
                        .policy
                        .entries
                        .iter()
                        .all(|entry| entry.action == rustbgpd_policy::PolicyAction::Deny)
            })
        };
        // Scope-independent: a link-local neighbor whose interface is absent
        // on the host running `--check` must not fail the whole roster.
        self.resolved_neighbors_for_comparison()
            .unwrap_or_default()
            .into_iter()
            .chain(
                self.interface_only_resolved_for_comparison()
                    .unwrap_or_default(),
            )
            .filter(|neighbor| !neighbor.export_policy.as_ref().is_some_and(exports_nothing))
            .filter(filter)
            .map(|neighbor| neighbor.transport_config.peer_label())
            .collect()
    }
}

/// Whether the export chain permits an ordinary external IPv6 route and leaves
/// its next hop at self. The chain is run on sample routes, so an entry that no
/// IPv6 route reaches, a later next hop and a later denial all count. The
/// samples are one global prefix and each IPv6 prefix that the chain names,
/// without communities, MED or a validation result. A policy that sets self
/// only on other routes is missed. So is a chain with an `.rpol` member, which
/// `--check` does not judge.
fn sends_ordinary_ipv6_route_with_self(neighbor: &super::ResolvedNeighbor) -> bool {
    use rustbgpd_wire::{Ipv6Prefix, Prefix};

    const ORIGIN: u32 = 3333;
    let Some(chain) = &neighbor.export_policy else {
        return false;
    };
    if chain.policies.iter().any(|member| member.rpol.is_some()) {
        return false;
    }
    // Every sample walks the chain, which costs entries × prefixes.
    if chain
        .set_next_hop_self_reaching(rustbgpd_policy::RouteFamily::Ipv6Unicast)
        .is_none()
    {
        return false;
    }
    let peer = &neighbor.transport_config;
    let as_path = rustbgpd_wire::AsPath {
        segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![ORIGIN])],
    };
    let as_path_str = as_path.to_aspath_string();
    let global = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0x67c, 0x2e8, 0, 0, 0, 0, 0), 48);
    let named = chain
        .policies
        .iter()
        .flat_map(|member| &member.policy.entries)
        .filter_map(|entry| match entry.prefix {
            Some(Prefix::V6(prefix)) => Some(Ipv6Prefix::new(
                prefix.addr,
                prefix.len.max(entry.ge.unwrap_or(0)),
            )),
            _ => None,
        });
    std::iter::once(global).chain(named).any(|prefix| {
        let result = chain.evaluate(&rustbgpd_policy::RouteContext {
            prefix: Some(Prefix::V6(prefix)),
            next_hop: Some(IpAddr::V6(global.addr)),
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str: &as_path_str,
            as_path: Some(&as_path),
            as_path_len: as_path.len(),
            origin_asn: as_path.origin_asn(),
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: Some(peer.remote_addr.ip()),
            peer_asn: Some(peer.peer.remote_asn),
            peer_group: neighbor.peer_group.as_deref(),
            route_type: Some(rustbgpd_policy::RouteType::External),
            family: Some(rustbgpd_policy::RouteFamily::Ipv6Unicast),
            evpn_route_type: None,
            local_pref: None,
            med: None,
        });
        result.action == rustbgpd_policy::PolicyAction::Permit
            && result.modifications.set_next_hop == Some(rustbgpd_policy::NextHopAction::Self_)
    })
}

/// Ordinary eBGP replaces the next hop; iBGP and route-server clients keep it.
fn sends_own_next_hop(tc: &rustbgpd_transport::TransportConfig) -> bool {
    tc.peer.local_asn != tc.peer.remote_asn && !tc.route_server_client
}

/// `ipv6_unicast` over IPv4 transport with no address to use as next hop.
fn ipv6_unicast_without_address(tc: &rustbgpd_transport::TransportConfig) -> bool {
    tc.remote_addr.is_ipv4()
        && tc.local_ipv6_nexthop.is_none()
        && tc
            .peer
            .effective_families()
            .contains(&(rustbgpd_wire::Afi::Ipv6, rustbgpd_wire::Safi::Unicast))
}

fn validate_blackhole_discard_limits(config: &Config) -> Result<(), ConfigError> {
    let global = &config.global;
    if global.blackhole_discard_max_active == Some(0) {
        return Err(ConfigError::InvalidBlackholeDiscardLimits {
            reason: "global.blackhole_discard_max_active 0 must be greater than zero".to_string(),
        });
    }
    match (
        global.blackhole_discard_install_rate_per_minute,
        global.blackhole_discard_install_burst,
    ) {
        (None, None) => Ok(()),
        (Some(rate), Some(burst)) if rate > 0 && burst > 0 => Ok(()),
        (Some(rate), Some(burst)) => Err(ConfigError::InvalidBlackholeDiscardLimits {
            reason: format!(
                "global.blackhole_discard_install_rate_per_minute {rate} and \
                 global.blackhole_discard_install_burst {burst} must both be greater than zero"
            ),
        }),
        (rate, burst) => {
            let describe = |value: Option<u32>| {
                value.map_or_else(|| "unset".to_string(), |value| value.to_string())
            };
            Err(ConfigError::InvalidBlackholeDiscardLimits {
                reason: format!(
                    "global.blackhole_discard_install_rate_per_minute is {} and \
                     global.blackhole_discard_install_burst is {}; configure both positive \
                     values or neither",
                    describe(rate),
                    describe(burst)
                ),
            })
        }
    }
}

fn validate_listen_addresses(config: &Config) -> Result<(), ConfigError> {
    let Some(addresses) = config.global.listen_addresses.as_ref() else {
        return Ok(());
    };
    if addresses.is_empty() {
        return Err(ConfigError::InvalidListenAddresses {
            reason: "the explicit list must not be empty".to_string(),
        });
    }
    let mut has_v4 = false;
    let mut has_v6 = false;
    for address in addresses {
        let family_seen = match address {
            IpAddr::V4(v4) => {
                if v4.is_unspecified() || v4.is_multicast() || *v4 == Ipv4Addr::BROADCAST {
                    return Err(ConfigError::InvalidListenAddresses {
                        reason: format!("address {address} is not a usable unicast endpoint"),
                    });
                }
                &mut has_v4
            }
            IpAddr::V6(v6) => {
                if v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.to_ipv4_mapped().is_some()
                    || is_ipv6_link_local_addr(v6)
                {
                    return Err(ConfigError::InvalidListenAddresses {
                        reason: format!("address {address} is not a usable unicast endpoint"),
                    });
                }
                &mut has_v6
            }
        };
        if *family_seen {
            return Err(ConfigError::InvalidListenAddresses {
                reason: format!(
                    "more than one {} address is not supported",
                    if address.is_ipv4() { "IPv4" } else { "IPv6" }
                ),
            });
        }
        *family_seen = true;
    }
    // A VRF has its own listener, on every address of the VRF.
    let global = config
        .neighbors
        .iter()
        .filter(|neighbor| neighbor.vrf.is_none());
    for neighbor in global {
        let address = neighbor.address.parse::<IpAddr>().map_err(|error| {
            ConfigError::InvalidNeighborAddress {
                value: neighbor.label(),
                reason: error.to_string(),
            }
        })?;
        if matches!(address, IpAddr::V6(v6) if is_ipv6_link_local_addr(&v6)) {
            return Err(ConfigError::InvalidListenAddresses {
                reason: format!(
                    "scoped IPv6 link-local peer {} is not supported with explicit listen_addresses",
                    neighbor.address
                ),
            });
        }
        if (address.is_ipv4() && !has_v4) || (address.is_ipv6() && !has_v6) {
            return Err(ConfigError::InvalidListenAddresses {
                reason: format!(
                    "neighbor {} uses an omitted address family",
                    neighbor.address
                ),
            });
        }
    }
    for range in &config.dynamic_neighbors {
        let parsed = range.prefix.split_once('/').and_then(|(address, len)| {
            let addr = address.parse::<IpAddr>().ok()?;
            let len = len.parse::<u8>().ok()?;
            let max_len = if addr.is_ipv4() { 32 } else { 128 };
            (len <= max_len).then(|| (addr, effective_prefix(addr, len)))
        });
        if let Some((_, (network, len))) = parsed
            && is_ipv6_link_local_prefix(network, len)
        {
            return Err(ConfigError::InvalidListenAddresses {
                reason: format!(
                    "scoped IPv6 link-local dynamic range {} is not supported with explicit listen_addresses",
                    range.prefix
                ),
            });
        }
        if let Some((address, _)) = parsed
            && ((address.is_ipv4() && !has_v4) || (address.is_ipv6() && !has_v6))
        {
            return Err(ConfigError::InvalidListenAddresses {
                reason: format!(
                    "dynamic range {} uses an omitted address family",
                    range.prefix
                ),
            });
        }
    }
    Ok(())
}

impl Config {
    /// Reject the literal `<redacted>` placeholder that `rbgp config
    /// effective` emits in place of secret material. A dumped config that
    /// still carries the placeholder must fail loudly at load instead of
    /// silently booting with `<redacted>` as a live credential.
    fn validate_no_redacted_secrets(&self) -> Result<(), ConfigError> {
        let placeholder_reason = || {
            format!(
                "is the literal {:?} placeholder emitted by `rbgp config effective`; \
                 restore the real secret before loading this config",
                super::REDACTED_SECRET
            )
        };
        let placeholder_error = |address: &str, field: &str| ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: field.to_string(),
            reason: placeholder_reason(),
        };
        for neighbor in &self.neighbors {
            if neighbor.md5_password.as_deref() == Some(super::REDACTED_SECRET) {
                return Err(placeholder_error(&neighbor.label(), "md5_password"));
            }
            if neighbor
                .tcp_ao
                .as_ref()
                .is_some_and(|tcp_ao| tcp_ao.iter().any(|key| key.key == super::REDACTED_SECRET))
            {
                return Err(placeholder_error(&neighbor.label(), "tcp_ao.key"));
            }
        }
        for range in &self.dynamic_neighbors {
            if range
                .tcp_ao
                .as_ref()
                .is_some_and(|tcp_ao| tcp_ao.iter().any(|key| key.key == super::REDACTED_SECRET))
            {
                return Err(placeholder_error(
                    &format!("dynamic_neighbors.{}", range.prefix),
                    "tcp_ao.key",
                ));
            }
        }
        for (name, group) in sorted_by_name(&self.peer_groups) {
            if group.md5_password.as_deref() == Some(super::REDACTED_SECRET) {
                return Err(placeholder_error(
                    &format!("peer_groups.{name}"),
                    "md5_password",
                ));
            }
        }
        for (i, server) in self
            .rpki
            .iter()
            .flat_map(|rpki| rpki.cache_servers.iter().enumerate())
        {
            if server.md5_password.as_deref() == Some(super::REDACTED_SECRET) {
                return Err(ConfigError::InvalidRpkiConfig {
                    reason: format!("cache_servers[{i}]: md5_password {}", placeholder_reason()),
                });
            }
            if server
                .tcp_ao
                .as_ref()
                .is_some_and(|tcp_ao| tcp_ao.iter().any(|key| key.key == super::REDACTED_SECRET))
            {
                return Err(ConfigError::InvalidRpkiConfig {
                    reason: format!("cache_servers[{i}]: tcp_ao.key {}", placeholder_reason()),
                });
            }
        }
        Ok(())
    }
}

/// Refuse the two ADR-0112 reserved chain names to operator policies.
///
/// The reserved deny is built directly rather than resolved from the catalog,
/// so enforcement never depended on this. The *reporting* surfaces do: neighbor
/// status identifies a denied direction by comparing the installed chain
/// against the reserved deny, and import/export explain attribute a rejection
/// by the deciding chain member's name. Both are only unambiguous while no
/// operator policy can carry either name — which is what ADR-0112 means by a
/// chain that "cannot be referenced or shadowed by a configured name".
///
/// `.rpol` policies share one namespace with `[policy.definitions]`, so the
/// compiled registry is checked too.
fn validate_reserved_policy_names(config: &Config) -> Result<(), ConfigError> {
    let mut names: Vec<&str> = sorted_by_name(&config.policy.definitions)
        .into_iter()
        .map(|(name, _)| name.as_str())
        .chain(
            sorted_by_name(&config.policy.rpol.policies)
                .into_iter()
                .map(|(name, _)| name.as_str()),
        )
        .collect();
    names.sort_unstable();
    for name in names {
        if rustbgpd_policy::is_rfc8212_reserved_policy_name(name) {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: format!(
                    "policy name {name:?} is reserved for the RFC 8212 internal deny chain \
                     (ADR-0112) and cannot be defined by an operator policy; rename it"
                ),
            });
        }
    }
    Ok(())
}

/// ADR-0140 decision 1: `[evpn_core_isolation]` needs a bound segment on
/// Linux, bounded timers with the backstop not below the settle hold,
/// unique bindings while enabled, and no uplink that names a bound
/// interface (rustbgpd's own admin-down of it would latch isolation).
fn validate_evpn_core_isolation(config: &Config) -> Result<(), ConfigError> {
    let Some(table) = config.evpn_core_isolation.as_ref() else {
        return Ok(());
    };
    let invalid = |reason: String| ConfigError::InvalidEvpnCoreIsolation { reason };
    let bound: Vec<(&str, &str)> = config
        .ethernet_segments
        .iter()
        .filter_map(|segment| Some((segment.interface.as_deref()?, segment.esi.as_str())))
        .collect();
    if bound.is_empty() {
        return Err(invalid(
            "requires at least one [[ethernet_segments]] entry with an `interface` \
             binding; unbound segments have no link to hold"
                .to_string(),
        ));
    }
    if table.hold_after_sync_seconds > 3600 {
        return Err(invalid(format!(
            "hold_after_sync_seconds {} outside the supported range 0..=3600",
            table.hold_after_sync_seconds
        )));
    }
    if !(1..=3600).contains(&table.backstop_seconds) {
        return Err(invalid(format!(
            "backstop_seconds {} outside the supported range 1..=3600",
            table.backstop_seconds
        )));
    }
    if table.backstop_seconds < table.hold_after_sync_seconds {
        return Err(invalid(format!(
            "backstop_seconds {} is below hold_after_sync_seconds {}; the backstop \
             would always release before the settle hold",
            table.backstop_seconds, table.hold_after_sync_seconds
        )));
    }
    if table.enabled {
        let mut seen: HashMap<&str, &str> = HashMap::new();
        for (interface, esi) in &bound {
            if let Some(first) = seen.insert(interface, esi) {
                return Err(invalid(format!(
                    "interface {interface:?} is bound by both esi {first:?} and esi \
                     {esi:?}; while the hold is enabled each interface may be bound by \
                     only one segment"
                )));
            }
        }
    }
    let mut uplinks = HashSet::new();
    for uplink in &table.uplinks {
        if let Err(reason) = rustbgpd_evpn::validate_kernel_ifname(uplink) {
            return Err(invalid(format!("uplink {uplink:?} {reason}")));
        }
        if !uplinks.insert(uplink.as_str()) {
            return Err(invalid(format!("duplicate uplink {uplink:?}")));
        }
        if let Some((_, esi)) = bound.iter().find(|(interface, _)| *interface == uplink) {
            return Err(invalid(format!(
                "uplink {uplink:?} is the bound interface of esi {esi:?}; the hold would \
                 take its own uplink down and never release"
            )));
        }
    }
    Ok(())
}

fn validate_managed_netdevs(config: &Config) -> Result<(), ConfigError> {
    let managed = &config.managed_netdevs;
    let owner_token = managed.owner_token.as_str();
    if !owner_token.is_empty() {
        validate_managed_token(owner_token, "managed_netdevs.owner_token")?;
    }
    require_managed_netdev_owner_token(managed)?;

    let mut names = HashSet::new();
    validate_managed_bridges(&managed.bridges, owner_token, &mut names)?;
    validate_managed_vxlans(&managed.vxlans, owner_token, &mut names)?;
    validate_managed_svd_vxlans(config, &managed.svd_vxlans, owner_token, &mut names)?;
    validate_managed_vrfs(&managed.vrfs, owner_token, &mut names)?;
    validate_managed_l3vxlans(&managed.l3vxlans, owner_token, &mut names)?;
    validate_managed_vlan_uppers(config, &managed.vlan_uppers, owner_token, &mut names)?;

    // Cross-section checks need both `config` and `managed`, so they live here
    // rather than in the per-section validators.

    // A managed VRF must not claim a `[[fib_tables]]` table_id: both would
    // install routes into the same kernel table under conflicting ownership.
    let fib_table_ids: HashSet<u32> = config.fib_tables.iter().map(|t| t.table_id).collect();
    for vrf in &managed.vrfs {
        if fib_table_ids.contains(&vrf.table_id) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VRF {:?}: table_id {} collides with a [[fib_tables]] table_id",
                    vrf.name, vrf.table_id
                ),
            });
        }
    }

    // Fixed-VNI and SVD VXLAN lifecycle rows both own L2VNI dataplane
    // topology, so one VNI must not be managed by both paths. L3VXLAN `vni`
    // (the L3VNI) must also stay distinct from every L2VNI.
    let fixed_vxlan_vnis: HashSet<u32> = managed.vxlans.iter().map(|v| v.vni).collect();
    let mut vxlan_vnis = fixed_vxlan_vnis.clone();
    for svd in &managed.svd_vxlans {
        for inst in config.evpn_instances.iter().filter(|inst| {
            inst.bridge.as_deref() == Some(svd.bridge.as_str()) && inst.bridge_vlan.is_some()
        }) {
            if fixed_vxlan_vnis.contains(&inst.vni) {
                return Err(ConfigError::InvalidManagedNetdev {
                    reason: format!(
                        "managed SVD VXLAN {:?}: derived VNI {} collides with a \
                         [[managed_netdevs.vxlans]] vni; fixed-VNI and SVD lifecycle \
                         rows must not manage the same L2VNI",
                        svd.name, inst.vni
                    ),
                });
            }
            vxlan_vnis.insert(inst.vni);
        }
    }
    for l3vxlan in &managed.l3vxlans {
        if vxlan_vnis.contains(&l3vxlan.vni) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: vni {} (L3VNI) collides with a \
                     [[managed_netdevs.vxlans]] vni (L2VNI); they must be distinct",
                    l3vxlan.name, l3vxlan.vni
                ),
            });
        }
    }
    validate_managed_l3vxlan_vrf_references(managed)?;
    validate_managed_ip_vrf_bindings(config)?;

    Ok(())
}

fn validate_managed_l3vxlan_vrf_references(
    managed: &ManagedNetdevsConfig,
) -> Result<(), ConfigError> {
    let managed_vrfs: HashSet<&str> = managed.vrfs.iter().map(|vrf| vrf.name.as_str()).collect();
    for l3vxlan in &managed.l3vxlans {
        if !managed_vrfs.contains(l3vxlan.vrf.as_str()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: vrf {:?} must reference a configured [[managed_netdevs.vrfs]] row",
                    l3vxlan.name, l3vxlan.vrf
                ),
            });
        }
    }
    Ok(())
}

fn validate_managed_ip_vrf_bindings(config: &Config) -> Result<(), ConfigError> {
    let managed_vrfs: HashMap<&str, &ManagedVrfNetdevConfig> = config
        .managed_netdevs
        .vrfs
        .iter()
        .map(|vrf| (vrf.name.as_str(), vrf))
        .collect();
    let managed_l3vxlans: HashMap<&str, &ManagedL3VxlanNetdevConfig> = config
        .managed_netdevs
        .l3vxlans
        .iter()
        .map(|l3vxlan| (l3vxlan.name.as_str(), l3vxlan))
        .collect();
    // Keep Type-5 and general unicast writers in separate tables.
    // Protocol does not isolate writers that share a kernel metric
    // (e.g. Linux assigns 1024 to IPv6 Type-5 routes). A row bound to
    // a managed VRF shares that VRF's table_id and is rejected by the
    // managed-VRF collision check in `validate_managed_netdevs` first.
    let fib_table_ids: HashSet<u32> = config.fib_tables.iter().map(|t| t.table_id).collect();

    for ip_vrf in &config.evpn_ip_vrfs {
        if fib_table_ids.contains(&ip_vrf.table_id) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: table_id {} collides with a [[fib_tables]] table_id",
                    ip_vrf.name, ip_vrf.table_id
                ),
            });
        }

        if let Some(vrf) = managed_vrfs.get(ip_vrf.vrf_device.as_str())
            && vrf.table_id != ip_vrf.table_id
        {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: managed VRF {:?} table_id {} does not match IP-VRF table_id {}",
                    ip_vrf.name, vrf.name, vrf.table_id, ip_vrf.table_id
                ),
            });
        }

        let Some(l3vxlan) = managed_l3vxlans.get(ip_vrf.l3vxlan_device.as_str()) else {
            continue;
        };
        if l3vxlan.vrf != ip_vrf.vrf_device {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: managed L3VXLAN {:?} vrf {:?} does not match IP-VRF vrf_device {:?}",
                    ip_vrf.name, l3vxlan.name, l3vxlan.vrf, ip_vrf.vrf_device
                ),
            });
        }
        if l3vxlan.vni != ip_vrf.vni {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: managed L3VXLAN {:?} vni {} does not match IP-VRF vni {}",
                    ip_vrf.name, l3vxlan.name, l3vxlan.vni, ip_vrf.vni
                ),
            });
        }
        let local_vtep_ip = ip_vrf
            .local_vtep_ip
            .parse::<std::net::IpAddr>()
            .map_err(|e| ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: invalid local_vtep_ip {:?}: {e}",
                    ip_vrf.name, ip_vrf.local_vtep_ip
                ),
            })?;
        if l3vxlan.local != local_vtep_ip {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: managed L3VXLAN {:?} local {} does not match IP-VRF local_vtep_ip {}",
                    ip_vrf.name, l3vxlan.name, l3vxlan.local, ip_vrf.local_vtep_ip
                ),
            });
        }
        let ip_vrf_router_mac = parse_mac_address(&ip_vrf.router_mac).map_err(|e| {
            ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: invalid router_mac {:?}: {e}",
                    ip_vrf.name, ip_vrf.router_mac
                ),
            }
        })?;
        let managed_router_mac = parse_mac_address(&l3vxlan.router_mac).map_err(|e| {
            ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: invalid router_mac {:?}: {e}",
                    l3vxlan.name, l3vxlan.router_mac
                ),
            }
        })?;
        if managed_router_mac != ip_vrf_router_mac {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "evpn_ip_vrfs[{}]: managed L3VXLAN {:?} router_mac {:?} does not match IP-VRF router_mac {:?}",
                    ip_vrf.name, l3vxlan.name, l3vxlan.router_mac, ip_vrf.router_mac
                ),
            });
        }
    }
    Ok(())
}

fn managed_netdevs_has_rows(managed: &ManagedNetdevsConfig) -> bool {
    !managed.bridges.is_empty()
        || !managed.vxlans.is_empty()
        || !managed.svd_vxlans.is_empty()
        || !managed.vrfs.is_empty()
        || !managed.l3vxlans.is_empty()
        || !managed.vlan_uppers.is_empty()
}

/// Owner-token requirement shared by config-load validation and
/// [`Config::resolve_managed_netdevs`]: managed netdev rows without an
/// owner token fail closed at both call sites with the same diagnostic.
pub(super) fn require_managed_netdev_owner_token(
    managed: &ManagedNetdevsConfig,
) -> Result<(), ConfigError> {
    if managed_netdevs_has_rows(managed) && managed.owner_token.is_empty() {
        return Err(ConfigError::InvalidManagedNetdev {
            reason:
                "managed_netdevs.owner_token is required when managed netdev rows are configured"
                    .to_string(),
        });
    }
    Ok(())
}

pub(super) fn svd_binding_rows<'a>(
    config: &'a Config,
    svd: &'a ManagedSvdVxlanNetdevConfig,
) -> impl Iterator<Item = (u32, u32)> + 'a {
    config.evpn_instances.iter().filter_map(move |inst| {
        (inst.bridge.as_deref() == Some(svd.bridge.as_str()))
            .then_some((inst.bridge_vlan?, inst.vni))
    })
}

/// Resolve one managed SVD VXLAN's VLAN→VNI bindings from the
/// `[[evpn_instances]]` rows on its bridge. Shared by config-load
/// validation and [`Config::resolve_managed_netdevs`] so both call
/// sites reject an out-of-range `bridge_vlan` and conflicting VNI
/// mappings with the same diagnostics.
pub(super) fn svd_vxlan_vlan_bindings(
    config: &Config,
    svd: &ManagedSvdVxlanNetdevConfig,
) -> Result<BTreeMap<u16, u32>, ConfigError> {
    let mut bindings = BTreeMap::new();
    for (vlan, vni) in svd_binding_rows(config, svd) {
        let vlan = u16::try_from(vlan).map_err(|_| ConfigError::InvalidManagedNetdev {
            reason: format!(
                "managed SVD VXLAN {:?}: bridge {:?} instance VNI {vni} has invalid bridge_vlan {vlan}",
                svd.name, svd.bridge
            ),
        })?;
        if let Some(existing) = bindings.insert(vlan, vni)
            && existing != vni
        {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed SVD VXLAN {:?}: bridge {:?} bridge_vlan {vlan} maps to conflicting VNIs {existing} and {vni}; each VLAN must map to exactly one VNI",
                    svd.name, svd.bridge
                ),
            });
        }
    }
    Ok(bindings)
}

fn validate_managed_bridges(
    bridges: &[ManagedBridgeNetdevConfig],
    owner_token: &str,
    names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    for bridge in bridges {
        validate_managed_link_name(&bridge.name)?;
        if !names.insert(bridge.name.clone()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!("duplicate managed bridge name {:?}", bridge.name),
            });
        }
        validate_managed_stamp_len(
            "managed bridge",
            &bridge.name,
            &rustbgpd_evpn::bridge_ownership_stamp(owner_token, &bridge.name),
        )?;
    }
    Ok(())
}

fn validate_managed_vxlans(
    vxlans: &[ManagedVxlanNetdevConfig],
    owner_token: &str,
    names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut seen_vnis = HashSet::new();
    for vxlan in vxlans {
        validate_managed_link_name(&vxlan.name)?;
        validate_managed_link_name(&vxlan.bridge)?;
        if !names.insert(vxlan.name.clone()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!("duplicate managed netdev name {:?}", vxlan.name),
            });
        }
        rustbgpd_evpn::EvpnInstanceId::new(vxlan.vni).map_err(|e| {
            ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VXLAN {:?}: invalid vni {}: {e}",
                    vxlan.name, vxlan.vni
                ),
            }
        })?;
        if !seen_vnis.insert(vxlan.vni) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VXLAN {:?}: duplicate vni {}",
                    vxlan.name, vxlan.vni
                ),
            });
        }
        if vxlan.dstport == 0 {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VXLAN {:?}: dstport must be in 1..=65535",
                    vxlan.name
                ),
            });
        }
        if vxlan.learning {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VXLAN {:?}: learning=true is unsupported; use learning=false (`nolearning`)",
                    vxlan.name
                ),
            });
        }
        validate_managed_stamp_len(
            "managed VXLAN",
            &vxlan.name,
            &rustbgpd_evpn::vxlan_ownership_stamp(owner_token, &vxlan.name),
        )?;
    }
    Ok(())
}

fn validate_managed_svd_vxlans(
    config: &Config,
    svd_vxlans: &[ManagedSvdVxlanNetdevConfig],
    owner_token: &str,
    names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut seen_bridges = HashSet::new();
    for svd in svd_vxlans {
        validate_managed_link_name(&svd.name)?;
        validate_managed_link_name(&svd.bridge)?;
        if !names.insert(svd.name.clone()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!("duplicate managed netdev name {:?}", svd.name),
            });
        }
        if !seen_bridges.insert(svd.bridge.clone()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed SVD VXLAN {:?}: duplicate bridge {:?}",
                    svd.name, svd.bridge
                ),
            });
        }
        if svd.dstport == 0 {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed SVD VXLAN {:?}: dstport must be in 1..=65535",
                    svd.name
                ),
            });
        }
        if svd.learning {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed SVD VXLAN {:?}: learning=true is unsupported; use learning=false (`nolearning`)",
                    svd.name
                ),
            });
        }
        let bindings = svd_vxlan_vlan_bindings(config, svd)?;
        if bindings.is_empty() {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed SVD VXLAN {:?}: bridge {:?} must match at least one [[evpn_instances]] row with bridge_vlan",
                    svd.name, svd.bridge
                ),
            });
        }
        validate_managed_stamp_len(
            "managed SVD VXLAN",
            &svd.name,
            &rustbgpd_evpn::svd_vxlan_ownership_stamp(owner_token, &svd.name),
        )?;
    }
    Ok(())
}

fn validate_managed_vrfs(
    vrfs: &[ManagedVrfNetdevConfig],
    owner_token: &str,
    names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut seen_table_ids = HashSet::new();
    for vrf in vrfs {
        validate_managed_link_name(&vrf.name)?;
        if !names.insert(vrf.name.clone()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!("duplicate managed netdev name {:?}", vrf.name),
            });
        }
        if vrf.table_id == 0 {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!("managed VRF {:?}: table_id must be > 0", vrf.name),
            });
        }
        if matches!(vrf.table_id, 252..=255) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VRF {:?}: table_id {} is reserved (252-255: compat/default/main/local)",
                    vrf.name, vrf.table_id
                ),
            });
        }
        if !seen_table_ids.insert(vrf.table_id) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VRF {:?}: duplicate table_id {}",
                    vrf.name, vrf.table_id
                ),
            });
        }
        validate_managed_stamp_len(
            "managed VRF",
            &vrf.name,
            &rustbgpd_evpn::vrf_ownership_stamp(owner_token, &vrf.name),
        )?;
    }
    Ok(())
}

fn validate_managed_l3vxlans(
    l3vxlans: &[ManagedL3VxlanNetdevConfig],
    owner_token: &str,
    names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut seen_vnis = HashSet::new();
    for l3vxlan in l3vxlans {
        validate_managed_link_name(&l3vxlan.name)?;
        validate_managed_link_name(&l3vxlan.vrf)?;
        if !names.insert(l3vxlan.name.clone()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!("duplicate managed netdev name {:?}", l3vxlan.name),
            });
        }
        rustbgpd_evpn::EvpnInstanceId::new(l3vxlan.vni).map_err(|e| {
            ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: invalid vni {}: {e}",
                    l3vxlan.name, l3vxlan.vni
                ),
            }
        })?;
        if !seen_vnis.insert(l3vxlan.vni) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: duplicate vni {}",
                    l3vxlan.name, l3vxlan.vni
                ),
            });
        }
        if l3vxlan.dstport == 0 {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: dstport must be in 1..=65535",
                    l3vxlan.name
                ),
            });
        }
        if l3vxlan.learning {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: learning=true is unsupported; use learning=false (`nolearning`)",
                    l3vxlan.name
                ),
            });
        }
        let router_mac = parse_mac_address(&l3vxlan.router_mac).map_err(|e| {
            ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: invalid router_mac {:?}: {e}",
                    l3vxlan.name, l3vxlan.router_mac
                ),
            }
        })?;
        if !is_unicast_nonzero_mac(router_mac) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed L3VXLAN {:?}: router_mac {:?} must be a non-zero unicast MAC",
                    l3vxlan.name, l3vxlan.router_mac
                ),
            });
        }
        validate_managed_stamp_len(
            "managed L3VXLAN",
            &l3vxlan.name,
            &rustbgpd_evpn::l3vxlan_ownership_stamp(owner_token, &l3vxlan.name),
        )?;
    }
    Ok(())
}

fn validate_managed_vlan_uppers(
    config: &Config,
    vlan_uppers: &[ManagedVlanUpperNetdevConfig],
    owner_token: &str,
    names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let evpn_bridge_vlans: HashSet<(&str, u16)> = config
        .evpn_instances
        .iter()
        .filter_map(|instance| {
            let bridge = instance.bridge.as_deref()?;
            let vlan = u16::try_from(instance.bridge_vlan?).ok()?;
            Some((bridge, vlan))
        })
        .collect();
    let mut seen_bindings = HashSet::new();
    for vlan_upper in vlan_uppers {
        validate_managed_link_name(&vlan_upper.name)?;
        validate_managed_link_name(&vlan_upper.bridge)?;
        if !names.insert(vlan_upper.name.clone()) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!("duplicate managed netdev name {:?}", vlan_upper.name),
            });
        }
        if !(1..=4094).contains(&vlan_upper.vlan) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VLAN upper {:?}: vlan {} must be in 1..=4094",
                    vlan_upper.name, vlan_upper.vlan
                ),
            });
        }
        if !seen_bindings.insert((vlan_upper.bridge.clone(), vlan_upper.vlan)) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VLAN upper {:?}: duplicate bridge/vlan binding {}:{}",
                    vlan_upper.name, vlan_upper.bridge, vlan_upper.vlan
                ),
            });
        }
        if !evpn_bridge_vlans.contains(&(vlan_upper.bridge.as_str(), vlan_upper.vlan)) {
            return Err(ConfigError::InvalidManagedNetdev {
                reason: format!(
                    "managed VLAN upper {:?}: bridge {:?} vlan {} must match a configured [[evpn_instances]] bridge + bridge_vlan binding",
                    vlan_upper.name, vlan_upper.bridge, vlan_upper.vlan
                ),
            });
        }
        validate_managed_stamp_len(
            "managed VLAN upper",
            &vlan_upper.name,
            &rustbgpd_evpn::vlan_upper_ownership_stamp(owner_token, &vlan_upper.name),
        )?;
    }
    Ok(())
}

fn validate_managed_stamp_len(label: &str, name: &str, stamp: &str) -> Result<(), ConfigError> {
    if stamp.len() > rustbgpd_evpn::MAX_ALT_IFNAME_LEN {
        return Err(ConfigError::InvalidManagedNetdev {
            reason: format!(
                "{label} {name:?}: derived ownership altname {stamp:?} is {} bytes; maximum is {}",
                stamp.len(),
                rustbgpd_evpn::MAX_ALT_IFNAME_LEN
            ),
        });
    }
    Ok(())
}

fn validate_managed_token(value: &str, field: &str) -> Result<(), ConfigError> {
    if value.len() > rustbgpd_evpn::MAX_OWNER_TOKEN_LEN {
        return Err(ConfigError::InvalidManagedNetdev {
            reason: format!(
                "{field} is {} bytes; maximum is {}",
                value.len(),
                rustbgpd_evpn::MAX_OWNER_TOKEN_LEN
            ),
        });
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(ConfigError::InvalidManagedNetdev {
            reason: format!("{field} must contain only ASCII letters, digits, '_', '-', or '.'"),
        });
    }
    Ok(())
}

fn validate_managed_link_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() {
        return Err(ConfigError::InvalidManagedNetdev {
            reason: "managed netdev name must not be empty".to_string(),
        });
    }
    if name == "." || name == ".." {
        return Err(ConfigError::InvalidManagedNetdev {
            reason: format!("managed netdev name {name:?} is reserved"),
        });
    }
    if name.len() > rustbgpd_evpn::MAX_IFNAME_LEN {
        return Err(ConfigError::InvalidManagedNetdev {
            reason: format!(
                "managed netdev name {:?} is {} bytes; Linux ifname maximum is {}",
                name,
                name.len(),
                rustbgpd_evpn::MAX_IFNAME_LEN
            ),
        });
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(ConfigError::InvalidManagedNetdev {
            reason: format!(
                "managed netdev name {name:?} must contain only ASCII letters, digits, '_', '-', or '.'"
            ),
        });
    }
    Ok(())
}

/// The list selects the next-hop family, not the destination family.
pub(super) fn next_hop_tracking_ranges(
    tracking: &super::NextHopTrackingConfig,
) -> Result<Vec<rustbgpd_wire::Prefix>, String> {
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};
    let mut ranges = Vec::with_capacity(tracking.ipv4.len() + tracking.ipv6.len());
    for (family, values) in [("ipv4", &tracking.ipv4), ("ipv6", &tracking.ipv6)] {
        for (i, text) in values.iter().enumerate() {
            let (ip, len) = effective_prefix_str(text)
                .ok_or_else(|| format!("{family}[{i}]: invalid CIDR {text:?}"))?;
            if len == 0 {
                return Err(format!("{family}[{i}]: {text:?} must not be /0"));
            }
            ranges.push(match (family, ip) {
                ("ipv4", IpAddr::V4(a)) => Prefix::V4(Ipv4Prefix::new(a, len)),
                ("ipv6", IpAddr::V6(a)) if len >= 96 && a.to_ipv4_mapped().is_some() => {
                    return Err(format!(
                        "{family}[{i}]: {text:?} is IPv4-mapped; write the IPv4 range under ipv4"
                    ));
                }
                ("ipv6", IpAddr::V6(a)) => Prefix::V6(Ipv6Prefix::new(a, len)),
                _ => {
                    return Err(format!(
                        "{family}[{i}]: {text:?} has the wrong address family"
                    ));
                }
            });
        }
    }
    Ok(ranges)
}

/// Validate `[global.next_hop_tracking]` and its role restrictions.
fn validate_next_hop_tracking(config: &Config) -> Result<(), ConfigError> {
    validate_next_hop_tracking_on(config, cfg!(target_os = "linux"))
}

/// Platform-parameterized validator so tests can prove the non-Linux refusal.
pub(crate) fn validate_next_hop_tracking_on(
    config: &Config,
    linux: bool,
) -> Result<(), ConfigError> {
    let tracking = &config.global.next_hop_tracking;
    if !tracking.enabled() {
        return Ok(());
    }
    if !linux {
        return Err(ConfigError::InvalidNextHopTracking {
            reason: "supported on Linux only; remove the range lists or run rustbgpd on Linux"
                .to_string(),
        });
    }
    next_hop_tracking_ranges(tracking)
        .map_err(|reason| ConfigError::InvalidNextHopTracking { reason })?;
    // Dynamic neighbors take this role from their group.
    if config
        .peer_groups
        .values()
        .any(|group| group.route_server_client == Some(true))
        || config
            .neighbors
            .all()
            .any(|neighbor| neighbor.route_server_client == Some(true))
    {
        return Err(ConfigError::InvalidNextHopTracking {
            reason: "route-server clients (route_server_client = true) are not supported; \
                     next-hop tracking requires a pure route reflector"
                .to_string(),
        });
    }
    if !config.fib_tables.is_empty() {
        return Err(ConfigError::InvalidNextHopTracking {
            reason: "[[fib_tables]] is not supported; next-hop tracking requires a pure route \
                     reflector without local FIB programming"
                .to_string(),
        });
    }
    if config.global.install_blackhole_discard {
        return Err(ConfigError::InvalidNextHopTracking {
            reason: "install_blackhole_discard = true is not supported; next-hop tracking \
                     requires a pure route reflector without local FIB programming"
                .to_string(),
        });
    }
    Ok(())
}

/// What a `[[fib_tables]]` entry with `vrf` cannot have.
fn validate_vrf_fib_table(table: &super::FibTableConfig, vrf: &str) -> Result<(), ConfigError> {
    let reason = if table.table_id != 0 {
        format!("vrf {vrf:?} already names the kernel table; remove table_id")
    } else if table.policy.is_some() {
        "policy is not supported on the table of a VRF".to_string()
    } else if table.resolve_via_table.is_some() {
        "resolve_via_table is not supported on the table of a VRF".to_string()
    } else if table.allow_default_route {
        "allow_default_route is only for the main table; the table of a VRF takes a default \
         route without it"
            .to_string()
    } else {
        return Ok(());
    };
    Err(ConfigError::InvalidFibTable {
        reason: format!("name {:?}: {reason}", table.name),
    })
}

fn validate_fib_tables(config: &Config) -> Result<(), ConfigError> {
    let mut names = std::collections::HashSet::new();
    let mut table_ids = std::collections::HashSet::new();
    let mut vrfs = std::collections::HashSet::new();

    for table in &config.fib_tables {
        if table.name.trim().is_empty() {
            return Err(ConfigError::InvalidFibTable {
                reason: "name must not be empty".to_string(),
            });
        }
        if !table
            .name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            || !table
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(ConfigError::InvalidFibTable {
                reason: format!("name {:?}: must match ^[a-zA-Z][a-zA-Z0-9_-]*$", table.name),
            });
        }
        if !names.insert(table.name.clone()) {
            return Err(ConfigError::InvalidFibTable {
                reason: format!("duplicate name {:?}", table.name),
            });
        }
        if let Some(vrf) = &table.vrf {
            if !vrfs.insert(vrf) {
                return Err(ConfigError::InvalidFibTable {
                    reason: format!("name {:?}: duplicate vrf {vrf:?}", table.name),
                });
            }
            validate_vrf_fib_table(table, vrf)?;
        } else if !table_ids.insert(table.table_id) {
            return Err(ConfigError::InvalidFibTable {
                reason: format!("duplicate table_id {}", table.table_id),
            });
        }
        match table.table_id {
            0 if table.vrf.is_some() => {}
            0 | 252 | 253 | 255 => {
                return Err(ConfigError::InvalidFibTable {
                    reason: format!(
                        "table_id {} is reserved; choose an explicit non-reserved table",
                        table.table_id
                    ),
                });
            }
            _ => {}
        }
        validate_main_table(config, table)?;
        if table.metric == 0 {
            return Err(ConfigError::InvalidFibTable {
                reason: format!(
                    "name {:?}: Linux treats metric 0 as unset (IPv6 uses 1024 and IPv4 \
                     deletes can match any metric); choose a metric from 1 to {}",
                    table.name,
                    u32::MAX
                ),
            });
        }
        super::fib_protocol(u32::from(table.protocol), &table.name)
            .map_err(|reason| ConfigError::InvalidFibTable { reason })?;
        if let Some(resolve_via_table) = table.resolve_via_table {
            super::fib_resolve_via_table(resolve_via_table, &table.name)
                .map_err(|reason| ConfigError::InvalidFibTable { reason })?;
        }
        if table.families.is_empty() {
            return Err(ConfigError::InvalidFibTable {
                reason: format!("name {:?}: families must not be empty", table.name),
            });
        }
        let mut seen_families = std::collections::HashSet::new();
        for family in &table.families {
            match family.as_str() {
                "ipv4_unicast" | "ipv6_unicast" => {}
                other => {
                    return Err(ConfigError::InvalidFibTable {
                        reason: format!(
                            "name {:?}: unsupported family {other:?}; expected \
                             \"ipv4_unicast\" or \"ipv6_unicast\"",
                            table.name
                        ),
                    });
                }
            }
            if !seen_families.insert(family) {
                return Err(ConfigError::InvalidFibTable {
                    reason: format!("name {:?}: duplicate family {family:?}", table.name),
                });
            }
        }
        validate_preferred_sources(table)?;
        validate_fib_table_guardrails(config, table)?;
    }

    Ok(())
}

/// Upper bound on `[[fib_tables]].maximum_paths`. Kernel `RTA_MULTIPATH`
/// supports more, but 256 is a generous practical ceiling that keeps a
/// misconfiguration from generating pathologically wide route messages.
const FIB_MAX_MAXIMUM_PATHS: u32 = 256;

fn validate_preferred_sources(table: &super::FibTableConfig) -> Result<(), ConfigError> {
    for (i, addr) in table.preferred_sources.iter().enumerate() {
        let problem = if !is_usable_unicast_local_address(*addr) {
            "not usable as a source"
        } else if table.preferred_source(addr.is_ipv4()) != Some(*addr)
            || table.preferred_sources[..i].contains(addr)
        {
            "the second one of its address family"
        } else {
            continue;
        };
        return Err(ConfigError::InvalidFibTable {
            reason: format!(
                "name {:?}: preferred_sources has {addr}, which is {problem}; give at most \
                 one IPv4 and one IPv6 address of this host",
                table.name
            ),
        });
    }
    Ok(())
}

/// The main table also holds the routes of the host itself. Name everything
/// that is missing at once.
fn validate_main_table(config: &Config, table: &super::FibTableConfig) -> Result<(), ConfigError> {
    let reject = |reason| Err(ConfigError::InvalidFibTable { reason });
    if !table.is_main() {
        if table.allow_default_route {
            return reject(format!(
                "name {:?}: allow_default_route is only for the main table (table_id 254); \
                 table {} installs a default route without it, and a policy can keep it out",
                table.name, table.table_id
            ));
        }
        return Ok(());
    }
    let mut missing = Vec::new();
    if table.metric == 0 {
        missing.push("a metric from 1 that no other program uses in this table");
    }
    if table.max_routes.is_none() {
        missing.push("max_routes");
    }
    if table.allowed_neighbors.is_empty() && table.allowed_peer_groups.is_empty() {
        missing.push("allowed_neighbors or allowed_peer_groups");
    }
    if config.global.install_blackhole_discard {
        missing.push("install_blackhole_discard = false in [global]");
    }
    if missing.is_empty() {
        return Ok(());
    }
    reject(format!(
        "name {:?}: table_id 254 is the main table, which also holds the routes of this host; \
         it needs {}. To keep BGP routes apart, use an own table id such as 1000 with an ip rule",
        table.name,
        missing.join(", ")
    ))
}

fn validate_fib_table_guardrails(
    config: &Config,
    table: &super::FibTableConfig,
) -> Result<(), ConfigError> {
    if let Some(0) = table.max_routes {
        return Err(ConfigError::InvalidFibTable {
            reason: format!(
                "name {:?}: max_routes must be greater than zero",
                table.name
            ),
        });
    }
    // Same `>= 1` / `<= cap` guardrail for the overall and per-class ECMP caps.
    let check_max_paths = |field: &str, value: Option<u32>| -> Result<(), ConfigError> {
        let Some(v) = value else { return Ok(()) };
        if v == 0 {
            return Err(ConfigError::InvalidFibTable {
                reason: format!("name {:?}: {field} must be greater than zero", table.name),
            });
        }
        if v > FIB_MAX_MAXIMUM_PATHS {
            return Err(ConfigError::InvalidFibTable {
                reason: format!(
                    "name {:?}: {field} {v} exceeds the supported cap of {FIB_MAX_MAXIMUM_PATHS}",
                    table.name
                ),
            });
        }
        Ok(())
    };
    check_max_paths("maximum_paths", table.maximum_paths)?;
    check_max_paths("maximum_paths_ebgp", table.maximum_paths_ebgp)?;
    check_max_paths("maximum_paths_ibgp", table.maximum_paths_ibgp)?;
    if let Some(policy) = &table.policy {
        config
            .fib_policy(&table.name, policy)
            .map_err(|error| match error {
                ConfigError::InvalidPolicyEntry { reason } => ConfigError::InvalidFibTable {
                    reason: format!("name {:?}: {reason}", table.name),
                },
                other => other,
            })?;
    }
    let mut seen_groups = std::collections::HashSet::new();
    for group in &table.allowed_peer_groups {
        if !config.peer_groups.contains_key(group) {
            return Err(ConfigError::InvalidFibTable {
                reason: format!(
                    "name {:?}: allowed_peer_groups references undefined peer_group {:?}",
                    table.name, group
                ),
            });
        }
        if !seen_groups.insert(group) {
            return Err(ConfigError::InvalidFibTable {
                reason: format!(
                    "name {:?}: duplicate allowed_peer_groups entry {:?}",
                    table.name, group
                ),
            });
        }
    }
    let mut seen_neighbors = std::collections::HashSet::new();
    for neighbor in &table.allowed_neighbors {
        let parsed = neighbor
            .parse::<IpAddr>()
            .map_err(|e| ConfigError::InvalidFibTable {
                reason: format!(
                    "name {:?}: invalid allowed_neighbors entry {:?}: {e}",
                    table.name, neighbor
                ),
            })?;
        if !seen_neighbors.insert(parsed) {
            return Err(ConfigError::InvalidFibTable {
                reason: format!(
                    "name {:?}: duplicate allowed_neighbors entry {parsed}",
                    table.name
                ),
            });
        }
    }
    Ok(())
}

fn validate_tcp_ao_config(address: &str, tcp_ao: &TcpAoKeyringConfig) -> Result<(), ConfigError> {
    if tcp_ao.is_empty() || tcp_ao.len() > 256 {
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_ao".to_string(),
            reason: "must contain 1..=256 keys".to_string(),
        });
    }
    let mut send_ids = HashSet::new();
    let mut recv_ids = HashSet::new();
    let mut preferred = 0usize;
    let mut nondeprecated = 0usize;
    for key in tcp_ao {
        validate_tcp_ao_key(address, key)?;
        if !send_ids.insert(key.send_id) {
            return Err(ConfigError::InvalidNeighborConfig {
                address: address.to_string(),
                field: "tcp_ao.send_id".to_string(),
                reason: format!("duplicate SendID {}", key.send_id),
            });
        }
        if !recv_ids.insert(key.recv_id) {
            return Err(ConfigError::InvalidNeighborConfig {
                address: address.to_string(),
                field: "tcp_ao.recv_id".to_string(),
                reason: format!("duplicate RecvID {}", key.recv_id),
            });
        }
        preferred += usize::from(key.preferred);
        nondeprecated += usize::from(!key.deprecated);
    }
    if preferred > 1 {
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_ao.preferred".to_string(),
            reason: "at most one key may be preferred".to_string(),
        });
    }
    if nondeprecated == 0 {
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_ao.deprecated".to_string(),
            reason: "at least one key must not be deprecated".to_string(),
        });
    }
    Ok(())
}

fn validate_tcp_ao_listener_capacity(
    config: &Config,
    parsed_dynamic_prefixes: &[(IpAddr, u8)],
) -> Result<(), ConfigError> {
    let mut ipv4_keys = 0usize;
    let mut ipv6_keys = 0usize;
    for neighbor in &config.neighbors {
        let Some(tcp_ao) = &neighbor.tcp_ao else {
            continue;
        };
        let address = neighbor
            .address
            .parse::<IpAddr>()
            .expect("neighbor addresses were validated before TCP-AO capacity");
        let count = if address.is_ipv4() {
            &mut ipv4_keys
        } else {
            &mut ipv6_keys
        };
        *count =
            count
                .checked_add(tcp_ao.len())
                .ok_or_else(|| ConfigError::InvalidNeighborConfig {
                    address: "BGP listener".to_string(),
                    field: "tcp_ao".to_string(),
                    reason: "aggregate TCP-AO listener key count overflow".to_string(),
                })?;
    }
    for (range, (address, _prefix_len)) in
        config.dynamic_neighbors.iter().zip(parsed_dynamic_prefixes)
    {
        let Some(tcp_ao) = &range.tcp_ao else {
            continue;
        };
        let count = if address.is_ipv4() {
            &mut ipv4_keys
        } else {
            &mut ipv6_keys
        };
        *count =
            count
                .checked_add(tcp_ao.len())
                .ok_or_else(|| ConfigError::InvalidNeighborConfig {
                    address: "BGP listener".to_string(),
                    field: "tcp_ao".to_string(),
                    reason: "aggregate TCP-AO listener key count overflow".to_string(),
                })?;
    }

    for (family, key_count) in [("IPv4", ipv4_keys), ("IPv6", ipv6_keys)] {
        if key_count > TCP_AO_MAX_INSPECT_KEYS {
            return Err(ConfigError::InvalidNeighborConfig {
                address: format!("{family} BGP listener"),
                field: "tcp_ao".to_string(),
                reason: format!(
                    "aggregate key count {key_count} exceeds accepted-socket inspection limit \
                     {TCP_AO_MAX_INSPECT_KEYS}"
                ),
            });
        }
    }
    Ok(())
}

fn tcp_ao_overlap_id_collision(
    left: &TcpAoKeyringConfig,
    right: &TcpAoKeyringConfig,
) -> Option<&'static str> {
    let right_send = right.iter().map(|key| key.send_id).collect::<HashSet<_>>();
    if left.iter().any(|key| right_send.contains(&key.send_id)) {
        return Some("SendID");
    }
    let right_recv = right.iter().map(|key| key.recv_id).collect::<HashSet<_>>();
    if left.iter().any(|key| right_recv.contains(&key.recv_id)) {
        return Some("RecvID");
    }
    None
}

/// rustbgpd sends at most 128 bytes of RFC 9003 shutdown communication (the
/// interoperable length, RFC 9003 §3). The runtime
/// `disable` truncates longer text; a configured reason is refused instead, so
/// the file never states a reason the wire does not carry. TOML strings are
/// always UTF-8.
fn validate_admin_down_reason(address: &str, reason: Option<&str>) -> Result<(), ConfigError> {
    match reason {
        Some(reason) if reason.len() > 128 => Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "admin_down_reason".to_string(),
            reason: format!(
                "shutdown communication is {} bytes; at most 128 bytes are sent (RFC 9003)",
                reason.len()
            ),
        }),
        _ => Ok(()),
    }
}

/// Linux accepts `TCP_MAXSEG` in 88..=32767; reject the rest at load so a bad
/// clamp is a config error, not a listener bind failure.
fn validate_tcp_mss(address: &str, mss: u16) -> Result<(), ConfigError> {
    if !(88..=32767).contains(&mss) {
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_mss".to_string(),
            reason: format!("{mss} is outside the kernel TCP_MAXSEG range 88..=32767"),
        });
    }
    Ok(())
}

/// Kernel key ceiling (`TCP_MD5SIG_MAXKEYLEN`); TCP-AO keys share the same 80-byte bound here.
const TCP_KEY_MAX_LEN: usize = 80;

/// The kernel `TCP_MD5SIG` key bound (`TCP_MD5SIG_MAXKEYLEN`): the transport
/// refuses an empty key and truncates nothing, so an out-of-range password is
/// a load error rather than a socket-setup failure. Byte length, like the
/// kernel copy.
fn md5_password_length_error(password: &str) -> Option<&'static str> {
    (password.is_empty() || password.len() > TCP_KEY_MAX_LEN)
        .then_some("md5_password must be 1..=80 bytes")
}

fn validate_tcp_ao_key(address: &str, tcp_ao: &TcpAoConfig) -> Result<(), ConfigError> {
    let key_len = tcp_ao.key.len();
    if key_len == 0 {
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_ao.key".to_string(),
            reason: "must not be empty".to_string(),
        });
    }
    if key_len > TCP_KEY_MAX_LEN {
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_ao.key".to_string(),
            reason: format!("must be {TCP_KEY_MAX_LEN} bytes or fewer"),
        });
    }

    // Delegate to the transport layer's parser so the accepted set is
    // exactly `TcpAoAlgorithm::from_linux_name`'s: nothing else ever
    // converts the configured name, so the `.expect("validated…")`
    // parses at resolution, main wiring and dynamic acceptance hold by
    // construction.
    if rustbgpd_transport::config::TcpAoAlgorithm::from_linux_name(&tcp_ao.algorithm).is_none() {
        let expected = rustbgpd_transport::config::TcpAoAlgorithm::ALL
            .iter()
            .map(|algorithm| algorithm.linux_name())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_ao.algorithm".to_string(),
            reason: format!(
                "unknown algorithm {:?}, expected one of: {}",
                tcp_ao.algorithm, expected
            ),
        });
    }

    if tcp_ao.preferred && tcp_ao.deprecated {
        return Err(ConfigError::InvalidNeighborConfig {
            address: address.to_string(),
            field: "tcp_ao".to_string(),
            reason: "preferred and deprecated cannot both be true".to_string(),
        });
    }

    Ok(())
}

/// ADR-0108 amendment: max-prefix mode cross-field rules, evaluated on
/// effective values for a neighbor and on its own values for a peer group.
fn validate_max_prefix_modes(
    subject: &str,
    action: Option<&str>,
    restart_configured: bool,
    aggregate_configured: bool,
    warning_percent: Option<u8>,
) -> Result<(), ConfigError> {
    use rustbgpd_transport::MaxPrefixAction;
    let action = match action {
        None => MaxPrefixAction::Shutdown,
        Some(value) => {
            MaxPrefixAction::parse(value).ok_or_else(|| ConfigError::InvalidNeighborConfig {
                address: subject.to_string(),
                field: "max_prefix_action".to_string(),
                reason: format!(
                    "unknown value {value:?}; expected `shutdown`, `block`, or `warning`"
                ),
            })?
        }
    };
    if action != MaxPrefixAction::Shutdown && restart_configured {
        return Err(ConfigError::InvalidNeighborConfig {
            address: subject.to_string(),
            field: "max_prefix_action".to_string(),
            reason: format!(
                "`{}` excludes max_prefix_restart_seconds; the timed restart only follows a shutdown",
                action.as_str()
            ),
        });
    }
    if action == MaxPrefixAction::Block && aggregate_configured {
        return Err(ConfigError::InvalidNeighborConfig {
            address: subject.to_string(),
            field: "max_prefix_action".to_string(),
            reason: "`block` applies to the per-family bounds only; unset the aggregate \
                     max_prefixes"
                .to_string(),
        });
    }
    if let Some(percent) = warning_percent
        && !(1..=100).contains(&percent)
    {
        return Err(ConfigError::InvalidNeighborConfig {
            address: subject.to_string(),
            field: "max_prefix_warning_percent".to_string(),
            reason: format!("{percent} is outside 1..=100"),
        });
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "mirrors resolve_chain's namespace threading"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one pass over every inheritable peer-group field keeps the neighbor and group checks side by side"
)]
fn validate_peer_group(
    name: &str,
    group: &PeerGroupConfig,
    ranges: &[super::DynamicNeighborConfig],
    definitions: &std::collections::HashMap<String, super::NamedPolicyConfig>,
    rpol: &rustbgpd_policy::rpol::RpolPolicySet,
    datasets: &rustbgpd_policy::datasets::DatasetBindings,
    neighbor_sets: &std::collections::HashMap<String, super::NeighborSetConfig>,
    peer_groups: &std::collections::HashMap<String, PeerGroupConfig>,
    local_asn: u32,
    store: &mut rustbgpd_policy::sets::SetStore,
) -> Result<(), ConfigError> {
    if name.trim().is_empty() {
        return Err(ConfigError::InvalidNeighborConfig {
            address: format!("peer_group.{name}"),
            field: "name".to_string(),
            reason: "give the peer group a name containing a non-whitespace character".to_string(),
        });
    }
    if name.len() > rustbgpd_api::MAX_PEER_GROUP_NAME_BYTES {
        return Err(ConfigError::InvalidNeighborConfig {
            address: format!("peer_group.{name}"),
            field: "name".to_string(),
            reason: format!(
                "peer-group name exceeds {}-byte limit ({} bytes)",
                rustbgpd_api::MAX_PEER_GROUP_NAME_BYTES,
                name.len()
            ),
        });
    }
    EffectiveHoldTimers::for_peer_group(group).validate()?;
    if let Some(value) = group.slow_peer_threshold_pct
        && !(1..=100).contains(&value)
    {
        return Err(ConfigError::InvalidSlowPeerThreshold { value });
    }

    if group.ttl_security_hops.is_some() && group.ttl_security != Some(true) {
        return Err(ConfigError::InvalidNeighborConfig {
            address: format!("peer_group.{name}"),
            field: "ttl_security_hops".to_string(),
            reason: "requires ttl_security = true on the same peer group".to_string(),
        });
    }
    if let Some(mss) = group.tcp_mss {
        validate_tcp_mss(&format!("peer_group.{name}"), mss)?;
    }
    validate_admin_down_reason(
        &format!("peer_group.{name}"),
        group.admin_down_reason.as_deref(),
    )?;
    if let Some(reason) = group
        .md5_password
        .as_deref()
        .and_then(md5_password_length_error)
    {
        return Err(ConfigError::InvalidNeighborConfig {
            address: format!("peer_group.{name}"),
            field: "md5_password".to_string(),
            reason: reason.to_string(),
        });
    }

    let group_record = || format!("peer_group.{name}");
    let mut configured_families = (!group.families.is_empty())
        .then(|| {
            parse_families(&group.families)
                .map_err(|reason| family_config_error(group_record(), "families", reason))
        })
        .transpose()?;
    if let Some(effective) = &mut configured_families {
        apply_ipv4_unicast_setting(effective, group.disable_ipv4_unicast.unwrap_or(false))
            .map_err(|reason| {
                // Groups are checked before ranges. Include an affected prefix
                // in the diagnostic, without searching ranges on the valid path.
                if let Some((i, range)) = ranges
                    .iter()
                    .enumerate()
                    .find(|(_, r)| r.peer_group == name)
                {
                    dynamic_family_error(i, range, reason)
                } else {
                    ConfigError::InvalidNeighborConfig {
                        address: format!("peer_group.{name}"),
                        field: "disable_ipv4_unicast".to_string(),
                        reason: reason.to_string(),
                    }
                }
            })?;
    }
    if !group.required_families.is_empty() {
        let required = parse_families(&group.required_families)
            .map_err(|reason| family_config_error(group_record(), "required_families", reason))?;
        // A group with no configured families has no address-dependent
        // default until it is consumed; validate those effective consumers
        // above instead of rejecting an otherwise reusable definition.
        if let Some(effective) = configured_families
            && let Some(missing) = required.iter().find(|family| !effective.contains(family))
        {
            return Err(ConfigError::InvalidNeighborConfig {
                address: format!("peer_group.{name}"),
                field: "required_families".to_string(),
                reason: format!(
                    "required family {:?}/{:?} is not in the configured family set",
                    missing.0, missing.1
                ),
            });
        }
    }

    if let Some(raw) = group.orr_vantage.as_deref()
        && let Err(reason) = parse_orr_vantage(raw)
    {
        return Err(ConfigError::InvalidOrrVantage {
            reason: format!("peer_group {name:?}: {reason}"),
        });
    }

    if let Some(mode) = group.remove_private_as.as_deref() {
        validate_remove_private_as_mode(mode, Some(name))?;
    }
    if let Some(codes) = group.discard_path_attributes.as_ref() {
        validate_discard_path_attributes(codes).map_err(|reason| {
            ConfigError::InvalidRouteServerConfig {
                reason: format!("peer_group {name:?}: {reason}"),
            }
        })?;
    }

    validate_log_level(group.log_level.as_deref())?;

    EffectiveGracefulRestartTimers::for_peer_group(group)
        .validate()
        .map_err(|reason| ConfigError::InvalidGrConfig {
            reason: format!("peer_group {name:?}: {reason}"),
        })?;

    if let Some(value) = group.local_address.as_deref() {
        validate_local_address(value)?;
    }

    validate_allow_own_as(&format!("peer_group.{name}"), group.allow_own_as)?;
    validate_remote_port(&format!("peer_group.{name}"), group.remote_port)?;
    validate_connect_retry_time(&format!("peer_group.{name}"), group.connect_retry_time)?;
    if let Some(las) = group.local_asn {
        validate_neighbor_local_asn_value(&format!("peer_group.{name}"), las, local_asn)?;
        if group.route_reflector_client == Some(true) {
            return Err(ConfigError::InvalidNeighborConfig {
                address: format!("peer_group.{name}"),
                field: "local_asn".to_string(),
                reason: format!(
                    "local_asn ({las}) requires eBGP and cannot be combined with route_reflector_client"
                ),
            });
        }
        if group.orr_vantage.is_some() {
            return Err(ConfigError::InvalidNeighborConfig {
                address: format!("peer_group.{name}"),
                field: "local_asn".to_string(),
                reason: format!(
                    "local_asn ({las}) requires eBGP and cannot be combined with orr_vantage"
                ),
            });
        }
    }
    if let Some(raw_mode) = group.local_asn_mode.as_deref() {
        let mode = parse_local_asn_mode(&format!("peer_group.{name}"), raw_mode)?;
        if group.local_asn.is_none() {
            return Err(ConfigError::InvalidNeighborConfig {
                address: format!("peer_group.{name}"),
                field: "local_asn_mode".to_string(),
                reason: "local_asn_mode requires local_asn".to_string(),
            });
        }
        if group.route_server_client == Some(true) && mode != rustbgpd_fsm::LocalAsnMode::Replace {
            return Err(ConfigError::InvalidNeighborConfig {
                address: format!("peer_group.{name}"),
                field: "local_asn_mode".to_string(),
                reason: format!(
                    "local_asn_mode {:?} cannot be combined with route_server_client; only \"replace\" is allowed",
                    mode.as_str()
                ),
            });
        }
    }

    if let Some(value) = group.local_ipv6_nexthop.as_deref() {
        validate_local_ipv6_nexthop(value)?;
    }

    let _group_import =
        parse_policy(&group.import_policy, neighbor_sets, peer_groups).map_err(|error| {
            policy_entry_context(error, &format!("peer_group {name:?}: import_policy"))
        })?;
    parse_policy(&group.export_policy, neighbor_sets, peer_groups).map_err(|error| {
        policy_entry_context(error, &format!("peer_group {name:?}: export_policy"))
    })?;

    if !group.import_policy.is_empty() && !group.import_policy_chain.is_empty() {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "peer_group {name:?}: import_policy and import_policy_chain are mutually exclusive"
            ),
        });
    }
    if !group.export_policy.is_empty() && !group.export_policy_chain.is_empty() {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "peer_group {name:?}: export_policy and export_policy_chain are mutually exclusive"
            ),
        });
    }
    let _group_import_chain = resolve_chain_with_store(
        &group.import_policy_chain,
        definitions,
        rpol,
        datasets,
        neighbor_sets,
        peer_groups,
        ChainDirection::Import,
        local_asn,
        store,
    )?;
    let group_export_chain = resolve_chain_with_store(
        &group.export_policy_chain,
        definitions,
        rpol,
        datasets,
        neighbor_sets,
        peer_groups,
        ChainDirection::Export,
        local_asn,
        store,
    )?;
    if let Some(las) = group.local_asn
        && let Some((policy, term)) = group_export_chain
            .as_ref()
            .and_then(rustbgpd_policy::PolicyChain::self_prepend_action)
    {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format_local_asn_self_prepend_error(
                &format!("peer_group {name:?}"),
                policy,
                term,
                las,
                local_asn,
                "be combined with",
            ),
        });
    }

    Ok(())
}

fn validate_slow_peer_isolation(
    record: &str,
    isolation: Option<bool>,
    duration: Option<u32>,
    group: Option<&PeerGroupConfig>,
) -> Result<(), ConfigError> {
    let isolation = isolation
        .or_else(|| group.and_then(|g| g.slow_peer_isolation))
        .unwrap_or(false);
    if !isolation {
        return Ok(());
    }
    let duration = duration
        .or_else(|| group.and_then(|g| g.slow_peer_duration))
        .unwrap_or(rustbgpd_transport::DEFAULT_SLOW_PEER_DURATION_SECS);
    if duration == 0 {
        return Err(ConfigError::InvalidNeighborConfig {
            address: record.to_string(),
            field: "slow_peer_isolation".to_string(),
            reason: "requires slow_peer_duration > 0; effective slow_peer_duration is 0"
                .to_string(),
        });
    }
    Ok(())
}

fn validate_inbound_admission(cfg: &InboundAdmissionConfig) -> Result<(), ConfigError> {
    if !(8..=32).contains(&cfg.v4_aggregation_len) {
        return Err(ConfigError::InvalidInboundAdmissionConfig {
            reason: format!(
                "inbound_admission.v4_aggregation_len {} is out of range; expected 8..=32",
                cfg.v4_aggregation_len
            ),
        });
    }
    if !(16..=128).contains(&cfg.v6_aggregation_len) {
        return Err(ConfigError::InvalidInboundAdmissionConfig {
            reason: format!(
                "inbound_admission.v6_aggregation_len {} is out of range; expected 16..=128",
                cfg.v6_aggregation_len
            ),
        });
    }
    if !cfg.enabled {
        return Ok(());
    }

    if cfg.rate_per_minute == 0 {
        return Err(ConfigError::InvalidInboundAdmissionConfig {
            reason: format!(
                "inbound_admission.rate_per_minute {} must be > 0",
                cfg.rate_per_minute
            ),
        });
    }
    if cfg.burst == 0 {
        return Err(ConfigError::InvalidInboundAdmissionConfig {
            reason: format!("inbound_admission.burst {} must be > 0", cfg.burst),
        });
    }
    if !(64..=65536).contains(&cfg.table_capacity) {
        return Err(ConfigError::InvalidInboundAdmissionConfig {
            reason: format!(
                "inbound_admission.table_capacity {} is out of range; expected 64..=65536",
                cfg.table_capacity
            ),
        });
    }
    Ok(())
}

fn validate_grpc_security(security: &SecurityConfig) -> Result<(), ConfigError> {
    for (principal, _) in sorted_by_name(&security.grpc.roles) {
        if principal.trim().is_empty() {
            return Err(ConfigError::InvalidGrpcConfig {
                reason: "security.grpc.roles principal keys must not be empty".to_string(),
            });
        }
        if principal == "mtls-unresolved" {
            return Err(ConfigError::InvalidGrpcConfig {
                reason: "security.grpc.roles must not map reserved principal \
                         \"mtls-unresolved\""
                    .to_string(),
            });
        }
        if principal == LOCAL_OPERATOR_PRINCIPAL {
            return Err(ConfigError::InvalidGrpcConfig {
                reason: format!(
                    "security.grpc.roles must not map reserved principal \
                     {LOCAL_OPERATOR_PRINCIPAL:?}; it is granted implicitly \
                     to clients of an owner-only UDS listener"
                ),
            });
        }
    }
    Ok(())
}

/// One-shot tier-enforcement diagnosis: collect every problem in a
/// single pass, then emit one error that ends with a copy-pasteable
/// minimal TOML fix, instead of surfacing one rung per boot attempt.
#[expect(
    clippy::too_many_lines,
    reason = "one linear diagnosis pass per listener kind plus message assembly"
)]
fn validate_grpc_tier_enforcement(config: &Config) -> Result<(), ConfigError> {
    let telemetry = &config.global.telemetry;
    let tcp = telemetry.grpc_tcp.as_ref().filter(|cfg| cfg.enabled);
    let uds = telemetry.grpc_uds.as_ref().filter(|cfg| cfg.enabled);
    let roles = &config.security.grpc.roles;

    let mut problems: Vec<String> = Vec::new();
    // Fix lines the operator adds inside an existing listener table.
    let mut listener_fixes: Vec<String> = Vec::new();
    // Pre-formatted `"principal" = "role"` lines for the fix block's
    // [security.grpc.roles] table.
    let mut role_fixes: Vec<String> = Vec::new();

    if let Some(cfg) = tcp {
        let mtls_enabled = cfg.tls_cert_file.is_some()
            && cfg.tls_key_file.is_some()
            && cfg.tls_client_ca_file.is_some();
        if mtls_enabled {
            if roles.is_empty() {
                problems.push(
                    "the mTLS TCP listener derives a per-client principal from \
                     each client certificate, but [security.grpc.roles] is \
                     empty, so every client would be denied as \
                     principal_unmapped"
                        .to_string(),
                );
                role_fixes.push(
                    "# one entry per client certificate principal \
                     (rustbgpd: URI SAN, then email SAN, then Subject CN):\n\
                     \"rustbgpd://operator/alice\" = \"operator\""
                        .to_string(),
                );
            }
        } else if let Some(principal) = cfg.principal.as_deref() {
            if !roles.contains_key(principal) {
                problems.push(format!(
                    "grpc_tcp.principal {principal:?} has no \
                     [security.grpc.roles] entry"
                ));
                role_fixes.push(format!("{principal:?} = \"operator\""));
            }
        } else if cfg.token_file.is_some() {
            problems.push(
                "the bearer-token TCP listener has no grpc_tcp.principal, so \
                 its clients have no role identity"
                    .to_string(),
            );
            listener_fixes.push(
                "# add to your [global.telemetry.grpc_tcp] table:\n\
                 principal = \"automation\""
                    .to_string(),
            );
            role_fixes.push("\"automation\" = \"automation\"".to_string());
        } else {
            problems.push(
                "the TCP listener is unauthenticated; tier enforcement \
                 requires native mTLS (tls_cert_file + tls_key_file + \
                 tls_client_ca_file) or grpc_tcp.token_file plus \
                 grpc_tcp.principal"
                    .to_string(),
            );
            listener_fixes.push(
                "# add to your [global.telemetry.grpc_tcp] table:\n\
                 token_file = \"/etc/rustbgpd/grpc.token\"\n\
                 principal = \"automation\""
                    .to_string(),
            );
            role_fixes.push("\"automation\" = \"automation\"".to_string());
        }
    }

    if let Some(cfg) = uds {
        if let Some(principal) = cfg.principal.as_deref() {
            if !roles.contains_key(principal) {
                problems.push(format!(
                    "grpc_uds.principal {principal:?} has no \
                     [security.grpc.roles] entry"
                ));
                role_fixes.push(format!("{principal:?} = \"operator\""));
            }
        } else if !uds_mode_is_owner_only(cfg.mode) {
            problems.push(format!(
                "the UDS listener is group/world-accessible (mode 0o{:o}) \
                 with no grpc_uds.principal; only an owner-only socket (no \
                 group/world mode bits, e.g. mode = 0o600) gets the implicit \
                 {LOCAL_OPERATOR_PRINCIPAL:?} identity",
                cfg.mode
            ));
            listener_fixes.push(
                "# replace mode in your [global.telemetry.grpc_uds] table:\n\
                 mode = 0o600\n\
                 # Deliberate shared access instead requires an explicit principal\n\
                 # and a matching role for every client allowed by the socket mode."
                    .to_string(),
            );
        }
        // Owner-only UDS with no declared principal authorizes as the
        // implicit `local-operator` identity — nothing to require. The
        // same rule covers the implicit default listener.
    }

    if problems.is_empty() {
        return Ok(());
    }

    role_fixes.dedup();
    let mut reason = format!(
        "security.grpc.enforcement = \"tier\" (the v0.24.0 default) found \
         {} problem(s) with this config:\n",
        problems.len()
    );
    for (idx, problem) in problems.iter().enumerate() {
        let _ = writeln!(reason, "  {}. {problem}", idx + 1);
    }
    reason.push_str("add this to fix it:\n");
    for fix in &listener_fixes {
        reason.push_str(fix);
        reason.push('\n');
    }
    if !role_fixes.is_empty() {
        reason.push_str("[security.grpc.roles]\n");
        for fix in &role_fixes {
            reason.push_str(fix);
            reason.push('\n');
        }
    }
    reason.push_str("(migration checklist: docs/reference/configuration.md, [security.grpc])");
    Err(ConfigError::InvalidGrpcConfig { reason })
}

fn validate_grpc_principal(principal: Option<&str>, field_name: &str) -> Result<(), ConfigError> {
    if let Some(principal) = principal {
        if principal.trim().is_empty() {
            return Err(ConfigError::InvalidGrpcConfig {
                reason: format!("{field_name} must not be empty"),
            });
        }
        if principal == LOCAL_OPERATOR_PRINCIPAL {
            return Err(ConfigError::InvalidGrpcConfig {
                reason: format!(
                    "{field_name} must not use reserved principal \
                     {LOCAL_OPERATOR_PRINCIPAL:?}; it is granted implicitly \
                     to clients of an owner-only UDS listener"
                ),
            });
        }
    }
    Ok(())
}

pub(super) const PROTECTED_DISCARD_PATH_ATTRIBUTES: [u8; 11] =
    [1, 2, 3, 6, 7, 14, 15, 17, 18, 33, 35];

fn validate_discard_path_attributes(codes: &std::collections::BTreeSet<u8>) -> Result<(), String> {
    if codes.contains(&0) {
        return Err("attribute type code 0 is reserved".to_string());
    }
    if let Some(code) = PROTECTED_DISCARD_PATH_ATTRIBUTES
        .into_iter()
        .find(|code| codes.contains(code))
    {
        return Err(format!(
            "attribute type code {code} is protected and cannot be discarded"
        ));
    }
    Ok(())
}

fn validate_remove_private_as_mode(
    mode: &str,
    peer_group_name: Option<&str>,
) -> Result<(), ConfigError> {
    if matches!(mode, "remove" | "all" | "replace") {
        return Ok(());
    }

    let reason = match peer_group_name {
        Some(name) => format!(
            "peer_group {name:?}: unknown mode {mode:?}, expected `remove`, `all`, or `replace`"
        ),
        None => format!("unknown mode {mode:?}, expected `remove`, `all`, or `replace`"),
    };
    Err(ConfigError::InvalidRemovePrivateAs { reason })
}

fn validate_log_level(level: Option<&str>) -> Result<(), ConfigError> {
    if let Some(level) = level {
        match level {
            "error" | "warn" | "info" | "debug" | "trace" => {}
            _ => {
                return Err(ConfigError::InvalidLogLevel {
                    value: level.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// What a PEM file is expected to contain. Used by
/// [`validate_grpc_pem_file`] to surface a clear error when the operator
/// swapped a cert path with a key path (or vice versa).
#[derive(Debug, Clone, Copy)]
enum PemKind {
    /// A `CERTIFICATE` block (server identity or trust anchor).
    Certificate,
    /// A `PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY` block.
    PrivateKey,
    /// An `X509 CRL` block.
    Crl,
}

/// Validate a PEM-encoded TLS file at config-load / `--check` time.
///
/// Checks readability and PEM framing/block kind. Startup and both `--check`
/// modes additionally resolve the gRPC listeners through credential staging,
/// which parses the TLS material and checks the certificate/private-key match.
fn validate_grpc_pem_file(
    path: &str,
    field_name: &str,
    kind: PemKind,
    read_contents: bool,
) -> Result<(), ConfigError> {
    if path.trim().is_empty() {
        return Err(ConfigError::InvalidGrpcConfig {
            reason: format!("{field_name} must not be empty"),
        });
    }
    if !read_contents {
        return Ok(());
    }
    let credential_kind = match kind {
        PemKind::Certificate | PemKind::Crl => {
            rustbgpd_api::credential_file::CredentialKind::Public
        }
        PemKind::PrivateKey => rustbgpd_api::credential_file::CredentialKind::Secret,
    };
    let bytes = read_grpc_credential_file(path, field_name, credential_kind)?;
    if bytes.is_empty() {
        return Err(ConfigError::InvalidGrpcConfig {
            reason: format!("{field_name} {path:?} is empty"),
        });
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| ConfigError::InvalidGrpcConfig {
        reason: format!("{field_name} {path:?} is not valid UTF-8 (PEM is ASCII)"),
    })?;

    let begin_lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("-----BEGIN ") && l.trim_end().ends_with("-----"))
        .collect();
    let end_lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("-----END ") && l.trim_end().ends_with("-----"))
        .collect();
    if begin_lines.is_empty() || end_lines.is_empty() {
        return Err(ConfigError::InvalidGrpcConfig {
            reason: format!(
                "{field_name} {path:?} has no PEM blocks (missing -----BEGIN/END----- markers)"
            ),
        });
    }
    if begin_lines.len() != end_lines.len() {
        return Err(ConfigError::InvalidGrpcConfig {
            reason: format!(
                "{field_name} {path:?} has unbalanced PEM markers ({} BEGIN, {} END)",
                begin_lines.len(),
                end_lines.len()
            ),
        });
    }

    let acceptable: &[&str] = match kind {
        PemKind::Certificate => &["CERTIFICATE"],
        PemKind::PrivateKey => &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
        PemKind::Crl => &["X509 CRL"],
    };
    let any_match = begin_lines.iter().any(|line| {
        let trimmed = line.trim_end();
        acceptable
            .iter()
            .any(|kind| trimmed == format!("-----BEGIN {kind}-----"))
    });
    if !any_match {
        let kinds = acceptable.join(" / ");
        return Err(ConfigError::InvalidGrpcConfig {
            reason: format!(
                "{field_name} {path:?} contains no PEM block of expected kind ({kinds}) — \
                 found: {:?}",
                begin_lines.first().copied().unwrap_or("<none>")
            ),
        });
    }

    Ok(())
}

/// Read a gRPC credential file under the shared admission rules
/// ([`rustbgpd_api::credential_file`]): a refused file fails config load.
/// Permission warnings are reported by credential staging, once per load.
/// The shared reader bounds every read, including file growth after validation.
fn read_grpc_credential_file(
    path: &str,
    field_name: &str,
    kind: rustbgpd_api::credential_file::CredentialKind,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ConfigError> {
    #[cfg(test)]
    credential_read_probe::hold(path);
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    rustbgpd_api::credential_file::read_credential(
        Path::new(path),
        field_name,
        kind,
        rustbgpd_api::credential_file::DaemonIdentity::current(),
        &mut bytes,
    )
    .map(|_warning| bytes)
    .map_err(|reason| ConfigError::InvalidGrpcConfig { reason })
}

fn validate_grpc_token_file(
    path: Option<&str>,
    field_name: &str,
    read_contents: bool,
) -> Result<(), ConfigError> {
    let Some(path) = path else {
        return Ok(());
    };
    if path.trim().is_empty() {
        return Err(ConfigError::InvalidGrpcConfig {
            reason: format!("{field_name} must not be empty"),
        });
    }
    if !read_contents {
        return Ok(());
    }
    let bytes = read_grpc_credential_file(
        path,
        field_name,
        rustbgpd_api::credential_file::CredentialKind::Secret,
    )?;
    rustbgpd_api::credential_file::bearer_token_text(&bytes).map_err(|error| {
        ConfigError::InvalidGrpcConfig {
            reason: match error {
                rustbgpd_api::credential_file::BearerTokenTextError::Empty => {
                    format!("{field_name} {path:?} must contain a non-empty token")
                }
                rustbgpd_api::credential_file::BearerTokenTextError::NotCarryable => {
                    format!("{field_name} {path:?}: the token must be one line of printable ASCII")
                }
            },
        }
    })?;
    Ok(())
}

/// Minimum BFD interval (ms). Conservative for v1 — aggressive sub-100 ms
/// timers risk false flaps that are worse than slightly slower detection.
const BFD_MIN_INTERVAL_MS: u32 = 100;
/// Maximum BFD interval (ms). The actor converts ms → microseconds (`* 1000`)
/// into the `u32` wire field, so anything above this would overflow / be
/// silently clamped. Reject it instead.
const BFD_MAX_INTERVAL_MS: u32 = u32::MAX / 1000;
/// Minimum BFD detection multiplier.
const BFD_MIN_MULTIPLIER: u32 = 2;
/// Maximum BFD detection multiplier — the RFC 5880 §4.1 Detect Mult field is a
/// single octet, so values above 255 cannot be represented on the wire.
const BFD_MAX_MULTIPLIER: u32 = 255;

/// Validate `[[bfd_profiles]]` and that every `bfd.profile` reference resolves.
fn validate_bfd(config: &Config) -> Result<(), ConfigError> {
    let mut names = std::collections::HashSet::new();
    for (index, profile) in config.bfd_profiles.iter().enumerate() {
        if profile.name.trim().is_empty() {
            return Err(ConfigError::InvalidBfd {
                reason: format!("bfd_profiles[{index}].name must not be empty"),
            });
        }
        if !names.insert(profile.name.clone()) {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "duplicate bfd_profile name {:?} in bfd_profiles",
                    profile.name
                ),
            });
        }
        if profile.min_tx_interval < BFD_MIN_INTERVAL_MS
            || profile.min_rx_interval < BFD_MIN_INTERVAL_MS
        {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "bfd_profiles[{index}] {:?}: min_tx_interval ({}) and min_rx_interval ({}) \
                     must be >= {BFD_MIN_INTERVAL_MS} ms",
                    profile.name, profile.min_tx_interval, profile.min_rx_interval
                ),
            });
        }
        if profile.min_tx_interval > BFD_MAX_INTERVAL_MS
            || profile.min_rx_interval > BFD_MAX_INTERVAL_MS
        {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "bfd_profiles[{index}] {:?}: min_tx_interval ({}) and min_rx_interval ({}) \
                     must be <= {BFD_MAX_INTERVAL_MS} ms",
                    profile.name, profile.min_tx_interval, profile.min_rx_interval
                ),
            });
        }
        if profile.multiplier < BFD_MIN_MULTIPLIER {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "bfd_profiles[{index}] {:?}: multiplier must be >= {BFD_MIN_MULTIPLIER} (got {})",
                    profile.name, profile.multiplier
                ),
            });
        }
        if profile.multiplier > BFD_MAX_MULTIPLIER {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "bfd_profiles[{index}] {:?}: multiplier must be <= {BFD_MAX_MULTIPLIER} (got {})",
                    profile.name, profile.multiplier
                ),
            });
        }
    }

    let profile_defined = |profile: &str| names.contains(profile);
    for neighbor in &config.neighbors {
        if let Some(bfd) = &neighbor.bfd
            && !profile_defined(&bfd.profile)
        {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "neighbor {:?}: bfd.profile {:?} is not defined in [[bfd_profiles]]",
                    neighbor.address, bfd.profile
                ),
            });
        }
    }
    for (group_name, group) in sorted_by_name(&config.peer_groups) {
        if let Some(bfd) = &group.bfd
            && !profile_defined(&bfd.profile)
        {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "peer_group {group_name:?}: bfd.profile {:?} is not defined in [[bfd_profiles]]",
                    bfd.profile
                ),
            });
        }
    }
    // RFC 5883 multihop needs a routable peer address: an IPv6 link-local
    // neighbor is adjacent by definition and its scope cannot be expressed on
    // the multihop socket. Checked on the *effective* (own or inherited) block
    // so a peer-group `multihop = true` cannot reach a link-local member.
    for neighbor in &config.neighbors {
        let Some(bfd) = super::neighbor_effective_bfd(neighbor, config) else {
            continue;
        };
        if bfd.multihop
            && neighbor
                .address
                .parse::<Ipv6Addr>()
                .is_ok_and(|addr| is_ipv6_link_local_addr(&addr))
        {
            return Err(ConfigError::InvalidBfd {
                reason: format!(
                    "neighbor {:?}: bfd.multihop is not supported for an IPv6 link-local neighbor (RFC 5883 needs a global peer address)",
                    neighbor.address
                ),
            });
        }
    }

    Ok(())
}

fn is_ipv6_link_local_addr(addr: &std::net::Ipv6Addr) -> bool {
    let octets = addr.octets();
    octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80
}

/// True when the normalized prefix `(network, len)` lies inside `fe80::/10`.
fn is_ipv6_link_local_prefix(network: IpAddr, len: u8) -> bool {
    len >= 10 && matches!(network, IpAddr::V6(v6) if is_ipv6_link_local_addr(&v6))
}

impl Config {
    /// Validate `[policy.conditional_advertisements]` definitions (ADR-0137):
    /// both predicate policies resolve, and the condition prefixes are a
    /// nonempty set of exact unicast prefixes.
    fn validate_conditional_advertisements(
        &self,
        store: &mut rustbgpd_policy::sets::SetStore,
    ) -> Result<(), ConfigError> {
        let mut names: Vec<&String> = self.policy.conditional_advertisements.keys().collect();
        names.sort();
        for name in names {
            let definition = &self.policy.conditional_advertisements[name];
            let invalid = |reason: String| ConfigError::InvalidPolicyEntry {
                reason: format!("conditional advertisement {name:?}: {reason}"),
            };
            if name.trim().is_empty() {
                return Err(invalid("name must not be empty".to_string()));
            }
            for (field, policy, direction) in [
                (
                    "advertise_policy",
                    Some(&definition.advertise_policy),
                    ChainDirection::Export,
                ),
                (
                    "condition_policy",
                    definition.condition_policy.as_ref(),
                    ChainDirection::Import,
                ),
            ] {
                let Some(policy) = policy else { continue };
                resolve_chain_with_store(
                    std::slice::from_ref(policy),
                    &self.policy.definitions,
                    &self.policy.rpol,
                    &self.policy.dataset_bindings,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                    direction,
                    self.global.asn,
                    store,
                )
                .map_err(|error| match error {
                    ConfigError::UndefinedPolicy { name: policy, .. } => {
                        ConfigError::UndefinedPolicy {
                            name: policy,
                            context: format!("policy.conditional_advertisements.{name}.{field}"),
                        }
                    }
                    other => other,
                })?;
            }
            if definition.condition_prefixes.is_empty() {
                return Err(invalid("condition_prefixes must not be empty".to_string()));
            }
            let mut seen = HashSet::new();
            for entry in &definition.condition_prefixes {
                let parsed = parse_condition_prefix(entry).map_err(invalid)?;
                if !seen.insert((parsed.prefix, parsed.ge, parsed.le)) {
                    return Err(invalid(format!(
                        "condition prefix {parsed} is listed more than once"
                    )));
                }
            }
            if definition.settle_time > super::schema::MAX_CONDITIONAL_ADVERTISEMENT_SETTLE_TIME {
                return Err(invalid(format!(
                    "settle_time = {} exceeds maximum {}",
                    definition.settle_time,
                    super::schema::MAX_CONDITIONAL_ADVERTISEMENT_SETTLE_TIME
                )));
            }
        }
        Ok(())
    }

    /// Validate one static neighbor's or peer group's conditional-advertisement
    /// attachments: every name is defined and attached once. `owner` is the
    /// neighbor address or `peer_group.<name>`.
    fn validate_conditional_advertisement_attachments(
        &self,
        owner: &str,
        names: &[String],
    ) -> Result<(), ConfigError> {
        let mut seen = HashSet::new();
        for name in names {
            let reason = if !self.policy.conditional_advertisements.contains_key(name) {
                format!("undefined conditional advertisement {name:?}")
            } else if !seen.insert(name) {
                format!("conditional advertisement {name:?} is attached more than once")
            } else {
                continue;
            };
            return Err(ConfigError::InvalidNeighborConfig {
                address: owner.to_string(),
                field: "conditional_advertisements".to_string(),
                reason,
            });
        }
        Ok(())
    }
}

/// Parse one condition entry: an exact unicast prefix with optional
/// prefix-list `ge`/`le` bounds, which must satisfy `len <= ge <= le <= max`.
pub(super) fn parse_condition_prefix(
    entry: &super::schema::ConditionPrefixConfig,
) -> Result<rustbgpd_policy::sets::PrefixSetEntry, String> {
    let (addr, len) = parse_exact_unicast_prefix(&entry.prefix)
        .map_err(|reason| format!("condition {reason}"))?;
    let (prefix, max) = match addr {
        IpAddr::V4(addr) => (
            rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(addr, len)),
            32,
        ),
        IpAddr::V6(addr) => (
            rustbgpd_wire::Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, len)),
            128,
        ),
    };
    rustbgpd_policy::sets::check_length_bounds(len, max, entry.ge, entry.le)
        .map_err(|reason| format!("condition prefix {:?}: {reason}", entry.prefix))?;
    Ok(rustbgpd_policy::sets::PrefixSetEntry {
        prefix,
        ge: entry.ge,
        le: entry.le,
    })
}

/// Parse an exact unicast prefix (`addr/len` with no host bits set), returning
/// its canonical key.
pub(super) fn parse_exact_unicast_prefix(prefix: &str) -> Result<(IpAddr, u8), String> {
    let (addr, len) = prefix
        .split_once('/')
        .ok_or_else(|| format!("prefix {prefix:?} is not in CIDR notation"))?;
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| format!("prefix {prefix:?} has an invalid address"))?;
    let len: u8 = len
        .parse()
        .map_err(|_| format!("prefix {prefix:?} has an invalid length"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if len > max {
        return Err(format!("prefix {prefix:?} length exceeds {max}"));
    }
    let key = effective_prefix(addr, len);
    if key.0 != addr {
        return Err(format!(
            "prefix {prefix:?} has host bits set; use {}/{len}",
            key.0
        ));
    }
    Ok(key)
}

/// `fe80::1%eth0 and fe80::1%eth1`: the neighbors of a same-address group.
fn same_address_names(group: &[&Neighbor]) -> String {
    group
        .iter()
        .map(|neighbor| {
            format!(
                "{}%{}",
                neighbor.address,
                neighbor.interface.as_deref().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join(" and ")
}

#[cfg(test)]
pub(crate) mod credential_read_probe {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::mpsc::{Receiver, Sender};

    struct Probe {
        path: PathBuf,
        entered: Sender<&'static str>,
        release: Receiver<()>,
    }

    thread_local! {
        static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
    }

    pub(crate) fn arm(path: PathBuf, entered: Sender<&'static str>, release: Receiver<()>) {
        PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Probe {
                path,
                entered,
                release,
            });
        });
    }

    pub(in crate::config) fn hold(path: &str) {
        PROBE.with(|probe| {
            let mut probe = probe.borrow_mut();
            if probe
                .as_ref()
                .is_some_and(|probe| probe.path == std::path::Path::new(path))
            {
                let probe = probe.take().unwrap();
                probe.entered.send("credential_read").unwrap();
                probe.release.recv().unwrap();
            }
        });
    }
}

#[cfg(test)]
mod credential_buffer_tests {
    use super::*;

    #[test]
    fn validation_retains_zeroizing_buffers_through_parse_errors() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"private material").unwrap();
        let path = file.path().to_str().unwrap();
        let bytes: zeroize::Zeroizing<Vec<u8>> = read_grpc_credential_file(
            path,
            "private key",
            rustbgpd_api::credential_file::CredentialKind::Secret,
        )
        .unwrap();
        assert_eq!(bytes.as_slice(), b"private material");
        assert!(validate_grpc_pem_file(path, "private key", PemKind::PrivateKey, true).is_err());
        std::fs::write(file.path(), [0xff]).unwrap();
        assert!(validate_grpc_token_file(Some(path), "token", true).is_err());
        file.as_file()
            .set_len(rustbgpd_api::credential_file::MAX_CREDENTIAL_FILE_BYTES + 1)
            .unwrap();
        assert!(
            read_grpc_credential_file(
                path,
                "private key",
                rustbgpd_api::credential_file::CredentialKind::Secret
            )
            .is_err()
        );
    }
}
