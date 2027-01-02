use serde::Serialize;

use std::borrow::Cow;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::CliError;
use crate::proto;
use owo_colors::{OwoColorize, Stream::Stdout};

/// Escape control characters so operator text taken from a policy file or a
/// neighbor cannot inject terminal control sequences into printed output.
pub(crate) fn escape_controls(value: &str) -> Cow<'_, str> {
    if !value.chars().any(char::is_control) {
        return Cow::Borrowed(value);
    }
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    Cow::Owned(escaped)
}

/// Encode retained wire bytes without changing their order or contents.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Shared VPN/EVPN inspection JSON; raw bytes remain authoritative.
pub(crate) fn prefix_sid_json(view: &proto::PrefixSidView) -> serde_json::Value {
    let services: Vec<_> = view
        .services
        .iter()
        .map(|service| {
            let sids: Vec<_> = service
                .sids
                .iter()
                .map(|sid| {
                    let structures: Vec<_> = sid
                        .structures
                        .iter()
                        .map(|structure| {
                            serde_json::json!({
                                "locator_block_length": structure.locator_block_length,
                                "locator_node_length": structure.locator_node_length,
                                "function_length": structure.function_length,
                                "argument_length": structure.argument_length,
                                "transposition_length": structure.transposition_length,
                                "transposition_offset": structure.transposition_offset,
                            })
                        })
                        .collect();
                    let mut value = serde_json::json!({
                        "sid_value": sid.sid_value,
                        "endpoint_behavior": sid.endpoint_behavior,
                        "flags": sid.flags,
                        "structures": structures,
                    });
                    if let Some(reconstructed) = &sid.reconstructed_sid {
                        value["reconstructed_sid"] = serde_json::json!(reconstructed);
                    }
                    value
                })
                .collect();
            serde_json::json!({ "tlv_type": service.tlv_type, "sids": sids })
        })
        .collect();
    let mut value = serde_json::json!({
        "raw_value": hex_lower(&view.raw_value),
        "flags": view.flags,
        "services": services,
    });
    if !view.decode_error.is_empty() {
        value["decode_error"] = serde_json::json!(view.decode_error);
    }
    value
}

/// Summarize advertised values; JSON also includes the complete raw attribute.
pub(crate) fn prefix_sid_summary(view: &proto::PrefixSidView) -> String {
    let mut parts = vec![format!("prefix-sid flags={:#04x}", view.flags)];
    if !view.decode_error.is_empty() {
        parts.push(format!("decode-error={}", view.decode_error));
    }
    for service in &view.services {
        parts.push(format!("tlv={}", service.tlv_type));
        for sid in &service.sids {
            parts.push(format!(
                "sid-value={} behavior={} sid-flags={:#04x}",
                sid.sid_value, sid.endpoint_behavior, sid.flags
            ));
            if let Some(reconstructed) = &sid.reconstructed_sid {
                parts.push(format!("reconstructed-sid={reconstructed}"));
            }
            for structure in &sid.structures {
                parts.push(format!(
                    "structure={}/{}/{}/{}/{}/{}",
                    structure.locator_block_length,
                    structure.locator_node_length,
                    structure.function_length,
                    structure.argument_length,
                    structure.transposition_length,
                    structure.transposition_offset,
                ));
            }
        }
    }
    parts.join(" ")
}

/// Format seconds as a human-readable uptime.
///
/// - >= 7 days: "7d 3h"
/// - >= 1 day: "1d 4h 12m"
/// - < 1 day: "01:23:45"
pub fn format_duration(seconds: u64) -> String {
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let mins = (seconds % 3600) / 60;
    let secs = seconds % 60;

    if days >= 7 {
        format!("{days}d {hours}h")
    } else if days >= 1 {
        format!("{days}d {hours}h {mins}m")
    } else {
        format!("{hours:02}:{mins:02}:{secs:02}")
    }
}

/// Format an AS path from a list of ASNs.
pub fn format_as_path(as_path: &[u32]) -> String {
    if as_path.is_empty() {
        return String::new();
    }
    as_path
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

pub use rustbgpctl::community::format as format_community;

/// Format origin code: 0=igp, 1=egp, 2=incomplete.
pub fn format_origin(origin: u32) -> &'static str {
    match origin {
        0 => "igp",
        1 => "egp",
        2 => "incomplete",
        _ => "?",
    }
}

/// Format session state enum to string.
pub fn format_state(state: i32) -> &'static str {
    match state {
        1 => "Idle",
        2 => "Connect",
        3 => "Active",
        4 => "OpenSent",
        5 => "OpenConfirm",
        6 => "Established",
        _ => "Unknown",
    }
}

/// Format session state, surfacing `Stale` when the daemon couldn't read
/// fresh state from the peer session task (e.g. session actor parked
/// under load — the bounded `query_state_timeout` returned `None`).
///
/// `stale=true` overrides the state value because a stalled session's
/// `state` field is a placeholder `Idle` rather than an authoritative
/// reading; reporting it raw would misclassify a hung-but-alive session
/// as cleanly torn down.
pub fn format_state_with_stale(state: i32, stale: bool) -> &'static str {
    if stale { "Stale" } else { format_state(state) }
}

/// Return colored session state string.
pub fn colored_state(state: i32) -> String {
    let label = format_state(state);
    match state {
        6 => format!("{}", label.if_supports_color(Stdout, |s| s.green())),
        2 | 4 | 5 => format!("{}", label.if_supports_color(Stdout, |s| s.yellow())),
        _ => format!("{}", label.if_supports_color(Stdout, |s| s.red())),
    }
}

/// Colored variant of [`format_state_with_stale`]. Stale renders in
/// red+bold so it's visually distinct from a healthy `Idle`.
pub fn colored_state_with_stale(state: i32, stale: bool) -> String {
    if stale {
        format!("{}", "Stale".if_supports_color(Stdout, |s| s.red()))
    } else {
        colored_state(state)
    }
}

/// Return colored best-path marker.
pub fn colored_best_marker(best: bool) -> String {
    if best {
        format!("{}", "*>".if_supports_color(Stdout, |s| s.green()))
    } else {
        "  ".to_string()
    }
}

/// Return colored health string.
pub fn colored_health(healthy: bool) -> String {
    if healthy {
        format!("{}", "healthy".if_supports_color(Stdout, |s| s.green()))
    } else {
        format!("{}", "unhealthy".if_supports_color(Stdout, |s| s.red()))
    }
}

/// Return colored event type string.
pub fn colored_event_type(event_type: &str) -> String {
    match event_type {
        "added" | "best_changed" | "established" | "peer_enabled" => {
            format!("{}", event_type.if_supports_color(Stdout, |s| s.green()))
        }
        "withdrawn" | "lost" | "peer_disabled" => {
            format!("{}", event_type.if_supports_color(Stdout, |s| s.red()))
        }
        "state_changed" => format!("{}", event_type.if_supports_color(Stdout, |s| s.yellow())),
        _ => event_type.to_string(),
    }
}

/// Canonical families accepted by unicast-only commands.
pub const UNICAST_FAMILIES: &[&str] = &["ipv4_unicast", "ipv6_unicast"];
/// Canonical VPN families accepted by `rib vpn`.
pub const VPN_FAMILIES: &[&str] = &["l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"];
/// Canonical labeled-unicast families accepted by `rib labeled`.
pub const LABELED_FAMILIES: &[&str] = &["ipv4_labeled_unicast", "ipv6_labeled_unicast"];
/// Canonical BGP-LS families accepted by `rib bgpls`.
pub const BGPLS_FAMILIES: &[&str] = &["linkstate", "linkstate_vpn"];
/// Canonical FlowSpec families accepted by `flowspec`.
pub const FLOWSPEC_FAMILIES: &[&str] = &[
    "ipv4_flowspec",
    "ipv6_flowspec",
    "l3vpn_ipv4_flowspec",
    "l3vpn_ipv6_flowspec",
];
/// Alternative spellings accepted for a canonical family label.
pub const FAMILY_ALIASES: &[(&str, &str)] = &[
    ("ipv4", "ipv4_unicast"),
    ("ipv6", "ipv6_unicast"),
    ("vpnv4", "l3vpn_ipv4_unicast"),
    ("vpn_ipv4", "l3vpn_ipv4_unicast"),
    ("vpnv6", "l3vpn_ipv6_unicast"),
    ("vpn_ipv6", "l3vpn_ipv6_unicast"),
    ("labeled-v4", "ipv4_labeled_unicast"),
    ("labeled-ipv4", "ipv4_labeled_unicast"),
    ("labeled-v6", "ipv6_labeled_unicast"),
    ("labeled-ipv6", "ipv6_labeled_unicast"),
    ("bgpls", "linkstate"),
    ("bgp_ls", "linkstate"),
    ("bgpls_vpn", "linkstate_vpn"),
    ("bgp_ls_vpn", "linkstate_vpn"),
    ("evpn", "l2vpn_evpn"),
];

/// Resolve one `--family` spelling, canonical or alias, to its configured label.
pub fn canonical_family(family: &str) -> Option<&'static str> {
    if let Some(&(label, _, _)) = rustbgpd_wire::CONFIGURED_FAMILIES
        .iter()
        .find(|(label, _, _)| *label == family)
    {
        return Some(label);
    }
    FAMILY_ALIASES
        .iter()
        .find(|(alias, _)| *alias == family)
        .map(|(_, canonical)| *canonical)
}

fn family_from_canonical(canonical: &str) -> Option<i32> {
    use proto::AddressFamily as Family;
    let family = match canonical {
        "ipv4_unicast" => Family::Ipv4Unicast,
        "ipv6_unicast" => Family::Ipv6Unicast,
        "ipv4_flowspec" => Family::Ipv4Flowspec,
        "ipv6_flowspec" => Family::Ipv6Flowspec,
        "l3vpn_ipv4_flowspec" => Family::L3vpnIpv4Flowspec,
        "l3vpn_ipv6_flowspec" => Family::L3vpnIpv6Flowspec,
        "l2vpn_evpn" => Family::L2vpnEvpn,
        "linkstate" => Family::BgpLs,
        "linkstate_vpn" => Family::BgpLsVpn,
        "l3vpn_ipv4_unicast" => Family::L3vpnIpv4Unicast,
        "l3vpn_ipv6_unicast" => Family::L3vpnIpv6Unicast,
        "ipv4_labeled_unicast" => Family::Ipv4LabeledUnicast,
        "ipv6_labeled_unicast" => Family::Ipv6LabeledUnicast,
        "rtc" => Family::Ipv4RtConstrain,
        _ => return None,
    };
    Some(family as i32)
}

/// Map an address family name or alias to its proto enum value.
pub fn parse_family(family: &str) -> Option<i32> {
    canonical_family(family).and_then(family_from_canonical)
}

/// Accepted names for an error message; an empty `accepted` means every family.
pub fn accepted_family_names(accepted: &[&str]) -> String {
    let labels: Vec<&str> = if accepted.is_empty() {
        rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|(label, _, _)| *label)
            .collect()
    } else {
        accepted.to_vec()
    };
    labels
        .iter()
        .map(|label| {
            let aliases: Vec<&str> = FAMILY_ALIASES
                .iter()
                .filter(|(_, canonical)| canonical == label)
                .map(|(alias, _)| *alias)
                .collect();
            if aliases.is_empty() {
                (*label).to_string()
            } else {
                format!("{label} ({})", aliases.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// One family-name error for every command: it names the accepted spellings.
pub fn unknown_family_error(raw: &str, accepted: &[&str]) -> CliError {
    let problem = match canonical_family(raw) {
        Some(_) => "unsupported",
        None => "unknown",
    };
    CliError::Argument(format!(
        "{problem} address family: {raw}; expected one of: {}",
        accepted_family_names(accepted)
    ))
}

/// Resolve a family option within the command's accepted canonical families.
pub(crate) fn family_filter(raw: &str, accepted: &[&str]) -> Result<&'static str, CliError> {
    match canonical_family(raw) {
        Some(canonical) if accepted.is_empty() || accepted.contains(&canonical) => Ok(canonical),
        _ => Err(unknown_family_error(raw, accepted)),
    }
}

/// Resolve a family option to its proto enum within the accepted families.
pub fn parse_family_in(raw: &str, accepted: &[&str]) -> Result<i32, CliError> {
    let canonical = family_filter(raw, accepted)?;
    family_from_canonical(canonical).ok_or_else(|| unknown_family_error(raw, accepted))
}

/// Format an `AddressFamily` enum value as its canonical configuration label.
///
/// The match is exhaustive so a new enum value cannot fall through to
/// `"unknown"`; only `UNSPECIFIED` and values this client does not know do.
pub fn format_family(afi_safi: i32) -> &'static str {
    use proto::AddressFamily as Family;
    match Family::try_from(afi_safi) {
        Ok(Family::Ipv4Unicast) => "ipv4_unicast",
        Ok(Family::Ipv6Unicast) => "ipv6_unicast",
        Ok(Family::Ipv4Flowspec) => "ipv4_flowspec",
        Ok(Family::Ipv6Flowspec) => "ipv6_flowspec",
        Ok(Family::L3vpnIpv4Flowspec) => "l3vpn_ipv4_flowspec",
        Ok(Family::L3vpnIpv6Flowspec) => "l3vpn_ipv6_flowspec",
        Ok(Family::L2vpnEvpn) => "l2vpn_evpn",
        Ok(Family::BgpLs) => "linkstate",
        Ok(Family::BgpLsVpn) => "linkstate_vpn",
        Ok(Family::L3vpnIpv4Unicast) => "l3vpn_ipv4_unicast",
        Ok(Family::L3vpnIpv6Unicast) => "l3vpn_ipv6_unicast",
        Ok(Family::Ipv4LabeledUnicast) => "ipv4_labeled_unicast",
        Ok(Family::Ipv6LabeledUnicast) => "ipv6_labeled_unicast",
        Ok(Family::Ipv4RtConstrain) => "rtc",
        Ok(Family::Unspecified) | Err(_) => "unknown",
    }
}

/// Format event severity enum value to string.
pub fn format_severity(severity: i32) -> &'static str {
    match severity {
        1 => "info",
        2 => "warning",
        3 => "error",
        _ => "unknown",
    }
}

// -- JSON output structs --

#[derive(Serialize)]
pub struct JsonGlobal {
    pub asn: u32,
    pub router_id: String,
    pub listen_port: u32,
    pub tcp_ao_support: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tcp_ao_detail: String,
}

#[derive(Serialize)]
pub struct JsonNeighbor {
    pub address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interface: String,
    /// Absent in the global table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_asn_mode: Option<String>,
    pub remote_asn: u32,
    /// `numeric`, `external` or `internal`; `remote_asn` is 0 unless numeric.
    pub remote_asn_mode: &'static str,
    /// Interface-only neighbor: the bound IPv6 link-local address. Omitted
    /// until bound and for every other neighbor.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub learned_peer_address: String,
    /// Interface-only neighbor discovery state; omitted for other neighbors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_state: Option<&'static str>,
    pub state: String,
    /// Administrative state: `enabled`, `operator_disabled`,
    /// `config_admin_down`, `max_prefix_latched` or `session_crash_latched`.
    /// While held down, `state` is `Idle` and `last_error` is the failure
    /// from before the hold (the latch message for the two latches).
    /// Omitted from a daemon that does not report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_state: Option<&'static str>,
    /// True when the daemon couldn't read fresh state from the peer
    /// session task — `state` is a placeholder Idle rather than an
    /// authoritative reading. Omitted from JSON when false to keep
    /// healthy-state output uncluttered.
    #[serde(skip_serializing_if = "is_false")]
    pub stale: bool,
    /// True while an Established peer is persistently failing to drain its
    /// outbound queue. Omitted when false to keep healthy fleet output terse.
    #[serde(skip_serializing_if = "is_false")]
    pub slow_peer: bool,
    pub uptime_seconds: u64,
    pub prefixes_received: u64,
    pub prefixes_sent: Option<u64>,
    pub rib_status: &'static str,
    /// `prefixes_sent` is the update group's desired count while a grouped
    /// member awaits outbound resync. Omitted while false.
    #[serde(skip_serializing_if = "is_false")]
    pub prefixes_sent_pending: bool,
    /// Total BGP messages received/sent, all types (daemon-lifetime;
    /// persists across session flaps, includes KEEPALIVEs).
    pub messages_received: u64,
    pub messages_sent: u64,
    pub flap_count: u64,
    pub last_error: String,
    /// When `last_error` was recorded, Unix epoch milliseconds. Omitted when
    /// unknown (no error, a daemon-owned latch message, or an older daemon).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error_unix_ms: Option<i64>,
    pub is_dynamic: bool,
    /// `Some(true)` on a row for an address with no neighbor-inventory entry
    /// whose GR/LLGR stale routes the RIB still retains (a down dynamic
    /// neighbor). Omitted on ordinary rows and from older daemons.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_dynamic_range: Option<JsonAcceptedDynamicRange>,
    pub route_reflector_client: bool,
    pub description: String,
    /// GR/LLGR helper retention, one row per family still holding stale
    /// routes; same shape as the detail view.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gr_retention: Vec<JsonGrRetentionFamily>,
    /// `None` means the daemon predates retention exposure; `Some(true)`
    /// with no rows means nothing is retained.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gr_retention_available: Option<bool>,
}

#[derive(Serialize)]
pub struct JsonAcceptedDynamicRange {
    pub prefix: String,
    pub peer_group: String,
}

pub fn json_accepted_dynamic_range(
    range: Option<&proto::AcceptedDynamicNeighborRange>,
) -> Option<JsonAcceptedDynamicRange> {
    range.map(|range| JsonAcceptedDynamicRange {
        prefix: range.prefix.clone(),
        peer_group: range.peer_group.clone(),
    })
}

/// Describe whether a live peer was statically configured or dynamically
/// accepted. A dynamic peer always carries its accepted range; a row without
/// one renders as plain `dynamic`.
pub fn neighbor_source_label(neighbor: &proto::NeighborState) -> String {
    if neighbor.retention_only == Some(true) {
        "retention only (no session or configuration)".to_string()
    } else if !neighbor.is_dynamic {
        "static".to_string()
    } else if let Some(range) = neighbor.accepted_dynamic_range.as_ref() {
        format!("dynamic ({}, group {})", range.prefix, range.peer_group)
    } else {
        "dynamic".to_string()
    }
}

#[derive(Debug, Serialize)]
pub struct JsonFamilyRouteCount {
    pub family: String,
    pub count: u64,
}

#[derive(Serialize)]
pub struct JsonNeighborDetail {
    pub address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interface: String,
    /// Absent in the global table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_asn_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_own_as: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_override: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_retry_time: Option<u32>,
    pub remote_asn: u32,
    /// See [`JsonNeighbor::remote_asn_mode`].
    pub remote_asn_mode: &'static str,
    /// See [`JsonNeighbor::learned_peer_address`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub learned_peer_address: String,
    /// See [`JsonNeighbor::discovery_state`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_state: Option<&'static str>,
    pub state: String,
    /// See [`JsonNeighbor::admin_state`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_state: Option<&'static str>,
    /// See [`JsonNeighbor::stale`].
    #[serde(skip_serializing_if = "is_false")]
    pub stale: bool,
    /// Slow-peer flag: alive but persistently not draining its
    /// outbound queue (LAN-470). Omitted while false.
    #[serde(skip_serializing_if = "is_false")]
    pub slow_peer: bool,
    /// Local desired RFC 8326 advertisement state. `None` means the daemon is
    /// too old to expose it, not that the intent is disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graceful_shutdown_advertise_intent: Option<bool>,
    pub uptime_seconds: u64,
    /// Seconds until the next automatic reconnect attempt. `None` means the
    /// daemon predates this field or no deferred reconnect is pending.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconnect_in_seconds: Option<u64>,
    pub prefixes_received: u64,
    pub prefixes_received_ipv4: u64,
    pub prefixes_received_ipv6: u64,
    pub prefixes_sent: Option<u64>,
    pub rib_status: &'static str,
    /// `Some(true)` while `prefixes_sent` is the update group's desired
    /// count for a member awaiting outbound resync, not the routes the peer
    /// is known to hold. `None` means an older daemon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefixes_sent_pending: Option<bool>,
    /// Routes sent per family that has any; `prefixes_sent` is the unicast sum.
    /// Omitted when there are none and by an older daemon.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prefixes_sent_by_family: Vec<JsonFamilyRouteCount>,
    /// Route target memberships received. Omitted unless the session
    /// negotiated `rtc`, and by an older daemon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtc_memberships_received: Option<u64>,
    /// The peer missed outbound delivery and waits for a full export resync.
    /// `None` means an older daemon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_resync_pending: Option<bool>,
    /// Seconds the current outbound resync has been pending.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_dirty_seconds: Option<u64>,
    /// Update-group recovery fallback cause for the current session:
    /// `peer_limit`, `daemon_limit`, `allocation_failure` or `missing_proof`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub update_group_recovery_fallback: String,
    pub updates_received: u64,
    pub updates_sent: u64,
    pub notifications_received: u64,
    pub notifications_sent: u64,
    /// See [`JsonNeighbor::messages_received`].
    pub messages_received: u64,
    pub messages_sent: u64,
    pub flap_count: u64,
    pub last_error: String,
    /// When `last_error` was recorded, Unix epoch milliseconds. Omitted when
    /// unknown (no error, a daemon-owned latch message, or an older daemon).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error_unix_ms: Option<i64>,
    pub is_dynamic: bool,
    /// `Some(true)` on a row for an address with no neighbor-inventory entry
    /// whose GR/LLGR stale routes the RIB still retains (a down dynamic
    /// neighbor). Omitted on ordinary rows and from older daemons.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_dynamic_range: Option<JsonAcceptedDynamicRange>,
    pub max_prefix_action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_prefix_restart_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_prefix_restart_remaining_millis: Option<u64>,
    pub authentication: String,
    pub tcp_ao_health: String,
    pub tcp_ao_desired_generation: u64,
    pub tcp_ao_applied_generation: u64,
    pub tcp_ao_rotation_phase: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tcp_ao_rotation_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ao: Option<JsonTcpAoState>,
    pub description: String,
    pub hold_time: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_hold_time: Option<u32>,
    /// Effective RFC 9687 send hold time in seconds (0 = disabled).
    pub send_hold_time: u32,
    pub families: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required_families: Vec<String>,
    /// Effective inbound path-attribute discard list. Empty is omitted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub discard_path_attributes: Vec<u32>,
    /// Presence distinguishes an older daemon from a current daemon that has
    /// no Established-session negotiation snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiation_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_session: Option<JsonNegotiatedSession>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub peer_group: String,
    pub route_reflector_client: bool,
    pub route_server_client: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub per_client_best: bool,
    /// Resolved running posture. `None` means the daemon predates this
    /// projection; false booleans inside a present object remain explicit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_posture: Option<JsonEffectiveNeighborPosture>,
    /// Effective live unicast distribution mode, or `unknown` while down.
    pub distribution_mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role: String,
    pub strict_role: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remote_role: String,
    pub role_negotiated: bool,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub otc_routes_blocked: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub import_policy_routes_permitted: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub import_policy_routes_denied: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub export_policy_routes_permitted: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub export_policy_routes_denied: u64,
    pub add_path_receive: bool,
    pub add_path_send: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub add_path_send_max: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths_limits: Vec<JsonPathsLimit>,
    /// Update-group membership: `group:N` or the ungrouped reason.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub update_group: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub selection_deferral: Vec<JsonSelectionDeferralFamily>,
    /// ADR-0112 RFC 8212 explicit-policy status, reported per direction and
    /// never collapsed: `not_required`, `present`, `missing`, or `unknown`
    /// (an older daemon, or a value this client does not recognize).
    pub rfc8212_import_policy: String,
    pub rfc8212_export_policy: String,
    /// ADR-0113 outbound unicast capacity, one row per limited family.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outbound_prefix_limits: Vec<JsonOutboundPrefixLimit>,
    /// Inbound max-prefix capacity, one row per finite bound (ADR-0108
    /// amendment).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inbound_prefix_limits: Vec<JsonInboundPrefixLimit>,
    /// GR/LLGR helper retention, one row per family still holding stale
    /// routes. Present while the session is down.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gr_retention: Vec<JsonGrRetentionFamily>,
    /// `None` means the daemon predates retention exposure; `Some(true)`
    /// with no rows means nothing is retained.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gr_retention_available: Option<bool>,
}

/// Stale routes one family still holds for GR or LLGR. `phase` is
/// `gr_restart`, `gr_awaiting_eor`, or `llgr`.
#[derive(Serialize)]
pub struct JsonGrRetentionFamily {
    pub family: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_seconds: Option<u64>,
    /// Absent only when the daemon did not report it (an older daemon).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_routes: Option<u64>,
}

/// One finite inbound max-prefix bound. `reason` carries the stable
/// `inbound_prefix_limit_reached` only while the bound is blocking. `family`
/// and `stage` are the `bgp_max_prefix_*` metric labels.
#[derive(Serialize)]
pub struct JsonInboundPrefixLimit {
    pub family: String,
    pub stage: String,
    pub usage: u64,
    pub limit: u32,
    pub headroom: u32,
    pub blocking: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Serialize)]
pub struct JsonEffectiveNeighborPosture {
    pub next_hop_ownership: String,
    pub interpret_rfc1997: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_origin_validation_state: Option<bool>,
    pub rs_control_communities: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orr_vantage: Option<String>,
}

/// One unicast family's outbound prefix capacity. `usage = u64::MAX`
/// means admitted unique-prefix usage is unknown during recovery; JSON
/// retains that numeric sentinel. `limit` is absent while unlimited;
/// `headroom` is also absent when usage is unknown. `reason` carries
/// `outbound_prefix_limit_reached` only while the family is blocking.
#[derive(Serialize)]
pub struct JsonOutboundPrefixLimit {
    pub family: String,
    pub usage: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headroom: Option<u32>,
    pub blocking: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Serialize)]
pub struct JsonNegotiatedSession {
    /// The ASN the peer sent in its OPEN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_time_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_router_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub four_octet_as: Option<bool>,
    pub families: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_route_refresh: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_enhanced_route_refresh: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_extended_message: Option<bool>,
    /// Directional send-side BGP message limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_max_message_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_graceful_restart: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graceful_restart: Option<JsonNegotiatedGracefulRestart>,
}

#[derive(Serialize)]
pub struct JsonNegotiatedGracefulRestart {
    pub peer_families: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_restart_time_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_retention_time_seconds: Option<u32>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct JsonUpdateGroupComparison {
    pub primary_neighbor: String,
    pub comparison_neighbor: String,
    pub verdict: String,
    pub primary_membership: String,
    pub comparison_membership: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<String>,
}

#[derive(Serialize)]
pub struct JsonSelectionDeferralFamily {
    pub afi: u32,
    pub safi: u32,
    /// Canonical family label; absent from an older daemon.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub family: String,
    pub active: bool,
    pub waiter_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiter_session_id: Option<u64>,
    pub blocking_waiters: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub remaining_millis: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub release_reason: String,
}

#[derive(Serialize)]
pub struct JsonTcpAoState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_key_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rnext_key_id: Option<u32>,
    pub ao_required: bool,
    pub accept_icmps: bool,
    pub packets_good: u64,
    pub packets_bad: u64,
    pub packets_key_not_found: u64,
    pub packets_ao_required: u64,
    pub packets_dropped_icmp: u64,
    pub keys: Vec<JsonTcpAoKeyState>,
}

#[derive(Serialize)]
pub struct JsonTcpAoKeyState {
    pub peer_address: String,
    pub prefix_length: u32,
    pub send_id: u32,
    pub recv_id: u32,
    pub algorithm: String,
    pub is_current: bool,
    pub is_rnext: bool,
    pub preferred: bool,
    pub deprecated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf_ifindex: Option<u32>,
    pub packets_good: u64,
    pub packets_bad: u64,
}

#[derive(Serialize)]
pub struct JsonPathsLimit {
    pub family: String,
    pub configured_receive_max: u32,
    pub advertised_receive_max: u32,
    pub received_receive_max: u32,
    /// Normalized active limit: zero unlimited, finite otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_send_limit: Option<u32>,
    pub effective_send_active: bool,
}

#[cfg(test)]
#[derive(Serialize)]
pub struct JsonRoute {
    pub prefix: String,
    pub next_hop: String,
    pub as_path: Vec<u32>,
    pub local_pref: u32,
    pub med: Option<u32>,
    pub origin: String,
    pub best: bool,
    pub peer_address: String,
    pub communities: Vec<String>,
    pub extended_communities: Vec<String>,
    pub large_communities: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub path_id: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub validation_state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub aspa_state: String,
    pub received_at_epoch_seconds: u64,
}

#[derive(Serialize)]
pub struct JsonExplainReason {
    pub code: String,
    pub message: String,
}

#[derive(Serialize)]
pub struct JsonExplainModifications {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_local_pref: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_med: Option<u32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub set_next_hop: String,
    pub communities_add: Vec<String>,
    pub communities_remove: Vec<String>,
    pub extended_communities_add: Vec<String>,
    pub extended_communities_remove: Vec<String>,
    pub large_communities_add: Vec<String>,
    pub large_communities_remove: Vec<String>,
    /// Prepended ASNs, leftmost first; omitted when nothing is prepended,
    /// as the single-ASN fields it replaces were.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub as_path_prepend: Vec<u32>,
}

#[derive(Debug, Serialize)]
pub struct JsonExplainStatement {
    pub policy_index: u32,
    pub policy_name: Option<String>,
    /// `None` when the policy fell through to its default action
    /// (`default_action == true`).
    pub statement_index: Option<u32>,
    pub default_action: bool,
    pub action: String,
    pub matched_conditions: Vec<String>,
    /// Tried TOML statements that did not match, with the first failing
    /// condition and route value. Omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unmatched_statements: Vec<String>,
    /// Tried TOML statements omitted by the 32-entry cap. Omitted when zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub unmatched_statements_omitted: u32,
    pub modifications: Vec<String>,
    /// `.rpol` deciding-term name (ADR-0096); `None` for TOML statements
    /// and fallthroughs.
    pub term: Option<String>,
    /// `.rpol` per-term trace lines; empty for TOML members.
    pub term_traces: Vec<String>,
    /// `.rpol` tried terms omitted by the export 32-term bound. Omitted when zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub term_traces_omitted: u32,
}

pub(crate) fn statement_to_json(s: &proto::ImportExplainStatementStep) -> JsonExplainStatement {
    JsonExplainStatement {
        policy_index: s.policy_index,
        policy_name: (!s.policy_name.is_empty()).then(|| s.policy_name.clone()),
        statement_index: (!s.default_action).then_some(s.statement_index),
        default_action: s.default_action,
        action: s.action.clone(),
        matched_conditions: s.matched_conditions.clone(),
        unmatched_statements: s.unmatched_statements.clone(),
        unmatched_statements_omitted: s.unmatched_statements_omitted,
        modifications: s.modifications.clone(),
        term: (!s.term.is_empty()).then(|| s.term.clone()),
        term_traces: s.term_traces.clone(),
        term_traces_omitted: s.term_traces_omitted,
    }
}

#[derive(Serialize)]
pub struct JsonExplainAdvertisedRoute {
    pub decision: String,
    pub peer_address: String,
    pub prefix: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub next_hop: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub path_id: u32,
    /// Effective Add-Path send cap for this prefix and peer; absent when
    /// Add-Path send is not active.
    #[serde(skip_serializing_if = "is_zero")]
    pub add_path_send_max: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub route_peer_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub route_type: String,
    pub reasons: Vec<JsonExplainReason>,
    pub modifications: JsonExplainModifications,
    /// RFC 9107 ORR vantage; both ORR fields are absent on non-ORR
    /// explains so the pre-ORR JSON shape is unchanged.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub orr_vantage: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub orr_candidates: Vec<JsonOrrExplainCandidate>,
    /// Export gate ladder in live evaluation order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gates: Vec<JsonExportGateStep>,
    /// Prefix-level admission toward the peer when a prefix-wide gate
    /// blocks any new path for this prefix; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix_admission: Option<JsonExportGateStep>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deny_validation: Vec<String>,
    /// Update group the peer's export is staged under; absent when the
    /// peer takes the per-peer export path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_group_id: Option<u64>,
    /// True on an advertise decision when the identical route already
    /// sits in the advertised state (Adj-RIB-Out in sync, nothing
    /// re-sent). Local state only — remote acceptance is not observable.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub already_advertised: bool,
    /// Route Distinguisher for a VPN explain; absent for unicast.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rd: String,
    /// Requested Adj-RIB-In source identity; absent on legacy winner explain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<JsonRouteSourceIdentity>,
    /// Export-policy statement trace for the evaluated chain; absent when
    /// no export policy was evaluated.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<JsonExplainStatement>,
}

#[derive(Serialize)]
pub struct JsonRouteSourceIdentity {
    pub peer_address: String,
    /// Inbound RFC 7911 path identifier. Zero is retained in JSON.
    pub path_id: u32,
}

#[derive(Serialize)]
pub struct JsonExportGateStep {
    pub gate: String,
    pub code: String,
    /// `pass`, `stop`, or `not_applicable`.
    pub verdict: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct JsonOrrExplainCandidate {
    pub peer_address: String,
    /// Inbound Add-Path identity, including zero for a non-Add-Path route.
    pub path_id: u32,
    pub next_hop: String,
    /// Vantage interior cost to `next_hop`; `null` = unreachable.
    pub cost: Option<u64>,
    pub selected: bool,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
pub struct JsonHealth {
    pub healthy: bool,
    pub uptime_seconds: u64,
    pub active_peers: u32,
    pub total_routes: u32,
    /// Per-VRF best routes, or null when a table did not answer.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub vrf_routes: std::collections::BTreeMap<String, Option<u64>>,
    /// The running daemon's version; `null` from a daemon that does not
    /// report one.
    pub daemon_version: Option<String>,
    /// Why no route in `[[fib_tables]]` can be installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fib_tables_error: Option<String>,
}

#[derive(Serialize)]
pub struct JsonRouteEvent {
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub event_id: u64,
    pub event_type: String,
    pub prefix: String,
    pub peer_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub previous_peer_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_peer_address: String,
    pub afi_safi: String,
    pub timestamp: String,
    pub timestamp_unix_seconds: Option<u64>,
    #[serde(skip_serializing_if = "is_zero")]
    pub path_id: u32,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub missed_count: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Compute extra bytes added by ANSI escape codes in a colored string.
fn ansi_overhead(colored: &str, plain_len: usize) -> usize {
    colored.len().saturating_sub(plain_len)
}

/// `remote_asn` as configured: the number, `external` or `internal`.
pub(crate) fn remote_asn_label(config: &proto::NeighborConfig) -> String {
    match proto::RemoteAsnMode::try_from(config.remote_asn_mode) {
        Ok(proto::RemoteAsnMode::External) => "external".to_string(),
        Ok(proto::RemoteAsnMode::Internal) => "internal".to_string(),
        _ => config.remote_asn.to_string(),
    }
}

/// `remote_asn` as configured, with the session's AS beside a mode that is
/// not that number: `external (session 65009)`. `None` without a config.
pub(crate) fn remote_asn_with_session(n: &proto::NeighborState) -> Option<String> {
    let remote_asn = remote_asn_label(n.config.as_ref()?);
    let negotiated = n
        .negotiated_session
        .as_ref()
        .and_then(|negotiated| negotiated.remote_asn)
        .filter(|asn| remote_asn != asn.to_string());
    Some(match negotiated {
        Some(asn) => format!("{remote_asn} (session {asn})"),
        None => remote_asn,
    })
}

/// `numeric`, `external` or `internal`, for JSON.
pub(crate) fn remote_asn_mode_label(config: Option<&proto::NeighborConfig>) -> &'static str {
    match config.map(|c| proto::RemoteAsnMode::try_from(c.remote_asn_mode)) {
        Some(Ok(proto::RemoteAsnMode::External)) => "external",
        Some(Ok(proto::RemoteAsnMode::Internal)) => "internal",
        _ => "numeric",
    }
}

/// Interface-only discovery state for JSON and detail views; `None` for
/// every other neighbor.
pub(crate) fn discovery_state_label(n: &proto::NeighborState) -> Option<&'static str> {
    match proto::NeighborDiscoveryState::try_from(n.discovery_state) {
        Ok(proto::NeighborDiscoveryState::InterfaceMissing) => Some("interface_missing"),
        Ok(proto::NeighborDiscoveryState::LinkDown) => Some("link_down"),
        Ok(proto::NeighborDiscoveryState::AwaitingDiscovery) => Some("awaiting_discovery"),
        Ok(proto::NeighborDiscoveryState::Bound) => Some("bound"),
        _ => None,
    }
}

/// Administrative state for JSON; `None` from a daemon that does not report it.
pub(crate) fn admin_state_label(n: &proto::NeighborState) -> Option<&'static str> {
    match proto::NeighborAdminState::try_from(n.admin_state) {
        Ok(proto::NeighborAdminState::Enabled) => Some("enabled"),
        Ok(proto::NeighborAdminState::OperatorDisabled) => Some("operator_disabled"),
        Ok(proto::NeighborAdminState::ConfigAdminDown) => Some("config_admin_down"),
        Ok(proto::NeighborAdminState::MaxPrefixLatched) => Some("max_prefix_latched"),
        Ok(proto::NeighborAdminState::SessionCrashLatched) => Some("session_crash_latched"),
        _ => None,
    }
}

/// The detail view's description of an administrative hold-down; `None`
/// while enabled or from an older daemon.
pub(crate) fn admin_down_detail(n: &proto::NeighborState) -> Option<&'static str> {
    match proto::NeighborAdminState::try_from(n.admin_state) {
        Ok(proto::NeighborAdminState::OperatorDisabled) => Some("disabled by operator"),
        Ok(proto::NeighborAdminState::ConfigAdminDown) => Some("disabled by config admin_down"),
        Ok(proto::NeighborAdminState::MaxPrefixLatched) => {
            Some("latched down after max-prefix shutdown")
        }
        Ok(proto::NeighborAdminState::SessionCrashLatched) => {
            Some("latched down after repeated session task crashes")
        }
        _ => None,
    }
}

/// The session state for human output, with `(Admin)`, `(PfxCt)` or
/// `(Crash)` when the daemon holds the neighbor down, so it does not read as
/// an Idle session the daemon will start. Mark a retained-only row as
/// having no live session. A stale row keeps its `Stale`.
pub(crate) fn neighbor_state_label(n: &proto::NeighborState) -> String {
    let state = format_state_with_stale(n.state, n.stale);
    match neighbor_state_suffix(n) {
        Some(suffix) => format!("{state} ({suffix})"),
        None => state.to_string(),
    }
}

/// Colored variant of [`neighbor_state_label`].
pub(crate) fn colored_neighbor_state(n: &proto::NeighborState) -> String {
    let state = colored_state_with_stale(n.state, n.stale);
    match neighbor_state_suffix(n) {
        Some(suffix) => format!("{state} ({suffix})"),
        None => state,
    }
}

fn neighbor_state_suffix(n: &proto::NeighborState) -> Option<&'static str> {
    if n.stale {
        return None;
    }
    if n.retention_only == Some(true) {
        return Some("retention only");
    }
    match proto::NeighborAdminState::try_from(n.admin_state) {
        Ok(
            proto::NeighborAdminState::OperatorDisabled
            | proto::NeighborAdminState::ConfigAdminDown,
        ) => Some("Admin"),
        Ok(proto::NeighborAdminState::MaxPrefixLatched) => Some("PfxCt"),
        Ok(proto::NeighborAdminState::SessionCrashLatched) => Some("Crash"),
        _ => None,
    }
}

/// The neighbor's identity for tables: the address (scoped as
/// `fe80::1%eth0` for a link-local neighbor), or for an interface-only
/// neighbor its interface and learned address, `swp1 (fe80::2)` or
/// `swp1 (-)` until one is bound.
pub(crate) fn neighbor_identity(n: &proto::NeighborState) -> String {
    let Some(c) = n.config.as_ref() else {
        return String::new();
    };
    if c.address.is_empty() && !c.interface.is_empty() {
        let learned = if n.learned_peer_address.is_empty() {
            "-"
        } else {
            n.learned_peer_address.as_str()
        };
        format!("{} ({learned})", c.interface)
    } else if c.interface.is_empty() {
        c.address.clone()
    } else {
        format!("{}%{}", c.address, c.interface)
    }
}

/// Print neighbor table with dynamic column widths and colored state.
/// `wide` appends the captured peer source, classic operator columns
/// (MsgRcvd, MsgSent, Flaps, RRC), a compact slow-peer marker, and the
/// received prefix count (or `-`) as the last column.
pub(crate) fn write_neighbor_table<W: Write + ?Sized>(
    writer: &mut W,
    neighbors: &[proto::NeighborState],
    wide: bool,
) -> Result<(), CliError> {
    let rendered = render_neighbor_table(neighbors, wide);
    write_bytes(writer, rendered.as_bytes())
}

/// Terminal columns `text` takes; a CJK character takes two.
fn display_width(text: &str) -> usize {
    ratatui::text::Span::raw(text).width()
}

/// Longest description shown in the neighbor table; JSON keeps the full text.
const NEIGHBOR_DESCRIPTION_WIDTH: usize = 32;

/// Cut text to at most `max_width` terminal columns, ending in `...` when cut.
fn truncate_display(text: &str, max_width: usize) -> String {
    if display_width(text) <= max_width {
        return text.to_string();
    }
    let budget = max_width.saturating_sub(3);
    let mut out = String::new();
    let mut width = 0;
    for character in text.chars() {
        let char_width = ratatui::text::Span::raw(character.to_string()).width();
        if width + char_width > budget {
            break;
        }
        out.push(character);
        width += char_width;
    }
    out.push_str("...");
    out
}

fn render_neighbor_table(neighbors: &[proto::NeighborState], wide: bool) -> String {
    use std::fmt::Write as _;

    // Compute column data and max widths
    struct Row {
        addr: String,
        vrf: String,
        asn: String,
        state_plain: String,
        state_colored: String,
        uptime: String,
        rx: String,
        tx: String,
        desc: String,
        // Wide-only extras (empty when `wide` is false).
        msg_rcvd: String,
        msg_sent: String,
        flaps: String,
        rrc: String,
        slow: String,
        source: String,
        pfxrcd: String,
    }

    let rows: Vec<Row> = neighbors
        .iter()
        .map(|n| {
            let cfg = n.config.as_ref();
            let (msg_rcvd, msg_sent, flaps, rrc, slow, pfxrcd) = if wide {
                // Received prefix count only; the State column already names
                // the session state, and a stale placeholder is not a count.
                let pfxrcd = if !n.stale && n.state == proto::SessionState::Established as i32 {
                    n.prefixes_received.to_string()
                } else {
                    "-".to_string()
                };
                (
                    n.messages_received.to_string(),
                    n.messages_sent.to_string(),
                    n.flap_count.to_string(),
                    if n.route_reflector_client { "*" } else { "" }.to_string(),
                    if n.slow_peer { "!" } else { "" }.to_string(),
                    pfxrcd,
                )
            } else {
                Default::default()
            };
            Row {
                addr: neighbor_identity(n),
                vrf: n.vrf().unwrap_or_default().to_string(),
                asn: cfg.map(remote_asn_label).unwrap_or_default(),
                state_plain: neighbor_state_label(n),
                state_colored: colored_neighbor_state(n),
                uptime: format_duration(n.uptime_seconds),
                rx: n.prefixes_received.to_string(),
                // A page whose RIB snapshot was unavailable has no observed
                // prefix count; `~` marks a grouped member's desired count
                // while its delivery awaits outbound resync.
                tx: match n.observed_prefixes_sent() {
                    None => "?".into(),
                    Some(count) if n.prefixes_sent_pending == Some(true) => format!("~{count}"),
                    Some(count) => count.to_string(),
                },
                desc: cfg.map_or_else(String::new, |c| {
                    truncate_display(&c.description, NEIGHBOR_DESCRIPTION_WIDTH)
                }),
                msg_rcvd,
                msg_sent,
                flaps,
                rrc,
                slow,
                source: if wide {
                    neighbor_source_label(n)
                } else {
                    String::new()
                },
                pfxrcd,
            }
        })
        .collect();

    let w_addr = rows.iter().map(|r| r.addr.len()).max().unwrap_or(0).max(8);
    let w_asn = rows.iter().map(|r| r.asn.len()).max().unwrap_or(0).max(2);
    // The VRF column, after the address, exists only when a neighbor is in one.
    let w_vrf = neighbors.iter().filter_map(|n| n.vrf()).map(str::len).max();
    let vrf_cell = |vrf: &str| match w_vrf {
        Some(width) => format!(" {vrf:<width$}", width = width.max(3)),
        None => String::new(),
    };
    let w_state = rows
        .iter()
        .map(|r| r.state_plain.len())
        .max()
        .unwrap_or(0)
        .max(5);
    let w_uptime = rows
        .iter()
        .map(|r| r.uptime.len())
        .max()
        .unwrap_or(0)
        .max(6);
    let w_rx = rows.iter().map(|r| r.rx.len()).max().unwrap_or(0).max(6);
    let w_tx = rows.iter().map(|r| r.tx.len()).max().unwrap_or(0).max(6);

    let mut out = String::new();
    if !wide {
        let _ = writeln!(
            out,
            "{:<w_addr$}{} {:<w_asn$} {:<w_state$} {:<w_uptime$} {:>w_rx$} {:>w_tx$}  Description",
            "Neighbor",
            vrf_cell("VRF"),
            "AS",
            "State",
            "Uptime",
            "Rx Pfx",
            "Tx Pfx",
        );

        for row in &rows {
            let overhead = ansi_overhead(&row.state_colored, row.state_plain.len());
            let padded_state = w_state + overhead;
            let _ = writeln!(
                out,
                "{:<w_addr$}{} {:<w_asn$} {:<padded_state$} {:<w_uptime$} {:>w_rx$} {:>w_tx$}  {}",
                row.addr,
                vrf_cell(&row.vrf),
                row.asn,
                row.state_colored,
                row.uptime,
                row.rx,
                row.tx,
                row.desc,
            );
        }
        return out;
    }

    // Wide: default columns in order, then the extras, with the received
    // prefix count last; State is never repeated there.
    let w_desc = rows
        .iter()
        .map(|r| display_width(&r.desc))
        .max()
        .unwrap_or(0)
        .max(11); // "Description"
    let w_mr = rows
        .iter()
        .map(|r| r.msg_rcvd.len())
        .max()
        .unwrap_or(0)
        .max(7); // "MsgRcvd"
    let w_ms = rows
        .iter()
        .map(|r| r.msg_sent.len())
        .max()
        .unwrap_or(0)
        .max(7); // "MsgSent"
    let w_fl = rows.iter().map(|r| r.flaps.len()).max().unwrap_or(0).max(5); // "Flaps"
    let w_source = rows
        .iter()
        .map(|r| r.source.len())
        .max()
        .unwrap_or(0)
        .max(6); // "Source"

    let _ = writeln!(
        out,
        "{:<w_addr$}{} {:<w_asn$} {:<w_state$} {:<w_uptime$} {:>w_rx$} {:>w_tx$} \
         {:<w_desc$} {:<w_source$} {:>w_mr$} {:>w_ms$} {:>w_fl$} {:<3} {:<4} PfxRcd",
        "Neighbor",
        vrf_cell("VRF"),
        "AS",
        "State",
        "Uptime",
        "Rx Pfx",
        "Tx Pfx",
        "Description",
        "Source",
        "MsgRcvd",
        "MsgSent",
        "Flaps",
        "RRC",
        "Slow",
    );

    for row in &rows {
        let overhead = ansi_overhead(&row.state_colored, row.state_plain.len());
        let padded_state = w_state + overhead;
        // `{:<width$}` pads by characters, not by terminal columns.
        let padded_desc = w_desc + row.desc.chars().count() - display_width(&row.desc);
        let _ = writeln!(
            out,
            "{:<w_addr$}{} {:<w_asn$} {:<padded_state$} {:<w_uptime$} {:>w_rx$} {:>w_tx$} \
             {:<padded_desc$} {:<w_source$} {:>w_mr$} {:>w_ms$} {:>w_fl$} {:<3} {:<4} {}",
            row.addr,
            vrf_cell(&row.vrf),
            row.asn,
            row.state_colored,
            row.uptime,
            row.rx,
            row.tx,
            row.desc,
            row.source,
            row.msg_rcvd,
            row.msg_sent,
            row.flaps,
            row.rrc,
            row.slow,
            row.pfxrcd,
        );
    }
    out
}

/// Render one MED table cell from the authoritative presence marker (LAN-313).
fn format_med(med_attr: Option<u32>) -> String {
    match med_attr {
        Some(m) => m.to_string(),
        None => "-".to_string(),
    }
}

/// Print route table with dynamic column widths and colored best marker.
pub fn print_route_table(routes: &[proto::Route], show_age: bool) -> Result<(), CliError> {
    print_text(&render_route_table_text(routes, show_age))
}

pub(crate) fn render_route_table_text(routes: &[proto::Route], show_age: bool) -> String {
    render_route_table_with_clock(routes, show_age, || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    })
}

fn render_route_table_with_clock<F>(routes: &[proto::Route], show_age: bool, clock: F) -> String
where
    F: FnOnce() -> u64,
{
    let now_epoch_seconds = if show_age { clock() } else { 0 };
    render_route_table_at(routes, show_age, now_epoch_seconds)
}

#[cfg(test)]
fn render_route_table(routes: &[proto::Route]) -> String {
    render_route_table_with_clock(routes, false, || {
        panic!("default route rendering must not read the clock")
    })
}

/// Render a route's next hop for human output. A known-down next hop from
/// `[global.next_hop_tracking]` carries a suffix; neutral and unreported
/// states stay as the bare address.
pub(crate) fn next_hop_display(
    next_hop: &str,
    unreachable: Option<bool>,
) -> std::borrow::Cow<'_, str> {
    if unreachable == Some(true) {
        std::borrow::Cow::Owned(format!("{next_hop} (unreachable)"))
    } else {
        std::borrow::Cow::Borrowed(next_hop)
    }
}

/// Render a single-character Graceful Restart / LLGR stale flag (`"L"` for
/// RFC 9494 LLGR stale, `"S"` for RFC 4724 GR stale, or `" "` when fresh),
/// colored red on TTY stdout to match the unicast route table.
pub fn format_stale_marker(stale: bool, llgr_stale: bool) -> String {
    if llgr_stale {
        format!("{}", "L".if_supports_color(Stdout, |s| s.red()))
    } else if stale {
        format!("{}", "S".if_supports_color(Stdout, |s| s.red()))
    } else {
        " ".to_string()
    }
}

fn render_route_table_at(
    routes: &[proto::Route],
    show_age: bool,
    now_epoch_seconds: u64,
) -> String {
    use std::fmt::Write as _;

    struct Row<'a> {
        marker_colored: String,
        marker_plain_len: usize,
        prefix: String,
        next_hop: std::borrow::Cow<'a, str>,
        as_path: String,
        lp: String,
        med: String,
        origin: String,
        path_id: String,
        age: Option<String>,
        lease: Option<String>,
    }

    // GR stale flag column ("S" = stale per RFC 4724, "L" = LLGR stale
    // per RFC 9494), prepended to the best marker only when some route
    // carries a flag so the everyday table is unchanged.
    let any_stale = routes.iter().any(|r| r.stale || r.llgr_stale);
    let rows: Vec<Row<'_>> = routes
        .iter()
        .map(|r| {
            let path_id = if r.configured {
                "config".to_string()
            } else if r.path_id > 0 {
                r.path_id.to_string()
            } else {
                String::new()
            };
            let mut marker_colored = String::new();
            let mut marker_plain_len = 2;
            if any_stale {
                marker_plain_len = 3;
                marker_colored.push_str(&format_stale_marker(r.stale, r.llgr_stale));
            }
            marker_colored.push_str(&colored_best_marker(r.best));
            Row {
                marker_colored,
                marker_plain_len,
                prefix: format!("{}/{}", r.prefix, r.prefix_length),
                next_hop: next_hop_display(&r.next_hop, r.next_hop_unreachable),
                as_path: format_as_path(&r.as_path),
                lp: r.local_pref.to_string(),
                med: format_med(r.med_attr),
                origin: format_origin(r.origin).to_string(),
                path_id,
                age: show_age.then(|| match r.received_at_epoch_seconds {
                    0 => "-".to_string(),
                    received_at => format_duration(now_epoch_seconds.saturating_sub(received_at)),
                }),
                lease: (!r.injection_owner.is_empty())
                    .then(|| lease_text(&r.injection_owner, r.lease_remaining_ms)),
            }
        })
        .collect();

    let w_pfx = rows
        .iter()
        .map(|r| r.prefix.len())
        .max()
        .unwrap_or(0)
        .max(6);
    let w_nh = rows
        .iter()
        .map(|r| r.next_hop.len())
        .max()
        .unwrap_or(0)
        .max(8);
    let w_asp = rows
        .iter()
        .map(|r| r.as_path.len())
        .max()
        .unwrap_or(0)
        .max(7);
    let w_lp = rows.iter().map(|r| r.lp.len()).max().unwrap_or(0).max(2);
    let w_med = rows.iter().map(|r| r.med.len()).max().unwrap_or(0).max(3);
    let w_orig = rows
        .iter()
        .map(|r| r.origin.len())
        .max()
        .unwrap_or(0)
        .max(6);
    // ADR-0141 lease column, appended only when some row is owned so the
    // everyday table is unchanged.
    let any_lease = rows.iter().any(|r| r.lease.is_some());
    let w_age = rows
        .iter()
        .filter_map(|r| r.age.as_ref().map(String::len))
        .max()
        .unwrap_or(0)
        .max(3);
    let mut out = String::new();
    let header_pad = if any_stale { "    " } else { "   " };
    if show_age {
        let _ = writeln!(
            out,
            "{header_pad}{:<w_pfx$} {:<w_nh$} {:<w_asp$} {:>w_lp$} {:>w_med$}  {:<w_orig$} {:<6} {}",
            "Prefix",
            "Next Hop",
            "AS Path",
            "LP",
            "MED",
            "Origin",
            "PathID",
            if any_lease {
                format!("{:<w_age$} Lease", "Age")
            } else {
                "Age".to_string()
            },
        );
    } else {
        let _ = writeln!(
            out,
            "{header_pad}{:<w_pfx$} {:<w_nh$} {:<w_asp$} {:>w_lp$} {:>w_med$}  {:<w_orig$} {}",
            "Prefix",
            "Next Hop",
            "AS Path",
            "LP",
            "MED",
            "Origin",
            if any_lease { "PathID Lease" } else { "PathID" },
        );
    }

    for row in &rows {
        let overhead = ansi_overhead(&row.marker_colored, row.marker_plain_len);
        let marker_width = row.marker_plain_len + overhead;
        if show_age {
            let _ = writeln!(
                out,
                "{:<marker_width$} {:<w_pfx$} {:<w_nh$} {:<w_asp$} {:>w_lp$} {:>w_med$}  {:<w_orig$} {:<6} {}",
                row.marker_colored,
                row.prefix,
                row.next_hop,
                row.as_path,
                row.lp,
                row.med,
                row.origin,
                row.path_id,
                lease_tail(
                    row.age
                        .as_deref()
                        .expect("age is populated when the column is enabled"),
                    w_age,
                    any_lease,
                    row.lease.as_deref(),
                ),
            );
        } else {
            let _ = writeln!(
                out,
                "{:<marker_width$} {:<w_pfx$} {:<w_nh$} {:<w_asp$} {:>w_lp$} {:>w_med$}  {:<w_orig$} {}",
                row.marker_colored,
                row.prefix,
                row.next_hop,
                row.as_path,
                row.lp,
                row.med,
                row.origin,
                lease_tail(&row.path_id, 6, any_lease, row.lease.as_deref()),
            );
        }
    }
    out
}

/// The table's last column, padded and followed by the lease when the lease
/// column is shown; unpadded otherwise, as before.
fn lease_tail(last: &str, width: usize, any_lease: bool, lease: Option<&str>) -> String {
    if any_lease {
        format!("{last:<width$} {}", lease.unwrap_or("-"))
    } else {
        last.to_string()
    }
}

/// ADR-0141 lease read-back for an owned injected entry. The incarnation is a
/// string so JSON consumers that read numbers as doubles keep it exact.
pub(crate) fn lease_json(
    owner: &str,
    generation: Option<&proto::LeaseGeneration>,
    remaining_ms: Option<u32>,
) -> serde_json::Value {
    serde_json::json!({
        "owner": owner,
        "generation": generation.map(|generation| serde_json::json!({
            "incarnation": generation.incarnation.to_string(),
            "sequence": generation.sequence,
        })),
        "remaining_ms": remaining_ms,
    })
}

/// Human lease read-back: the owner and the time left, or `expired` while the
/// withdrawal is pending.
pub(crate) fn lease_text(owner: &str, remaining_ms: Option<u32>) -> String {
    match remaining_ms {
        Some(0) => format!("{owner} expired"),
        Some(ms) => format!("{owner} {}", format_duration(u64::from(ms.div_ceil(1000)))),
        None => owner.to_string(),
    }
}

/// `page_version` of a paged view. The epoch uses all 64 bits, more than many
/// JSON readers keep of a number, so it is a decimal string.
pub(crate) fn page_version_json(
    version: Option<&crate::proto::RoutePageVersion>,
) -> Option<serde_json::Value> {
    version.map(|version| {
        serde_json::json!({
            "epoch": version.epoch.to_string(),
            "generation": version.generation,
        })
    })
}

/// Print a mutating command result, either as JSON or plain text.
pub fn print_result(json: bool, action: &str, target: &str, message: &str) -> Result<(), CliError> {
    print_result_with(json, action, target, None, message)
}

/// [`print_result`] with one more JSON field, for a change that action and
/// target do not identify.
pub fn print_result_with(
    json: bool,
    action: &str,
    target: &str,
    field: Option<(&str, serde_json::Value)>,
    message: &str,
) -> Result<(), CliError> {
    if json {
        let mut out = serde_json::json!({
            "ok": true,
            "action": action,
            "target": target,
        });
        if let Some((name, value)) = field {
            out[name] = value;
        }
        print_json_pretty(&out)?;
    } else {
        print_line(message)?;
    }
    Ok(())
}

/// Compose the one-line "what next" footer for a lifecycle command, or
/// `None` under `--json` — machine output must stay pure JSON, so every
/// footer routes through this suppression gate.
pub fn next_step(json: bool, text: &str) -> Option<String> {
    (!json).then(|| format!("next: {text}"))
}

/// Print the "what next" footer to stderr, so it never mixes into
/// pipeable stdout. No-op under `--json`.
pub fn print_next_step(json: bool, text: &str) {
    if let Some(line) = next_step(json, text) {
        rustbgpctl::report_err!("{line}");
    }
}

/// Write one complete JSON document and flush it. Broken pipes and every other
/// write/flush failure are ordinary CLI I/O errors; serialization completes
/// before this helper is called, so it can never be misclassified as I/O.
fn write_line<W: Write + ?Sized>(writer: &mut W, bytes: &[u8]) -> Result<(), CliError> {
    writer.write_all(bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

/// Write one complete text record followed by a newline, then flush it.
pub(crate) fn write_text_line<W: Write + ?Sized>(
    writer: &mut W,
    text: &str,
) -> Result<(), CliError> {
    write_line(writer, text.as_bytes())
}

/// Write already-rendered output byte-for-byte and flush it.
pub(crate) fn write_bytes<W: Write + ?Sized>(writer: &mut W, bytes: &[u8]) -> Result<(), CliError> {
    writer.write_all(bytes)?;
    writer.flush()?;
    Ok(())
}

/// Direct-exit commands cannot propagate a `CliError` through `main`.
/// Keep the normal Unix broken-pipe case quiet, but make every other
/// output failure actionable.
pub(crate) fn report_write_error(context: &str, error: &CliError) {
    if let Some(message) = write_error_message(context, error) {
        rustbgpctl::report_err!("Error: {message}");
    }
}

fn write_error_message(context: &str, error: &CliError) -> Option<String> {
    if matches!(
        error,
        CliError::Io(io_error) if io_error.kind() == io::ErrorKind::BrokenPipe
    ) {
        None
    } else {
        Some(format!("cannot write {context}: {error}"))
    }
}

pub(crate) fn write_json_pretty<W: Write + ?Sized, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), CliError> {
    let json = serde_json::to_string_pretty(value)?;
    write_line(writer, json.as_bytes())
}

pub(crate) fn write_json_line<W: Write + ?Sized, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), CliError> {
    let json = serde_json::to_string(value)?;
    write_line(writer, json.as_bytes())
}

pub(crate) fn write_serialized_json_line<W: Write + ?Sized>(
    writer: &mut W,
    json: &str,
) -> Result<(), CliError> {
    write_line(writer, json.as_bytes())
}

/// Print one text line through locked stdout. Unlike `println!`, a closed
/// pipe is reported as an ordinary write error instead of a panic.
pub fn print_line(text: &str) -> Result<(), CliError> {
    let stdout = io::stdout();
    write_text_line(&mut stdout.lock(), text)
}

/// Print already-rendered text byte-for-byte through locked stdout.
pub fn print_text(text: &str) -> Result<(), CliError> {
    let stdout = io::stdout();
    write_bytes(&mut stdout.lock(), text.as_bytes())
}

/// `println!` through [`print_line`]: formats the arguments and returns the
/// write result, which the caller must propagate.
macro_rules! outln {
    () => {
        $crate::output::print_line("")
    };
    ($($arg:tt)*) => {
        $crate::output::print_line(&format!($($arg)*))
    };
}
pub(crate) use outln;

/// Print a pretty JSON value through locked stdout.
pub fn print_json_pretty<T: Serialize>(value: &T) -> Result<(), CliError> {
    let stdout = io::stdout();
    write_json_document(&mut stdout.lock(), value, VERSIONED_JSON.get().copied())
}

// One command runs per process. Selection is immutable after CLI validation;
// low-level writers for streams, artifacts and daemon-owned JSON stay separate.
static VERSIONED_JSON: OnceLock<&'static str> = OnceLock::new();

pub(crate) fn enable_versioned_json(version: &'static str) {
    VERSIONED_JSON.get_or_init(|| version);
}

fn write_json_document<W: Write + ?Sized, T: Serialize>(
    writer: &mut W,
    value: &T,
    version: Option<&'static str>,
) -> Result<(), CliError> {
    #[derive(Serialize)]
    struct Document<'a, T> {
        format: &'static str,
        format_version: &'static str,
        data: &'a T,
    }
    if let Some(format_version) = version {
        write_json_pretty(
            writer,
            &Document {
                format: "rbgp-json",
                format_version,
                data: value,
            },
        )
    } else {
        write_json_pretty(writer, value)
    }
}

/// Print a compact single-line JSON value for streaming commands.
pub fn print_json_line<T: Serialize>(value: &T) -> Result<(), CliError> {
    let stdout = io::stdout();
    write_json_line(&mut stdout.lock(), value)
}

/// Print an already-serialized JSON value without parsing or reformatting it.
pub fn print_serialized_json_line(json: &str) -> Result<(), CliError> {
    let stdout = io::stdout();
    write_serialized_json_line(&mut stdout.lock(), json)
}

/// Parse "prefix/length" or "prefix" (for host routes) into (IP, length).
pub fn parse_prefix_addr(s: &str) -> Result<(IpAddr, u32), String> {
    if let Some((addr, len)) = s.split_once('/') {
        let length: u32 = len
            .parse()
            .map_err(|_| format!("invalid prefix length: {len}"))?;
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| format!("invalid IP address in prefix: {addr}"))?;
        match ip {
            IpAddr::V4(_) if length > 32 => {
                return Err(format!("prefix length {length} exceeds 32 for IPv4"));
            }
            IpAddr::V6(_) if length > 128 => {
                return Err(format!("prefix length {length} exceeds 128 for IPv6"));
            }
            _ => {}
        }
        Ok((ip, length))
    } else {
        // Host route
        let ip: IpAddr = s
            .parse()
            .map_err(|_| format!("invalid IP address in prefix: {s}"))?;
        match ip {
            IpAddr::V4(_) => Ok((ip, 32)),
            IpAddr::V6(_) => Ok((ip, 128)),
        }
    }
}

/// Parse "prefix/length" or "prefix" (for host routes) into (prefix, length).
pub fn parse_prefix(s: &str) -> Result<(String, u32), String> {
    parse_prefix_addr(s).map(|(addr, length)| (addr.to_string(), length))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `AddressFamily` value except `UNSPECIFIED` prints a distinct
    /// canonical configuration label, and together they cover every family
    /// the daemon accepts. A missing arm, a legacy spelling such as
    /// `bgp_ls`, or a duplicated label makes this red.
    #[test]
    fn format_family_prints_a_canonical_label_for_every_address_family() {
        let mut labels = std::collections::BTreeSet::new();
        for value in 0..=i32::from(u8::MAX) {
            let Ok(family) = proto::AddressFamily::try_from(value) else {
                assert_eq!(format_family(value), "unknown");
                continue;
            };
            let label = format_family(value);
            if family == proto::AddressFamily::Unspecified {
                assert_eq!(label, "unknown");
                continue;
            }
            assert!(
                rustbgpd_wire::parse_family(label).is_some(),
                "{family:?} prints non-canonical label {label:?}"
            );
            assert!(labels.insert(label), "{family:?} reuses label {label:?}");
        }
        let canonical: std::collections::BTreeSet<_> = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|(label, _, _)| *label)
            .collect();
        assert_eq!(labels, canonical);
    }

    #[test]
    fn versioned_json_document_preserves_payload_and_inventory_floor() {
        let inventory: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/reference/v1-stable-surface.json"
        ))
        .unwrap();
        let contract = inventory["cli"]["versioned_json_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|contract| contract["id"] == "rbgp-json/1.9")
            .unwrap();
        for payload in [
            serde_json::json!([]),
            serde_json::json!([{"counter": u64::MAX, "optional": null}]),
            serde_json::json!({"complete": false, "routes": []}),
        ] {
            let mut legacy = Vec::new();
            write_json_document(&mut legacy, &payload, None).unwrap();
            assert_eq!(
                legacy,
                format!("{}\n", serde_json::to_string_pretty(&payload).unwrap()).as_bytes()
            );
            let mut bytes = Vec::new();
            write_json_document(&mut bytes, &payload, Some("1.9")).unwrap();
            let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_json_shape(&document, contract, "rbgp-json/1.9");
            assert_eq!(
                document,
                serde_json::json!({
                    "format": "rbgp-json", "format_version": "1.9", "data": payload
                })
            );
        }
    }

    #[test]
    fn versioned_neighbor_document_preserves_null_sent_count() {
        let inventory: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/reference/v1-stable-surface.json"
        ))
        .unwrap();
        let contract = inventory["cli"]["versioned_json_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|contract| contract["id"] == "rbgp-json/2.1")
            .unwrap();
        let rows = serde_json::json!([{"prefixes_sent": null, "rib_status": "timeout"}]);
        let mut bytes = Vec::new();
        write_json_document(&mut bytes, &rows, Some("2.1")).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_json_shape(&document, contract, "rbgp-json/2.1");
        assert_eq!(
            document,
            serde_json::json!({"format": "rbgp-json", "format_version": "2.1", "data": rows})
        );
    }

    #[test]
    fn prefix_sid_json_and_text_retain_numeric_fields_and_decode_errors() {
        use prost::Message;
        let mut view = proto::PrefixSidView::decode(
            crate::test_support::mock_prefix_sid()
                .encode_to_vec()
                .as_slice(),
        )
        .unwrap();
        let json = prefix_sid_json(&view);
        assert_eq!(
            json,
            serde_json::json!({
                "raw_value": "deadbeef",
                "flags": 224,
                "services": [{
                    "tlv_type": 5,
                    "sids": [{
                        "sid_value": "fc00:0:1::",
                        "endpoint_behavior": 65535,
                        "flags": 128,
                        "structures": [{
                            "locator_block_length": 40, "locator_node_length": 24,
                            "function_length": 16, "argument_length": 0,
                            "transposition_length": 16, "transposition_offset": 64,
                        }],
                    }],
                }],
            })
        );
        assert!(json.get("decode_error").is_none());
        assert!(
            json["services"][0]["sids"][0]
                .get("reconstructed_sid")
                .is_none()
        );
        assert_eq!(
            prefix_sid_summary(&view),
            "prefix-sid flags=0xe0 tlv=5 sid-value=fc00:0:1:: behavior=65535 sid-flags=0x80 structure=40/24/16/0/16/64"
        );
        view.services[0].sids[0].reconstructed_sid = Some("fc00:0:1:0:1::".into());
        let reconstructed = prefix_sid_json(&view);
        assert_eq!(
            reconstructed["services"][0]["sids"][0]["reconstructed_sid"],
            "fc00:0:1:0:1::"
        );
        assert_eq!(
            reconstructed["services"][0]["sids"][0]["sid_value"],
            "fc00:0:1::"
        );
        assert_eq!(reconstructed["raw_value"], json["raw_value"]);
        assert!(prefix_sid_summary(&view).contains("reconstructed-sid=fc00:0:1:0:1::"));
        view.services.clear();
        view.decode_error = "malformed framing".into();
        assert_eq!(prefix_sid_json(&view)["decode_error"], "malformed framing");
        assert_eq!(prefix_sid_json(&view)["raw_value"], "deadbeef");
        assert_eq!(
            prefix_sid_summary(&view),
            "prefix-sid flags=0xe0 decode-error=malformed framing"
        );
    }

    fn json_type(value: &Value) -> &'static str {
        match value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    fn assert_json_shape(value: &Value, shape: &Value, contract_id: &str) {
        let object = value.as_object().expect("representative JSON is an object");
        for (key, expected) in shape["required_json_types"].as_object().unwrap() {
            let field = object
                .get(key)
                .unwrap_or_else(|| panic!("required {contract_id} field {key:?} is absent"));
            assert_json_type(field, expected, contract_id, key);
        }
        for (key, expected) in shape["optional_json_types"].as_object().unwrap() {
            if let Some(field) = object.get(key) {
                assert_json_type(field, expected, contract_id, key);
            }
        }
    }

    fn assert_json_type(value: &Value, expected: &Value, contract_id: &str, key: &str) {
        let allowed: Vec<&str> = match expected {
            Value::String(value) => vec![value.as_str()],
            Value::Array(values) => values.iter().map(|value| value.as_str().unwrap()).collect(),
            _ => panic!("invalid {contract_id} type floor for {key:?}"),
        };
        assert!(
            allowed.contains(&json_type(value)),
            "{contract_id} field {key:?} changed JSON type: expected {allowed:?}, got {}",
            json_type(value)
        );
    }

    fn assert_inventory_json_contract(value: &Value, contract_id: &str) {
        let inventory_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/reference/v1-stable-surface.json"
        );
        let inventory: Value =
            serde_json::from_str(&std::fs::read_to_string(inventory_path).unwrap()).unwrap();
        let contract = inventory["cli"]["test_pinned_json_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|contract| contract["id"] == contract_id)
            .unwrap_or_else(|| panic!("missing JSON contract {contract_id}"));
        assert_json_shape(value, contract, contract_id);
        for nested in contract["nested_json_contracts"].as_array().unwrap() {
            match nested["path"].as_str().unwrap() {
                "accepted_dynamic_range" => {
                    if let Some(range) = value.get("accepted_dynamic_range") {
                        assert_json_shape(range, nested, contract_id);
                    }
                }
                "effective_posture" => {
                    if let Some(posture) = value.get("effective_posture") {
                        assert_json_shape(posture, nested, contract_id);
                    }
                }
                "negotiated_session" => {
                    assert_json_shape(&value["negotiated_session"], nested, contract_id);
                }
                "negotiated_session.graceful_restart" => {
                    assert_json_shape(
                        &value["negotiated_session"]["graceful_restart"],
                        nested,
                        contract_id,
                    );
                }
                "selection_deferral[]" => {
                    for row in value["selection_deferral"].as_array().unwrap() {
                        assert_json_shape(row, nested, contract_id);
                    }
                }
                "outbound_prefix_limits[]" => {
                    for row in value["outbound_prefix_limits"].as_array().unwrap() {
                        assert_json_shape(row, nested, contract_id);
                    }
                }
                "inbound_prefix_limits[]" => {
                    for row in value["inbound_prefix_limits"].as_array().unwrap() {
                        assert_json_shape(row, nested, contract_id);
                    }
                }
                "gr_retention[]" => {
                    for row in value["gr_retention"].as_array().unwrap() {
                        assert_json_shape(row, nested, contract_id);
                    }
                }
                path => panic!("unhandled {contract_id} nested contract path {path}"),
            }
        }
    }

    #[test]
    fn paths_limit_json_distinguishes_inactive_unlimited_and_finite() {
        let row = |effective_send_limit| JsonPathsLimit {
            family: "ipv4_unicast".to_string(),
            configured_receive_max: 3,
            advertised_receive_max: 3,
            received_receive_max: 0,
            effective_send_limit,
            effective_send_active: effective_send_limit.is_some(),
        };
        let inactive = serde_json::to_value(row(None)).unwrap();
        let unlimited = serde_json::to_value(row(Some(0))).unwrap();
        let finite = serde_json::to_value(row(Some(4))).unwrap();

        // Load-bearing: changing any presence state makes these exact
        // machine-format assertions red.
        assert_eq!(inactive["effective_send_active"], false);
        assert!(inactive.get("effective_send_limit").is_none());
        assert_eq!(unlimited["effective_send_active"], true);
        assert_eq!(unlimited["effective_send_limit"], 0);
        assert_eq!(finite["effective_send_active"], true);
        assert_eq!(finite["effective_send_limit"], 4);
    }
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn next_step_footer_golden_and_suppressed_under_json() {
        // Golden shape for the human footer...
        assert_eq!(
            next_step(
                false,
                "confirm within the window: rbgp config confirm deploy-1"
            ),
            Some("next: confirm within the window: rbgp config confirm deploy-1".to_string())
        );
        // ...and proof `-j` output carries NO footer: every lifecycle footer
        // routes through this gate.
        assert_eq!(next_step(true, "anything"), None);
    }

    #[test]
    fn test_format_duration() {
        // Force colors off for test determinism
        owo_colors::set_override(false);

        assert_eq!(format_duration(0), "00:00:00");
        assert_eq!(format_duration(61), "00:01:01");
        assert_eq!(format_duration(3661), "01:01:01");
        // >= 1 day
        assert_eq!(format_duration(86400), "1d 0h 0m");
        assert_eq!(format_duration(90000), "1d 1h 0m");
        assert_eq!(format_duration(100000), "1d 3h 46m");
        // >= 7 days
        assert_eq!(format_duration(604800), "7d 0h");
        assert_eq!(format_duration(615600), "7d 3h");
    }

    #[test]
    fn test_format_med() {
        assert_eq!(format_med(Some(0)), "0");
        assert_eq!(format_med(Some(50)), "50");
        assert_eq!(format_med(None), "-");
    }

    #[test]
    fn test_format_as_path() {
        assert_eq!(format_as_path(&[]), "");
        assert_eq!(format_as_path(&[65001]), "65001");
        assert_eq!(format_as_path(&[65001, 65002, 65003]), "65001 65002 65003");
    }

    #[test]
    fn test_format_community() {
        assert_eq!(format_community(0xFFFF_0001), "65535:1");
        assert_eq!(format_community(0x0001_0064), "1:100");
        assert_eq!(
            format_community(rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
            "NO_ADVERTISE"
        );
        assert_eq!(
            format_community(rustbgpd_wire::COMMUNITY_BLACKHOLE),
            "BLACKHOLE"
        );
        assert_eq!(
            format_community(rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN),
            "GRACEFUL_SHUTDOWN"
        );
    }

    #[test]
    fn test_format_origin() {
        assert_eq!(format_origin(0), "igp");
        assert_eq!(format_origin(1), "egp");
        assert_eq!(format_origin(2), "incomplete");
        assert_eq!(format_origin(99), "?");
    }

    #[test]
    fn test_format_state() {
        assert_eq!(format_state(1), "Idle");
        assert_eq!(format_state(6), "Established");
        assert_eq!(format_state(0), "Unknown");
    }

    #[test]
    fn test_format_state_with_stale_overrides_state() {
        // Stale wins regardless of the underlying state: a stalled
        // session's `state` field is a placeholder Idle, so reporting
        // it raw would misclassify hung-but-alive sessions.
        assert_eq!(format_state_with_stale(6, false), "Established");
        assert_eq!(format_state_with_stale(6, true), "Stale");
        assert_eq!(format_state_with_stale(1, true), "Stale");
        assert_eq!(format_state_with_stale(1, false), "Idle");
    }

    #[test]
    fn test_colored_state_contains_label() {
        assert!(colored_state(6).contains("Established"));
        assert!(colored_state(1).contains("Idle"));
        assert!(colored_state(3).contains("Active"));
        assert!(colored_state(2).contains("Connect"));
        assert!(colored_state(4).contains("OpenSent"));
        assert!(colored_state(5).contains("OpenConfirm"));
        assert!(colored_state(0).contains("Unknown"));
    }

    #[test]
    fn test_colored_state_with_stale_contains_stale_label() {
        assert!(colored_state_with_stale(6, true).contains("Stale"));
        assert!(colored_state_with_stale(6, false).contains("Established"));
    }

    #[test]
    fn test_colored_health_contains_label() {
        assert!(colored_health(true).contains("healthy"));
        assert!(colored_health(false).contains("unhealthy"));
    }

    #[test]
    fn test_colored_event_type_contains_label() {
        assert!(colored_event_type("added").contains("added"));
        assert!(colored_event_type("withdrawn").contains("withdrawn"));
        assert!(colored_event_type("best_changed").contains("best_changed"));
        assert_eq!(colored_event_type("unknown"), "unknown");
    }

    #[test]
    fn test_parse_family() {
        assert_eq!(parse_family("ipv4_unicast"), Some(1));
        assert_eq!(parse_family("ipv6"), Some(2));
        assert_eq!(parse_family("ipv4_flowspec"), Some(3));
        assert_eq!(parse_family("bogus"), None);
    }

    #[test]
    fn test_parse_prefix() {
        assert_eq!(parse_prefix("10.0.0.0/24"), Ok(("10.0.0.0".into(), 24)));
        assert_eq!(parse_prefix("10.0.0.1"), Ok(("10.0.0.1".into(), 32)));
        assert_eq!(parse_prefix("2001:db8::/32"), Ok(("2001:db8::".into(), 32)));
        assert_eq!(parse_prefix("::1"), Ok(("::1".into(), 128)));
        assert!(parse_prefix("10.0.0.0/33").is_err());
        assert!(parse_prefix("::1/129").is_err());
        assert!(parse_prefix("10.0.0.0/abc").is_err());
        assert!(parse_prefix("999.999.999.999/24").is_err());
        assert!(parse_prefix("not-an-ip").is_err());
    }

    #[test]
    fn serialization_failure_leaves_writer_empty() {
        let mut non_string_keyed_map = BTreeMap::new();
        non_string_keyed_map.insert(vec![1_u8], "value");

        let mut bytes = Vec::new();
        let err = write_json_pretty(&mut bytes, &non_string_keyed_map).unwrap_err();
        assert!(matches!(err, CliError::Json(_)));
        assert!(bytes.is_empty());
    }

    #[derive(Serialize)]
    struct JsonWriterFixture {
        ok: bool,
        count: u8,
    }

    #[test]
    fn json_writers_preserve_exact_bytes() {
        let value = JsonWriterFixture { ok: true, count: 2 };
        let mut pretty = Vec::new();
        write_json_pretty(&mut pretty, &value).unwrap();
        assert_eq!(pretty, b"{\n  \"ok\": true,\n  \"count\": 2\n}\n");

        let mut compact = Vec::new();
        write_json_line(&mut compact, &value).unwrap();
        assert_eq!(compact, b"{\"ok\":true,\"count\":2}\n");

        let mut serialized = Vec::new();
        write_serialized_json_line(&mut serialized, "{\"compact\":true}").unwrap();
        assert_eq!(serialized, b"{\"compact\":true}\n");

        let mut ndjson = Vec::new();
        write_bytes(
            &mut ndjson,
            b"{\"record\":\"header\"}\n{\"record\":\"trailer\"}\n",
        )
        .unwrap();
        assert_eq!(
            ndjson,
            b"{\"record\":\"header\"}\n{\"record\":\"trailer\"}\n"
        );
    }

    struct FailAfter {
        remaining: usize,
    }

    impl Write for FailAfter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let written = bytes.len().min(self.remaining);
            self.remaining -= written;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn partial_broken_pipe_returns_io_error_without_unwinding() {
        let value = JsonWriterFixture { ok: true, count: 2 };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            write_json_pretty(&mut FailAfter { remaining: 5 }, &value)
        }));
        let err = result.expect("writer failure must not panic").unwrap_err();
        assert!(
            matches!(err, CliError::Io(ref error) if error.kind() == io::ErrorKind::BrokenPipe)
        );
    }

    struct FailFlush(Vec<u8>);

    impl Write for FailFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    #[test]
    fn json_flush_failure_returns_io_error() {
        let value = JsonWriterFixture { ok: true, count: 2 };
        let err = write_json_line(&mut FailFlush(Vec::new()), &value).unwrap_err();
        assert!(matches!(err, CliError::Io(_)));

        let err =
            write_bytes(&mut FailFlush(Vec::new()), b"{\"record\":\"trailer\"}\n").unwrap_err();
        assert!(matches!(err, CliError::Io(_)));
    }

    #[test]
    fn direct_exit_write_errors_are_actionable_except_broken_pipe() {
        let denied = CliError::Io(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(
            write_error_message("policy JSON output", &denied).as_deref(),
            Some("cannot write policy JSON output: permission denied")
        );

        let broken = CliError::Io(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(write_error_message("policy JSON output", &broken), None);
    }

    #[test]
    fn test_json_neighbor_detail_serializes_dynamic_peer_fields() {
        // Mutation-red for min_hold_time: omitting the field or mapping None
        // removes the exact JSON value asserted below.
        let mut detail = JsonNeighborDetail {
            vrf: None,
            min_hold_time: Some(30),
            address: "10.0.0.2".to_string(),
            interface: "eth0".to_string(),
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            allow_own_as: None,
            as_override: None,
            remote_port: None,
            passive: None,
            connect_retry_time: None,
            remote_asn: 65002,
            remote_asn_mode: "numeric",
            learned_peer_address: String::new(),
            discovery_state: None,
            admin_state: None,
            state: "Established".to_string(),
            stale: true,
            slow_peer: true,
            graceful_shutdown_advertise_intent: Some(true),
            uptime_seconds: 42,
            reconnect_in_seconds: None,
            prefixes_received: 11,
            prefixes_received_ipv4: 7,
            prefixes_received_ipv6: 3,
            prefixes_sent: Some(2),
            rib_status: "available",
            prefixes_sent_pending: None,
            prefixes_sent_by_family: vec![JsonFamilyRouteCount {
                family: "ipv4_unicast".into(),
                count: 1,
            }],
            rtc_memberships_received: None,
            outbound_resync_pending: None,
            outbound_dirty_seconds: None,
            update_group_recovery_fallback: String::new(),
            updates_received: 3,
            updates_sent: 4,
            notifications_received: 5,
            notifications_sent: 6,
            messages_received: 20,
            messages_sent: 21,
            flap_count: 7,
            last_error: String::new(),
            last_error_unix_ms: None,
            is_dynamic: true,
            retention_only: Some(true),
            accepted_dynamic_range: Some(JsonAcceptedDynamicRange {
                prefix: "10.0.0.0/24".to_string(),
                peer_group: "rs-clients".to_string(),
            }),
            max_prefix_action: "restart".to_string(),
            max_prefix_restart_seconds: Some(30),
            max_prefix_restart_remaining_millis: Some(15_000),
            authentication: "tcp_ao".to_string(),
            tcp_ao_health: "unavailable".to_string(),
            tcp_ao_desired_generation: 2,
            tcp_ao_applied_generation: 1,
            tcp_ao_rotation_phase: "add_only".to_string(),
            tcp_ao_rotation_error: String::new(),
            tcp_ao: Some(JsonTcpAoState {
                current_key_id: Some(7),
                rnext_key_id: Some(9),
                ao_required: true,
                accept_icmps: false,
                packets_good: 12,
                packets_bad: 0,
                packets_key_not_found: 0,
                packets_ao_required: 0,
                packets_dropped_icmp: 0,
                keys: vec![JsonTcpAoKeyState {
                    peer_address: "10.0.0.2".to_string(),
                    prefix_length: 32,
                    send_id: 7,
                    recv_id: 9,
                    algorithm: "hmac(sha256)".to_string(),
                    is_current: true,
                    is_rnext: true,
                    preferred: true,
                    deprecated: false,
                    vrf_ifindex: Some(10),
                    packets_good: 12,
                    packets_bad: 0,
                }],
            }),
            description: "peer-2".to_string(),
            hold_time: 90,
            send_hold_time: 480,
            families: vec!["ipv4_unicast".to_string()],
            required_families: vec!["ipv4_unicast".to_string()],
            discard_path_attributes: vec![4, 8],
            negotiation_available: Some(true),
            negotiated_session: Some(JsonNegotiatedSession {
                remote_asn: Some(65002),
                hold_time_seconds: Some(0),
                remote_router_id: Some("192.0.2.7".to_string()),
                four_octet_as: Some(false),
                families: vec!["ipv4_unicast".to_string()],
                peer_route_refresh: Some(false),
                peer_enhanced_route_refresh: Some(false),
                peer_extended_message: Some(false),
                outbound_max_message_bytes: Some(4096),
                notification_graceful_restart: Some(false),
                graceful_restart: Some(JsonNegotiatedGracefulRestart {
                    peer_families: vec!["ipv4_unicast".to_string()],
                    peer_restart_time_seconds: Some(0),
                    effective_retention_time_seconds: None,
                }),
            }),
            peer_group: "rs-clients".to_string(),
            route_reflector_client: false,
            route_server_client: true,
            per_client_best: true,
            effective_posture: Some(JsonEffectiveNeighborPosture {
                next_hop_ownership: "strict_peer".to_string(),
                interpret_rfc1997: false,
                accept_origin_validation_state: Some(false),
                rs_control_communities: true,
                orr_vantage: Some("192.0.2.7".to_string()),
            }),
            distribution_mode: "add_path".to_string(),
            role: "route_server".to_string(),
            strict_role: true,
            remote_role: "route_server_client".to_string(),
            role_negotiated: true,
            otc_routes_blocked: 3,
            import_policy_routes_permitted: 8,
            import_policy_routes_denied: 1,
            export_policy_routes_permitted: 5,
            export_policy_routes_denied: 2,
            add_path_receive: true,
            add_path_send: true,
            add_path_send_max: 4,
            paths_limits: vec![JsonPathsLimit {
                family: "ipv4_unicast".to_string(),
                configured_receive_max: 4,
                advertised_receive_max: 4,
                received_receive_max: 4,
                effective_send_limit: Some(4),
                effective_send_active: true,
            }],
            update_group: "group:0".to_string(),
            selection_deferral: vec![JsonSelectionDeferralFamily {
                afi: 1,
                safi: 1,
                family: "ipv4_unicast".to_string(),
                active: true,
                waiter_state: "awaiting_eor".to_string(),
                waiter_session_id: Some(42),
                blocking_waiters: 2,
                remaining_millis: 1_500,
                release_reason: "all_eor".to_string(),
            }],
            rfc8212_import_policy: "missing".to_string(),
            rfc8212_export_policy: "present".to_string(),
            outbound_prefix_limits: vec![
                JsonOutboundPrefixLimit {
                    family: "ipv4_unicast".to_string(),
                    usage: 5,
                    limit: Some(8),
                    headroom: Some(3),
                    blocking: false,
                    reason: None,
                },
                JsonOutboundPrefixLimit {
                    family: "ipv6_unicast".to_string(),
                    usage: 2,
                    limit: None,
                    headroom: None,
                    blocking: false,
                    reason: None,
                },
            ],
            inbound_prefix_limits: vec![JsonInboundPrefixLimit {
                family: "ipv4_unicast".to_string(),
                stage: "accepted".to_string(),
                usage: 4,
                limit: 4,
                headroom: 0,
                blocking: true,
                reason: Some("inbound_prefix_limit_reached".to_string()),
            }],
            gr_retention: vec![JsonGrRetentionFamily {
                family: "ipv4_unicast".to_string(),
                phase: "llgr".to_string(),
                remaining_seconds: Some(86_400),
                stale_routes: Some(3),
            }],
            gr_retention_available: Some(true),
        };

        let value: Value =
            serde_json::from_str(&serde_json::to_string(&detail).expect("JSON serialize"))
                .expect("JSON parse");

        // The inventory is the required-key/type floor. This assertion
        // deliberately allows additive fields while rejecting removal or
        // type drift of every currently promised field.
        assert_inventory_json_contract(&value, "neighbor-detail-v2");

        assert_eq!(value["peer_group"], "rs-clients");
        assert_eq!(value["is_dynamic"], true);
        assert_eq!(value["accepted_dynamic_range"]["prefix"], "10.0.0.0/24");
        assert_eq!(value["accepted_dynamic_range"]["peer_group"], "rs-clients");
        // ADR-0112: the two directions are independent JSON fields. Collapsing
        // them into one "policy present" value drops the half that is denied.
        assert_eq!(value["rfc8212_import_policy"], "missing");
        assert_eq!(value["rfc8212_export_policy"], "present");
        assert_eq!(value["min_hold_time"], 30);
        assert_eq!(value["route_server_client"], true);
        assert_eq!(
            value["effective_posture"]["next_hop_ownership"],
            "strict_peer"
        );
        assert_eq!(value["effective_posture"]["interpret_rfc1997"], false);
        assert_eq!(
            value["effective_posture"]["accept_origin_validation_state"],
            false
        );
        assert_eq!(value["effective_posture"]["rs_control_communities"], true);
        assert_eq!(value["effective_posture"]["orr_vantage"], "192.0.2.7");
        assert_eq!(value["role"], "route_server");
        assert_eq!(value["strict_role"], true);
        assert_eq!(value["remote_role"], "route_server_client");
        assert_eq!(value["role_negotiated"], true);
        assert_eq!(value["authentication"], "tcp_ao");
        assert_eq!(value["tcp_ao_health"], "unavailable");
        assert_eq!(value["tcp_ao_desired_generation"], 2);
        assert_eq!(value["tcp_ao_applied_generation"], 1);
        assert_eq!(value["tcp_ao_rotation_phase"], "add_only");
        assert_eq!(value["max_prefix_action"], "restart");
        assert_eq!(value["max_prefix_restart_seconds"], 30);
        assert_eq!(value["max_prefix_restart_remaining_millis"], 15_000);
        assert_eq!(value["prefixes_received"], 11);
        assert!(value.get("reconnect_in_seconds").is_none());
        assert_eq!(value["prefixes_received_ipv4"], 7);
        assert_eq!(value["prefixes_received_ipv6"], 3);
        // Inbound capacity is reported only as family/stage rows.
        assert_eq!(value["inbound_prefix_limits"][0]["family"], "ipv4_unicast");
        assert_eq!(value["inbound_prefix_limits"][0]["stage"], "accepted");
        assert!(value["inbound_prefix_limits"][0].get("scope").is_none());
        assert_eq!(value["inbound_prefix_limits"][0]["limit"], 4);
        assert_eq!(value["inbound_prefix_limits"][0]["headroom"], 0);
        for removed in [
            "effective_max_prefixes",
            "effective_max_prefixes_ipv4",
            "effective_max_prefixes_ipv6",
            "max_prefix_headroom",
            "max_prefix_headroom_ipv4",
            "max_prefix_headroom_ipv6",
        ] {
            assert!(value.get(removed).is_none(), "{removed}");
        }
        // ADR-0113: an unlimited outbound family reports usage without
        // inventing a numeric limit or headroom.
        assert_eq!(value["outbound_prefix_limits"][0]["limit"], 8);
        assert_eq!(value["outbound_prefix_limits"][0]["headroom"], 3);
        assert_eq!(value["outbound_prefix_limits"][1]["usage"], 2);
        assert!(value["outbound_prefix_limits"][1].get("limit").is_none());
        assert!(value["outbound_prefix_limits"][1].get("headroom").is_none());
        assert_eq!(value["tcp_ao"]["keys"][0]["algorithm"], "hmac(sha256)");
        // Load-bearing: additive fields at either redacted TCP-AO boundary
        // must be reviewed rather than silently expanding secret exposure.
        let tcp_ao = value["tcp_ao"]
            .as_object()
            .expect("TCP-AO state is an object");
        assert_eq!(
            tcp_ao.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "accept_icmps",
                "ao_required",
                "current_key_id",
                "keys",
                "packets_ao_required",
                "packets_bad",
                "packets_dropped_icmp",
                "packets_good",
                "packets_key_not_found",
                "rnext_key_id",
            ])
        );
        let first_key = tcp_ao["keys"][0]
            .as_object()
            .expect("TCP-AO key state is an object");
        assert_eq!(
            first_key
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "algorithm",
                "deprecated",
                "is_current",
                "is_rnext",
                "packets_bad",
                "packets_good",
                "peer_address",
                "prefix_length",
                "preferred",
                "recv_id",
                "send_id",
                "vrf_ifindex",
            ])
        );
        assert!(value.to_string().find("secret").is_none());
        assert_eq!(value["otc_routes_blocked"], 3);
        assert_eq!(value["import_policy_routes_permitted"], 8);
        assert_eq!(value["import_policy_routes_denied"], 1);
        assert_eq!(value["export_policy_routes_permitted"], 5);
        assert_eq!(value["export_policy_routes_denied"], 2);
        assert_eq!(value["add_path_receive"], true);
        assert_eq!(value["add_path_send"], true);
        assert_eq!(value["add_path_send_max"], 4);
        assert_eq!(value["messages_received"], 20);
        assert_eq!(value["messages_sent"], 21);
        assert_eq!(value["route_reflector_client"], false);
        // Load-bearing: dropping protobuf scalar presence at the JSON
        // boundary, collapsing false/zero, dropping a capability key, or
        // renaming either nested family field makes an exact assertion or the
        // inventory shape check red.
        assert_eq!(value["negotiation_available"], true);
        assert_eq!(value["negotiated_session"]["hold_time_seconds"], 0);
        assert_eq!(value["negotiated_session"]["four_octet_as"], false);
        assert_eq!(value["negotiated_session"]["peer_route_refresh"], false);
        assert_eq!(
            value["negotiated_session"]["peer_enhanced_route_refresh"],
            false
        );
        assert_eq!(value["negotiated_session"]["peer_extended_message"], false);
        assert_eq!(
            value["negotiated_session"]["outbound_max_message_bytes"],
            4096
        );
        assert_eq!(
            value["negotiated_session"]["graceful_restart"]["peer_restart_time_seconds"],
            0
        );
        assert!(
            value["negotiated_session"]["graceful_restart"]
                .get("effective_retention_time_seconds")
                .is_none()
        );
        assert_eq!(
            value["negotiated_session"]["notification_graceful_restart"],
            false
        );
        let negotiated = detail.negotiated_session.as_mut().unwrap();
        negotiated.peer_route_refresh = Some(true);
        negotiated.peer_enhanced_route_refresh = Some(true);
        negotiated.peer_extended_message = Some(true);
        negotiated.outbound_max_message_bytes = Some(65_535);
        let value = serde_json::to_value(&detail).expect("JSON serialize");
        assert_eq!(value["negotiated_session"]["peer_route_refresh"], true);
        assert_eq!(
            value["negotiated_session"]["peer_enhanced_route_refresh"],
            true
        );
        assert_eq!(value["negotiated_session"]["peer_extended_message"], true);
        assert_eq!(
            value["negotiated_session"]["outbound_max_message_bytes"],
            65_535
        );
        assert_eq!(value["graceful_shutdown_advertise_intent"], true);
        assert_eq!(value["selection_deferral"][0]["afi"], 1);
        assert_eq!(value["selection_deferral"][0]["family"], "ipv4_unicast");
        assert_eq!(
            value["selection_deferral"][0]["waiter_state"],
            "awaiting_eor"
        );
        assert_eq!(value["selection_deferral"][0]["waiter_session_id"], 42);
        assert_eq!(value["selection_deferral"][0]["blocking_waiters"], 2);

        // Load-bearing: false remains an explicit operator answer while None
        // is the rolling-upgrade unknown. Collapsing either state makes this red.
        detail.graceful_shutdown_advertise_intent = Some(false);
        let value = serde_json::to_value(&detail).expect("JSON serialize");
        assert_eq!(value["graceful_shutdown_advertise_intent"], false);
        detail.graceful_shutdown_advertise_intent = None;
        detail
            .effective_posture
            .as_mut()
            .unwrap()
            .accept_origin_validation_state = None;
        let value = serde_json::to_value(&detail).expect("JSON serialize");
        assert!(
            value["effective_posture"]
                .get("accept_origin_validation_state")
                .is_none()
        );
        detail.effective_posture = None;
        let value = serde_json::to_value(&detail).expect("JSON serialize");
        // Load-bearing: the nested shape is conditional on the optional
        // top-level field. Unconditionally indexing `effective_posture` makes
        // this inventory check panic against a valid rolling-upgrade payload.
        assert_inventory_json_contract(&value, "neighbor-detail-v2");
        assert!(value.get("effective_posture").is_none());

        detail.negotiation_available = None;
        detail.negotiated_session = None;
        detail.is_dynamic = false;
        detail.accepted_dynamic_range = None;
        let value = serde_json::to_value(&detail).expect("JSON serialize");
        assert!(value.get("graceful_shutdown_advertise_intent").is_none());
        assert!(value.get("negotiation_available").is_none());
        assert!(value.get("negotiated_session").is_none());
        assert_eq!(value["is_dynamic"], false);
        assert!(value.get("accepted_dynamic_range").is_none());
    }

    fn table_fixture() -> Vec<proto::NeighborState> {
        vec![
            proto::NeighborState {
                config: Some(proto::NeighborConfig {
                    address: "10.0.0.1".to_string(),
                    remote_asn: 64512,
                    description: "core-rr-client".to_string(),
                    ..Default::default()
                }),
                state: proto::SessionState::Established as i32,
                uptime_seconds: 3700,
                prefixes_received: 100,
                prefixes_sent: Some(5),
                messages_received: 1234,
                messages_sent: 567,
                flap_count: 2,
                route_reflector_client: true,
                slow_peer: true,
                is_dynamic: true,
                accepted_dynamic_range: Some(proto::AcceptedDynamicNeighborRange {
                    prefix: "10.0.0.0/24".to_string(),
                    peer_group: "core-members".to_string(),
                }),
                ..Default::default()
            },
            proto::NeighborState {
                config: Some(proto::NeighborConfig {
                    address: "2001:db8::2".to_string(),
                    remote_asn: 65001,
                    ..Default::default()
                }),
                state: proto::SessionState::Idle as i32,
                flap_count: 9,
                ..Default::default()
            },
        ]
    }

    #[test]
    fn update_group_comparison_json_is_stable_and_id_free() {
        let value = serde_json::to_value(JsonUpdateGroupComparison {
            primary_neighbor: "192.0.2.1".into(),
            comparison_neighbor: "192.0.2.2".into(),
            verdict: "separate".into(),
            primary_membership: "grouped".into(),
            comparison_membership: "grouped".into(),
            differences: vec!["export_policy".into(), "session_kind".into()],
        })
        .unwrap();
        assert_inventory_json_contract(&value, "neighbor-update-group-comparison-v1");
        assert_eq!(
            value,
            serde_json::json!({
                "primary_neighbor": "192.0.2.1", "comparison_neighbor": "192.0.2.2",
                "verdict": "separate", "primary_membership": "grouped",
                "comparison_membership": "grouped",
                "differences": ["export_policy", "session_kind"]
            })
        );
        assert!(!value.to_string().contains("group:"));
    }

    /// Load-bearing rolling-compatibility proof: ignoring `is_dynamic`,
    /// synthesizing a range from current config, or collapsing absent
    /// provenance into `static` changes one of these exact labels.
    #[test]
    fn neighbor_source_label_distinguishes_static_captured_and_bare_dynamic() {
        let static_peer = proto::NeighborState::default();
        assert_eq!(neighbor_source_label(&static_peer), "static");

        let dynamic_peer = proto::NeighborState {
            is_dynamic: true,
            accepted_dynamic_range: Some(proto::AcceptedDynamicNeighborRange {
                prefix: "10.0.0.0/24".to_string(),
                peer_group: "ix-members".to_string(),
            }),
            ..Default::default()
        };
        assert_eq!(
            neighbor_source_label(&dynamic_peer),
            "dynamic (10.0.0.0/24, group ix-members)"
        );

        let no_range = proto::NeighborState {
            is_dynamic: true,
            ..Default::default()
        };
        assert_eq!(neighbor_source_label(&no_range), "dynamic");

        let retention_only = proto::NeighborState {
            retention_only: Some(true),
            state: proto::SessionState::Idle as i32,
            ..Default::default()
        };
        assert_eq!(
            neighbor_source_label(&retention_only),
            "retention only (no session or configuration)"
        );
        assert!(neighbor_state_label(&retention_only).contains("retention only"));
        assert!(colored_neighbor_state(&retention_only).contains("retention only"));
    }

    /// Pins the default table byte-for-byte: `--wide` must not change
    /// the zero-flag output existing operators and scripts see.
    #[test]
    fn neighbor_table_default_golden() {
        owo_colors::set_override(false);
        let expected = "\
Neighbor    AS    State       Uptime   Rx Pfx Tx Pfx  Description
10.0.0.1    64512 Established 01:01:40    100      5  core-rr-client
2001:db8::2 65001 Idle        00:00:00      0      0  \n";
        let mut bytes = Vec::new();
        write_neighbor_table(&mut bytes, &table_fixture(), false).unwrap();
        assert_eq!(bytes, expected.as_bytes());
    }

    /// Golden wide table: default columns unchanged and in order, then
    /// captured source, MsgRcvd/MsgSent/Flaps/RRC, a compact slow-peer marker,
    /// and the received prefix count (or `-`) last. Load-bearing: removing
    /// the `n.slow_peer` projection drops the `!` from the first row and
    /// makes this golden red.
    #[test]
    fn neighbor_table_wide_golden() {
        owo_colors::set_override(false);
        let expected = "\
Neighbor    AS    State       Uptime   Rx Pfx Tx Pfx Description    Source                                    MsgRcvd MsgSent Flaps RRC Slow PfxRcd
10.0.0.1    64512 Established 01:01:40    100      5 core-rr-client dynamic (10.0.0.0/24, group core-members)    1234     567     2 *   !    100
2001:db8::2 65001 Idle        00:00:00      0      0                static                                          0       0     9          -\n";
        let mut bytes = Vec::new();
        write_neighbor_table(&mut bytes, &table_fixture(), true).unwrap();
        assert_eq!(bytes, expected.as_bytes());
    }

    #[test]
    fn neighbor_table_wide_aligns_wide_characters() {
        let mut peers = table_fixture();
        peers[0].config.as_mut().unwrap().description = "日本語の説明文".into();
        peers[1].config.as_mut().unwrap().description = "Köln".into();
        for peer in &mut peers {
            peer.is_dynamic = false;
        }
        let rendered = render_neighbor_table(&peers, true);
        let columns: Vec<_> = rendered
            .lines()
            .skip(1)
            .map(|line| {
                let before = &line[..line.find("static").unwrap()];
                let double = before.chars().filter(|c| *c > '\u{2e7f}').count();
                before.chars().count() + double
            })
            .collect();
        assert!(
            columns.iter().all(|column| *column == columns[0]),
            "{rendered}"
        );
    }

    #[test]
    fn neighbor_table_marks_only_unavailable_counts() {
        for wide in [false, true] {
            let mut peers = table_fixture();
            peers[1].rib_status = proto::NeighborRibStatus::Timeout.into();
            let rendered = render_neighbor_table(&peers, wide);
            let tx: Vec<_> = rendered
                .lines()
                .skip(1)
                .map(|row| row.split_whitespace().nth(5).unwrap())
                .collect();
            assert_eq!(tx, ["5", "?"]);
        }
    }

    /// A stale row must never render its placeholder state as a prefix
    /// count in PfxRcd, even when the placeholder says Established.
    #[test]
    fn neighbor_table_wide_stale_overrides_pfxrcd() {
        owo_colors::set_override(false);
        let mut neighbors = table_fixture();
        neighbors[0].stale = true;
        let rendered = render_neighbor_table(&neighbors, true);
        let first_row = rendered.lines().nth(1).expect("row rendered");
        assert!(first_row.contains("Stale"), "got: {first_row:?}");
        assert!(first_row.ends_with(" - ") || first_row.trim_end().ends_with(" -"));
        assert!(!first_row.trim_end().ends_with("100"));
    }

    #[test]
    fn neighbor_table_cuts_long_descriptions_only_in_text() {
        owo_colors::set_override(false);
        let mut peers = table_fixture();
        let long = "x".repeat(60);
        peers[0].config.as_mut().unwrap().description = long.clone();
        for wide in [false, true] {
            let rendered = render_neighbor_table(&peers, wide);
            assert!(!rendered.contains(&long), "{rendered}");
            assert!(
                rendered.contains(&format!("{}...", "x".repeat(29))),
                "{rendered}"
            );
        }
        assert_eq!(peers[0].config.as_ref().unwrap().description, long);
    }

    fn route_fixture(stale: bool, llgr_stale: bool) -> proto::Route {
        proto::Route {
            prefix: "10.0.0.0".to_string(),
            prefix_length: 24,
            next_hop: "192.0.2.1".to_string(),
            as_path: vec![65001],
            local_pref: 100,
            best: true,
            stale,
            llgr_stale,
            ..Default::default()
        }
    }

    /// Load-bearing default-path proof: reading the injected clock panics;
    /// enabling the age column unconditionally or changing existing spacing
    /// makes this byte-for-byte golden red.
    #[test]
    fn route_table_no_stale_layout_unchanged() {
        owo_colors::set_override(false);
        let rendered = render_route_table(&[route_fixture(false, false)]);
        assert_eq!(
            rendered,
            concat!(
                "   Prefix      Next Hop  AS Path  LP MED  Origin PathID\n",
                "*> 10.0.0.0/24 192.0.2.1 65001   100   -  igp    \n",
            )
        );
    }

    /// ADR-0141 lease column: appended only when some row is owned, with
    /// `-` for unowned rows and `expired` while a withdrawal is pending.
    #[test]
    fn route_table_shows_lease_column_only_for_owned_routes() {
        owo_colors::set_override(false);
        let mut owned = route_fixture(false, false);
        owned.prefix = "10.0.1.0".to_string();
        owned.injection_owner = "rtbh-pop1".to_string();
        owned.lease_remaining_ms = Some(12_001);
        let mut expired = route_fixture(false, false);
        expired.prefix = "10.0.2.0".to_string();
        expired.injection_owner = "rtbh-pop1".to_string();
        expired.lease_remaining_ms = Some(0);
        assert_eq!(
            render_route_table(&[route_fixture(false, false), owned.clone(), expired]),
            concat!(
                "   Prefix      Next Hop  AS Path  LP MED  Origin PathID Lease\n",
                "*> 10.0.0.0/24 192.0.2.1 65001   100   -  igp           -\n",
                "*> 10.0.1.0/24 192.0.2.1 65001   100   -  igp           rtbh-pop1 00:00:13\n",
                "*> 10.0.2.0/24 192.0.2.1 65001   100   -  igp           rtbh-pop1 expired\n",
            )
        );
        assert_eq!(
            render_route_table_at(&[owned], true, 0),
            concat!(
                "   Prefix      Next Hop  AS Path  LP MED  Origin PathID Age Lease\n",
                "*> 10.0.1.0/24 192.0.2.1 65001   100   -  igp           -   rtbh-pop1 00:00:13\n",
            )
        );
    }

    #[test]
    fn route_table_names_the_configuration_as_path_id() {
        owo_colors::set_override(false);
        let mut own = route_fixture(false, false);
        own.path_id = u32::MAX;
        own.configured = true;
        assert!(render_route_table(&[own.clone()]).ends_with("igp    config\n"));
        own.configured = false;
        assert!(render_route_table(&[own]).ends_with("igp    4294967295\n"));
    }

    /// Load-bearing age proof: treating epoch zero as a real timestamp,
    /// subtracting without saturation, or bypassing the existing duration
    /// formatter changes one exact row and makes this golden red.
    #[test]
    fn route_table_age_marks_unknown_old_and_future_timestamps() {
        owo_colors::set_override(false);
        let unknown = route_fixture(false, false);
        let mut old = route_fixture(false, false);
        old.prefix = "10.0.1.0".to_string();
        old.received_at_epoch_seconds = 339;
        let mut future = route_fixture(false, false);
        future.prefix = "10.0.2.0".to_string();
        future.received_at_epoch_seconds = 4_001;

        assert_eq!(
            render_route_table_at(&[unknown, old, future], true, 4_000),
            concat!(
                "   Prefix      Next Hop  AS Path  LP MED  Origin PathID Age\n",
                "*> 10.0.0.0/24 192.0.2.1 65001   100   -  igp           -\n",
                "*> 10.0.1.0/24 192.0.2.1 65001   100   -  igp           01:01:01\n",
                "*> 10.0.2.0/24 192.0.2.1 65001   100   -  igp           00:00:00\n",
            )
        );
    }

    #[test]
    fn route_table_marks_unreachable_next_hop_only_when_reported() {
        owo_colors::set_override(false);
        let neutral = route_fixture(false, false);
        assert!(!render_route_table(std::slice::from_ref(&neutral)).contains("unreachable"));
        let mut reachable = neutral.clone();
        reachable.next_hop_unreachable = Some(false);
        assert!(!render_route_table(&[reachable]).contains("unreachable"));
        let mut unreachable = neutral;
        unreachable.next_hop_unreachable = Some(true);
        let rendered = render_route_table(&[unreachable]);
        assert!(
            rendered.contains("192.0.2.1 (unreachable)"),
            "got: {rendered:?}"
        );
    }

    /// A GR-stale route widens the marker column with an "S" (stale,
    /// RFC 4724) or "L" (LLGR stale, RFC 9494) flag; unflagged rows
    /// stay aligned (LAN-347).
    #[test]
    fn route_table_marks_stale_routes() {
        owo_colors::set_override(false);
        let mut llgr = route_fixture(true, true);
        llgr.best = false;
        let routes = [
            route_fixture(false, false),
            route_fixture(true, false),
            llgr,
        ];
        let rendered = render_route_table(&routes);
        let lines: Vec<&str> = rendered.lines().collect();
        assert!(lines[0].starts_with("    Prefix"), "got: {:?}", lines[0]);
        assert!(
            lines[1].starts_with(" *> 10.0.0.0/24"),
            "got: {:?}",
            lines[1]
        );
        assert!(
            lines[2].starts_with("S*> 10.0.0.0/24"),
            "got: {:?}",
            lines[2]
        );
        assert!(
            lines[3].starts_with("L   10.0.0.0/24"),
            "got: {:?}",
            lines[3]
        );
    }

    #[test]
    fn shared_family_parser_accepts_aliases_and_lists_accepted_names() {
        assert_eq!(canonical_family("vpnv4"), Some("l3vpn_ipv4_unicast"));
        assert_eq!(canonical_family("evpn"), Some("l2vpn_evpn"));
        assert!(family_filter("vpnv4", VPN_FAMILIES).is_ok());
        assert!(family_filter("labeled-v6", LABELED_FAMILIES).is_ok());
        assert!(parse_family_in("bgp_ls", BGPLS_FAMILIES).is_ok());
        assert!(family_filter("evpn", &[]).is_ok());
        let error = family_filter("vpnv4", UNICAST_FAMILIES)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "unsupported address family: vpnv4; expected one of: ipv4_unicast (ipv4), ipv6_unicast (ipv6)"
        );
    }
}
