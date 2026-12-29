//! RFC 7432 EVPN NLRI codec and types.
//!
//! EVPN NLRI is a typed TLV format carried under AFI=25 / SAFI=70. Each NLRI
//! entry has a 1-byte route type, 1-byte length, and a type-specific payload.
//! Six route types are supported:
//!
//! - Type 1: Ethernet Auto-Discovery (EAD) — per-ES (ethernet_tag=MAX_ET) or per-EVI
//! - Type 2: MAC/IP Advertisement
//! - Type 3: Inclusive Multicast Ethernet Tag (IMET)
//! - Type 4: Ethernet Segment (ES)
//! - Type 5: IP Prefix Route (RFC 9136)
//! - Type 6: Selective Multicast Ethernet Tag (SMET, RFC 9251)
//!
//! This module is the structural codec — no semantic interpretation of RDs,
//! ESIs, MACs, or labels. Upstream layers (RIB, best-path) apply meaning.
//!
//! The module intentionally splits route payload from route identity:
//! [`EvpnRoute`] carries the full wire payload (needed for encoding and
//! reflection), while [`EvpnRouteKey`] carries only the RFC 7432 identifying
//! fields per route type (used as a HashMap key in the RIB).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{DecodeError, EncodeError};
use crate::nlri::{Ipv4Prefix, Ipv6Prefix};

// ---------------------------------------------------------------------------
// Core primitive types
// ---------------------------------------------------------------------------

/// Ethernet Tag ID — 32-bit namespace identifier within an EVI (RFC 7432 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EthernetTagId(pub u32);

impl EthernetTagId {
    /// `MAX_ET` (RFC 7432 §6) — Ethernet Tag 0xFFFFFFFF, used by EAD-per-ES routes.
    pub const MAX_ET: Self = Self(0xFFFF_FFFF);

    /// Returns `true` if this tag equals `MAX_ET` (EAD per-ES discriminator).
    #[must_use]
    pub fn is_max_et(&self) -> bool {
        self.0 == Self::MAX_ET.0
    }
}

impl fmt::Display for EthernetTagId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_max_et() {
            write!(f, "MAX_ET")
        } else {
            write!(f, "{}", self.0)
        }
    }
}

/// 48-bit Ethernet MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    /// Construct from a raw 6-byte array.
    #[must_use]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// The underlying 6 bytes.
    #[must_use]
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let o = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            o[0], o[1], o[2], o[3], o[4], o[5]
        )
    }
}

/// 10-byte Ethernet Segment Identifier (RFC 7432 §5).
///
/// ESI type is encoded in the first byte; the remaining 9 bytes carry the
/// type-specific value. The codec stores ESIs opaquely — consumers that
/// need to interpret the ESI type (LACP-derived, MSTP, etc.) must do so on
/// the raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EthernetSegmentIdentifier(pub [u8; 10]);

impl EthernetSegmentIdentifier {
    /// Reserved ESI 0 (all ten bytes zero) — denotes a single-homed site
    /// (RFC 7432 §5).
    pub const ZERO: Self = Self([0u8; 10]);

    /// Construct from a raw 10-byte array.
    #[must_use]
    pub const fn new(bytes: [u8; 10]) -> Self {
        Self(bytes)
    }

    /// The underlying 10 bytes.
    #[must_use]
    pub const fn octets(&self) -> [u8; 10] {
        self.0
    }

    /// ESI Type (first byte per RFC 7432 §5).
    #[must_use]
    pub const fn esi_type(&self) -> u8 {
        self.0[0]
    }

    /// Returns `true` if all 10 bytes are zero (ESI Type 0, single-homed).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

impl fmt::Display for EthernetSegmentIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ":")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Route Distinguisher (RFC 4364 §4.2) — 8-byte administratively-assigned
/// identifier that makes VPN routes unique across EVIs.
///
/// RFC 4364 defines three encodings, distinguished by the first 2 bytes
/// (Type field). The codec preserves the raw 8 bytes and exposes typed
/// decode helpers; it never rejects unknown RD types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteDistinguisher(pub [u8; 8]);

impl RouteDistinguisher {
    /// All-zero RD, used where a valid RD is required but none is meaningful.
    pub const ZERO: Self = Self([0u8; 8]);

    /// Construct from a raw 8-byte array.
    #[must_use]
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// The underlying 8 bytes.
    #[must_use]
    pub const fn octets(&self) -> [u8; 8] {
        self.0
    }

    /// RD type (first 2 bytes, big-endian).
    #[must_use]
    pub fn rd_type(&self) -> u16 {
        u16::from_be_bytes([self.0[0], self.0[1]])
    }
}

impl fmt::Display for RouteDistinguisher {
    /// Format per RFC 4364 §4.2:
    /// - Type 0: `<admin-asn-16>:<assigned-32>`
    /// - Type 1: `<admin-ipv4>:<assigned-16>`
    /// - Type 2: `<admin-asn-32>:<assigned-16>`
    /// - Other: hex-encoded fallback.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        match self.rd_type() {
            0 => {
                let asn = u16::from_be_bytes([b[2], b[3]]);
                let assigned = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
                write!(f, "{asn}:{assigned}")
            }
            1 => {
                let ip = Ipv4Addr::new(b[2], b[3], b[4], b[5]);
                let assigned = u16::from_be_bytes([b[6], b[7]]);
                write!(f, "{ip}:{assigned}")
            }
            2 => {
                let asn = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                let assigned = u16::from_be_bytes([b[6], b[7]]);
                write!(f, "{asn}:{assigned}")
            }
            _ => {
                write!(f, "0x")?;
                for byte in b {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

/// Errors returned by `RouteDistinguisher::from_str` when a textual RD
/// fails to parse against the RFC 4364 §4.2 encodings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteDistinguisherParseError {
    /// A raw fallback was not exactly `0x` plus 16 hexadecimal digits, or
    /// encoded one of the three RD types that has a structured text form.
    InvalidHexFallback(String),
    /// No `:` separates the administrator and assigned number. An extra
    /// `:` is part of the invalid assigned number instead.
    MissingColon,
    /// The administrator field could not be parsed as either an ASN
    /// (`u32`) or an IPv4 address.
    InvalidAdministrator(String),
    /// The assigned-number field could not be parsed as an unsigned integer
    /// (`u64`).
    InvalidAssignedNumber(String),
    /// The assigned-number value exceeded the per-RD-type maximum
    /// (`u32::MAX` for type 0, `u16::MAX` for types 1 and 2).
    AssignedNumberOutOfRange {
        /// Parsed assigned-number value.
        value: u64,
        /// Largest value allowed for the inferred RD type.
        max: u64,
    },
}

impl fmt::Display for RouteDistinguisherParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHexFallback(s) => write!(
                f,
                "invalid RD hex fallback {s:?}: expected `0x` plus 16 hexadecimal digits for an unknown RD type"
            ),
            Self::MissingColon => write!(
                f,
                "expected RD in form `<asn|ipv4>:<assigned>`, missing `:`"
            ),
            Self::InvalidAdministrator(s) => write!(
                f,
                "invalid RD administrator {s:?}: expected ASN (u32) or IPv4 address"
            ),
            Self::InvalidAssignedNumber(s) => {
                write!(
                    f,
                    "invalid RD assigned number {s:?}: expected non-negative integer"
                )
            }
            Self::AssignedNumberOutOfRange { value, max } => write!(
                f,
                "RD assigned number {value} exceeds maximum {max} for the inferred RD type"
            ),
        }
    }
}

impl std::error::Error for RouteDistinguisherParseError {}

impl std::str::FromStr for RouteDistinguisher {
    type Err = RouteDistinguisherParseError;

    /// Parse the textual RD encodings from RFC 4364 §4.2.
    ///
    /// - `<u16-asn>:<u32-assigned>`  → Type 0
    /// - `<ipv4>:<u16-assigned>`     → Type 1
    /// - `<u32-asn>:<u16-assigned>`  → Type 2 (when ASN > 65535)
    /// - `0x<16-hex-digits>`         → unknown type, matching its display form
    ///
    /// Disambiguation between Type 0 and Type 2 follows the convention
    /// adopted by FRR / Cisco / Junos: an `asn:value` form with
    /// `asn ≤ 65535` is Type 0; otherwise Type 2.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(hex) = s.strip_prefix("0x") {
            if hex.len() != 16 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(RouteDistinguisherParseError::InvalidHexFallback(
                    s.to_string(),
                ));
            }
            let raw = u64::from_str_radix(hex, 16)
                .map_err(|_| RouteDistinguisherParseError::InvalidHexFallback(s.to_string()))?;
            let rd = Self(raw.to_be_bytes());
            if rd.rd_type() <= 2 {
                return Err(RouteDistinguisherParseError::InvalidHexFallback(
                    s.to_string(),
                ));
            }
            return Ok(rd);
        }

        let (admin, assigned) = s
            .split_once(':')
            .ok_or(RouteDistinguisherParseError::MissingColon)?;
        let assigned_u64 = parse_unsigned(assigned)?;

        if let Ok(ipv4) = admin.parse::<Ipv4Addr>() {
            // Type 1: IPv4 admin + 2-byte assigned.
            let assigned_u16 = u16::try_from(assigned_u64).map_err(|_| {
                RouteDistinguisherParseError::AssignedNumberOutOfRange {
                    value: assigned_u64,
                    max: u64::from(u16::MAX),
                }
            })?;
            let mut bytes = [0u8; 8];
            bytes[0..2].copy_from_slice(&1u16.to_be_bytes());
            bytes[2..6].copy_from_slice(&ipv4.octets());
            bytes[6..8].copy_from_slice(&assigned_u16.to_be_bytes());
            return Ok(Self(bytes));
        }

        let asn = admin
            .parse::<u32>()
            .map_err(|_| RouteDistinguisherParseError::InvalidAdministrator(admin.to_string()))?;

        if let Ok(asn_u16) = u16::try_from(asn) {
            // Type 0: 2-byte ASN + 4-byte assigned.
            let assigned_u32 = u32::try_from(assigned_u64).map_err(|_| {
                RouteDistinguisherParseError::AssignedNumberOutOfRange {
                    value: assigned_u64,
                    max: u64::from(u32::MAX),
                }
            })?;
            let mut bytes = [0u8; 8];
            bytes[0..2].copy_from_slice(&0u16.to_be_bytes());
            bytes[2..4].copy_from_slice(&asn_u16.to_be_bytes());
            bytes[4..8].copy_from_slice(&assigned_u32.to_be_bytes());
            Ok(Self(bytes))
        } else {
            // Type 2: 4-byte ASN + 2-byte assigned.
            let assigned_u16 = u16::try_from(assigned_u64).map_err(|_| {
                RouteDistinguisherParseError::AssignedNumberOutOfRange {
                    value: assigned_u64,
                    max: u64::from(u16::MAX),
                }
            })?;
            let mut bytes = [0u8; 8];
            bytes[0..2].copy_from_slice(&2u16.to_be_bytes());
            bytes[2..6].copy_from_slice(&asn.to_be_bytes());
            bytes[6..8].copy_from_slice(&assigned_u16.to_be_bytes());
            Ok(Self(bytes))
        }
    }
}

fn parse_unsigned(s: &str) -> Result<u64, RouteDistinguisherParseError> {
    s.parse::<u64>()
        .map_err(|_| RouteDistinguisherParseError::InvalidAssignedNumber(s.to_string()))
}

/// A 3-byte MPLS label field (RFC 3032) as carried in EVPN NLRI.
///
/// For VXLAN-encapsulated EVPN (RFC 8365), the 24-bit label field carries
/// a 24-bit VNI. The codec does not distinguish — consumers interpret the
/// value based on the Encapsulation extended community.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MplsLabel(pub u32);

impl MplsLabel {
    /// Construct from a raw 24-bit value (upper 8 bits ignored).
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value & 0x00FF_FFFF)
    }

    /// Raw 24-bit value.
    #[must_use]
    pub const fn value(&self) -> u32 {
        self.0
    }

    /// Interpret this field as a VXLAN VNI (RFC 8365 §5.1.3).
    ///
    /// The label field on the wire is `(label << 4) | (TC << 1) | S` when
    /// used for MPLS, but for VXLAN the full 24 bits are the VNI; use
    /// [`Self::as_mpls_label`] when the encapsulation is MPLS.
    #[must_use]
    pub const fn as_vni(&self) -> u32 {
        self.0
    }

    /// Extract the 20-bit MPLS label field (upper 20 bits of the 24-bit word).
    #[must_use]
    pub const fn as_mpls_label(&self) -> u32 {
        self.0 >> 4
    }
}

/// An IP prefix encoded inside an EVPN Type 5 NLRI — IPv4 or IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EvpnIpPrefixValue {
    /// IPv4 prefix.
    V4(Ipv4Prefix),
    /// IPv6 prefix.
    V6(Ipv6Prefix),
}

impl fmt::Display for EvpnIpPrefixValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(p) => write!(f, "{}/{}", p.addr, p.len),
            Self::V6(p) => write!(f, "{}/{}", p.addr, p.len),
        }
    }
}

// ---------------------------------------------------------------------------
// Per-route-type payload structs
// ---------------------------------------------------------------------------

/// Type 1: Ethernet Auto-Discovery per-ES route (RFC 7432 §7.1).
///
/// Ethernet Tag field MUST be `MAX_ET` (RFC 7432 §8.2.1); discriminated
/// from per-EVI by value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnEadPerEs {
    /// Route Distinguisher.
    pub rd: RouteDistinguisher,
    /// Ethernet Segment Identifier (normally non-zero; zero is decoded).
    pub esi: EthernetSegmentIdentifier,
    /// Ethernet Tag (must be `MAX_ET` for per-ES).
    pub ethernet_tag: EthernetTagId,
    /// MPLS label — MUST be 0 in an EAD-per-ES route (RFC 7432 §8.2.1);
    /// the ESI label travels in an extended community.
    pub label: MplsLabel,
}

/// Type 1: Ethernet Auto-Discovery per-EVI route (RFC 7432 §7.1).
///
/// Same wire shape as per-ES but Ethernet Tag is a real EVI/bridge-domain
/// identifier rather than `MAX_ET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnEadPerEvi {
    /// Route Distinguisher.
    pub rd: RouteDistinguisher,
    /// Ethernet Segment Identifier (ZERO for a single-homed VPWS CE, RFC 8214).
    pub esi: EthernetSegmentIdentifier,
    /// Ethernet Tag identifying the EVI / bridge domain.
    pub ethernet_tag: EthernetTagId,
    /// MPLS label / VNI for this EVI on this ES.
    pub label: MplsLabel,
}

/// Type 2: MAC/IP Advertisement route (RFC 7432 §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnMacIp {
    /// Route Distinguisher.
    pub rd: RouteDistinguisher,
    /// Ethernet Segment Identifier (may be ZERO for single-homed CE).
    pub esi: EthernetSegmentIdentifier,
    /// Ethernet Tag identifying the EVI / bridge domain.
    pub ethernet_tag: EthernetTagId,
    /// MAC address being advertised. The MAC Address Length is always 48:
    /// a zero-length route is never decoded into this type, so its key
    /// cannot alias this one (RFC 7432 §7.2, RFC 9135 §9.1.1).
    pub mac: MacAddress,
    /// Host IP address, if any. Wire length is 0, 4, or 16 bytes.
    pub ip: Option<IpAddr>,
    /// Primary MPLS label / VNI (present on all Type 2 routes).
    pub label1: MplsLabel,
    /// Secondary label for symmetric IRB (RFC 9135), if present.
    pub label2: Option<MplsLabel>,
}

/// Type 3: Inclusive Multicast Ethernet Tag route (RFC 7432 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnImet {
    /// Route Distinguisher.
    pub rd: RouteDistinguisher,
    /// Ethernet Tag identifying the EVI / bridge domain.
    pub ethernet_tag: EthernetTagId,
    /// Originator Router IP. Wire length is 4 or 16 bytes.
    pub originator_ip: IpAddr,
}

/// Type 4: Ethernet Segment route (RFC 7432 §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnEs {
    /// Route Distinguisher.
    pub rd: RouteDistinguisher,
    /// Ethernet Segment Identifier. Must be non-zero in an announcement;
    /// [`validate_evpn_announcements`] rejects zero.
    pub esi: EthernetSegmentIdentifier,
    /// Originator Router IP. Wire length is 4 or 16 bytes.
    pub originator_ip: IpAddr,
}

/// Type 5: IP Prefix route (RFC 9136).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnIpPrefixRoute {
    /// Route Distinguisher.
    pub rd: RouteDistinguisher,
    /// Ethernet Segment Identifier (may be ZERO). At most one of `esi` and
    /// `gateway` may be non-zero in an announcement (RFC 9136 §3.2).
    pub esi: EthernetSegmentIdentifier,
    /// Ethernet Tag (often 0 for Type 5).
    pub ethernet_tag: EthernetTagId,
    /// IP prefix being advertised (IPv4 or IPv6).
    pub prefix: EvpnIpPrefixValue,
    /// Gateway IP address. Same family as `prefix`. May be 0.0.0.0 / ::.
    pub gateway: IpAddr,
    /// MPLS label / L3 VNI.
    pub label: MplsLabel,
}

/// Type 6: Selective Multicast Ethernet Tag route (RFC 9251 §9.1).
///
/// `None` represents a source or group wildcard. Source and group addresses
/// share a family; the originator family is independent. Flags are mutable
/// payload, not part of the route key. Reserved flag bits are preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnSmet {
    /// Route Distinguisher.
    pub rd: RouteDistinguisher,
    /// Ethernet Tag identifying the EVI / bridge domain.
    pub ethernet_tag: EthernetTagId,
    /// Source address, or wildcard.
    pub source_ip: Option<IpAddr>,
    /// Group address, or wildcard (only with a wildcard source).
    pub group_ip: Option<IpAddr>,
    /// Originator Router IP, independent of the source/group family.
    pub originator_ip: IpAddr,
    /// Complete flags byte, including uninterpreted reserved high bits.
    pub flags: u8,
}

impl EvpnSmet {
    fn valid_shape(&self) -> bool {
        match (self.source_ip, self.group_ip) {
            (None, _) => true,
            (Some(source), Some(group)) => source.is_ipv4() == group.is_ipv4(),
            (Some(_), None) => false,
        }
    }

    /// Validate announcement flags for context-free route reflection.
    ///
    /// RFC 9251 §§9.1/10 and RFC 9625 §3.3 permit the wildcard zero-flag
    /// profile. A familyless (*,*) accepts either family's wildcard profile;
    /// the originator address does not determine that family. Withdrawals
    /// bypass this check and use the flags-free key.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid source/group shape or flag profile.
    pub fn validate_announcement(&self) -> Result<(), DecodeError> {
        let flags = self.flags & 0x0f;
        let valid = self.valid_shape()
            && match (self.source_ip, self.group_ip) {
                (None, None) => matches!(flags, 0..=3 | 8..=15),
                (None, Some(IpAddr::V4(_))) => matches!(flags, 0 | 2 | 3 | 8 | 10..=15),
                (Some(_), Some(IpAddr::V4(_))) => matches!(flags, 4 | 5 | 12 | 13),
                (None, Some(IpAddr::V6(_))) => matches!(flags, 0 | 1 | 8..=11),
                (Some(_), Some(IpAddr::V6(_))) => matches!(flags, 2 | 10),
                (Some(_), None) => false,
            };
        if valid {
            Ok(())
        } else {
            Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("EVPN Type 6 invalid announcement profile: {self:?}"),
            })
        }
    }
}

/// Validate announcement-only semantics after structural EVPN decoding.
///
/// Keep the decoded routes on failure: RFC 7606 recovery needs every
/// announcement key, including valid siblings. Do not apply to withdrawals.
/// The RFC 9136 §3.2 Type 5 rules on an invalid Router's MAC, and on a zero
/// ESI, gateway IP, Router's MAC and label, need the UPDATE's extended
/// communities, so only the revised UPDATE parser applies them.
///
/// # Errors
///
/// Returns the first invalid Type 6 announcement profile, zero-ESI Type 4
/// announcement, or Type 5 announcement with both a non-zero ESI and a
/// non-zero gateway IP.
pub fn validate_evpn_announcements(routes: &[EvpnRoute]) -> Result<(), DecodeError> {
    for route in routes {
        match route {
            EvpnRoute::Smet(smet) => smet.validate_announcement()?,
            // RFC 7432 §§5, 8.1: an ES route identifies a multihomed
            // segment, whose ESI is non-zero.
            EvpnRoute::Es(es) if es.esi.is_zero() => {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: "EVPN Type 4 ES route with all-zero ESI (RFC 7432 §8.1.1)".into(),
                });
            }
            // RFC 9136 §3.2: ESI and GW IP each name an Overlay Index; they
            // "MUST NOT both be non-zero", and such a route "SHOULD be treat
            // as withdraw".
            EvpnRoute::IpPrefix(r) if !r.esi.is_zero() && !r.gateway.is_unspecified() => {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: "EVPN Type 5 route with non-zero ESI and non-zero gateway IP \
                             (RFC 9136 §3.2)"
                        .into(),
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// RFC 9136 §3.2 rules that need the EVPN Router's MAC Extended Community
/// (RFC 9135 §8.1). Only the first Router's MAC counts (RFC 9135 §8.1).
///
/// - Table 1 note: a "Non-Zero" MAC must be a valid MAC; "Examples of
///   invalid MAC addresses are broadcast or multicast MAC addresses. The
///   route MUST be treat as withdraw in case of an invalid MAC address."
///   The note qualifies the MAC column of every Table 1 row, so, as in FRR,
///   it applies to any Type 5 announcement, not only when the MAC is the
///   Overlay Index.
/// - "A route where ESI, GW IP, MAC, and Label are all zero at the same time
///   SHOULD be treat as withdraw." Absent counts as zero (Table 1 note), and,
///   as in FRR, so does a present all-zero MAC. Label is the raw 3-octet
///   field, so a non-zero VNI (RFC 8365) never matches.
///
/// Needs the UPDATE's extended communities, so it runs in the revised UPDATE
/// parser, not in [`validate_evpn_announcements`]. Announcements only.
pub(crate) fn validate_type5_router_mac(
    routes: &[EvpnRoute],
    extended_communities: &[crate::ExtendedCommunity],
) -> Result<(), DecodeError> {
    let router_mac = extended_communities
        .iter()
        .find_map(|community| community.as_router_mac())
        .unwrap_or([0; 6]);
    // The I/G bit marks a group address; broadcast has it set too.
    let detail = if router_mac[0] & 0x01 != 0
        && routes
            .iter()
            .any(|route| matches!(route, EvpnRoute::IpPrefix(_)))
    {
        "EVPN Type 5 route with a multicast or broadcast Router's MAC (RFC 9136 §3.2)"
    } else if router_mac == [0; 6]
        && routes.iter().any(|route| {
            matches!(route, EvpnRoute::IpPrefix(r)
                if r.esi.is_zero() && r.gateway.is_unspecified() && r.label.value() == 0)
        })
    {
        "EVPN Type 5 route with zero ESI, gateway IP, Router's MAC and label (RFC 9136 §3.2)"
    } else {
        return Ok(());
    };
    Err(DecodeError::MalformedField {
        message_type: "UPDATE",
        detail: detail.into(),
    })
}

// ---------------------------------------------------------------------------
// EvpnRoute + EvpnRouteKey top-level enums
// ---------------------------------------------------------------------------

/// A single EVPN NLRI entry, one of six supported route types.
///
/// This carries the full wire payload — needed for round-trip encoding and
/// for reflection through a route reflector. For a minimal hashable
/// identifier suitable as a RIB key, see [`EvpnRouteKey`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EvpnRoute {
    /// Type 1 — EAD per-ES.
    EadPerEs(EvpnEadPerEs),
    /// Type 1 — EAD per-EVI.
    EadPerEvi(EvpnEadPerEvi),
    /// Type 2 — MAC/IP Advertisement.
    MacIp(EvpnMacIp),
    /// Type 3 — Inclusive Multicast Ethernet Tag.
    Imet(EvpnImet),
    /// Type 4 — Ethernet Segment.
    Es(EvpnEs),
    /// Type 5 — IP Prefix (RFC 9136).
    IpPrefix(EvpnIpPrefixRoute),
    /// Type 6 — Selective Multicast Ethernet Tag (RFC 9251).
    Smet(EvpnSmet),
}

impl EvpnRoute {
    /// Wire route-type byte (1..=6).
    #[must_use]
    pub const fn route_type(&self) -> u8 {
        match self {
            Self::EadPerEs(_) | Self::EadPerEvi(_) => 1,
            Self::MacIp(_) => 2,
            Self::Imet(_) => 3,
            Self::Es(_) => 4,
            Self::IpPrefix(_) => 5,
            Self::Smet(_) => 6,
        }
    }

    /// Identifying subset of the route, suitable as a RIB key.
    #[must_use]
    pub fn key(&self) -> EvpnRouteKey {
        match self {
            Self::EadPerEs(r) => EvpnRouteKey::EadPerEs {
                rd: r.rd,
                esi: r.esi,
                ethernet_tag: r.ethernet_tag,
            },
            Self::EadPerEvi(r) => EvpnRouteKey::EadPerEvi {
                rd: r.rd,
                esi: r.esi,
                ethernet_tag: r.ethernet_tag,
            },
            Self::MacIp(r) => EvpnRouteKey::MacIp {
                rd: r.rd,
                ethernet_tag: r.ethernet_tag,
                mac: r.mac,
                ip: r.ip,
            },
            Self::Imet(r) => EvpnRouteKey::Imet {
                rd: r.rd,
                ethernet_tag: r.ethernet_tag,
                originator_ip: r.originator_ip,
            },
            Self::Es(r) => EvpnRouteKey::Es {
                rd: r.rd,
                esi: r.esi,
                originator_ip: r.originator_ip,
            },
            Self::IpPrefix(r) => EvpnRouteKey::IpPrefix {
                rd: r.rd,
                ethernet_tag: r.ethernet_tag,
                prefix: r.prefix,
            },
            Self::Smet(r) => EvpnRouteKey::Smet {
                rd: r.rd,
                ethernet_tag: r.ethernet_tag,
                source_ip: r.source_ip,
                group_ip: r.group_ip,
                originator_ip: r.originator_ip,
            },
        }
    }
}

/// Identifying subset of an EVPN route — the fields that make two routes
/// distinct per RFC 7432 (RFC 9136 for Type 5, RFC 9251 for Type 6).
/// Suitable as a `HashMap` key in the RIB.
///
/// EAD per-ES and EAD per-EVI share a wire format but get distinct variants
/// here so the RIB never accidentally collapses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EvpnRouteKey {
    /// Type 1 per-ES key.
    EadPerEs {
        /// Route Distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet Segment Identifier.
        esi: EthernetSegmentIdentifier,
        /// Ethernet Tag (`MAX_ET` for per-ES).
        ethernet_tag: EthernetTagId,
    },
    /// Type 1 per-EVI key.
    EadPerEvi {
        /// Route Distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet Segment Identifier.
        esi: EthernetSegmentIdentifier,
        /// Ethernet Tag identifying the EVI.
        ethernet_tag: EthernetTagId,
    },
    /// Type 2 key — RD, tag, MAC, optional IP.
    MacIp {
        /// Route Distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet Tag identifying the EVI.
        ethernet_tag: EthernetTagId,
        /// MAC address.
        mac: MacAddress,
        /// Optional host IP (0, 32, or 128 bits on the wire).
        ip: Option<IpAddr>,
    },
    /// Type 3 key.
    Imet {
        /// Route Distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet Tag identifying the EVI.
        ethernet_tag: EthernetTagId,
        /// Originator Router IP.
        originator_ip: IpAddr,
    },
    /// Type 4 key.
    Es {
        /// Route Distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet Segment Identifier.
        esi: EthernetSegmentIdentifier,
        /// Originator Router IP.
        originator_ip: IpAddr,
    },
    /// Type 5 key.
    IpPrefix {
        /// Route Distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet Tag.
        ethernet_tag: EthernetTagId,
        /// IP prefix.
        prefix: EvpnIpPrefixValue,
    },
    /// Type 6 key — flags are deliberately excluded (RFC 9251 §9.1).
    Smet {
        /// Route Distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet Tag.
        ethernet_tag: EthernetTagId,
        /// Source address, or wildcard.
        source_ip: Option<IpAddr>,
        /// Group address, or wildcard.
        group_ip: Option<IpAddr>,
        /// Originator Router IP, with its own address-family identity.
        originator_ip: IpAddr,
    },
}

impl EvpnRouteKey {
    /// Wire route-type byte (1..=6).
    #[must_use]
    pub const fn route_type(&self) -> u8 {
        match self {
            Self::EadPerEs { .. } | Self::EadPerEvi { .. } => 1,
            Self::MacIp { .. } => 2,
            Self::Imet { .. } => 3,
            Self::Es { .. } => 4,
            Self::IpPrefix { .. } => 5,
            Self::Smet { .. } => 6,
        }
    }
}

/// Whether an EVPN route-type byte names a route the kernel dataplane
/// consumes.
///
/// Types 1 (Ethernet A-D per-ES/per-EVI), 2 (MAC/IP Advertisement), 3
/// (Inclusive Multicast Ethernet Tag), and 5 (IP Prefix) carry forwarding
/// state — MAC/IP bindings, per-ES mass withdraw and local bias,
/// ingress-replication flood destinations, and IP prefixes — and may reach
/// the FDB/VXLAN programmer. Type 4 (Ethernet Segment) drives DF election
/// only and Type 6 (SMET) carries multicast membership, so neither must
/// reach it.
#[must_use]
pub const fn is_dataplane_route_type(route_type: u8) -> bool {
    matches!(route_type, 1 | 2 | 3 | 5)
}

// ---------------------------------------------------------------------------
// Decode helpers
// ---------------------------------------------------------------------------

fn decode_rd(buf: &[u8]) -> Result<RouteDistinguisher, DecodeError> {
    if buf.len() < 8 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN NLRI truncated: expected 8-byte Route Distinguisher".to_string(),
        });
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buf[..8]);
    Ok(RouteDistinguisher(bytes))
}

fn decode_esi(buf: &[u8]) -> Result<EthernetSegmentIdentifier, DecodeError> {
    if buf.len() < 10 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN NLRI truncated: expected 10-byte ESI".to_string(),
        });
    }
    let mut bytes = [0u8; 10];
    bytes.copy_from_slice(&buf[..10]);
    Ok(EthernetSegmentIdentifier(bytes))
}

fn decode_ethernet_tag(buf: &[u8]) -> Result<EthernetTagId, DecodeError> {
    if buf.len() < 4 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN NLRI truncated: expected 4-byte Ethernet Tag".to_string(),
        });
    }
    Ok(EthernetTagId(u32::from_be_bytes([
        buf[0], buf[1], buf[2], buf[3],
    ])))
}

fn decode_mpls_label(buf: &[u8]) -> Result<MplsLabel, DecodeError> {
    if buf.len() < 3 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN NLRI truncated: expected 3-byte MPLS label".to_string(),
        });
    }
    // 24-bit value stored in 3 bytes, big-endian.
    let value = (u32::from(buf[0]) << 16) | (u32::from(buf[1]) << 8) | u32::from(buf[2]);
    Ok(MplsLabel(value))
}

fn decode_ip_addr(buf: &[u8], len: usize, field: &str) -> Result<IpAddr, DecodeError> {
    match len {
        4 => {
            if buf.len() < 4 {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: format!("EVPN NLRI truncated: expected 4 bytes for {field}"),
                });
            }
            Ok(IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3])))
        }
        16 => {
            if buf.len() < 16 {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: format!("EVPN NLRI truncated: expected 16 bytes for {field}"),
                });
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        other => Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!("EVPN NLRI {field} length {other} (expected 4 or 16)"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Per-route-type decode
// ---------------------------------------------------------------------------

fn decode_type1(payload: &[u8]) -> Result<EvpnRoute, DecodeError> {
    // RD (8) | ESI (10) | Ethernet Tag (4) | MPLS Label (3) = 25 bytes
    if payload.len() != 25 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!("EVPN Type 1 payload length {} (expected 25)", payload.len()),
        });
    }
    let rd = decode_rd(&payload[0..8])?;
    // ESI 0 is valid: RFC 8214 §4 sends it in a single-homed VPWS per-EVI
    // A-D route, and RFC 7432 §8.2.1 only calls a per-ES A-D route for
    // ESI 0 "not needed".
    let esi = decode_esi(&payload[8..18])?;
    let ethernet_tag = decode_ethernet_tag(&payload[18..22])?;
    let label = decode_mpls_label(&payload[22..25])?;
    if ethernet_tag.is_max_et() {
        Ok(EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd,
            esi,
            ethernet_tag,
            label,
        }))
    } else {
        Ok(EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd,
            esi,
            ethernet_tag,
            label,
        }))
    }
}

/// Decode a Type 2 payload. `Ok(None)` is a structurally valid route whose
/// MAC Address Length is 0 (RFC 9135 §9.1.1). `EvpnMacIp` has no
/// MAC-length field, so that route is never represented: keying it would
/// alias the 48-bit route for the same MAC (RFC 7432 §7.2 includes the MAC
/// Address Length in the route key).
fn decode_type2(payload: &[u8]) -> Result<Option<EvpnRoute>, DecodeError> {
    // RD (8) | ESI (10) | Ethernet Tag (4) | MAC Addr Len (1) | MAC (6) |
    //   IP Addr Len (1, bits) | IP (0/4/16) | Label1 (3) | [Label2 (3)]
    if payload.len() < 25 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "EVPN Type 2 payload too short: {} bytes (need at least 25)",
                payload.len()
            ),
        });
    }
    let rd = decode_rd(&payload[0..8])?;
    let esi = decode_esi(&payload[8..18])?;
    let ethernet_tag = decode_ethernet_tag(&payload[18..22])?;
    let mac_addr_len = payload[22];
    // RFC 7432 §7.2 keeps the MAC field at 6 octets, so a zero-length MAC
    // still parses; RFC 9135 §9.1.1 makes it treat-as-withdraw.
    if mac_addr_len != 48 && mac_addr_len != 0 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!("EVPN Type 2 MAC Addr Length {mac_addr_len} (expected 48)"),
        });
    }
    if payload.len() < 23 + 6 + 1 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN Type 2 truncated before IP Addr Length byte".into(),
        });
    }
    let mac = MacAddress([
        payload[23],
        payload[24],
        payload[25],
        payload[26],
        payload[27],
        payload[28],
    ]);
    let ip_addr_len_bits = payload[29];
    let ip_bytes_expected = match ip_addr_len_bits {
        0 => 0,
        32 => 4,
        128 => 16,
        other => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("EVPN Type 2 IP Addr Length {other} bits (expected 0, 32, 128)"),
            });
        }
    };
    let ip_start = 30;
    if payload.len() < ip_start + ip_bytes_expected + 3 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "EVPN Type 2 truncated: need {} bytes for IP + Label1, have {}",
                ip_bytes_expected + 3,
                payload.len() - ip_start
            ),
        });
    }
    let ip = if ip_bytes_expected == 0 {
        None
    } else {
        Some(decode_ip_addr(
            &payload[ip_start..ip_start + ip_bytes_expected],
            ip_bytes_expected,
            "Type 2 IP",
        )?)
    };
    let label1_start = ip_start + ip_bytes_expected;
    let label1 = decode_mpls_label(&payload[label1_start..label1_start + 3])?;
    let label2_start = label1_start + 3;
    let label2 = match payload.len() - label2_start {
        0 => None,
        3 => Some(decode_mpls_label(&payload[label2_start..label2_start + 3])?),
        other => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "EVPN Type 2 trailing bytes {other} (expected 0 or 3 for optional Label2)"
                ),
            });
        }
    };
    Ok((mac_addr_len == 48).then_some(EvpnRoute::MacIp(EvpnMacIp {
        rd,
        esi,
        ethernet_tag,
        mac,
        ip,
        label1,
        label2,
    })))
}

fn decode_type3(payload: &[u8]) -> Result<EvpnRoute, DecodeError> {
    // RD (8) | Ethernet Tag (4) | IP Addr Len (1, bits) | Originator IP (variable)
    if payload.len() < 13 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "EVPN Type 3 payload too short: {} bytes (need at least 13)",
                payload.len()
            ),
        });
    }
    let rd = decode_rd(&payload[0..8])?;
    let ethernet_tag = decode_ethernet_tag(&payload[8..12])?;
    let ip_len_bits = payload[12];
    let ip_bytes = match ip_len_bits {
        32 => 4,
        128 => 16,
        other => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("EVPN Type 3 IP Addr Length {other} bits (expected 32 or 128)"),
            });
        }
    };
    if payload.len() != 13 + ip_bytes {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "EVPN Type 3 payload length {} (expected {})",
                payload.len(),
                13 + ip_bytes
            ),
        });
    }
    let originator_ip = decode_ip_addr(&payload[13..], ip_bytes, "Type 3 originator IP")?;
    Ok(EvpnRoute::Imet(EvpnImet {
        rd,
        ethernet_tag,
        originator_ip,
    }))
}

fn decode_type4(payload: &[u8]) -> Result<EvpnRoute, DecodeError> {
    // RD (8) | ESI (10) | IP Addr Len (1, bits) | Originator IP (variable)
    if payload.len() < 19 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "EVPN Type 4 payload too short: {} bytes (need at least 19)",
                payload.len()
            ),
        });
    }
    let rd = decode_rd(&payload[0..8])?;
    // A zero ESI is meaningless here but keeps the key extractable; the
    // announcement check in `validate_evpn_announcements` rejects it.
    let esi = decode_esi(&payload[8..18])?;
    let ip_len_bits = payload[18];
    let ip_bytes = match ip_len_bits {
        32 => 4,
        128 => 16,
        other => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("EVPN Type 4 IP Addr Length {other} bits (expected 32 or 128)"),
            });
        }
    };
    if payload.len() != 19 + ip_bytes {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "EVPN Type 4 payload length {} (expected {})",
                payload.len(),
                19 + ip_bytes
            ),
        });
    }
    let originator_ip = decode_ip_addr(&payload[19..], ip_bytes, "Type 4 originator IP")?;
    Ok(EvpnRoute::Es(EvpnEs {
        rd,
        esi,
        originator_ip,
    }))
}

fn decode_type5(payload: &[u8]) -> Result<EvpnRoute, DecodeError> {
    // RFC 9136:
    //   RD (8) | ESI (10) | Ethernet Tag (4) | IP Prefix Length (1) |
    //   IP Prefix (4 or 16) | GW IP (4 or 16, same family) | MPLS Label (3)
    // IPv4 total = 8+10+4+1+4+4+3 = 34
    // IPv6 total = 8+10+4+1+16+16+3 = 58
    //
    // Family discrimination is by NLRI total length only — RFC 9136 does
    // not carry an explicit AFI inside the Type 5 body. Receivers must
    // therefore reject any other length as malformed. Non-canonical IP
    // prefix bytes (host bits set beyond `prefix_len`) are silently
    // canonicalized by `Ipv4Prefix::new` / `Ipv6Prefix::new`.
    let total = payload.len();
    if total != 34 && total != 58 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!("EVPN Type 5 payload length {total} (expected 34 or 58)"),
        });
    }
    let rd = decode_rd(&payload[0..8])?;
    let esi = decode_esi(&payload[8..18])?;
    let ethernet_tag = decode_ethernet_tag(&payload[18..22])?;
    let prefix_len = payload[22];
    let is_v6 = total == 58;
    let prefix = if is_v6 {
        if prefix_len > 128 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("EVPN Type 5 IPv6 prefix length {prefix_len} > 128"),
            });
        }
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&payload[23..39]);
        EvpnIpPrefixValue::V6(Ipv6Prefix::new(Ipv6Addr::from(octets), prefix_len))
    } else {
        if prefix_len > 32 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("EVPN Type 5 IPv4 prefix length {prefix_len} > 32"),
            });
        }
        let addr = Ipv4Addr::new(payload[23], payload[24], payload[25], payload[26]);
        EvpnIpPrefixValue::V4(Ipv4Prefix::new(addr, prefix_len))
    };
    let (gateway, label_start) = if is_v6 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&payload[39..55]);
        (IpAddr::V6(Ipv6Addr::from(octets)), 55)
    } else {
        (
            IpAddr::V4(Ipv4Addr::new(
                payload[27],
                payload[28],
                payload[29],
                payload[30],
            )),
            31,
        )
    };
    let label = decode_mpls_label(&payload[label_start..label_start + 3])?;
    Ok(EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
        rd,
        esi,
        ethernet_tag,
        prefix,
        gateway,
        label,
    }))
}

// ---------------------------------------------------------------------------
// Public NLRI encode / decode
// ---------------------------------------------------------------------------

fn decode_smet_address(buf: &mut &[u8], wildcard: bool) -> Result<Option<IpAddr>, DecodeError> {
    let Some((&bits, rest)) = buf.split_first() else {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN Type 6 truncated before address length".into(),
        });
    };
    let bytes = match bits {
        0 if wildcard => {
            *buf = rest;
            return Ok(None);
        }
        32 => 4,
        128 => 16,
        _ => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("EVPN Type 6 invalid address length {bits}"),
            });
        }
    };
    let address = decode_ip_addr(rest, bytes, "Type 6 address")?;
    *buf = &rest[bytes..];
    Ok(Some(address))
}

fn decode_type6(payload: &[u8]) -> Result<EvpnRoute, DecodeError> {
    let rd = decode_rd(payload)?;
    let ethernet_tag = decode_ethernet_tag(&payload[8..])?;
    let mut remaining = &payload[12..];
    let source_ip = decode_smet_address(&mut remaining, true)?;
    let group_ip = decode_smet_address(&mut remaining, true)?;
    let originator_ip = decode_smet_address(&mut remaining, false)?
        .expect("non-wildcard address decoder returns an address");
    let [flags] = remaining else {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN Type 6 requires exactly one Flags octet after its key".into(),
        });
    };
    let route = EvpnSmet {
        rd,
        ethernet_tag,
        source_ip,
        group_ip,
        originator_ip,
        flags: *flags,
    };
    if !route.valid_shape() {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "EVPN Type 6 source/group families or wildcard shape disagree".into(),
        });
    }
    // This decoder also handles withdrawals. Announcement flags are checked
    // separately, retaining the key for UPDATE-wide treat-as-withdraw.
    Ok(EvpnRoute::Smet(route))
}

/// Decode one or more EVPN NLRI entries from a contiguous buffer.
///
/// Each entry is framed as `route_type (1) | length (1) | payload`.
///
/// Unrecognized or unsupported route types (anything outside 1..=6) are
/// discarded per RFC 7606 §5.4; RFC 9136 §3 applies that rule to Type 5.
/// Truncation and per-type malformed payloads still error.
///
/// This is structural decoding, shared by announcements and withdrawals.
/// Invalid Type 6 flag profiles, zero-ESI Type 4 keys, and Type 5 routes
/// with both ESI and gateway set are retained even when invalid for
/// announcement. Type 5 prefixes are canonicalized by masking host bits.
/// A Type 2 route with MAC Address Length 0 is an error here: no
/// [`EvpnRoute`] represents it. The revised UPDATE parser drops it and
/// treats the UPDATE as withdraw (RFC 9135 §9.1.1).
/// Announcement callers must also use [`validate_evpn_announcements`] (or
/// the revised UPDATE parser) and retain decoded keys for error recovery.
///
/// # Errors
///
/// Returns [`DecodeError`] if a length byte runs past the end of `buf`,
/// or a recognized route type's payload is malformed.
pub fn decode_evpn_nlri(buf: &[u8]) -> Result<Vec<EvpnRoute>, DecodeError> {
    decode_evpn_nlri_counted(buf).map(|(routes, _observations)| routes)
}

/// Sparse observations of discarded EVPN NLRIs as `(route_type, count)`.
///
/// Decoder-returned entries are unique, ordered by ascending route type, and
/// always carry a non-zero saturating count. The bounded `u8` key space limits
/// decoder output to at most 256 entries.
pub type EvpnNlriDiscardObservations = Vec<(u8, u32)>;

/// Decode EVPN NLRI while observing unrecognized or unsupported route types.
///
/// This is the additive observation-bearing form of [`decode_evpn_nlri`].
/// Supported routes are returned normally. Discard observations are sparse,
/// sorted, and coalesced by route type.
///
/// # Errors
///
/// Returns [`DecodeError`] if a length byte runs past the end of `buf`, or a
/// recognized route type's payload is malformed.
pub fn decode_evpn_nlri_counted(
    buf: &[u8],
) -> Result<(Vec<EvpnRoute>, EvpnNlriDiscardObservations), DecodeError> {
    let mut observations = Vec::new();
    let routes = decode_evpn_nlri_observed(buf, &mut observations, None)?;
    Ok((routes, observations))
}

/// Shared EVPN NLRI decoder. With `zero_mac_type2`, a Type 2 route whose
/// MAC Address Length is 0 is dropped and counted there, so the RFC 7606
/// UPDATE parser can apply treat-as-withdraw (RFC 9135 §9.1.1). Without it,
/// such a route is an error, because no [`EvpnRoute`] can represent it.
pub(crate) fn decode_evpn_nlri_observed(
    mut buf: &[u8],
    observations: &mut EvpnNlriDiscardObservations,
    mut zero_mac_type2: Option<&mut u32>,
) -> Result<Vec<EvpnRoute>, DecodeError> {
    let mut routes = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 2 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "EVPN NLRI truncated: need route-type + length bytes".into(),
            });
        }
        let route_type = buf[0];
        let length = usize::from(buf[1]);
        if buf.len() < 2 + length {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "EVPN NLRI truncated: route type {route_type} claims length {length}, \
                     but only {} bytes remain",
                    buf.len() - 2
                ),
            });
        }
        let payload = &buf[2..2 + length];
        match route_type {
            1 => routes.push(decode_type1(payload)?),
            2 => match (decode_type2(payload)?, zero_mac_type2.as_deref_mut()) {
                (Some(route), _) => routes.push(route),
                (None, Some(count)) => *count = count.saturating_add(1),
                (None, None) => {
                    return Err(DecodeError::MalformedField {
                        message_type: "UPDATE",
                        detail: "EVPN Type 2 MAC Addr Length 0 (expected 48)".into(),
                    });
                }
            },
            3 => routes.push(decode_type3(payload)?),
            4 => routes.push(decode_type4(payload)?),
            5 => routes.push(decode_type5(payload)?),
            6 => routes.push(decode_type6(payload)?),
            // RFC 7606 §5.4: discard an unrecognized typed NLRI unless the
            // address-family specification says otherwise. RFC 9136 §3
            // explicitly applies that rule to EVPN. Keep a sparse, bounded
            // observation without allocating on supported-only input.
            _ => match observations.binary_search_by_key(&route_type, |(kind, _)| *kind) {
                Ok(index) => {
                    observations[index].1 = observations[index].1.saturating_add(1);
                }
                Err(index) => observations.insert(index, (route_type, 1)),
            },
        }
        buf = &buf[2 + length..];
    }
    Ok(routes)
}

// ---------------------------------------------------------------------------
// Per-route-type encode
// ---------------------------------------------------------------------------

fn encode_mpls_label(label: MplsLabel, out: &mut Vec<u8>) {
    let v = label.0 & 0x00FF_FFFF;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "codec bounds or masks the value before narrowing to the protocol field width"
    )]
    {
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    }
}

fn encode_ip_addr(ip: IpAddr, out: &mut Vec<u8>) {
    match ip {
        IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
}

fn encode_type1_body(
    rd: RouteDistinguisher,
    esi: EthernetSegmentIdentifier,
    ethernet_tag: EthernetTagId,
    label: MplsLabel,
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(&rd.0);
    out.extend_from_slice(&esi.0);
    out.extend_from_slice(&ethernet_tag.0.to_be_bytes());
    encode_mpls_label(label, out);
}

fn encode_type2_body(r: &EvpnMacIp, out: &mut Vec<u8>) {
    out.extend_from_slice(&r.rd.0);
    out.extend_from_slice(&r.esi.0);
    out.extend_from_slice(&r.ethernet_tag.0.to_be_bytes());
    out.push(48); // MAC Addr Length in bits
    out.extend_from_slice(&r.mac.0);
    match r.ip {
        None => out.push(0),
        Some(IpAddr::V4(v4)) => {
            out.push(32);
            out.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            out.push(128);
            out.extend_from_slice(&v6.octets());
        }
    }
    encode_mpls_label(r.label1, out);
    if let Some(label2) = r.label2 {
        encode_mpls_label(label2, out);
    }
}

fn encode_type3_body(r: &EvpnImet, out: &mut Vec<u8>) {
    out.extend_from_slice(&r.rd.0);
    out.extend_from_slice(&r.ethernet_tag.0.to_be_bytes());
    match r.originator_ip {
        IpAddr::V4(_) => out.push(32),
        IpAddr::V6(_) => out.push(128),
    }
    encode_ip_addr(r.originator_ip, out);
}

fn encode_type4_body(r: &EvpnEs, out: &mut Vec<u8>) {
    out.extend_from_slice(&r.rd.0);
    out.extend_from_slice(&r.esi.0);
    match r.originator_ip {
        IpAddr::V4(_) => out.push(32),
        IpAddr::V6(_) => out.push(128),
    }
    encode_ip_addr(r.originator_ip, out);
}

fn encode_type5_body(r: &EvpnIpPrefixRoute, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    // RFC 9136 §3 requires the GW IP to be the same family as the IP
    // prefix. `decode_type5` infers the family from the payload length
    // alone, so any fallback encoding (e.g. UNSPECIFIED in the prefix
    // family) would round-trip as a silently different route with no
    // way to detect the corruption — refuse to encode instead.
    match (r.prefix, r.gateway) {
        (EvpnIpPrefixValue::V4(p), IpAddr::V4(gw)) => {
            if p.len > 32 {
                return Err(EncodeError::ValueOutOfRange {
                    field: "EVPN Type 5 IPv4 prefix length",
                    value: p.len.to_string(),
                });
            }
            out.extend_from_slice(&r.rd.0);
            out.extend_from_slice(&r.esi.0);
            out.extend_from_slice(&r.ethernet_tag.0.to_be_bytes());
            out.push(p.len);
            out.extend_from_slice(&p.addr.octets());
            out.extend_from_slice(&gw.octets());
        }
        (EvpnIpPrefixValue::V6(p), IpAddr::V6(gw)) => {
            if p.len > 128 {
                return Err(EncodeError::ValueOutOfRange {
                    field: "EVPN Type 5 IPv6 prefix length",
                    value: p.len.to_string(),
                });
            }
            out.extend_from_slice(&r.rd.0);
            out.extend_from_slice(&r.esi.0);
            out.extend_from_slice(&r.ethernet_tag.0.to_be_bytes());
            out.push(p.len);
            out.extend_from_slice(&p.addr.octets());
            out.extend_from_slice(&gw.octets());
        }
        (prefix, gateway) => {
            return Err(EncodeError::ValueOutOfRange {
                field: "EVPN Type 5 gateway",
                value: format!("{gateway} (family must match prefix {prefix})"),
            });
        }
    }
    encode_mpls_label(r.label, out);
    Ok(())
}

fn encode_type6_body(r: &EvpnSmet, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    if !r.valid_shape() {
        return Err(EncodeError::ValueOutOfRange {
            field: "EVPN Type 6 source/group",
            value: "address families or wildcard shape disagree".into(),
        });
    }
    out.extend_from_slice(&r.rd.0);
    out.extend_from_slice(&r.ethernet_tag.0.to_be_bytes());
    for ip in [r.source_ip, r.group_ip, Some(r.originator_ip)] {
        match ip {
            None => out.push(0),
            Some(ip) => {
                out.push(if ip.is_ipv4() { 32 } else { 128 });
                encode_ip_addr(ip, out);
            }
        }
    }
    // Zero flags are required for reconstructed withdrawals, including (S,G).
    out.push(r.flags);
    Ok(())
}

/// Encode a list of EVPN NLRI entries to wire bytes.
///
/// Type 6 flags are encoded verbatim for both announcements and withdrawals;
/// announcement callers must separately validate their flag profiles.
///
/// # Errors
///
/// Returns [`EncodeError::ValueOutOfRange`] if a route violates a wire
/// invariant the decoder discriminates on: a Type 5 prefix longer than
/// 32 bits for IPv4 or 128 for IPv6, a Type 5 gateway whose address
/// family differs from its prefix, an EAD-per-ES route whose
/// ethernet tag is not `MAX_ET`, or an EAD-per-EVI route whose ethernet
/// tag is `MAX_ET`, or a Type 6 source/group family or wildcard mismatch.
/// `buf` is left unchanged on error.
pub fn encode_evpn_nlri(routes: &[EvpnRoute], buf: &mut Vec<u8>) -> Result<(), EncodeError> {
    let start = buf.len();
    if let Err(err) = encode_evpn_nlri_inner(routes, buf) {
        buf.truncate(start);
        return Err(err);
    }
    Ok(())
}

fn encode_evpn_nlri_inner(routes: &[EvpnRoute], buf: &mut Vec<u8>) -> Result<(), EncodeError> {
    for route in routes {
        let route_type = route.route_type();
        let len_placeholder = buf.len();
        buf.push(route_type);
        buf.push(0); // length placeholder, backfilled below
        let body_start = buf.len();
        match route {
            EvpnRoute::EadPerEs(r) => {
                // RFC 7432 §7.1: EAD-per-ES carries MAX_ET in the Ethernet
                // Tag field; the decoder uses that value to discriminate
                // from EAD-per-EVI. Encoding any other tag (or pinning it
                // silently, as release builds used to) would let a buggy
                // upstream flip the route's identity — hard error instead.
                if !r.ethernet_tag.is_max_et() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "EVPN EAD-per-ES ethernet tag",
                        value: format!("{} (must be MAX_ET)", r.ethernet_tag),
                    });
                }
                encode_type1_body(r.rd, r.esi, r.ethernet_tag, r.label, buf);
            }
            EvpnRoute::EadPerEvi(r) => {
                if r.ethernet_tag.is_max_et() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "EVPN EAD-per-EVI ethernet tag",
                        value: "MAX_ET (reserved for EAD-per-ES)".to_string(),
                    });
                }
                encode_type1_body(r.rd, r.esi, r.ethernet_tag, r.label, buf);
            }
            EvpnRoute::MacIp(r) => encode_type2_body(r, buf),
            EvpnRoute::Imet(r) => encode_type3_body(r, buf),
            EvpnRoute::Es(r) => encode_type4_body(r, buf),
            EvpnRoute::IpPrefix(r) => encode_type5_body(r, buf)?,
            EvpnRoute::Smet(r) => encode_type6_body(r, buf)?,
        }
        let body_len = buf.len() - body_start;
        debug_assert!(
            u8::try_from(body_len).is_ok(),
            "EVPN NLRI body exceeds 255 bytes"
        );
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        {
            buf[len_placeholder + 1] = body_len as u8;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataplane_route_type_truth_table() {
        for route_type in [1u8, 2, 3, 5] {
            assert!(is_dataplane_route_type(route_type), "type {route_type}");
        }
        for route_type in [0u8, 4, 6, 255] {
            assert!(!is_dataplane_route_type(route_type), "type {route_type}");
        }
    }

    fn sample_rd() -> RouteDistinguisher {
        // Type 0: 2-byte ASN 65000 + 4-byte assigned 100
        RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64])
    }

    fn sample_esi() -> EthernetSegmentIdentifier {
        EthernetSegmentIdentifier([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A])
    }

    fn smet(source_ip: Option<IpAddr>, group_ip: Option<IpAddr>, flags: u8) -> EvpnSmet {
        EvpnSmet {
            rd: sample_rd(),
            ethernet_tag: EthernetTagId(100),
            source_ip,
            group_ip,
            originator_ip: "192.0.2.1".parse().unwrap(),
            flags,
        }
    }

    #[test]
    fn smet_independent_exact_bytes() {
        // Independently written RFC 9251 field order, lengths and addresses.
        let vectors: &[(&[u8], EvpnSmet)] = &[
            (
                &[
                    6, 24, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 0, 32, 239, 1, 2, 3, 32,
                    192, 0, 2, 1, 242,
                ],
                smet(None, Some("239.1.2.3".parse().unwrap()), 0xf2),
            ),
            (
                &[
                    6, 20, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 0, 0, 32, 192, 0, 2, 1, 0,
                ],
                smet(None, None, 0),
            ),
            (
                &[
                    6, 52, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 128, 32, 1, 13, 184, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 128, 255, 62, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 2, 32, 192, 0, 2, 1, 2,
                ],
                smet(
                    Some("2001:db8::1".parse().unwrap()),
                    Some("ff3e::2".parse().unwrap()),
                    2,
                ),
            ),
            (
                &[
                    6, 32, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 0, 0, 128, 32, 1, 13, 184,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
                ],
                EvpnSmet {
                    originator_ip: "2001:db8::1".parse().unwrap(),
                    ..smet(None, None, 1)
                },
            ),
        ];
        for (bytes, route) in vectors {
            let routes = vec![EvpnRoute::Smet(*route)];
            assert_eq!(decode_evpn_nlri(bytes).unwrap(), routes);
            validate_evpn_announcements(&routes).unwrap();
            let mut encoded = Vec::new();
            encode_evpn_nlri(&routes, &mut encoded).unwrap();
            assert_eq!(&encoded, bytes);
            assert_eq!(routes[0].route_type(), 6);
            assert_eq!(routes[0].key().route_type(), 6);
        }
    }

    #[test]
    fn smet_literal_flag_matrix_and_reserved_bits() {
        let v4_source = Some("192.0.2.2".parse().unwrap());
        let v4_group = Some("239.1.2.3".parse().unwrap());
        let v6_source = Some("2001:db8::2".parse().unwrap());
        let v6_group = Some("ff3e::2".parse().unwrap());
        // Literal accepted profiles, independent of the implementation's
        // ranges. Every high-bit combination must preserve this answer.
        for (source, group, accepted) in [
            (None, v4_group, &[0, 2, 3, 8, 10, 11, 12, 13, 14, 15][..]),
            (v4_source, v4_group, &[4, 5, 12, 13][..]),
            (None, v6_group, &[0, 1, 8, 9, 10, 11][..]),
            (v6_source, v6_group, &[2, 10][..]),
            (None, None, &[0, 1, 2, 3, 8, 9, 10, 11, 12, 13, 14, 15][..]),
        ] {
            for originator_ip in ["192.0.2.1", "2001:db8::1"] {
                for flags in 0..=u8::MAX {
                    let route = EvpnSmet {
                        originator_ip: originator_ip.parse().unwrap(),
                        ..smet(source, group, flags)
                    };
                    assert_eq!(
                        route.validate_announcement().is_ok(),
                        accepted.contains(&(flags & 15)),
                        "{route:?}"
                    );
                    // Structural codec accepts every canonical flag octet,
                    // even invalid announcement flags and zero (S,G) flags.
                    roundtrip(&[EvpnRoute::Smet(route)]);
                    assert_eq!(
                        EvpnRoute::Smet(route).key(),
                        EvpnRoute::Smet(EvpnSmet { flags: 0, ..route }).key()
                    );
                }
            }
        }
    }

    #[test]
    fn smet_structure_rejects_truncation_lengths_and_invalid_shapes() {
        let route = EvpnRoute::Smet(smet(None, Some("239.1.2.3".parse().unwrap()), 2));
        let mut encoded = Vec::new();
        encode_evpn_nlri(&[route], &mut encoded).unwrap();
        for end in 1..encoded.len() {
            let mut truncated = encoded[..end].to_vec();
            if end >= 2 {
                truncated[1] = u8::try_from(end - 2).unwrap();
            }
            assert!(
                decode_evpn_nlri(&truncated).is_err(),
                "accepted {end} bytes"
            );
        }
        let mut extra = encoded.clone();
        extra.push(0);
        extra[1] += 1;
        assert!(decode_evpn_nlri(&extra).is_err());
        for offset in [14, 15, 20] {
            for bits in [1, 8, 31, 33, 127, 129, 255] {
                let mut malformed = encoded.clone();
                malformed[offset] = bits;
                assert!(decode_evpn_nlri(&malformed).is_err());
            }
        }
        let mut wildcard_originator = encoded.clone();
        wildcard_originator[20] = 0;
        wildcard_originator.drain(21..25);
        wildcard_originator[1] -= 4;
        assert!(decode_evpn_nlri(&wildcard_originator).is_err());
        for route in [
            smet(Some("192.0.2.2".parse().unwrap()), None, 4),
            smet(
                Some("192.0.2.2".parse().unwrap()),
                Some("ff3e::2".parse().unwrap()),
                4,
            ),
        ] {
            assert!(route.validate_announcement().is_err());
            assert!(encode_evpn_nlri(&[EvpnRoute::Smet(route)], &mut Vec::new()).is_err());
        }
        // Canonical source length/address followed by wildcard group.
        let invalid_wildcard = [
            6, 24, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 32, 192, 0, 2, 2, 0, 32, 192, 0, 2,
            1, 4,
        ];
        assert!(decode_evpn_nlri(&invalid_wildcard).is_err());
    }

    #[test]
    fn smet_originators_are_distinct_and_unsupported_types_still_counted() {
        let a = smet(None, None, 0);
        let b = EvpnSmet {
            originator_ip: "2001:db8::1".parse().unwrap(),
            ..a
        };
        assert_ne!(EvpnRoute::Smet(a).key(), EvpnRoute::Smet(b).key());
        let mut bytes = Vec::new();
        encode_evpn_nlri(&[EvpnRoute::Smet(a), EvpnRoute::Smet(b)], &mut bytes).unwrap();
        for route_type in 7..=11 {
            bytes.extend_from_slice(&[route_type, 0]);
        }
        let (routes, discarded) = decode_evpn_nlri_counted(&bytes).unwrap();
        assert_eq!(routes, vec![EvpnRoute::Smet(a), EvpnRoute::Smet(b)]);
        assert_eq!(discarded, vec![(7, 1), (8, 1), (9, 1), (10, 1), (11, 1)]);
    }

    fn roundtrip(routes: &[EvpnRoute]) {
        let mut buf = Vec::new();
        encode_evpn_nlri(routes, &mut buf).expect("encode should succeed");
        let decoded = decode_evpn_nlri(&buf).expect("decode should succeed");
        assert_eq!(routes, decoded.as_slice(), "round-trip mismatch");
    }

    #[test]
    fn rd_display_type0() {
        assert_eq!(sample_rd().to_string(), "65000:100");
    }

    #[test]
    fn rd_display_type1() {
        let rd = RouteDistinguisher([0x00, 0x01, 10, 0, 0, 1, 0x00, 0x42]);
        assert_eq!(rd.to_string(), "10.0.0.1:66");
    }

    #[test]
    fn rd_parse_type0_roundtrip() {
        // ASN ≤ 65535 picks Type 0 with a 32-bit assigned number.
        let rd: RouteDistinguisher = "65000:100".parse().unwrap();
        assert_eq!(rd.rd_type(), 0);
        assert_eq!(rd.to_string(), "65000:100");
        // Max 32-bit assigned still parses.
        let rd_max: RouteDistinguisher = "65000:4294967295".parse().unwrap();
        assert_eq!(rd_max.rd_type(), 0);
    }

    #[test]
    fn rd_parse_type1_roundtrip() {
        let rd: RouteDistinguisher = "10.0.0.1:66".parse().unwrap();
        assert_eq!(rd.rd_type(), 1);
        assert_eq!(rd.to_string(), "10.0.0.1:66");
    }

    #[test]
    fn rd_parse_type2_roundtrip() {
        // ASN > 65535 picks Type 2 with a 16-bit assigned number.
        let rd: RouteDistinguisher = "4200000000:200".parse().unwrap();
        assert_eq!(rd.rd_type(), 2);
        assert_eq!(rd.to_string(), "4200000000:200");
    }

    #[test]
    fn rd_parse_unknown_type_display_roundtrip() {
        let rd = RouteDistinguisher([0x12, 0x34, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45]);
        let display = rd.to_string();
        assert_eq!(display, "0x1234abcdef012345");
        assert_eq!(display.parse::<RouteDistinguisher>().unwrap(), rd);
        assert_eq!(
            "0x1234ABCDEF012345".parse::<RouteDistinguisher>().unwrap(),
            rd
        );
    }

    #[test]
    fn rd_parse_rejects_noncanonical_hex_fallback() {
        for invalid in [
            "0x1234abcdef01234",
            "0x1234abcdef0123456",
            "0x1234abcdef01234g",
            "0x0000fde800000064",
        ] {
            assert!(matches!(
                invalid.parse::<RouteDistinguisher>(),
                Err(RouteDistinguisherParseError::InvalidHexFallback(_))
            ));
        }
    }

    #[test]
    fn rd_parse_rejects_missing_colon() {
        let err = "65000".parse::<RouteDistinguisher>().unwrap_err();
        assert!(matches!(err, RouteDistinguisherParseError::MissingColon));
    }

    #[test]
    fn rd_parse_rejects_invalid_admin() {
        let err = "not-an-asn:1".parse::<RouteDistinguisher>().unwrap_err();
        assert!(matches!(
            err,
            RouteDistinguisherParseError::InvalidAdministrator(_)
        ));
    }

    #[test]
    fn rd_parse_rejects_invalid_assigned() {
        for assigned in ["abc", "1:2"] {
            assert_eq!(
                format!("65000:{assigned}").parse::<RouteDistinguisher>(),
                Err(RouteDistinguisherParseError::InvalidAssignedNumber(
                    assigned.into()
                ))
            );
        }
    }

    #[test]
    fn rd_parse_rejects_assigned_overflow_type1() {
        // IPv4 admin → Type 1 → 16-bit assigned ceiling.
        let err = "10.0.0.1:65536".parse::<RouteDistinguisher>().unwrap_err();
        assert!(matches!(
            err,
            RouteDistinguisherParseError::AssignedNumberOutOfRange { max: 0xFFFF, .. }
        ));
    }

    #[test]
    fn rd_parse_rejects_assigned_overflow_type2() {
        // ASN > 65535 → Type 2 → 16-bit assigned ceiling.
        let err = "4200000000:65536"
            .parse::<RouteDistinguisher>()
            .unwrap_err();
        assert!(matches!(
            err,
            RouteDistinguisherParseError::AssignedNumberOutOfRange { max: 0xFFFF, .. }
        ));
    }

    #[test]
    fn ethernet_tag_max_et() {
        assert!(EthernetTagId::MAX_ET.is_max_et());
        assert_eq!(EthernetTagId::MAX_ET.to_string(), "MAX_ET");
        assert!(!EthernetTagId(100).is_max_et());
    }

    #[test]
    fn mac_display() {
        let mac = MacAddress([0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc]);
        assert_eq!(mac.to_string(), "00:11:22:aa:bb:cc");
    }

    #[test]
    fn mpls_label_vxlan_vni() {
        let label = MplsLabel::new(10_000);
        assert_eq!(label.as_vni(), 10_000);
    }

    #[test]
    fn roundtrip_type1_per_es() {
        roundtrip(&[EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId::MAX_ET,
            label: MplsLabel::new(500),
        })]);
    }

    #[test]
    fn roundtrip_type1_per_evi() {
        roundtrip(&[EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId(200),
            label: MplsLabel::new(10_001),
        })]);
    }

    #[test]
    fn roundtrip_type2_mac_only() {
        roundtrip(&[EvpnRoute::MacIp(EvpnMacIp {
            rd: sample_rd(),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(100),
            mac: MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ip: None,
            label1: MplsLabel::new(10_000),
            label2: None,
        })]);
    }

    #[test]
    fn roundtrip_type2_mac_ipv4_two_labels() {
        roundtrip(&[EvpnRoute::MacIp(EvpnMacIp {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId(100),
            mac: MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            label1: MplsLabel::new(10_000),
            label2: Some(MplsLabel::new(20_000)),
        })]);
    }

    #[test]
    fn roundtrip_type2_mac_ipv6() {
        roundtrip(&[EvpnRoute::MacIp(EvpnMacIp {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId(100),
            mac: MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ip: Some(IpAddr::V6("2001:db8::10".parse().unwrap())),
            label1: MplsLabel::new(10_000),
            label2: None,
        })]);
    }

    #[test]
    fn roundtrip_type3_ipv4() {
        roundtrip(&[EvpnRoute::Imet(EvpnImet {
            rd: sample_rd(),
            ethernet_tag: EthernetTagId(100),
            originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        })]);
    }

    #[test]
    fn roundtrip_type3_ipv6() {
        roundtrip(&[EvpnRoute::Imet(EvpnImet {
            rd: sample_rd(),
            ethernet_tag: EthernetTagId(100),
            originator_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
        })]);
    }

    #[test]
    fn roundtrip_type4_ipv4() {
        roundtrip(&[EvpnRoute::Es(EvpnEs {
            rd: sample_rd(),
            esi: sample_esi(),
            originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        })]);
    }

    #[test]
    fn roundtrip_type5_ipv4() {
        roundtrip(&[EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd: sample_rd(),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 100, 0, 0), 24)),
            gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label: MplsLabel::new(20_001),
        })]);
    }

    #[test]
    fn roundtrip_type5_ipv6() {
        roundtrip(&[EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd: sample_rd(),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V6(Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48)),
            gateway: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            label: MplsLabel::new(20_001),
        })]);
    }

    #[test]
    fn roundtrip_all_types_one_nlri() {
        roundtrip(&[
            EvpnRoute::EadPerEs(EvpnEadPerEs {
                rd: sample_rd(),
                esi: sample_esi(),
                ethernet_tag: EthernetTagId::MAX_ET,
                label: MplsLabel::new(500),
            }),
            EvpnRoute::Imet(EvpnImet {
                rd: sample_rd(),
                ethernet_tag: EthernetTagId(100),
                originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            }),
            EvpnRoute::MacIp(EvpnMacIp {
                rd: sample_rd(),
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(100),
                mac: MacAddress([0xaa; 6]),
                ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
                label1: MplsLabel::new(10_000),
                label2: None,
            }),
            EvpnRoute::Es(EvpnEs {
                rd: sample_rd(),
                esi: sample_esi(),
                originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            }),
            EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                rd: sample_rd(),
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(0),
                prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 24)),
                gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                label: MplsLabel::new(20_001),
            }),
        ]);
    }

    #[test]
    fn decode_truncated_nlri_fails() {
        // Route type 2 with declared length 25 but only 20 bytes
        let bytes = [
            2u8, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert!(decode_evpn_nlri(&bytes).is_err());
    }

    /// RFC 7606 §5.4: an unrecognized typed NLRI is discarded while the
    /// surrounding EVPN UPDATE remains usable. Supported route types after
    /// the discarded entry still decode.
    #[test]
    fn decode_skips_unknown_route_type() {
        // Build: known Type 3 IMET | unknown Type 99 (length 4) | another known Type 3.
        let imet = EvpnRoute::Imet(EvpnImet {
            rd: sample_rd(),
            ethernet_tag: EthernetTagId(100),
            originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        });
        let imet2 = EvpnRoute::Imet(EvpnImet {
            rd: sample_rd(),
            ethernet_tag: EthernetTagId(200),
            originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        });
        let mut buf = Vec::new();
        encode_evpn_nlri(std::slice::from_ref(&imet), &mut buf).unwrap();
        // Append an unknown route type (99) with a 4-byte payload.
        buf.extend_from_slice(&[99u8, 4, 0xAA, 0xBB, 0xCC, 0xDD]);
        encode_evpn_nlri(std::slice::from_ref(&imet2), &mut buf).unwrap();

        let decoded = decode_evpn_nlri(&buf).unwrap();
        assert_eq!(decoded.len(), 2, "unknown type should be skipped");
        assert!(matches!(decoded[0], EvpnRoute::Imet(_)));
        assert!(matches!(decoded[1], EvpnRoute::Imet(_)));
    }

    #[test]
    fn counted_decode_preserves_supported_routes_and_sorts_exact_discard_counts() {
        let first = EvpnRoute::Imet(EvpnImet {
            rd: sample_rd(),
            ethernet_tag: EthernetTagId(100),
            originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        });
        let second = EvpnRoute::Imet(EvpnImet {
            rd: sample_rd(),
            ethernet_tag: EthernetTagId(200),
            originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        });
        let mut buf = Vec::new();
        encode_evpn_nlri(std::slice::from_ref(&first), &mut buf).unwrap();
        buf.extend_from_slice(&[99, 1, 0xaa]);
        buf.extend_from_slice(&[42, 0]);
        buf.extend_from_slice(&[99, 2, 0xbb, 0xcc]);
        encode_evpn_nlri(std::slice::from_ref(&second), &mut buf).unwrap();
        buf.extend_from_slice(&[42, 1, 0xdd]);
        buf.extend_from_slice(&[255, 0]);

        let (routes, observations) = decode_evpn_nlri_counted(&buf).unwrap();
        assert_eq!(routes, vec![first, second]);
        assert_eq!(observations, vec![(42, 2), (99, 2), (255, 1)]);
        assert_eq!(decode_evpn_nlri(&buf).unwrap(), routes);
    }

    /// Truncation still fails — the length byte must point inside the buffer.
    #[test]
    fn decode_unknown_route_type_truncated_still_fails() {
        // Type 99 claims length 10 but only 2 bytes follow.
        let bytes = [99u8, 10, 0, 0];
        assert!(decode_evpn_nlri(&bytes).is_err());
    }

    /// RFC 8214 §4: a single-homed VPWS per-EVI A-D route carries ESI 0;
    /// RFC 7432 §8.2.1 calls a per-ES A-D route for ESI 0 only "not needed".
    /// Both decode, keep their per-EVI/per-ES identity, and pass the
    /// announcement check.
    #[test]
    fn decode_type1_accepts_zero_esi_per_evi_and_per_es() {
        for (tag, per_es) in [([0, 0, 0, 100], false), ([0xFF; 4], true)] {
            let mut bytes = vec![1u8, 25];
            bytes.extend_from_slice(&[0u8; 8]); // RD
            bytes.extend_from_slice(&[0u8; 10]); // ESI = ZERO
            bytes.extend_from_slice(&tag);
            bytes.extend_from_slice(&[0, 0x06, 0x41]); // label
            let routes = decode_evpn_nlri(&bytes).unwrap();
            assert_eq!(routes.len(), 1);
            match &routes[0] {
                EvpnRoute::EadPerEs(r) if per_es => assert!(r.esi.is_zero()),
                EvpnRoute::EadPerEvi(r) if !per_es => assert!(r.esi.is_zero()),
                other => panic!("wrong Type 1 identity: {other:?}"),
            }
            validate_evpn_announcements(&routes).unwrap();
            let mut encoded = Vec::new();
            encode_evpn_nlri(&routes, &mut encoded).unwrap();
            assert_eq!(encoded, bytes);
        }
    }

    /// RFC 7432 §§5, 8.1.1: a Type 4 ES route names a multihomed segment, so
    /// ESI 0 is meaningless. It decodes structurally (the key stays usable
    /// for withdrawal and RFC 7606 treat-as-withdraw) but fails the
    /// announcement check; a non-zero ESI passes.
    #[test]
    fn decode_type4_zero_esi_fails_only_announcement_validation() {
        let mut bytes = vec![4u8, 23];
        bytes.extend_from_slice(&[0u8; 8]); // RD
        bytes.extend_from_slice(&[0u8; 10]); // ESI = ZERO
        bytes.push(32); // IP len bits = IPv4
        bytes.extend_from_slice(&[10, 0, 0, 1]); // originator IP
        let routes = decode_evpn_nlri(&bytes).unwrap();
        let EvpnRoute::Es(es) = &routes[0] else {
            panic!("expected Type 4");
        };
        assert!(es.esi.is_zero());
        let DecodeError::MalformedField { detail, .. } =
            validate_evpn_announcements(&routes).unwrap_err()
        else {
            panic!("expected MalformedField");
        };
        assert!(detail.contains("Type 4"), "unexpected detail: {detail}");

        bytes[10] = 1; // first ESI octet: Type 1 ESI, non-zero
        validate_evpn_announcements(&decode_evpn_nlri(&bytes).unwrap()).unwrap();
    }

    /// RFC 7432 §7.2 keeps the MAC field at 6 octets, so a Type 2 with MAC
    /// Address Length 0 still parses, and RFC 9135 §9.1.1 makes it
    /// treat-as-withdraw. Its route key differs from the 48-bit route's, and
    /// no `EvpnRoute` represents it: public decoding still rejects it, and
    /// the UPDATE parser's mode drops and counts it while keeping siblings.
    /// Other non-48 lengths stay malformed in both modes.
    #[test]
    fn decode_type2_zero_mac_length_is_dropped_only_when_counted() {
        let mut zero = vec![2u8, 33];
        zero.extend(sample_rd().0);
        zero.extend([0; 10]); // ESI
        zero.extend([0, 0, 0, 100]); // Ethernet Tag
        zero.push(0); // MAC Address Length 0
        zero.extend([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        zero.extend([0, 0, 0x06, 0x41]); // IP length 0, label1
        let mut full = zero.clone();
        full[24] = 48;
        let buf = [zero.as_slice(), full.as_slice()].concat();
        assert!(decode_evpn_nlri(&buf).is_err());

        let mut dropped = 0;
        let routes = decode_evpn_nlri_observed(&buf, &mut Vec::new(), Some(&mut dropped)).unwrap();
        assert_eq!(dropped, 1);
        assert_eq!(routes, decode_evpn_nlri(&full).unwrap());

        let mut bad = zero;
        bad[24] = 47;
        assert!(decode_evpn_nlri(&bad).is_err());
        assert!(decode_evpn_nlri_observed(&bad, &mut Vec::new(), Some(&mut dropped)).is_err());
        assert_eq!(dropped, 1);
    }

    /// RFC 9136 §3.2: ESI and GW IP "MUST NOT both be non-zero"; such a
    /// route "SHOULD be treat as withdraw". Either one alone, or neither,
    /// is a valid announcement.
    #[test]
    fn validate_type5_rejects_non_zero_esi_with_non_zero_gateway() {
        let route = |esi, gateway: IpAddr| {
            let prefix = match gateway {
                IpAddr::V4(_) => {
                    EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24))
                }
                IpAddr::V6(_) => {
                    EvpnIpPrefixValue::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 64))
                }
            };
            vec![EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                rd: sample_rd(),
                esi,
                ethernet_tag: EthernetTagId(0),
                prefix,
                gateway,
                label: MplsLabel::new(100),
            })]
        };
        let zero = EthernetSegmentIdentifier::ZERO;
        for (unset, set) in [
            (
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                "192.0.2.1".parse().unwrap(),
            ),
            (
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                "2001:db8::1".parse().unwrap(),
            ),
        ] {
            validate_evpn_announcements(&route(zero, unset)).unwrap();
            validate_evpn_announcements(&route(sample_esi(), unset)).unwrap();
            validate_evpn_announcements(&route(zero, set)).unwrap();
            let DecodeError::MalformedField { detail, .. } =
                validate_evpn_announcements(&route(sample_esi(), set)).unwrap_err()
            else {
                panic!("expected MalformedField");
            };
            assert!(detail.contains("Type 5"), "unexpected detail: {detail}");
        }
    }

    #[test]
    fn empty_buffer_decodes_to_empty() {
        assert_eq!(decode_evpn_nlri(&[]).unwrap(), Vec::<EvpnRoute>::new());
    }

    #[test]
    fn route_key_discriminates_ead_per_es_vs_per_evi() {
        let per_es = EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId::MAX_ET,
            label: MplsLabel::new(500),
        });
        let per_evi = EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId(200),
            label: MplsLabel::new(500),
        });
        assert_ne!(per_es.key(), per_evi.key());
    }

    /// Regression: an EAD-per-ES route round-trips encode → decode back
    /// to `EadPerEs`, never silently becoming `EadPerEvi`.
    #[test]
    fn ead_per_es_encode_round_trips_to_per_es() {
        let r = EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId::MAX_ET,
            label: MplsLabel::new(7),
        });
        let mut buf = Vec::new();
        encode_evpn_nlri(std::slice::from_ref(&r), &mut buf).unwrap();
        let decoded = decode_evpn_nlri(&buf).unwrap();
        assert_eq!(decoded.len(), 1);
        assert!(matches!(decoded[0], EvpnRoute::EadPerEs(_)));
    }

    /// Regression: an EAD-per-ES route with a non-`MAX_ET` ethernet tag
    /// is a hard encode error. Release builds previously pinned the tag
    /// to `MAX_ET` on the wire regardless of the struct field, so a
    /// route keyed on tag 7 round-tripped keyed on `MAX_ET` — a lossy
    /// silent rewrite of a key field.
    #[test]
    fn ead_per_es_encode_rejects_non_max_et_tag() {
        let r = EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId(7),
            label: MplsLabel::new(500),
        });
        let mut buf = Vec::new();
        let err = encode_evpn_nlri(&[r], &mut buf).unwrap_err();
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { field, .. }
                if field == "EVPN EAD-per-ES ethernet tag"),
            "unexpected error: {err}"
        );
    }

    /// Regression: an EAD-per-EVI route carrying `MAX_ET` is a hard
    /// encode error. `MAX_ET` is the per-ES discriminator (RFC 7432
    /// §7.1), so release builds previously encoded such a route as wire
    /// bytes that decode back as `EadPerEs` — a silent identity flip.
    #[test]
    fn ead_per_evi_encode_rejects_max_et_tag() {
        let r = EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd: sample_rd(),
            esi: sample_esi(),
            ethernet_tag: EthernetTagId::MAX_ET,
            label: MplsLabel::new(500),
        });
        let mut buf = Vec::new();
        let err = encode_evpn_nlri(&[r], &mut buf).unwrap_err();
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { field, .. }
                if field == "EVPN EAD-per-EVI ethernet tag"),
            "unexpected error: {err}"
        );
    }

    /// Regression: a Type 5 gateway whose family differs from the prefix
    /// is a hard encode error in every build profile. Release builds
    /// previously fell back to UNSPECIFIED in the prefix family, which
    /// round-tripped as `{prefix: V4, gateway: V4(0.0.0.0)}` — an
    /// undetectably different route (`decode_type5` infers family from
    /// payload length alone).
    #[test]
    fn type5_encode_rejects_family_mismatch() {
        let v4_prefix_v6_gw = EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd: sample_rd(),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8)),
            gateway: IpAddr::V6(Ipv6Addr::LOCALHOST),
            label: MplsLabel::new(100),
        });
        let v6_prefix_v4_gw = EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd: sample_rd(),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128)),
            gateway: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            label: MplsLabel::new(100),
        });
        for route in [v4_prefix_v6_gw, v6_prefix_v4_gw] {
            let mut buf = Vec::new();
            let err = encode_evpn_nlri(std::slice::from_ref(&route), &mut buf).unwrap_err();
            assert!(
                matches!(err, EncodeError::ValueOutOfRange { field, .. }
                    if field == "EVPN Type 5 gateway"),
                "unexpected error: {err}"
            );
        }
    }

    fn dl_detail(bytes: &[u8]) -> String {
        match decode_evpn_nlri(bytes).unwrap_err() {
            DecodeError::MalformedField { detail, .. } => detail,
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_truncated_type2_type3_type4_and_type6_address_payloads() {
        let mut type2 = vec![2_u8, 25];
        type2.extend_from_slice(&[0; 8]);
        type2.extend_from_slice(&[0; 10]);
        type2.extend_from_slice(&[0; 4]);
        type2.push(48);
        type2.extend_from_slice(&[0, 0]);
        assert_eq!(
            dl_detail(&type2),
            "EVPN Type 2 truncated before IP Addr Length byte"
        );

        let mut type3 = vec![3_u8, 12];
        type3.extend_from_slice(&[0; 12]);
        assert_eq!(
            dl_detail(&type3),
            "EVPN Type 3 payload too short: 12 bytes (need at least 13)"
        );

        let mut type4 = vec![4_u8, 18];
        type4.extend_from_slice(&[0; 18]);
        assert_eq!(
            dl_detail(&type4),
            "EVPN Type 4 payload too short: 18 bytes (need at least 19)"
        );

        let mut type6 = vec![6_u8, 16];
        type6.extend_from_slice(&[0; 8]);
        type6.extend_from_slice(&[0; 4]);
        type6.push(128);
        type6.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            dl_detail(&type6),
            "EVPN NLRI truncated: expected 16 bytes for Type 6 address"
        );
    }
}
