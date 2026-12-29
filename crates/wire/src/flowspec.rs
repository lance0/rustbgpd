//! RFC 8955 / RFC 8956 `FlowSpec` NLRI codec and types.
//!
//! `FlowSpec` rules consist of ordered match components (type-value pairs) that
//! describe traffic to filter. Each component uses either numeric operators
//! (ports, protocol, length, DSCP) or bitmask operators (TCP flags, fragment).
//!
//! The wire format uses a length-prefixed TLV structure with operator bytes
//! that encode comparison semantics and value sizes.
//!
//! # Unknown component types are not skippable
//!
//! Only the *rule* carries an explicit length; a component does not. Each
//! component's value grammar is chosen by its type code (RFC 8955 §4.2.2):
//! types 1 and 2 are `<length, prefix>` (RFC 8956 §3.1 inserts a further
//! offset octet for IPv6), and types 3-13 are operator lists delimited by the
//! `end_of_list` bit, with per-term value widths taken from the operator
//! octet's `len` field — and the operator octet itself is read as either a
//! numeric or a bitmask operator depending, again, on the type code.
//!
//! A decoder therefore cannot compute the length of a component whose type it
//! does not know, so it cannot resynchronize on the next component. RFC 8956
//! is the precedent: it both allocated a new type (13) and changed the value
//! grammar of existing types 1 and 2. Skipping an unknown type would
//! misparse the remainder of the rule rather than preserve it.
//!
//! RFC 8955 §4.2 states the matching requirement directly: an NLRI containing
//! an unknown component type "is considered malformed", handled per §10
//! (RFC 7606). The decoder returns an error for it.

use std::fmt;
use std::net::Ipv4Addr;

use crate::capability::Afi;
use crate::error::{DecodeError, EncodeError};
use crate::evpn::RouteDistinguisher;
use crate::nlri::{Ipv4Prefix, Ipv6Prefix};

/// Maximum encoded byte length of one `FlowSpec` rule NLRI.
///
/// RFC 8955 uses a 12-bit extended length form for a single `FlowSpec`
/// rule, so values above 4095 cannot be represented without corrupting
/// the length field.
pub const MAX_FLOWSPEC_NLRI_RULE_LEN: usize = 0x0FFF;

// ---------------------------------------------------------------------------
// Numeric operator — RFC 8955 §4.2.1.1
// ---------------------------------------------------------------------------

/// A single numeric comparison term with operator flags and a value.
///
/// Multiple terms are combined with AND/OR logic per the `and_bit` flag;
/// the `end_of_list` flag marks the last term in the list. On encoding,
/// `end_of_list` is set only on the final term and `and_bit` is ignored on the
/// first term, as RFC 8955 §4.2.1.1 requires. Values are encoded at the
/// narrowest width (1, 2, 4, or 8 bytes) that fits.
#[expect(
    clippy::struct_excessive_bools,
    reason = "fields directly model RFC 8955 numeric operator flag bits"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NumericMatch {
    /// Last term in this operator list; set by the encoder on the final term.
    pub end_of_list: bool,
    /// If true, AND with the previous term; otherwise OR. Ignored on the
    /// first term.
    pub and_bit: bool,
    /// Less-than comparison flag.
    pub lt: bool,
    /// Greater-than comparison flag.
    pub gt: bool,
    /// Equal comparison flag.
    pub eq: bool,
    /// Numeric value to compare against.
    pub value: u64,
}

/// A single bitmask comparison term.
///
/// As with [`NumericMatch`], the encoder sets `end_of_list` only on the final
/// term, ignores `and_bit` on the first term (RFC 8955 §4.2.1.2), and writes
/// `value` in the narrowest of 1 or 2 bytes that fits.
#[expect(
    clippy::struct_excessive_bools,
    reason = "fields directly model RFC 8955 bitmask operator flag bits"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BitmaskMatch {
    /// Last term in this operator list; set by the encoder on the final term.
    pub end_of_list: bool,
    /// If true, AND with the previous term; otherwise OR. Ignored on the
    /// first term.
    pub and_bit: bool,
    /// Negate the match result.
    pub not_bit: bool,
    /// If true, all specified bits must match; otherwise any bit suffices.
    pub match_bit: bool,
    /// Bitmask value to compare against.
    pub value: u16,
}

// ---------------------------------------------------------------------------
// IPv6 prefix with offset — RFC 8956 §3.1
// ---------------------------------------------------------------------------

/// IPv6 prefix with an additional bit offset for `FlowSpec` source/destination.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv6PrefixOffset {
    /// The IPv6 pattern in its address position; bits before `offset` are zero.
    pub prefix: Ipv6Prefix,
    /// Bit offset within the prefix (RFC 8956 §3.1).
    pub offset: u8,
}

// ---------------------------------------------------------------------------
// FlowSpec component — RFC 8955 §4
// ---------------------------------------------------------------------------

/// A single `FlowSpec` match component.
///
/// Components are identified by type code (1–13) and must be stored in
/// ascending type order within a [`FlowSpecRule`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum FlowSpecComponent {
    /// Type 1: Destination IP prefix (IPv4 or IPv6 with offset).
    DestinationPrefix(FlowSpecPrefix),
    /// Type 2: Source IP prefix (IPv4 or IPv6 with offset).
    SourcePrefix(FlowSpecPrefix),
    /// Type 3: IP protocol (e.g., TCP=6, UDP=17).
    IpProtocol(Vec<NumericMatch>),
    /// Type 4: Port (source or destination).
    Port(Vec<NumericMatch>),
    /// Type 5: Destination port.
    DestinationPort(Vec<NumericMatch>),
    /// Type 6: Source port.
    SourcePort(Vec<NumericMatch>),
    /// Type 7: ICMP type.
    IcmpType(Vec<NumericMatch>),
    /// Type 8: ICMP code.
    IcmpCode(Vec<NumericMatch>),
    /// Type 9: TCP flags.
    TcpFlags(Vec<BitmaskMatch>),
    /// Type 10: Packet length.
    PacketLength(Vec<NumericMatch>),
    /// Type 11: DSCP value.
    Dscp(Vec<NumericMatch>),
    /// Type 12: Fragment flags.
    Fragment(Vec<BitmaskMatch>),
    /// Type 13: Flow label (IPv6 only, RFC 8956).
    FlowLabel(Vec<NumericMatch>),
}

/// Prefix value for `FlowSpec` destination/source components.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowSpecPrefix {
    /// IPv4 prefix.
    V4(Ipv4Prefix),
    /// IPv6 prefix with bit offset.
    V6(Ipv6PrefixOffset),
}

impl FlowSpecComponent {
    /// Return the wire type code for this component.
    #[must_use]
    pub fn type_code(&self) -> u8 {
        match self {
            Self::DestinationPrefix(_) => 1,
            Self::SourcePrefix(_) => 2,
            Self::IpProtocol(_) => 3,
            Self::Port(_) => 4,
            Self::DestinationPort(_) => 5,
            Self::SourcePort(_) => 6,
            Self::IcmpType(_) => 7,
            Self::IcmpCode(_) => 8,
            Self::TcpFlags(_) => 9,
            Self::PacketLength(_) => 10,
            Self::Dscp(_) => 11,
            Self::Fragment(_) => 12,
            Self::FlowLabel(_) => 13,
        }
    }
}

// ---------------------------------------------------------------------------
// FlowSpecRule — ordered set of components
// ---------------------------------------------------------------------------

/// A complete `FlowSpec` NLRI rule — an ordered set of match components.
///
/// Components must be sorted by ascending type code. A rule may contain at
/// most one component of each type. [`FlowSpecRule::validate`] checks these
/// conditions, and a rule must have at least one component to decode.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowSpecRule {
    /// Ordered match components (ascending type code).
    pub components: Vec<FlowSpecComponent>,
}

impl FlowSpecRule {
    /// Validate that components are in ascending type-code order.
    ///
    /// # Errors
    ///
    /// Returns `DecodeError` if the rule has no components or if components
    /// are not in strictly ascending type-code order.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.components.is_empty() {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "FlowSpec rule has no components".to_string(),
            });
        }
        for window in self.components.windows(2) {
            if window[0].type_code() >= window[1].type_code() {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: format!(
                        "FlowSpec components out of order: type {} >= {}",
                        window[0].type_code(),
                        window[1].type_code()
                    ),
                });
            }
        }
        Ok(())
    }

    /// Return this rule's encoded `FlowSpec` NLRI payload length, excluding
    /// the one- or two-byte `FlowSpec` rule length prefix.
    ///
    /// This does not validate prefixes or component order.
    #[must_use]
    pub fn encoded_len(&self, afi: Afi) -> usize {
        let mut rule_bytes = Vec::new();
        encode_flowspec_rule(self, &mut rule_bytes, afi);
        rule_bytes.len()
    }

    /// Validate that this rule can be represented by `FlowSpec`'s 12-bit rule
    /// length field.
    ///
    /// Checks prefix validity for `afi` (including IPv6 offset bounds) and the
    /// encoded length. This does not check component order or reject an empty
    /// rule; call [`FlowSpecRule::validate`] for those.
    ///
    /// # Errors
    ///
    /// Returns `EncodeError` for an invalid prefix or if the encoded rule
    /// exceeds 4095 bytes.
    pub fn validate_encoded_len(&self, afi: Afi) -> Result<(), EncodeError> {
        validate_prefixes_for_afi(self, afi)?;
        let len = self.encoded_len(afi);
        if len > MAX_FLOWSPEC_NLRI_RULE_LEN {
            return Err(EncodeError::ValueOutOfRange {
                field: "FlowSpec NLRI rule length",
                value: len.to_string(),
            });
        }
        Ok(())
    }

    /// Return a human-readable display string for logging / gRPC.
    #[must_use]
    pub fn display_string(&self) -> String {
        let mut parts = Vec::new();
        for c in &self.components {
            parts.push(format_component(c));
        }
        parts.join(" && ")
    }

    /// Extract the destination prefix from the rule, if present.
    ///
    /// An IPv6 destination with a non-zero offset yields `None`: RFC 8956
    /// §3.1 matches the address shifted right by `offset` bits, so the
    /// component names no routable prefix, and RFC 8956 §5 counts only an
    /// offset-0 destination prefix toward validation item (a).
    #[must_use]
    pub fn destination_prefix(&self) -> Option<crate::nlri::Prefix> {
        self.components.iter().find_map(|c| match c {
            FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(p)) => {
                Some(crate::nlri::Prefix::V4(*p))
            }
            FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(p)) if p.offset == 0 => {
                Some(crate::nlri::Prefix::V6(p.prefix))
            }
            _ => None,
        })
    }
}

impl fmt::Display for FlowSpecRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_string())
    }
}

/// One RFC 8955 §8 / RFC 8956 VPN `FlowSpec` NLRI (SAFI 134): an 8-octet
/// Route Distinguisher followed by an IPv4 or IPv6 `FlowSpec` rule.
///
/// The NLRI length prefix covers the RD, so the rule's components are limited
/// to 4087 octets. The RD is kept as raw octets, so RD types outside RFC 4364
/// §4.2 decode and re-encode unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VpnFlowSpecRule {
    /// Route Distinguisher that scopes the rule.
    pub rd: RouteDistinguisher,
    /// Match components, in the same grammar as SAFI 133.
    pub rule: FlowSpecRule,
}

impl fmt::Display for VpnFlowSpecRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rd {} {}", self.rd, self.rule)
    }
}

// ---------------------------------------------------------------------------
// FlowSpec actions — RFC 8955 §7, RFC 7674
// ---------------------------------------------------------------------------

/// A traffic action decoded from a `FlowSpec` extended community.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum FlowSpecAction {
    /// Traffic-rate (type 0x8006): rate=0.0 means drop.
    TrafficRateBytes {
        /// Informational ASN.
        asn: u16,
        /// Rate limit in bytes per second.
        rate: f32,
    },
    /// Traffic-rate-packets (type 0x800c, RFC 8955 §7.2).
    TrafficRatePackets {
        /// Informational ASN.
        asn: u16,
        /// Rate limit in packets per second.
        rate: f32,
    },
    /// Traffic-action (type 0x8007): sample and/or terminal bits.
    TrafficAction {
        /// Sample matching traffic.
        sample: bool,
        /// Terminal Action bit (RFC 8955 §7.3): when set, evaluate subsequent
        /// `FlowSpec` rules; when unset, stop evaluation after this rule.
        terminal: bool,
    },
    /// Traffic-marking (type 0x8009, RFC 8955 §7.5): set DSCP value.
    TrafficMarking {
        /// DSCP value to mark on matching packets. Only the low 6 bits are
        /// encoded; higher bits are cleared.
        dscp: u8,
    },
    /// Redirect 2-octet AS (type 0x8008).
    Redirect2Octet {
        /// Target 2-octet ASN.
        asn: u16,
        /// Local administrator value.
        value: u32,
    },
    /// Redirect IPv4 (type 0x8108, RFC 7674).
    RedirectIpv4 {
        /// Target IPv4 address.
        addr: Ipv4Addr,
        /// Local administrator value.
        value: u16,
    },
    /// Redirect 4-octet AS (type 0x8208, RFC 7674).
    Redirect4Octet {
        /// Target 4-octet ASN.
        asn: u32,
        /// Local administrator value.
        value: u16,
    },
    /// Redirect to an IPv4 target (type 0x010c, RFC 10085), independently of
    /// VRF redirect.
    RedirectToIp {
        /// Target address carried inside the action community.
        addr: Ipv4Addr,
        /// When set, redirect copies and forward the originals normally; when
        /// unset, redirect the original traffic.
        copy: bool,
    },
}

impl crate::attribute::ExtendedCommunity {
    /// Try to decode this extended community as a `FlowSpec` action.
    ///
    /// Traffic-rate actions interpret negative rates as zero per RFC 8955
    /// sections 7.1 and 7.2. NaN and negative zero are also canonicalized to
    /// positive zero as a local choice. Positive rates, including positive
    /// infinity, are preserved. This does not modify the raw community or
    /// change raw extended-community attribute decoding and re-encoding.
    #[must_use]
    pub fn as_flowspec_action(&self) -> Option<FlowSpecAction> {
        let raw = self.as_u64();
        let bytes = raw.to_be_bytes();
        let type_high = bytes[0];
        let subtype = bytes[1];

        match (type_high, subtype) {
            // Traffic-rate bytes (transitive): 0x80, 0x06
            (0x80, 0x06) => {
                let asn = u16::from_be_bytes([bytes[2], bytes[3]]);
                let raw_rate = f32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                // RFC 8955 §7.1: "On decoding, negative values MUST be treated as zero (discard all traffic)."
                let rate = if raw_rate <= 0.0 || raw_rate.is_nan() {
                    0.0
                } else {
                    raw_rate
                };
                Some(FlowSpecAction::TrafficRateBytes { asn, rate })
            }
            // Traffic-action: 0x80, 0x07
            (0x80, 0x07) => {
                // bits in byte 7: bit 0 = terminal, bit 1 = sample
                let flags = bytes[7];
                Some(FlowSpecAction::TrafficAction {
                    sample: flags & 0x02 != 0,
                    terminal: flags & 0x01 != 0,
                })
            }
            // Redirect 2-octet AS: 0x80, 0x08
            (0x80, 0x08) => {
                let asn = u16::from_be_bytes([bytes[2], bytes[3]]);
                let value = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                Some(FlowSpecAction::Redirect2Octet { asn, value })
            }
            // Traffic-marking: 0x80, 0x09
            (0x80, 0x09) => Some(FlowSpecAction::TrafficMarking {
                dscp: bytes[7] & 0x3F,
            }),
            // Traffic-rate packets: 0x80, 0x0c
            (0x80, 0x0c) => {
                let asn = u16::from_be_bytes([bytes[2], bytes[3]]);
                let raw_rate = f32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                // RFC 8955 §7.2: "On decoding, negative values MUST be treated as zero (discard all traffic)."
                let rate = if raw_rate <= 0.0 || raw_rate.is_nan() {
                    0.0
                } else {
                    raw_rate
                };
                Some(FlowSpecAction::TrafficRatePackets { asn, rate })
            }
            // Redirect IPv4: 0x81, 0x08
            (0x81, 0x08) => {
                let addr = Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5]);
                let value = u16::from_be_bytes([bytes[6], bytes[7]]);
                Some(FlowSpecAction::RedirectIpv4 { addr, value })
            }
            // Current-draft direct IPv4 target, not RFC 7674's IPv4 Route Target.
            (0x01, 0x0c) => Some(FlowSpecAction::RedirectToIp {
                addr: Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5]),
                copy: bytes[7] & 1 != 0,
            }),
            // Redirect 4-octet AS: 0x82, 0x08
            (0x82, 0x08) => {
                let asn = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
                let value = u16::from_be_bytes([bytes[6], bytes[7]]);
                Some(FlowSpecAction::Redirect4Octet { asn, value })
            }
            _ => None,
        }
    }

    /// Create an extended community from a `FlowSpec` action.
    ///
    /// Traffic-rate actions encode negative rates as zero to satisfy RFC 8955
    /// sections 7.1 and 7.2. NaN and negative zero are also canonicalized to
    /// positive zero as a local choice. Positive rates, including positive
    /// infinity, are preserved. This normalization applies to this typed
    /// constructor, not raw extended-community attribute encoding. Reserved
    /// bits in the encoded community are zero.
    #[must_use]
    pub fn from_flowspec_action(action: &FlowSpecAction) -> Self {
        let mut bytes = [0u8; 8];
        match action {
            FlowSpecAction::TrafficRateBytes { asn, rate } => {
                bytes[0] = 0x80;
                bytes[1] = 0x06;
                bytes[2..4].copy_from_slice(&asn.to_be_bytes());
                // RFC 8955 §7.1: "On encoding, the traffic-rate MUST NOT be negative."
                let safe_rate = if *rate <= 0.0 || rate.is_nan() {
                    0.0
                } else {
                    *rate
                };
                bytes[4..8].copy_from_slice(&safe_rate.to_be_bytes());
            }
            FlowSpecAction::TrafficRatePackets { asn, rate } => {
                bytes[0] = 0x80;
                bytes[1] = 0x0c;
                bytes[2..4].copy_from_slice(&asn.to_be_bytes());
                // RFC 8955 §7.2: "On encoding, the traffic-rate-packets MUST NOT be negative."
                let safe_rate = if *rate <= 0.0 || rate.is_nan() {
                    0.0
                } else {
                    *rate
                };
                bytes[4..8].copy_from_slice(&safe_rate.to_be_bytes());
            }
            FlowSpecAction::TrafficAction { sample, terminal } => {
                bytes[0] = 0x80;
                bytes[1] = 0x07;
                let mut flags = 0u8;
                if *sample {
                    flags |= 0x02;
                }
                if *terminal {
                    flags |= 0x01;
                }
                bytes[7] = flags;
            }
            FlowSpecAction::TrafficMarking { dscp } => {
                bytes[0] = 0x80;
                bytes[1] = 0x09;
                bytes[7] = *dscp & 0x3F;
            }
            FlowSpecAction::Redirect2Octet { asn, value } => {
                bytes[0] = 0x80;
                bytes[1] = 0x08;
                bytes[2..4].copy_from_slice(&asn.to_be_bytes());
                bytes[4..8].copy_from_slice(&value.to_be_bytes());
            }
            FlowSpecAction::RedirectIpv4 { addr, value } => {
                bytes[0] = 0x81;
                bytes[1] = 0x08;
                bytes[2..6].copy_from_slice(&addr.octets());
                bytes[6..8].copy_from_slice(&value.to_be_bytes());
            }
            FlowSpecAction::Redirect4Octet { asn, value } => {
                bytes[0] = 0x82;
                bytes[1] = 0x08;
                bytes[2..6].copy_from_slice(&asn.to_be_bytes());
                bytes[6..8].copy_from_slice(&value.to_be_bytes());
            }
            FlowSpecAction::RedirectToIp { addr, copy } => {
                bytes[0] = 0x01;
                bytes[1] = 0x0c;
                bytes[2..6].copy_from_slice(&addr.octets());
                bytes[7] = u8::from(*copy);
            }
        }
        Self::new(u64::from_be_bytes(bytes))
    }
}

impl crate::attribute::Ipv6ExtendedCommunity {
    /// Decode the IPv6 redirect-to-IP action (RFC 10085, type 0x000c).
    ///
    /// Returns `(target_address, copy)` where `copy` is the C bit: when set,
    /// matching traffic is copied to the target and the original is forwarded
    /// normally. Receiving speakers ignore the reserved local-administrator
    /// bits; the underlying community retains them for lossless observation
    /// and propagation.
    #[must_use]
    pub fn as_flowspec_redirect_to_ip(&self) -> Option<(std::net::Ipv6Addr, bool)> {
        let bytes = self.as_bytes();
        if bytes[..2] != [0x00, 0x0c] {
            return None;
        }
        let mut address = [0_u8; 16];
        address.copy_from_slice(&bytes[2..18]);
        Some((std::net::Ipv6Addr::from(address), bytes[19] & 1 != 0))
    }

    /// Originate one IPv6 redirect-to-IP action (RFC 10085, type 0x000c),
    /// setting the C bit to `copy` and clearing all reserved bits.
    #[must_use]
    pub fn from_flowspec_redirect_to_ip(addr: std::net::Ipv6Addr, copy: bool) -> Self {
        let mut bytes = [0_u8; 20];
        bytes[1] = 0x0c;
        bytes[2..18].copy_from_slice(&addr.octets());
        bytes[19] = u8::from(copy);
        Self::new(bytes)
    }
}

// ---------------------------------------------------------------------------
// Wire decode
// ---------------------------------------------------------------------------

/// Decode one or more `FlowSpec` NLRI rules from wire bytes.
///
/// Each rule is length-prefixed: 1-byte length if < 0xF0 (240), otherwise a
/// 2-byte big-endian extended value with high nibble `0xF` and the length in
/// the low 12 bits (RFC 8955 §4.1). An empty input yields an empty list.
///
/// Decoding normalizes values: the first operator's AND bit is cleared,
/// operator values use the narrowest fitting width on re-encode, DSCP and
/// fragment reserved bits are masked, and prefix host/padding bits are cleared.
/// Rules are rejected if they have no components, have duplicate or
/// out-of-order component types, or use a component type invalid for `afi`
/// (such as type 13 on IPv4).
///
/// # Errors
///
/// Returns `DecodeError` if the wire data is truncated, malformed, or
/// contains components in invalid order.
pub fn decode_flowspec_nlri(buf: &[u8], afi: Afi) -> Result<Vec<FlowSpecRule>, DecodeError> {
    let mut rules = Vec::new();
    for_each_flowspec_nlri(buf, |value| {
        rules.push(decode_validated_rule(value, afi)?);
        Ok(())
    })?;
    Ok(rules)
}

/// Decode VPN `FlowSpec` NLRIs with the IPv4 or IPv6 component grammar.
///
/// The RFC 8955 §8 length includes the eight-octet Route Distinguisher.
/// IPv6 components follow RFC 8956. The RD is kept as raw octets. Rule
/// normalization matches [`decode_flowspec_nlri`].
///
/// # Errors
///
/// Returns [`DecodeError`] for an unsupported AFI or malformed NLRI, including
/// a truncated RD, empty rule, invalid component order or IPv6 prefix offset.
pub fn decode_vpn_flowspec_nlri_for_afi(
    buf: &[u8],
    afi: Afi,
) -> Result<Vec<VpnFlowSpecRule>, DecodeError> {
    if !matches!(afi, Afi::Ipv4 | Afi::Ipv6) {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!("VPN FlowSpec unsupported AFI {}", afi as u16),
        });
    }
    let mut rules = Vec::new();
    for_each_flowspec_nlri(buf, |value| {
        let Some((rd, rule)) = value.split_first_chunk::<8>() else {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "VPN FlowSpec NLRI length {} is shorter than its 8-octet Route Distinguisher",
                    value.len()
                ),
            });
        };
        rules.push(VpnFlowSpecRule {
            rd: RouteDistinguisher(*rd),
            rule: decode_validated_rule(rule, afi)?,
        });
        Ok(())
    })?;
    Ok(rules)
}

/// Split `buf` into length-prefixed `FlowSpec` NLRI values (RFC 8955 §4.1).
fn for_each_flowspec_nlri(
    mut buf: &[u8],
    mut decode: impl FnMut(&[u8]) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    while !buf.is_empty() {
        let (len, consumed) = decode_flowspec_length(buf)?;
        buf = &buf[consumed..];
        if buf.len() < len {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "FlowSpec NLRI truncated: need {len} bytes, have {}",
                    buf.len()
                ),
            });
        }
        let (value, rest) = buf.split_at(len);
        decode(value)?;
        buf = rest;
    }
    Ok(())
}

fn decode_validated_rule(value: &[u8], afi: Afi) -> Result<FlowSpecRule, DecodeError> {
    let rule = decode_flowspec_rule(value, afi)?;
    rule.validate()?;
    Ok(rule)
}

/// Encode `FlowSpec` NLRI rules to wire bytes.
///
/// Does not check component ordering or reject empty rules; call
/// [`FlowSpecRule::validate`] first if the input is not already canonical.
/// On error, `buf` retains its original contents.
///
/// # Errors
///
/// Returns [`EncodeError`] for an invalid prefix or if any rule exceeds the
/// 4095-byte payload limit. On error, `buf` retains its original contents.
pub fn try_encode_flowspec_nlri(
    rules: &[FlowSpecRule],
    buf: &mut Vec<u8>,
    afi: Afi,
) -> Result<(), EncodeError> {
    for rule in rules {
        validate_prefixes_for_afi(rule, afi)?;
    }
    try_encode_framed(rules, buf, |rule, value| {
        encode_flowspec_rule(rule, value, afi);
    })
}

/// Encode VPN `FlowSpec` NLRIs with the IPv4 or IPv6 component grammar.
///
/// Does not check component ordering or reject empty rules. On error, `buf`
/// retains its original contents.
///
/// # Errors
///
/// Returns [`EncodeError`] for an unsupported AFI, an invalid prefix, or if
/// the RD plus rule exceeds 4095 bytes. On error, `buf` retains its contents.
pub fn try_encode_vpn_flowspec_nlri_for_afi(
    rules: &[VpnFlowSpecRule],
    buf: &mut Vec<u8>,
    afi: Afi,
) -> Result<(), EncodeError> {
    if !matches!(afi, Afi::Ipv4 | Afi::Ipv6) {
        return Err(EncodeError::ValueOutOfRange {
            field: "VPN FlowSpec AFI",
            value: (afi as u16).to_string(),
        });
    }
    for vpn in rules {
        validate_prefixes_for_afi(&vpn.rule, afi)?;
    }
    try_encode_framed(rules, buf, |vpn, value| {
        value.extend_from_slice(&vpn.rd.0);
        encode_flowspec_rule(&vpn.rule, value, afi);
    })
}

fn validate_prefixes_for_afi(rule: &FlowSpecRule, afi: Afi) -> Result<(), EncodeError> {
    for component in &rule.components {
        let (FlowSpecComponent::DestinationPrefix(prefix)
        | FlowSpecComponent::SourcePrefix(prefix)) = component
        else {
            continue;
        };
        let valid = match (afi, prefix) {
            (Afi::Ipv4, FlowSpecPrefix::V4(prefix)) => prefix.len <= 32,
            (Afi::Ipv6, FlowSpecPrefix::V6(prefix)) => {
                prefix.prefix.len <= 128
                    && ((prefix.prefix.len == 0 && prefix.offset == 0)
                        || prefix.offset < prefix.prefix.len)
            }
            _ => false,
        };
        if !valid {
            return Err(EncodeError::ValueOutOfRange {
                field: "FlowSpec prefix",
                value: format!("{} for AFI {}", format_prefix(prefix), afi as u16),
            });
        }
    }
    Ok(())
}

/// Encode each item's NLRI value behind its RFC 8955 §4.1 length prefix.
fn try_encode_framed<T>(
    items: &[T],
    buf: &mut Vec<u8>,
    mut encode: impl FnMut(&T, &mut Vec<u8>),
) -> Result<(), EncodeError> {
    let start_len = buf.len();
    for item in items {
        let mut value = Vec::new();
        encode(item, &mut value);
        if value.len() > MAX_FLOWSPEC_NLRI_RULE_LEN {
            buf.truncate(start_len);
            return Err(EncodeError::ValueOutOfRange {
                field: "FlowSpec NLRI rule length",
                value: value.len().to_string(),
            });
        }
        encode_flowspec_length(value.len(), buf);
        buf.extend_from_slice(&value);
    }
    Ok(())
}

/// Decode `FlowSpec` NLRI length prefix.
fn decode_flowspec_length(buf: &[u8]) -> Result<(usize, usize), DecodeError> {
    if buf.is_empty() {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "FlowSpec NLRI length: empty buffer".to_string(),
        });
    }
    if buf[0] < 0xF0 {
        Ok((buf[0] as usize, 1))
    } else {
        if buf.len() < 2 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "FlowSpec NLRI 2-byte length truncated".to_string(),
            });
        }
        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        // The top 4 bits are 0xF, so subtract 0xF000 to get real length
        let real_len = len & 0x0FFF;
        Ok((real_len, 2))
    }
}

/// Encode `FlowSpec` NLRI length prefix.
fn encode_flowspec_length(len: usize, buf: &mut Vec<u8>) {
    if len < 0xF0 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        buf.push(len as u8);
    } else {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        let val = (0xF000 | (len & 0x0FFF)) as u16;
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

/// Decode a single `FlowSpec` rule from its component bytes (after length prefix).
fn decode_flowspec_rule(mut buf: &[u8], afi: Afi) -> Result<FlowSpecRule, DecodeError> {
    let mut components = Vec::new();
    while !buf.is_empty() {
        let (component, consumed) = decode_component(buf, afi)?;
        components.push(component);
        buf = &buf[consumed..];
    }
    Ok(FlowSpecRule { components })
}

/// Decode a single `FlowSpec` component from the start of `buf`.
/// Returns the component and the number of bytes consumed.
fn decode_component(buf: &[u8], afi: Afi) -> Result<(FlowSpecComponent, usize), DecodeError> {
    if buf.is_empty() {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "FlowSpec component: empty buffer".to_string(),
        });
    }

    let type_code = buf[0];
    let rest = &buf[1..];

    match type_code {
        1 | 2 => {
            // Prefix component — encoding differs by AFI
            let (prefix, consumed) = decode_prefix_component(rest, afi)?;
            let component = if type_code == 1 {
                FlowSpecComponent::DestinationPrefix(prefix)
            } else {
                FlowSpecComponent::SourcePrefix(prefix)
            };
            Ok((component, 1 + consumed))
        }
        3 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::IpProtocol(ops), 1 + consumed))
        }
        4 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::Port(ops), 1 + consumed))
        }
        5 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::DestinationPort(ops), 1 + consumed))
        }
        6 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::SourcePort(ops), 1 + consumed))
        }
        7 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::IcmpType(ops), 1 + consumed))
        }
        8 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::IcmpCode(ops), 1 + consumed))
        }
        9 => {
            let (ops, consumed) = decode_bitmask_ops(rest, false, u16::MAX)?;
            Ok((FlowSpecComponent::TcpFlags(ops), 1 + consumed))
        }
        10 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::PacketLength(ops), 1 + consumed))
        }
        11 => {
            // RFC 8955 §4.2.2.11: DSCP values MUST be encoded as a single
            // octet; the six least significant bits carry the DSCP value and
            // the two upper bits are treated as zero.
            let (ops, consumed) = decode_numeric_ops(rest, true, 0x3f)?;
            Ok((FlowSpecComponent::Dscp(ops), 1 + consumed))
        }
        12 => {
            // RFC 8955 §4.2.2.12 (IPv4, 0x0f) / RFC 8956 §3.6 (IPv6, 0x0e):
            // fragment bitmasks MUST be encoded as a single octet and
            // reserved bits MUST be ignored during decoding.
            let mask = if afi == Afi::Ipv6 { 0x0e } else { 0x0f };
            let (ops, consumed) = decode_bitmask_ops(rest, true, mask)?;
            Ok((FlowSpecComponent::Fragment(ops), 1 + consumed))
        }
        // RFC 8956 §3.7 defines the Flow Label only for IPv6. RFC 8955 §4.2
        // defines no type 13 for IPv4, so there it is an unknown type.
        13 if afi == Afi::Ipv6 => {
            let (ops, consumed) = decode_numeric_ops(rest, false, u64::MAX)?;
            Ok((FlowSpecComponent::FlowLabel(ops), 1 + consumed))
        }
        // RFC 8955 §4.2: an NLRI containing an unknown component type is
        // malformed. This is not a forward-compatibility gap that
        // skip-unknown would close — a component carries no length of its
        // own, so an unrecognized type cannot be measured or stepped over
        // (see the module docs). Rejecting the whole NLRI is both what the
        // RFC requires and the only disposition that cannot silently widen
        // a rule's match set by dropping a constraint the sender asked for.
        _ => Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "unknown FlowSpec component type {type_code}: not skippable \
                 (components carry no length), malformed NLRI per RFC 8955 §4.2"
            ),
        }),
    }
}

/// Decode a prefix component (types 1 and 2).
fn decode_prefix_component(buf: &[u8], afi: Afi) -> Result<(FlowSpecPrefix, usize), DecodeError> {
    match afi {
        Afi::L2Vpn | Afi::BgpLs => Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "FlowSpec prefix component not valid for this address family".to_string(),
        }),
        Afi::Ipv4 => {
            // IPv4: prefix-length (1 byte) + prefix bytes (ceil(len/8))
            if buf.is_empty() {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: "FlowSpec IPv4 prefix: missing length byte".to_string(),
                });
            }
            let prefix_len = buf[0];
            if prefix_len > 32 {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: format!("FlowSpec IPv4 prefix length {prefix_len} > 32"),
                });
            }
            let byte_count = (prefix_len as usize).div_ceil(8);
            if buf.len() < 1 + byte_count {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: "FlowSpec IPv4 prefix truncated".to_string(),
                });
            }
            let mut octets = [0u8; 4];
            octets[..byte_count].copy_from_slice(&buf[1..=byte_count]);
            let addr = Ipv4Addr::from(octets);
            Ok((
                FlowSpecPrefix::V4(Ipv4Prefix::new(addr, prefix_len)),
                1 + byte_count,
            ))
        }
        Afi::Ipv6 => {
            // IPv6: prefix-length (1) + offset (1) + prefix bytes
            if buf.len() < 2 {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: "FlowSpec IPv6 prefix: need length+offset bytes".to_string(),
                });
            }
            let prefix_len = buf[0];
            let offset = buf[1];
            if prefix_len > 128
                || (prefix_len != 0 && offset >= prefix_len)
                || (prefix_len == 0 && offset != 0)
            {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: format!(
                        "FlowSpec IPv6 prefix length {prefix_len} and offset {offset}: expected 0/0 or offset < length <= 128"
                    ),
                });
            }
            let byte_count = usize::from(prefix_len - offset).div_ceil(8);
            if buf.len() < 2 + byte_count {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: "FlowSpec IPv6 prefix truncated".to_string(),
                });
            }
            let mut octets = [0u8; 16];
            octets[..byte_count].copy_from_slice(&buf[2..2 + byte_count]);
            // RFC 8956 §3.1 transmits only the pattern, starting at bit zero.
            let addr = std::net::Ipv6Addr::from(u128::from_be_bytes(octets) >> offset);
            Ok((
                FlowSpecPrefix::V6(Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new(addr, prefix_len),
                    offset,
                }),
                2 + byte_count,
            ))
        }
    }
}

/// Decode numeric operator+value pairs until end-of-list.
fn decode_numeric_ops(
    mut buf: &[u8],
    single_octet: bool,
    mask: u64,
) -> Result<(Vec<NumericMatch>, usize), DecodeError> {
    let mut ops = Vec::new();
    let start_len = buf.len();
    loop {
        if buf.is_empty() {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "FlowSpec numeric operators: unexpected end of data".to_string(),
            });
        }
        let op_byte = buf[0];
        buf = &buf[1..];

        let end_of_list = op_byte & 0x80 != 0;
        // RFC 8955 §4.2.1.1: the first operator's AND bit is always unset
        // on decode, whatever the wire says.
        let and_bit = !ops.is_empty() && op_byte & 0x40 != 0;
        let value_len_code = (op_byte >> 4) & 0x03;
        let value_len = 1usize << value_len_code; // 1, 2, 4, or 8
        if single_octet && value_len != 1 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "FlowSpec DSCP numeric operand must use one octet, got {value_len}"
                ),
            });
        }
        let lt = op_byte & 0x04 != 0;
        let gt = op_byte & 0x02 != 0;
        let eq = op_byte & 0x01 != 0;

        if buf.len() < value_len {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "FlowSpec numeric value truncated: need {value_len}, have {}",
                    buf.len()
                ),
            });
        }

        let value = match value_len {
            1 => u64::from(buf[0]),
            2 => u64::from(u16::from_be_bytes([buf[0], buf[1]])),
            4 => u64::from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])),
            8 => u64::from_be_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            _ => unreachable!(),
        };
        buf = &buf[value_len..];

        ops.push(NumericMatch {
            end_of_list,
            and_bit,
            lt,
            gt,
            eq,
            value: value & mask,
        });

        if end_of_list {
            break;
        }
    }
    Ok((ops, start_len - buf.len()))
}

/// Decode bitmask operator+value pairs until end-of-list.
fn decode_bitmask_ops(
    mut buf: &[u8],
    single_octet: bool,
    mask: u16,
) -> Result<(Vec<BitmaskMatch>, usize), DecodeError> {
    let mut ops = Vec::new();
    let start_len = buf.len();
    loop {
        if buf.is_empty() {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "FlowSpec bitmask operators: unexpected end of data".to_string(),
            });
        }
        let op_byte = buf[0];
        buf = &buf[1..];

        let end_of_list = op_byte & 0x80 != 0;
        // RFC 8955 §4.2.1.2 shares the first-operator rule.
        let and_bit = !ops.is_empty() && op_byte & 0x40 != 0;
        let value_len_code = (op_byte >> 4) & 0x03;
        let value_len = 1usize << value_len_code; // 1 or 2 for bitmask
        if single_octet && value_len != 1 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("FlowSpec fragment bitmask must use one octet, got {value_len}"),
            });
        }
        let not_bit = op_byte & 0x02 != 0;
        let match_bit = op_byte & 0x01 != 0;

        if buf.len() < value_len {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "FlowSpec bitmask value truncated: need {value_len}, have {}",
                    buf.len()
                ),
            });
        }

        let value = match value_len {
            1 => u16::from(buf[0]),
            2 => u16::from_be_bytes([buf[0], buf[1]]),
            _ => {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: format!("FlowSpec bitmask value length {value_len} unsupported"),
                });
            }
        };
        buf = &buf[value_len..];

        ops.push(BitmaskMatch {
            end_of_list,
            and_bit,
            not_bit,
            match_bit,
            value: value & mask,
        });

        if end_of_list {
            break;
        }
    }
    Ok((ops, start_len - buf.len()))
}

// ---------------------------------------------------------------------------
// Wire encode
// ---------------------------------------------------------------------------

/// Encode a single `FlowSpec` rule to wire bytes (without the length prefix).
fn encode_flowspec_rule(rule: &FlowSpecRule, buf: &mut Vec<u8>, afi: Afi) {
    for component in &rule.components {
        buf.push(component.type_code());
        match component {
            FlowSpecComponent::DestinationPrefix(p) | FlowSpecComponent::SourcePrefix(p) => {
                encode_prefix_component(p, buf, afi);
            }
            FlowSpecComponent::IpProtocol(ops)
            | FlowSpecComponent::Port(ops)
            | FlowSpecComponent::DestinationPort(ops)
            | FlowSpecComponent::SourcePort(ops)
            | FlowSpecComponent::IcmpType(ops)
            | FlowSpecComponent::IcmpCode(ops)
            | FlowSpecComponent::PacketLength(ops)
            | FlowSpecComponent::FlowLabel(ops) => {
                // Minimal widths keep large received Flow Label rules re-encodable.
                encode_numeric_ops(ops, buf, u64::MAX);
            }
            FlowSpecComponent::Dscp(ops) => {
                // RFC 8955 §4.2.2.11: always a single octet with the top two
                // bits cleared (value & 0x3f <= 63).
                encode_numeric_ops(ops, buf, 0x3f);
            }
            FlowSpecComponent::TcpFlags(ops) => {
                encode_bitmask_ops(ops, buf, u16::MAX);
            }
            FlowSpecComponent::Fragment(ops) => {
                // Always a single octet with reserved bits cleared:
                // RFC 8956 §3.6 (IPv6: LF, FF, IsF) or RFC 8955 §4.2.2.12 (IPv4: LF, FF, IsF, DF).
                let mask = if afi == Afi::Ipv6 { 0x0e } else { 0x0f };
                encode_bitmask_ops(ops, buf, mask);
            }
        }
    }
}

/// Encode a prefix component.
fn encode_prefix_component(prefix: &FlowSpecPrefix, buf: &mut Vec<u8>, _afi: Afi) {
    match prefix {
        FlowSpecPrefix::V4(p) => {
            buf.push(p.len);
            let byte_count = usize::from(p.len.min(32)).div_ceil(8);
            buf.extend_from_slice(&p.addr.octets()[..byte_count]);
        }
        FlowSpecPrefix::V6(p) => {
            buf.push(p.prefix.len);
            buf.push(p.offset);
            let byte_count =
                usize::from(p.prefix.len.min(128).saturating_sub(p.offset)).div_ceil(8);
            let pattern = u128::from(Ipv6Prefix::new(p.prefix.addr, p.prefix.len).addr)
                .checked_shl(u32::from(p.offset))
                .unwrap_or(0);
            buf.extend_from_slice(&pattern.to_be_bytes()[..byte_count]);
        }
    }
}

/// Determine the minimum value-length code for a numeric value.
fn numeric_value_len_code(value: u64) -> u8 {
    if value <= 0xFF {
        0 // 1 byte
    } else if value <= 0xFFFF {
        1 // 2 bytes
    } else if value <= 0xFFFF_FFFF {
        2 // 4 bytes
    } else {
        3 // 8 bytes
    }
}

/// Encode numeric operator+value pairs.
fn encode_numeric_ops(ops: &[NumericMatch], buf: &mut Vec<u8>, mask: u64) {
    for (i, op) in ops.iter().enumerate() {
        let is_last = i == ops.len() - 1;
        let value = op.value & mask;
        let len_code = numeric_value_len_code(value);
        let mut op_byte: u8 = 0;
        if is_last {
            op_byte |= 0x80; // end-of-list
        }
        if i != 0 && op.and_bit {
            op_byte |= 0x40;
        }
        op_byte |= len_code << 4;
        if op.lt {
            op_byte |= 0x04;
        }
        if op.gt {
            op_byte |= 0x02;
        }
        if op.eq {
            op_byte |= 0x01;
        }
        buf.push(op_byte);
        let value_len = 1usize << len_code;
        match value_len {
            1 => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.push(value as u8);
            }
            2 => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.extend_from_slice(&(value as u16).to_be_bytes());
            }
            4 => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.extend_from_slice(&(value as u32).to_be_bytes());
            }
            8 => buf.extend_from_slice(&value.to_be_bytes()),
            _ => unreachable!(),
        }
    }
}

/// Determine the minimum value-length code for a bitmask value.
fn bitmask_value_len_code(value: u16) -> u8 {
    u8::from(value > 0xFF)
}

/// Encode bitmask operator+value pairs.
fn encode_bitmask_ops(ops: &[BitmaskMatch], buf: &mut Vec<u8>, mask: u16) {
    for (i, op) in ops.iter().enumerate() {
        let is_last = i == ops.len() - 1;
        let value = op.value & mask;
        let len_code = bitmask_value_len_code(value);
        let mut op_byte: u8 = 0;
        if is_last {
            op_byte |= 0x80; // end-of-list
        }
        if i != 0 && op.and_bit {
            op_byte |= 0x40;
        }
        op_byte |= len_code << 4;
        if op.not_bit {
            op_byte |= 0x02;
        }
        if op.match_bit {
            op_byte |= 0x01;
        }
        buf.push(op_byte);
        match 1usize << len_code {
            1 => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.push(value as u8);
            }
            2 => buf.extend_from_slice(&value.to_be_bytes()),
            _ => unreachable!(),
        }
    }
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------

fn format_component(c: &FlowSpecComponent) -> String {
    match c {
        FlowSpecComponent::DestinationPrefix(p) => format!("dst {}", format_prefix(p)),
        FlowSpecComponent::SourcePrefix(p) => format!("src {}", format_prefix(p)),
        FlowSpecComponent::IpProtocol(ops) => format!("proto {}", format_numeric(ops)),
        FlowSpecComponent::Port(ops) => format!("port {}", format_numeric(ops)),
        FlowSpecComponent::DestinationPort(ops) => format!("dport {}", format_numeric(ops)),
        FlowSpecComponent::SourcePort(ops) => format!("sport {}", format_numeric(ops)),
        FlowSpecComponent::IcmpType(ops) => format!("icmp-type {}", format_numeric(ops)),
        FlowSpecComponent::IcmpCode(ops) => format!("icmp-code {}", format_numeric(ops)),
        FlowSpecComponent::TcpFlags(ops) => format!("tcp-flags {}", format_bitmask(ops)),
        FlowSpecComponent::PacketLength(ops) => format!("pkt-len {}", format_numeric(ops)),
        FlowSpecComponent::Dscp(ops) => format!("dscp {}", format_numeric(ops)),
        FlowSpecComponent::Fragment(ops) => format!("fragment {}", format_bitmask(ops)),
        FlowSpecComponent::FlowLabel(ops) => format!("flow-label {}", format_numeric(ops)),
    }
}

fn format_prefix(p: &FlowSpecPrefix) -> String {
    match p {
        FlowSpecPrefix::V4(v4) => format!("{}/{}", v4.addr, v4.len),
        FlowSpecPrefix::V6(v6) => {
            if v6.offset == 0 {
                format!("{}/{}", v6.prefix.addr, v6.prefix.len)
            } else {
                format!("{}/{} offset {}", v6.prefix.addr, v6.prefix.len, v6.offset)
            }
        }
    }
}

fn format_numeric(ops: &[NumericMatch]) -> String {
    use std::fmt::Write as _;

    let mut rendered = String::new();
    for (idx, op) in ops.iter().enumerate() {
        if idx > 0 {
            rendered.push_str(if op.and_bit { " & " } else { ", " });
        }
        let cmp = match (op.lt, op.gt, op.eq) {
            (false, false, true) => "==",
            (true, false, false) => "<",
            (false, true, false) => ">",
            (true, false, true) => "<=",
            (false, true, true) => ">=",
            (true, true, false) => "!=",
            (true, true, true) => "<>=",
            (false, false, false) => "?",
        };
        let _ = write!(rendered, "{cmp}{}", op.value);
    }
    rendered
}

fn format_bitmask(ops: &[BitmaskMatch]) -> String {
    use std::fmt::Write as _;

    let mut rendered = String::new();
    for (idx, op) in ops.iter().enumerate() {
        if idx > 0 {
            rendered.push_str(if op.and_bit { " & " } else { ", " });
        }
        if op.not_bit {
            rendered.push('!');
        }
        let _ = write!(rendered, "0x{:04x}", op.value);
        rendered.push_str(if op.match_bit { "/match" } else { "/any" });
    }
    rendered
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(kani)]
mod proofs {
    use super::*;

    // Error text is discarded; keep formatting out of the codec proofs.
    fn discard_message(_: std::fmt::Arguments<'_>) -> String {
        String::new()
    }

    // Length, offset and a full 16-octet pattern, all arbitrary. Compare
    // decoded values, not padding bits which encoding may clear.
    #[kani::proof]
    #[kani::stub(std::fmt::format, discard_message)]
    #[kani::unwind(19)]
    fn flowspec_ipv6() {
        let input: [u8; 18] = kani::any();
        let decoded = decode_prefix_component(&input, Afi::Ipv6);
        let (len, offset) = (input[0], input[1]);
        assert!(decoded.is_ok() == ((len == 0 && offset == 0) || (offset < len && len <= 128)));
        kani::cover!(decoded.is_ok() && offset != 0, "accepted offset");
        if let Ok((prefix, used)) = decoded {
            let mut encoded = Vec::with_capacity(18);
            encode_prefix_component(&prefix, &mut encoded, Afi::Ipv6);
            assert!(encoded.len() == used && used <= input.len());
            let (again, read) = decode_prefix_component(&encoded, Afi::Ipv6).unwrap();
            assert!(again == prefix && read == used);
        }
    }

    // Every 12-bit NLRI length, including the transition at 240.
    #[kani::proof]
    fn flowspec_length() {
        let len = usize::from(kani::any::<u16>() & 0x0fff);
        let mut encoded = Vec::with_capacity(2);
        encode_flowspec_length(len, &mut encoded);
        let (again, read) = decode_flowspec_length(&encoded).unwrap();
        assert!(again == len && read == encoded.len());
        assert!(read == if len < 240 { 1 } else { 2 });
    }

    // Negative control: one terminal DSCP equality with a two-octet
    // operand. The former type-11 arm allowed all numeric widths.
    #[kani::proof]
    #[kani::stub(std::fmt::format, discard_message)]
    #[kani::unwind(3)]
    fn old_dscp_width() {
        let component = [11, 0x91, kani::any(), kani::any()];
        assert!(decode_component(&component, Afi::Ipv4).is_err());
        let old = decode_numeric_ops(&component[1..], false, u64::MAX);
        assert!(old.is_err(), "multi-octet DSCP accepted");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    fn oversized_rule() -> FlowSpecRule {
        let mut ops: Vec<NumericMatch> = (0..2_200)
            .map(|i| NumericMatch {
                end_of_list: false,
                and_bit: i != 0,
                lt: false,
                gt: false,
                eq: true,
                value: i,
            })
            .collect();
        ops.last_mut().expect("non-empty test rule").end_of_list = true;
        FlowSpecRule {
            components: vec![FlowSpecComponent::Port(ops)],
        }
    }

    fn exact_max_len_rule() -> FlowSpecRule {
        // 1 byte component type + 2047 two-byte numeric operators = 4095 bytes.
        let mut ops: Vec<NumericMatch> = (0..2047)
            .map(|i| NumericMatch {
                end_of_list: false,
                and_bit: i != 0,
                lt: false,
                gt: false,
                eq: true,
                value: 1,
            })
            .collect();
        ops.last_mut().expect("non-empty test rule").end_of_list = true;
        FlowSpecRule {
            components: vec![FlowSpecComponent::Port(ops)],
        }
    }

    #[test]
    fn numeric_ops_roundtrip() {
        let ops = vec![
            NumericMatch {
                end_of_list: false,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 6,
            },
            NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 17,
            },
        ];
        let mut buf = Vec::new();
        encode_numeric_ops(&ops, &mut buf, u64::MAX);
        let (decoded, consumed) = decode_numeric_ops(&buf, false, u64::MAX).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].value, 6);
        assert!(decoded[0].eq);
        assert_eq!(decoded[1].value, 17);
        assert!(decoded[1].end_of_list);
    }

    #[test]
    fn bitmask_ops_roundtrip() {
        let ops = vec![BitmaskMatch {
            end_of_list: true,
            and_bit: false,
            not_bit: false,
            match_bit: true,
            value: 0x02, // SYN
        }];
        let mut buf = Vec::new();
        encode_bitmask_ops(&ops, &mut buf, u16::MAX);
        let (decoded, consumed) = decode_bitmask_ops(&buf, false, u16::MAX).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].value, 0x02);
        assert!(decoded[0].match_bit);
    }

    #[test]
    fn ipv4_prefix_component_roundtrip() {
        let prefix = FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        let mut buf = Vec::new();
        encode_prefix_component(&prefix, &mut buf, Afi::Ipv4);
        let (decoded, consumed) = decode_prefix_component(&buf, Afi::Ipv4).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(decoded, prefix);
    }

    #[test]
    fn ipv6_prefix_component_roundtrip() {
        let prefix = FlowSpecPrefix::V6(Ipv6PrefixOffset {
            prefix: Ipv6Prefix::new(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
            offset: 0,
        });
        let mut buf = Vec::new();
        encode_prefix_component(&prefix, &mut buf, Afi::Ipv6);
        let (decoded, consumed) = decode_prefix_component(&buf, Afi::Ipv6).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(decoded, prefix);
    }

    #[test]
    fn simple_ipv4_rule_roundtrip() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(10, 0, 0, 0),
                    24,
                ))),
                FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 6, // TCP
                }]),
                FlowSpecComponent::DestinationPort(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 80,
                }]),
            ],
        };
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&rule), &mut buf, Afi::Ipv4).unwrap();
        let decoded = decode_flowspec_nlri(&buf, Afi::Ipv4).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], rule);
    }

    #[test]
    fn multi_rule_roundtrip() {
        let rule1 = FlowSpecRule {
            components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 17, // UDP
            }])],
        };
        let rule2 = FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPort(vec![NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 53,
            }])],
        };
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(&[rule1.clone(), rule2.clone()], &mut buf, Afi::Ipv4).unwrap();
        let decoded = decode_flowspec_nlri(&buf, Afi::Ipv4).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], rule1);
        assert_eq!(decoded[1], rule2);
    }

    #[test]
    fn component_type_ordering_validated() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPort(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 80,
                }]),
                FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 6,
                }]),
            ],
        };
        assert!(rule.validate().is_err());
    }

    #[test]
    fn empty_rule_rejected() {
        let rule = FlowSpecRule { components: vec![] };
        assert!(rule.validate().is_err());
    }

    /// The value bytes an unknown component type could carry are genuinely
    /// ambiguous, which is why skip-unknown cannot be implemented: nothing
    /// on the wire says which grammar to measure them with. Read as a
    /// prefix, `10 C0 A8 81 06` is 192.168.0.0/16 and the component ends
    /// after 3 octets. Read as a numeric-operator list, it is a two-term
    /// list (`len=1` 2-octet term, then an `end_of_list` 1-octet term) and
    /// the component ends after 5. Both readings are self-consistent and
    /// disagree about where the next component starts — so a decoder that
    /// guessed would resynchronize on garbage.
    #[test]
    fn unknown_component_value_length_is_ambiguous() {
        let value: &[u8] = &[0x10, 0xC0, 0xA8, 0x81, 0x06];
        let (_, as_prefix) = decode_prefix_component(value, Afi::Ipv4).unwrap();
        let (_, as_ops) = decode_numeric_ops(value, false, u64::MAX).unwrap();
        assert_eq!(as_prefix, 3);
        assert_eq!(as_ops, 5);
    }

    /// RFC 8955 §4.2: an NLRI containing an unknown component type is
    /// malformed. Rejecting the whole NLRI is the only disposition that
    /// neither misparses the remainder (see
    /// `unknown_component_value_length_is_ambiguous`) nor widens the rule's
    /// match set by dropping a constraint the sender specified.
    #[test]
    fn unknown_component_type_rejects_whole_nlri() {
        // Rule = <len=6> <type 14> <the ambiguous value above>.
        let buf: &[u8] = &[0x06, 14, 0x10, 0xC0, 0xA8, 0x81, 0x06];
        let err = decode_flowspec_nlri(buf, Afi::Ipv4).unwrap_err();
        let DecodeError::MalformedField { detail, .. } = &err else {
            panic!("expected MalformedField, got {err:?}");
        };
        assert!(
            detail.contains("unknown FlowSpec component type 14"),
            "diagnostic must name the offending type, got: {detail}"
        );
        assert!(
            detail.contains("RFC 8955"),
            "diagnostic must cite the conformance requirement, got: {detail}"
        );
    }

    /// The rejection covers the whole NLRI, not just the trailing rule: a
    /// well-formed rule preceding one with an unknown component must not be
    /// returned as if the update were partially usable.
    #[test]
    fn unknown_component_type_rejects_preceding_valid_rule_too() {
        let good = FlowSpecRule {
            components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 6,
            }])],
        };
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&good), &mut buf, Afi::Ipv4).unwrap();
        // Sanity: on its own the first rule decodes.
        assert_eq!(decode_flowspec_nlri(&buf, Afi::Ipv4).unwrap(), vec![good]);
        // Append <len=2> <type 200> <0x81>.
        buf.extend_from_slice(&[0x02, 200, 0x81]);
        assert!(decode_flowspec_nlri(&buf, Afi::Ipv4).is_err());
    }

    /// Unknown-type rejection must not disturb the disposition for input
    /// that is malformed in the ordinary way: a truncated prefix component
    /// still fails, and still fails as `MalformedField`.
    #[test]
    fn truncated_prefix_component_still_malformed() {
        // <len=3> <type 1> <prefix-len 24> <only one of three prefix octets>
        let buf: &[u8] = &[0x03, 1, 24, 192];
        let err = decode_flowspec_nlri(buf, Afi::Ipv4).unwrap_err();
        assert!(
            matches!(err, DecodeError::MalformedField { .. }),
            "expected MalformedField, got {err:?}"
        );
    }

    #[test]
    fn vpn_flowspec_nlri_carries_the_rd_inside_the_length() {
        assert_eq!(
            crate::capability::Safi::from_u8(134),
            Some(crate::capability::Safi::FlowSpecVpn)
        );
        let vpn = VpnFlowSpecRule {
            rd: RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 0x28]),
            rule: FlowSpecRule {
                components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 17,
                }])],
            },
        };
        let mut wire = Vec::new();
        try_encode_vpn_flowspec_nlri_for_afi(std::slice::from_ref(&vpn), &mut wire, Afi::Ipv4)
            .unwrap();
        assert_eq!(
            wire,
            [11, 0, 0, 0xfb, 0xf4, 0, 0, 0, 0x28, 0x03, 0x81, 0x11]
        );
        assert_eq!(
            decode_vpn_flowspec_nlri_for_afi(&wire, Afi::Ipv4).unwrap(),
            std::slice::from_ref(&vpn)
        );
        assert_eq!(vpn.to_string(), format!("rd 64500:40 {}", vpn.rule));
    }

    #[test]
    fn try_encode_accepts_an_exact_4095_byte_value() {
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(&[exact_max_len_rule()], &mut buf, Afi::Ipv4).unwrap();
        assert_eq!(&buf[..2], &[0xff, 0xff]);
        assert_eq!(buf.len(), 2 + MAX_FLOWSPEC_NLRI_RULE_LEN);
    }

    #[test]
    fn two_byte_length_prefix() {
        // Construct a rule large enough to need 2-byte length
        let mut buf = Vec::new();
        let len = 250; // > 0xF0
        encode_flowspec_length(len, &mut buf);
        assert_eq!(buf.len(), 2);
        let (decoded_len, consumed) = decode_flowspec_length(&buf).unwrap();
        assert_eq!(decoded_len, len);
        assert_eq!(consumed, 2);
    }

    #[test]
    fn encoded_len_rejects_over_4095_byte_rule() {
        let rule = oversized_rule();
        assert!(rule.encoded_len(Afi::Ipv4) > MAX_FLOWSPEC_NLRI_RULE_LEN);

        let err = rule.validate_encoded_len(Afi::Ipv4).unwrap_err();
        let EncodeError::ValueOutOfRange { field, value } = err else {
            panic!("expected ValueOutOfRange");
        };
        assert_eq!(field, "FlowSpec NLRI rule length");
        assert_eq!(value, rule.encoded_len(Afi::Ipv4).to_string());
    }

    #[test]
    fn encoded_len_accepts_exact_4095_byte_rule() {
        let rule = exact_max_len_rule();
        assert_eq!(rule.encoded_len(Afi::Ipv4), MAX_FLOWSPEC_NLRI_RULE_LEN);
        rule.validate_encoded_len(Afi::Ipv4).unwrap();
    }

    #[test]
    fn try_encode_flowspec_nlri_rejects_oversized_rule_without_mutating_buffer() {
        let mut buf = vec![0xaa, 0xbb];
        let rule = oversized_rule();

        let err =
            try_encode_flowspec_nlri(std::slice::from_ref(&rule), &mut buf, Afi::Ipv4).unwrap_err();

        let EncodeError::ValueOutOfRange { field, value } = err else {
            panic!("expected ValueOutOfRange");
        };
        assert_eq!(field, "FlowSpec NLRI rule length");
        assert_eq!(value, rule.encoded_len(Afi::Ipv4).to_string());
        assert_eq!(buf, vec![0xaa, 0xbb]);
    }

    #[test]
    fn one_byte_length_prefix() {
        let mut buf = Vec::new();
        let len = 100;
        encode_flowspec_length(len, &mut buf);
        assert_eq!(buf.len(), 1);
        let (decoded_len, consumed) = decode_flowspec_length(&buf).unwrap();
        assert_eq!(decoded_len, len);
        assert_eq!(consumed, 1);
    }

    #[test]
    fn numeric_2byte_value() {
        let ops = vec![NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: 8080,
        }];
        let mut buf = Vec::new();
        encode_numeric_ops(&ops, &mut buf, u64::MAX);
        let (decoded, _) = decode_numeric_ops(&buf, false, u64::MAX).unwrap();
        assert_eq!(decoded[0].value, 8080);
    }

    #[test]
    fn numeric_4byte_value() {
        let ops = vec![NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: 100_000,
        }];
        let mut buf = Vec::new();
        encode_numeric_ops(&ops, &mut buf, u64::MAX);
        let (decoded, _) = decode_numeric_ops(&buf, false, u64::MAX).unwrap();
        assert_eq!(decoded[0].value, 100_000);
    }

    #[test]
    fn bitmask_2byte_value() {
        let ops = vec![BitmaskMatch {
            end_of_list: true,
            and_bit: false,
            not_bit: false,
            match_bit: true,
            value: 0x0FFF,
        }];
        let mut buf = Vec::new();
        encode_bitmask_ops(&ops, &mut buf, u16::MAX);
        let (decoded, _) = decode_bitmask_ops(&buf, false, u16::MAX).unwrap();
        assert_eq!(decoded[0].value, 0x0FFF);
    }

    #[test]
    fn display_string_formatting() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(192, 168, 1, 0),
                    24,
                ))),
                FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 6,
                }]),
            ],
        };
        let s = rule.display_string();
        assert!(s.contains("dst 192.168.1.0/24"));
        assert!(s.contains("proto ==6"));
    }

    #[test]
    fn display_and_pairs_use_ampersand() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPort(vec![
                    NumericMatch {
                        end_of_list: false,
                        and_bit: false,
                        lt: false,
                        gt: true,
                        eq: true,
                        value: 1024,
                    },
                    NumericMatch {
                        end_of_list: true,
                        and_bit: true,
                        lt: true,
                        gt: false,
                        eq: true,
                        value: 65535,
                    },
                ]),
                FlowSpecComponent::TcpFlags(vec![
                    BitmaskMatch {
                        end_of_list: false,
                        and_bit: false,
                        not_bit: false,
                        match_bit: false,
                        value: 0x0012,
                    },
                    BitmaskMatch {
                        end_of_list: true,
                        and_bit: true,
                        not_bit: false,
                        match_bit: true,
                        value: 0x0004,
                    },
                ]),
            ],
        };
        assert_eq!(
            rule.display_string(),
            "dport >=1024 & <=65535 && tcp-flags 0x0012/any & 0x0004/match"
        );
    }

    #[test]
    fn display_or_pairs_use_comma_space() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPort(vec![
                    numeric(false, false, 80),
                    numeric(true, false, 443),
                ]),
                FlowSpecComponent::TcpFlags(vec![
                    BitmaskMatch {
                        end_of_list: false,
                        and_bit: false,
                        not_bit: false,
                        match_bit: true,
                        value: 0x0002,
                    },
                    BitmaskMatch {
                        end_of_list: true,
                        and_bit: false,
                        not_bit: false,
                        match_bit: false,
                        value: 0x0004,
                    },
                ]),
            ],
        };
        assert_eq!(
            rule.display_string(),
            "dport ==80, ==443 && tcp-flags 0x0002/match, 0x0004/any"
        );
    }

    #[test]
    fn display_any_bit_tcp_flags_match_has_suffix() {
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::TcpFlags(vec![BitmaskMatch {
                end_of_list: true,
                and_bit: false,
                not_bit: false,
                match_bit: false,
                value: 0x0012,
            }])],
        };
        assert_eq!(rule.display_string(), "tcp-flags 0x0012/any");
    }

    #[test]
    fn display_all_bit_tcp_flags_match_has_suffix() {
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::TcpFlags(vec![bitmask(
                true, false, 0x0002,
            )])],
        };
        assert_eq!(rule.display_string(), "tcp-flags 0x0002/match");
    }

    #[test]
    fn display_negated_bitmask_match_has_suffix() {
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::TcpFlags(vec![BitmaskMatch {
                end_of_list: true,
                and_bit: false,
                not_bit: true,
                match_bit: false,
                value: 0x0004,
            }])],
        };
        assert_eq!(rule.display_string(), "tcp-flags !0x0004/any");
    }

    #[test]
    fn traffic_rate_bytes_action_roundtrip() {
        let action = FlowSpecAction::TrafficRateBytes {
            asn: 65000,
            rate: 0.0,
        };
        let ec = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
        let decoded = ec.as_flowspec_action().unwrap();
        match decoded {
            FlowSpecAction::TrafficRateBytes { asn, rate } => {
                assert_eq!(asn, 65000);
                assert!((rate - 0.0).abs() < f32::EPSILON);
            }
            _ => panic!("wrong action type"),
        }
    }

    #[test]
    fn traffic_rate_helpers_normalize_edge_values() {
        let cases = [
            (-100.0_f32, 0.0_f32),
            (-0.0, 0.0),
            (0.0, 0.0),
            (f32::NAN, 0.0),
            (f32::NEG_INFINITY, 0.0),
            (1000.0, 1000.0),
            (f32::INFINITY, f32::INFINITY),
        ];
        for subtype in [0x06, 0x0c] {
            for (rate, expected) in cases {
                let mut raw_bytes = [0x80, subtype, 0, 0, 0, 0, 0, 0];
                raw_bytes[2..4].copy_from_slice(&65000u16.to_be_bytes());
                raw_bytes[4..8].copy_from_slice(&rate.to_be_bytes());
                let ec = crate::attribute::ExtendedCommunity::new(u64::from_be_bytes(raw_bytes));
                let decoded = match ec.as_flowspec_action().unwrap() {
                    FlowSpecAction::TrafficRateBytes { asn, rate } => (0x06, asn, rate.to_bits()),
                    FlowSpecAction::TrafficRatePackets { asn, rate } => (0x0c, asn, rate.to_bits()),
                    _ => panic!("wrong action type"),
                };
                assert_eq!(
                    decoded,
                    (subtype, 65000, expected.to_bits()),
                    "decode {rate:?}"
                );

                let action = match subtype {
                    0x06 => FlowSpecAction::TrafficRateBytes { asn: 65000, rate },
                    _ => FlowSpecAction::TrafficRatePackets { asn: 65000, rate },
                };
                raw_bytes[4..8].copy_from_slice(&expected.to_be_bytes());
                let encoded = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
                assert_eq!(encoded.as_u64().to_be_bytes(), raw_bytes, "encode {rate:?}");
            }
        }
    }

    #[test]
    fn traffic_action_roundtrip() {
        // RFC 8955 §7.3: T=1 continues evaluation; S=1 enables sampling.
        for (sample, terminal, flags) in [
            (false, false, 0x00),
            (false, true, 0x01),
            (true, false, 0x02),
            (true, true, 0x03),
        ] {
            let action = FlowSpecAction::TrafficAction { sample, terminal };
            let ec = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
            assert_eq!(
                ec.as_u64().to_be_bytes(),
                [0x80, 0x07, 0, 0, 0, 0, 0, flags]
            );
            assert_eq!(ec.as_flowspec_action(), Some(action));
        }
    }

    #[test]
    fn traffic_marking_roundtrip() {
        let action = FlowSpecAction::TrafficMarking { dscp: 46 };
        let ec = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
        let decoded = ec.as_flowspec_action().unwrap();
        assert!(matches!(
            decoded,
            FlowSpecAction::TrafficMarking { dscp: 46 }
        ));
    }

    #[test]
    fn redirect_2octet_roundtrip() {
        let action = FlowSpecAction::Redirect2Octet {
            asn: 65001,
            value: 100,
        };
        let ec = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
        let decoded = ec.as_flowspec_action().unwrap();
        assert!(matches!(
            decoded,
            FlowSpecAction::Redirect2Octet {
                asn: 65001,
                value: 100
            }
        ));
    }

    #[test]
    fn redirect_ipv4_roundtrip() {
        let action = FlowSpecAction::RedirectIpv4 {
            addr: Ipv4Addr::new(10, 0, 0, 1),
            value: 200,
        };
        let ec = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
        let decoded = ec.as_flowspec_action().unwrap();
        match decoded {
            FlowSpecAction::RedirectIpv4 { addr, value } => {
                assert_eq!(addr, Ipv4Addr::new(10, 0, 0, 1));
                assert_eq!(value, 200);
            }
            _ => panic!("wrong action type"),
        }
    }

    #[test]
    fn redirect_4octet_roundtrip() {
        let action = FlowSpecAction::Redirect4Octet {
            asn: 400_000,
            value: 300,
        };
        let ec = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
        let decoded = ec.as_flowspec_action().unwrap();
        match decoded {
            FlowSpecAction::Redirect4Octet { asn, value } => {
                assert_eq!(asn, 400_000);
                assert_eq!(value, 300);
            }
            _ => panic!("wrong action type"),
        }
    }

    #[test]
    fn traffic_rate_packets_roundtrip() {
        let action = FlowSpecAction::TrafficRatePackets {
            asn: 0,
            rate: 1000.0,
        };
        let ec = crate::attribute::ExtendedCommunity::from_flowspec_action(&action);
        let decoded = ec.as_flowspec_action().unwrap();
        match decoded {
            FlowSpecAction::TrafficRatePackets { asn, rate } => {
                assert_eq!(asn, 0);
                assert!((rate - 1000.0).abs() < f32::EPSILON);
            }
            _ => panic!("wrong action type"),
        }
    }

    #[test]
    fn flow_label_ipv6_roundtrip() {
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::FlowLabel(vec![NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 12345,
            }])],
        };
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&rule), &mut buf, Afi::Ipv6).unwrap();
        let decoded = decode_flowspec_nlri(&buf, Afi::Ipv6).unwrap();
        assert_eq!(decoded[0], rule);
    }

    #[test]
    fn ipv6_rule_with_prefix_and_flow_label() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new(
                        std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                        32,
                    ),
                    offset: 0,
                })),
                FlowSpecComponent::FlowLabel(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 42,
                }]),
            ],
        };
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&rule), &mut buf, Afi::Ipv6).unwrap();
        let decoded = decode_flowspec_nlri(&buf, Afi::Ipv6).unwrap();
        assert_eq!(decoded[0], rule);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "round-trip test intentionally covers all IPv4 component encodings in one ordered fixture"
    )]
    fn all_ipv4_component_types_in_order() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(10, 0, 0, 0),
                    8,
                ))),
                FlowSpecComponent::SourcePrefix(FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(172, 16, 0, 0),
                    12,
                ))),
                FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 6,
                }]),
                FlowSpecComponent::Port(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 80,
                }]),
                FlowSpecComponent::DestinationPort(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 443,
                }]),
                FlowSpecComponent::SourcePort(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: true,
                    eq: false,
                    value: 1024,
                }]),
                FlowSpecComponent::IcmpType(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 8,
                }]),
                FlowSpecComponent::IcmpCode(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 0,
                }]),
                FlowSpecComponent::TcpFlags(vec![BitmaskMatch {
                    end_of_list: true,
                    and_bit: false,
                    not_bit: false,
                    match_bit: true,
                    value: 0x02,
                }]),
                FlowSpecComponent::PacketLength(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: true,
                    gt: false,
                    eq: true,
                    value: 1500,
                }]),
                FlowSpecComponent::Dscp(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 46,
                }]),
                FlowSpecComponent::Fragment(vec![BitmaskMatch {
                    end_of_list: true,
                    and_bit: false,
                    not_bit: false,
                    match_bit: true,
                    value: 0x01,
                }]),
            ],
        };
        assert!(rule.validate().is_ok());
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&rule), &mut buf, Afi::Ipv4).unwrap();
        let decoded = decode_flowspec_nlri(&buf, Afi::Ipv4).unwrap();
        assert_eq!(decoded[0], rule);

        // Type 13 (Flow Label) is IPv6-only (RFC 8956 §3.7): IPv4 global and
        // VPN decoding both treat it as an unknown, malformed component.
        let mut with_label = rule;
        with_label
            .components
            .push(FlowSpecComponent::FlowLabel(vec![NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 99999,
            }]));
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&with_label), &mut buf, Afi::Ipv4).unwrap();
        let err = decode_flowspec_nlri(&buf, Afi::Ipv4).unwrap_err();
        assert!(err.to_string().contains("component type 13"), "{err}");
        let vpn = VpnFlowSpecRule {
            rd: RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 0x28]),
            rule: with_label,
        };
        let mut buf = Vec::new();
        try_encode_vpn_flowspec_nlri_for_afi(std::slice::from_ref(&vpn), &mut buf, Afi::Ipv4)
            .unwrap();
        let err = decode_vpn_flowspec_nlri_for_afi(&buf, Afi::Ipv4).unwrap_err();
        assert!(err.to_string().contains("component type 13"), "{err}");
    }

    #[test]
    fn destination_prefix_extraction() {
        let rule = FlowSpecRule {
            components: vec![
                FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(10, 0, 0, 0),
                    24,
                ))),
                FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 6,
                }]),
            ],
        };
        let prefix = rule.destination_prefix().unwrap();
        match prefix {
            crate::nlri::Prefix::V4(p) => {
                assert_eq!(p.addr, Ipv4Addr::new(10, 0, 0, 0));
                assert_eq!(p.len, 24);
            }
            crate::nlri::Prefix::V6(_) => panic!("expected V4 prefix"),
        }
    }

    #[test]
    fn rule_without_destination_prefix() {
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 17,
            }])],
        };
        assert!(rule.destination_prefix().is_none());
    }

    fn ipv6_destination_rule(address: &str, offset: u8) -> FlowSpecRule {
        FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(
                Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new(address.parse().unwrap(), 32),
                    offset,
                },
            ))],
        }
    }

    #[test]
    fn ipv6_destination_prefix_offset_zero_extracts() {
        let prefix = ipv6_destination_rule("2001:db8::", 0)
            .destination_prefix()
            .unwrap();
        let crate::nlri::Prefix::V6(p) = prefix else {
            panic!("expected V6 prefix");
        };
        assert_eq!(
            p.addr,
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(p.len, 32);
    }

    /// RFC 8956 §3.1: with a non-zero offset the pattern is the address
    /// shifted right by `offset` bits, so the component names no routable
    /// prefix. The wire form is still valid and round-trips unchanged; only
    /// the extracted destination prefix is absent.
    #[test]
    fn ipv6_destination_prefix_with_offset_is_no_destination_prefix() {
        let rule = ipv6_destination_rule("0:db8::", 16);
        assert_eq!(rule.destination_prefix(), None);

        let mut buf = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&rule), &mut buf, Afi::Ipv6).unwrap();
        assert_eq!(buf, [5, 1, 32, 16, 0x0d, 0xb8]);
        let decoded = decode_flowspec_nlri(&buf, Afi::Ipv6).unwrap();
        assert_eq!(decoded, vec![rule]);
        assert_eq!(decoded[0].destination_prefix(), None);
    }

    #[test]
    fn and_bit_numeric_ops() {
        let ops = vec![
            NumericMatch {
                end_of_list: false,
                and_bit: false,
                lt: false,
                gt: true,
                eq: true,
                value: 100,
            },
            NumericMatch {
                end_of_list: true,
                and_bit: true,
                lt: true,
                gt: false,
                eq: true,
                value: 200,
            },
        ];
        let mut buf = Vec::new();
        encode_numeric_ops(&ops, &mut buf, u64::MAX);
        let (decoded, _) = decode_numeric_ops(&buf, false, u64::MAX).unwrap();
        assert_eq!(decoded.len(), 2);
        assert!(!decoded[0].and_bit);
        assert!(decoded[0].gt);
        assert!(decoded[0].eq);
        assert!(decoded[1].and_bit);
        assert!(decoded[1].lt);
        assert!(decoded[1].eq);
    }

    #[test]
    fn dscp_rejects_multi_octet_and_masks_top_bits() {
        // RFC 8955 §4.2.2.11: DSCP MUST be encoded as a single octet.
        // 09 (len) 01 18 0a 00 00 (10.0.0.0/24) 0b (type 11) 91 (EOL|len=2|eq) 00 2e
        let two_octet_v4 = [0x09, 0x01, 0x18, 0x0a, 0x00, 0x00, 0x0b, 0x91, 0x00, 0x2e];
        let err = decode_flowspec_nlri(&two_octet_v4, Afi::Ipv4).unwrap_err();
        assert!(
            matches!(err, DecodeError::MalformedField { .. }),
            "expected MalformedField for 2-octet DSCP, got {err:?}"
        );

        // Multi-octet DSCP on IPv6 (2-, 4-, 8-octet operands) also fails.
        for bad in [
            vec![0x04, 0x0b, 0x91, 0x00, 0x2e],
            vec![0x06, 0x0b, 0xa1, 0x00, 0x00, 0x00, 0x2e],
            vec![0x0a, 0x0b, 0xb1, 0, 0, 0, 0, 0, 0, 0, 0x2e],
        ] {
            let err = decode_flowspec_nlri(&bad, Afi::Ipv6).unwrap_err();
            assert!(
                matches!(err, DecodeError::MalformedField { .. }),
                "expected MalformedField for multi-octet IPv6 DSCP {bad:02x?}, got {err:?}"
            );
        }

        // Single-octet DSCP with top two bits set masks to & 0x3f on decode.
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let wire_high = [0x03, 0x0b, 0x81, 0xee]; // 0xee & 0x3f == 0x2e (46)
            let wire_clean = [0x03, 0x0b, 0x81, 0x2e];
            let dec_high = decode_flowspec_nlri(&wire_high, afi).unwrap();
            let dec_clean = decode_flowspec_nlri(&wire_clean, afi).unwrap();
            assert_eq!(dec_high, dec_clean, "afi={afi:?}: top DSCP bits must mask");
            assert_eq!(
                dec_high[0].components[0],
                FlowSpecComponent::Dscp(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 46,
                }])
            );

            // Encode always emits one octet with top bits cleared, even from out-of-range struct values.
            let oversized = FlowSpecRule {
                components: vec![FlowSpecComponent::Dscp(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 300, // 0x012c -> 0x2c (44)
                }])],
            };
            let mut buf = Vec::new();
            try_encode_flowspec_nlri(std::slice::from_ref(&oversized), &mut buf, afi).unwrap();
            assert_eq!(buf, [0x03, 0x0b, 0x81, 0x2c], "afi={afi:?}");
            assert_eq!(oversized.encoded_len(afi), 3, "afi={afi:?}");
        }
    }

    #[test]
    fn ipv4_fragment_rejects_multi_octet_and_masks_reserved_bits() {
        // RFC 8955 §4.2.2.12: IPv4 fragment bitmask MUST be a single octet.
        let two_octet = [0x04, 0x0c, 0x91, 0x01, 0x02];
        let err = decode_flowspec_nlri(&two_octet, Afi::Ipv4).unwrap_err();
        assert!(
            matches!(err, DecodeError::MalformedField { .. }),
            "expected MalformedField for 2-octet IPv4 fragment, got {err:?}"
        );

        // Reserved upper four bits (0xf0) are ignored on decode so 0xf1 and 0x01 share one key.
        let wire_reserved = [0x03, 0x0c, 0x81, 0xf1];
        let wire_clean = [0x03, 0x0c, 0x81, 0x01];
        let dec_reserved = decode_flowspec_nlri(&wire_reserved, Afi::Ipv4).unwrap();
        let dec_clean = decode_flowspec_nlri(&wire_clean, Afi::Ipv4).unwrap();
        assert_eq!(dec_reserved, dec_clean);
        assert_eq!(
            dec_reserved[0].components[0],
            FlowSpecComponent::Fragment(vec![BitmaskMatch {
                end_of_list: true,
                and_bit: false,
                not_bit: false,
                match_bit: true,
                value: 0x01,
            }])
        );

        // Encode always emits one octet with reserved bits cleared.
        for (raw, expected) in [(0x0102_u16, 0x02_u8), (0x00f1, 0x01), (u16::MAX, 0x0f)] {
            let rule = FlowSpecRule {
                components: vec![FlowSpecComponent::Fragment(vec![BitmaskMatch {
                    end_of_list: true,
                    and_bit: false,
                    not_bit: false,
                    match_bit: true,
                    value: raw,
                }])],
            };
            let mut buf = Vec::new();
            try_encode_flowspec_nlri(std::slice::from_ref(&rule), &mut buf, Afi::Ipv4).unwrap();
            assert_eq!(buf, [0x03, 0x0c, 0x81, expected], "raw={raw:#06x}");
            assert_eq!(rule.encoded_len(Afi::Ipv4), 3, "raw={raw:#06x}");
        }
    }

    fn numeric(end_of_list: bool, and_bit: bool, value: u64) -> NumericMatch {
        NumericMatch {
            end_of_list,
            and_bit,
            lt: false,
            gt: false,
            eq: true,
            value,
        }
    }

    fn bitmask(end_of_list: bool, and_bit: bool, value: u16) -> BitmaskMatch {
        BitmaskMatch {
            end_of_list,
            and_bit,
            not_bit: false,
            match_bit: true,
            value,
        }
    }

    #[test]
    fn first_numeric_and_bit_is_ignored_on_decode() {
        let with_and = decode_flowspec_nlri(&[0x03, 0x03, 0xc1, 0x06], Afi::Ipv4).unwrap();
        let without = decode_flowspec_nlri(&[0x03, 0x03, 0x81, 0x06], Afi::Ipv4).unwrap();
        assert_eq!(with_and, without);
        assert_eq!(
            HashSet::from([with_and[0].clone(), without[0].clone()]).len(),
            1,
            "both spellings are one map key"
        );
    }

    #[test]
    fn first_bitmask_and_bit_is_ignored_on_decode() {
        let with_and = decode_flowspec_nlri(&[0x03, 0x09, 0xc1, 0x02], Afi::Ipv4).unwrap();
        let without = decode_flowspec_nlri(&[0x03, 0x09, 0x81, 0x02], Afi::Ipv4).unwrap();
        assert_eq!(with_and, without);
    }

    #[test]
    fn encoders_omit_the_first_numeric_and_bit() {
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::IpProtocol(vec![numeric(true, true, 6)])],
        };
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(&[rule], &mut buf, Afi::Ipv4).unwrap();
        assert_eq!(buf, [0x03, 0x03, 0x81, 0x06]);
    }

    #[test]
    fn encoders_omit_the_first_bitmask_and_bit() {
        let rule = FlowSpecRule {
            components: vec![FlowSpecComponent::TcpFlags(vec![bitmask(true, true, 2)])],
        };
        let mut buf = Vec::new();
        try_encode_flowspec_nlri(&[rule], &mut buf, Afi::Ipv4).unwrap();
        assert_eq!(buf, [0x03, 0x09, 0x81, 0x02]);
    }

    #[test]
    fn rfc_family_flowspec_reserved_operator_bits_and_prefix_padding() {
        // /23 padding, numeric bit 3, and bitmask bits 2–3 are not match criteria.
        let wire = [11, 1, 23, 192, 0, 3, 3, 0x89, 6, 9, 0x8d, 2];
        let rules = decode_flowspec_nlri(&wire, Afi::Ipv4).unwrap();
        let mut encoded = Vec::new();
        try_encode_flowspec_nlri(&rules, &mut encoded, Afi::Ipv4).unwrap();
        assert_eq!(encoded, [11, 1, 23, 192, 0, 2, 3, 0x81, 6, 9, 0x81, 2]);
    }

    #[test]
    fn later_numeric_operators_keep_the_and_bit() {
        let bytes = [0x05, 0x03, 0x01, 0x06, 0xc1, 0x07];
        let rules = decode_flowspec_nlri(&bytes, Afi::Ipv4).unwrap();
        let FlowSpecComponent::IpProtocol(ops) = &rules[0].components[0] else {
            panic!("expected IP protocol");
        };
        assert!(!ops[0].and_bit);
        assert!(ops[1].and_bit);
        let mut encoded = Vec::new();
        try_encode_flowspec_nlri(&rules, &mut encoded, Afi::Ipv4).unwrap();
        assert_eq!(encoded, bytes);
        assert_eq!(decode_flowspec_nlri(&encoded, Afi::Ipv4).unwrap(), rules);
    }

    #[test]
    fn later_bitmask_operators_keep_the_and_bit() {
        let bytes = [0x05, 0x09, 0x01, 0x02, 0xc1, 0x04];
        let rules = decode_flowspec_nlri(&bytes, Afi::Ipv4).unwrap();
        let FlowSpecComponent::TcpFlags(ops) = &rules[0].components[0] else {
            panic!("expected TCP flags");
        };
        assert!(!ops[0].and_bit);
        assert!(ops[1].and_bit);
        let mut encoded = Vec::new();
        try_encode_flowspec_nlri(&rules, &mut encoded, Afi::Ipv4).unwrap();
        assert_eq!(encoded, bytes);
    }

    #[test]
    fn both_families_and_vpn_share_the_first_operator_rule() {
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let with_and = decode_flowspec_nlri(&[0x03, 0x03, 0xc1, 0x06], afi).unwrap();
            let without = decode_flowspec_nlri(&[0x03, 0x03, 0x81, 0x06], afi).unwrap();
            assert_eq!(with_and, without, "afi={afi:?}");
        }
        let mut vpn = vec![0x0b];
        vpn.extend_from_slice(&[0x00, 0x00, 0xfd, 0xe9, 0x00, 0x01, 0x00, 0x01]);
        vpn.extend_from_slice(&[0x03, 0xc1, 0x06]);
        let with_and = decode_vpn_flowspec_nlri_for_afi(&vpn, Afi::Ipv4).unwrap();
        vpn[10] = 0x81;
        let without = decode_vpn_flowspec_nlri_for_afi(&vpn, Afi::Ipv4).unwrap();
        assert_eq!(with_and, without);
    }

    #[test]
    fn first_and_bit_does_not_change_encoded_length_or_bytes() {
        let with_and = FlowSpecRule {
            components: vec![FlowSpecComponent::IpProtocol(vec![numeric(true, true, 6)])],
        };
        let without = FlowSpecRule {
            components: vec![FlowSpecComponent::IpProtocol(vec![numeric(true, false, 6)])],
        };
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            assert_eq!(with_and.encoded_len(afi), without.encoded_len(afi));
        }
        let mut a = Vec::new();
        let mut b = Vec::new();
        try_encode_flowspec_nlri(std::slice::from_ref(&with_and), &mut a, Afi::Ipv4).unwrap();
        try_encode_flowspec_nlri(std::slice::from_ref(&without), &mut b, Afi::Ipv4).unwrap();
        assert_eq!(a, b, "encoded-byte ordering key is identical");
    }

    fn malformed_detail(err: DecodeError) -> String {
        match err {
            DecodeError::MalformedField { detail, .. } => detail,
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }

    #[test]
    fn vpn_flowspec_rejects_non_ip_afis_on_decode_and_encode() {
        assert_eq!(
            malformed_detail(decode_vpn_flowspec_nlri_for_afi(&[], Afi::L2Vpn).unwrap_err()),
            "VPN FlowSpec unsupported AFI 25"
        );
        assert_eq!(
            try_encode_vpn_flowspec_nlri_for_afi(&[], &mut Vec::new(), Afi::L2Vpn).unwrap_err(),
            EncodeError::ValueOutOfRange {
                field: "VPN FlowSpec AFI",
                value: "25".into(),
            }
        );
    }

    #[test]
    fn flowspec_malformed_framing_errors_name_the_cause() {
        let cases: [(&[u8], Afi, &str); 9] = [
            (&[0xF0], Afi::Ipv4, "FlowSpec NLRI 2-byte length truncated"),
            (
                &[1, 1],
                Afi::L2Vpn,
                "FlowSpec prefix component not valid for this address family",
            ),
            (
                &[1, 1],
                Afi::Ipv4,
                "FlowSpec IPv4 prefix: missing length byte",
            ),
            (
                &[2, 1, 33],
                Afi::Ipv4,
                "FlowSpec IPv4 prefix length 33 > 32",
            ),
            (
                &[1, 3],
                Afi::Ipv4,
                "FlowSpec numeric operators: unexpected end of data",
            ),
            (
                &[3, 3, 0x10, 0xAA],
                Afi::Ipv4,
                "FlowSpec numeric value truncated: need 2, have 1",
            ),
            (
                &[1, 9],
                Afi::Ipv4,
                "FlowSpec bitmask operators: unexpected end of data",
            ),
            (
                &[3, 9, 0x10, 0xAA],
                Afi::Ipv4,
                "FlowSpec bitmask value truncated: need 2, have 1",
            ),
            (
                &[6, 9, 0x20, 1, 2, 3, 4],
                Afi::Ipv4,
                "FlowSpec bitmask value length 4 unsupported",
            ),
        ];
        for (bytes, afi, expected) in cases {
            assert_eq!(
                malformed_detail(decode_flowspec_nlri(bytes, afi).unwrap_err()),
                expected,
                "{bytes:?} {afi:?}"
            );
        }
    }
}
