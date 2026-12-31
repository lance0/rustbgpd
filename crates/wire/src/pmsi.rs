//! P-Multicast Service Interface (PMSI) Tunnel attribute — RFC 6514 §5.
//!
//! This is BGP path attribute type 22 (RFC 6514 §18, IANA-managed).
//! It tells receivers how to forward BUM (broadcast / unknown unicast /
//! multicast) traffic for the EVI a Type 3 IMET route advertises.
//!
//! # Wire format (RFC 6514 §5)
//!
//! ```text
//! +---------------------------------+
//! |  Flags (1 octet)                |
//! +---------------------------------+
//! |  Tunnel Type (1 octet)          |
//! +---------------------------------+
//! |  MPLS Label (3 octets)          |
//! +---------------------------------+
//! |  Tunnel Identifier (variable)   |
//! +---------------------------------+
//! ```
//!
//! - **Flags** — RFC 6514 §5 defines bit 0 ("Leaf Information Required")
//!   only. EVPN ingress replication does not use it.
//! - **Tunnel Type** — IANA registry, RFC 7385. Assigned and experimental
//!   values are accepted, while unassigned values and invalid composite
//!   encodings are rejected. Assigned values without a dedicated typed
//!   variant, plus reserved `0xFF`, round-trip through `PmsiTunnelType::Other`.
//! - **MPLS Label** — 3 octets. For pure-MPLS deployments the
//!   high-order 20 bits carry the MPLS label value (RFC 6514 §5).
//!   For EVPN-VXLAN deployments **the full 24-bit field is the VNI**,
//!   not `VNI << 4` — RFC 8365 §5.1.3 explicitly redefines the field
//!   semantics to "the VNI" when EVPN routes ride VXLAN encap. This
//!   matches `EvpnMacIp.label1` (also a raw 24-bit VNI per RFC 8365)
//!   and what FRR/Cumulus emit on the wire. A label of 0 still means
//!   "no label present" in either case.
//! - **Tunnel Identifier** — variable-length, semantics depend on
//!   Tunnel Type. For Ingress Replication (type 6) it is the unicast
//!   tunnel endpoint IP — 4 octets for IPv4, 16 octets for IPv6
//!   (RFC 6514 §5; ipv6 form per RFC 8365). Other tunnel types carry
//!   opaque bytes that the codec preserves without interpretation. Type 0
//!   requires an empty identifier; type 6 requires exactly 4 or 16 octets.
//!
//! # Why a typed `PmsiTunnelType`
//!
//! Validating the tunnel type at decode time catches the most common
//! interop bug (operator misconfigures FRR with the wrong tunnel type
//! and the wire becomes nonsensical). `PmsiTunnelType::Other` preserves
//! assigned types without a dedicated variant, experimental values, and
//! valid composite encodings; unassigned values are rejected until the
//! registry assigns them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::DecodeError;
use crate::notification::update_subcode;

struct PmsiDecodeFailure {
    subcode: u8,
    detail: String,
}

impl PmsiDecodeFailure {
    fn length(detail: String) -> Self {
        Self {
            subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
            detail,
        }
    }

    fn value(detail: String) -> Self {
        Self {
            subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            detail,
        }
    }
}

/// PMSI tunnel type (RFC 6514 §5, IANA registry RFC 7385 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PmsiTunnelType {
    /// 0 — no tunnel information present (no Tunnel Identifier; used for
    /// explicit tracking).
    NoTunnelInfo,
    /// 1 — RSVP-TE P2MP LSP.
    RsvpTeP2mp,
    /// 2 — mLDP P2MP LSP.
    MldpP2mp,
    /// 3 — PIM-SSM tree.
    PimSsm,
    /// 4 — PIM-SM tree.
    PimSm,
    /// 5 — BIDIR-PIM tree.
    BidirPim,
    /// 6 — Ingress Replication. Tunnel ID is the unicast endpoint IP.
    /// EVPN BUM commonly uses this, including over VXLAN.
    IngressReplication,
    /// 7 — mLDP MP2MP LSP.
    MldpMp2mp,
    /// Assigned unsupported, experimental, reserved, or valid composite value.
    Other(u8),
}

impl PmsiTunnelType {
    /// Wire encoding (1 octet).
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            Self::NoTunnelInfo => 0,
            Self::RsvpTeP2mp => 1,
            Self::MldpP2mp => 2,
            Self::PimSsm => 3,
            Self::PimSm => 4,
            Self::BidirPim => 5,
            Self::IngressReplication => 6,
            Self::MldpMp2mp => 7,
            Self::Other(v) => v,
        }
    }

    /// Function transposition capacity for an EVPN IMET `SRv6` service SID.
    ///
    /// RFC 9252 section 6.3 uses all 24 label bits for ingress replication;
    /// RFC 10018 section 4.1.1.1.2 uses the high-order 20 for `SRv6` P2MP.
    /// The label is still stored as a raw 24-bit field in both cases.
    #[must_use]
    pub const fn evpn_srv6_function_bits(self) -> Option<u8> {
        match self {
            Self::IngressReplication => Some(24),
            Self::Other(0x0d) => Some(20),
            _ => None,
        }
    }

    /// Decode from a wire octet without validation.
    ///
    /// Any value maps to a variant (unknown values become `Other`);
    /// [`PmsiTunnel::decode`] performs the registry validation.
    #[must_use]
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::NoTunnelInfo,
            1 => Self::RsvpTeP2mp,
            2 => Self::MldpP2mp,
            3 => Self::PimSsm,
            4 => Self::PimSm,
            5 => Self::BidirPim,
            6 => Self::IngressReplication,
            7 => Self::MldpMp2mp,
            other => Self::Other(other),
        }
    }
}

const fn assigned_tunnel_type(value: u8) -> bool {
    matches!(value, 0x00..=0x08 | 0x0a..=0x0d | 0xff)
}

const fn composite_tunnel_type(value: u8) -> bool {
    if matches!(value, 0x80..=0xfa) {
        let base = value & 0x7f;
        base != 0 && base != 6 && assigned_tunnel_type(base)
    } else {
        false
    }
}

fn validate_tunnel_type(value: u8) -> Result<(), PmsiDecodeFailure> {
    let experimental = matches!(value, 0x7b..=0x7e | 0xfb..=0xfe);
    if assigned_tunnel_type(value) || experimental || composite_tunnel_type(value) {
        Ok(())
    } else {
        Err(PmsiDecodeFailure::value(format!(
            "PMSI Tunnel type {value:#04x} is unassigned or invalid"
        )))
    }
}

/// Tunnel Identifier — variable-length, semantics keyed by tunnel type.
///
/// For Ingress Replication, this is the originator's unicast endpoint
/// IP address. Other tunnel types carry opaque bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PmsiTunnelIdentifier {
    /// No identifier (zero-length on the wire).
    Empty,
    /// 4-octet IPv4 unicast endpoint.
    Ipv4(Ipv4Addr),
    /// 16-octet IPv6 unicast endpoint.
    Ipv6(Ipv6Addr),
    /// Anything else — preserved opaquely. Decode normalizes an empty
    /// identifier to `Empty`, and type-6 4/16-octet identifiers to
    /// `Ipv4`/`Ipv6`.
    Raw(Vec<u8>),
}

/// Decoded PMSI Tunnel attribute.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PmsiTunnel {
    /// Wire flags (RFC 6514 §5 bit 0 is Leaf Information Required).
    pub flags: u8,
    /// Tunnel type (RFC 7385 IANA registry).
    pub tunnel_type: PmsiTunnelType,
    /// 24-bit Label field.
    ///
    /// Stored in canonical wire form: low 24 bits hold the value.
    /// **Field semantics depend on encap**:
    /// - Pure MPLS (RFC 6514 §5): high-order 20 bits = label, low 4 = TC+S.
    /// - EVPN-VXLAN (RFC 8365 §5.1.3): all 24 bits = VNI, no shift.
    ///
    /// For EVPN ingress replication, use
    /// [`Self::for_evpn_ingress_replication`] which handles the VNI
    /// width check and emits the field as a raw 24-bit VNI.
    pub mpls_label: u32,
    /// Tunnel Identifier — variable-length.
    pub tunnel_identifier: PmsiTunnelIdentifier,
}

impl PmsiTunnel {
    /// Build a PMSI Tunnel attribute for EVPN ingress replication over
    /// VXLAN (RFC 6514 §5 + RFC 8365 §5.1.3).
    ///
    /// The label field carries the **full 24-bit VNI** unmodified —
    /// RFC 8365 §5.1.3 redefines the field semantics for EVPN-VXLAN
    /// (no MPLS-style high-20-bits shift). This matches
    /// `EvpnMacIp.label1` for Type 2 routes and what FRR/Cumulus emit.
    ///
    /// `vni` is masked to 24 bits to defend against callers that pass
    /// a value outside `EvpnInstanceId`'s valid range; in normal
    /// operation `EvpnInstanceId::new` already rejects VNI > 0xFFFFFF
    /// at config time, so the mask is purely belt-and-braces.
    #[must_use]
    pub fn for_evpn_ingress_replication(vni: u32, originator: IpAddr) -> Self {
        let tunnel_identifier = match originator {
            IpAddr::V4(v4) => PmsiTunnelIdentifier::Ipv4(v4),
            IpAddr::V6(v6) => PmsiTunnelIdentifier::Ipv6(v6),
        };
        Self {
            flags: 0,
            tunnel_type: PmsiTunnelType::IngressReplication,
            mpls_label: vni & 0x00FF_FFFF,
            tunnel_identifier,
        }
    }

    /// Encode into a wire-format byte buffer. Only the low 24 bits of
    /// `mpls_label` are written.
    pub fn encode(&self, buf: &mut Vec<u8>) {
        buf.push(self.flags);
        buf.push(self.tunnel_type.as_u8());
        // 3-octet MPLS Label, big-endian (use the low 24 bits).
        let label = self.mpls_label & 0x00FF_FFFF;
        buf.push(((label >> 16) & 0xff) as u8);
        buf.push(((label >> 8) & 0xff) as u8);
        buf.push((label & 0xff) as u8);
        match &self.tunnel_identifier {
            PmsiTunnelIdentifier::Empty => {}
            PmsiTunnelIdentifier::Ipv4(v4) => buf.extend_from_slice(&v4.octets()),
            PmsiTunnelIdentifier::Ipv6(v6) => buf.extend_from_slice(&v6.octets()),
            PmsiTunnelIdentifier::Raw(bytes) => buf.extend_from_slice(bytes),
        }
    }

    /// Decode from a wire-format byte slice.
    ///
    /// The slice is the attribute *value* — the caller has already stripped
    /// the BGP attribute header (flags, type code, and length).
    ///
    /// Tunnel Identifier interpretation:
    /// - Tunnel Type 0 requires an empty identifier.
    /// - Tunnel Type 6 (Ingress Replication) requires 4 octets (IPv4) or 16
    ///   octets (IPv6).
    /// - A composite tunnel type requires at least the 3-octet RFC 8317
    ///   receiver ingress-replication label prefix.
    /// - Other accepted tunnel types retain a non-empty identifier as `Raw`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::MalformedField`] when the value:
    /// - is shorter than the 5-octet header;
    /// - carries an invalid tunnel type;
    /// - violates the type-0/type-6 identifier length contract; or
    /// - has a composite identifier shorter than the RFC 8317 receiver-label
    ///   prefix.
    pub fn decode(value: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_inner(value).map_err(|error| DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: error.detail,
        })
    }

    /// Decode a PMSI Tunnel attribute value for UPDATE error reporting,
    /// carrying the erroneous attribute bytes and the matching RFC 4271
    /// error subcode.
    pub(crate) fn decode_update_attribute(
        value: &[u8],
        flags: u8,
        type_code: u8,
    ) -> Result<Self, DecodeError> {
        Self::decode_inner(value).map_err(|error| DecodeError::UpdateAttributeError {
            subcode: error.subcode,
            data: crate::attribute::attr_error_data(flags, type_code, value),
            detail: error.detail,
        })
    }

    fn decode_inner(value: &[u8]) -> Result<Self, PmsiDecodeFailure> {
        if value.len() < 5 {
            return Err(PmsiDecodeFailure::length(format!(
                "PMSI Tunnel attribute truncated: need ≥5 bytes (flags+type+label), got {}",
                value.len()
            )));
        }
        let flags = value[0];
        let tunnel_type_value = value[1];
        validate_tunnel_type(tunnel_type_value)?;
        let tunnel_type = PmsiTunnelType::from_u8(tunnel_type_value);
        let label = (u32::from(value[2]) << 16) | (u32::from(value[3]) << 8) | u32::from(value[4]);
        let rest = &value[5..];

        if composite_tunnel_type(tunnel_type_value) && rest.len() < 3 {
            return Err(PmsiDecodeFailure::length(format!(
                "composite PMSI Tunnel type {tunnel_type_value:#04x} identifier length {} (expected at least 3)",
                rest.len()
            )));
        }

        let tunnel_identifier = match (tunnel_type, rest.len()) {
            (PmsiTunnelType::NoTunnelInfo, 0) => PmsiTunnelIdentifier::Empty,
            (PmsiTunnelType::NoTunnelInfo, len) => {
                return Err(PmsiDecodeFailure::length(format!(
                    "PMSI Tunnel type 0 requires an empty identifier, got {len} octets"
                )));
            }
            (PmsiTunnelType::IngressReplication, 4) => {
                let mut o = [0u8; 4];
                o.copy_from_slice(rest);
                PmsiTunnelIdentifier::Ipv4(Ipv4Addr::from(o))
            }
            (PmsiTunnelType::IngressReplication, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rest);
                PmsiTunnelIdentifier::Ipv6(Ipv6Addr::from(o))
            }
            (PmsiTunnelType::IngressReplication, len) => {
                return Err(PmsiDecodeFailure::length(format!(
                    "PMSI Tunnel type 6 identifier length {len} (expected 4 or 16)"
                )));
            }
            (_, 0) => PmsiTunnelIdentifier::Empty,
            _ => PmsiTunnelIdentifier::Raw(rest.to_vec()),
        };

        Ok(Self {
            flags,
            tunnel_type,
            mpls_label: label,
            tunnel_identifier,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evpn_srv6_function_capacity_is_specific_to_tunnel_type() {
        for value in 0..=u8::MAX {
            let expected = match value {
                6 => Some(24),
                0x0d => Some(20),
                _ => None,
            };
            assert_eq!(
                PmsiTunnelType::from_u8(value).evpn_srv6_function_bits(),
                expected
            );
        }
    }

    fn roundtrip(t: &PmsiTunnel) {
        let mut buf = Vec::new();
        t.encode(&mut buf);
        let decoded = PmsiTunnel::decode(&buf).expect("decode");
        assert_eq!(&decoded, t);
    }

    #[test]
    fn ingress_replication_ipv4_roundtrip() {
        let t = PmsiTunnel::for_evpn_ingress_replication(100, "10.0.0.1".parse().unwrap());
        roundtrip(&t);
        // RFC 8365 §5.1.3: EVPN-VXLAN PMSI label is the raw 24-bit VNI,
        // no MPLS-style high-20-bits shift.
        assert_eq!(t.mpls_label, 100);
        assert_eq!(t.tunnel_type, PmsiTunnelType::IngressReplication);
        assert_eq!(
            t.tunnel_identifier,
            PmsiTunnelIdentifier::Ipv4(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn ingress_replication_ipv6_roundtrip() {
        let t = PmsiTunnel::for_evpn_ingress_replication(50, "2001:db8::1".parse().unwrap());
        roundtrip(&t);
        assert_eq!(t.mpls_label, 50);
    }

    #[test]
    fn ingress_replication_ipv4_wire_bytes_match_rfc_8365() {
        // RFC 6514 §5 wire layout: flags(1) | type(1) | label(3) |
        // tunnel id(variable). For EVPN ingress replication of
        // vni=100, RFC 8365 §5.1.3 says the label field is the raw
        // 24-bit VNI: 100 = 0x000064. This matches FRR/Cumulus on the
        // wire and stays consistent with `EvpnMacIp.label1` (also a
        // raw 24-bit VNI per RFC 8365).
        let t = PmsiTunnel::for_evpn_ingress_replication(100, "10.0.0.1".parse().unwrap());
        let mut buf = Vec::new();
        t.encode(&mut buf);
        assert_eq!(
            buf,
            vec![
                0x00, // flags
                0x06, // tunnel type = Ingress Replication
                0x00, 0x00, 0x64, // label = vni 100 (raw, no shift)
                10, 0, 0, 1, // IPv4 originator
            ]
        );
    }

    #[test]
    fn no_tunnel_info_with_no_identifier_roundtrip() {
        let t = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::NoTunnelInfo,
            mpls_label: 0,
            tunnel_identifier: PmsiTunnelIdentifier::Empty,
        };
        roundtrip(&t);
    }

    #[test]
    fn rsvp_te_p2mp_with_opaque_id_roundtrip() {
        let t = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::RsvpTeP2mp,
            mpls_label: 0x1234 << 4,
            tunnel_identifier: PmsiTunnelIdentifier::Raw(vec![1, 2, 3, 4, 5, 6, 7, 8]),
        };
        roundtrip(&t);
    }

    #[test]
    fn mldp_p2mp_roundtrip() {
        let t = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::MldpP2mp,
            mpls_label: 42 << 4,
            tunnel_identifier: PmsiTunnelIdentifier::Raw(vec![0xaa; 12]),
        };
        roundtrip(&t);
    }

    #[test]
    fn pim_ssm_roundtrip() {
        let t = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::PimSsm,
            mpls_label: 0,
            tunnel_identifier: PmsiTunnelIdentifier::Raw(vec![10, 0, 0, 1, 224, 0, 0, 1]),
        };
        roundtrip(&t);
    }

    #[test]
    fn pim_sm_roundtrip() {
        let t = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::PimSm,
            mpls_label: 0,
            tunnel_identifier: PmsiTunnelIdentifier::Raw(vec![0xff; 8]),
        };
        roundtrip(&t);
    }

    #[test]
    fn bidir_pim_roundtrip() {
        let t = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::BidirPim,
            mpls_label: 0,
            tunnel_identifier: PmsiTunnelIdentifier::Raw(vec![1, 2, 3]),
        };
        roundtrip(&t);
    }

    #[test]
    fn mldp_mp2mp_roundtrip() {
        // Note: zero-length Raw collapses to Empty on decode (the
        // wire byte stream is identical, so we cannot distinguish).
        // Use Empty here to make the round-trip equality precise.
        let t = PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::MldpMp2mp,
            mpls_label: 0,
            tunnel_identifier: PmsiTunnelIdentifier::Empty,
        };
        roundtrip(&t);
    }

    #[test]
    fn experimental_tunnel_type_round_trips_without_loss() {
        let t = PmsiTunnel {
            flags: 0x01, // pretend Leaf Information Required is set
            tunnel_type: PmsiTunnelType::Other(0x7b),
            mpls_label: 0x00ab_cdef,
            tunnel_identifier: PmsiTunnelIdentifier::Raw(vec![0xde, 0xad, 0xbe, 0xef]),
        };
        roundtrip(&t);
    }

    #[test]
    fn assigned_experimental_and_valid_composite_types_are_accepted() {
        for tunnel_type in [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0x7b, 0x7c,
            0x7d, 0x7e, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        ] {
            let decoded = PmsiTunnel::decode(&[0, tunnel_type, 0, 0, 0])
                .unwrap_or_else(|error| panic!("type {tunnel_type:#04x}: {error}"));
            assert_eq!(decoded.tunnel_type.as_u8(), tunnel_type);
        }

        for tunnel_type in [
            0x81, 0x82, 0x83, 0x84, 0x85, 0x87, 0x88, 0x8a, 0x8b, 0x8c, 0x8d,
        ] {
            let decoded = PmsiTunnel::decode(&[0, tunnel_type, 0, 0, 0, 1, 2, 3])
                .unwrap_or_else(|error| panic!("composite type {tunnel_type:#04x}: {error}"));
            assert_eq!(decoded.tunnel_type.as_u8(), tunnel_type);
        }

        for tunnel_type in [0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0xff] {
            assert!(matches!(
                PmsiTunnel::decode(&[0, tunnel_type, 0, 0, 0])
                    .unwrap()
                    .tunnel_type,
                PmsiTunnelType::Other(value) if value == tunnel_type
            ));
        }
    }

    #[test]
    fn unassigned_and_invalid_composite_types_are_rejected() {
        for tunnel_type in [
            0x09, 0x0e, 0x20, 0x7a, 0x7f, 0x80, 0x86, 0x89, 0x8e, 0x90, 0xfa,
        ] {
            let error = PmsiTunnel::decode(&[0, tunnel_type, 0, 0, 0])
                .expect_err("unassigned or invalid composite type must fail");
            assert!(matches!(error, DecodeError::MalformedField { .. }));
        }
    }

    #[test]
    fn decode_rejects_truncated_value() {
        let buf = [0u8, 6u8, 0u8, 0u8]; // 4 bytes — needs ≥5
        let err = PmsiTunnel::decode(&buf).unwrap_err();
        assert!(matches!(err, DecodeError::MalformedField { .. }));
    }

    #[test]
    fn decode_zero_length_tunnel_id_after_label_yields_empty() {
        let buf = [0u8, 1u8, 0u8, 0u8, 0x10]; // RSVP-TE P2MP, label=1, no ID
        let t = PmsiTunnel::decode(&buf).unwrap();
        assert_eq!(t.tunnel_identifier, PmsiTunnelIdentifier::Empty);
    }

    #[test]
    fn ingress_replication_with_8_byte_id_is_rejected() {
        let buf = [
            0u8, 6u8, // type = Ingress Replication
            0u8, 0u8, 0u8, // label = 0
            1, 2, 3, 4, 5, 6, 7, 8, // 8-byte tunnel identifier
        ];
        assert!(matches!(
            PmsiTunnel::decode(&buf),
            Err(DecodeError::MalformedField { .. })
        ));
    }

    #[test]
    fn no_tunnel_info_with_non_empty_identifier_is_rejected() {
        let buf = [0u8, 0u8, 0u8, 0u8, 0u8, 1u8];
        assert!(matches!(
            PmsiTunnel::decode(&buf),
            Err(DecodeError::MalformedField { .. })
        ));
    }

    #[test]
    fn for_evpn_ingress_replication_masks_vni_at_24_bits() {
        // `EvpnInstanceId::new` rejects VNI > 0xFFFFFF at config time,
        // so this defensive mask is purely belt-and-braces. RFC 8365
        // §5.1.3 says the field IS the VNI directly (no shift), so a
        // 24-bit-bounded raw value is the correct on-wire form.
        let t = PmsiTunnel::for_evpn_ingress_replication(0xFF00_1234, "10.0.0.1".parse().unwrap());
        assert_eq!(t.mpls_label, 0x0000_1234);
    }
}
