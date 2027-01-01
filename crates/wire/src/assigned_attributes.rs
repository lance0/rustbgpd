//! Structural framing checks for assigned attributes retained opaquely.

use std::net::Ipv6Addr;

use crate::DecodeError;
use crate::constants::{attr_flags, attr_type};
use crate::error::EncodeError;
use crate::vpn::MplsLabelEntry;

/// `SRv6` L3 Service TLV type (RFC 9252 section 2).
const SRV6_L3_SERVICE_TLV_TYPE: u8 = 5;
/// `SRv6` SID Information Sub-TLV type (RFC 9252 section 3.1).
const SRV6_SID_INFORMATION_SUB_TLV_TYPE: u8 = 1;
/// `SRv6` SID Structure Sub-Sub-TLV type (RFC 9252 section 3.2.1).
const SRV6_SID_STRUCTURE_SUB_SUB_TLV_TYPE: u8 = 1;
/// Width of the RFC 8277 VPN label value in bits.
const SRV6_VPN_LABEL_BITS: u16 = 20;
/// Width of the SID Structure Sub-Sub-TLV value in octets.
const SRV6_SID_STRUCTURE_LEN: u16 = 6;
/// Implicit NULL VPN label value used without SID transposition.
const SRV6_VPN_IMPLICIT_NULL: u32 = 3;

/// Decoded first instance of an RFC 9252 L3 or L2 Service TLV.
///
/// The original Prefix-SID value remains authoritative for reserved bytes,
/// unknown extensions and ignored duplicate Service TLVs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Srv6Service {
    /// Prefix-SID TLV type: 5 for L3 service, 6 for L2 service.
    pub tlv_type: u8,
    /// SID Information entries in their advertised order; no SID is selected.
    pub sids: Vec<Srv6SidInformation>,
}

/// Advertised RFC 9252 SID Information, without forwarding interpretation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Srv6SidInformation {
    /// The advertised 16-byte SID value, before any NLRI label transposition.
    pub sid_value: Ipv6Addr,
    /// Endpoint behavior codepoint, including unknown and opaque values.
    pub endpoint_behavior: u16,
    /// Service SID flags, distinct from the enclosing path-attribute flags.
    pub flags: u8,
    /// SID Structure entries in their advertised order, including duplicates.
    pub structures: Vec<Srv6SidStructure>,
}

/// Six advertised RFC 9252 SID Structure fields, measured in bits.
///
/// Values are not checked for semantic validity or family-specific eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Srv6SidStructure {
    /// Locator block length.
    pub locator_block_length: u8,
    /// Locator node length.
    pub locator_node_length: u8,
    /// Function length.
    pub function_length: u8,
    /// Argument length.
    pub argument_length: u8,
    /// Number of SID bits carried in the NLRI label field.
    pub transposition_length: u8,
    /// Offset of those bits in the SID value.
    pub transposition_offset: u8,
}

impl Srv6SidStructure {
    /// Build a SID Structure Sub-Sub-TLV without label transposition.
    #[must_use]
    pub const fn new(
        locator_block_length: u8,
        locator_node_length: u8,
        function_length: u8,
        argument_length: u8,
    ) -> Self {
        Self {
            locator_block_length,
            locator_node_length,
            function_length,
            argument_length,
            transposition_length: 0,
            transposition_offset: 0,
        }
    }

    /// Build a SID Structure Sub-Sub-TLV carrying part of the SID in an
    /// RFC 8277 VPN label field (RFC 9252 sections 3.2.1, 4, 5.1, 5.2).
    #[must_use]
    pub const fn with_transposition(
        locator_block_length: u8,
        locator_node_length: u8,
        function_length: u8,
        argument_length: u8,
        transposition_length: u8,
        transposition_offset: u8,
    ) -> Self {
        Self {
            locator_block_length,
            locator_node_length,
            function_length,
            argument_length,
            transposition_length,
            transposition_offset,
        }
    }
}

/// Encode a complete Prefix-SID path attribute carrying one RFC 9252 `SRv6` L3
/// Service TLV with one SID Information Sub-TLV and one SID Structure
/// Sub-Sub-TLV.
///
/// Returns the 40-byte attribute (flags, type, length, and value) and the
/// 20-bit RFC 8277 VPN label entry. Without transposition the label is
/// Implicit NULL (3). With transposition, the transposed SID bits are cleared
/// in the advertised SID and placed in the high-order label bits; function
/// bits outside the transposed range remain in the SID. The endpoint behavior
/// is encoded as given, including unknown codepoints.
///
/// # Errors
///
/// Returns [`EncodeError::ValueOutOfRange`] when the L3 structure has a
/// nonzero argument length, exceeds 128 bits, the SID has nonzero padding
/// bits after the structure, transposes at a nonzero offset with zero length,
/// transposes more than 20 bits, or transposes outside the SID Function part.
pub fn encode_prefix_sid_l3_service(
    full_sid: Ipv6Addr,
    endpoint_behavior: u16,
    structure: Srv6SidStructure,
) -> Result<([u8; 40], MplsLabelEntry), EncodeError> {
    if structure.argument_length != 0 {
        return Err(EncodeError::ValueOutOfRange {
            field: "SRv6 SID Structure argument length",
            value: structure.argument_length.to_string(),
        });
    }
    let function_start =
        u16::from(structure.locator_block_length) + u16::from(structure.locator_node_length);
    let total = function_start + u16::from(structure.function_length);
    if total > 128 {
        return Err(EncodeError::ValueOutOfRange {
            field: "SRv6 SID Structure length",
            value: total.to_string(),
        });
    }
    let padding_bits = 128 - total;
    if u128::from(full_sid).trailing_zeros() < u32::from(padding_bits) {
        return Err(EncodeError::ValueOutOfRange {
            field: "SRv6 SID padding",
            value: format!("{padding_bits} low bits must be zero"),
        });
    }
    let offset = u16::from(structure.transposition_offset);
    let length = u16::from(structure.transposition_length);
    if length == 0 && offset != 0 {
        return Err(EncodeError::ValueOutOfRange {
            field: "SRv6 SID transposition offset",
            value: offset.to_string(),
        });
    }
    if length > SRV6_VPN_LABEL_BITS {
        return Err(EncodeError::ValueOutOfRange {
            field: "SRv6 transposition length",
            value: length.to_string(),
        });
    }
    if length != 0 && (offset < function_start || offset + length > total) {
        return Err(EncodeError::ValueOutOfRange {
            field: "SRv6 SID transposition",
            value: format!("offset {offset} length {length} outside function"),
        });
    }
    let (advertised_sid, label_value) = if length == 0 {
        (full_sid, SRV6_VPN_IMPLICIT_NULL)
    } else {
        let shift = 128 - offset - length;
        let mask = ((1_u128 << length) - 1) << shift;
        let bits = (u128::from(full_sid) & mask) >> shift;
        let bits = u32::try_from(bits).map_err(|_| EncodeError::ValueOutOfRange {
            field: "SRv6 transposition length",
            value: length.to_string(),
        })?;
        (
            Ipv6Addr::from(u128::from(full_sid) & !mask),
            bits << (SRV6_VPN_LABEL_BITS - length),
        )
    };
    let label = MplsLabelEntry::try_new(label_value, 0, true)?;

    // Flags 0xc0, type 40, length 37, then RFC 9252 TLV/Sub-TLV/Sub-Sub-TLV.
    let mut bytes = [0_u8; 40];
    bytes[0] = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
    bytes[1] = attr_type::PREFIX_SID;
    bytes[2] = 37;
    bytes[3] = SRV6_L3_SERVICE_TLV_TYPE;
    bytes[4..6].copy_from_slice(&34_u16.to_be_bytes());
    bytes[7] = SRV6_SID_INFORMATION_SUB_TLV_TYPE;
    bytes[8..10].copy_from_slice(&30_u16.to_be_bytes());
    bytes[11..27].copy_from_slice(&advertised_sid.octets());
    bytes[28..30].copy_from_slice(&endpoint_behavior.to_be_bytes());
    bytes[31] = SRV6_SID_STRUCTURE_SUB_SUB_TLV_TYPE;
    bytes[32..34].copy_from_slice(&SRV6_SID_STRUCTURE_LEN.to_be_bytes());
    bytes[34..40].copy_from_slice(&[
        structure.locator_block_length,
        structure.locator_node_length,
        structure.function_length,
        structure.argument_length,
        structure.transposition_length,
        structure.transposition_offset,
    ]);
    Ok((bytes, label))
}

#[cfg(kani)]
impl kani::Arbitrary for Srv6SidStructure {
    fn any() -> Self {
        Self {
            locator_block_length: kani::any(),
            locator_node_length: kani::any(),
            function_length: kani::any(),
            argument_length: kani::any(),
            transposition_length: kani::any(),
            transposition_offset: kani::any(),
        }
    }
}

#[cfg(kani)]
impl kani::Arbitrary for Srv6SidInformation {
    fn any() -> Self {
        Self {
            sid_value: Ipv6Addr::from(kani::any::<[u8; 16]>()),
            endpoint_behavior: kani::any(),
            flags: kani::any(),
            // Composition distinguishes empty, singleton and multiple entries.
            structures: match kani::any::<u8>() {
                0 => vec![],
                1 => vec![kani::any()],
                _ => vec![kani::any(), kani::any()],
            },
        }
    }
}

/// Inspect the raw value of a Prefix-SID path attribute (type 40).
///
/// Only the first L3 and first L2 Service TLV are decoded, matching RFC 9252
/// section 7. SID Information and Structure entries retain their wire order.
/// Unknown types, reserved bytes and ignored duplicates remain in the caller's
/// raw value; this view neither rewrites it nor reconstructs transposed SIDs.
/// Returns an empty list when neither Service TLV is present.
///
/// The complete value is validated before any result is returned, using the
/// same framing checks as UPDATE decoding. The framing check does not
/// allocate the service list. Reporting a validation error can allocate
/// storage for the offending bytes.
///
/// # Errors
///
/// Returns `DecodeError::MalformedField` for invalid Prefix-SID framing. This
/// inspection error is not an UPDATE error-disposition decision.
pub fn decode_prefix_sid_services(value: &[u8]) -> Result<Vec<Srv6Service>, DecodeError> {
    prefix_sid(value).map_err(|error| match error {
        FramingError::Generic(detail) | FramingError::Srv6Service(detail) => {
            prefix_sid_inspection_error(detail)
        }
    })?;
    let mut remaining = value;
    let mut seen = [false; 2];
    let mut services = Vec::new();
    while !remaining.is_empty() {
        let (kind, body, rest) = tlv_u8_u16(remaining).map_err(prefix_sid_inspection_error)?;
        if matches!(kind, 5 | 6) && !std::mem::replace(&mut seen[usize::from(kind - 5)], true) {
            services.push(Srv6Service {
                tlv_type: kind,
                sids: decode_srv6_sid_information(body)?,
            });
        }
        remaining = rest;
    }
    Ok(services)
}

fn prefix_sid_inspection_error(detail: &'static str) -> DecodeError {
    DecodeError::MalformedField {
        message_type: "Prefix-SID",
        detail: detail.to_string(),
    }
}

fn decode_srv6_sid_information(service: &[u8]) -> Result<Vec<Srv6SidInformation>, DecodeError> {
    // The shared validator checked the reserved octet and every known field.
    let mut subtlvs = &service[1..];
    let mut sids = Vec::new();
    while !subtlvs.is_empty() {
        let (kind, body, rest) = tlv_u8_u16(subtlvs).map_err(prefix_sid_inspection_error)?;
        if kind == 1 {
            let mut data = &body[21..];
            let mut structures = Vec::new();
            while !data.is_empty() {
                let (kind, body, rest) = tlv_u8_u16(data).map_err(prefix_sid_inspection_error)?;
                if kind == 1 {
                    structures.push(Srv6SidStructure {
                        locator_block_length: body[0],
                        locator_node_length: body[1],
                        function_length: body[2],
                        argument_length: body[3],
                        transposition_length: body[4],
                        transposition_offset: body[5],
                    });
                }
                data = rest;
            }
            sids.push(Srv6SidInformation {
                sid_value: Ipv6Addr::from(
                    <[u8; 16]>::try_from(&body[1..17]).expect("validated SID length"),
                ),
                endpoint_behavior: u16::from_be_bytes([body[18], body[19]]),
                flags: body[17],
                structures,
            });
        }
        subtlvs = rest;
    }
    Ok(sids)
}

/// `SRv6` Service framing has a stronger disposition than generic Prefix-SID
/// framing (RFC 9252 §7 versus RFC 8669 §6).
pub(crate) enum FramingError {
    Generic(&'static str),
    Srv6Service(&'static str),
}

/// Called unconditionally from attribute decode; type codes without a
/// framing check here fall through to `Ok(())`.
pub(crate) fn validate(type_code: u8, value: &[u8]) -> Result<(), FramingError> {
    match type_code {
        attr_type::TUNNEL_ENCAPSULATION => tunnel_encapsulation(value),
        attr_type::COMMUNITY_CONTAINER => community_container(value),
        attr_type::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY => {
            ipv6_address_specific_extended_community(value)
        }
        attr_type::DOMAIN_PATH => domain_path(value),
        attr_type::SFP => sfp(value),
        attr_type::BFD_DISCRIMINATOR => bfd_discriminator(value),
        attr_type::NHC => nhc(value),
        attr_type::PREFIX_SID => return prefix_sid(value),
        attr_type::BIER => bier(value),
        attr_type::ATTR_SET => attr_set(value),
        _ => Ok(()),
    }
    .map_err(FramingError::Generic)
}

fn tunnel_encapsulation(mut value: &[u8]) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("Tunnel Encapsulation attribute contains no Tunnel TLVs");
    }
    while !value.is_empty() {
        if value.len() < 4 {
            return Err("Tunnel TLV header is truncated");
        }
        let length = usize::from(u16::from_be_bytes([value[2], value[3]]));
        if value.len() < 4 + length {
            return Err("Tunnel TLV overruns attribute");
        }
        tunnel_subtlvs(&value[4..4 + length])?;
        value = &value[4 + length..];
    }
    Ok(())
}

fn tunnel_subtlvs(mut value: &[u8]) -> Result<(), &'static str> {
    while !value.is_empty() {
        let extended = value[0] >= 128;
        let header_length = if extended { 3 } else { 2 };
        if value.len() < header_length {
            return Err(if extended {
                "Tunnel sub-TLV two-octet length is truncated"
            } else {
                "Tunnel sub-TLV header is truncated"
            });
        }
        let length = if extended {
            usize::from(u16::from_be_bytes([value[1], value[2]]))
        } else {
            usize::from(value[1])
        };
        if value.len() < header_length + length {
            return Err("Tunnel sub-TLV overruns Tunnel TLV");
        }
        value = &value[header_length + length..];
    }
    Ok(())
}

fn attr_set(value: &[u8]) -> Result<(), &'static str> {
    if value.len() < 4 {
        return Err("ATTR_SET Origin AS is truncated");
    }
    let mut attributes = &value[4..];
    while !attributes.is_empty() {
        if attributes.len() < 2 {
            return Err("ATTR_SET embedded attribute header is truncated");
        }
        let flags = attributes[0];
        let type_code = attributes[1];
        if matches!(
            type_code,
            attr_type::MP_REACH_NLRI | attr_type::MP_UNREACH_NLRI
        ) {
            return Err("ATTR_SET embeds an MP_REACH_NLRI or MP_UNREACH_NLRI attribute");
        }
        let extended = flags & attr_flags::EXTENDED_LENGTH != 0;
        let header_length = if extended { 4 } else { 3 };
        if attributes.len() < header_length {
            return Err(if extended {
                "ATTR_SET embedded extended length is truncated"
            } else {
                "ATTR_SET embedded attribute length is truncated"
            });
        }
        let length = if extended {
            usize::from(u16::from_be_bytes([attributes[2], attributes[3]]))
        } else {
            usize::from(attributes[2])
        };
        if attributes.len() < header_length + length {
            return Err("ATTR_SET embedded attribute overruns ATTR_SET");
        }
        attributes = &attributes[header_length + length..];
    }
    Ok(())
}

fn community_container(mut value: &[u8]) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("Community Container attribute contains no containers");
    }
    while !value.is_empty() {
        if value.len() < 6 {
            return Err("Community Container header is truncated");
        }
        let kind = u16::from_be_bytes([value[0], value[1]]);
        let length = usize::from(u16::from_be_bytes([value[4], value[5]]));
        if length < 6 {
            return Err("Community Container total length is shorter than its header");
        }
        if value.len() < length {
            return Err("Community Container overruns attribute");
        }
        if kind == 1 {
            community_container_type_one(&value[6..length])?;
        }
        value = &value[length..];
    }
    Ok(())
}

fn community_container_type_one(body: &[u8]) -> Result<(), &'static str> {
    if body.len() < 12 {
        return Err("Community Container Type 1 fixed body is truncated");
    }
    let mut seen = [false; 256];
    let mut subtypes = &body[12..];
    while !subtypes.is_empty() {
        let (kind, value, rest) = tlv_u8_u16(subtypes)?;
        if std::mem::replace(&mut seen[usize::from(kind)], true) {
            return Err("Community Container Type 1 repeats a subtype");
        }
        if matches!(kind, 1..=3) {
            community_atom_stream(value)?;
        }
        subtypes = rest;
    }
    Ok(())
}

fn community_atom_stream(mut value: &[u8]) -> Result<(), &'static str> {
    while !value.is_empty() {
        let (kind, body, rest) = tlv_u8_u16(value)?;
        match kind {
            0 | 255 => return Err("Community atom type is reserved"),
            1 | 4 | 5 | 6 | 7 if body.is_empty() || !body.len().is_multiple_of(4) => {
                return Err("Community atom length is not a positive multiple of four");
            }
            2 => community_prefixes(body, 32)?,
            3 => community_prefixes(body, 128)?,
            _ => {}
        }
        value = rest;
    }
    Ok(())
}

fn community_prefixes(mut value: &[u8], maximum: u8) -> Result<(), &'static str> {
    while !value.is_empty() {
        let prefix_length = value[0];
        if prefix_length > maximum {
            return Err("Community atom prefix length exceeds its address family");
        }
        let octets = usize::from(prefix_length).div_ceil(8);
        if value.len() < 1 + octets {
            return Err("Community atom prefix is truncated");
        }
        value = &value[1 + octets..];
    }
    Ok(())
}

fn ipv6_address_specific_extended_community(value: &[u8]) -> Result<(), &'static str> {
    if value.is_empty() || !value.len().is_multiple_of(20) {
        return Err(
            "IPv6 Address Specific Extended Community length is not a non-zero multiple of 20",
        );
    }
    Ok(())
}

fn domain_path(mut value: &[u8]) -> Result<(), &'static str> {
    if value.len() < 8 {
        return Err("D-PATH must contain a non-empty domain segment");
    }
    while !value.is_empty() {
        let count = usize::from(value[0]);
        if count == 0 {
            return Err("D-PATH domain segment count is zero");
        }
        let length = 1_usize
            .checked_add(7_usize.checked_mul(count).ok_or("D-PATH length overflow")?)
            .ok_or("D-PATH length overflow")?;
        if value.len() < length {
            return Err("D-PATH domain segment overruns attribute");
        }
        value = &value[length..];
    }
    Ok(())
}

fn sfp(mut value: &[u8]) -> Result<(), &'static str> {
    let mut hop = false;
    while !value.is_empty() {
        let (kind, body, rest) = tlv_u8_u16(value)?;
        if kind == 2 {
            hop = true;
            if body.len() < 4 {
                return Err("SFP Hop TLV lacks service index or sub-TLV");
            }
            let mut sub = &body[1..];
            while !sub.is_empty() {
                let (_, _, rest) = tlv_u8_u16(sub)?;
                sub = rest;
            }
        }
        value = rest;
    }
    if !hop {
        return Err("SFP attribute lacks a Hop TLV");
    }
    Ok(())
}

fn bfd_discriminator(value: &[u8]) -> Result<(), &'static str> {
    if value.len() < 11 {
        return Err("BFD Discriminator attribute is shorter than 11 octets");
    }
    let mut source = false;
    let mut tlvs = &value[5..];
    while !tlvs.is_empty() {
        if tlvs.len() < 2 {
            return Err("BFD Discriminator TLV header is truncated");
        }
        let kind = tlvs[0];
        let length = usize::from(tlvs[1]);
        if tlvs.len() < 2 + length {
            return Err("BFD Discriminator TLV overruns attribute");
        }
        if kind == 1 {
            if !matches!(length, 4 | 16) {
                return Err("BFD Source IP TLV length is not 4 or 16");
            }
            source = true;
        }
        tlvs = &tlvs[2 + length..];
    }
    if !source {
        return Err("BFD Discriminator lacks Source IP TLV");
    }
    Ok(())
}

fn nhc(value: &[u8]) -> Result<(), &'static str> {
    if value.len() < 4 {
        return Err("NHC next-hop header is truncated");
    }
    let next_hop_len = usize::from(value[3]);
    if value.len() < 4 + next_hop_len {
        return Err("NHC next hop overruns attribute");
    }
    let mut characteristics = &value[4 + next_hop_len..];
    if characteristics.is_empty() {
        return Err("NHC has no characteristics");
    }
    while !characteristics.is_empty() {
        if characteristics.len() < 4 {
            return Err("NHC characteristic header is truncated");
        }
        let length = usize::from(u16::from_be_bytes([characteristics[2], characteristics[3]]));
        if characteristics.len() < 4 + length {
            return Err("NHC characteristic overruns attribute");
        }
        characteristics = &characteristics[4 + length..];
    }
    Ok(())
}

fn prefix_sid(mut value: &[u8]) -> Result<(), FramingError> {
    if value.is_empty() {
        return Err(FramingError::Generic(
            "Prefix-SID attribute is shorter than one TLV header",
        ));
    }
    let mut generic_error = None;
    let mut seen_service = [false; 2];
    while !value.is_empty() {
        // A visible Service type identifies the stronger error even when its
        // own length field is truncated or runs beyond the Prefix-SID value.
        let (kind, body, rest) = tlv_u8_u16(value).map_err(|detail| {
            if matches!(value[0], 5 | 6) {
                FramingError::Srv6Service(detail)
            } else {
                FramingError::Generic(detail)
            }
        })?;
        match kind {
            1 if body.len() != 7 => {
                generic_error.get_or_insert("Prefix-SID Label-Index TLV length is not 7");
            }
            3 if body.len() < 8 || (body.len() - 2) % 6 != 0 => {
                generic_error.get_or_insert("Prefix-SID Originator SRGB TLV length is invalid");
            }
            // RFC 9252 §7 ignores all but the first instance of each
            // Service TLV. Still frame ignored instances above so the
            // next TLV can be located; never rewrite the raw attribute.
            5 | 6 if !std::mem::replace(&mut seen_service[usize::from(kind - 5)], true) => {
                srv6_service(body).map_err(FramingError::Srv6Service)?;
            }
            _ => {}
        }
        // A safely framed generic failure cannot hide a later, identifiable
        // SRv6 Service failure with treat-as-withdraw disposition.
        value = rest;
    }
    generic_error.map_or(Ok(()), |detail| Err(FramingError::Generic(detail)))
}

fn srv6_service(value: &[u8]) -> Result<(), &'static str> {
    let Some(mut subtlvs) = value.get(1..) else {
        return Err("SRv6 Service TLV lacks its reserved octet");
    };
    while !subtlvs.is_empty() {
        let (kind, body, rest) = tlv_u8_u16(subtlvs)?;
        if kind == 1 {
            let Some(mut data) = body.get(21..) else {
                return Err("SRv6 SID Information Sub-TLV is shorter than 21 octets");
            };
            while !data.is_empty() {
                let (kind, body, rest) = tlv_u8_u16(data)?;
                if kind == 1 && body.len() != 6 {
                    return Err("SRv6 SID Structure Sub-Sub-TLV length is not 6");
                }
                data = rest;
            }
        }
        subtlvs = rest;
    }
    // Reserved bytes, unknown types/behaviors and SID/transposition semantics
    // are not structural malformations (RFC 9252 §§2, 3 and 7).
    Ok(())
}

fn bier(mut value: &[u8]) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("BIER attribute contains no TLVs");
    }
    while !value.is_empty() {
        let (kind, body, rest) = tlv_u16_u16(value)?;
        if kind == 1 && body.len() >= 4 {
            validate_bier_subtlvs(&body[4..])?;
        }
        value = rest;
    }
    Ok(())
}

fn validate_bier_subtlvs(mut value: &[u8]) -> Result<(), &'static str> {
    let mut pending = Vec::new();
    loop {
        while !value.is_empty() {
            let (kind, body, rest) = tlv_u16_u16(value)?;
            match kind {
                2 | 3 if body.len() >= 4 && !body[4..].is_empty() => {
                    pending.push(&body[4..]);
                }
                _ => {}
            }
            value = rest;
        }
        let Some(next) = pending.pop() else { break };
        value = next;
    }
    Ok(())
}

fn tlv_u8_u16(value: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    if value.len() < 3 {
        return Err("TLV header is truncated");
    }
    let length = usize::from(u16::from_be_bytes([value[1], value[2]]));
    if value.len() < 3 + length {
        return Err("TLV overruns attribute");
    }
    Ok((value[0], &value[3..3 + length], &value[3 + length..]))
}

fn tlv_u16_u16(value: &[u8]) -> Result<(u16, &[u8], &[u8]), &'static str> {
    if value.len() < 4 {
        return Err("TLV header is truncated");
    }
    let kind = u16::from_be_bytes([value[0], value[1]]);
    let length = usize::from(u16::from_be_bytes([value[2], value[3]]));
    if value.len() < 4 + length {
        return Err("TLV overruns attribute");
    }
    Ok((kind, &value[4..4 + length], &value[4 + length..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribute::PathAttribute;
    use crate::constants::attr_type;

    fn generic_error(type_code: u8, value: &[u8]) -> &'static str {
        match validate(type_code, value) {
            Err(FramingError::Generic(detail)) => detail,
            Err(FramingError::Srv6Service(detail)) => panic!("unexpected SRv6 error: {detail}"),
            Ok(()) => panic!("expected framing error for type {type_code}"),
        }
    }

    #[test]
    fn framing_validation_rejects_malformed_payloads() {
        let (dp, sfp, bfd, nhc, bier, v6) = (
            attr_type::DOMAIN_PATH,
            attr_type::SFP,
            attr_type::BFD_DISCRIMINATOR,
            attr_type::NHC,
            attr_type::BIER,
            attr_type::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY,
        );
        let cases: [(u8, &[u8], &str); 12] = [
            (
                dp,
                &[0; 7],
                "D-PATH must contain a non-empty domain segment",
            ),
            (
                dp,
                &[2, 0, 0, 0, 0, 0, 0, 0],
                "D-PATH domain segment overruns attribute",
            ),
            (sfp, &[1, 0, 0], "SFP attribute lacks a Hop TLV"),
            (
                bfd,
                &[0, 0, 0, 0, 0, 2, 3, 0, 0, 0, 9],
                "BFD Discriminator TLV header is truncated",
            ),
            (
                bfd,
                &[0, 0, 0, 0, 0, 2, 5, 0, 0, 0, 0],
                "BFD Discriminator TLV overruns attribute",
            ),
            (
                bfd,
                &[0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0],
                "BFD Source IP TLV length is not 4 or 16",
            ),
            (nhc, &[0, 0, 0], "NHC next-hop header is truncated"),
            (nhc, &[0, 0, 0, 5], "NHC next hop overruns attribute"),
            (
                nhc,
                &[0, 0, 0, 0, 1],
                "NHC characteristic header is truncated",
            ),
            (
                nhc,
                &[0, 0, 0, 0, 0, 0, 0, 5],
                "NHC characteristic overruns attribute",
            ),
            (bier, &[0, 0, 1], "TLV header is truncated"),
            (
                v6,
                &[0; 19],
                "IPv6 Address Specific Extended Community length is not a non-zero multiple of 20",
            ),
        ];
        for (type_code, value, expected) in cases {
            assert_eq!(
                generic_error(type_code, value),
                expected,
                "type {type_code} value {value:?}"
            );
        }
    }

    #[test]
    fn sfp_allows_a_hop_tlv_after_other_tlvs() {
        assert!(matches!(
            validate(attr_type::SFP, &[1, 0, 0, 2, 0, 4, 0, 0, 0, 0]),
            Ok(())
        ));
    }

    fn captured_hex(text: &str) -> [u8; 40] {
        assert_eq!(text.len(), 80);
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    #[test]
    fn srv6_l3_service_encoder_matches_frr_captures() {
        // Complete Prefix-SID attributes captured from FRR 10.7.1.
        // Function 1 for shared DT46 and per-family DT4, 2 for DT6.
        let structure = Srv6SidStructure::with_transposition(32, 16, 16, 0, 16, 48);
        let cases = [
            (
                "fd00:1:1:1::",
                20_u16,
                16_u32,
                "fd00:1:1::",
                "c028250500220001001e00fd00000100010000000000000000000000001400010006201010001030",
            ),
            (
                "fd00:2:2:1::",
                20,
                16,
                "fd00:2:2::",
                "c028250500220001001e00fd00000200020000000000000000000000001400010006201010001030",
            ),
            (
                "fd00:2:2:1::",
                64,
                16,
                "fd00:2:2::",
                "c028250500220001001e00fd00000200020000000000000000000000004000010006201010001030",
            ),
            (
                "fd00:2:2:2::",
                62,
                32,
                "fd00:2:2::",
                "c028250500220001001e00fd00000200020000000000000000000000003e00010006201010001030",
            ),
            (
                "fd00:2:2:1::",
                63,
                16,
                "fd00:2:2::",
                "c028250500220001001e00fd00000200020000000000000000000000003f00010006201010001030",
            ),
        ];
        for (full, behavior, expected_label, advertised, captured) in cases {
            let (bytes, label) =
                encode_prefix_sid_l3_service(full.parse().unwrap(), behavior, structure).unwrap();
            assert_eq!(bytes, captured_hex(captured));
            assert_eq!(
                label,
                MplsLabelEntry::try_new(expected_label, 0, true).unwrap()
            );

            let parsed = crate::attribute::decode_path_attributes(&bytes, true, &[]).unwrap();
            let [PathAttribute::Unknown(raw)] = parsed.as_slice() else {
                panic!("Prefix-SID must remain raw");
            };
            assert_eq!(raw.flags, 0xc0);
            assert_eq!(raw.type_code, attr_type::PREFIX_SID);
            let decoded = decode_prefix_sid_services(&raw.data).unwrap();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].tlv_type, 5);
            let sid = &decoded[0].sids[0];
            assert_eq!(sid.sid_value, advertised.parse::<Ipv6Addr>().unwrap());
            assert_eq!(sid.endpoint_behavior, behavior);
            assert_eq!(sid.flags, 0);
            assert_eq!(sid.structures, vec![structure]);
        }
    }

    #[test]
    fn srv6_l3_service_without_transposition_is_implicit_null() {
        let structure = Srv6SidStructure::new(32, 16, 16, 0);
        let sid: Ipv6Addr = "fd00:1:1:4::".parse().unwrap();
        let (bytes, label) = encode_prefix_sid_l3_service(sid, 19, structure).unwrap();
        assert_eq!(label, MplsLabelEntry::try_new(3, 0, true).unwrap());
        assert_eq!(
            bytes,
            captured_hex(
                "c028250500220001001e00fd00000100010004000000000000000000001300010006201010000000"
            )
        );
        let parsed = crate::attribute::decode_path_attributes(&bytes, true, &[]).unwrap();
        let [PathAttribute::Unknown(raw)] = parsed.as_slice() else {
            panic!("Prefix-SID must remain raw");
        };
        let decoded = decode_prefix_sid_services(&raw.data).unwrap();
        assert_eq!(decoded[0].sids[0].sid_value, sid);
        assert_eq!(decoded[0].sids[0].endpoint_behavior, 19);
        assert_eq!(decoded[0].sids[0].structures, vec![structure]);

        for behavior in [18_u16, 20, 0xffff] {
            let (bytes, _) = encode_prefix_sid_l3_service(sid, behavior, structure).unwrap();
            let parsed = crate::attribute::decode_path_attributes(&bytes, true, &[]).unwrap();
            let [PathAttribute::Unknown(raw)] = parsed.as_slice() else {
                panic!("Prefix-SID must remain raw");
            };
            let decoded = decode_prefix_sid_services(&raw.data).unwrap();
            assert_eq!(decoded[0].sids[0].endpoint_behavior, behavior);
        }
    }

    #[test]
    fn srv6_partial_transposition_preserves_unshifted_function_bits() {
        // A 24-bit function transposing its lower 20 bits keeps the upper 4
        // bits in the advertised SID (RFC 9252 section 4 example).
        let structure = Srv6SidStructure::with_transposition(32, 16, 24, 0, 20, 52);
        let base: u128 = u128::from("fd00:1:1::".parse::<Ipv6Addr>().unwrap());
        let function = 0x12_3456_u128;
        let full = Ipv6Addr::from(base | (function << 56));
        let (bytes, label) = encode_prefix_sid_l3_service(full, 20, structure).unwrap();
        assert_eq!(label, MplsLabelEntry::try_new(0x2_3456, 0, true).unwrap());
        let parsed = crate::attribute::decode_path_attributes(&bytes, true, &[]).unwrap();
        let [PathAttribute::Unknown(raw)] = parsed.as_slice() else {
            panic!("Prefix-SID must remain raw");
        };
        let decoded = decode_prefix_sid_services(&raw.data).unwrap();
        let advertised = decoded[0].sids[0].sid_value;
        assert_eq!(advertised, "fd00:1:1:1000::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            u128::from(advertised) | (u128::from(label.label) << 56),
            u128::from(full)
        );
    }

    #[test]
    fn srv6_l3_structure_rejects_unfit_values() {
        let sid: Ipv6Addr = "fd00:1:1::".parse().unwrap();
        let cases = [
            (
                Srv6SidStructure::new(64, 32, 33, 0),
                "SRv6 SID Structure length",
            ),
            (
                Srv6SidStructure::new(32, 16, 16, 16),
                "SRv6 SID Structure argument length",
            ),
            (
                Srv6SidStructure::with_transposition(32, 16, 24, 0, 21, 48),
                "SRv6 transposition length",
            ),
            (
                Srv6SidStructure::with_transposition(32, 16, 8, 0, 16, 48),
                "SRv6 SID transposition",
            ),
            (
                Srv6SidStructure::with_transposition(32, 16, 16, 0, 1, 64),
                "SRv6 SID transposition",
            ),
            (
                Srv6SidStructure::with_transposition(32, 16, 16, 0, 16, 49),
                "SRv6 SID transposition",
            ),
            (
                Srv6SidStructure::with_transposition(32, 16, 16, 0, 0, 1),
                "SRv6 SID transposition offset",
            ),
        ];
        for (structure, expected_field) in cases {
            match encode_prefix_sid_l3_service(sid, 20, structure) {
                Err(EncodeError::ValueOutOfRange { field, .. }) => {
                    assert_eq!(field, expected_field);
                }
                other => panic!("unexpected result {other:?}"),
            }
        }
        assert!(
            encode_prefix_sid_l3_service(sid, 20, Srv6SidStructure::new(64, 32, 32, 0)).is_ok()
        );

        // RFC 8986 section 3.1: bits after LOC:FUNCT:ARG must be zero, both
        // with and without transposition, and for the 0/128 boundaries.
        for structure in [
            Srv6SidStructure::new(32, 16, 16, 0),
            Srv6SidStructure::with_transposition(32, 16, 16, 0, 16, 48),
        ] {
            let error =
                encode_prefix_sid_l3_service("fd00:1:1:1::1".parse().unwrap(), 20, structure)
                    .unwrap_err();
            assert!(matches!(
                error,
                EncodeError::ValueOutOfRange {
                    field: "SRv6 SID padding",
                    ..
                }
            ));
        }
        let zero = Srv6SidStructure::new(0, 0, 0, 0);
        assert!(encode_prefix_sid_l3_service("::".parse().unwrap(), 20, zero).is_ok());
        assert!(matches!(
            encode_prefix_sid_l3_service("::1".parse().unwrap(), 20, zero).unwrap_err(),
            EncodeError::ValueOutOfRange {
                field: "SRv6 SID padding",
                ..
            }
        ));
        assert!(
            encode_prefix_sid_l3_service(
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
                20,
                Srv6SidStructure::new(64, 32, 32, 0),
            )
            .is_ok()
        );
    }
}
