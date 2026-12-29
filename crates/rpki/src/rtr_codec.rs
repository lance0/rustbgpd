//! RTR protocol (RFC 8210 / draft-ietf-sidrops-8210bis) PDU codec.
//!
//! Encode/decode for the RPKI-to-Router protocol, versions 1 and 2.
//! Version 2 adds ASPA PDU (type 11) support and rejects nonzero host bits in
//! Prefix PDUs on decode.
//! Used by [`super::rtr_client`] to communicate with RPKI cache validators.

use std::net::{Ipv4Addr, Ipv6Addr};

/// RTR protocol version 1 (RFC 8210).
pub const RTR_VERSION: u8 = 1;

/// RTR protocol version 2 (draft-ietf-sidrops-8210bis) — adds ASPA support.
pub const RTR_VERSION_2: u8 = 2;

/// RTR PDU types (client perspective).
///
/// # Exhaustiveness
///
/// The protocol PDU set may grow as support is added.
/// Since 0.3.0, downstream matches must include a wildcard arm. Existing
/// variants remain directly constructible; their fields are unchanged.
///
/// Matching every currently known variant without a fallback is rejected:
///
/// ```compile_fail,E0004
/// use rustbgpd_rpki::rtr_codec::RtrPdu;
///
/// fn handle(value: RtrPdu) {
///     match value {
///         RtrPdu::SerialNotify { .. }
///         | RtrPdu::SerialQuery { .. }
///         | RtrPdu::ResetQuery
///         | RtrPdu::CacheResponse { .. }
///         | RtrPdu::Ipv4Prefix { .. }
///         | RtrPdu::Ipv6Prefix { .. }
///         | RtrPdu::EndOfData { .. }
///         | RtrPdu::CacheReset
///         | RtrPdu::ErrorReport { .. }
///         | RtrPdu::Aspa { .. }
///         | RtrPdu::RouterKey { .. } => {}
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RtrPdu {
    /// Server → Client: cache has new data (type 0).
    SerialNotify {
        /// RTR session identifier.
        session_id: u16,
        /// Current serial number.
        serial: u32,
    },
    /// Client → Server: request incremental update (type 1).
    SerialQuery {
        /// RTR session identifier.
        session_id: u16,
        /// Last known serial number.
        serial: u32,
    },
    /// Client → Server: request full table (type 2).
    ResetQuery,
    /// Server → Client: start of data payload (type 3).
    CacheResponse {
        /// RTR session identifier.
        session_id: u16,
    },
    /// Server → Client: IPv4 VRP entry (type 4).
    Ipv4Prefix {
        /// Flags byte; lowest-order bit: 1 = announce, 0 = withdraw.
        /// Other bits are reserved and ignored on decode.
        flags: u8,
        /// Prefix length in bits (0..=32).
        prefix_len: u8,
        /// Maximum prefix length for this ROA (at least `prefix_len` and at
        /// most 32).
        max_len: u8,
        /// IPv4 prefix address.
        prefix: Ipv4Addr,
        /// Authorized origin ASN.
        asn: u32,
    },
    /// Server → Client: IPv6 VRP entry (type 6).
    Ipv6Prefix {
        /// Flags byte; lowest-order bit: 1 = announce, 0 = withdraw.
        /// Other bits are reserved and ignored on decode.
        flags: u8,
        /// Prefix length in bits (0..=128).
        prefix_len: u8,
        /// Maximum prefix length for this ROA (at least `prefix_len` and at
        /// most 128).
        max_len: u8,
        /// IPv6 prefix address.
        prefix: Ipv6Addr,
        /// Authorized origin ASN.
        asn: u32,
    },
    /// Server → Client: end of payload with serial + timers (type 7).
    EndOfData {
        /// RTR session identifier.
        session_id: u16,
        /// Serial number after this data set.
        serial: u32,
        /// Recommended refresh interval (seconds).
        refresh: u32,
        /// Recommended retry interval (seconds).
        retry: u32,
        /// Cache expiration interval (seconds).
        expire: u32,
    },
    /// Server → Client: cache cannot supply the requested incremental update;
    /// the client should reset or switch caches (type 8).
    CacheReset,
    /// Both directions: error report (type 10).
    ErrorReport {
        /// RTR error code.
        code: u16,
        /// Encapsulated erroneous PDU (may be empty).
        pdu: Vec<u8>,
        /// Human-readable error text.
        text: String,
    },
    /// Server → Client: ASPA PDU (type 11, RTR v2 only).
    Aspa {
        /// Flags byte; lowest-order bit: 1 = announce, 0 = withdraw.
        /// Other bits are reserved and ignored on decode.
        flags: u8,
        /// Customer ASN.
        customer_asn: u32,
        /// Authorized provider ASNs in wire order. The protocol requires
        /// increasing order for announcements; the codec does not validate or
        /// sort the list.
        provider_asns: Vec<u32>,
    },
    /// Server → Client: `BGPsec` router key (type 9, RFC 8210 §5.10;
    /// 8210bis §5.11), defined in protocol versions 1 and 2. The client
    /// decodes it so its framing is checked like any other PDU, then ignores
    /// it: this router does not validate `BGPsec` paths.
    RouterKey {
        /// Flags byte; lowest-order bit: 1 = announce, 0 = withdraw.
        /// Other bits are reserved and ignored on decode.
        flags: u8,
        /// Subject Key Identifier of the router key (20 octets).
        ski: [u8; 20],
        /// AS number the router key belongs to.
        asn: u32,
        /// DER-encoded `SubjectPublicKeyInfo`, including its tag and length;
        /// decode requires a definite-length SEQUENCE that fills the PDU.
        spki: Vec<u8>,
    },
}

/// RTR decode errors.
///
/// # Exhaustiveness
///
/// Additional decoding diagnostics may be added.
/// Since 0.3.0, downstream matches must include a wildcard arm. Existing
/// variants remain directly constructible; their fields are unchanged.
///
/// Matching every currently known variant without a fallback is rejected:
///
/// ```compile_fail,E0004
/// use rustbgpd_rpki::rtr_codec::RtrDecodeError;
///
/// fn handle(value: RtrDecodeError) {
///     match value {
///         RtrDecodeError::Incomplete
///         | RtrDecodeError::InvalidVersion(_)
///         | RtrDecodeError::InvalidType(_)
///         | RtrDecodeError::InvalidLength
///         | RtrDecodeError::InvalidPrefix
///         | RtrDecodeError::Utf8Error => {}
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RtrDecodeError {
    /// Need more bytes to complete the PDU.
    #[error("incomplete: need more bytes")]
    Incomplete,
    /// Unsupported RTR protocol version.
    #[error("invalid RTR version {0}")]
    InvalidVersion(u8),
    /// PDU type not recognized in this version, including ASPA on v1.
    #[error("unknown RTR PDU type {0}")]
    InvalidType(u8),
    /// Invalid PDU or nested field length, including Router Key framing.
    #[error("invalid PDU length")]
    InvalidLength,
    /// Prefix or max length out of range for the family, max length below
    /// prefix length, or nonzero host bits on v2.
    #[error("invalid prefix")]
    InvalidPrefix,
    /// Error report text is not valid UTF-8.
    #[error("invalid UTF-8 in error text")]
    Utf8Error,
}

/// RTR encode errors.
///
/// # Exhaustiveness
///
/// Additional encoding diagnostics may be added.
/// Since 0.3.0, downstream matches must include a wildcard arm. Existing
/// variants remain directly constructible; their fields are unchanged.
///
/// Matching every currently known variant without a fallback is rejected:
///
/// ```compile_fail,E0004
/// use rustbgpd_rpki::rtr_codec::RtrEncodeError;
///
/// fn handle(value: RtrEncodeError) {
///     match value {
///         RtrEncodeError::LengthOverflow { .. } => {}
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RtrEncodeError {
    /// A variable-length PDU field exceeded RTR's 32-bit length field.
    #[error("{field} length {len} exceeds the RTR u32 length field")]
    LengthOverflow {
        /// Human-readable field name.
        field: &'static str,
        /// Attempted length in bytes, or `usize::MAX` if the length
        /// computation itself overflowed `usize`.
        len: usize,
    },
}

// ── PDU type codes ───────────────────────────────────────────────

pub(crate) const PDU_SERIAL_NOTIFY: u8 = 0;
const PDU_SERIAL_QUERY: u8 = 1;
const PDU_RESET_QUERY: u8 = 2;
const PDU_CACHE_RESPONSE: u8 = 3;
pub(crate) const PDU_IPV4_PREFIX: u8 = 4;
pub(crate) const PDU_IPV6_PREFIX: u8 = 6;
const PDU_END_OF_DATA: u8 = 7;
const PDU_CACHE_RESET: u8 = 8;
const PDU_ROUTER_KEY: u8 = 9;
pub(crate) const PDU_ERROR_REPORT: u8 = 10;
const PDU_ASPA: u8 = 11;

fn checked_u32_len(field: &'static str, len: usize) -> Result<u32, RtrEncodeError> {
    u32::try_from(len).map_err(|_| RtrEncodeError::LengthOverflow { field, len })
}

fn checked_total_len(
    field: &'static str,
    base: usize,
    parts: &[usize],
) -> Result<u32, RtrEncodeError> {
    let mut len = base;
    for part in parts {
        len = len
            .checked_add(*part)
            .ok_or(RtrEncodeError::LengthOverflow {
                field,
                len: usize::MAX,
            })?;
    }
    checked_u32_len(field, len)
}

fn checked_counted_len(
    field: &'static str,
    base: usize,
    count: usize,
    element_len: usize,
) -> Result<u32, RtrEncodeError> {
    let body_len = count
        .checked_mul(element_len)
        .ok_or(RtrEncodeError::LengthOverflow {
            field,
            len: usize::MAX,
        })?;
    checked_total_len(field, base, &[body_len])
}

fn prefix_host_bits_are_zero(octets: &[u8], prefix_len: u8) -> bool {
    let whole_octets = usize::from(prefix_len / 8);
    let partial_bits = prefix_len % 8;
    let host_start = whole_octets + usize::from(partial_bits != 0);

    if partial_bits != 0 {
        let host_mask = (1u8 << (8 - partial_bits)) - 1;
        if octets[whole_octets] & host_mask != 0 {
            return false;
        }
    }

    octets[host_start..].iter().all(|octet| *octet == 0)
}

impl RtrPdu {
    /// Peek at a buffer to determine the total PDU length.
    ///
    /// Returns the raw 32-bit big-endian Length field without validating the
    /// version, type, or minimum length. Returns `None` if fewer than 8 bytes
    /// (minimum header) are available.
    #[must_use]
    pub fn peek_length(buf: &[u8]) -> Option<u32> {
        if buf.len() < 8 {
            return None;
        }
        Some(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]))
    }

    /// Decode a single RTR PDU from a byte buffer.
    ///
    /// Returns the parsed PDU and number of bytes consumed; bytes after the
    /// frame are left unconsumed. Does not enforce the protocol's 65,535-octet
    /// PDU length ceiling.
    ///
    /// # Errors
    ///
    /// Returns `Incomplete` if more bytes are needed, or a specific error
    /// for malformed PDUs.
    #[expect(
        clippy::too_many_lines,
        reason = "RTR PDU parser is an exhaustive byte-level dispatch over one wire frame"
    )]
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), RtrDecodeError> {
        if buf.len() < 8 {
            return Err(RtrDecodeError::Incomplete);
        }

        let version = buf[0];
        if version != RTR_VERSION && version != RTR_VERSION_2 {
            return Err(RtrDecodeError::InvalidVersion(version));
        }

        let pdu_type = buf[1];
        let session_id = u16::from_be_bytes([buf[2], buf[3]]);
        let length = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;

        if buf.len() < length {
            return Err(RtrDecodeError::Incomplete);
        }

        let pdu = match pdu_type {
            PDU_SERIAL_NOTIFY => {
                if length != 12 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let serial = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                RtrPdu::SerialNotify { session_id, serial }
            }
            PDU_SERIAL_QUERY => {
                if length != 12 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let serial = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                RtrPdu::SerialQuery { session_id, serial }
            }
            PDU_RESET_QUERY => {
                if length != 8 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                RtrPdu::ResetQuery
            }
            PDU_CACHE_RESPONSE => {
                if length != 8 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                RtrPdu::CacheResponse { session_id }
            }
            PDU_IPV4_PREFIX => {
                if length != 20 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let flags = buf[8];
                let prefix_len = buf[9];
                let max_len = buf[10];
                // buf[11] = zero
                let prefix = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                let asn = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
                if prefix_len > 32 || max_len > 32 || max_len < prefix_len {
                    return Err(RtrDecodeError::InvalidPrefix);
                }
                if version == RTR_VERSION_2
                    && !prefix_host_bits_are_zero(&prefix.octets(), prefix_len)
                {
                    return Err(RtrDecodeError::InvalidPrefix);
                }
                RtrPdu::Ipv4Prefix {
                    flags,
                    prefix_len,
                    max_len,
                    prefix,
                    asn,
                }
            }
            PDU_IPV6_PREFIX => {
                if length != 32 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let flags = buf[8];
                let prefix_len = buf[9];
                let max_len = buf[10];
                // buf[11] = zero
                let mut addr_bytes = [0u8; 16];
                addr_bytes.copy_from_slice(&buf[12..28]);
                let prefix = Ipv6Addr::from(addr_bytes);
                let asn = u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]);
                if prefix_len > 128 || max_len > 128 || max_len < prefix_len {
                    return Err(RtrDecodeError::InvalidPrefix);
                }
                if version == RTR_VERSION_2
                    && !prefix_host_bits_are_zero(&prefix.octets(), prefix_len)
                {
                    return Err(RtrDecodeError::InvalidPrefix);
                }
                RtrPdu::Ipv6Prefix {
                    flags,
                    prefix_len,
                    max_len,
                    prefix,
                    asn,
                }
            }
            PDU_END_OF_DATA => {
                if length != 24 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let serial = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let refresh = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
                let retry = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
                let expire = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
                RtrPdu::EndOfData {
                    session_id,
                    serial,
                    refresh,
                    retry,
                    expire,
                }
            }
            PDU_CACHE_RESET => {
                if length != 8 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                RtrPdu::CacheReset
            }
            PDU_ERROR_REPORT => {
                if length < 16 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let err_code = session_id; // In Error Report, bytes 2-3 are the error code
                let encap_len = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
                // Peer-supplied 32-bit lengths can overflow a 32-bit
                // `usize` once the fixed octets are added.
                if encap_len
                    .checked_add(16)
                    .is_none_or(|needed| needed > length)
                {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let encap_pdu = buf[12..12 + encap_len].to_vec();
                let text_len_offset = 12 + encap_len;
                let text_len = u32::from_be_bytes([
                    buf[text_len_offset],
                    buf[text_len_offset + 1],
                    buf[text_len_offset + 2],
                    buf[text_len_offset + 3],
                ]) as usize;
                if text_len_offset
                    .checked_add(4)
                    .and_then(|start| start.checked_add(text_len))
                    != Some(length)
                {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let text =
                    std::str::from_utf8(&buf[text_len_offset + 4..text_len_offset + 4 + text_len])
                        .map_err(|_| RtrDecodeError::Utf8Error)?
                        .to_string();
                RtrPdu::ErrorReport {
                    code: err_code,
                    pdu: encap_pdu,
                    text,
                }
            }
            PDU_ASPA => {
                if version != RTR_VERSION_2 {
                    return Err(RtrDecodeError::InvalidType(pdu_type));
                }
                // ASPA PDU per draft-ietf-sidrops-8210bis:
                //   byte 0: version (2)
                //   byte 1: type (11)
                //   byte 2: flags (bit 0 = announce/withdraw)
                //   byte 3: zero
                //   bytes 4-7: length
                //   bytes 8-11: customer ASN
                //   bytes 12+: provider ASNs (4 bytes each)
                // Provider count derived from length: (length - 12) / 4
                if length < 12 || !(length - 12).is_multiple_of(4) {
                    return Err(RtrDecodeError::InvalidLength);
                }
                // Flags are at byte 2 (reuses the session_id high byte)
                let flags = buf[2];
                let customer_asn = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let provider_count = (length - 12) / 4;
                let mut provider_asns = Vec::with_capacity(provider_count);
                for i in 0..provider_count {
                    let offset = 12 + i * 4;
                    let asn = u32::from_be_bytes([
                        buf[offset],
                        buf[offset + 1],
                        buf[offset + 2],
                        buf[offset + 3],
                    ]);
                    provider_asns.push(asn);
                }
                RtrPdu::Aspa {
                    flags,
                    customer_asn,
                    provider_asns,
                }
            }
            PDU_ROUTER_KEY => {
                // RFC 8210 §5.10: the 8-octet header, a 20-octet Subject Key
                // Identifier and a 4-octet AS number, then the DER
                // SubjectPublicKeyInfo, which has no length field of its own
                // and must fill the rest of the PDU exactly.
                if length < 32 {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let key_info = &buf[32..length];
                if der_element_len(key_info) != Some(key_info.len()) {
                    return Err(RtrDecodeError::InvalidLength);
                }
                let mut ski = [0u8; 20];
                ski.copy_from_slice(&buf[8..28]);
                RtrPdu::RouterKey {
                    flags: buf[2],
                    ski,
                    asn: u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]),
                    spki: key_info.to_vec(),
                }
            }
            _ => return Err(RtrDecodeError::InvalidType(pdu_type)),
        };

        Ok((pdu, length))
    }

    /// Encode this PDU into a byte buffer using the default version for each
    /// PDU type (v1 for standard PDUs, v2 for ASPA).
    ///
    /// Writes field values verbatim: it does not validate prefix lengths,
    /// reserved flag bits, or the protocol's 65,535-octet PDU ceiling.
    ///
    /// # Errors
    /// Returns [`RtrEncodeError::LengthOverflow`] if a variable-length
    /// PDU would exceed RTR's 32-bit length fields.
    pub fn encode(&self, buf: &mut Vec<u8>) -> Result<(), RtrEncodeError> {
        let version = if matches!(self, RtrPdu::Aspa { .. }) {
            RTR_VERSION_2
        } else {
            RTR_VERSION
        };
        self.encode_with_version(buf, version)
    }

    /// Encode this PDU with an explicit protocol version byte.
    ///
    /// Writes `version` verbatim without checking that it is supported or that
    /// it defines this PDU type, and does not validate field values or the
    /// protocol's 65,535-octet PDU ceiling.
    ///
    /// # Errors
    /// Returns [`RtrEncodeError::LengthOverflow`] if a variable-length
    /// PDU would exceed RTR's 32-bit length fields.
    #[expect(
        clippy::too_many_lines,
        reason = "RTR PDU encoder mirrors the exhaustive parser and fixed wire layouts"
    )]
    pub fn encode_with_version(
        &self,
        buf: &mut Vec<u8>,
        version: u8,
    ) -> Result<(), RtrEncodeError> {
        match self {
            RtrPdu::SerialNotify { session_id, serial } => {
                buf.push(version);
                buf.push(PDU_SERIAL_NOTIFY);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&12u32.to_be_bytes());
                buf.extend_from_slice(&serial.to_be_bytes());
            }
            RtrPdu::SerialQuery { session_id, serial } => {
                buf.push(version);
                buf.push(PDU_SERIAL_QUERY);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&12u32.to_be_bytes());
                buf.extend_from_slice(&serial.to_be_bytes());
            }
            RtrPdu::ResetQuery => {
                buf.push(version);
                buf.push(PDU_RESET_QUERY);
                buf.extend_from_slice(&0u16.to_be_bytes());
                buf.extend_from_slice(&8u32.to_be_bytes());
            }
            RtrPdu::CacheResponse { session_id } => {
                buf.push(version);
                buf.push(PDU_CACHE_RESPONSE);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&8u32.to_be_bytes());
            }
            RtrPdu::Ipv4Prefix {
                flags,
                prefix_len,
                max_len,
                prefix,
                asn,
            } => {
                buf.push(version);
                buf.push(PDU_IPV4_PREFIX);
                buf.extend_from_slice(&0u16.to_be_bytes());
                buf.extend_from_slice(&20u32.to_be_bytes());
                buf.push(*flags);
                buf.push(*prefix_len);
                buf.push(*max_len);
                buf.push(0); // zero
                buf.extend_from_slice(&prefix.octets());
                buf.extend_from_slice(&asn.to_be_bytes());
            }
            RtrPdu::Ipv6Prefix {
                flags,
                prefix_len,
                max_len,
                prefix,
                asn,
            } => {
                buf.push(version);
                buf.push(PDU_IPV6_PREFIX);
                buf.extend_from_slice(&0u16.to_be_bytes());
                buf.extend_from_slice(&32u32.to_be_bytes());
                buf.push(*flags);
                buf.push(*prefix_len);
                buf.push(*max_len);
                buf.push(0); // zero
                buf.extend_from_slice(&prefix.octets());
                buf.extend_from_slice(&asn.to_be_bytes());
            }
            RtrPdu::EndOfData {
                session_id,
                serial,
                refresh,
                retry,
                expire,
            } => {
                buf.push(version);
                buf.push(PDU_END_OF_DATA);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&24u32.to_be_bytes());
                buf.extend_from_slice(&serial.to_be_bytes());
                buf.extend_from_slice(&refresh.to_be_bytes());
                buf.extend_from_slice(&retry.to_be_bytes());
                buf.extend_from_slice(&expire.to_be_bytes());
            }
            RtrPdu::CacheReset => {
                buf.push(version);
                buf.push(PDU_CACHE_RESET);
                buf.extend_from_slice(&0u16.to_be_bytes());
                buf.extend_from_slice(&8u32.to_be_bytes());
            }
            RtrPdu::Aspa {
                flags,
                customer_asn,
                provider_asns,
            } => {
                // ASPA PDU per draft-ietf-sidrops-8210bis:
                //   byte 2 = flags, byte 3 = zero, no provider_count field
                //   length = 12 + 4 * num_providers
                let total_len = checked_counted_len("RTR ASPA PDU", 12, provider_asns.len(), 4)?;
                buf.push(version);
                buf.push(PDU_ASPA);
                buf.push(*flags); // byte 2: flags
                buf.push(0); // byte 3: zero
                buf.extend_from_slice(&total_len.to_be_bytes());
                buf.extend_from_slice(&customer_asn.to_be_bytes());
                for asn in provider_asns {
                    buf.extend_from_slice(&asn.to_be_bytes());
                }
            }
            RtrPdu::RouterKey {
                flags,
                ski,
                asn,
                spki,
            } => {
                let total_len = checked_total_len("RTR Router Key PDU", 32, &[spki.len()])?;
                buf.push(version);
                buf.push(PDU_ROUTER_KEY);
                buf.push(*flags);
                buf.push(0);
                buf.extend_from_slice(&total_len.to_be_bytes());
                buf.extend_from_slice(ski);
                buf.extend_from_slice(&asn.to_be_bytes());
                buf.extend_from_slice(spki);
            }
            RtrPdu::ErrorReport { code, pdu, text } => {
                let text_bytes = text.as_bytes();
                let total_len =
                    checked_total_len("RTR Error Report PDU", 16, &[pdu.len(), text_bytes.len()])?;
                buf.push(version);
                buf.push(PDU_ERROR_REPORT);
                buf.extend_from_slice(&code.to_be_bytes());
                buf.extend_from_slice(&total_len.to_be_bytes());
                let encap_len = checked_u32_len("RTR Error Report encapsulated PDU", pdu.len())?;
                buf.extend_from_slice(&encap_len.to_be_bytes());
                buf.extend_from_slice(pdu);
                let text_len = checked_u32_len("RTR Error Report text", text_bytes.len())?;
                buf.extend_from_slice(&text_len.to_be_bytes());
                buf.extend_from_slice(text_bytes);
            }
        }
        Ok(())
    }
}

/// Total length of the DER SEQUENCE at the start of `der` (tag, length and
/// contents), or `None` when it is not a well-formed definite-length
/// SEQUENCE header.
fn der_element_len(der: &[u8]) -> Option<usize> {
    const SEQUENCE: u8 = 0x30;
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    if tag != SEQUENCE {
        return None;
    }
    if first < 0x80 {
        return Some(2 + usize::from(first));
    }
    let octets = usize::from(first & 0x7f);
    if octets == 0 || octets > 4 || rest.len() < octets {
        return None;
    }
    let content = rest[..octets]
        .iter()
        .fold(0usize, |len, &byte| (len << 8) | usize::from(byte));
    // A 4-octet length plus the header overflows a 32-bit `usize`.
    content.checked_add(2 + octets)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // One complete PDU. Only the type and length are fixed, not even
    // the protocol version. Every successful decode consumes the frame.
    fn frame<const N: usize>(kind: u8) -> Option<RtrPdu> {
        let mut bytes: [u8; N] = kani::any();
        bytes[1] = kind;
        bytes[4..8].copy_from_slice(&(N as u32).to_be_bytes());
        let (pdu, consumed) = RtrPdu::decode(&bytes).ok()?;
        assert!(consumed == N);
        Some(pdu)
    }

    // All 20-octet IPv4 Prefix PDUs: accepted lengths are ordered and in range.
    #[kani::proof]
    #[kani::unwind(5)]
    fn rtr_ipv4() {
        let pdu = frame::<20>(PDU_IPV4_PREFIX);
        kani::cover!(pdu.is_some(), "accepted IPv4 Prefix");
        if let Some(pdu) = pdu {
            let RtrPdu::Ipv4Prefix {
                prefix_len,
                max_len,
                ..
            } = pdu
            else {
                panic!("wrong IPv4 PDU type");
            };
            assert!(prefix_len <= max_len && max_len <= 32);
        }
    }

    // All 32-octet IPv6 Prefix PDUs: the same contract at width 128.
    #[kani::proof]
    #[kani::unwind(17)]
    fn rtr_ipv6() {
        let pdu = frame::<32>(PDU_IPV6_PREFIX);
        kani::cover!(pdu.is_some(), "accepted IPv6 Prefix");
        if let Some(pdu) = pdu {
            let RtrPdu::Ipv6Prefix {
                prefix_len,
                max_len,
                ..
            } = pdu
            else {
                panic!("wrong IPv6 PDU type");
            };
            assert!(prefix_len <= max_len && max_len <= 128);
        }
    }

    // A complete End of Data uses 24 octets in both supported versions.
    #[kani::proof]
    fn rtr_end_of_data() {
        let pdu = frame::<24>(PDU_END_OF_DATA);
        kani::cover!(pdu.is_some(), "accepted End of Data");
        assert!(matches!(pdu, None | Some(RtrPdu::EndOfData { .. })));
    }

    // A 20-octet ASPA has exactly two provider ASNs when accepted.
    #[kani::proof]
    #[kani::unwind(3)]
    fn rtr_aspa() {
        let pdu = frame::<20>(PDU_ASPA);
        kani::cover!(pdu.is_some(), "accepted ASPA");
        if let Some(pdu) = pdu {
            let RtrPdu::Aspa { provider_asns, .. } = pdu else {
                panic!("wrong ASPA PDU type");
            };
            assert!(provider_asns.len() == 2);
        }
    }

    // All IPv4/IPv6 addresses and valid lengths (checked by the caller):
    // the octet walk agrees with masking the low bits of the whole address.
    #[kani::proof]
    #[kani::unwind(17)]
    fn rtr_host_bits() {
        let v4: u32 = kani::any();
        let v6: u128 = kani::any();
        let len4: u8 = kani::any();
        let len6: u8 = kani::any();
        kani::assume(len4 <= 32 && len6 <= 128);
        kani::cover!(len4 == 32 && len6 == 128, "full prefixes");
        kani::cover!(len4 == 0 && len6 == 0, "default routes");
        let zero4 = len4 == 32 || v4 & (u32::MAX >> len4) == 0;
        let zero6 = len6 == 128 || v6 & (u128::MAX >> len6) == 0;
        assert!(prefix_host_bits_are_zero(&v4.to_be_bytes(), len4) == zero4);
        assert!(prefix_host_bits_are_zero(&v6.to_be_bytes(), len6) == zero6);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Router Key frame: header, 20-octet SKI, AS number, then `spki`.
    fn router_key_frame(version: u8, spki: &[u8]) -> Vec<u8> {
        let mut frame = vec![version, 9, 1, 0];
        frame.extend_from_slice(&u32::try_from(32 + spki.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&[0xab; 20]);
        frame.extend_from_slice(&65_003u32.to_be_bytes());
        frame.extend_from_slice(spki);
        frame
    }

    /// A minimal well-formed DER SEQUENCE standing in for a key's SPKI.
    const SPKI: [u8; 5] = [0x30, 0x03, 0x02, 0x01, 0x00];

    /// RFC 8210 §5.10 and 8210bis define the Router Key PDU (type 9) in
    /// protocol versions 1 and 2. It is a known type, not an Unsupported PDU
    /// Type: a well-formed one decodes and consumes exactly its frame.
    #[test]
    fn router_key_pdu_decodes_at_v1_and_v2() {
        for version in [RTR_VERSION, RTR_VERSION_2] {
            let frame = router_key_frame(version, &SPKI);
            let (_, consumed) =
                RtrPdu::decode(&frame).expect("a well-formed Router Key PDU was refused");
            assert_eq!(consumed, frame.len());
        }
    }

    /// The Router Key's framing is checked like any other PDU: the decoded
    /// fields round-trip, and a frame too short for the SKI and AS number, an
    /// SPKI whose DER length disagrees with the PDU length, or an SPKI that is
    /// not a SEQUENCE is a decode error.
    #[test]
    fn router_key_pdu_framing_is_checked() {
        let frame = router_key_frame(RTR_VERSION, &SPKI);
        let (pdu, _) = RtrPdu::decode(&frame).unwrap();
        assert_eq!(
            pdu,
            RtrPdu::RouterKey {
                flags: 1,
                ski: [0xab; 20],
                asn: 65_003,
                spki: SPKI.to_vec(),
            }
        );
        let mut encoded = Vec::new();
        pdu.encode(&mut encoded).unwrap();
        assert_eq!(encoded, frame);

        let mut short = frame[..31].to_vec();
        short[4..8].copy_from_slice(&31u32.to_be_bytes());
        let truncated_spki = router_key_frame(RTR_VERSION, &SPKI[..4]);
        let trailing = router_key_frame(RTR_VERSION, &[SPKI.as_slice(), &[0]].concat());
        let not_a_sequence = router_key_frame(RTR_VERSION, &[0x04, 0x01, 0x00]);
        let empty_spki = router_key_frame(RTR_VERSION, &[]);
        for malformed in [short, truncated_spki, trailing, not_a_sequence, empty_spki] {
            assert_eq!(
                RtrPdu::decode(&malformed),
                Err(RtrDecodeError::InvalidLength),
                "{malformed:02x?}"
            );
        }
        assert_eq!(
            RtrPdu::decode(&frame[..frame.len() - 1]),
            Err(RtrDecodeError::Incomplete)
        );
    }

    /// Peer-supplied lengths at the 32-bit maximum must be refused, not
    /// overflow `usize` on a 32-bit target: a complete 38-octet Router Key
    /// whose SPKI claims a 0xffffffff-octet body, and Error Reports whose
    /// encapsulated-PDU or text length is 0xffffffff.
    #[test]
    fn maximum_peer_lengths_are_refused_without_overflow() {
        let router_key = router_key_frame(RTR_VERSION, &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(router_key.len(), 38);
        assert_eq!(
            RtrPdu::decode(&router_key),
            Err(RtrDecodeError::InvalidLength)
        );

        let error_report = |encap: u32, text: u32| {
            let mut frame = vec![RTR_VERSION, PDU_ERROR_REPORT, 0, 0];
            frame.extend_from_slice(&16u32.to_be_bytes());
            frame.extend_from_slice(&encap.to_be_bytes());
            frame.extend_from_slice(&text.to_be_bytes());
            frame
        };
        for frame in [error_report(u32::MAX, 0), error_report(0, u32::MAX)] {
            assert_eq!(
                RtrPdu::decode(&frame),
                Err(RtrDecodeError::InvalidLength),
                "{frame:02x?}"
            );
        }
    }

    fn roundtrip(pdu: &RtrPdu) -> RtrPdu {
        let mut buf = Vec::new();
        pdu.encode(&mut buf).unwrap();
        let (decoded, consumed) = RtrPdu::decode(&buf).unwrap();
        assert_eq!(consumed, buf.len());
        decoded
    }

    #[test]
    fn serial_notify_roundtrip() {
        let pdu = RtrPdu::SerialNotify {
            session_id: 42,
            serial: 12345,
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn serial_query_roundtrip() {
        let pdu = RtrPdu::SerialQuery {
            session_id: 1,
            serial: 99,
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn reset_query_roundtrip() {
        let pdu = RtrPdu::ResetQuery;
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn cache_response_roundtrip() {
        let pdu = RtrPdu::CacheResponse { session_id: 7 };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn ipv4_prefix_roundtrip() {
        let pdu = RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: Ipv4Addr::new(10, 0, 0, 0),
            asn: 65001,
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn ipv6_prefix_roundtrip() {
        let pdu = RtrPdu::Ipv6Prefix {
            flags: 0,
            prefix_len: 48,
            max_len: 64,
            prefix: "2001:db8::".parse().unwrap(),
            asn: 65002,
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn end_of_data_roundtrip() {
        let pdu = RtrPdu::EndOfData {
            session_id: 5,
            serial: 100,
            refresh: 3600,
            retry: 600,
            expire: 7200,
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn cache_reset_roundtrip() {
        let pdu = RtrPdu::CacheReset;
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn error_report_roundtrip() {
        let pdu = RtrPdu::ErrorReport {
            code: 2,
            pdu: vec![1, 2, 3, 4],
            text: "test error".to_string(),
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn error_report_empty_pdu_and_text() {
        let pdu = RtrPdu::ErrorReport {
            code: 0,
            pdu: vec![],
            text: String::new(),
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn error_report_encode_length_fields_are_checked_and_byte_compatible() {
        let pdu = RtrPdu::ErrorReport {
            code: 2,
            pdu: vec![1, 2],
            text: "abc".to_string(),
        };
        let mut buf = Vec::new();
        pdu.encode(&mut buf).unwrap();

        assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 21);
        assert_eq!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 2);
        assert_eq!(u32::from_be_bytes(buf[14..18].try_into().unwrap()), 3);
    }

    #[test]
    fn checked_total_len_rejects_usize_overflow() {
        let err = checked_total_len("RTR Error Report PDU", usize::MAX, &[1]).unwrap_err();

        assert_eq!(
            err,
            RtrEncodeError::LengthOverflow {
                field: "RTR Error Report PDU",
                len: usize::MAX
            }
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn checked_u32_len_rejects_u32_overflow() {
        let err = checked_u32_len("RTR Error Report text", u32::MAX as usize + 1).unwrap_err();

        assert_eq!(
            err,
            RtrEncodeError::LengthOverflow {
                field: "RTR Error Report text",
                len: u32::MAX as usize + 1
            }
        );
    }

    #[test]
    fn ipv4_prefix_withdraw_flag() {
        let pdu = RtrPdu::Ipv4Prefix {
            flags: 0, // withdraw
            prefix_len: 16,
            max_len: 24,
            prefix: Ipv4Addr::new(192, 168, 0, 0),
            asn: 65000,
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn peek_length_works() {
        let mut buf = Vec::new();
        RtrPdu::ResetQuery.encode(&mut buf).unwrap();
        assert_eq!(RtrPdu::peek_length(&buf), Some(8));
    }

    #[test]
    fn peek_length_too_short() {
        assert_eq!(RtrPdu::peek_length(&[1, 2, 3]), None);
    }

    #[test]
    fn decode_incomplete_header() {
        assert_eq!(
            RtrPdu::decode(&[1, 0, 0]).unwrap_err(),
            RtrDecodeError::Incomplete
        );
    }

    #[test]
    fn decode_incomplete_body() {
        // Valid header saying 12 bytes total, but only 8 bytes provided
        let mut buf = Vec::new();
        RtrPdu::SerialNotify {
            session_id: 1,
            serial: 1,
        }
        .encode(&mut buf)
        .unwrap();
        assert_eq!(
            RtrPdu::decode(&buf[..8]).unwrap_err(),
            RtrDecodeError::Incomplete
        );
    }

    #[test]
    fn decode_invalid_version() {
        let buf = [0, 0, 0, 0, 0, 0, 0, 8]; // version 0
        assert_eq!(
            RtrPdu::decode(&buf).unwrap_err(),
            RtrDecodeError::InvalidVersion(0)
        );
    }

    #[test]
    fn decode_unknown_type() {
        let buf = [RTR_VERSION, 99, 0, 0, 0, 0, 0, 8];
        assert_eq!(
            RtrPdu::decode(&buf).unwrap_err(),
            RtrDecodeError::InvalidType(99)
        );
    }

    #[test]
    fn ipv4_prefix_invalid_prefix_len() {
        let mut buf = Vec::new();
        RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: Ipv4Addr::new(10, 0, 0, 0),
            asn: 65001,
        }
        .encode(&mut buf)
        .unwrap();
        // Corrupt prefix_len to 33
        buf[9] = 33;
        assert_eq!(
            RtrPdu::decode(&buf).unwrap_err(),
            RtrDecodeError::InvalidPrefix
        );
    }

    #[test]
    fn ipv4_prefix_max_len_less_than_prefix_len() {
        let mut buf = Vec::new();
        RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: Ipv4Addr::new(10, 0, 0, 0),
            asn: 65001,
        }
        .encode(&mut buf)
        .unwrap();
        // Set max_len=16, prefix_len=24 → invalid
        buf[10] = 16;
        assert_eq!(
            RtrPdu::decode(&buf).unwrap_err(),
            RtrDecodeError::InvalidPrefix
        );
    }

    #[test]
    fn v2_rejects_noncanonical_ipv4_host_bits_but_v1_accepts_them() {
        let cases = [
            (0, Ipv4Addr::new(0, 0, 0, 1)),
            (8, Ipv4Addr::new(10, 0, 0, 1)),
            (9, Ipv4Addr::new(10, 64, 0, 0)),
            (31, Ipv4Addr::new(192, 0, 2, 1)),
        ];

        for (prefix_len, prefix) in cases {
            let pdu = RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len,
                max_len: 32,
                prefix,
                asn: 65001,
            };
            let mut v2 = Vec::new();
            pdu.encode_with_version(&mut v2, RTR_VERSION_2).unwrap();
            assert_eq!(RtrPdu::decode(&v2), Err(RtrDecodeError::InvalidPrefix));

            let mut v1 = Vec::new();
            pdu.encode_with_version(&mut v1, RTR_VERSION).unwrap();
            assert!(RtrPdu::decode(&v1).is_ok());
        }
    }

    #[test]
    fn v2_accepts_canonical_ipv4_prefix_boundaries() {
        for (prefix_len, prefix) in [
            (0, Ipv4Addr::UNSPECIFIED),
            (8, Ipv4Addr::new(10, 0, 0, 0)),
            (9, Ipv4Addr::new(10, 128, 0, 0)),
            (32, Ipv4Addr::new(192, 0, 2, 1)),
        ] {
            let pdu = RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len,
                max_len: 32,
                prefix,
                asn: 65001,
            };
            let mut buf = Vec::new();
            pdu.encode_with_version(&mut buf, RTR_VERSION_2).unwrap();
            assert!(RtrPdu::decode(&buf).is_ok());
        }
    }

    #[test]
    fn v2_rejects_noncanonical_ipv6_host_bits_but_v1_accepts_them() {
        let cases = [
            (0, "::1"),
            (32, "2001:db8::1"),
            (33, "2001:db8:4000::"),
            (127, "2001:db8::1"),
        ];

        for (prefix_len, prefix) in cases {
            let pdu = RtrPdu::Ipv6Prefix {
                flags: 1,
                prefix_len,
                max_len: 128,
                prefix: prefix.parse().unwrap(),
                asn: 65002,
            };
            let mut v2 = Vec::new();
            pdu.encode_with_version(&mut v2, RTR_VERSION_2).unwrap();
            assert_eq!(RtrPdu::decode(&v2), Err(RtrDecodeError::InvalidPrefix));

            let mut v1 = Vec::new();
            pdu.encode_with_version(&mut v1, RTR_VERSION).unwrap();
            assert!(RtrPdu::decode(&v1).is_ok());
        }
    }

    #[test]
    fn v2_accepts_canonical_ipv6_prefix_boundaries() {
        for (prefix_len, prefix) in [
            (0, "::"),
            (32, "2001:db8::"),
            (33, "2001:db8:8000::"),
            (128, "2001:db8::1"),
        ] {
            let pdu = RtrPdu::Ipv6Prefix {
                flags: 1,
                prefix_len,
                max_len: 128,
                prefix: prefix.parse().unwrap(),
                asn: 65002,
            };
            let mut buf = Vec::new();
            pdu.encode_with_version(&mut buf, RTR_VERSION_2).unwrap();
            assert!(RtrPdu::decode(&buf).is_ok());
        }
    }

    #[test]
    fn serial_notify_wrong_length() {
        let buf = [RTR_VERSION, PDU_SERIAL_NOTIFY, 0, 0, 0, 0, 0, 8];
        assert_eq!(
            RtrPdu::decode(&buf).unwrap_err(),
            RtrDecodeError::InvalidLength
        );
    }

    #[test]
    fn multiple_pdus_in_buffer() {
        let mut buf = Vec::new();
        let pdu1 = RtrPdu::ResetQuery;
        let pdu2 = RtrPdu::CacheResponse { session_id: 42 };
        pdu1.encode(&mut buf).unwrap();
        pdu2.encode(&mut buf).unwrap();

        let (decoded1, consumed1) = RtrPdu::decode(&buf).unwrap();
        assert_eq!(decoded1, pdu1);
        let (decoded2, consumed2) = RtrPdu::decode(&buf[consumed1..]).unwrap();
        assert_eq!(decoded2, pdu2);
        assert_eq!(consumed1 + consumed2, buf.len());
    }

    #[test]
    fn aspa_roundtrip() {
        let pdu = RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![65002, 65003, 65004],
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn aspa_withdraw_roundtrip() {
        let pdu = RtrPdu::Aspa {
            flags: 0,
            customer_asn: 65001,
            provider_asns: vec![65002],
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn aspa_no_providers_roundtrip() {
        let pdu = RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![],
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn aspa_encoded_as_v2() {
        let mut buf = Vec::new();
        RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![65002],
        }
        .encode(&mut buf)
        .unwrap();
        assert_eq!(buf[0], RTR_VERSION_2);
        assert_eq!(buf[1], PDU_ASPA);
    }

    #[test]
    fn aspa_encode_length_is_checked_and_byte_compatible() {
        let mut buf = Vec::new();
        RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![65002, 65003, 65004],
        }
        .encode(&mut buf)
        .unwrap();

        assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 24);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn aspa_encode_length_rejects_u32_overflow() {
        let provider_count = (u32::MAX as usize / 4) + 1;
        let err = checked_counted_len("RTR ASPA PDU", 12, provider_count, 4).unwrap_err();

        assert!(matches!(
            err,
            RtrEncodeError::LengthOverflow {
                field: "RTR ASPA PDU",
                ..
            }
        ));
    }

    #[test]
    fn aspa_rejected_on_v1() {
        let mut buf = Vec::new();
        RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![65002],
        }
        .encode(&mut buf)
        .unwrap();
        // Overwrite version to 1 — should be rejected
        buf[0] = RTR_VERSION;
        assert_eq!(
            RtrPdu::decode(&buf).unwrap_err(),
            RtrDecodeError::InvalidType(PDU_ASPA)
        );
    }

    #[test]
    fn aspa_invalid_length() {
        let mut buf = Vec::new();
        RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![65002],
        }
        .encode(&mut buf)
        .unwrap();
        // Corrupt length to wrong value
        let bad_len = 14u32.to_be_bytes();
        buf[4..8].copy_from_slice(&bad_len);
        assert_eq!(
            RtrPdu::decode(&buf).unwrap_err(),
            RtrDecodeError::InvalidLength
        );
    }

    #[test]
    fn v2_accepts_v1_pdus() {
        // A v2-speaking server can still send v1-format PDUs like CacheResponse
        // with version byte = 2
        let mut buf = Vec::new();
        buf.push(RTR_VERSION_2);
        buf.push(PDU_CACHE_RESPONSE);
        buf.extend_from_slice(&42u16.to_be_bytes());
        buf.extend_from_slice(&8u32.to_be_bytes());
        let (pdu, consumed) = RtrPdu::decode(&buf).unwrap();
        assert_eq!(consumed, 8);
        assert_eq!(pdu, RtrPdu::CacheResponse { session_id: 42 });
    }

    #[test]
    fn prefix_decoder_rejects_out_of_range_ipv4_and_ipv6_lengths() {
        let mut ipv4 = Vec::new();
        RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: Ipv4Addr::new(10, 0, 0, 0),
            asn: 65001,
        }
        .encode(&mut ipv4)
        .unwrap();
        ipv4[10] = 33;
        assert_eq!(RtrPdu::decode(&ipv4), Err(RtrDecodeError::InvalidPrefix));

        let mut ipv6_base = Vec::new();
        RtrPdu::Ipv6Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: "2001:db8::".parse().unwrap(),
            asn: 65002,
        }
        .encode(&mut ipv6_base)
        .unwrap();
        for (prefix_len, max_len) in [(129, 128), (24, 129), (24, 16)] {
            let mut buf = ipv6_base.clone();
            buf[9] = prefix_len;
            buf[10] = max_len;
            assert_eq!(
                RtrPdu::decode(&buf),
                Err(RtrDecodeError::InvalidPrefix),
                "prefix_len={prefix_len} max_len={max_len}"
            );
        }
    }

    #[test]
    fn error_report_large_text_decodes_all_length_octets() {
        let pdu = RtrPdu::ErrorReport {
            code: 2,
            pdu: vec![1, 2],
            text: "x".repeat(65_536),
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn aspa_provider_asns_use_all_four_octets() {
        let pdu = RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65_001,
            provider_asns: vec![4_200_000_001, 0x0102_0304],
        };
        assert_eq!(roundtrip(&pdu), pdu);
    }

    #[test]
    fn router_key_accepts_valid_long_form_der_lengths() {
        let mut one_octet = vec![0x30, 0x81, 0x80];
        one_octet.extend(vec![0xa5; 128]);
        let mut two_octets = vec![0x30, 0x82, 0x01, 0x04];
        two_octets.extend(vec![0x5a; 260]);
        let four_octets = vec![0x30, 0x84, 0, 0, 0, 1, 0x00];

        for spki in [one_octet, two_octets, four_octets] {
            let frame = router_key_frame(RTR_VERSION, &spki);
            let (pdu, consumed) =
                RtrPdu::decode(&frame).expect("valid long-form DER length must decode");
            assert_eq!(consumed, frame.len());
            assert!(
                matches!(pdu, RtrPdu::RouterKey { spki: got, .. } if got == spki),
                "{spki:02x?}"
            );
        }
    }

    #[test]
    fn router_key_rejects_malformed_der_length_headers() {
        let indefinite_short = vec![0x30, 0x80];
        let mut indefinite_long = vec![0x30, 0x80];
        indefinite_long.extend(vec![0xa5; 128]);
        let too_many_length_octets = vec![0x30, 0x85, 0, 0, 0, 0, 0];

        for spki in [indefinite_short, indefinite_long, too_many_length_octets] {
            let frame = router_key_frame(RTR_VERSION, &spki);
            assert_eq!(
                RtrPdu::decode(&frame),
                Err(RtrDecodeError::InvalidLength),
                "{spki:02x?}"
            );
        }
    }

    /// Every fixed-length PDU rejects a well-formed header whose Length
    /// field disagrees with its wire size, and an Error Report rejects a
    /// frame shorter than its fixed 16 octets.
    #[test]
    fn fixed_length_pdus_reject_wrong_length() {
        fn frame(version: u8, pdu_type: u8, length: u32) -> Vec<u8> {
            let mut buf = vec![version, pdu_type, 0, 0];
            buf.extend_from_slice(&length.to_be_bytes());
            buf.resize(usize::try_from(length).unwrap(), 0);
            buf
        }

        for (pdu_type, wrong_length) in [
            (PDU_SERIAL_NOTIFY, 8),
            (PDU_SERIAL_QUERY, 8),
            (PDU_RESET_QUERY, 12),
            (PDU_CACHE_RESPONSE, 12),
            (PDU_IPV4_PREFIX, 12),
            (PDU_IPV6_PREFIX, 20),
            (PDU_END_OF_DATA, 8),
            (PDU_CACHE_RESET, 12),
            (PDU_ERROR_REPORT, 8),
        ] {
            let buf = frame(RTR_VERSION, pdu_type, wrong_length);
            assert_eq!(
                RtrPdu::decode(&buf),
                Err(RtrDecodeError::InvalidLength),
                "type {pdu_type} length {wrong_length}"
            );
        }
    }
}
