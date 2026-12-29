use bytes::{Buf, BufMut};

use crate::constants::{
    self, HEADER_LEN, MARKER, MARKER_LEN, MAX_MESSAGE_LEN, MIN_MESSAGE_LEN, MIN_NOTIFICATION_LEN,
    MIN_OPEN_LEN, MIN_UPDATE_LEN,
};
use crate::error::DecodeError;

/// BGP message type codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum MessageType {
    /// OPEN message.
    Open = 1,
    /// UPDATE message.
    Update = 2,
    /// NOTIFICATION message.
    Notification = 3,
    /// KEEPALIVE message.
    Keepalive = 4,
    /// ROUTE-REFRESH message (RFC 2918).
    RouteRefresh = 5,
}

impl MessageType {
    /// Create from a raw type byte, returning `None` for unknown types.
    #[must_use]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            constants::message_type::OPEN => Some(Self::Open),
            constants::message_type::UPDATE => Some(Self::Update),
            constants::message_type::NOTIFICATION => Some(Self::Notification),
            constants::message_type::KEEPALIVE => Some(Self::Keepalive),
            constants::message_type::ROUTE_REFRESH => Some(Self::RouteRefresh),
            _ => None,
        }
    }

    /// Return the raw byte value for this message type.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

impl std::fmt::Display for MessageType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => write!(f, "OPEN"),
            Self::Update => write!(f, "UPDATE"),
            Self::Notification => write!(f, "NOTIFICATION"),
            Self::Keepalive => write!(f, "KEEPALIVE"),
            Self::RouteRefresh => write!(f, "ROUTE-REFRESH"),
        }
    }
}

/// Decoded BGP message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BgpHeader {
    /// Total message length in bytes (including the 19-byte header).
    pub length: u16,
    /// The type of this BGP message.
    pub message_type: MessageType,
}

impl BgpHeader {
    /// Decode a BGP header from a buffer. Validates marker, length, message
    /// type, and per-type length bounds. Advances the buffer by 19 bytes on
    /// success; on error the buffer may be partially consumed.
    ///
    /// `max_message_len` is the negotiated maximum message length: 4096
    /// normally, or 65535 when Extended Messages (RFC 8654) has been
    /// negotiated. OPEN stays capped at 4096 and KEEPALIVE must be exactly 19
    /// bytes regardless of the supplied session limit.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the buffer is too short, the marker is
    /// invalid, the length is out of range, the message type is unknown, or
    /// the length violates the message type's bounds.
    pub fn decode(buf: &mut impl Buf, max_message_len: u16) -> Result<Self, DecodeError> {
        if buf.remaining() < HEADER_LEN {
            return Err(DecodeError::Incomplete {
                needed: HEADER_LEN,
                available: buf.remaining(),
            });
        }

        // Validate marker (16 bytes of 0xFF)
        let mut marker = [0u8; MARKER_LEN];
        buf.copy_to_slice(&mut marker);
        if marker != MARKER {
            return Err(DecodeError::InvalidMarker);
        }

        let length = buf.get_u16();
        if !(MIN_MESSAGE_LEN..=max_message_len).contains(&length) {
            return Err(DecodeError::InvalidLength { length });
        }

        let type_byte = buf.get_u8();
        let message_type =
            MessageType::from_u8(type_byte).ok_or(DecodeError::UnknownMessageType(type_byte))?;
        check_type_length(message_type, length)?;

        Ok(Self {
            length,
            message_type,
        })
    }

    /// Encode a BGP header into a buffer.
    /// Writes the fields as stored without validation.
    pub fn encode(&self, buf: &mut impl BufMut) {
        buf.put_slice(&MARKER);
        buf.put_u16(self.length);
        buf.put_u8(self.message_type.as_u8());
    }
}

/// Read the declared BGP message length without waiting for the body.
///
/// Returns `Ok(Some(length))` if the header is valid and the full message
/// needs `length` bytes. Returns `Ok(None)` if fewer than 19 bytes are
/// available. Returns `Err` if the header is malformed.
///
/// `max_message_len` is the negotiated maximum message length: 4096
/// normally, or 65535 when Extended Messages (RFC 8654) has been
/// negotiated. OPEN stays capped at 4096 and KEEPALIVE must be exactly 19
/// bytes; both are rejected here before a framing caller buffers the
/// declared body.
///
/// Does not advance the buffer. After `Ok(Some(length))`, wait until
/// `buf.len() >= usize::from(length)` before splitting off the frame.
///
/// # Errors
///
/// Returns a [`DecodeError`] if the marker is invalid, the length is out
/// of range, the message type is unknown, or the length violates the
/// message type's bounds.
pub fn peek_message_length(buf: &[u8], max_message_len: u16) -> Result<Option<u16>, DecodeError> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }

    // Check marker
    if buf[..MARKER_LEN] != MARKER {
        return Err(DecodeError::InvalidMarker);
    }

    let length = u16::from_be_bytes([buf[16], buf[17]]);
    if !(MIN_MESSAGE_LEN..=max_message_len).contains(&length) {
        return Err(DecodeError::InvalidLength { length });
    }

    let type_byte = buf[18];
    let message_type =
        MessageType::from_u8(type_byte).ok_or(DecodeError::UnknownMessageType(type_byte))?;
    check_type_length(message_type, length)?;

    Ok(Some(length))
}

/// RFC 4271 §6.1 per-type length bounds: a message shorter than its type's
/// minimum, a KEEPALIVE that is not exactly 19 octets, or an OPEN longer than
/// 4096 (RFC 8654 excludes OPEN and KEEPALIVE from Extended Messages) is a Bad
/// Message Length carrying the erroneous Length field. ROUTE-REFRESH is not
/// bounded here: with Enhanced Route Refresh a bad length is a ROUTE-REFRESH
/// Message Error (RFC 7313 §5), which the session decides; without it the
/// body decoder reports Bad Message Length.
fn check_type_length(message_type: MessageType, length: u16) -> Result<(), DecodeError> {
    let (min, max) = match message_type {
        MessageType::Open => (MIN_OPEN_LEN, MAX_MESSAGE_LEN),
        MessageType::Update => (MIN_UPDATE_LEN, u16::MAX),
        MessageType::Notification => (MIN_NOTIFICATION_LEN, u16::MAX),
        MessageType::Keepalive => (MIN_MESSAGE_LEN, MIN_MESSAGE_LEN),
        MessageType::RouteRefresh => (MIN_MESSAGE_LEN, u16::MAX),
    };
    if (min..=max).contains(&length) {
        Ok(())
    } else {
        if message_type == MessageType::Keepalive {
            return Err(DecodeError::InvalidKeepaliveLength { length });
        }
        let expected = match message_type {
            MessageType::Open if length < min => "at least 29",
            MessageType::Open => "at most 4096",
            MessageType::Update => "at least 23",
            MessageType::Notification => "at least 21",
            MessageType::Keepalive | MessageType::RouteRefresh => unreachable!(),
        };
        Err(DecodeError::InvalidTypeLength {
            message_type,
            length,
            expected,
        })
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn header_agreement() {
        check_header(kani::any(), kani::any());
    }

    fn check_header(bytes: [u8; 19], limit: u16) {
        // RFC 4271 §§4, 6.1 and RFC 8654 §4, independent of both readers.
        // Type 5 body length is checked after framing (RFC 7313 §5).
        let length = u16::from_be_bytes([bytes[16], bytes[17]]);
        let expected = match bytes[18] {
            1 if (29..=4096).contains(&length) => Some(MessageType::Open),
            2 if length >= 23 => Some(MessageType::Update),
            3 if length >= 21 => Some(MessageType::Notification),
            4 if length == 19 => Some(MessageType::Keepalive),
            5 if length >= 19 => Some(MessageType::RouteRefresh),
            _ => None,
        };
        let valid = bytes[..16] == [0xff; 16] && length <= limit && expected.is_some();

        let peek = peek_message_length(&bytes, limit);
        let mut input = bytes.as_slice();
        let decoded = BgpHeader::decode(&mut input, limit);
        kani::cover!(decoded.is_ok(), "accepted header");
        assert!(decoded.is_ok() == valid, "header violates framing rules");
        match (peek, decoded) {
            (Ok(Some(len)), Ok(header)) => {
                assert!(Some(header.message_type) == expected && header.length == length);
                assert!(len == header.length && len <= limit);
                assert!(input.is_empty());
                let mut encoded = [0; 19];
                header.encode(&mut encoded.as_mut_slice());
                assert!(encoded == bytes);
            }
            (Err(_), Err(_)) => {}
            _ => panic!("header readers disagree"),
        }
    }

    // Negative control: both readers treat 19 as a minimum for KEEPALIVE.
    fn keepalive_minimum(kind: MessageType, length: u16) -> Result<(), DecodeError> {
        assert!(kind == MessageType::Keepalive);
        if length >= 19 {
            Ok(())
        } else {
            Err(DecodeError::InvalidKeepaliveLength { length })
        }
    }

    #[kani::proof]
    #[kani::stub(super::check_type_length, keepalive_minimum)]
    fn long_keepalive() {
        let mut bytes = [0xff; 19];
        bytes[16..].copy_from_slice(&[0, 20, 4]);
        check_header(bytes, 4096);
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;
    use crate::constants::{EXTENDED_MAX_MESSAGE_LEN, MAX_MESSAGE_LEN};

    fn make_header(length: u16, msg_type: u8) -> BytesMut {
        let mut buf = BytesMut::with_capacity(HEADER_LEN);
        buf.put_slice(&MARKER);
        buf.put_u16(length);
        buf.put_u8(msg_type);
        buf
    }

    #[test]
    fn decode_valid_keepalive_header() {
        let mut buf = make_header(19, 4).freeze();
        let hdr = BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN).unwrap();
        assert_eq!(hdr.length, 19);
        assert_eq!(hdr.message_type, MessageType::Keepalive);
        assert_eq!(buf.remaining(), 0);
    }

    #[test]
    fn decode_valid_open_header() {
        let mut buf = make_header(29, 1).freeze();
        let hdr = BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN).unwrap();
        assert_eq!(hdr.message_type, MessageType::Open);
    }

    #[test]
    fn reject_invalid_marker() {
        let mut data = make_header(19, 4);
        data[0] = 0x00; // corrupt marker
        let mut buf = data.freeze();
        assert!(matches!(
            BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN),
            Err(DecodeError::InvalidMarker)
        ));
    }

    /// The framing peek applies the same RFC 4271 §6.1 per-type bounds as the
    /// header decode, so a short message is refused before its body is read.
    #[test]
    fn peek_enforces_per_type_lengths() {
        for (msg_type, min, max) in [
            (1u8, 29u16, 4096u16),
            (2, 23, 4096),
            (3, 21, 4096),
            (4, 19, 19),
        ] {
            assert_eq!(
                peek_message_length(&make_header(min, msg_type), MAX_MESSAGE_LEN),
                Ok(Some(min)),
                "type {msg_type} at its minimum"
            );
            for length in [min - 1, max + 1] {
                let err = peek_message_length(&make_header(length, msg_type), MAX_MESSAGE_LEN)
                    .unwrap_err();
                assert_eq!(err.to_notification().2.as_ref(), &length.to_be_bytes());
            }
        }
    }

    #[test]
    fn reject_length_too_small() {
        let mut buf = make_header(18, 4).freeze();
        assert!(matches!(
            BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN),
            Err(DecodeError::InvalidLength { length: 18 })
        ));
    }

    #[test]
    fn reject_length_too_large() {
        let mut buf = make_header(4097, 4).freeze();
        assert!(matches!(
            BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN),
            Err(DecodeError::InvalidLength { length: 4097 })
        ));
    }

    #[test]
    fn short_extended_frame_does_not_report_the_standard_ceiling() {
        let err = peek_message_length(&make_header(18, 2), EXTENDED_MAX_MESSAGE_LEN).unwrap_err();
        assert_eq!(err.to_string(), "invalid message length 18");
        assert_eq!(err.to_notification().2.as_ref(), &[0, 18]);
    }

    #[test]
    fn reject_unknown_type() {
        let mut buf = make_header(19, 99).freeze();
        assert!(matches!(
            BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN),
            Err(DecodeError::UnknownMessageType(99))
        ));
    }

    #[test]
    fn reject_incomplete_buffer() {
        let mut buf = bytes::Bytes::from_static(&[0xFF; 10]);
        assert!(matches!(
            BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN),
            Err(DecodeError::Incomplete { .. })
        ));
    }

    #[test]
    fn roundtrip_header() {
        let original = BgpHeader {
            length: 100,
            message_type: MessageType::Update,
        };
        let mut encoded = BytesMut::with_capacity(HEADER_LEN);
        original.encode(&mut encoded);
        let mut buf = encoded.freeze();
        let decoded = BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn peek_returns_none_for_short_buffer() {
        assert_eq!(
            peek_message_length(&[0xFF; 10], MAX_MESSAGE_LEN).unwrap(),
            None
        );
    }

    #[test]
    fn peek_returns_length_for_valid_header() {
        let buf = make_header(42, 1);
        assert_eq!(
            peek_message_length(&buf, MAX_MESSAGE_LEN).unwrap(),
            Some(42)
        );
    }

    #[test]
    fn peek_rejects_bad_marker() {
        let mut data = make_header(19, 4);
        data[15] = 0x00;
        assert!(matches!(
            peek_message_length(&data, MAX_MESSAGE_LEN),
            Err(DecodeError::InvalidMarker)
        ));
    }

    #[test]
    fn extended_accepts_4097() {
        let mut buf = make_header(4097, 2).freeze();
        let hdr = BgpHeader::decode(&mut buf, EXTENDED_MAX_MESSAGE_LEN).unwrap();
        assert_eq!(hdr.length, 4097);
    }

    #[test]
    fn extended_limit_excludes_open_and_keepalive_during_header_decode() {
        for msg_type in [MessageType::Open, MessageType::Keepalive] {
            let mut buf = make_header(4097, msg_type.as_u8()).freeze();

            // Mutation-red: removing either per-type branch lets its 4097-byte
            // header through under the negotiated extended limit.
            let err = BgpHeader::decode(&mut buf, EXTENDED_MAX_MESSAGE_LEN).unwrap_err();
            assert_eq!(err.to_notification().2.as_ref(), &4097_u16.to_be_bytes());
        }
    }

    #[test]
    fn standard_rejects_4097() {
        let mut buf = make_header(4097, 2).freeze();
        assert!(matches!(
            BgpHeader::decode(&mut buf, MAX_MESSAGE_LEN),
            Err(DecodeError::InvalidLength { length: 4097 })
        ));
    }

    #[test]
    fn peek_extended_accepts_large() {
        let buf = make_header(5000, 2);
        assert_eq!(
            peek_message_length(&buf, EXTENDED_MAX_MESSAGE_LEN).unwrap(),
            Some(5000)
        );
    }

    #[test]
    fn peek_extended_limit_excludes_open_and_keepalive_before_buffering() {
        for msg_type in [MessageType::Open, MessageType::Keepalive] {
            let buf = make_header(4097, msg_type.as_u8());

            // Mutation-red: removing the peek guard returns Some(4097), which
            // makes transport wait for and buffer an invalid excluded PDU.
            let err = peek_message_length(&buf, EXTENDED_MAX_MESSAGE_LEN).unwrap_err();
            assert_eq!(err.to_notification().2.as_ref(), &4097_u16.to_be_bytes());
        }
    }

    #[test]
    fn peek_standard_rejects_large() {
        let buf = make_header(5000, 2);
        assert!(matches!(
            peek_message_length(&buf, MAX_MESSAGE_LEN),
            Err(DecodeError::InvalidLength { length: 5000 })
        ));
    }
}
