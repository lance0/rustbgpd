use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;

use crate::notification::NotificationCode;

/// Errors encountered while decoding a BGP message from bytes.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// Not enough bytes are available to decode the message.
    #[error("incomplete message: need {needed} bytes, have {available}")]
    Incomplete {
        /// Minimum bytes required.
        needed: usize,
        /// Bytes currently available.
        available: usize,
    },

    /// The 16-byte header marker is not all `0xFF`.
    #[error("invalid header marker")]
    InvalidMarker,

    /// Message length field is below 19 or above the negotiated session
    /// maximum.
    #[error("invalid message length {length}")]
    InvalidLength {
        /// The invalid length value from the wire.
        length: u16,
    },

    /// Message length violates a bound specific to its message type.
    #[error("invalid {message_type} length {length} (expected {expected})")]
    InvalidTypeLength {
        /// Message type whose length rule was violated.
        message_type: crate::header::MessageType,
        /// The invalid length value from the wire.
        length: u16,
        /// Required bound, such as "at least 29" or "at most 4096".
        expected: &'static str,
    },

    /// Message type byte is not a known BGP message type.
    #[error("unknown message type {0}")]
    UnknownMessageType(
        /// The unrecognized type byte.
        u8,
    ),

    /// BGP version in OPEN is not 4.
    #[error("unsupported BGP version {version} (expected 4)")]
    UnsupportedVersion {
        /// The version number received.
        version: u8,
    },

    /// KEEPALIVE message has an invalid length (must be exactly 19).
    #[error("invalid keepalive length {length} (expected 19)")]
    InvalidKeepaliveLength {
        /// The invalid length value.
        length: u16,
    },

    /// A field within the message body is structurally invalid.
    #[error("{message_type}: {detail}")]
    MalformedField {
        /// Message type or context label where the error occurred, such as
        /// `"OPEN"`, `"UPDATE"`, or `"Prefix-SID"`.
        message_type: &'static str,
        /// Human-readable description of the malformation.
        detail: String,
    },

    /// An optional parameter or capability TLV is malformed.
    #[error("malformed optional parameter at offset {offset}: {detail}")]
    MalformedOptionalParameter {
        /// Start of the enclosing parameter TLV within the optional parameters.
        /// Zero for a standalone capability.
        offset: usize,
        /// Human-readable description of the error.
        detail: String,
    },

    /// An OPEN carried an Optional Parameter type we do not support.
    #[error("unsupported optional parameter type {param_type}")]
    UnsupportedOptionalParameter {
        /// The unrecognized Optional Parameter type code.
        param_type: u8,
    },

    /// UPDATE body is too short or its withdrawn/attribute/NLRI length fields
    /// are inconsistent.
    #[error("UPDATE length mismatch: {detail}")]
    UpdateLengthMismatch {
        /// Human-readable description of the mismatch.
        detail: String,
    },

    /// UPDATE attribute fails RFC 4271 §6.3 validation.
    #[error("UPDATE attribute error (subcode {subcode}): {detail}")]
    UpdateAttributeError {
        /// NOTIFICATION subcode for this error.
        subcode: u8,
        /// Raw attribute bytes for the NOTIFICATION data field.
        data: Vec<u8>,
        /// Human-readable description of the error.
        detail: String,
    },

    /// An attribute header is shorter than the two-octet flags plus type-code
    /// prefix.
    #[error("malformed UPDATE field: truncated attribute header")]
    TruncatedAttributeHeader,

    /// RFC 9774 prohibits an `AS_SET` or `AS_CONFED_SET` segment in an AS path.
    #[error("UPDATE prohibited AS path segment type {segment_type}")]
    ProhibitedAsSet {
        /// Prohibited segment type (1 or 4).
        segment_type: u8,
        /// Raw attribute bytes for the NOTIFICATION data field.
        data: Vec<u8>,
    },

    /// A recognized `SRv6` L3/L2 Service TLV in Prefix-SID is structurally
    /// malformed. Revised UPDATE decoding uses treat-as-withdraw (RFC 9252 §7),
    /// unlike generic Prefix-SID framing errors (RFC 8669 §6).
    #[error("UPDATE malformed SRv6 Service TLV: {detail}")]
    MalformedSrv6ServiceTlv {
        /// Raw Prefix-SID attribute bytes for the NOTIFICATION data field.
        data: Vec<u8>,
        /// Human-readable description of the framing error.
        detail: String,
    },

    /// NLRI prefix encoding is invalid (RFC 4271 §4.3).
    #[error("UPDATE invalid network field: {detail}")]
    InvalidNetworkField {
        /// Human-readable description of the error.
        detail: String,
        /// Raw NLRI bytes for the NOTIFICATION data field.
        data: Vec<u8>,
    },
}

/// Errors encountered while encoding a BGP message to bytes.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// Encoded message exceeds the maximum BGP message size.
    #[error("message exceeds maximum size: {size} bytes")]
    MessageTooLong {
        /// Total encoded size in bytes.
        size: usize,
    },

    /// A field value is outside its valid range for encoding.
    #[error("{field}: value {value} out of range")]
    ValueOutOfRange {
        /// Name of the field that is out of range.
        field: &'static str,
        /// String representation of the invalid value.
        value: String,
    },
}

impl DecodeError {
    /// Returns the NOTIFICATION (code, subcode, data) associated with this
    /// decode error.
    ///
    /// [`DecodeError::MalformedField`] with `message_type` `"UPDATE"` maps to
    /// UPDATE Message Error / Malformed Attribute List (subcode 1), and with
    /// any other label to OPEN Message Error / Unspecific (subcode 0).
    /// [`DecodeError::Incomplete`] maps to Message Header Error / Bad Message
    /// Length (subcode 2) with empty data.
    #[must_use]
    pub fn to_notification(&self) -> (NotificationCode, u8, Bytes) {
        match self {
            Self::InvalidMarker => (
                NotificationCode::MessageHeader,
                1, // Connection Not Synchronized
                Bytes::new(),
            ),
            Self::InvalidLength { length } | Self::InvalidTypeLength { length, .. } => {
                let mut data = BytesMut::with_capacity(2);
                data.put_u16(*length);
                (
                    NotificationCode::MessageHeader,
                    2, // Bad Message Length
                    data.freeze(),
                )
            }
            Self::UnknownMessageType(t) => (
                NotificationCode::MessageHeader,
                3, // Bad Message Type
                Bytes::copy_from_slice(&[*t]),
            ),
            Self::UnsupportedVersion { .. } => {
                let mut data = BytesMut::with_capacity(2);
                data.put_u16(4); // supported version
                (
                    NotificationCode::OpenMessage,
                    1, // Unsupported Version Number
                    data.freeze(),
                )
            }
            Self::InvalidKeepaliveLength { length } => (
                NotificationCode::MessageHeader,
                2, // Bad Message Length, carrying the Length field (RFC 4271 §6.1)
                Bytes::copy_from_slice(&length.to_be_bytes()),
            ),
            Self::Incomplete { .. } => (
                NotificationCode::MessageHeader,
                2, // Bad Message Length
                Bytes::new(),
            ),
            Self::MalformedField { message_type, .. } if *message_type == "UPDATE" => (
                NotificationCode::UpdateMessage,
                1, // Malformed Attribute List
                Bytes::new(),
            ),
            Self::UnsupportedOptionalParameter { .. } => (
                NotificationCode::OpenMessage,
                4, // Unsupported Optional Parameter
                Bytes::new(),
            ),
            Self::MalformedField { .. } | Self::MalformedOptionalParameter { .. } => {
                (NotificationCode::OpenMessage, 0, Bytes::new())
            }
            Self::UpdateLengthMismatch { .. } | Self::TruncatedAttributeHeader => (
                NotificationCode::UpdateMessage,
                1, // Malformed Attribute List
                Bytes::new(),
            ),
            Self::UpdateAttributeError { subcode, data, .. } => (
                NotificationCode::UpdateMessage,
                *subcode,
                Bytes::from(data.clone()),
            ),
            Self::ProhibitedAsSet { data, .. } => (
                NotificationCode::UpdateMessage,
                11, // Malformed AS_PATH
                Bytes::from(data.clone()),
            ),
            Self::MalformedSrv6ServiceTlv { data, .. } => (
                NotificationCode::UpdateMessage,
                5, // Attribute Length Error (strict decoding)
                Bytes::from(data.clone()),
            ),
            Self::InvalidNetworkField { data, .. } => (
                NotificationCode::UpdateMessage,
                10, // Invalid Network Field
                Bytes::from(data.clone()),
            ),
        }
    }
}

/// A fatal revised UPDATE decode error with attribute attribution when known.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("{error}")]
pub struct UpdateDecodeError {
    /// The original decode error, including unchanged NOTIFICATION data.
    pub error: DecodeError,
    /// Attribute type, or `None` for errors outside an attributable attribute.
    pub type_code: Option<u8>,
}

impl From<DecodeError> for UpdateDecodeError {
    fn from(error: DecodeError) -> Self {
        Self {
            error,
            type_code: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enhanced_route_refresh_length_error_displays_exact_bound() {
        let err = DecodeError::InvalidTypeLength {
            message_type: crate::header::MessageType::RouteRefresh,
            length: 24,
            expected: "23",
        };
        assert_eq!(
            err.to_string(),
            "invalid ROUTE-REFRESH length 24 (expected 23)"
        );
    }

    #[test]
    fn invalid_marker_maps_to_header_error() {
        let (code, subcode, _) = DecodeError::InvalidMarker.to_notification();
        assert_eq!(code, NotificationCode::MessageHeader);
        assert_eq!(subcode, 1);
    }

    #[test]
    fn invalid_length_maps_to_bad_message_length() {
        let err = DecodeError::InvalidLength { length: 5000 };
        let (code, subcode, data) = err.to_notification();
        assert_eq!(code, NotificationCode::MessageHeader);
        assert_eq!(subcode, 2);
        assert_eq!(data.as_ref(), &5000u16.to_be_bytes());
    }

    /// RFC 4271 §6.1: Bad Message Length carries the erroneous Length field.
    #[test]
    fn invalid_keepalive_length_carries_the_length() {
        let err = DecodeError::InvalidKeepaliveLength { length: 20 };
        let (code, subcode, data) = err.to_notification();
        assert_eq!(code, NotificationCode::MessageHeader);
        assert_eq!(subcode, 2);
        assert_eq!(data.as_ref(), &20u16.to_be_bytes());
    }

    #[test]
    fn unknown_type_maps_to_bad_message_type() {
        let err = DecodeError::UnknownMessageType(99);
        let (code, subcode, data) = err.to_notification();
        assert_eq!(code, NotificationCode::MessageHeader);
        assert_eq!(subcode, 3);
        assert_eq!(data.as_ref(), &[99]);
    }

    #[test]
    fn unsupported_version_maps_to_open_error() {
        let err = DecodeError::UnsupportedVersion { version: 3 };
        let (code, subcode, data) = err.to_notification();
        assert_eq!(code, NotificationCode::OpenMessage);
        assert_eq!(subcode, 1);
        assert_eq!(data.as_ref(), &4u16.to_be_bytes());
    }

    #[test]
    fn update_length_mismatch_maps_to_update_error() {
        let err = DecodeError::UpdateLengthMismatch {
            detail: "test".into(),
        };
        let (code, subcode, _) = err.to_notification();
        assert_eq!(code, NotificationCode::UpdateMessage);
        assert_eq!(subcode, 1);
    }

    #[test]
    fn update_malformed_field_maps_to_update_error() {
        let err = DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "invalid ORIGIN value 5".into(),
        };
        let (code, subcode, _) = err.to_notification();
        assert_eq!(code, NotificationCode::UpdateMessage);
        assert_eq!(subcode, 1);
    }

    #[test]
    fn update_attribute_error_maps_correctly() {
        let err = DecodeError::UpdateAttributeError {
            subcode: 6,
            data: vec![0x40, 0x01, 0x01, 0x05],
            detail: "invalid ORIGIN value 5".into(),
        };
        let (code, subcode, data) = err.to_notification();
        assert_eq!(code, NotificationCode::UpdateMessage);
        assert_eq!(subcode, 6);
        assert_eq!(data.as_ref(), &[0x40, 0x01, 0x01, 0x05]);
    }

    #[test]
    fn typed_update_causes_preserve_notification_codes_and_data() {
        assert_eq!(
            DecodeError::TruncatedAttributeHeader.to_notification(),
            (NotificationCode::UpdateMessage, 1, Bytes::new())
        );
        for segment_type in [1, 4] {
            let data = vec![0x40, 2, 6, segment_type, 1, 0, 0, 0xFD, 0xEA];
            assert_eq!(
                DecodeError::ProhibitedAsSet {
                    segment_type,
                    data: data.clone()
                }
                .to_notification(),
                (NotificationCode::UpdateMessage, 11, Bytes::from(data))
            );
        }
    }

    #[test]
    fn invalid_network_field_maps_to_subcode_10() {
        let err = DecodeError::InvalidNetworkField {
            detail: "NLRI prefix length 33 exceeds 32".into(),
            data: vec![33, 10, 0, 0, 0],
        };
        let (code, subcode, data) = err.to_notification();
        assert_eq!(code, NotificationCode::UpdateMessage);
        assert_eq!(subcode, 10);
        // Data includes the offending length byte + address bytes
        assert_eq!(data.as_ref(), &[33, 10, 0, 0, 0]);
    }

    #[test]
    fn open_malformed_field_maps_to_open_error() {
        let err = DecodeError::MalformedField {
            message_type: "OPEN",
            detail: "test".into(),
        };
        let (code, subcode, _) = err.to_notification();
        assert_eq!(code, NotificationCode::OpenMessage);
        assert_eq!(subcode, 0);
    }

    #[test]
    fn unsupported_optional_parameter_maps_to_open_error_subcode_four() {
        // Mutation-red: mapping this error through the generic OPEN branch
        // changes the subcode from RFC 4271 Unsupported Optional Parameter (4).
        let err = DecodeError::UnsupportedOptionalParameter { param_type: 99 };
        let (code, subcode, data) = err.to_notification();
        assert_eq!(code, NotificationCode::OpenMessage);
        assert_eq!(subcode, 4);
        assert!(data.is_empty());
    }

    #[test]
    fn incomplete_maps_to_header_bad_message_length() {
        let err = DecodeError::Incomplete {
            needed: 10,
            available: 3,
        };
        assert_eq!(
            err.to_notification(),
            (NotificationCode::MessageHeader, 2, Bytes::new())
        );
    }
}
