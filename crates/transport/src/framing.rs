//! Length-delimited BGP message framing over TCP byte streams.

use bytes::{Bytes, BytesMut};
use rustbgpd_wire::constants::MAX_MESSAGE_LEN;
use rustbgpd_wire::{DecodeError, Message, decode_message, peek_message_length};

/// Length-delimited read buffer for BGP messages.
///
/// Accumulates bytes from TCP reads and extracts complete BGP messages
/// using [`peek_message_length`] for framing and [`decode_message`] for
/// parsing.
pub struct ReadBuffer {
    pub(crate) buf: BytesMut,
    max_message_len: u16,
}

impl ReadBuffer {
    /// Create a new read buffer with capacity for one standard-size BGP message.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(MAX_MESSAGE_LEN.into()),
            max_message_len: MAX_MESSAGE_LEN,
        }
    }

    /// Update the maximum message length (e.g., after Extended Messages negotiation).
    ///
    /// The backing buffer grows on demand as bytes arrive; raising the limit
    /// does not eagerly allocate space for a maximum-size message.
    pub fn set_max_message_len(&mut self, len: u16) {
        self.max_message_len = len;
    }

    /// The maximum message length frames are checked against.
    pub(crate) fn max_message_len(&self) -> u16 {
        self.max_message_len
    }

    /// Try to extract and decode one complete BGP message from the buffer.
    ///
    /// Returns `Ok(None)` if the buffer doesn't yet contain a complete
    /// message. On success, the consumed bytes are removed from the buffer.
    /// The returned tuple contains the decoded message and the raw PDU bytes
    /// (including the 19-byte BGP header), needed for BMP Route Monitoring.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the header is malformed or the message
    /// body fails validation.
    pub fn try_decode(&mut self) -> Result<Option<(Message, Bytes)>, DecodeError> {
        let Some(raw) = self.try_frame()? else {
            return Ok(None);
        };
        let msg = self.decode_frame(raw.clone())?;
        Ok(Some((msg, raw)))
    }

    /// Retain the complete PDU before body decoding for session-specific errors.
    pub(crate) fn try_frame(&mut self) -> Result<Option<Bytes>, DecodeError> {
        let len = match peek_message_length(&self.buf, self.max_message_len)? {
            Some(len) => usize::from(len),
            None => return Ok(None),
        };

        if self.buf.len() < len {
            return Ok(None);
        }

        Ok(Some(self.buf.split_to(len).freeze()))
    }

    pub(crate) fn decode_frame(&self, mut frame: Bytes) -> Result<Message, DecodeError> {
        decode_message(&mut frame, self.max_message_len)
    }

    /// True when the buffer holds at least one complete BGP frame —
    /// i.e. resuming [`Self::try_decode`] would make progress instead
    /// of returning `Ok(None)` and waiting for more bytes.
    ///
    /// Completeness is the only question answered here; full validation
    /// stays with the decode path. A malformed header (bad marker,
    /// out-of-range length, unknown type) therefore counts as
    /// "complete": processing it resolves the buffer through the
    /// codec's NOTIFICATION path rather than stalling on more input.
    #[must_use]
    pub fn has_complete_frame(&self) -> bool {
        match peek_message_length(&self.buf, self.max_message_len) {
            Ok(Some(len)) => self.buf.len() >= usize::from(len),
            // Fewer than 19 header bytes — nothing decodable yet.
            Ok(None) => false,
            // Malformed header: try_decode will surface the error
            // immediately, so processing can make progress.
            Err(_) => true,
        }
    }

    /// The type octet of the next buffered message, once its header is in.
    pub(crate) fn next_frame_type(&self) -> Option<u8> {
        self.buf.get(18).copied()
    }

    /// Clear all buffered data (e.g., after TCP disconnect).
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Drop buffered data and release any grown backing allocation.
    ///
    /// This is a cold transport-lifecycle operation: callers must first drop
    /// the TCP read half so no active read can race the replacement. The
    /// negotiated framing limit is deliberately preserved; the FSM owns its
    /// per-session reset independently.
    pub(crate) fn reset_storage(&mut self) {
        self.buf = BytesMut::with_capacity(MAX_MESSAGE_LEN.into());
    }

    /// Append raw TCP stream bytes into the read buffer for fuzzing.
    #[cfg(feature = "fuzz-support")]
    #[doc(hidden)]
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Current buffered byte length for fuzzing invariants.
    #[cfg(feature = "fuzz-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Current backing allocation capacity for fuzzing memory bounds.
    #[cfg(feature = "fuzz-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn buffered_capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Current maximum frame length ceiling for fuzzing invariants.
    #[cfg(feature = "fuzz-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn max_message_len_value(&self) -> u16 {
        self.max_message_len()
    }

    /// Type octet of the next buffered frame for fuzzing invariants.
    #[cfg(feature = "fuzz-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn next_frame_type_value(&self) -> Option<u8> {
        self.next_frame_type()
    }

    /// Release grown backing storage while keeping the length limit.
    #[cfg(feature = "fuzz-support")]
    #[doc(hidden)]
    pub fn reset_storage_for_fuzz(&mut self) {
        self.reset_storage();
    }
}

impl Default for ReadBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use bytes::BufMut;
    use rustbgpd_wire::constants::HEADER_LEN;
    use rustbgpd_wire::{
        EXTENDED_MAX_MESSAGE_LEN, Message, NotificationCode, NotificationMessage, encode_message,
        encode_message_with_limit,
    };

    use super::*;

    #[test]
    fn empty_buffer_returns_none() {
        let mut rb = ReadBuffer::new();
        assert!(rb.try_decode().unwrap().is_none());
    }

    #[test]
    fn partial_header_returns_none() {
        let mut rb = ReadBuffer::new();
        rb.buf.put_slice(&[0xFF; 10]); // less than 19-byte header
        assert!(rb.try_decode().unwrap().is_none());
    }

    #[test]
    fn complete_keepalive_decodes() {
        let mut rb = ReadBuffer::new();
        let encoded = encode_message(&Message::Keepalive).unwrap();
        rb.buf.put_slice(&encoded);

        let (msg, raw) = rb.try_decode().unwrap().unwrap();
        assert_eq!(msg, Message::Keepalive);
        assert_eq!(&raw[..], &encoded[..]);
        assert!(rb.buf.is_empty());
    }

    #[test]
    fn two_messages_back_to_back() {
        let mut rb = ReadBuffer::new();
        let ka1 = encode_message(&Message::Keepalive).unwrap();
        let ka2 = encode_message(&Message::Keepalive).unwrap();
        rb.buf.put_slice(&ka1);
        rb.buf.put_slice(&ka2);

        assert_eq!(rb.try_decode().unwrap().unwrap().0, Message::Keepalive);
        assert_eq!(rb.try_decode().unwrap().unwrap().0, Message::Keepalive);
        assert!(rb.try_decode().unwrap().is_none());
    }

    #[test]
    fn partial_message_body_returns_none() {
        let mut rb = ReadBuffer::new();
        let encoded = encode_message(&Message::Keepalive).unwrap();
        // Put only part of the message (header says 19 bytes, give 18)
        rb.buf.put_slice(&encoded[..18]);

        assert!(rb.try_decode().unwrap().is_none());
    }

    #[test]
    fn invalid_marker_returns_error() {
        let mut rb = ReadBuffer::new();
        rb.buf.put_slice(&[0x00; 19]); // invalid marker
        assert!(rb.try_decode().is_err());
    }

    #[test]
    fn rfc_rule_complete_header_still_waits_for_the_last_body_octet() {
        let mut rb = ReadBuffer::new();
        let message = Message::Notification(NotificationMessage::new(
            NotificationCode::Cease,
            2,
            Bytes::from_static(&[1, b'x']),
        ));
        let encoded = encode_message(&message).unwrap();
        rb.buf.put_slice(&encoded[..HEADER_LEN]);
        assert!(rb.try_decode().unwrap().is_none());
        rb.buf.put_slice(&encoded[HEADER_LEN..encoded.len() - 1]);
        assert!(rb.try_decode().unwrap().is_none());
        rb.buf.put_u8(encoded[encoded.len() - 1]);
        let (decoded, raw) = rb.try_decode().unwrap().unwrap();
        assert_eq!(decoded, message);
        assert_eq!(raw, encoded);
    }

    #[test]
    fn message_split_across_extends() {
        let mut rb = ReadBuffer::new();
        let encoded = encode_message(&Message::Keepalive).unwrap();

        // First chunk: partial
        rb.buf.put_slice(&encoded[..10]);
        assert!(rb.try_decode().unwrap().is_none());

        // Second chunk: rest of message
        rb.buf.put_slice(&encoded[10..]);
        assert_eq!(rb.try_decode().unwrap().unwrap().0, Message::Keepalive);
    }

    #[test]
    fn extended_limit_does_not_eagerly_grow_buffer() {
        let mut rb = ReadBuffer::new();
        let initial_capacity = rb.buf.capacity();
        assert_eq!(initial_capacity, usize::from(MAX_MESSAGE_LEN));

        rb.set_max_message_len(EXTENDED_MAX_MESSAGE_LEN);

        assert_eq!(rb.max_message_len, EXTENDED_MAX_MESSAGE_LEN);
        assert_eq!(rb.buf.capacity(), initial_capacity);
    }

    #[test]
    fn maximum_extended_message_grows_and_decodes_byte_exactly() {
        let message = Message::Notification(NotificationMessage::new(
            NotificationCode::Cease,
            2,
            Bytes::from(vec![
                0xab;
                usize::from(EXTENDED_MAX_MESSAGE_LEN) - HEADER_LEN - 2
            ]),
        ));
        let encoded = encode_message_with_limit(&message, EXTENDED_MAX_MESSAGE_LEN).unwrap();
        assert_eq!(encoded.len(), usize::from(EXTENDED_MAX_MESSAGE_LEN));

        let mut rb = ReadBuffer::new();
        rb.set_max_message_len(EXTENDED_MAX_MESSAGE_LEN);
        let initial_capacity = rb.buf.capacity();
        rb.buf.extend_from_slice(&encoded);
        assert!(rb.buf.capacity() > initial_capacity);

        let (decoded, raw) = rb.try_decode().unwrap().unwrap();
        assert_eq!(decoded, message);
        assert_eq!(raw.as_ref(), encoded.as_ref());
        assert!(rb.buf.is_empty());
    }

    /// A bad header never becomes a longer valid one. Waiting for more bytes
    /// would delay the NOTIFICATION until the hold timer.
    #[test]
    fn a_malformed_header_counts_as_a_complete_frame() {
        let mut rb = ReadBuffer::new();
        rb.buf.put_slice(&[0x00; 19]);
        assert!(rb.has_complete_frame());
        assert!(rb.try_decode().is_err());
    }

    #[test]
    fn clear_empties_buffer() {
        let mut rb = ReadBuffer::new();
        rb.buf.put_slice(&[0xFF; 100]);
        rb.clear();
        assert!(rb.buf.is_empty());
    }

    #[test]
    fn cold_reset_releases_extended_capacity_and_preserves_limit() {
        let mut rb = ReadBuffer::new();
        rb.set_max_message_len(EXTENDED_MAX_MESSAGE_LEN);
        rb.buf.resize(usize::from(EXTENDED_MAX_MESSAGE_LEN), 0xab);
        let grown_capacity = rb.buf.capacity();
        assert!(
            grown_capacity >= usize::from(EXTENDED_MAX_MESSAGE_LEN),
            "extended framing must grow to at least the wire ceiling"
        );

        rb.reset_storage();

        assert!(rb.buf.is_empty());
        assert_eq!(rb.buf.capacity(), usize::from(MAX_MESSAGE_LEN));
        assert_eq!(rb.max_message_len, EXTENDED_MAX_MESSAGE_LEN);
        assert!(
            grown_capacity - rb.buf.capacity()
                >= usize::from(EXTENDED_MAX_MESSAGE_LEN - MAX_MESSAGE_LEN),
            "cold reset must release at least the logical extended-message delta"
        );
    }
}
