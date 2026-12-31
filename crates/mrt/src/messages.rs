//! Streaming reader for recorded BGP messages: MRT `BGP4MP` and `BGP4MP_ET`
//! records (RFC 6396 §4.4, RFC 8050 Add-Path subtypes).
//!
//! Only the MRT framing is interpreted here. An UPDATE is returned as the
//! bytes the peer sent, so the caller's own decoder judges it.
//!
//! Input is untrusted. One record is held at a time, at most 64 KiB of it,
//! and every length is checked before it is used. Damage ends the file with
//! an error that names the record: nothing after a bad length can be trusted.

use crate::reader::{MAX_RECORD_LEN, ReadError, malformed};
use bytes::Bytes;
use flate2::bufread::MultiGzDecoder;
use rustbgpd_wire::constants::{HEADER_LEN, MARKER, message_type};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const BGP4MP: u16 = 16;
const BGP4MP_ET: u16 = 17;
/// RFC 6396 §4.4.1 FSM state code.
const ESTABLISHED: u16 = 6;
/// Microseconds, two 4-byte AS numbers, interface, address family, two IPv6
/// addresses, and the largest BGP message.
const MAX_BGP4MP_LEN: usize = 4 + 8 + 4 + 32 + u16::MAX as usize;

/// What a record says about one peer's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedEvent {
    /// A received UPDATE, with its BGP header.
    Update {
        /// The complete message as received.
        message: Bytes,
        /// The session used 4-byte AS numbers.
        four_octet_as: bool,
        /// The UPDATE's NLRI carry Add-Path path IDs.
        add_path: bool,
    },
    /// A received ROUTE-REFRESH that begins or ends an enhanced route refresh
    /// (RFC 7313), with its BGP header. The end removes what the peer did not
    /// repeat.
    RefreshMarker {
        /// The complete message as received.
        message: Bytes,
        /// The record uses 4-byte AS numbers.
        four_octet_as: bool,
    },
    /// A received OPEN, with its BGP header: an earlier session is over and a
    /// new one starts.
    Open {
        /// The complete message as received.
        message: Bytes,
    },
    /// The session ended: a received NOTIFICATION, or a state change out of
    /// Established.
    SessionBoundary,
}

/// One relevant record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedMessage {
    /// Address of the peer that sent the message.
    pub peer_addr: IpAddr,
    /// The peer's AS number (`AS_TRANS` when a 2-byte record cannot hold it).
    pub peer_asn: u32,
    /// What the record reports.
    pub event: RecordedEvent,
}

/// Damage or an I/O failure, with the position of the record it was found in.
#[derive(Debug, thiserror::Error)]
#[error("record {record}: {source}")]
pub struct MessageReadError {
    /// 1-based record number.
    pub record: u64,
    /// The failure.
    pub source: ReadError,
}

/// Reads recorded messages from an MRT file, gzip-compressed or not.
pub struct MessageReader {
    input: Box<dyn BufRead>,
    offset: usize,
    records: u64,
    other_records: u64,
}

enum Step {
    Message(RecordedMessage),
    Other,
    End,
}

impl MessageReader {
    /// Open `path`.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of opening or first reading the file.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        Self::new(BufReader::new(File::open(path)?), None)
    }

    /// Construct a message reader over an in-memory buffered stream for fuzzing,
    /// capping the decoded (post-gunzip) input at `max_bytes`.
    #[cfg(feature = "fuzz-support")]
    #[doc(hidden)]
    pub fn from_buf_read(reader: impl BufRead + 'static, max_bytes: u64) -> std::io::Result<Self> {
        Self::new(reader, Some(max_bytes))
    }

    fn new(mut file: impl BufRead + 'static, max_bytes: Option<u64>) -> std::io::Result<Self> {
        // Collectors append gzip members, so read all of them.
        let gzip = file.fill_buf()?.starts_with(&[0x1f, 0x8b]);
        let input: Box<dyn BufRead> = match (gzip, max_bytes) {
            (true, Some(max_bytes)) => {
                Box::new(BufReader::new(MultiGzDecoder::new(file).take(max_bytes)))
            }
            (true, None) => Box::new(BufReader::new(MultiGzDecoder::new(file))),
            (false, Some(max_bytes)) => Box::new(BufReader::new(file.take(max_bytes))),
            (false, None) => Box::new(file),
        };
        Ok(Self {
            input,
            offset: 0,
            records: 0,
            other_records: 0,
        })
    }

    /// Records read so far, including the one last returned.
    #[must_use]
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Records skipped because they do not change the peer's routes:
    /// KEEPALIVEs, refresh requests, sent messages, table dumps, unknown
    /// types.
    #[must_use]
    pub fn other_records(&self) -> u64 {
        self.other_records
    }

    /// The next relevant record, or `None` at the end of a complete file.
    ///
    /// # Errors
    ///
    /// Returns [`MessageReadError`] when the file is truncated, damaged or
    /// unreadable. The reader must not be used afterwards.
    pub fn next_message(&mut self) -> Result<Option<RecordedMessage>, MessageReadError> {
        loop {
            match self.read_record() {
                Ok(Step::Message(message)) => return Ok(Some(message)),
                Ok(Step::Other) => self.other_records += 1,
                Ok(Step::End) => return Ok(None),
                Err(source) => {
                    return Err(MessageReadError {
                        record: self.records,
                        source,
                    });
                }
            }
        }
    }

    fn read_record(&mut self) -> Result<Step, ReadError> {
        self.records += 1;
        if self.input.fill_buf()?.is_empty() {
            self.records -= 1;
            return Ok(Step::End);
        }
        let start = self.offset;
        let header = self.take(12, "MRT record header")?;
        let kind = u16::from_be_bytes([header[4], header[5]]);
        let subtype = u16::from_be_bytes([header[6], header[7]]);
        let declared = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        let len = declared as usize;
        if len > MAX_RECORD_LEN {
            return Err(ReadError::RecordTooLarge {
                offset: start,
                len: declared,
            });
        }
        // 0/5 state changes, 1/4 messages, 8/9 Add-Path messages; the second
        // of each pair has 4-byte AS numbers. The rest are sent messages.
        if !matches!(kind, BGP4MP | BGP4MP_ET) || !matches!(subtype, 0 | 1 | 4 | 5 | 8 | 9) {
            let copied = std::io::copy(
                &mut (&mut self.input).take(u64::from(declared)),
                &mut std::io::sink(),
            )?;
            if copied != u64::from(declared) {
                return Err(self.truncated("MRT record payload"));
            }
            self.offset += len;
            return Ok(Step::Other);
        }
        if len > MAX_BGP4MP_LEN {
            return Err(malformed(
                start,
                format!("BGP4MP record declares {len} bytes"),
            ));
        }
        let mut body = Bytes::from(self.take(len, "BGP4MP record")?);
        let mut field = |count: usize| {
            if body.len() < count {
                Err(malformed(start, "BGP4MP record is too short"))
            } else {
                Ok(body.split_to(count))
            }
        };
        if kind == BGP4MP_ET {
            field(4)?;
        }
        let four_octet_as = matches!(subtype, 4 | 5 | 9);
        let as_len = if four_octet_as { 4 } else { 2 };
        let peer_asn = field(as_len)?
            .iter()
            .fold(0, |asn, byte| asn << 8 | u32::from(*byte));
        field(as_len + 2)?; // local AS, interface index
        let (address_len, afi) = match field(2)?[..] {
            [0, 1] => (4, 1),
            [0, 2] => (16, 2),
            _ => return Err(malformed(start, "unknown BGP4MP address family")),
        };
        let address = field(address_len)?;
        field(address_len)?; // local address
        let peer_addr = if afi == 1 {
            let octets: [u8; 4] = address[..].try_into().expect("four bytes taken");
            IpAddr::V4(Ipv4Addr::from(octets))
        } else {
            let octets: [u8; 16] = address[..].try_into().expect("sixteen bytes taken");
            IpAddr::V6(Ipv6Addr::from(octets))
        };
        let event = if matches!(subtype, 0 | 5) {
            let states = field(4)?;
            if !body.is_empty() {
                return Err(malformed(start, "state change record has extra bytes"));
            }
            let state = |at: usize| u16::from_be_bytes([states[at], states[at + 1]]);
            (state(0) == ESTABLISHED && state(2) != ESTABLISHED)
                .then_some(RecordedEvent::SessionBoundary)
        } else {
            // The record must hold exactly one whole BGP message.
            if body.len() < HEADER_LEN
                || body[..16] != MARKER
                || usize::from(u16::from_be_bytes([body[16], body[17]])) != body.len()
            {
                return Err(malformed(start, "record does not hold one BGP message"));
            }
            message_event(body, four_octet_as, matches!(subtype, 8 | 9))
        };
        Ok(event.map_or(Step::Other, |event| {
            Step::Message(RecordedMessage {
                peer_addr,
                peer_asn,
                event,
            })
        }))
    }

    fn take(&mut self, len: usize, context: &'static str) -> Result<Vec<u8>, ReadError> {
        let mut bytes = Vec::with_capacity(len);
        (&mut self.input).take(len as u64).read_to_end(&mut bytes)?;
        if bytes.len() < len {
            return Err(self.truncated(context));
        }
        self.offset += len;
        Ok(bytes)
    }

    fn truncated(&self, context: &'static str) -> ReadError {
        ReadError::Truncated {
            offset: self.offset,
            context,
        }
    }
}

/// What one whole received message means for the peer's routes.
fn message_event(message: Bytes, four_octet_as: bool, add_path: bool) -> Option<RecordedEvent> {
    match message[18] {
        message_type::UPDATE => Some(RecordedEvent::Update {
            message,
            four_octet_as,
            add_path,
        }),
        // Subtypes 1 and 2; 0 asks for our routes.
        message_type::ROUTE_REFRESH if matches!(message.get(21), Some(1 | 2)) => {
            Some(RecordedEvent::RefreshMarker {
                message,
                four_octet_as,
            })
        }
        message_type::OPEN => Some(RecordedEvent::Open { message }),
        message_type::NOTIFICATION => Some(RecordedEvent::SessionBoundary),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(HEADER_LEN + body.len()).unwrap();
        [&MARKER[..], &len.to_be_bytes(), &[kind], body].concat()
    }

    fn record(kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len()).unwrap();
        [
            &[0; 4][..],
            &kind.to_be_bytes(),
            &subtype.to_be_bytes(),
            &len.to_be_bytes(),
            body,
        ]
        .concat()
    }

    /// 4-byte AS peer 65002 at 10.0.0.2, then `tail`.
    fn as4(tail: &[u8]) -> Vec<u8> {
        [
            &65002u32.to_be_bytes()[..],
            &65001u32.to_be_bytes(),
            &[0, 0, 0, 1, 10, 0, 0, 2, 10, 0, 0, 1],
            tail,
        ]
        .concat()
    }

    fn update() -> Vec<u8> {
        message(message_type::UPDATE, &[0; 4])
    }

    fn read(file: Vec<u8>) -> (Vec<RecordedMessage>, u64, Option<MessageReadError>) {
        let mut reader = MessageReader::new(Cursor::new(file), None).unwrap();
        let mut messages = Vec::new();
        loop {
            match reader.next_message() {
                Ok(Some(message)) => messages.push(message),
                Ok(None) => return (messages, reader.other_records(), None),
                Err(error) => return (messages, reader.other_records(), Some(error)),
            }
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn reads_every_message_and_state_subtype() {
        let two_byte = [
            &[0xfd, 0xea, 0xfd, 0xe9, 0, 0, 0, 2][..],
            &Ipv6Addr::LOCALHOST.octets(),
            &Ipv6Addr::UNSPECIFIED.octets(),
            &update(),
        ]
        .concat();
        let marker = |subtype| message(message_type::ROUTE_REFRESH, &[0, 1, subtype, 1]);
        let two_byte_marker = [&two_byte[..40], &marker(2)].concat();
        let file = [
            record(16, 4, &as4(&update())),
            record(16, 9, &as4(&update())),
            record(16, 1, &two_byte),
            record(16, 8, &two_byte),
            record(17, 8, &[&[0, 0, 0, 7][..], &two_byte].concat()),
            record(17, 4, &[&[0, 0, 0, 7][..], &as4(&update())].concat()),
            record(16, 4, &as4(&message(message_type::OPEN, &[0; 10]))),
            record(16, 4, &as4(&message(message_type::NOTIFICATION, &[6, 2]))),
            record(16, 5, &as4(&[0, 6, 0, 1])),
            record(16, 4, &as4(&marker(1))),
            record(16, 1, &two_byte_marker),
            // Not of interest: a request for our routes, a KEEPALIVE, the way
            // up, a sent message, a table dump, an unknown subtype and an
            // unknown type.
            record(16, 4, &as4(&marker(0))),
            record(16, 4, &as4(&message(message_type::KEEPALIVE, &[]))),
            record(16, 5, &as4(&[0, 5, 0, 6])),
            record(16, 7, b"sent"),
            record(13, 1, b"dump"),
            record(16, 99, b"?"),
            record(999, 0, b""),
        ]
        .concat();
        let (messages, other, error) = read(file);
        assert!(error.is_none(), "{error:?}");
        assert_eq!(other, 7);
        let v4: IpAddr = "10.0.0.2".parse().unwrap();
        let event = |four_octet_as, add_path| RecordedEvent::Update {
            message: update().into(),
            four_octet_as,
            add_path,
        };
        let expected = [
            (v4, event(true, false)),
            (v4, event(true, true)),
            ("::1".parse().unwrap(), event(false, false)),
            ("::1".parse().unwrap(), event(false, true)),
            ("::1".parse().unwrap(), event(false, true)),
            (v4, event(true, false)),
            (
                v4,
                RecordedEvent::Open {
                    message: message(message_type::OPEN, &[0; 10]).into(),
                },
            ),
            (v4, RecordedEvent::SessionBoundary),
            (v4, RecordedEvent::SessionBoundary),
            (
                v4,
                RecordedEvent::RefreshMarker {
                    message: marker(1).into(),
                    four_octet_as: true,
                },
            ),
            (
                "::1".parse().unwrap(),
                RecordedEvent::RefreshMarker {
                    message: marker(2).into(),
                    four_octet_as: false,
                },
            ),
        ];
        assert_eq!(messages.len(), expected.len());
        for (message, (peer_addr, event)) in messages.iter().zip(expected) {
            assert_eq!((message.peer_addr, &message.event), (peer_addr, &event));
            assert_eq!(message.peer_asn, 65002);
        }
    }

    /// Every cut of a two-record file inside the second record is an error
    /// naming record 2, compressed or not.
    #[test]
    fn truncation_is_an_error_at_every_byte() {
        let one = record(16, 4, &as4(&update()));
        let two = [&one[..], &one].concat();
        for cut in one.len() + 1..two.len() {
            for file in [two[..cut].to_vec(), gzip(&two[..cut])] {
                let (messages, _, error) = read(file);
                let error = error.unwrap_or_else(|| panic!("cut at {cut} read as complete"));
                assert_eq!((messages.len(), error.record), (1, 2), "cut at {cut}");
                assert!(matches!(error.source, ReadError::Truncated { .. }));
            }
        }
        let compressed = gzip(&two);
        for cut in 2..compressed.len() {
            assert!(read(compressed[..cut].to_vec()).2.is_some(), "cut at {cut}");
        }
        // A skipped record must be whole too.
        let skipped = record(13, 1, b"dump");
        assert_eq!(read(skipped[..14].to_vec()).2.unwrap().record, 1);
    }

    #[test]
    fn damaged_records_are_errors_with_the_record_number() {
        let good = record(16, 4, &as4(&update()));
        let mut too_long = record(16, 4, b"");
        too_long[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut wrong_marker = as4(&update());
        wrong_marker[20] = 0;
        let mut wrong_family = as4(&update());
        wrong_family[11] = 3;
        for (name, bad) in [
            ("declares 4 GiB", too_long),
            (
                "too large for BGP4MP",
                record(16, 4, &vec![0; MAX_BGP4MP_LEN + 1]),
            ),
            ("no body", record(16, 4, b"")),
            ("short header", record(16, 4, &as4(b"")[..9])),
            ("no message", record(16, 4, &as4(b""))),
            (
                "extra bytes",
                record(16, 4, &as4(&[update(), vec![0]].concat())),
            ),
            (
                "two messages",
                record(16, 4, &as4(&[update(), update()].concat())),
            ),
            ("marker", record(16, 4, &wrong_marker)),
            ("family", record(16, 4, &wrong_family)),
            ("state change", record(16, 5, &as4(&[0, 6, 0]))),
        ] {
            let (messages, _, error) = read([&good[..], &bad, &good].concat());
            let error = error.unwrap_or_else(|| panic!("{name}: accepted"));
            assert_eq!((messages.len(), error.record), (1, 2), "{name}");
            assert!(error.to_string().starts_with("record 2: "), "{error}");
        }
    }

    #[test]
    fn reads_all_members_of_a_concatenated_gzip() {
        let one = record(16, 4, &as4(&update()));
        let (messages, _, error) = read([gzip(&one), gzip(&one)].concat());
        assert!(error.is_none(), "{error:?}");
        assert_eq!(messages.len(), 2);
    }

    #[test]
    fn state_change_record_with_extra_bytes_is_damaged() {
        let good = record(16, 4, &as4(&update()));
        let bad = record(16, 5, &as4(&[0, 6, 0, 1, 0xFF]));
        let (messages, other, error) = read([&good[..], &bad].concat());
        let error = error.expect("state change with extra bytes must error");
        assert_eq!((messages.len(), other, error.record), (1, 0, 2));
        assert!(matches!(error.source, ReadError::Malformed { .. }));
        assert!(
            error
                .source
                .to_string()
                .contains("state change record has extra bytes"),
            "{error}"
        );
    }
}
