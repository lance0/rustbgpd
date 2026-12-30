#![no_main]
//! Fuzz `ReadBuffer` BGP message framing over arbitrary chunk splits and coalesced
//! streams.
//!
//! Oracle: feeding the same TCP stream in arbitrary pieces (fuzzer-chosen split
//! schedule and small fixed strides) produces the exact same sequence of
//! `(Message, raw_pdu)` frames, the same first `DecodeError`, and the same
//! remaining buffered tail as feeding the entire stream in one read. Also checks
//! `has_complete_frame`, `next_frame_type`, raw PDU header length consistency,
//! and `reset_storage` capacity reclamation.

use libfuzzer_sys::fuzz_target;
use rustbgpd_transport::framing::ReadBuffer;
use rustbgpd_wire::constants::{EXTENDED_MAX_MESSAGE_LEN, HEADER_LEN, MAX_MESSAGE_LEN};
use rustbgpd_wire::{DecodeError, Message, peek_message_length};

const MAX_INPUT_BYTES: usize = 65_536;

#[derive(Debug, PartialEq)]
struct DrainOutcome {
    frames: Vec<(Message, Vec<u8>)>,
    error: Option<DecodeError>,
    remaining_len: usize,
}

fn drain_buffer(
    buf: &mut ReadBuffer,
    frames: &mut Vec<(Message, Vec<u8>)>,
) -> Option<DecodeError> {
    loop {
        let complete = buf.has_complete_frame();
        if buf.buffered_len() < HEADER_LEN {
            assert!(
                !complete,
                "fewer than {HEADER_LEN} buffered bytes cannot be a complete frame"
            );
            assert_eq!(buf.next_frame_type_value(), None);
        }
        match buf.try_decode() {
            Ok(Some((msg, raw))) => {
                assert!(
                    complete,
                    "try_decode returned a frame when has_complete_frame was false"
                );
                assert!(raw.len() >= HEADER_LEN, "raw frame shorter than BGP header");
                let header_len = usize::from(u16::from_be_bytes([raw[16], raw[17]]));
                assert_eq!(
                    raw.len(),
                    header_len,
                    "framed PDU length disagrees with BGP header length"
                );
                frames.push((msg, raw.to_vec()));
            }
            Ok(None) => {
                assert!(
                    !complete,
                    "try_decode returned None when has_complete_frame was true"
                );
                return None;
            }
            Err(err) => {
                assert!(
                    complete,
                    "try_decode returned Err({err:?}) when has_complete_frame was false"
                );
                return Some(err);
            }
        }
    }
}

fn run_whole(stream: &[u8], max_len: u16) -> DrainOutcome {
    let mut buf = ReadBuffer::new();
    buf.set_max_message_len(max_len);
    assert_eq!(buf.max_message_len_value(), max_len);
    assert!(
        buf.buffered_capacity() <= usize::from(MAX_MESSAGE_LEN) * 2,
        "set_max_message_len eagerly grew backing storage to {}",
        buf.buffered_capacity()
    );
    buf.extend_from_slice(stream);
    let mut frames = Vec::new();
    let error = drain_buffer(&mut buf, &mut frames);
    let remaining_len = buf.buffered_len();
    if error.is_none() {
        assert!(
            remaining_len < usize::from(max_len),
            "undecoded tail {remaining_len} reached max_len {max_len}"
        );
        if remaining_len >= HEADER_LEN {
            // Remaining bytes must be an incomplete valid header (not an error or complete frame).
            let peek = peek_message_length(&stream[stream.len() - remaining_len..], max_len)
                .expect("tail after clean drain must not have a header error");
            if let Some(len) = peek {
                assert!(remaining_len < usize::from(len));
            }
        }
    }
    buf.reset_storage_for_fuzz();
    assert_eq!(buf.buffered_len(), 0);
    assert_eq!(buf.max_message_len_value(), max_len);
    assert!(
        buf.buffered_capacity() <= usize::from(MAX_MESSAGE_LEN) * 2,
        "reset_storage did not release grown capacity: {}",
        buf.buffered_capacity()
    );
    DrainOutcome {
        frames,
        error,
        remaining_len,
    }
}

fn run_chunked(stream: &[u8], max_len: u16, chunks: &[usize]) -> DrainOutcome {
    let mut buf = ReadBuffer::new();
    buf.set_max_message_len(max_len);
    let mut frames = Vec::new();
    let mut offset = 0usize;
    let mut chunk_idx = 0usize;
    while offset < stream.len() {
        let step = if chunk_idx < chunks.len() {
            chunks[chunk_idx].max(1)
        } else {
            stream.len() - offset
        };
        chunk_idx += 1;
        let end = (offset + step).min(stream.len());
        buf.extend_from_slice(&stream[offset..end]);
        offset = end;
        if let Some(err) = drain_buffer(&mut buf, &mut frames) {
            // A stream stops at the first error in the real session. Append the
            // unconsumed suffix length only to mirror whole-read comparison on
            // the frames decoded before the error and the error itself.
            return DrainOutcome {
                frames,
                error: Some(err),
                remaining_len: buf.buffered_len() + (stream.len() - offset),
            };
        }
    }
    DrainOutcome {
        frames,
        error: None,
        remaining_len: buf.buffered_len(),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > MAX_INPUT_BYTES {
        return;
    }
    let flags = data[0];
    let max_len = if flags & 1 != 0 {
        EXTENDED_MAX_MESSAGE_LEN
    } else {
        MAX_MESSAGE_LEN
    };
    let n_splits = usize::from((flags >> 1) & 0x0f);
    if data.len() <= 1 + n_splits {
        return;
    }
    let split_bytes = &data[1..1 + n_splits];
    let stream = &data[1 + n_splits..];

    let whole = run_whole(stream, max_len);

    // 1. Fuzzer-controlled arbitrary chunk boundaries.
    let fuzzer_chunks: Vec<usize> = split_bytes.iter().map(|&b| usize::from(b).max(1)).collect();
    let chunked = run_chunked(stream, max_len, &fuzzer_chunks);
    assert_eq!(
        chunked.frames, whole.frames,
        "arbitrary chunk splits changed decoded frames (max_len={max_len}, splits={fuzzer_chunks:?})"
    );
    assert_eq!(
        chunked.error, whole.error,
        "arbitrary chunk splits changed first error (max_len={max_len}, splits={fuzzer_chunks:?})"
    );
    if whole.error.is_none() {
        assert_eq!(
            chunked.remaining_len, whole.remaining_len,
            "arbitrary chunk splits changed remaining tail"
        );
    }

    // 2. Fine-grained stride: 1-byte chunks for small streams, 19-byte (header
    // boundary) + 7-byte odd chunks for larger streams.
    let stride_chunks: Vec<usize> = if stream.len() <= 256 {
        vec![1; stream.len()]
    } else {
        let pattern = [1, 18, 1, 7, 19, 3, 64, 5];
        (0..64).map(|i| pattern[i % pattern.len()]).collect()
    };
    let strided = run_chunked(stream, max_len, &stride_chunks);
    assert_eq!(
        strided.frames, whole.frames,
        "fine-grained stride changed decoded frames"
    );
    assert_eq!(
        strided.error, whole.error,
        "fine-grained stride changed first error"
    );
    if whole.error.is_none() {
        assert_eq!(strided.remaining_len, whole.remaining_len);
    }
});
