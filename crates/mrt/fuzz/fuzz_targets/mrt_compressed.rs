#![no_main]
//! Fuzz compressed MRT inputs (gzip single-member snapshots, multi-member gzip
//! BGP4MP recordings, unpacked-size bounds, and bzip2/unknown magic refusal).
//!
//! Oracles:
//! 1. Unpacked size limit: `decompress_if_gzip_with_limit(data, cap)` never
//!    returns more than `cap` bytes, returns `Err(DecompressedTooLarge)` when
//!    independent gunzip exceeds `cap`, returns `Err(Gzip)` on corrupt gzip,
//!    and returns `Ok(Cow::Borrowed(data))` for non-gzip bytes (including
//!    `BZh` bzip2 magic).
//! 2. Exact boundary & round-trip parity: compressing arbitrary MRT bytes with
//!    gzip unpacks byte-for-byte under `len`, fails with `DecompressedTooLarge`
//!    under `len - 1`, and yields the exact same `SnapshotReader` peer and RIB
//!    entry counts as the uncompressed input.
//! 3. Multi-member gzip parity: splitting MRT bytes across two concatenated
//!    gzip members produces the exact same `MessageReader` events, record
//!    counts, and error status as the uncompressed bytes.

use std::borrow::Cow;
use std::io::{Cursor, Read as _, Write as _};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use libfuzzer_sys::fuzz_target;
use rustbgpd_mrt::reader::decompress_if_gzip_with_limit;
use rustbgpd_mrt::{MessageReader, ReadError, RecordedEvent, SnapshotReader};

const MAX_INPUT_BYTES: usize = 65_536;
const MAX_RAW_MESSAGE_RECORDS: usize = 4_096;
/// Cap decoded (post-gunzip) bytes so a small gzip input cannot make one
/// `next_message` call walk millions of irrelevant records.
const MAX_DECODED_MESSAGE_BYTES: u64 = 256 * 1024;

fn check_raw_decompression(payload: &[u8], cap: u64) {
    let is_gzip = payload.len() >= 2 && payload[..2] == [0x1f, 0x8b];
    let result = decompress_if_gzip_with_limit(payload, cap);

    if !is_gzip {
        match result {
            Ok(Cow::Borrowed(slice)) => assert_eq!(slice, payload),
            other => panic!("non-gzip input did not pass through borrowed: {other:?}"),
        }
        // Bzip2 magic (`BZh`) or non-gzip garbage must never panic readers.
        if let Ok(mut reader) = SnapshotReader::new(payload) {
            while reader.next().is_some() {}
        }
        return;
    }

    // Independent second-way gunzip with the exact same cap + 1 probe.
    let mut ref_out = Vec::new();
    let ref_res = GzDecoder::new(payload)
        .take(cap.saturating_add(1))
        .read_to_end(&mut ref_out);
    match ref_res {
        Ok(_) if u64::try_from(ref_out.len()).is_ok_and(|n| n > cap) => {
            assert!(
                matches!(result, Err(ReadError::DecompressedTooLarge)),
                "expected DecompressedTooLarge for cap={cap}, got {result:?}"
            );
        }
        Ok(_) => match result {
            Ok(Cow::Owned(actual)) => {
                assert!(
                    u64::try_from(actual.len()).is_ok_and(|n| n <= cap),
                    "decompressed output {} exceeded cap {cap}",
                    actual.len()
                );
                assert_eq!(
                    actual, ref_out,
                    "decompressed bytes disagreed with reference"
                );
                if let Ok(mut reader) = SnapshotReader::new(&actual) {
                    while reader.next().is_some() {}
                }
            }
            other => panic!("expected Ok(Owned) for valid bounded gzip, got {other:?}"),
        },
        Err(_) => {
            assert!(
                matches!(result, Err(ReadError::Gzip(_))),
                "expected ReadError::Gzip on corrupt gzip, got {result:?}"
            );
        }
    }
}

fn snapshot_summary(bytes: &[u8]) -> Result<(usize, usize), String> {
    let mut reader = SnapshotReader::new(bytes).map_err(|e| e.to_string())?;
    let peers = reader.peers().len();
    let mut entries = 0usize;
    for item in reader.by_ref() {
        match item {
            Ok(_) => entries += 1,
            Err(e) => return Err(format!("entry {entries}: {e}")),
        }
    }
    Ok((peers, entries))
}

fn check_snapshot_gzip_roundtrip(raw: &[u8]) {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw).expect("gzip encode");
    let gz = enc.finish().expect("gzip finish");

    let exact_cap = raw.len() as u64;
    let unpacked = decompress_if_gzip_with_limit(&gz, exact_cap)
        .expect("gzip roundtrip at exact cap must succeed");
    assert_eq!(unpacked.as_ref(), raw, "gzip roundtrip altered bytes");

    if !raw.is_empty() {
        let too_tight = decompress_if_gzip_with_limit(&gz, (raw.len() - 1) as u64);
        assert!(
            matches!(too_tight, Err(ReadError::DecompressedTooLarge)),
            "cap = len - 1 must return DecompressedTooLarge, got {too_tight:?}"
        );
    }

    assert_eq!(
        snapshot_summary(&unpacked),
        snapshot_summary(raw),
        "gzip-unpacked SnapshotReader diverged from raw bytes"
    );
}

#[derive(Debug, PartialEq, Eq)]
struct RecordedRow {
    peer_addr: std::net::IpAddr,
    peer_asn: u32,
    tag: u8,
    bytes: Vec<u8>,
}

fn drain_messages(
    bytes: Vec<u8>,
    max_records: usize,
) -> (Vec<RecordedRow>, u64, u64, Option<String>) {
    let Ok(mut reader) =
        MessageReader::from_buf_read(Cursor::new(bytes), MAX_DECODED_MESSAGE_BYTES)
    else {
        return (Vec::new(), 0, 0, Some("open failed".to_string()));
    };
    let mut rows = Vec::new();
    let mut err_msg = None;
    for _ in 0..max_records {
        match reader.next_message() {
            Ok(Some(msg)) => {
                let (tag, payload) = match msg.event {
                    RecordedEvent::Update { message, .. } => (1, message.to_vec()),
                    RecordedEvent::RefreshMarker { message, .. } => (2, message.to_vec()),
                    RecordedEvent::Open { message } => (3, message.to_vec()),
                    RecordedEvent::SessionBoundary => (4, Vec::new()),
                };
                rows.push(RecordedRow {
                    peer_addr: msg.peer_addr,
                    peer_asn: msg.peer_asn,
                    tag,
                    bytes: payload,
                });
            }
            Ok(None) => break,
            Err(err) => {
                err_msg = Some(format!("rec={}:{}", err.record, err.source));
                break;
            }
        }
    }
    (rows, reader.records(), reader.other_records(), err_msg)
}

fn check_multimember_message_parity(raw: &[u8], split_hint: u8) {
    // MessageReader auto-detects gzip magic on the input stream; double-gzipping
    // already-gzipped bytes is not equivalent to a single decompression pass.
    if raw.starts_with(&[0x1f, 0x8b]) {
        return;
    }
    let split = if raw.is_empty() {
        0
    } else {
        usize::from(split_hint) % (raw.len() + 1)
    };
    let mut multi_gz = Vec::new();
    {
        let mut enc1 = GzEncoder::new(&mut multi_gz, Compression::fast());
        enc1.write_all(&raw[..split]).expect("member 1");
        enc1.finish().expect("finish member 1");
    }
    {
        let mut enc2 = GzEncoder::new(&mut multi_gz, Compression::fast());
        enc2.write_all(&raw[split..]).expect("member 2");
        enc2.finish().expect("finish member 2");
    }

    let plain = drain_messages(raw.to_vec(), MAX_RAW_MESSAGE_RECORDS);
    let gz = drain_messages(multi_gz, MAX_RAW_MESSAGE_RECORDS);
    assert_eq!(
        gz, plain,
        "multi-member gzip MessageReader diverged from uncompressed MRT (split={split})"
    );
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let (cap_hint, payload) = match rest.split_first() {
        Some((&b, tail)) => (b, tail),
        None => (0, rest),
    };
    // Vary cap between 0 and 131,072 bytes so both tight and generous limits are tested.
    let cap = match selector & 3 {
        0 => u64::from(cap_hint),
        1 => u64::from(cap_hint) * 64,
        2 => 65_536,
        _ => 131_072,
    };

    match (selector >> 2) % 4 {
        0 => {
            check_raw_decompression(payload, cap);
        }
        1 => {
            check_snapshot_gzip_roundtrip(payload);
        }
        2 => {
            check_multimember_message_parity(payload, cap_hint);
        }
        _ => {
            check_raw_decompression(payload, cap);
            // Also exercise MessageReader directly on raw gzip / bzip2 / malformed streams.
            let _ = drain_messages(payload.to_vec(), 256);
        }
    }
});
