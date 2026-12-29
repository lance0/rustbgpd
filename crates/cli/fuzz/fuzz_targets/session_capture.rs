#![no_main]
//! Drive `rbgp diff snapshot from-bgp` on captured reflector sessions.
//!
//! An input that starts with a digit is the text of a capture file. Any other
//! input is a session: options, a segment size, and the UPDATE bodies that the
//! reflector sends after a valid handshake, each behind a two-byte length. The
//! harness writes the TCP rows, so that mutations reach the UPDATE handling.
//!
//! A complete session must give a snapshot that `rbgp diff snapshots` reads
//! back in full, no matter how TCP divided it. Sending every UPDATE twice
//! changes nothing, and withdrawing every listed route leaves none.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use libfuzzer_sys::fuzz_target;
use rustbgpctl::ribdiff_snapshot::{CaptureFamily, parse_snapshot};
use rustbgpctl::ribsnap_bmp::convert_session;
use serde_json::Value;

/// Every route repeats the attributes of its UPDATE in the snapshot, so the
/// output grows with the square of the input.
const MAX_INPUT: usize = 6_144;
const CLIENT: &str = "192.0.2.30";
const REFLECTOR: &str = "192.0.2.1";
const FAMILIES: [(CaptureFamily, [u8; 3]); 3] = [
    (CaptureFamily::Vpnv4, [0, 1, 128]),
    (CaptureFamily::Vpnv6, [0, 2, 128]),
    (CaptureFamily::Evpn, [0, 25, 70]),
];
const REFLECTOR_SEED: &[u8] = include_bytes!("../seeds/session_capture/reflector.tsv");

fn convert(capture: &str, family: CaptureFamily) -> Result<String, String> {
    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30));
    convert_session(capture.as_bytes(), client, family, 7)
}

/// The route records, after the comparison reader has accepted all of them.
fn routes(snapshot: &str, family: CaptureFamily) -> Vec<Value> {
    let routes: Vec<Value> = snapshot
        .lines()
        .map(|line| serde_json::from_str(line).expect("snapshot line is JSON"))
        .filter(|record: &Value| record["record"] == "route")
        .collect();
    let read = parse_snapshot(
        snapshot.as_bytes(),
        Path::new("snapshot.ndjson"),
        usize::MAX,
        u64::MAX,
        &[],
        &BTreeSet::new(),
        &[],
    )
    .expect("the comparison must read a converted session");
    let capture = read.capture.expect("capture scope");
    assert_eq!(capture.family, family);
    let records: Vec<_> = read.peers.values().flat_map(|peer| &peer.records).collect();
    assert_eq!(records.len(), routes.len(), "routes lost between readers");
    let keys: BTreeSet<_> = records
        .iter()
        .map(|(family, nlri, path)| format!("{family:?} {nlri:?} {:?}", path.path_id))
        .collect();
    assert_eq!(keys.len(), routes.len(), "one route key listed twice");
    routes
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xff; 16];
    let len = u16::try_from(19 + body.len()).expect("bounded message");
    bytes.extend(len.to_be_bytes());
    bytes.push(kind);
    bytes.extend(body);
    bytes
}

/// An UPDATE that carries only path attributes.
fn attributes(attrs: &[u8]) -> Vec<u8> {
    let len = u16::try_from(attrs.len()).expect("bounded attributes");
    message(2, &[&[0, 0], &len.to_be_bytes()[..], attrs].concat())
}

fn handshake(options: u8, reflector: bool) -> Vec<u8> {
    let mut caps = Vec::new();
    for (_, [_, afi, safi]) in FAMILIES {
        caps.extend([1, 4, 0, afi, 0, safi]);
    }
    if options & 4 != 0 {
        // The reflector sends and the client receives several paths.
        let mode = if reflector { 2 } else { 1 };
        caps.extend([69, 8, 0, 1, 128, mode, 0, 2, 128, mode]);
    }
    if options & 8 == 0 {
        caps.extend([65, 4, 0, 0, 0xfd, 0xe9]);
    }
    if options & 64 != 0 {
        caps.extend([6, 0]);
    }
    let len = u8::try_from(caps.len()).expect("short capabilities");
    let mut open = vec![4, 0xfd, 0xe9, 0, 90, 192, 0, 2, 1, len + 2, 2, len];
    open.extend(caps);
    [message(1, &open), message(4, &[])].concat()
}

fn row(capture: &mut String, from_reflector: bool, start: usize, payload: &[u8]) {
    let (src, dst) = if from_reflector {
        (REFLECTOR, CLIENT)
    } else {
        (CLIENT, REFLECTOR)
    };
    let _ = write!(capture, "0\t{src}\t{dst}\t{}\t", start + 1);
    for byte in payload {
        let _ = write!(capture, "{byte:02x}");
    }
    capture.push('\n');
}

struct Session {
    options: u8,
    updates: Vec<u8>,
}

impl Session {
    fn new(options: u8, mut rest: &[u8]) -> Self {
        let mut updates = Vec::new();
        while let Some((len, bytes)) = rest.split_first_chunk() {
            let len = u16::from_be_bytes(*len);
            let (body, bytes) = bytes.split_at(bytes.len().min((len & 0x7fff).into()));
            if len & 0x8000 == 0 {
                updates.extend(message(2, body));
            } else {
                updates.extend(body);
            }
            rest = bytes;
        }
        Self { options, updates }
    }

    fn family(&self) -> (CaptureFamily, [u8; 3]) {
        FAMILIES[usize::from(self.options & 3) % 3]
    }

    /// The capture of the handshake, `bodies` and the End-of-RIB.
    fn capture(&self, bodies: &[&[u8]], segment: usize) -> String {
        let (_, family) = self.family();
        let mut sent = handshake(self.options, true);
        for body in bodies {
            sent.extend(*body);
        }
        sent.extend(attributes(&[&[0x80, 15, 3], &family[..]].concat()));
        let received = handshake(self.options, false);
        let mut capture = String::new();
        row(&mut capture, false, 0, &received);
        for (index, payload) in sent.chunks(segment).enumerate() {
            let start = index * segment;
            // Send the end of the previous segment again.
            let again = start.min(index % 5);
            row(
                &mut capture,
                true,
                start - again,
                &sent[start - again..start + payload.len()],
            );
        }
        capture
    }
}

/// One withdrawal per listed route.
fn withdraw(routes: &[Value], family: [u8; 3]) -> Vec<u8> {
    let mut messages = Vec::new();
    for route in routes {
        let mut value = family.to_vec();
        if let Some(id) = route["path_id"].as_u64() {
            value.extend(u32::try_from(id).expect("path ID").to_be_bytes());
        }
        let nlri = route["nlri"].as_str().expect("session NLRI");
        let nlri: Vec<u8> = (0..nlri.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&nlri[at..at + 2], 16).expect("hex NLRI"))
            .collect();
        if family == FAMILIES[2].1 {
            value.extend(nlri);
        } else {
            // RFC 8277 section 2.4: one compatibility field replaces the label
            // stack, whose last entry has the bottom-of-stack bit.
            let labels = nlri[1..].chunks(3).position(|label| label[2] & 1 == 1);
            let labels = labels.expect("bottom of the label stack");
            value.push(nlri[0] - 24 * u8::try_from(labels).expect("short stack"));
            value.extend([0x80, 0, 0]);
            value.extend(&nlri[4 + 3 * labels..]);
        }
        let len = u16::try_from(value.len()).expect("one NLRI").to_be_bytes();
        messages.extend(attributes(&[&[0x90, 15], &len[..], &value].concat()));
    }
    messages
}

/// Whether `bytes` is a sequence of complete BGP messages with no trailing
/// partial frame that the generated End-of-RIB could complete.
fn complete_messages(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        let Some((header, rest)) = bytes.split_at_checked(19) else {
            return false;
        };
        if !header[..16].iter().all(|&byte| byte == 0xff) {
            return false;
        }
        let len = usize::from(u16::from_be_bytes([header[16], header[17]]));
        if len < 19 || rest.len() < len - 19 {
            return false;
        }
        bytes = &rest[len - 19..];
    }
    true
}

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(MAX_INPUT)];
    if data.first().is_some_and(u8::is_ascii_digit) {
        let Ok(capture) = std::str::from_utf8(data) else {
            return;
        };
        for ((family, _), expected) in FAMILIES.into_iter().zip([1, 1, 5]) {
            let count = convert(capture, family).map(|snapshot| routes(&snapshot, family).len());
            if count.is_ok() {
                let mut payloads = capture.lines().filter_map(|row| row.rsplit('\t').next());
                assert!(
                    payloads.all(|hex| hex.bytes().all(|digit| digit.is_ascii_hexdigit())),
                    "accepted a payload that is not hexadecimal"
                );
            }
            if data == REFLECTOR_SEED {
                assert_eq!(count, Ok(expected), "reflector seed");
            }
        }
        return;
    }
    let Some((&[options, segment], updates)) = data.split_first_chunk() else {
        return;
    };
    let session = Session::new(options, updates);
    let (family, wire) = session.family();
    let segment = 16 + 4 * usize::from(segment);
    let updates = session.updates.as_slice();

    let result = convert(&session.capture(&[updates], usize::MAX), family);
    assert_eq!(
        convert(&session.capture(&[updates], segment), family),
        result,
        "TCP segments changed the result"
    );
    let Ok(snapshot) = result else {
        return;
    };
    let listed = routes(&snapshot, family);
    if !complete_messages(updates) {
        return;
    }
    assert_eq!(
        convert(&session.capture(&[updates, updates], usize::MAX), family).as_ref(),
        Ok(&snapshot),
        "a repeated UPDATE changed the snapshot"
    );
    let withdrawals = withdraw(&listed, wire);
    let empty = convert(
        &session.capture(&[updates, &withdrawals], usize::MAX),
        family,
    )
    .expect("withdrawals of listed routes");
    assert_eq!(routes(&empty, family), [] as [Value; 0], "route survived");
});
