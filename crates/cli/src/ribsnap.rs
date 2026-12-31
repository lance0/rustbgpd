//! `rbgp diff snapshot from-mrt` — convert an RFC 6396 `TABLE_DUMP_V2`
//! MRT dump into an `rbgp-ribsnap/2` NDJSON snapshot for `rbgp diff
//! advertised` (adapter contract `from-mrt/1`, see docs/how-to/ribdiff.md).
//!
//! Honesty contract: `TABLE_DUMP_V2` is, by default, a *collector RIB
//! view* — not a per-client post-policy Adj-RIB-Out. The required
//! `--view` flag is the producer's attestation of what the dump actually
//! is: only `adj-rib-out-capture` (the dump was produced by capturing
//! one client's post-policy advertised routes) yields a snapshot;
//! `loc-rib` and `adj-rib-in` are refused (exit 2) because comparing
//! them against an Adj-RIB-Out would manufacture false divergence or,
//! worse, false equality.
//!
//! Fail-closed emission: the dump is read once, one record at a time, and
//! rendered into a private temporary file that reaches stdout only after the
//! whole dump converted. Any parse error, an oversized record, or an output
//! past the limit exits 2 with nothing written to stdout, so the counted
//! completion trailer is only ever present on a fully-converted snapshot.
//!
//! Wire notes (RFC 6396 §4.3.4): `AS_PATH` is always 4-octet. The
//! `MP_REACH_NLRI` inside a RIB entry is decoded by
//! [`rustbgpd_wire::mrt::decode_table_dump_v2_mp_reach_next_hop`], shared with the daemon's
//! warm-checkpoint reader: both the reduced next-hop-only form and the
//! full RFC 4760 form some collectors emit are accepted, and malformed
//! shapes (bad next-hop length, truncation, AFI/length mismatch,
//! trailing octets) are refused. The link-local half of a 32-octet next
//! hop is not part of the snapshot format and is dropped. RFC 8050
//! Add-Path unicast subtypes (8/10) carry a path identifier per entry, emitted as
//! `path_id`.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use rustbgpd_wire::constants::{attr_flags, attr_type};
use rustbgpd_wire::mrt::decode_table_dump_v2_mp_reach_next_hop;

/// Versioned identifier of the NDJSON snapshot schema (the `schema` field
/// of the header record) that the adapters emit and `rbgp diff advertised`
/// accepts. Version 2 writes extended communities in the [`crate::extcomm`]
/// string form and also accepts raw integers.
pub const SNAPSHOT_SCHEMA: &str = "rbgp-ribsnap/2";

/// The previous schema, still accepted on input: identical to
/// [`SNAPSHOT_SCHEMA`] except that extended communities must be raw
/// integers.
pub const SNAPSHOT_SCHEMA_V1: &str = "rbgp-ribsnap/1";

/// Snapshot emitted.
pub const EXIT_OK: i32 = 0;
/// Refused (non-comparable view) or malformed/unreadable input.
pub const EXIT_REFUSED: i32 = 2;

/// MRT message type for `TABLE_DUMP_V2` (RFC 6396 §4.3).
const TABLE_DUMP_V2: u16 = 13;
/// Subtypes ingested (plus RFC 8050 Add-Path variants). Only the
/// `PEER_INDEX_TABLE` is skipped within a table dump. These are
/// RFC 6396 / RFC 8050 registry values, duplicated from `rustbgpd-mrt` on
/// purpose: independent RFC byte vectors pin them, and the CLI must not
/// link the daemon's MRT manager (which pulls in the RIB).
const RIB_IPV4_UNICAST: u16 = 2;
const RIB_IPV6_UNICAST: u16 = 4;
const RIB_IPV4_UNICAST_ADDPATH: u16 = 8;
const RIB_IPV6_UNICAST_ADDPATH: u16 = 10;

/// Options for `rbgp diff snapshot from-mrt`.
pub struct FromMrtOpts<'a> {
    pub file: &'a Path,
    /// Producer's attestation of what the dump is. Only
    /// `adj-rib-out-capture` is comparable.
    pub view: &'a str,
    /// Peer the captured routes were advertised **to**.
    pub peer: &'a str,
    pub peer_asn: u32,
    /// Free-form provenance label appended to the header `source`.
    pub source: Option<&'a str>,
    pub generation: u64,
}

/// An attribute outside the typed snapshot fields, preserved as its wire
/// triple (flags, type code, value octets) in `unknown_attrs`.
pub(crate) type UnknownWireAttr = (u8, u8, Vec<u8>);

/// One decoded RIB entry, reduced to the `rbgp-ribsnap/2` route fields.
/// Absent attributes stay `None`/empty — never defaulted.
#[derive(Default)]
pub(crate) struct SnapRoute {
    pub(crate) path_id: Option<u32>,
    pub(crate) origin: Option<u8>,
    pub(crate) as_path: Vec<u32>,
    pub(crate) next_hop: Option<IpAddr>,
    pub(crate) med: Option<u32>,
    pub(crate) local_pref: Option<u32>,
    pub(crate) communities: Vec<u32>,
    pub(crate) extended_communities: Vec<u64>,
    pub(crate) large_communities: Vec<[u32; 3]>,
    /// Untyped attributes preserved byte-exact (see `unknown_attrs` in
    /// docs/how-to/ribdiff.md). The MRT adapter leaves this empty (documented
    /// limitation); the BMP adapter fills it.
    pub(crate) unknown_attrs: Vec<UnknownWireAttr>,
}

/// Largest `TABLE_DUMP_V2` record payload read into memory, matching the
/// daemon's MRT reader. Records are read one at a time, so this bounds the
/// adapter's input buffer whatever the file size.
const MAX_RECORD_LEN: usize = 16 * 1024 * 1024;

/// Largest snapshot either adapter writes. An input that would render past
/// it is refused (exit 2) with nothing written to stdout.
pub(crate) const MAX_OUTPUT_BYTES: u64 = 1 << 32;

/// Run the adapter: print the snapshot to stdout on success, an error to
/// stderr on refusal, and return the exit code.
#[must_use]
pub fn from_mrt(opts: &FromMrtOpts<'_>) -> i32 {
    let stdout = std::io::stdout();
    from_mrt_to(opts, &mut stdout.lock())
}

/// [`from_mrt`] with the snapshot written to `writer`. The dump is read once,
/// one record at a time, and rendered into an unlinked private temporary file
/// that is copied to `writer` only after the whole dump converted. The input
/// is never re-read, so output past the limit or partial output never reaches
/// `writer`. A source changed during the conversion is not detected when it
/// still ends on a complete record; callers convert a finished capture.
#[must_use]
pub fn from_mrt_to(opts: &FromMrtOpts<'_>, writer: &mut dyn std::io::Write) -> i32 {
    from_mrt_with_limit(opts, writer, MAX_OUTPUT_BYTES)
}

fn from_mrt_with_limit(
    opts: &FromMrtOpts<'_>,
    writer: &mut dyn std::io::Write,
    max_output: u64,
) -> i32 {
    let rendered = check_opts(opts).and_then(|peer| {
        let file = std::fs::File::open(opts.file)
            .map_err(|e| format!("cannot read {}: {e}", opts.file.display()))?;
        let mut spool = tempfile::tempfile()
            .map_err(|e| format!("cannot create a temporary file for the snapshot: {e}"))?;
        let mut buffered = std::io::BufWriter::new(&mut spool);
        render_dump(
            opts,
            peer,
            &mut std::io::BufReader::new(file),
            &mut buffered,
            max_output,
        )?;
        std::io::Write::flush(&mut buffered)
            .map_err(|e| format!("cannot write the snapshot temporary file: {e}"))?;
        drop(buffered);
        Ok(spool)
    });
    match rendered {
        Ok(mut spool) => write_streamed(writer, "MRT snapshot output", |w| {
            std::io::Seek::rewind(&mut spool)?;
            std::io::copy(&mut spool, w).map(drop)
        }),
        Err(e) => {
            crate::report_err!("Error: {e}");
            EXIT_REFUSED
        }
    }
}

#[cfg(test)]
fn emit_mrt_snapshot(result: Result<String, String>, writer: &mut dyn std::io::Write) -> i32 {
    match result {
        Ok(snapshot) => write_snapshot(writer, snapshot.as_bytes(), "MRT snapshot output"),
        Err(e) => {
            crate::report_err!("Error: {e}");
            EXIT_REFUSED
        }
    }
}

/// Write an already-rendered snapshot byte-for-byte and flush it.
#[cfg(test)]
pub(crate) fn write_snapshot(writer: &mut dyn std::io::Write, bytes: &[u8], context: &str) -> i32 {
    write_streamed(writer, context, |w| w.write_all(bytes))
}

/// Stream a validated snapshot through `render` and flush it (shared by
/// the MRT and BMP adapters). A closed pipe exits 2 quietly; every other
/// output failure is reported.
pub(crate) fn write_streamed(
    writer: &mut dyn std::io::Write,
    context: &str,
    render: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>,
) -> i32 {
    let mut buffered = std::io::BufWriter::new(writer);
    match render(&mut buffered).and_then(|()| std::io::Write::flush(&mut buffered)) {
        Ok(()) => EXIT_OK,
        Err(error) => {
            if error.kind() != std::io::ErrorKind::BrokenPipe {
                crate::report_err!("Error: cannot write {context}: {error}");
            }
            EXIT_REFUSED
        }
    }
}

fn check_opts(opts: &FromMrtOpts<'_>) -> Result<IpAddr, String> {
    if opts.view != "adj-rib-out-capture" {
        return Err(format!(
            "view {:?} is not comparable against an Adj-RIB-Out: a TABLE_DUMP_V2 dump of a \
             {} is not a per-client post-policy advertised view, and comparing it would \
             report false divergence (or false equality). Re-capture the incumbent's \
             per-client Adj-RIB-Out and attest it with --view adj-rib-out-capture.",
            opts.view,
            match opts.view {
                "loc-rib" => "Loc-RIB (collector/local best paths)".to_string(),
                "adj-rib-in" => "pre-policy Adj-RIB-In".to_string(),
                other => format!("{other} view"),
            }
        ));
    }
    opts.peer
        .parse()
        .map_err(|e| format!("invalid --neighbor address {:?}: {e}", opts.peer))
}

#[cfg(test)]
fn run(opts: &FromMrtOpts<'_>) -> Result<String, String> {
    let peer = check_opts(opts)?;
    let data = std::fs::read(opts.file)
        .map_err(|e| format!("cannot read {}: {e}", opts.file.display()))?;
    convert(opts, peer, &data)
}

/// Convert an in-memory dump into the snapshot text: everything `from-mrt`
/// does after validating `--view`/`--neighbor` and reading the file. Also the
/// entry point for the `ribsnap_convert` fuzz target.
///
/// # Errors
///
/// Returns the refusal message for any malformed, truncated, or over-limit
/// dump.
pub fn convert(opts: &FromMrtOpts<'_>, peer: IpAddr, data: &[u8]) -> Result<String, String> {
    convert_with_limit(opts, peer, data, MAX_OUTPUT_BYTES)
}

fn convert_with_limit(
    opts: &FromMrtOpts<'_>,
    peer: IpAddr,
    data: &[u8],
    max_output: u64,
) -> Result<String, String> {
    let mut out = Vec::new();
    render_dump(opts, peer, &mut &data[..], &mut out, max_output)?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// The header record line, newline included.
fn header_line(opts: &FromMrtOpts<'_>) -> String {
    // Adapter contract `from-mrt/1` (see docs/how-to/ribdiff.md): adapter id +
    // attested view + optional free-form label.
    let mut source = "from-mrt/1 view=adj-rib-out-capture".to_string();
    if let Some(label) = opts.source {
        let _ = write!(source, " {label}");
    }
    let header = serde_json::json!({
        "record": "header",
        "schema": SNAPSHOT_SCHEMA,
        "source": source,
        "generation": opts.generation,
    });
    format!("{header}\n")
}

/// The counted trailer line, newline included (shared by both adapters).
pub(crate) fn trailer_line(routes: usize) -> String {
    format!(
        "{}\n",
        serde_json::json!({"record": "trailer", "routes": routes})
    )
}

/// Parse the whole dump one record at a time and render the snapshot into
/// `out`, refusing a malformed dump or one that would render past
/// `max_output` bytes. `out` is complete, with its counted trailer, only when
/// this returns `Ok`.
fn render_dump(
    opts: &FromMrtOpts<'_>,
    peer: IpAddr,
    reader: &mut dyn std::io::Read,
    out: &mut dyn std::io::Write,
    max_output: u64,
) -> Result<(), String> {
    let over_limit =
        || format!("the snapshot would exceed the {max_output}-byte output limit; refusing");
    let write_failed = |e: std::io::Error| format!("cannot write the snapshot: {e}");
    let header = header_line(opts);
    let mut size = header.len() as u64;
    out.write_all(header.as_bytes()).map_err(write_failed)?;
    let mut routes = 0_usize;
    for_each_route(reader, &mut |addr, len, route| {
        let line = route_record_json(peer, opts.peer_asn, addr, len, &route);
        size += line.len() as u64 + 1;
        if size > max_output {
            return Err(over_limit());
        }
        out.write_all(line.as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .map_err(write_failed)?;
        routes += 1;
        Ok(())
    })
    .map_err(|e| format!("{}: {e}", opts.file.display()))?;
    let trailer = trailer_line(routes);
    if size + trailer.len() as u64 > max_output {
        return Err(format!("{}: {}", opts.file.display(), over_limit()));
    }
    out.write_all(trailer.as_bytes()).map_err(write_failed)
}

/// Render one `rbgp-ribsnap/2` route record (shared by the MRT and BMP
/// adapters). Absent attributes are omitted, never defaulted.
pub(crate) fn route_record_json(
    peer: IpAddr,
    peer_asn: u32,
    addr: IpAddr,
    len: u8,
    route: &SnapRoute,
) -> String {
    route_record_json_with(
        peer,
        peer_asn,
        addr,
        len,
        route,
        route.next_hop,
        route.path_id,
    )
}

/// [`route_record_json`] with the per-NLRI fields supplied separately, so
/// many routes can render from one shared attribute set; `route.next_hop`
/// and `route.path_id` are ignored.
pub(crate) fn route_record_json_with(
    peer: IpAddr,
    peer_asn: u32,
    addr: IpAddr,
    len: u8,
    route: &SnapRoute,
    next_hop: Option<IpAddr>,
    path_id: Option<u32>,
) -> String {
    let mut record = route_fields(peer, peer_asn, route, next_hop, path_id);
    record["prefix"] = format!("{addr}/{len}").into();
    record.to_string()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub(crate) fn route_fields(
    peer: IpAddr,
    peer_asn: u32,
    route: &SnapRoute,
    next_hop: Option<IpAddr>,
    path_id: Option<u32>,
) -> serde_json::Value {
    let mut record = serde_json::json!({
        "record": "route",
        "peer": peer.to_string(),
        "peer_asn": peer_asn,
    });
    let object = record.as_object_mut().expect("literal object");
    if let Some(origin) = route.origin {
        object.insert("origin".into(), origin.into());
    }
    if !route.as_path.is_empty() {
        object.insert("as_path".into(), route.as_path.clone().into());
    }
    if let Some(next_hop) = next_hop {
        object.insert("next_hop".into(), next_hop.to_string().into());
    }
    if let Some(med) = route.med {
        object.insert("med".into(), med.into());
    }
    if let Some(local_pref) = route.local_pref {
        object.insert("local_pref".into(), local_pref.into());
    }
    if !route.communities.is_empty() {
        object.insert("communities".into(), route.communities.clone().into());
    }
    if !route.extended_communities.is_empty() {
        object.insert(
            "extended_communities".into(),
            crate::extcomm::strings(&route.extended_communities).into(),
        );
    }
    if !route.large_communities.is_empty() {
        let rendered: Vec<String> = route
            .large_communities
            .iter()
            .map(|[a, b, c]| format!("{a}:{b}:{c}"))
            .collect();
        object.insert("large_communities".into(), rendered.into());
    }
    if !route.unknown_attrs.is_empty() {
        let rendered: Vec<serde_json::Value> = route
            .unknown_attrs
            .iter()
            .map(|(flags, type_code, value)| {
                serde_json::json!({"flags": flags, "type_code": type_code, "value": hex(value)})
            })
            .collect();
        object.insert("unknown_attrs".into(), rendered.into());
    }
    if let Some(path_id) = path_id {
        object.insert("path_id".into(), path_id.into());
    }
    record
}

/// Bounds-checked big-endian reader over a byte slice (shared by the MRT
/// and BMP adapters).
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.buf.len() < n {
            return Err(format!(
                "truncated record: need {n} bytes, have {}",
                self.buf.len()
            ));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().expect("length checked")))
    }
}

/// Walk a `TABLE_DUMP_V2` dump, calling `each` once per RIB entry
/// (Add-Path duplicates stay duplicates — the snapshot format compares
/// multiplicity). One record payload, at most [`MAX_RECORD_LEN`] bytes, is
/// in memory at a time.
fn for_each_route(
    reader: &mut dyn std::io::Read,
    each: &mut dyn FnMut(IpAddr, u8, SnapRoute) -> Result<(), String>,
) -> Result<(), String> {
    use std::io::Read as _;

    let mut payload = Vec::new();
    let mut rib_records = 0_usize;
    loop {
        let mut header = [0_u8; 12];
        let got = read_full(reader, &mut header)?;
        if got == 0 {
            break;
        }
        if got < header.len() {
            return Err(format!(
                "truncated record: need {} bytes, have {got}",
                header.len()
            ));
        }
        let mrt_type = u16::from_be_bytes([header[4], header[5]]);
        let subtype = u16::from_be_bytes([header[6], header[7]]);
        let length = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
        if length > MAX_RECORD_LEN {
            return Err(format!(
                "record declares {length} payload bytes; the per-record limit is \
                 {MAX_RECORD_LEN}, refusing"
            ));
        }
        payload.clear();
        reader
            .take(length as u64)
            .read_to_end(&mut payload)
            .map_err(|e| format!("cannot read record: {e}"))?;
        if payload.len() < length {
            return Err(format!(
                "truncated record: need {length} bytes, have {}",
                payload.len()
            ));
        }
        if mrt_type != TABLE_DUMP_V2 {
            continue;
        }
        let (v6, addpath) = match subtype {
            RIB_IPV4_UNICAST => (false, false),
            RIB_IPV6_UNICAST => (true, false),
            RIB_IPV4_UNICAST_ADDPATH => (false, true),
            RIB_IPV6_UNICAST_ADDPATH => (true, true),
            1 => continue, // PEER_INDEX_TABLE
            _ => {
                return Err(format!(
                    "incomparable: unsupported TABLE_DUMP_V2 subtype {subtype}"
                ));
            }
        };
        parse_rib_record(&payload, v6, addpath, each)
            .map_err(|e| format!("TABLE_DUMP_V2 subtype {subtype}: {e}"))?;
        rib_records += 1;
    }
    if rib_records == 0 {
        return Err(
            "no TABLE_DUMP_V2 IPv4/IPv6 unicast RIB records found (is this a RIB dump?)"
                .to_string(),
        );
    }
    Ok(())
}

/// Fill `buf` unless the input ends first; returns the bytes read.
pub(crate) fn read_full(reader: &mut dyn std::io::Read, buf: &mut [u8]) -> Result<usize, String> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read input: {e}")),
        }
    }
    Ok(filled)
}

#[cfg(test)]
fn parse_mrt(data: &[u8]) -> Result<Vec<(IpAddr, u8, SnapRoute)>, String> {
    let mut routes = Vec::new();
    for_each_route(&mut &data[..], &mut |addr, len, route| {
        routes.push((addr, len, route));
        Ok(())
    })?;
    Ok(routes)
}

/// Parse one `RIB_IPV4_UNICAST`/`RIB_IPV6_UNICAST` record (RFC 6396
/// §4.3.2), optionally with RFC 8050 path identifiers. Every RIB entry
/// becomes one snapshot route record.
fn parse_rib_record(
    payload: &[u8],
    v6: bool,
    addpath: bool,
    each: &mut dyn FnMut(IpAddr, u8, SnapRoute) -> Result<(), String>,
) -> Result<(), String> {
    let mut cur = Cursor::new(payload);
    let _sequence = cur.read_u32()?;
    let prefix_len = cur.read_u8()?;
    let prefix_bytes = cur.take((prefix_len as usize).div_ceil(8))?;
    let addr = decode_prefix(prefix_bytes, prefix_len, v6)?;
    let entry_count = cur.read_u16()?;
    for _ in 0..entry_count {
        let _peer_index = cur.read_u16()?;
        let _originated_time = cur.read_u32()?;
        let path_id = if addpath { Some(cur.read_u32()?) } else { None };
        let attr_len = cur.read_u16()? as usize;
        let attrs = cur.take(attr_len)?;
        let mut route = parse_attributes(attrs)?;
        route.path_id = path_id;
        each(addr, prefix_len, route)?;
    }
    if !cur.is_empty() {
        return Err("trailing bytes after declared RIB entries".to_string());
    }
    Ok(())
}

fn decode_prefix(bytes: &[u8], prefix_len: u8, v6: bool) -> Result<IpAddr, String> {
    if v6 {
        if prefix_len > 128 {
            return Err(format!("IPv6 prefix length {prefix_len} exceeds 128"));
        }
        let mut octets = [0_u8; 16];
        octets[..bytes.len()].copy_from_slice(bytes);
        Ok(IpAddr::V6(
            rustbgpd_wire::Ipv6Prefix::new(Ipv6Addr::from(octets), prefix_len).addr,
        ))
    } else {
        if prefix_len > 32 {
            return Err(format!("IPv4 prefix length {prefix_len} exceeds 32"));
        }
        let mut octets = [0_u8; 4];
        octets[..bytes.len()].copy_from_slice(bytes);
        Ok(IpAddr::V4(
            rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::from(octets), prefix_len).addr,
        ))
    }
}

/// Walk one RIB entry's BGP path attributes. A purpose-built walk rather
/// than the wire crate's UPDATE decoder because RFC 6396 §4.3.4
/// abbreviates `MP_REACH_NLRI` inside RIB entries (next-hop only, no
/// AFI/SAFI/NLRI), which the standard decoder rejects.
#[expect(
    clippy::too_many_lines,
    reason = "one attribute dispatch keeps each wire length check next to its decoded value"
)]
fn parse_attributes(mut buf: &[u8]) -> Result<SnapRoute, String> {
    let mut route = SnapRoute::default();
    while !buf.is_empty() {
        if buf.len() < 3 {
            return Err("truncated path attribute header".to_string());
        }
        let flags = buf[0];
        let type_code = buf[1];
        let (value_len, header_len) = if flags & attr_flags::EXTENDED_LENGTH != 0 {
            if buf.len() < 4 {
                return Err("truncated extended-length path attribute".to_string());
            }
            (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4)
        } else {
            (buf[2] as usize, 3)
        };
        if buf.len() < header_len + value_len {
            return Err(format!("path attribute type {type_code} value truncated"));
        }
        let value = &buf[header_len..header_len + value_len];
        buf = &buf[header_len + value_len..];
        match type_code {
            attr_type::ORIGIN => {
                let &[origin] = value else {
                    return Err(format!("ORIGIN length {} != 1", value.len()));
                };
                if origin > 2 {
                    return Err(format!("invalid ORIGIN {origin}"));
                }
                route.origin = Some(origin);
            }
            attr_type::AS_PATH => route.as_path = parse_as_path(value)?,
            attr_type::NEXT_HOP => {
                let octets: [u8; 4] = value
                    .try_into()
                    .map_err(|_| format!("NEXT_HOP length {} != 4", value.len()))?;
                route.next_hop = Some(IpAddr::V4(Ipv4Addr::from(octets)));
            }
            attr_type::MULTI_EXIT_DISC => {
                let octets: [u8; 4] = value
                    .try_into()
                    .map_err(|_| format!("MULTI_EXIT_DISC length {} != 4", value.len()))?;
                route.med = Some(u32::from_be_bytes(octets));
            }
            attr_type::LOCAL_PREF => {
                let octets: [u8; 4] = value
                    .try_into()
                    .map_err(|_| format!("LOCAL_PREF length {} != 4", value.len()))?;
                route.local_pref = Some(u32::from_be_bytes(octets));
            }
            attr_type::COMMUNITIES => {
                if !value.len().is_multiple_of(4) {
                    return Err(format!(
                        "COMMUNITIES length {} not a multiple of 4",
                        value.len()
                    ));
                }
                let (chunks, []) = value.as_chunks::<4>() else {
                    unreachable!("COMMUNITIES length was validated")
                };
                route.communities = chunks
                    .iter()
                    .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                    .collect();
            }
            attr_type::EXTENDED_COMMUNITIES => {
                if !value.len().is_multiple_of(8) {
                    return Err(format!(
                        "EXTENDED_COMMUNITIES length {} not a multiple of 8",
                        value.len()
                    ));
                }
                let (chunks, []) = value.as_chunks::<8>() else {
                    unreachable!("EXTENDED_COMMUNITIES length was validated")
                };
                route.extended_communities =
                    chunks.iter().map(|c| u64::from_be_bytes(*c)).collect();
            }
            attr_type::LARGE_COMMUNITIES => {
                if !value.len().is_multiple_of(12) {
                    return Err(format!(
                        "LARGE_COMMUNITIES length {} not a multiple of 12",
                        value.len()
                    ));
                }
                let (chunks, []) = value.as_chunks::<12>() else {
                    unreachable!("LARGE_COMMUNITIES length was validated")
                };
                route.large_communities = chunks
                    .iter()
                    .map(|c| {
                        [
                            u32::from_be_bytes([c[0], c[1], c[2], c[3]]),
                            u32::from_be_bytes([c[4], c[5], c[6], c[7]]),
                            u32::from_be_bytes([c[8], c[9], c[10], c[11]]),
                        ]
                    })
                    .collect();
            }
            attr_type::MP_REACH_NLRI => {
                let (next_hop, _link_local) =
                    decode_table_dump_v2_mp_reach_next_hop(value).map_err(|err| err.to_string())?;
                route.next_hop = Some(next_hop);
            }
            _ => {}
        }
    }
    Ok(route)
}

/// Flatten `AS_PATH` segments (4-octet ASNs — mandatory in `TABLE_DUMP_V2`
/// per RFC 6396 §4.3.4). Segment boundaries are dropped: the snapshot
/// format compares the flattened sequence (documented consumer
/// limitation).
fn parse_as_path(mut value: &[u8]) -> Result<Vec<u32>, String> {
    let mut path = Vec::new();
    while !value.is_empty() {
        if value.len() < 2 {
            return Err("truncated AS_PATH segment header".to_string());
        }
        if value[1] == 0 {
            return Err("zero-length AS_PATH segment".to_string());
        }
        if !matches!(value[0], 1..=4) {
            return Err(format!("unknown AS_PATH segment type {}", value[0]));
        }
        let asn_count = value[1] as usize;
        let segment_len = 2 + asn_count * 4;
        if value.len() < segment_len {
            return Err("truncated AS_PATH segment".to_string());
        }
        let (chunks, []) = value[2..segment_len].as_chunks::<4>() else {
            unreachable!("AS_PATH segment length was validated")
        };
        for chunk in chunks {
            path.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        value = &value[segment_len..];
    }
    Ok(path)
}

#[cfg(test)]
pub(crate) mod test_fixture {
    //! Hand-encoded `TABLE_DUMP_V2` bytes shared by the unit tests and
    //! BMP fixture builder.

    use super::*;

    pub(crate) fn mrt_record(subtype: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0_u32.to_be_bytes()); // timestamp
        buf.extend_from_slice(&TABLE_DUMP_V2.to_be_bytes());
        buf.extend_from_slice(&subtype.to_be_bytes());
        buf.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    pub(crate) fn attr(type_code: u8, value: &[u8]) -> Vec<u8> {
        let mut buf = vec![0x40, type_code, u8::try_from(value.len()).unwrap()];
        buf.extend_from_slice(value);
        buf
    }

    /// `AS_PATH` with one `AS_SEQUENCE` segment of 4-octet ASNs.
    pub(crate) fn as_path_attr(asns: &[u32]) -> Vec<u8> {
        let mut value = vec![2, u8::try_from(asns.len()).unwrap()];
        for asn in asns {
            value.extend_from_slice(&asn.to_be_bytes());
        }
        attr(attr_type::AS_PATH, &value)
    }

    /// One RIB record's payload with `entries` of (`path_id`, attrs).
    pub(crate) fn rib_payload(
        prefix_len: u8,
        prefix: &[u8],
        entries: &[(Option<u32>, Vec<u8>)],
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1_u32.to_be_bytes()); // sequence
        payload.push(prefix_len);
        payload.extend_from_slice(prefix);
        payload.extend_from_slice(&u16::try_from(entries.len()).unwrap().to_be_bytes());
        for (path_id, attrs) in entries {
            payload.extend_from_slice(&0_u16.to_be_bytes()); // peer index
            payload.extend_from_slice(&0_u32.to_be_bytes()); // originated time
            if let Some(id) = path_id {
                payload.extend_from_slice(&id.to_be_bytes());
            }
            payload.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(attrs);
        }
        payload
    }

    /// The full sample dump: a skipped `PEER_INDEX_TABLE`, an IPv4
    /// unicast record with the full attribute set (ORIGIN, `AS_PATH`,
    /// `NEXT_HOP`, MED, `LOCAL_PREF`, standard + extended + large
    /// communities), and an RFC 8050 Add-Path IPv6 record with two
    /// entries (abbreviated-form `MP_REACH` next hop, no MED).
    pub(crate) fn sample_dump() -> Vec<u8> {
        let mut dump = Vec::new();
        // PEER_INDEX_TABLE — skipped by the parser, content irrelevant.
        dump.extend_from_slice(&mrt_record(1, &[0_u8; 10]));

        // 203.0.113.0/24 via 192.0.2.1, path 65001 65002, MED 120,
        // LOCAL_PREF 100, community 65001:111, ext community (raw
        // 0x0002FDE90000006F = RT 65001:111), large 65001:1:1.
        let mut v4_attrs = attr(attr_type::ORIGIN, &[0]);
        v4_attrs.extend_from_slice(&as_path_attr(&[65001, 65002]));
        v4_attrs.extend_from_slice(&attr(attr_type::NEXT_HOP, &[192, 0, 2, 1]));
        v4_attrs.extend_from_slice(&attr(attr_type::MULTI_EXIT_DISC, &120_u32.to_be_bytes()));
        v4_attrs.extend_from_slice(&attr(attr_type::LOCAL_PREF, &100_u32.to_be_bytes()));
        v4_attrs.extend_from_slice(&attr(
            attr_type::COMMUNITIES,
            &((65001_u32 << 16) | 0x006f).to_be_bytes(),
        ));
        v4_attrs.extend_from_slice(&attr(
            attr_type::EXTENDED_COMMUNITIES,
            &0x0002_FDE9_0000_006F_u64.to_be_bytes(),
        ));
        let mut large = Vec::new();
        large.extend_from_slice(&65001_u32.to_be_bytes());
        large.extend_from_slice(&1_u32.to_be_bytes());
        large.extend_from_slice(&1_u32.to_be_bytes());
        v4_attrs.extend_from_slice(&attr(attr_type::LARGE_COMMUNITIES, &large));
        dump.extend_from_slice(&mrt_record(
            RIB_IPV4_UNICAST,
            &rib_payload(24, &[203, 0, 113], &[(None, v4_attrs)]),
        ));

        // 2001:db8::/32 — two Add-Path entries (path ids 1 and 2) via
        // the RFC 6396 abbreviated MP_REACH form, no MED (stays absent).
        let mut nh = vec![16_u8];
        let v6_next_hop: Ipv6Addr = "2001:db8::1".parse().unwrap();
        nh.extend_from_slice(&v6_next_hop.octets());
        let mut v6_attrs = attr(attr_type::ORIGIN, &[0]);
        v6_attrs.extend_from_slice(&as_path_attr(&[65001]));
        v6_attrs.extend_from_slice(&attr(attr_type::MP_REACH_NLRI, &nh));
        dump.extend_from_slice(&mrt_record(
            RIB_IPV6_UNICAST_ADDPATH,
            &rib_payload(
                32,
                &[0x20, 0x01, 0x0d, 0xb8],
                &[(Some(1), v6_attrs.clone()), (Some(2), v6_attrs)],
            ),
        ));
        dump
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixture::*;
    use super::*;
    use std::io::Write;

    fn write_dump(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(bytes).unwrap();
        file.flush().unwrap();
        file
    }

    fn opts<'a>(file: &'a Path, view: &'a str) -> FromMrtOpts<'a> {
        FromMrtOpts {
            file,
            view,
            peer: "192.0.2.9",
            peer_asn: 64501,
            source: Some("m83-capture"),
            generation: 3,
        }
    }

    #[test]
    fn raw_ndjson_emitter_preserves_exact_bytes() {
        let snapshot = "{\"record\":\"header\"}\n{\"record\":\"trailer\",\"routes\":0}\n";
        let mut bytes = Vec::new();
        assert_eq!(
            emit_mrt_snapshot(Ok(snapshot.to_string()), &mut bytes),
            EXIT_OK
        );
        assert_eq!(bytes, snapshot.as_bytes());
    }

    /// Load-bearing: restoring the old `med != 0` emitter filter removes the
    /// attribute that the MRT parser decoded as explicitly present.
    #[test]
    fn mrt_adapter_preserves_explicit_med_zero() {
        let mut attrs = attr(attr_type::ORIGIN, &[0]);
        attrs.extend_from_slice(&attr(attr_type::NEXT_HOP, &[192, 0, 2, 1]));
        attrs.extend_from_slice(&attr(attr_type::MULTI_EXIT_DISC, &0_u32.to_be_bytes()));
        let dump = write_dump(&mrt_record(
            RIB_IPV4_UNICAST,
            &rib_payload(24, &[203, 0, 113], &[(None, attrs)]),
        ));
        let rendered = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap();
        let route = rendered.lines().nth(1).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(route).unwrap()["med"],
            0
        );
    }

    struct FailAfter {
        remaining: usize,
    }

    impl Write for FailAfter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            let written = bytes.len().min(self.remaining);
            self.remaining -= written;
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn partial_ndjson_broken_pipe_exits_two_without_unwinding() {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            emit_mrt_snapshot(
                Ok("{\"record\":\"header\"}\n{\"record\":\"trailer\"}\n".to_string()),
                &mut FailAfter { remaining: 7 },
            )
        }));
        assert_eq!(result.expect("write failure must not panic"), EXIT_REFUSED);
    }

    #[test]
    fn emits_golden_snapshot_for_adj_rib_out_capture() {
        let dump = write_dump(&sample_dump());
        let rendered = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap();
        let golden_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ribsnap/from-mrt.expected.ndjson"
        );
        // BLESS=1 rewrites the golden (fixture refresh; review the diff).
        if std::env::var_os("BLESS").is_some() {
            std::fs::write(golden_path, &rendered).unwrap();
        }
        let golden = std::fs::read_to_string(golden_path).unwrap();
        assert_eq!(rendered, golden);
    }

    #[test]
    fn rfc8050_unicast_vectors_preserve_path_ids_and_refuse_truncation() {
        for (subtype, prefix_len, prefix_bytes, prefix) in [
            (8, 24, &[192, 0, 2][..], "192.0.2.0/24"),
            (10, 32, &[0x20, 1, 0x0d, 0xb8][..], "2001:db8::/32"),
        ] {
            for path_id in [0, 0x5566_7788_u32] {
                // RFC 8050 sections 4.1 and 5.2, without the production
                // subtype constants or the shared RIB-entry fixture helper.
                let mut payload = vec![0, 0, 0, 1, prefix_len];
                payload.extend_from_slice(prefix_bytes);
                payload.extend_from_slice(&[0, 1]); // entry count
                let entry_offset = payload.len();
                payload.extend_from_slice(&[1, 2, 0x11, 0x22, 0x33, 0x44]);
                payload.extend_from_slice(&path_id.to_be_bytes());
                payload.extend_from_slice(&[0, 4, 0x40, 1, 1, 0]); // ORIGIN IGP
                let valid = mrt_record(subtype, &payload);
                let dump = write_dump(&valid);
                let rendered = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap();
                let records: Vec<serde_json::Value> = rendered
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(records.len(), 3);
                assert_eq!(
                    records[1],
                    serde_json::json!({
                        "record": "route", "peer": "192.0.2.9", "peer_asn": 64501,
                        "prefix": prefix, "path_id": path_id, "origin": 0,
                    })
                );
                assert_eq!(
                    records[2],
                    serde_json::json!({"record": "trailer", "routes": 1})
                );

                for length in entry_offset..payload.len() {
                    // A complete first record must not escape to stdout when
                    // a later entry is truncated at any field/attribute byte.
                    let mut bytes = valid.clone();
                    bytes.extend_from_slice(&mrt_record(subtype, &payload[..length]));
                    let dump = write_dump(&bytes);
                    let result = run(&opts(dump.path(), "adj-rib-out-capture"));
                    assert!(result.as_ref().unwrap_err().contains("truncated"));
                    let mut output = Vec::new();
                    assert_eq!(emit_mrt_snapshot(result, &mut output), EXIT_REFUSED);
                    assert_eq!(output, [] as [u8; 0]);
                }
            }
        }
    }

    #[test]
    fn unsupported_rib_cannot_disappear_from_a_mixed_dump() {
        for subtype in [6, 9, 12, 99] {
            let mut mixed = sample_dump();
            mixed.extend(mrt_record(subtype, &[0xab; 10]));
            let dump = write_dump(&mixed);
            let result = run(&opts(dump.path(), "adj-rib-out-capture"));
            assert!(
                result
                    .as_ref()
                    .unwrap_err()
                    .contains("unsupported TABLE_DUMP_V2")
            );
            let mut output = Vec::new();
            assert_eq!(emit_mrt_snapshot(result, &mut output), EXIT_REFUSED);
            assert_eq!(output, b"");
        }
    }

    #[test]
    fn malformed_as_path_segments_refuse_snapshot() {
        for (value, reason) in [
            (
                &[99, 1, 0, 0, 0xfd, 0xe9][..],
                "unknown AS_PATH segment type 99",
            ),
            (&[2, 0], "zero-length AS_PATH segment"),
        ] {
            let mut attrs = attr(attr_type::ORIGIN, &[0]);
            attrs.extend(attr(attr_type::AS_PATH, value));
            attrs.extend(attr(attr_type::NEXT_HOP, &[192, 0, 2, 1]));
            let payload = rib_payload(8, &[10], &[(None, attrs)]);
            let dump = write_dump(&mrt_record(2, &payload));
            let result = run(&opts(dump.path(), "adj-rib-out-capture"));
            let err = result.as_ref().unwrap_err();
            assert!(err.contains(reason), "{err}");
            let mut output = Vec::new();
            assert_eq!(emit_mrt_snapshot(result, &mut output), EXIT_REFUSED);
            assert_eq!(output, b"");
        }
    }

    #[test]
    fn empty_as_path_has_no_segments() {
        let mut attrs = attr(attr_type::ORIGIN, &[0]);
        attrs.extend(attr(attr_type::AS_PATH, &[]));
        attrs.extend(attr(attr_type::NEXT_HOP, &[192, 0, 2, 1]));
        let dump = write_dump(&mrt_record(
            RIB_IPV4_UNICAST,
            &rib_payload(8, &[10], &[(None, attrs)]),
        ));
        let rendered = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap();
        let route: serde_json::Value =
            serde_json::from_str(rendered.lines().nth(1).unwrap()).unwrap();
        assert_eq!(route["record"], "route");
        assert!(route.get("as_path").is_none());
    }

    #[test]
    fn rib_record_trailing_bytes_refuse_the_entire_snapshot() {
        for (subtype, path_id) in [(2, None), (4, None), (8, Some(0)), (10, Some(0))] {
            let entry = (path_id, attr(attr_type::ORIGIN, &[0]));
            let valid = mrt_record(subtype, &rib_payload(0, &[], std::slice::from_ref(&entry)));
            for entries in [vec![], vec![entry.clone()]] {
                let mut payload = rib_payload(0, &[], &entries);
                payload.push(0xff); // outside the declared zero or one entries
                let mut bytes = valid.clone();
                bytes.extend_from_slice(&mrt_record(subtype, &payload));
                let dump = write_dump(&bytes);
                let result = run(&opts(dump.path(), "adj-rib-out-capture"));
                assert!(result.as_ref().unwrap_err().contains("trailing bytes"));
                let mut output = Vec::new();
                assert_eq!(emit_mrt_snapshot(result, &mut output), EXIT_REFUSED);
                assert_eq!(output, [] as [u8; 0]);
            }
        }
    }

    #[test]
    fn refuses_non_adj_rib_out_views() {
        let dump = write_dump(&sample_dump());
        for view in ["loc-rib", "adj-rib-in"] {
            let err = run(&opts(dump.path(), view)).unwrap_err();
            assert!(
                err.contains("not comparable against an Adj-RIB-Out"),
                "unexpected error for {view}: {err}"
            );
        }
        // The public entry point maps refusal to exit 2 with no stdout.
        assert_eq!(from_mrt(&opts(dump.path(), "loc-rib")), EXIT_REFUSED);
    }

    #[test]
    fn rejects_truncated_and_non_rib_dumps() {
        let mut truncated = sample_dump();
        truncated.truncate(truncated.len() - 3);
        let dump = write_dump(&truncated);
        assert!(run(&opts(dump.path(), "adj-rib-out-capture")).is_err());

        // Header-only PEER_INDEX_TABLE record: no unicast RIB records.
        let dump = write_dump(&mrt_record(1, &[0_u8; 4]));
        let err = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap_err();
        assert!(err.contains("no TABLE_DUMP_V2"), "unexpected error: {err}");

        let dump = write_dump(&[]);
        assert!(run(&opts(dump.path(), "adj-rib-out-capture")).is_err());
    }

    /// Load-bearing: reading the declared length without the per-record
    /// bound buffers an attacker-sized record, and the skipped record here
    /// would let the dump convert.
    #[test]
    fn oversized_record_is_refused_with_nothing_written() {
        let mut bytes = vec![0, 0, 0, 0, 0, 13, 0, 1];
        bytes.extend_from_slice(&u32::try_from(MAX_RECORD_LEN + 1).unwrap().to_be_bytes());
        bytes.resize(bytes.len() + MAX_RECORD_LEN + 1, 0);
        bytes.extend_from_slice(&sample_dump());
        let dump = write_dump(&bytes);
        let err = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap_err();
        assert!(err.contains("per-record limit"), "{err}");
        let mut output = Vec::new();
        assert_eq!(
            from_mrt_to(&opts(dump.path(), "adj-rib-out-capture"), &mut output),
            EXIT_REFUSED
        );
        assert_eq!(output, [] as [u8; 0]);

        // A length field alone is refused before any payload is buffered.
        let header_only = write_dump(&[0, 0, 0, 0, 0, 13, 0, 2, 0xFF, 0xFF, 0xFF, 0xFF]);
        let err = run(&opts(header_only.path(), "adj-rib-out-capture")).unwrap_err();
        assert!(err.contains("per-record limit"), "{err}");
    }

    /// Load-bearing: without the output bound a dump whose snapshot
    /// renders past the limit converts instead of refusing.
    #[test]
    fn output_over_limit_is_refused_with_nothing_written() {
        let dump = write_dump(&sample_dump());
        let opts = opts(dump.path(), "adj-rib-out-capture");
        let snapshot = run(&opts).unwrap();
        let mut output = Vec::new();
        let limit = snapshot.len() as u64;
        assert_eq!(from_mrt_with_limit(&opts, &mut output, limit), EXIT_OK);
        assert_eq!(output, snapshot.as_bytes());
        output.clear();
        assert_eq!(
            from_mrt_with_limit(&opts, &mut output, limit - 1),
            EXIT_REFUSED
        );
        assert_eq!(output, [] as [u8; 0]);
    }

    /// Load-bearing: the dump is read exactly once, so what reaches stdout is
    /// what was validated. A pipe can be read only once; a design that
    /// re-reads the input after validating it refuses this input (or, on a
    /// file rewritten between reads, emits output nobody validated).
    #[test]
    fn dump_is_read_once_and_released_only_when_complete() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("dump.fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let feed = |bytes: Vec<u8>| {
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&fifo)
                    .and_then(|mut pipe| pipe.write_all(&bytes));
            })
        };

        let writer = feed(sample_dump());
        let mut output = Vec::new();
        let code = from_mrt_to(&opts(&fifo, "adj-rib-out-capture"), &mut output);
        writer.join().unwrap();
        assert_eq!(code, EXIT_OK);
        let file = write_dump(&sample_dump());
        assert_eq!(
            String::from_utf8(output).unwrap(),
            run(&opts(file.path(), "adj-rib-out-capture")).unwrap()
        );

        // A dump cut mid-record after complete records writes nothing.
        let mut truncated = sample_dump();
        truncated.truncate(truncated.len() - 3);
        let writer = feed(truncated);
        let mut output = Vec::new();
        let code = from_mrt_to(&opts(&fifo, "adj-rib-out-capture"), &mut output);
        writer.join().unwrap();
        assert_eq!(code, EXIT_REFUSED);
        assert_eq!(output, [] as [u8; 0]);
    }

    /// One `RIB_IPV6_UNICAST` entry whose `MP_REACH_NLRI` value is `value`.
    fn v6_dump_with_mp_reach(value: &[u8]) -> Vec<u8> {
        let mut attrs = attr(attr_type::ORIGIN, &[0]);
        attrs.extend_from_slice(&as_path_attr(&[65001]));
        attrs.extend_from_slice(&attr(attr_type::MP_REACH_NLRI, value));
        mrt_record(
            RIB_IPV6_UNICAST,
            &rib_payload(32, &[0x20, 0x01, 0x0d, 0xb8], &[(None, attrs)]),
        )
    }

    #[test]
    fn full_form_mp_reach_next_hop_is_accepted() {
        // AFI(2)=2, SAFI(1)=1, NH-Len(1)=16, next hop(16), reserved(1).
        let mut value = vec![0, 2, 1, 16];
        value.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        value.push(0);
        let dump = write_dump(&v6_dump_with_mp_reach(&value));
        let rendered = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap();
        let route: serde_json::Value =
            serde_json::from_str(rendered.lines().nth(1).unwrap()).unwrap();
        assert_eq!(route["next_hop"], "2001:db8::2");
    }

    #[test]
    fn mp_reach_trailing_octets_are_refused() {
        // Reduced form (NH-Len 16 + next hop) followed by two stray octets.
        let mut value = vec![16];
        value.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        value.extend_from_slice(&[0xAB, 0xCD]);
        let dump = write_dump(&v6_dump_with_mp_reach(&value));
        let err = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap_err();
        assert!(err.contains("trailing"), "unexpected error: {err}");
    }

    #[test]
    fn invalid_peer_address_is_refused() {
        let dump = write_dump(&sample_dump());
        let mut bad = opts(dump.path(), "adj-rib-out-capture");
        bad.peer = "not-an-ip";
        assert!(run(&bad).unwrap_err().contains("invalid --neighbor"));
    }

    /// RFC 6396 §4.3.2: trailing host bits in MRT prefix bytes are irrelevant
    /// and must be masked to the canonical network address.
    #[test]
    fn from_mrt_masks_nonzero_trailing_prefix_bits() {
        assert_eq!(
            decode_prefix(&[0x0a, 0x00, 0xff], 17, false).unwrap(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 128, 0))
        );
        assert_eq!(
            decode_prefix(&[0x20, 0x01, 0x0d, 0xb8, 0xff], 33, true).unwrap(),
            IpAddr::V6("2001:db8:8000::".parse().unwrap())
        );

        let mut v4_attrs = attr(attr_type::ORIGIN, &[0]);
        v4_attrs.extend_from_slice(&as_path_attr(&[65001]));
        v4_attrs.extend_from_slice(&attr(attr_type::NEXT_HOP, &[192, 0, 2, 1]));
        let mut v6_attrs = attr(attr_type::ORIGIN, &[0]);
        v6_attrs.extend_from_slice(&as_path_attr(&[65001]));
        let mut mp = vec![16];
        mp.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        v6_attrs.extend_from_slice(&attr(attr_type::MP_REACH_NLRI, &mp));

        let mut dump_bytes = mrt_record(
            RIB_IPV4_UNICAST,
            &rib_payload(17, &[0x0a, 0x00, 0xff], &[(None, v4_attrs)]),
        );
        dump_bytes.extend_from_slice(&mrt_record(
            RIB_IPV6_UNICAST,
            &rib_payload(33, &[0x20, 0x01, 0x0d, 0xb8, 0xff], &[(None, v6_attrs)]),
        ));
        let dump = write_dump(&dump_bytes);
        let rendered = run(&opts(dump.path(), "adj-rib-out-capture")).unwrap();
        let prefixes: Vec<String> = rendered
            .lines()
            .filter_map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).ok()?;
                (v["record"] == "route").then(|| v["prefix"].as_str().unwrap().to_string())
            })
            .collect();
        assert_eq!(prefixes, vec!["10.0.128.0/17", "2001:db8:8000::/33"]);
    }

    struct HeaderThenError {
        header: [u8; 12],
        sent: bool,
    }

    impl std::io::Read for HeaderThenError {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Err(std::io::Error::other("boom"));
            }
            self.sent = true;
            let n = buf.len().min(self.header.len());
            buf[..n].copy_from_slice(&self.header[..n]);
            Ok(n)
        }
    }

    #[test]
    fn for_each_route_refuses_truncation_read_errors_and_skips_other_mrt_types() {
        let Err(err) = parse_mrt(&[0x00, 0x01, 0x02, 0x03]) else {
            panic!("expected truncated header error");
        };
        assert_eq!(err, "truncated record: need 12 bytes, have 4");

        let mut other = vec![0, 0, 0, 0, 0, 17, 0, 1, 0, 0, 0, 4];
        other.extend_from_slice(&[1, 2, 3, 4]);
        assert!(matches!(
            parse_mrt(&other),
            Err(error) if error.contains("no TABLE_DUMP_V2")
        ));
        let mut mixed = other;
        mixed.extend_from_slice(&sample_dump());
        assert_eq!(parse_mrt(&mixed).unwrap().len(), 3);

        let mut reader = HeaderThenError {
            header: [0, 0, 0, 0, 0, 13, 0, 2, 0, 0, 0, 4],
            sent: false,
        };
        let mut seen = 0_usize;
        let err = for_each_route(&mut reader, &mut |_, _, _| {
            seen += 1;
            Ok(())
        })
        .unwrap_err();
        assert!(err.contains("cannot read record: boom"), "{err}");
        assert_eq!(seen, 0);
    }

    #[test]
    fn parse_attributes_rejects_malformed_values_and_ignores_unknown_types() {
        let assert_error = |bytes: &[u8], expected: &str| {
            let Err(err) = parse_attributes(bytes) else {
                panic!("expected malformed attribute");
            };
            assert_eq!(err, expected);
        };
        assert_error(&[0x40, 1], "truncated path attribute header");
        assert_error(&[0x50, 1, 0], "truncated extended-length path attribute");
        assert_error(&[0x40, 1, 2, 0], "path attribute type 1 value truncated");
        assert_error(&attr(attr_type::ORIGIN, &[0, 1]), "ORIGIN length 2 != 1");
        assert_error(&attr(attr_type::ORIGIN, &[3]), "invalid ORIGIN 3");
        assert_error(
            &attr(attr_type::NEXT_HOP, &[1, 2, 3]),
            "NEXT_HOP length 3 != 4",
        );
        assert_error(
            &attr(attr_type::MULTI_EXIT_DISC, &[0, 0, 0]),
            "MULTI_EXIT_DISC length 3 != 4",
        );
        assert_error(
            &attr(attr_type::LOCAL_PREF, &[0, 0, 0]),
            "LOCAL_PREF length 3 != 4",
        );
        assert_error(
            &attr(attr_type::COMMUNITIES, &[0, 0, 0]),
            "COMMUNITIES length 3 not a multiple of 4",
        );
        assert_error(
            &attr(attr_type::EXTENDED_COMMUNITIES, &[0, 0, 0, 0]),
            "EXTENDED_COMMUNITIES length 4 not a multiple of 8",
        );
        assert_error(
            &attr(attr_type::LARGE_COMMUNITIES, &[0, 0, 0, 0]),
            "LARGE_COMMUNITIES length 4 not a multiple of 12",
        );

        let extended = parse_attributes(&[0x50, attr_type::ORIGIN, 0, 1, 0]).unwrap();
        assert_eq!(extended.origin, Some(0));
        let route = parse_attributes(&attr(200, &[1, 2, 3])).unwrap();
        assert!(route.origin.is_none());
        assert_eq!(route.as_path, [] as [u32; 0]);
        assert!(route.next_hop.is_none());
        assert_eq!(route.unknown_attrs, [] as [UnknownWireAttr; 0]);
    }
}
