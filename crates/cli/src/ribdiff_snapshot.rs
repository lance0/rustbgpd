//! Fail-closed NDJSON snapshot ingestion for `rbgp diff`.
//!
//! The parser and its attribute/prefix helpers live here, in the
//! transport-free `rustbgpctl` library, so the `rbgp` binary and the fuzz
//! target exercise the same implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::Path;

use serde::Deserialize;

use crate::extcomm;
use crate::ribdiff::{
    AsPathSegment, AsSegmentKind, FamilyId, Nlri, PathAttrs, RoutePath, UnknownAttr,
};
use crate::ribsnap::{SNAPSHOT_SCHEMA, SNAPSHOT_SCHEMA_V1};

/// Whether `family` passes the requested family filter (empty = all).
#[must_use]
pub fn family_retained(family: FamilyId, filter: &[FamilyId]) -> bool {
    filter.is_empty() || filter.contains(&family)
}

/// Clear the attributes named by validated `--ignore-attribute` selectors.
pub fn apply_ignores(attrs: &mut PathAttrs, ignored: &[String]) {
    for name in ignored {
        match name.as_str() {
            "origin" => attrs.origin = None,
            "as_path" => attrs.as_path.clear(),
            "next_hop" => attrs.next_hop = None,
            "med" => attrs.med = None,
            "local_pref" => attrs.local_pref = None,
            "communities" => attrs.communities.clear(),
            "extended_communities" => attrs.extended_communities.clear(),
            "large_communities" => attrs.large_communities.clear(),
            "unknown" => attrs.unknown.clear(),
            _ => unreachable!("validated in validate_ignore_attributes"),
        }
    }
}

/// Parse an `addr/len` prefix, canonicalizing host bits like wire parsing.
///
/// # Errors
/// Returns an error when the prefix lacks `/`, the address or length is
/// malformed, or the length exceeds its family maximum.
pub fn parse_prefix(prefix: &str) -> Result<(IpAddr, u8, FamilyId), String> {
    let (addr, len) = prefix
        .split_once('/')
        .ok_or_else(|| format!("invalid prefix {prefix:?} (expected addr/len)"))?;
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| format!("invalid prefix address {addr:?}"))?;
    let len: u8 = len
        .parse()
        .map_err(|_| format!("invalid prefix length {len:?}"))?;
    let (addr, family) = match addr {
        IpAddr::V4(v4) => {
            if len > 32 {
                return Err(format!("prefix length {len} exceeds 32: {prefix}"));
            }
            (
                IpAddr::V4(rustbgpd_wire::Ipv4Prefix::new(v4, len).addr),
                FamilyId::IPV4_UNICAST,
            )
        }
        IpAddr::V6(v6) => {
            if len > 128 {
                return Err(format!("prefix length {len} exceeds 128: {prefix}"));
            }
            (
                IpAddr::V6(rustbgpd_wire::Ipv6Prefix::new(v6, len).addr),
                FamilyId::IPV6_UNICAST,
            )
        }
    };
    Ok((addr, len, family))
}

/// Decode a lowercase/uppercase hex string into bytes (`unknown_attrs`
/// values). Odd length or non-hex digits are malformed.
fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err(format!(
            "invalid hex value {s:?} (expected an even number of hex digits)"
        ));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| format!("invalid hex value {s:?} (non-hex digit)"))
        })
        .collect()
}

/// Parse a canonical `global:data1:data2` large community.
///
/// # Errors
/// Returns an error unless the value has three decimal 32-bit components.
pub fn parse_large_community(s: &str) -> Result<[u32; 3], String> {
    let parts: Vec<&str> = s.split(':').collect();
    let invalid = || format!("invalid large community {s:?} (expected global:data1:data2)");
    if parts.len() != 3 {
        return Err(invalid());
    }
    let mut out = [0u32; 3];
    for (slot, part) in out.iter_mut().zip(&parts) {
        *slot = part.parse().map_err(|_| invalid())?;
    }
    Ok(out)
}

/// Parse a standard community as `ASN:value` or a well-known alias.
///
/// # Errors
/// Returns an error when the value is neither a known alias nor two
/// colon-separated 16-bit decimal values.
pub fn parse_community_str(s: &str) -> Result<u32, String> {
    match s {
        "BLACKHOLE" => return Ok(rustbgpd_wire::COMMUNITY_BLACKHOLE),
        "NO_EXPORT" => return Ok(rustbgpd_wire::COMMUNITY_NO_EXPORT),
        "NO_ADVERTISE" => return Ok(rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
        "NO_EXPORT_SUBCONFED" => return Ok(rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED),
        "GRACEFUL_SHUTDOWN" => return Ok(rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN),
        "LLGR_STALE" => return Ok(rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "NO_LLGR" => return Ok(rustbgpd_wire::COMMUNITY_NO_LLGR),
        _ => {}
    }

    let (high, low) = s.split_once(':').ok_or_else(|| {
        format!("invalid community: {s} (expected ASN:value or well-known alias)")
    })?;
    let h: u32 = high
        .parse()
        .map_err(|_| format!("invalid community ASN: {high}"))?;
    let l: u32 = low
        .parse()
        .map_err(|_| format!("invalid community value: {low}"))?;
    if h > 65535 || l > 65535 {
        return Err(format!("community values must be <= 65535: {s}"));
    }
    Ok((h << 16) | l)
}

/// One snapshot peer's retained records under its declared ASN.
#[derive(Default)]
pub struct PeerBucket {
    /// Peer ASN declared by the snapshot route records.
    pub asn: u32,
    /// Retained `(family, nlri, path)` rows for this peer.
    pub records: Vec<(FamilyId, Nlri, RoutePath)>,
}

/// Parsed complete `rbgp-ribsnap/1` or `/2` snapshot.
pub struct SnapshotData {
    /// Header source label.
    pub source: String,
    /// Header generation.
    pub generation: u64,
    /// Retained records grouped by peer address.
    pub peers: BTreeMap<IpAddr, PeerBucket>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderRecord {
    schema: String,
    source: String,
    generation: u64,
}

/// A community as either the raw integer or its string form: "ASN:value"
/// or a well-known alias like `NO_EXPORT` for a standard community, the
/// [`crate::extcomm`] form for an extended one.
#[derive(Deserialize)]
#[serde(untagged)]
enum CommunityIn<N> {
    Num(N),
    Str(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRecord {
    peer: IpAddr,
    peer_asn: u32,
    prefix: String,
    #[serde(default)]
    path_id: Option<u32>,
    #[serde(default)]
    origin: Option<u8>,
    #[serde(default)]
    as_path: Vec<u32>,
    #[serde(default)]
    next_hop: Option<IpAddr>,
    #[serde(default)]
    med: Option<u32>,
    #[serde(default)]
    local_pref: Option<u32>,
    #[serde(default)]
    communities: Vec<CommunityIn<u32>>,
    #[serde(default)]
    extended_communities: Vec<CommunityIn<u64>>,
    #[serde(default)]
    large_communities: Vec<String>,
    #[serde(default)]
    unknown_attrs: Vec<UnknownAttrRecord>,
}

/// An untyped path attribute preserved by a snapshot producer (e.g. the
/// from-bmp adapter): wire flags + type code + hex-encoded value octets.
/// Compared byte-exact by the engine ([`UnknownAttr`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnknownAttrRecord {
    type_code: u8,
    flags: u8,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrailerRecord {
    routes: u64,
}

/// Parse and validate one NDJSON snapshot, fail-closed:
///
/// - the first line must be a `rbgp-ribsnap/2` (or `/1`) header;
/// - the last line must be a trailer whose `routes` count matches the
///   number of route records read (EOF without a trailer is incomplete);
/// - unknown fields, blank lines, records after the trailer, duplicate
///   headers/trailers, and conflicting per-peer ASNs are all malformed;
/// - `--max-input-bytes` bounds bytes read (enforced by a capped reader
///   before any allocation) and `--max-routes` bounds retained records.
///
/// # Errors
/// Returns an error for malformed or unknown records, an unsupported schema,
/// a missing or mismatched completion trailer, or an exceeded byte or route
/// limit.
#[expect(
    clippy::too_many_lines,
    reason = "one sequential fail-closed parser keeps header, records, trailer, and cap checks together"
)]
pub fn parse_snapshot(
    reader: impl Read,
    path: &Path,
    max_routes: usize,
    max_input_bytes: u64,
    family_filter: &[FamilyId],
    peer_filter: &BTreeSet<IpAddr>,
    ignored: &[String],
) -> Result<SnapshotData, String> {
    let path = path.display();
    // The +1 lets us distinguish "exactly at the limit" from over it while
    // still bounding every allocation below the limit check.
    let mut reader = BufReader::new(reader.take(max_input_bytes.saturating_add(1)));
    let mut line = String::new();
    let mut bytes_read: u64 = 0;
    let mut line_no: u64 = 0;
    let mut next_line = |line: &mut String, bytes_read: &mut u64, line_no: &mut u64| {
        line.clear();
        let n = reader
            .read_line(line)
            .map_err(|e| format!("{path}: read failed: {e}"))?;
        *bytes_read += n as u64;
        if *bytes_read > max_input_bytes {
            return Err(format!(
                "{path}: max_input_bytes limit exceeded ({bytes_read} > {max_input_bytes}); \
                 refusing to compare truncated input"
            ));
        }
        if n > 0 {
            *line_no += 1;
        }
        Ok(n > 0)
    };
    let malformed = |line_no: u64, msg: String| -> String {
        format!("{path}:{line_no}: malformed snapshot: {msg}")
    };

    if !next_line(&mut line, &mut bytes_read, &mut line_no)? {
        return Err(format!("{path}: empty snapshot (missing header)"));
    }
    let header = decode_record::<HeaderRecord>(&line, "header")
        .map_err(|msg| malformed(line_no, msg))?
        .ok_or_else(|| malformed(line_no, "first record must be a header".to_string()))?;
    let integer_ext_communities = header.schema == SNAPSHOT_SCHEMA_V1;
    if header.schema != SNAPSHOT_SCHEMA && !integer_ext_communities {
        return Err(malformed(
            line_no,
            format!(
                "unsupported snapshot schema {:?} (expected {SNAPSHOT_SCHEMA:?} or \
                 {SNAPSHOT_SCHEMA_V1:?})",
                header.schema
            ),
        ));
    }

    let mut peers: BTreeMap<IpAddr, PeerBucket> = BTreeMap::new();
    let mut route_records: u64 = 0;
    let mut retained: usize = 0;
    let mut trailer: Option<TrailerRecord> = None;
    while next_line(&mut line, &mut bytes_read, &mut line_no)? {
        if trailer.is_some() {
            return Err(malformed(
                line_no,
                "content after the completion trailer".to_string(),
            ));
        }
        if let Some(t) = decode_record::<TrailerRecord>(&line, "trailer")
            .map_err(|msg| malformed(line_no, msg))?
        {
            trailer = Some(t);
            continue;
        }
        let Some(route) =
            decode_record::<RouteRecord>(&line, "route").map_err(|msg| malformed(line_no, msg))?
        else {
            return Err(malformed(
                line_no,
                "expected a route or trailer record".to_string(),
            ));
        };
        route_records += 1;
        // A schema type rule, checked for every record as deserialization
        // would, before the peer filter skips unselected peers.
        if integer_ext_communities
            && let Some(CommunityIn::Str(s)) = route
                .extended_communities
                .iter()
                .find(|community| matches!(community, CommunityIn::Str(_)))
        {
            return Err(malformed(
                line_no,
                format!(
                    "extended community {s:?} is a string; {SNAPSHOT_SCHEMA_V1} takes integers \
                     (strings need an {SNAPSHOT_SCHEMA} header)"
                ),
            ));
        }
        if !peer_filter.is_empty() && !peer_filter.contains(&route.peer) {
            continue;
        }
        let (family, nlri, peer, asn, mut route_path) =
            convert_snapshot_route(route).map_err(|msg| malformed(line_no, msg))?;
        // The bucket is created even when the family filter drops the
        // record, so a snapshot peer stays a requested peer (its
        // availability is still checked) rather than silently vanishing.
        let bucket = peers.entry(peer).or_insert_with(|| PeerBucket {
            asn,
            ..PeerBucket::default()
        });
        if bucket.asn != asn {
            return Err(malformed(
                line_no,
                format!(
                    "peer {peer} appears with conflicting ASNs ({} and {asn})",
                    bucket.asn
                ),
            ));
        }
        if !family_retained(family, family_filter) {
            continue;
        }
        if retained >= max_routes {
            return Err(format!(
                "{path}: max_routes limit exceeded (more than {max_routes} retained snapshot \
                 routes); refusing to compare truncated input"
            ));
        }
        retained += 1;
        apply_ignores(&mut route_path.attrs, ignored);
        bucket.records.push((family, nlri, route_path));
    }

    let Some(trailer) = trailer else {
        return Err(format!(
            "{path}: missing completion trailer — EOF alone is not completeness; \
             refusing to compare a possibly-truncated snapshot"
        ));
    };
    if trailer.routes != route_records {
        return Err(format!(
            "{path}: trailer count mismatch (trailer declares {} routes, file contains \
             {route_records}); refusing to compare",
            trailer.routes
        ));
    }
    Ok(SnapshotData {
        source: header.source,
        generation: header.generation,
        peers,
    })
}

/// Decode one NDJSON line as the record type named `kind`. `Ok(None)`
/// means the line is valid JSON of a different record kind; `Err` means
/// the line is not valid JSON, has no `record` field, or names `kind` but
/// fails strict (deny-unknown-fields) decoding.
fn decode_record<T: serde::de::DeserializeOwned>(
    line: &str,
    kind: &str,
) -> Result<Option<T>, String> {
    let mut value: serde_json::Value =
        serde_json::from_str(line.trim_end()).map_err(|e| format!("invalid JSON: {e}"))?;
    let record = value
        .as_object_mut()
        .and_then(|object| object.remove("record"));
    match record.as_ref().and_then(serde_json::Value::as_str) {
        Some(record) if record == kind => serde_json::from_value(value)
            .map(Some)
            .map_err(|e| format!("invalid {kind} record: {e}")),
        Some(_) => Ok(None),
        None => Err("record field missing or not a string".to_string()),
    }
}

type SnapshotRoute = (FamilyId, Nlri, IpAddr, u32, RoutePath);

fn convert_snapshot_route(route: RouteRecord) -> Result<SnapshotRoute, String> {
    let (addr, len, family) = parse_prefix(&route.prefix)?;
    if let Some(origin) = route.origin
        && origin > 2
    {
        return Err(format!("invalid origin {origin} (expected 0, 1, or 2)"));
    }
    let mut communities = Vec::with_capacity(route.communities.len());
    for community in route.communities {
        communities.push(match community {
            CommunityIn::Num(value) => value,
            CommunityIn::Str(s) => parse_community_str(&s)?,
        });
    }
    let mut extended_communities = Vec::with_capacity(route.extended_communities.len());
    for community in route.extended_communities {
        extended_communities.push(match community {
            CommunityIn::Num(value) => value,
            CommunityIn::Str(s) => {
                extcomm::parse(&s).ok_or_else(|| format!("invalid extended community {s:?}"))?
            }
        });
    }
    let large_communities = route
        .large_communities
        .iter()
        .map(|s| parse_large_community(s))
        .collect::<Result<Vec<_>, _>>()?;
    let unknown = route
        .unknown_attrs
        .into_iter()
        .map(|attr| {
            Ok(UnknownAttr {
                type_code: attr.type_code,
                flags: attr.flags,
                value: parse_hex(&attr.value)?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let attrs = PathAttrs {
        origin: route.origin,
        as_path: as_path_segment(&route.as_path),
        next_hop: route.next_hop,
        med: route.med,
        local_pref: route.local_pref,
        communities,
        extended_communities,
        large_communities,
        unknown,
    };
    Ok((
        family,
        Nlri::Prefix { addr, len },
        route.peer,
        route.peer_asn,
        RoutePath {
            path_id: route.path_id,
            attrs,
        },
    ))
}

/// Convert a flat ASN list into the deterministic single-sequence `AS_PATH`.
#[must_use]
pub fn as_path_segment(asns: &[u32]) -> Vec<AsPathSegment> {
    if asns.is_empty() {
        Vec::new()
    } else {
        vec![AsPathSegment {
            kind: AsSegmentKind::Sequence,
            asns: asns.to_vec(),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read failed"))
        }
    }

    #[test]
    fn snapshot_parser_errors_are_fail_closed() {
        let path = Path::new("snapshot.ndjson");
        let parse = |input: &str| {
            parse_snapshot(
                input.as_bytes(),
                path,
                10,
                1 << 20,
                &[],
                &BTreeSet::new(),
                &[],
            )
        };
        let header =
            r#"{"record":"header","schema":"rbgp-ribsnap/2","source":"test","generation":1}"#;
        let trailer = r#"{"record":"trailer","routes":0}"#;

        let error = parse("").err().expect("empty snapshot must fail");
        assert!(error.contains("empty snapshot"), "{error}");
        let error = parse("not json\n")
            .err()
            .expect("bad header JSON must fail");
        assert!(
            error.contains("snapshot.ndjson:1: malformed snapshot: invalid JSON"),
            "{error}"
        );
        let error = parse(
            "{\"record\":\"header\",\"schema\":\"rbgp-ribsnap/2\",\"source\":\"test\",\"generation\":1,\"unknown\":true}\n",
        )
        .err()
        .expect("unknown header field must fail");
        assert!(
            error.contains("snapshot.ndjson:1: malformed snapshot: invalid header record"),
            "{error}"
        );
        let error = parse("{\"record\":\"trailer\",\"routes\":0}\n")
            .err()
            .expect("missing header must fail");
        assert!(error.contains("first record must be a header"), "{error}");
        let error = format!("{header}\n{trailer}\n");
        // Both records are valid only when the route count matches; this is
        // the zero-route control, used below to vary malformed lines.
        assert!(parse(&error).is_ok());
        let error = parse(&format!("{header}\n{{\"x\":1}}\n{trailer}\n"))
            .err()
            .expect("missing record field must fail");
        assert!(error.contains("record field missing"), "{error}");
        let error = parse(&format!("{header}\n{{\"record\":\"other\"}}\n{trailer}\n"))
            .err()
            .expect("unknown record type must fail");
        assert!(
            error.contains("expected a route or trailer record"),
            "{error}"
        );
        let route =
            r#"{"record":"route","peer":"192.0.2.1","peer_asn":65001,"prefix":"10.0.0.0/24"}"#;
        let route2 =
            r#"{"record":"route","peer":"192.0.2.1","peer_asn":65002,"prefix":"10.0.0.0/24"}"#;
        let error = parse(&format!(
            "{header}\n{route}\n{route2}\n{{\"record\":\"trailer\",\"routes\":2}}\n"
        ))
        .err()
        .expect("conflicting ASNs must fail");
        assert!(error.contains("conflicting ASNs"), "{error}");
        let error = parse(&format!(
            "{header}\n{}\n{trailer}\n",
            r#"{"record":"route","peer":"192.0.2.1","peer_asn":65001,"prefix":"10.0.0.0/24","large_communities":["bad"]}"#
        ))
        .err()
        .expect("invalid large community must fail");
        assert!(error.contains("invalid large community"), "{error}");
        let error = parse(&format!(
            "{header}\n{}\n{trailer}\n",
            r#"{"record":"route","peer":"192.0.2.1","peer_asn":65001,"prefix":"10.0.0.0/24","unknown_attrs":[{"type_code":1,"flags":0,"value":"abc"}]}"#
        ))
        .err()
        .expect("invalid hex value must fail");
        assert!(error.contains("invalid hex value"), "{error}");

        let error = parse_snapshot(FailingReader, path, 10, 1 << 20, &[], &BTreeSet::new(), &[])
            .err()
            .expect("read failure must surface");
        assert!(error.contains("read failed"), "{error}");
    }
}
