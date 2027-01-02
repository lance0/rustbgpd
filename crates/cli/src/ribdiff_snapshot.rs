//! Fail-closed NDJSON snapshot ingestion for `rbgp diff`.
//!
//! The parser and its attribute/prefix helpers live here, in the
//! transport-free `rustbgpctl` library, so the `rbgp` binary and the fuzz
//! target exercise the same implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::Path;

use rustbgpd_wire::evpn::{self, EvpnRoute};
use rustbgpd_wire::vpn::{self, VpnAddressFamily, VpnPrefix};
use rustbgpd_wire::{Afi, Safi};
use serde::{Deserialize, Serialize};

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
pub(crate) fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!(
            "invalid hex value ({} bytes; expected an even number of hex digits)",
            s.len()
        ));
    }
    // `u8::from_str_radix` also takes a leading `+`.
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid hex value ({} bytes; non-hex digit)",
            s.len()
        ));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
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

pub(crate) const SESSION_SCHEMA: &str = "rbgp-ribsnap/3";

/// A single family explicitly requested from a reflector session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum CaptureFamily {
    #[value(name = "vpnv4", aliases = ["l3vpn_ipv4_unicast", "vpn_ipv4"])]
    Vpnv4,
    #[value(name = "vpnv6", aliases = ["l3vpn_ipv6_unicast", "vpn_ipv6"])]
    Vpnv6,
    #[value(name = "evpn", aliases = ["l2vpn_evpn"])]
    Evpn,
}

impl std::fmt::Display for CaptureFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Vpnv4 => "vpnv4",
            Self::Vpnv6 => "vpnv6",
            Self::Evpn => "evpn",
        })
    }
}

impl CaptureFamily {
    pub(crate) fn wire(self) -> (Afi, Safi) {
        match self {
            Self::Vpnv4 => (Afi::Ipv4, Safi::MplsVpn),
            Self::Vpnv6 => (Afi::Ipv6, Safi::MplsVpn),
            Self::Evpn => (Afi::L2Vpn, Safi::Evpn),
        }
    }

    fn decode(self, bytes: &[u8], attrs: &mut PathAttrs) -> Result<Nlri, String> {
        let invalid = || format!("expected exactly one {self} NLRI");
        if self == Self::Evpn {
            let (routes, skipped) =
                evpn::decode_evpn_nlri_counted(bytes).map_err(|e| e.to_string())?;
            let [route] = routes.as_slice() else {
                return Err(invalid());
            };
            if !skipped.is_empty() {
                return Err(invalid());
            }
            evpn::validate_evpn_announcements(&routes).map_err(|e| e.to_string())?;
            match route {
                EvpnRoute::EadPerEs(r) => attrs.labels.push(r.label.value()),
                EvpnRoute::EadPerEvi(r) => attrs.labels.push(r.label.value()),
                EvpnRoute::MacIp(r) => {
                    attrs.esi = Some(r.esi.to_string());
                    attrs.labels.push(r.label1.value());
                    attrs.labels.extend(r.label2.map(|l| l.value()));
                }
                EvpnRoute::Imet(_) | EvpnRoute::Es(_) => {}
                EvpnRoute::IpPrefix(r) => {
                    attrs.esi = Some(r.esi.to_string());
                    attrs.gateway = Some(r.gateway);
                    attrs.labels.push(r.label.value());
                }
                _ => return Err("only EVPN types 1–5 are comparable".into()),
            }
            return Ok(Nlri::Evpn {
                route_type: route.route_type(),
                key: route.key(),
            });
        }
        let family = if self == Self::Vpnv4 {
            VpnAddressFamily::V4
        } else {
            VpnAddressFamily::V6
        };
        let routes = vpn::decode_vpn_nlri(bytes, family).map_err(|e| e.to_string())?;
        let [route] = routes.as_slice() else {
            return Err(invalid());
        };
        attrs.labels = route.labels.iter().map(|l| l.label).collect();
        let addr = match route.prefix {
            VpnPrefix::V4 { addr, .. } => IpAddr::V4(addr),
            VpnPrefix::V6 { addr, .. } => IpAddr::V6(addr),
        };
        Ok(Nlri::VpnPrefix {
            rd: crate::ribdiff::Rd(route.route_distinguisher.octets()),
            addr,
            len: route.prefix.len(),
        })
    }
}

/// Capture scope survives even when every route was withdrawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub peer: IpAddr,
    pub peer_asn: u32,
    pub family: CaptureFamily,
    pub eor: bool,
}

/// Parsed complete snapshot.
pub struct SnapshotData {
    /// Required for session snapshots; absent on legacy unicast inputs.
    pub capture: Option<Capture>,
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
    capture: Option<Capture>,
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
    prefix: Option<String>,
    nlri: Option<String>,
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
/// - the first line must be a supported snapshot header;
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
    match (header.schema.as_str(), header.capture) {
        (SESSION_SCHEMA, Some(Capture { eor: true, .. }))
        | (SNAPSHOT_SCHEMA | SNAPSHOT_SCHEMA_V1, None) => {}
        (SESSION_SCHEMA, _) => {
            return Err(malformed(
                line_no,
                "incomparable: missing capture or End-of-RIB".into(),
            ));
        }
        _ => {
            return Err(malformed(
                line_no,
                format!(
                    "unsupported snapshot schema {:?} (expected {SESSION_SCHEMA:?}, \
                     {SNAPSHOT_SCHEMA:?} or {SNAPSHOT_SCHEMA_V1:?})",
                    header.schema
                ),
            ));
        }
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
        // Check schema types for every record, including unselected peers.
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
        if let Some(scope) = header.capture {
            if (route.peer, route.peer_asn) != (scope.peer, scope.peer_asn)
                || route.prefix.is_some()
                || route.nlri.is_none()
                || route.next_hop.is_none()
            {
                return Err(malformed(
                    line_no,
                    "route does not match capture scope or lacks NLRI or next hop".into(),
                ));
            }
        } else if route.nlri.is_some() || route.prefix.is_none() {
            return Err(malformed(line_no, "expected unicast prefix".into()));
        }
        let (family, nlri, peer, asn, mut route_path) =
            convert_snapshot_route(route, header.capture).map_err(|msg| malformed(line_no, msg))?;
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
        if (!peer_filter.is_empty() && !peer_filter.contains(&peer))
            || !family_retained(family, family_filter)
        {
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
    if !peer_filter.is_empty() {
        peers.retain(|peer, _| peer_filter.contains(peer));
    }
    Ok(SnapshotData {
        capture: header.capture,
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

fn convert_snapshot_route(
    route: RouteRecord,
    capture: Option<Capture>,
) -> Result<SnapshotRoute, String> {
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
    let mut attrs = PathAttrs {
        origin: route.origin,
        as_path: as_path_segment(&route.as_path),
        next_hop: route.next_hop,
        med: route.med,
        local_pref: route.local_pref,
        communities,
        extended_communities,
        large_communities,
        unknown,
        ..PathAttrs::default()
    };
    let (family, nlri) = if let Some(scope) = capture {
        let (afi, safi) = scope.family.wire();
        let bytes = parse_hex(route.nlri.as_deref().expect("checked session NLRI"))?;
        let nlri = scope.family.decode(&bytes, &mut attrs)?;
        (
            FamilyId {
                afi: afi as u16,
                safi: safi as u8,
            },
            nlri,
        )
    } else {
        let (addr, len, family) =
            parse_prefix(route.prefix.as_deref().expect("checked unicast prefix"))?;
        (family, Nlri::Prefix { addr, len })
    };
    Ok((
        family,
        nlri,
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
    fn session_snapshots_need_a_complete_scope_and_one_matching_nlri() {
        use serde_json::json;
        for (family, nlri) in [
            (
                "vpnv4",
                vec![112, 0, 6, 65, 0, 0, 253, 232, 0, 0, 0, 1, 192, 0, 2],
            ),
            (
                "vpnv6",
                vec![120, 0, 6, 65, 0, 0, 253, 232, 0, 0, 0, 1, 32, 1, 13, 184],
            ),
            (
                "evpn",
                vec![
                    3, 17, 0, 0, 253, 232, 0, 0, 0, 1, 0, 0, 0, 0, 32, 192, 0, 2, 5,
                ],
            ),
        ] {
            let header = json!({"record":"header","schema":"rbgp-ribsnap/3","generation":7,
                "source":"rr","capture":{"family":family,"peer":"192.0.2.1","peer_asn":65000,"eor":true}});
            let route = json!({"record":"route","peer":"192.0.2.1","peer_asn":65000,
                "nlri":crate::ribsnap::hex(&nlri),"next_hop":"192.0.2.5"});
            let parse = |h: &serde_json::Value, r: &serde_json::Value| {
                let input = format!("{h}\n{r}\n{{\"record\":\"trailer\",\"routes\":1}}\n");
                parse_snapshot(
                    input.as_bytes(),
                    Path::new("rr"),
                    1,
                    4096,
                    &[],
                    &BTreeSet::new(),
                    &[],
                )
            };
            let snapshot = parse(&header, &route).unwrap();
            let (id, decoded, path) = &snapshot.peers.values().next().unwrap().records[0];
            assert_eq!(id.safi, if family == "evpn" { 70 } else { 128 });
            if family != "evpn" {
                assert_eq!(path.attrs.labels, [100]);
                let (addr, len): (IpAddr, u8) = if family == "vpnv4" {
                    ("192.0.2.0".parse().unwrap(), 24)
                } else {
                    ("2001:db8::".parse().unwrap(), 32)
                };
                assert_eq!(
                    decoded,
                    &Nlri::VpnPrefix {
                        rd: crate::ribdiff::Rd([0, 0, 253, 232, 0, 0, 0, 1]),
                        addr,
                        len,
                    },
                    "{family}"
                );
            }
            let pair = nlri.repeat(2);
            for invalid in ["", "0363", &crate::ribsnap::hex(&pair)] {
                let mut bad = route.clone();
                bad["nlri"] = json!(invalid);
                assert!(parse(&header, &bad).is_err());
            }
            let mut bad = header.clone();
            bad["capture"]["peer"] = json!("192.0.2.2");
            assert!(parse(&bad, &route).is_err());
            bad["capture"] = header["capture"].clone();
            bad["capture"]["eor"] = json!(false);
            assert!(parse(&bad, &route).is_err());
            bad["capture"] = json!(null);
            assert!(parse(&bad, &route).is_err());
        }
    }

    #[test]
    fn hex_values_take_digits_only() {
        assert_eq!(parse_hex("0aF0"), Ok(vec![0x0a, 0xf0]));
        // A sign in place of a digit would change the value.
        for damaged in ["+aF0", "0a+0", "0a 0", "0a0"] {
            assert!(parse_hex(damaged).is_err(), "{damaged:?}");
        }
    }

    #[test]
    fn hex_errors_do_not_echo_snapshot_payloads() {
        for suffix in ["z", "zz"] {
            let value = format!("{}{suffix}", "fa".repeat(4096));
            let error = parse_hex(&value).unwrap_err();
            assert!(error.contains("invalid hex value"));
            assert!(error.contains(&value.len().to_string()));
            assert!(error.len() < 128);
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
