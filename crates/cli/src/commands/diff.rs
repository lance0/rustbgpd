//! `rbgp diff` — compare complete advertised views from live gRPC or
//! two offline canonical NDJSON snapshots.
//!
//! The semantic comparison itself lives in `rustbgpctl::ribdiff`; this module
//! is the operator workflow around it: fail-closed NDJSON ingestion (versioned
//! header + counted completion trailer required — EOF alone is never
//! completeness), fail-closed gRPC pagination (repeated/cyclic page tokens,
//! mid-walk listing drift, and count mismatches all refuse the comparison),
//! per-peer live processing, bounded offline route sets, and the
//! 0/1/2 exit-code contract.
//!
//! Strictly read-only: the live command only issues `ListNeighbors`,
//! `GetGlobal` and `ListAdvertisedRoutes`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::commands::neighbor::bare_ip_rpc_address;
use crate::connection::Connection;
use crate::error::CliError;
use crate::output;
use crate::proto::global_service_client::GlobalServiceClient;
use crate::proto::rib_service_client::RibServiceClient;
use crate::proto::{
    AddressFamily, GetGlobalRequest, ListNeighborsRequest, ListRoutesRequest, Route,
};
use rustbgpctl::ribdiff::{
    self, DiffClass, DiffLimits, DiffReport, FamilyId, Nlri, PathAttrs, PeerId, RoutePath,
    RouteSet, SnapshotMeta, Verdict,
};
use rustbgpctl::ribdiff_snapshot::{
    SnapshotData, apply_ignores, as_path_segment, family_retained, parse_large_community,
    parse_prefix, parse_snapshot as parse_snapshot_records,
};
use rustbgpd_wire::COMMUNITY_LLGR_STALE;
use rustbgpd_wire::constants::attr_type;
use tokio::time::Instant;

/// Complete inputs, no semantic differences.
pub const EXIT_IN_SYNC: i32 = 0;
/// Complete inputs, semantic differences found.
pub const EXIT_DIVERGENT: i32 = 1;
/// Incomplete / malformed / stale / mixed-generation / unsupported /
/// over-limit input, or an operational error. Equality is never asserted.
pub const EXIT_INCOMPARABLE: i32 = 2;

/// Attribute names accepted by `--ignore-attribute`.
pub(crate) const IGNORABLE_ATTRIBUTES: &[&str] = &[
    "origin",
    "as_path",
    "next_hop",
    "med",
    "local_pref",
    "communities",
    "extended_communities",
    "large_communities",
    "unknown",
];

/// Honest limitations of the live gRPC source, emitted verbatim in both
/// human and JSON output so a reader knows exactly what the comparison
/// could and could not see.
const LIVE_SOURCE_NOTES: &[&str] = &[
    "as_path: the daemon proto exposes a flattened ASN list, so AS_PATH is compared as a \
     single AS_SEQUENCE on both sides; AS_SET structure is not compared",
    "unknown attributes: path attributes outside the typed set (origin, as_path, next_hop, \
     med, local_pref, communities, extended/large communities) and the Partial flag of a \
     community attribute are not visible over gRPC and are not compared",
    "local_pref: no UPDATE to an eBGP neighbor carries LOCAL_PREF, so it is left out on both \
     sides for eBGP neighbors; every UPDATE to an iBGP neighbor carries it, so there an \
     absent value counts as 100 on both sides",
    "encode-time attributes: the transport finalizes each UPDATE after the advertised view \
     is computed — the eBGP local-ASN prepend and remove-private-as, the eBGP next-hop \
     rewrite to the local address (default for peers that are not route-server clients, or \
     `set next-hop self`), and the GRACEFUL_SHUTDOWN community added by `rbgp gshut` — so a \
     BMP rib_out_post capture carries them and the live side does not; a `set next-hop <ip>` \
     is stored and visible. For ordinary eBGP, the live side can show a learned MED and \
     non-transitive extended communities removed on the wire. A MED set by export policy \
     is sent, as are those communities with send_non_transitive_extended_communities = true",
    "update groups: a peer sharing an update group has no stored per-peer Adj-RIB-Out; its \
     live view is synthesized from the group table minus its own-sourced routes, \
     exact-export rejections, and outbound prefix-limit exclusions",
    "aggregation: AGGREGATOR and ATOMIC_AGGREGATE are exposed over gRPC but rbgp-ribsnap/2 \
     has no field for them, so the live side drops them; a from-bmp snapshot keeps them in \
     unknown_attrs, which diverges unless --ignore-attribute unknown is passed",
    "generation: the route-page epoch/generation pair is a process-local consistency fence, \
     compared only across live pages and peers; it is not a RIB snapshot generation and is \
     never compared with the producer-local snapshot header generation",
];

/// Requested page size — matches the server's per-page cap.
const ROUTE_PAGE_SIZE: u32 = 1000;

type RibClient = RibServiceClient<crate::connection::AuthenticatedChannel>;

/// Parsed CLI options for `rbgp diff advertised`.
pub struct AdvertisedDiffOpts {
    /// Peers to compare (empty = every peer present in the snapshot).
    pub peers: Vec<String>,
    /// Path to the incumbent NDJSON snapshot.
    pub against: PathBuf,
    /// Family filter (empty = ipv4_unicast + ipv6_unicast).
    pub families: Vec<String>,
    /// Maximum retained routes per side (also the engine `max_routes`).
    pub max_routes: usize,
    /// Maximum snapshot bytes read (also the engine `max_input_bytes`).
    pub max_input_bytes: u64,
    /// Attributes excluded from comparison on both sides.
    pub ignore_attributes: Vec<String>,
    /// Maximum detailed difference rows in human output.
    pub detail: usize,
    /// Aggregate live-query wall-clock budget in seconds, started after
    /// bounded local snapshot parsing.
    pub deadline_seconds: u64,
    /// Emit the full JSON report instead of the human summary.
    pub json: bool,
}

/// Options for comparing two complete offline snapshots.
pub struct SnapshotDiffOpts<'a> {
    pub family: Option<rustbgpctl::ribdiff_snapshot::CaptureFamily>,
    pub incumbent: &'a Path,
    pub rustbgpd: &'a Path,
    pub max_routes: usize,
    pub max_input_bytes: u64,
    pub detail: usize,
    pub json: bool,
}

/// Compare two snapshots without opening a daemon connection.
pub fn snapshots(opts: &SnapshotDiffOpts<'_>) -> i32 {
    let stdout = std::io::stdout();
    emit_diff_result(run_snapshots(opts), &mut stdout.lock())
}

fn run_snapshots(opts: &SnapshotDiffOpts<'_>) -> Result<(String, i32), CliError> {
    let limits = DiffLimits {
        max_routes: opts.max_routes,
        max_input_bytes: usize::try_from(opts.max_input_bytes).unwrap_or(usize::MAX),
        ..DiffLimits::default()
    };
    let mut peer_asns = BTreeMap::new();
    let mut load = |path: &Path| -> Result<_, CliError> {
        let file = std::fs::File::open(path)
            .map_err(|error| op(format!("cannot open snapshot {}: {error}", path.display())))?;
        let snapshot = parse_snapshot(
            file,
            path,
            opts.max_routes,
            opts.max_input_bytes,
            &[],
            &BTreeSet::new(),
            &[],
        )?;
        let mut routes = RouteSet::with_limits(
            SnapshotMeta {
                source: snapshot.source,
                generation: snapshot.generation,
                complete: true,
            },
            limits,
        );
        for (address, bucket) in snapshot.peers {
            if let Some(previous) = peer_asns.insert(address, bucket.asn)
                && previous != bucket.asn
            {
                return Err(op(format!(
                    "peer {address}: ASN mismatch between snapshots ({previous} vs {}); equality refused",
                    bucket.asn
                )));
            }
            let peer = PeerId {
                address,
                asn: bucket.asn,
                distinguisher: None,
            };
            for (family, nlri, route) in bucket.records {
                routes
                    .insert(peer.clone(), family, nlri, route)
                    .map_err(|error| op(format!("snapshot {}: {error}", path.display())))?;
            }
        }
        Ok((routes, snapshot.capture))
    };
    let (incumbent, old_scope) = load(opts.incumbent)?;
    let (rustbgpd, new_scope) = load(opts.rustbgpd)?;
    if let Some(family) = opts.family
        && old_scope.map(|s| s.family) != Some(family)
    {
        return Err(op(format!(
            "incomparable: no {family} capture for the incumbent"
        )));
    }
    if old_scope != new_scope {
        return Err(op(format!(
            "incomparable: different capture scopes ({old_scope:?} vs {new_scope:?})"
        )));
    }
    let report = ribdiff::diff(&incumbent, &rustbgpd);
    let code = match report.verdict {
        Verdict::InSync => EXIT_IN_SYNC,
        Verdict::Divergent => EXIT_DIVERGENT,
        Verdict::Incomparable => EXIT_INCOMPARABLE,
    };
    let rendered = if opts.json {
        render_json(&report, &[], &[], &BTreeMap::new())?
    } else {
        render_human(
            &report,
            &[],
            &[],
            opts.detail,
            &BTreeMap::new(),
            "snapshots",
        )
    };
    Ok((rendered, code))
}

/// Run the diff, print its report, and return the process exit code.
pub async fn advertised(connection: Connection, opts: &AdvertisedDiffOpts) -> i32 {
    let result = run(connection, opts).await;
    let stdout = std::io::stdout();
    emit_diff_result(result, &mut stdout.lock())
}

fn emit_diff_result(
    result: Result<(String, i32), CliError>,
    writer: &mut dyn std::io::Write,
) -> i32 {
    match result {
        Ok((rendered, code)) => match output::write_bytes(writer, rendered.as_bytes()) {
            Ok(()) => code,
            Err(error) => {
                output::report_write_error("diff output", &error);
                EXIT_INCOMPARABLE
            }
        },
        Err(e) => {
            rustbgpctl::report_err!("Error: {e}");
            EXIT_INCOMPARABLE
        }
    }
}

fn op(msg: String) -> CliError {
    CliError::Rpc(msg)
}

fn live_query_deadline(seconds: u64) -> Result<Instant, CliError> {
    Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| {
            op(format!(
                "--deadline value {seconds} seconds exceeds the monotonic clock range; \
                 refusing comparison"
            ))
        })
}

/// Await one live RPC inside the aggregate query budget. The same absolute
/// deadline is passed to every call, so a slow neighbor lookup or earlier
/// advertised-route page consumes time available to all later pages.
async fn with_remaining_budget<T, F>(
    deadline: Instant,
    operation: &str,
    query: F,
) -> Result<T, CliError>
where
    F: Future<Output = Result<T, tonic::Status>>,
{
    if Instant::now() >= deadline {
        return Err(op(format!(
            "deadline expired while {operation}; refusing a partial comparison \
             (raise --deadline)"
        )));
    }
    tokio::time::timeout_at(deadline, query)
        .await
        .map_err(|_| {
            op(format!(
                "deadline expired while {operation}; refusing a partial comparison \
                 (raise --deadline)"
            ))
        })?
        .map_err(CliError::from)
}

type LiveNeighbor<'a> = (Option<u32>, &'a [String], String);

/// Index by address and interface so an explicit selector chooses the same
/// peer for the ASN, negotiated families and route query.
///
/// A neighbor with `remote_asn = "external"` or `"internal"` (read as 0 with
/// its mode) has the AS its session negotiated, `None` while it is not
/// Established. An interface-only neighbor (ADR-0142) has no address of its
/// own: a bound one is keyed by its learned address on its interface, and an
/// unbound one has no endpoint to compare. A retention-only row has no
/// session or configured families. A neighbor in a VRF is left out: the
/// snapshot holds the global table, whose neighbor can have the same address.
fn live_neighbor_map(
    neighbors: &[crate::proto::NeighborState],
) -> BTreeMap<(IpAddr, &str), LiveNeighbor<'_>> {
    let mut map = BTreeMap::new();
    for state in neighbors {
        let Some(config) = state
            .config
            .as_ref()
            .filter(|config| state.retention_only != Some(true) && config.vrf.is_none())
        else {
            continue;
        };
        let address = if config.address.is_empty() && !config.interface.is_empty() {
            state.learned_peer_address.as_str()
        } else {
            config.address.as_str()
        };
        let Ok(addr) = bare_ip_rpc_address(address).parse::<IpAddr>() else {
            continue;
        };
        let interface = if config.interface.is_empty() {
            address.split_once('%').map_or("", |(_, zone)| zone)
        } else {
            config.interface.as_str()
        };
        let selector = crate::commands::neighbor::scoped_address(address, interface);
        let remote_asn = match crate::proto::RemoteAsnMode::try_from(config.remote_asn_mode) {
            Ok(crate::proto::RemoteAsnMode::External | crate::proto::RemoteAsnMode::Internal) => {
                state
                    .negotiated_session
                    .as_ref()
                    .and_then(|negotiated| negotiated.remote_asn)
            }
            // Numeric, and an older daemon without the mode.
            _ => Some(config.remote_asn),
        };
        let negotiated = state
            .negotiated_session
            .as_ref()
            .map_or(&[][..], |session| session.families.as_slice());
        map.insert((addr, interface), (remote_asn, negotiated, selector));
    }
    map
}

/// Full pipeline; returns the rendered report and the exit code so tests
/// can assert byte-identical output across runs.
async fn run(connection: Connection, opts: &AdvertisedDiffOpts) -> Result<(String, i32), CliError> {
    let ignored = validate_ignore_attributes(&opts.ignore_attributes)?;
    let family_filter = parse_family_filter(&opts.families)?;
    let mut peer_filter = parse_peer_filter(&opts.peers)?;
    let limits = DiffLimits {
        max_routes: opts.max_routes,
        max_input_bytes: usize::try_from(opts.max_input_bytes).unwrap_or(usize::MAX),
        ..DiffLimits::default()
    };

    let file = std::fs::File::open(&opts.against).map_err(|e| {
        op(format!(
            "cannot open snapshot {}: {e}",
            opts.against.display()
        ))
    })?;
    let mut snapshot = parse_snapshot(
        file,
        &opts.against,
        opts.max_routes,
        opts.max_input_bytes,
        &family_filter,
        &peer_filter.addresses,
        &ignored,
    )?;

    if snapshot.capture.is_some() {
        return Err(op(
            "incomparable: use diff snapshots for VPN and EVPN captures".into(),
        ));
    }

    let requested: BTreeSet<IpAddr> = if peer_filter.addresses.is_empty() {
        snapshot.peers.keys().copied().collect()
    } else {
        peer_filter.addresses
    };
    if requested.is_empty() {
        return Err(op(
            "nothing to compare: the snapshot contains no route records and no --neighbor was given"
                .to_string(),
        ));
    }

    // Local snapshot parsing is independently bounded by max_input_bytes and
    // max_routes. Start the operator-selected wall-clock budget only when the
    // live query phase begins, then share this one cutoff across every RPC.
    let deadline = live_query_deadline(opts.deadline_seconds)?;
    let mut neighbor_client = connection.neighbor_listing_client();
    let mut neighbor_rows = Vec::new();
    let mut seen_neighbor_tokens = HashSet::new();
    let mut neighbor_page_token = String::new();
    loop {
        let page = with_remaining_budget(
            deadline,
            "listing daemon neighbors",
            neighbor_client.list_neighbors(ListNeighborsRequest {
                page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                page_token: neighbor_page_token,
            }),
        )
        .await?
        .into_inner();
        crate::commands::rib::check_page_token(&mut seen_neighbor_tokens, &page.next_page_token)?;
        neighbor_rows.extend(page.neighbors);
        if page.next_page_token.is_empty() {
            break;
        }
        neighbor_page_token = page.next_page_token;
    }
    let neighbor_map = live_neighbor_map(&neighbor_rows);
    let local_asn = with_remaining_budget(
        deadline,
        "reading the daemon's ASN",
        GlobalServiceClient::with_interceptor(connection.channel(), connection.interceptor())
            .get_global(GetGlobalRequest {}),
    )
    .await?
    .into_inner()
    .asn;

    let mut rib_client = connection.rib_listing_client();
    let mut live_capture = LiveCaptureState {
        // One process-local route-page fence spans the entire live capture.
        expected_page_version: None,
        // The operator-selected live-row ceiling is global across every peer,
        // not reset for each independently constructed per-peer RouteSet.
        returned_rows: 0,
        max_routes: opts.max_routes,
    };

    let mut report = DiffReport {
        schema: ribdiff::SCHEMA_VERSION,
        normalization: ribdiff::NORMALIZATION,
        verdict: Verdict::InSync,
        incomparable_reasons: Vec::new(),
        incumbent: SnapshotMeta {
            source: snapshot.source.clone(),
            generation: snapshot.generation,
            complete: true,
        },
        rustbgpd: SnapshotMeta {
            source: "rustbgpd-grpc (adj-rib-out, advertised)".to_string(),
            generation: snapshot.generation,
            complete: true,
        },
        summaries: Vec::new(),
        entries: Vec::new(),
    };

    // Peers are processed one at a time and each peer's snapshot
    // bucket is dropped after its diff, so peak memory is one peer's table
    // per side, never both full sides; finer within-peer page-by-page
    // release only if a single peer's full table ever hurts.
    for peer_addr in &requested {
        let snapshot_bucket = snapshot.peers.remove(peer_addr);
        let neighbor = if let Some((_, zone)) = peer_filter
            .scoped_labels
            .get(peer_addr)
            .and_then(|label| label.split_once('%'))
        {
            neighbor_map.get(&(*peer_addr, zone))
        } else {
            let mut matches = neighbor_map
                .range((*peer_addr, "")..)
                .take_while(|((addr, _), _)| addr == peer_addr)
                .map(|(_, peer)| peer)
                .peekable();
            let first = matches.next();
            if matches.peek().is_some() {
                let choices = first
                    .into_iter()
                    .chain(matches)
                    .map(|(_, _, selector)| selector.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                report.incomparable_reasons.push(format!(
                    "peer {peer_addr}: ambiguous address; select one with --neighbor: {choices}"
                ));
                continue;
            }
            // A unique live neighbor supplies the scope even without --neighbor.
            if let Some((_, _, selector)) = first
                && selector.contains('%')
            {
                peer_filter
                    .scoped_labels
                    .insert(*peer_addr, selector.clone());
            }
            first
        };
        let Some((remote_asn, negotiated_families, selector)) = neighbor else {
            let peer_display = peer_filter
                .scoped_labels
                .get(peer_addr)
                .map_or_else(|| peer_addr.to_string(), Clone::clone);
            report.incomparable_reasons.push(format!(
                "peer {peer_display}: not configured on the daemon; equality refused"
            ));
            continue;
        };
        // Keep an explicit selector's spelling in both the query and report.
        let peer_display = peer_filter.scoped_labels.get(peer_addr).unwrap_or(selector);
        let Some(remote_asn) = remote_asn else {
            report.incomparable_reasons.push(format!(
                "peer {peer_display}: its remote_asn is \"external\" or \"internal\" and its \
                 session is not Established, so the daemon has no ASN to compare; equality \
                 refused"
            ));
            continue;
        };
        if let Some(bucket) = &snapshot_bucket
            && bucket.asn != *remote_asn
        {
            report.incomparable_reasons.push(format!(
                "peer {peer_display}: ASN mismatch (snapshot {} vs daemon {remote_asn}); \
                 equality refused",
                bucket.asn
            ));
            continue;
        }
        let mut family_unavailable = false;
        for family in &family_filter {
            let name = family_name(*family);
            if !negotiated_families.iter().any(|f| f == name) {
                report.incomparable_reasons.push(format!(
                    "peer {peer_display}: requested family {name} was not negotiated or \
                     negotiation is unavailable; equality refused"
                ));
                family_unavailable = true;
            }
        }
        if family_unavailable {
            continue;
        }

        let peer_id = PeerId {
            address: *peer_addr,
            asn: *remote_asn,
            distinguisher: None,
        };
        let mut incumbent = RouteSet::with_limits(
            SnapshotMeta {
                source: snapshot.source.clone(),
                generation: snapshot.generation,
                complete: true,
            },
            limits,
        );
        let ebgp = *remote_asn != local_asn;
        for (family, nlri, mut path) in snapshot_bucket.map(|b| b.records).unwrap_or_default() {
            wire_local_pref(&mut path.attrs, ebgp, &ignored);
            // `from-bmp` records the Partial flag of a typed community
            // attribute this way. The live side cannot show it.
            path.attrs.unknown.retain(|attr| {
                !(attr.value.is_empty()
                    && matches!(
                        attr.type_code,
                        attr_type::COMMUNITIES
                            | attr_type::EXTENDED_COMMUNITIES
                            | attr_type::LARGE_COMMUNITIES
                    ))
            });
            incumbent
                .insert(peer_id.clone(), family, nlri, path)
                .map_err(|e| op(format!("snapshot peer {peer_addr}: {e}")))?;
        }
        let mut live = RouteSet::with_limits(
            SnapshotMeta {
                source: "rustbgpd-grpc (adj-rib-out, advertised)".to_string(),
                generation: snapshot.generation,
                complete: true,
            },
            limits,
        );
        let llgr_stale = fetch_advertised_into(
            &mut rib_client,
            &peer_id,
            peer_display,
            &mut live,
            &family_filter,
            &ignored,
            ebgp,
            &mut live_capture,
            deadline,
        )
        .await?;

        // The neighbor's own LLGR capability decides the LOCAL_PREF and
        // NO_EXPORT of these routes on an iBGP session (RFC 9494 section 4.6),
        // and no API field reports it.
        if !ebgp
            && llgr_stale > 0
            && !["local_pref", "communities"]
                .iter()
                .all(|name| ignored.iter().any(|i| i == name))
        {
            report.incomparable_reasons.push(format!(
                "peer {peer_display}: {llgr_stale} LLGR-stale route(s): whether they were sent \
                 with LOCAL_PREF 0 and NO_EXPORT depends on the neighbor's LLGR capability, which \
                 the daemon does not report; equality refused. Retry when their source has \
                 recovered, or compare BMP captures with diff snapshots"
            ));
            continue;
        }

        if !negotiated_families
            .iter()
            .any(|f| matches!(f.as_str(), "ipv4_unicast" | "ipv6_unicast"))
            && live.route_count() == 0
            && incumbent.route_count() == 0
        {
            report.incomparable_reasons.push(format!(
                "peer {peer_display}: both tables empty and unicast negotiation unavailable; equality refused"
            ));
            continue;
        }

        let peer_report = ribdiff::diff(&incumbent, &live);
        report.incomparable_reasons.extend(
            peer_report
                .incomparable_reasons
                .into_iter()
                .map(|r| format!("peer {peer_display}: {r}")),
        );
        report.summaries.extend(peer_report.summaries);
        report.entries.extend(peer_report.entries);
    }

    report.verdict = if !report.incomparable_reasons.is_empty() {
        Verdict::Incomparable
    } else if report.entries.is_empty() {
        Verdict::InSync
    } else {
        Verdict::Divergent
    };
    let code = match report.verdict {
        Verdict::InSync => EXIT_IN_SYNC,
        Verdict::Divergent => EXIT_DIVERGENT,
        Verdict::Incomparable => EXIT_INCOMPARABLE,
    };
    let notes = LIVE_SOURCE_NOTES;
    let rendered = if opts.json {
        render_json(&report, &ignored, notes, &peer_filter.scoped_labels)?
    } else {
        render_human(
            &report,
            &ignored,
            notes,
            opts.detail,
            &peer_filter.scoped_labels,
            "advertised",
        )
    };
    Ok((rendered, code))
}

// ---------------------------------------------------------------------------
// option parsing
// ---------------------------------------------------------------------------

fn validate_ignore_attributes(raw: &[String]) -> Result<Vec<String>, CliError> {
    let mut ignored: Vec<String> = Vec::new();
    for name in raw {
        if !IGNORABLE_ATTRIBUTES.contains(&name.as_str()) {
            return Err(CliError::Argument(format!(
                "unsupported --ignore-attribute {name:?}; expected one of: {}",
                IGNORABLE_ATTRIBUTES.join(", ")
            )));
        }
        if !ignored.contains(name) {
            ignored.push(name.clone());
        }
    }
    ignored.sort();
    Ok(ignored)
}

fn parse_family_filter(families: &[String]) -> Result<Vec<FamilyId>, CliError> {
    let mut parsed = Vec::new();
    for family in families {
        let id = match output::family_filter(family, output::UNICAST_FAMILIES)? {
            "ipv4_unicast" => FamilyId::IPV4_UNICAST,
            "ipv6_unicast" => FamilyId::IPV6_UNICAST,
            _ => unreachable!("unicast family filter returned another family"),
        };
        if !parsed.contains(&id) {
            parsed.push(id);
        }
    }
    parsed.sort();
    Ok(parsed)
}

struct ParsedPeerFilter {
    addresses: BTreeSet<IpAddr>,
    scoped_labels: BTreeMap<IpAddr, String>,
}

fn parse_peer_filter(peers: &[String]) -> Result<ParsedPeerFilter, CliError> {
    let mut addresses = BTreeSet::new();
    let mut scoped_labels: BTreeMap<IpAddr, String> = BTreeMap::new();
    for peer in peers {
        let bare = bare_ip_rpc_address(peer);
        let address = bare
            .parse::<IpAddr>()
            .map_err(|e| CliError::Argument(format!("invalid --neighbor address {peer:?}: {e}")))?;
        addresses.insert(address);
        if bare != peer {
            if let Some(existing) = scoped_labels.get(&address) {
                let existing_zone = existing.split_once('%').map(|(_, zone)| zone);
                let requested_zone = peer.split_once('%').map(|(_, zone)| zone);
                if existing_zone != requested_zone {
                    return Err(CliError::Argument(format!(
                        "conflicting --neighbor scopes for {address}: {existing:?} and {peer:?}; \
                         specify only one scope per link-local address"
                    )));
                }
            } else {
                scoped_labels.insert(address, peer.to_string());
            }
        }
    }
    Ok(ParsedPeerFilter {
        addresses,
        scoped_labels,
    })
}

fn family_name(family: FamilyId) -> &'static str {
    if family == FamilyId::IPV4_UNICAST {
        "ipv4_unicast"
    } else if family == FamilyId::IPV6_UNICAST {
        "ipv6_unicast"
    } else {
        match (family.afi, family.safi) {
            (1, 128) => "vpnv4",
            (2, 128) => "vpnv6",
            (25, 70) => "evpn",
            _ => "unknown",
        }
    }
}

fn parse_snapshot(
    reader: impl Read,
    path: &Path,
    max_routes: usize,
    max_input_bytes: u64,
    family_filter: &[FamilyId],
    peer_filter: &BTreeSet<IpAddr>,
    ignored: &[String],
) -> Result<SnapshotData, CliError> {
    parse_snapshot_records(
        reader,
        path,
        max_routes,
        max_input_bytes,
        family_filter,
        peer_filter,
        ignored,
    )
    .map_err(op)
}

// ---------------------------------------------------------------------------
// live side: fail-closed Adj-RIB-Out pagination
// ---------------------------------------------------------------------------

struct LiveCaptureState {
    expected_page_version: Option<(u64, u64)>,
    returned_rows: usize,
    max_routes: usize,
}

/// Walk every page of `ListAdvertisedRoutes` for one peer, inserting into
/// `live` page by page (only one page is ever buffered). Fail-closed:
///
/// - a `next_page_token` already used in this walk (non-advancing or
///   cyclic pagination — the same page twice) refuses the comparison;
/// - the API's mutation-fenced token makes mid-walk drift fail with ABORTED;
///   a changing `total_count` remains a defense-in-depth check for older
///   daemons and refuses the comparison;
/// - the fetched route count must equal the server's `total_count`;
/// - `--max-routes` is enforced before each page is buffered into the set;
/// - every RPC await is bounded by the shared deadline.
///
/// Returns how many of the inserted routes are LLGR-stale.
#[expect(
    clippy::too_many_arguments,
    reason = "the live capture threads one peer's identity, selector, sinks and shared budgets"
)]
async fn fetch_advertised_into(
    client: &mut RibClient,
    peer: &PeerId,
    selector: &str,
    live: &mut RouteSet,
    family_filter: &[FamilyId],
    ignored: &[String],
    ebgp: bool,
    capture: &mut LiveCaptureState,
    deadline: Instant,
) -> Result<usize, CliError> {
    let peer_addr = peer.address;
    let mut req = ListRoutesRequest {
        neighbor_address: selector.to_string(),
        afi_safi: requested_afi_safi(family_filter),
        page_size: ROUTE_PAGE_SIZE,
        page_token: String::new(),
        prefix_filter: String::new(),
        prefix_filter_length: 0,
        longer_prefixes: false,
        origin_asn: 0,
        community_filter: Vec::new(),
        large_community_filter: Vec::new(),
        ..Default::default()
    };
    let mut seen_tokens: HashSet<String> = HashSet::new();
    let mut fetched: u64 = 0;
    let mut llgr_stale = 0;
    let mut expected_total: Option<u64> = None;
    loop {
        let operation = format!("fetching advertised routes for peer {peer_addr}");
        let resp = with_remaining_budget(
            deadline,
            &operation,
            client.list_advertised_routes(req.clone()),
        )
        .await?
        .into_inner();
        observe_page_version(
            &mut capture.expected_page_version,
            resp.page_version
                .as_ref()
                .map(|version| (version.epoch, version.generation)),
            peer_addr,
        )?;
        match expected_total {
            None => expected_total = Some(resp.total_count),
            Some(total) if total != resp.total_count => {
                return Err(op(format!(
                    "advertised listing for peer {peer_addr} changed during pagination \
                     (total_count {total} -> {}); the capture is stale — re-run against a \
                     quiescent RIB",
                    resp.total_count
                )));
            }
            Some(_) => {}
        }
        if resp.routes.len() > capture.max_routes.saturating_sub(capture.returned_rows) {
            return Err(op(format!(
                "max_routes limit exceeded while fetching advertised routes across all \
                 requested peers (more than {}; reached peer {peer_addr}); refusing to compare \
                 truncated input",
                capture.max_routes
            )));
        }
        capture.returned_rows += resp.routes.len();
        fetched += resp.routes.len() as u64;
        for route in &resp.routes {
            let (family, nlri, path) = convert_live_route(route)
                .map_err(|msg| op(format!("daemon returned an unusable route: {msg}")))?;
            if !family_retained(family, family_filter) {
                continue;
            }
            let mut path = path;
            // The encoder treats a route as LLGR-stale on either sign, and
            // puts back the community that export policy removed.
            if route.llgr_stale || path.attrs.communities.contains(&COMMUNITY_LLGR_STALE) {
                llgr_stale += 1;
                if !path.attrs.communities.contains(&COMMUNITY_LLGR_STALE) {
                    path.attrs.communities.push(COMMUNITY_LLGR_STALE);
                }
            }
            apply_ignores(&mut path.attrs, ignored);
            wire_local_pref(&mut path.attrs, ebgp, ignored);
            live.insert(peer.clone(), family, nlri, path)
                .map_err(|e| op(format!("live peer {peer_addr}: {e}")))?;
        }
        if resp.next_page_token.is_empty() {
            break;
        }
        if !seen_tokens.insert(resp.next_page_token.clone()) {
            return Err(op(format!(
                "repeated page token {:?} while fetching advertised routes for peer \
                 {peer_addr} (non-advancing or cyclic pagination); refusing to compare",
                resp.next_page_token
            )));
        }
        req.page_token = resp.next_page_token;
    }
    let total = expected_total.unwrap_or(0);
    if fetched != total {
        return Err(op(format!(
            "advertised listing for peer {peer_addr} is incomplete: fetched {fetched} \
             routes but the server reported total_count {total}; refusing to compare"
        )));
    }
    Ok(llgr_stale)
}

/// Bring `LOCAL_PREF` to its form on the wire. The advertised view holds the
/// stored attribute, but the encoder never sends it to an eBGP neighbor and
/// adds the default for an iBGP one. A snapshot can come from such a view too
/// (another rustbgpd, or BIRD, which displays 100), so both sides need this.
fn wire_local_pref(attrs: &mut PathAttrs, ebgp: bool, ignored: &[String]) {
    if ebgp {
        attrs.local_pref = None;
    } else if !ignored.iter().any(|name| name == "local_pref") {
        attrs.local_pref.get_or_insert(100);
    }
}

/// Select the narrowest server-side family request that exactly represents
/// the operator's filter. Empty (default) and explicit dual-family filters
/// use UNSPECIFIED; returned rows are still validated defensively below.
fn requested_afi_safi(family_filter: &[FamilyId]) -> i32 {
    match family_filter {
        [family] if *family == FamilyId::IPV4_UNICAST => AddressFamily::Ipv4Unicast as i32,
        [family] if *family == FamilyId::IPV6_UNICAST => AddressFamily::Ipv6Unicast as i32,
        _ => AddressFamily::Unspecified as i32,
    }
}

/// Hold one advertised-route response version across every page and peer in
/// the capture. Missing or changed versions always fail closed.
fn observe_page_version(
    expected: &mut Option<(u64, u64)>,
    actual: Option<(u64, u64)>,
    peer_addr: IpAddr,
) -> Result<(), CliError> {
    let actual = actual.ok_or_else(|| {
        op(format!(
            "advertised route page_version is missing at peer {peer_addr}; this daemon is too \
             old for a consistency-fenced diff — upgrade the rustbgpd daemon to v0.63.0 or \
             newer and retry"
        ))
    })?;
    match *expected {
        None => {
            *expected = Some(actual);
            Ok(())
        }
        Some(version) if actual == version => Ok(()),
        Some(version) => Err(op(format!(
            "advertised route page_version changed during the live capture at peer \
             {peer_addr} ({version:?} -> {actual:?}); refusing a mixed-version comparison"
        ))),
    }
}

fn convert_live_route(route: &Route) -> Result<(FamilyId, Nlri, RoutePath), String> {
    let (addr, len, family) = parse_prefix(&format!("{}/{}", route.prefix, route.prefix_length))?;
    let next_hop = if route.next_hop.is_empty() {
        None
    } else {
        Some(
            route
                .next_hop
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid next hop {:?}", route.next_hop))?,
        )
    };
    let origin =
        u8::try_from(route.origin).map_err(|_| format!("invalid origin {}", route.origin))?;
    let large_communities = route
        .large_communities
        .iter()
        .map(|s| parse_large_community(s))
        .collect::<Result<Vec<_>, _>>()?;
    let attrs = PathAttrs {
        origin: Some(origin),
        as_path: as_path_segment(&route.as_path),
        next_hop,
        // `med_attr` is authoritative: absent = absent and 0 = 0.
        med: route.med_attr,
        // local_pref_attr is the honest optional field; the bare
        // `local_pref` is the effective (defaulted) value.
        local_pref: route.local_pref_attr,
        communities: route.communities.clone(),
        extended_communities: route.extended_communities.clone(),
        large_communities,
        unknown: Vec::new(),
        ..PathAttrs::default()
    };
    Ok((
        family,
        Nlri::Prefix { addr, len },
        RoutePath {
            path_id: (route.path_id != 0).then_some(route.path_id),
            attrs,
        },
    ))
}

// ---------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------

fn nlri_str(nlri: &Nlri) -> String {
    match nlri {
        Nlri::Prefix { addr, len } => format!("{addr}/{len}"),
        Nlri::VpnPrefix { rd, addr, len } => format!("{rd} {addr}/{len}"),
        other => serde_json::to_string(other).unwrap_or_else(|_| "?".to_string()),
    }
}

fn ignored_display(ignored: &[String]) -> String {
    if ignored.is_empty() {
        "none".to_string()
    } else {
        ignored.join(", ")
    }
}

fn render_json(
    report: &DiffReport,
    ignored: &[String],
    notes: &[&str],
    scoped_peer_labels: &BTreeMap<IpAddr, String>,
) -> Result<String, CliError> {
    let mut value = serde_json::to_value(report)?;
    for (serialized, summary) in value["summaries"]
        .as_array_mut()
        .expect("DiffReport summaries serialize to an array")
        .iter_mut()
        .zip(&report.summaries)
    {
        if let Some(scoped) = scoped_peer_labels.get(&summary.peer.address) {
            serialized["peer"]["address"] = serde_json::json!(scoped);
        }
    }
    for (serialized, entry) in value["entries"]
        .as_array_mut()
        .expect("DiffReport entries serialize to an array")
        .iter_mut()
        .zip(&report.entries)
    {
        if let Some(scoped) = scoped_peer_labels.get(&entry.peer.address) {
            serialized["peer"]["address"] = serde_json::json!(scoped);
        }
    }
    let object = value
        .as_object_mut()
        .expect("DiffReport serializes to an object");
    object.insert("ignored_attributes".to_string(), serde_json::json!(ignored));
    if !notes.is_empty() {
        object.insert("live_source_notes".to_string(), serde_json::json!(notes));
    }
    Ok(format!("{}\n", serde_json::to_string_pretty(&value)?))
}

fn render_human(
    report: &DiffReport,
    ignored: &[String],
    notes: &[&str],
    detail: usize,
    scoped_peer_labels: &BTreeMap<IpAddr, String>,
    command: &str,
) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "diff {command}: incumbent {:?} (generation {}) vs {}",
        report.incumbent.source,
        report.incumbent.generation,
        report.rustbgpd.source.escape_debug()
    );
    let _ = writeln!(
        out,
        "schema {}; normalization {}; ignored attributes: {}",
        report.schema,
        report.normalization.version,
        ignored_display(ignored)
    );
    if !notes.is_empty() {
        out.push_str("live-source notes:\n");
        for note in notes {
            let _ = writeln!(out, "  - {note}");
        }
    }
    let verdict = match report.verdict {
        Verdict::InSync => "in_sync",
        Verdict::Divergent => "divergent",
        Verdict::Incomparable => "incomparable (equality refused)",
    };
    let _ = writeln!(out, "verdict: {verdict}");
    if !report.incomparable_reasons.is_empty() {
        out.push_str("reasons:\n");
        for reason in &report.incomparable_reasons {
            let _ = writeln!(out, "  - {reason}");
        }
    }
    if !report.summaries.is_empty() {
        out.push_str("per-peer summary:\n");
        for s in &report.summaries {
            let peer = scoped_peer_labels
                .get(&s.peer.address)
                .map_or_else(|| s.peer.address.to_string(), Clone::clone);
            let _ = writeln!(
                out,
                "  {} AS{} {}: matched {}, incumbent-only {}, rustbgpd-only {}, \
                 attribute-changed {}, multiplicity-changed {}",
                peer,
                s.peer.asn,
                family_name(s.family),
                s.matched,
                s.incumbent_only,
                s.rustbgpd_only,
                s.attribute_changed,
                s.multiplicity_changed
            );
        }
    }
    if !report.entries.is_empty() {
        let shown = report.entries.len().min(detail);
        let _ = writeln!(
            out,
            "differences ({} total, showing {shown}):",
            report.entries.len()
        );
        for entry in report.entries.iter().take(detail) {
            let peer = scoped_peer_labels
                .get(&entry.peer.address)
                .map_or_else(|| entry.peer.address.to_string(), Clone::clone);
            let marker = match entry.class {
                DiffClass::IncumbentOnly => "-",
                DiffClass::RustbgpdOnly => "+",
                DiffClass::AttributeChanged => "~",
                DiffClass::MultiplicityChanged => "*",
            };
            let class = match entry.class {
                DiffClass::IncumbentOnly => "incumbent-only",
                DiffClass::RustbgpdOnly => "rustbgpd-only",
                DiffClass::AttributeChanged => "attribute-changed",
                DiffClass::MultiplicityChanged => "multiplicity-changed",
            };
            let mut detail_text = String::new();
            for delta in &entry.attribute_deltas {
                let _ = write!(
                    detail_text,
                    " {}: {} -> {};",
                    delta.attribute, delta.incumbent, delta.rustbgpd
                );
            }
            let _ = writeln!(
                out,
                "  {marker} {} {} {} [{class}]{detail_text}",
                peer,
                family_name(entry.family),
                nlri_str(&entry.nlri)
            );
        }
        if report.entries.len() > detail {
            let _ = writeln!(
                out,
                "  ... {} more differing NLRIs truncated (use --json for the full list)",
                report.entries.len() - detail
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::connect;
    use crate::test_support::spawn_mock_server;
    use rustbgpctl::ribsnap::{SNAPSHOT_SCHEMA, SNAPSHOT_SCHEMA_V1};
    use rustbgpd_api::proto as server_proto;
    use std::io::Write;

    const PEER: &str = "192.0.2.1";
    const PEER_ASN: u32 = 64501;
    const PEER_TWO: &str = "192.0.2.2";
    const PEER_TWO_ASN: u32 = 64502;
    const DEADLINE_TEST_SECONDS: u64 = 2;
    const DEADLINE_TEST_OUTER_GUARD: Duration = Duration::from_secs(4);

    #[test]
    fn advertised_json_emitter_preserves_rendered_bytes_and_exit_code() {
        let rendered = "{\n  \"verdict\": \"in_sync\"\n}\n".to_string();
        let mut bytes = Vec::new();
        let code = emit_diff_result(Ok((rendered.clone(), EXIT_IN_SYNC)), &mut bytes);
        assert_eq!(code, EXIT_IN_SYNC);
        assert_eq!(bytes, rendered.as_bytes());
    }

    struct BrokenWriter;

    impl Write for BrokenWriter {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn advertised_json_write_failure_exits_two() {
        assert_eq!(
            emit_diff_result(Ok(("{}\n".to_string(), EXIT_IN_SYNC)), &mut BrokenWriter,),
            EXIT_INCOMPARABLE
        );
    }

    fn json_type(value: &serde_json::Value) -> &'static str {
        match value {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "boolean",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::Object(_) => "object",
        }
    }

    fn validate_ribsnap_shape(
        value: &serde_json::Value,
        shape: &serde_json::Value,
    ) -> Result<(), String> {
        let object = value
            .as_object()
            .ok_or_else(|| "snapshot record is not an object".to_string())?;
        for (key, expected) in shape["required_json_types"].as_object().unwrap() {
            let field = object
                .get(key)
                .ok_or_else(|| format!("required rbgp-ribsnap/2 field {key:?} is absent"))?;
            let allowed: Vec<&str> = match expected {
                serde_json::Value::String(value) => vec![value.as_str()],
                serde_json::Value::Array(values) => {
                    values.iter().map(|value| value.as_str().unwrap()).collect()
                }
                _ => return Err(format!("invalid rbgp-ribsnap/2 type floor for {key:?}")),
            };
            if !allowed.contains(&json_type(field)) {
                return Err(format!("rbgp-ribsnap/2 field {key:?} changed JSON type"));
            }
        }
        for (key, expected) in shape["optional_json_types"].as_object().unwrap() {
            if let Some(field) = object.get(key) {
                let allowed: Vec<&str> = match expected {
                    serde_json::Value::String(value) => vec![value.as_str()],
                    serde_json::Value::Array(values) => {
                        values.iter().map(|value| value.as_str().unwrap()).collect()
                    }
                    _ => return Err(format!("invalid rbgp-ribsnap/2 type floor for {key:?}")),
                };
                if !allowed.contains(&json_type(field)) {
                    return Err(format!("rbgp-ribsnap/2 field {key:?} changed JSON type"));
                }
            }
        }
        Ok(())
    }

    fn ribsnap_inventory_contract() -> serde_json::Value {
        let inventory_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/reference/v1-stable-surface.json"
        );
        let inventory: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(inventory_path).unwrap()).unwrap();
        inventory["cli"]["versioned_json_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|contract| contract["id"] == "rbgp-ribsnap/2")
            .expect("rbgp-ribsnap/2 contract is inventoried")
            .clone()
    }

    fn opts(against: &std::path::Path) -> AdvertisedDiffOpts {
        AdvertisedDiffOpts {
            peers: Vec::new(),
            against: against.to_path_buf(),
            families: Vec::new(),
            max_routes: 4_000_000,
            max_input_bytes: 1 << 30,
            ignore_attributes: Vec::new(),
            detail: 20,
            deadline_seconds: 120,
            json: false,
        }
    }

    fn snapshot_file(lines: &[String]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for line in lines {
            writeln!(file, "{line}").unwrap();
        }
        file.flush().unwrap();
        file
    }

    #[test]
    fn ribsnap_json_contract_floor_matches_producer_goldens() {
        let contract = ribsnap_inventory_contract();
        let shapes = contract["record_json_contracts"].as_object().unwrap();
        let mut observed_record_kinds = BTreeSet::new();
        for golden in contract["golden_files"].as_array().unwrap() {
            let relative_path = golden["path"].as_str().unwrap();
            let golden_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(relative_path);
            let bytes = std::fs::read(&golden_path).unwrap();
            for (line_index, line) in std::str::from_utf8(&bytes).unwrap().lines().enumerate() {
                let record: serde_json::Value =
                    serde_json::from_str(line).unwrap_or_else(|error| {
                        panic!(
                            "{}:{} is not JSON: {error}",
                            golden_path.display(),
                            line_index + 1
                        )
                    });
                let kind = record["record"].as_str().unwrap_or_else(|| {
                    panic!(
                        "{}:{} has no string record kind",
                        golden_path.display(),
                        line_index + 1
                    )
                });
                let shape = shapes.get(kind).unwrap_or_else(|| {
                    panic!(
                        "{}:{} has uninventoried record kind {kind:?}",
                        golden_path.display(),
                        line_index + 1
                    )
                });
                validate_ribsnap_shape(&record, shape).unwrap_or_else(|error| {
                    panic!("{}:{}: {error}", golden_path.display(), line_index + 1)
                });
                observed_record_kinds.insert(kind.to_string());
            }

            let opts = opts(&golden_path);
            parse_snapshot(
                &bytes[..],
                &opts.against,
                opts.max_routes,
                opts.max_input_bytes,
                &[],
                &BTreeSet::new(),
                &[],
            )
            .unwrap_or_else(|error| {
                panic!(
                    "pinned producer golden {} failed the rbgp-ribsnap/2 parser: {error}",
                    golden_path.display()
                )
            });
        }
        assert_eq!(
            observed_record_kinds,
            ["header", "route", "trailer"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
    }

    #[test]
    fn ribsnap_contract_rejects_required_field_deletion_from_each_producer_golden() {
        let contract = ribsnap_inventory_contract();
        let route_shape = &contract["record_json_contracts"]["route"];
        for golden in contract["golden_files"].as_array().unwrap() {
            let relative_path = golden["path"].as_str().unwrap();
            let golden_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(relative_path);
            let mut records: Vec<serde_json::Value> = std::fs::read_to_string(&golden_path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let route = records
                .iter_mut()
                .find(|record| record["record"] == "route")
                .unwrap_or_else(|| panic!("{} has no route record", golden_path.display()));
            route.as_object_mut().unwrap().remove("peer_asn");
            let error = validate_ribsnap_shape(route, route_shape).unwrap_err();
            assert!(error.contains("peer_asn"), "unexpected error: {error}");

            let mut bytes = records
                .iter()
                .map(serde_json::Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes();
            bytes.push(b'\n');
            let opts = opts(&golden_path);
            assert!(
                parse_snapshot(
                    &bytes[..],
                    &opts.against,
                    opts.max_routes,
                    opts.max_input_bytes,
                    &[],
                    &BTreeSet::new(),
                    &[]
                )
                .is_err(),
                "{} parsed after a required producer field was deleted",
                golden_path.display()
            );
        }
    }

    /// Extended communities of the one route in a snapshot with `schema`
    /// whose route carries `values` (JSON array text).
    fn parsed_ext_communities(schema: &str, values: &str) -> Result<Vec<u64>, CliError> {
        let route = format!(
            r#"{{"record":"route","peer":"{PEER}","peer_asn":{PEER_ASN},"prefix":"10.0.0.0/24","extended_communities":{values}}}"#
        );
        let lines = [
            header_line().replace(SNAPSHOT_SCHEMA, schema),
            route,
            trailer_line(1),
        ]
        .join("\n");
        let snapshot = parse_snapshot(
            lines.as_bytes(),
            Path::new("snapshot.ndjson"),
            10,
            1 << 20,
            &[],
            &BTreeSet::new(),
            &[],
        )?;
        let peer: IpAddr = PEER.parse().unwrap();
        Ok(snapshot.peers[&peer].records[0]
            .2
            .attrs
            .extended_communities
            .clone())
    }

    #[test]
    fn snapshot_versions_take_their_extended_community_forms() {
        let raw = vec![0x0002_fde9_0000_0009, 0x030c_0000_0000_0008, u64::MAX];
        // Version 2 takes the shared string form, integers, or a mix.
        assert_eq!(
            parsed_ext_communities(
                SNAPSHOT_SCHEMA,
                r#"["RT:65001:9","0x030c000000000008","0xffffffffffffffff"]"#
            )
            .unwrap(),
            raw
        );
        assert_eq!(
            parsed_ext_communities(
                SNAPSHOT_SCHEMA,
                r#"[842127122628617,"0x030c000000000008",18446744073709551615]"#
            )
            .unwrap(),
            raw
        );
        // Version 1 keeps its integer-only contract.
        assert_eq!(
            parsed_ext_communities(
                SNAPSHOT_SCHEMA_V1,
                "[842127122628617,219550481834311688,18446744073709551615]"
            )
            .unwrap(),
            raw
        );
        let err = parsed_ext_communities(SNAPSHOT_SCHEMA_V1, r#"["RT:65001:9"]"#).unwrap_err();
        assert!(err.to_string().contains("takes integers"), "{err}");
        // ...even on a record the peer filter skips.
        let lines = [
            header_line().replace(SNAPSHOT_SCHEMA, SNAPSHOT_SCHEMA_V1),
            format!(
                r#"{{"record":"route","peer":"{PEER}","peer_asn":{PEER_ASN},"prefix":"10.0.0.0/24","extended_communities":["RT:65001:9"]}}"#
            ),
            trailer_line(1),
        ]
        .join("\n");
        let other_peer: IpAddr = "192.0.2.200".parse().unwrap();
        let Err(err) = parse_snapshot(
            lines.as_bytes(),
            Path::new("snapshot.ndjson"),
            10,
            1 << 20,
            &[],
            &BTreeSet::from([other_peer]),
            &[],
        ) else {
            panic!("a filtered-out v1 record with a string extended community parsed");
        };
        assert!(err.to_string().contains("takes integers"), "{err}");
        // Text outside the form is refused, not compared as absent.
        for bad in [
            r#"["RT:65001"]"#,
            r#"["0x30c"]"#,
            r#"["target:65001:9"]"#,
            "[-1]",
        ] {
            assert!(
                parsed_ext_communities(SNAPSHOT_SCHEMA, bad).is_err(),
                "{bad} parsed"
            );
        }
    }

    fn header_line() -> String {
        format!(
            r#"{{"record":"header","schema":"{SNAPSHOT_SCHEMA}","source":"incumbent-test","generation":7}}"#
        )
    }

    fn route_line(prefix: &str, med: Option<u32>) -> String {
        route_line_for(PEER, PEER_ASN, prefix, med)
    }

    fn route_line_for(peer: &str, peer_asn: u32, prefix: &str, med: Option<u32>) -> String {
        let mut value = serde_json::json!({
            "record": "route",
            "peer": peer,
            "peer_asn": peer_asn,
            "prefix": prefix,
            "origin": 0,
            "as_path": [65001],
            "next_hop": "192.0.2.254",
            "communities": ["64501:100"],
        });
        if let Some(med) = med {
            value["med"] = serde_json::json!(med);
        }
        value.to_string()
    }

    fn trailer_line(routes: u64) -> String {
        format!(r#"{{"record":"trailer","routes":{routes}}}"#)
    }

    fn live_route(prefix: &str, med: u32) -> server_proto::Route {
        server_proto::Route {
            prefix: prefix.to_string(),
            prefix_length: 24,
            next_hop: "192.0.2.254".to_string(),
            origin: 0,
            as_path: vec![65001],
            med_attr: (med != 0).then_some(med),
            communities: vec![(64501 << 16) | 100],
            ..Default::default()
        }
    }

    fn live_route_with_med_attr(prefix: &str, med_attr: Option<u32>) -> server_proto::Route {
        server_proto::Route {
            med_attr,
            ..live_route(prefix, 0)
        }
    }

    /// The live neighbor map keys a bound interface-only neighbor by its
    /// learned address on its interface and leaves an unbound one out; a
    /// non-numeric remote ASN compares as the session's AS, unknown while
    /// it is not Established; a numeric one (or an older daemon's) is the
    /// configured number.
    #[test]
    fn live_neighbor_map_follows_interface_only_rows_and_asn_modes() {
        use crate::proto::{NegotiatedSessionState, NeighborConfig, NeighborState, RemoteAsnMode};
        let row = |address: &str, interface: &str, asn: u32, mode: RemoteAsnMode| NeighborState {
            config: Some(NeighborConfig {
                address: address.into(),
                interface: interface.into(),
                remote_asn: asn,
                remote_asn_mode: mode as i32,
                families: vec!["ipv6_unicast".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        let session = |asn| {
            Some(NegotiatedSessionState {
                remote_asn: Some(asn),
                ..Default::default()
            })
        };
        let mut bound = row("", "swp1", 0, RemoteAsnMode::External);
        bound.learned_peer_address = "fe80::2".into();
        bound.negotiated_session = session(65009);
        let unbound = row("", "swp2", 0, RemoteAsnMode::External);
        let mut down_external = row("192.0.2.3", "", 0, RemoteAsnMode::External);
        down_external.negotiated_session = None;
        let mut internal = row("192.0.2.4", "", 0, RemoteAsnMode::Internal);
        internal.negotiated_session = session(65001);
        let numeric = row("192.0.2.5", "", 65005, RemoteAsnMode::Numeric);
        let older = row("192.0.2.6", "", 65006, RemoteAsnMode::Unspecified);
        let mut retained = row("192.0.2.7", "", 65007, RemoteAsnMode::Numeric);
        retained.retention_only = Some(true);
        let mut blue = row("192.0.2.5", "", 65055, RemoteAsnMode::Numeric);
        blue.config.as_mut().unwrap().vrf = Some("blue".into());
        let rows = [
            bound,
            unbound,
            down_external,
            internal,
            numeric,
            older,
            retained,
            blue,
        ];
        let map = live_neighbor_map(&rows);
        let entry = |addr: &'static str| {
            let (ip, zone) = addr.split_once('%').unwrap_or((addr, ""));
            map.get(&(ip.parse::<IpAddr>().unwrap(), zone))
                .map(|(asn, _, selector)| (*asn, selector.as_str()))
        };
        // Mutation-red: keying by `config.address` loses the bound row, and
        // comparing `config.remote_asn` reads 0.
        assert_eq!(entry("fe80::2%swp1"), Some((Some(65009), "fe80::2%swp1")));
        assert_eq!(entry("192.0.2.3"), Some((None, "192.0.2.3")));
        assert_eq!(entry("192.0.2.4"), Some((Some(65001), "192.0.2.4")));
        assert_eq!(entry("192.0.2.5"), Some((Some(65005), "192.0.2.5")));
        assert_eq!(entry("192.0.2.6"), Some((Some(65006), "192.0.2.6")));
        assert_eq!(map.len(), 5, "unbound and retention-only rows are left out");
    }

    fn neighbor(addr: &str, asn: u32) -> server_proto::NeighborState {
        server_proto::NeighborState {
            config: Some(server_proto::NeighborConfig {
                address: addr.to_string(),
                remote_asn: asn,
                families: vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()],
                ..Default::default()
            }),
            state: server_proto::SessionState::Established as i32,
            negotiation_available: Some(true),
            negotiated_session: Some(server_proto::NegotiatedSessionState {
                families: vec!["ipv4_unicast".into(), "ipv6_unicast".into()],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn page(
        routes: Vec<server_proto::Route>,
        next_page_token: &str,
        total_count: u64,
    ) -> server_proto::ListRoutesResponse {
        versioned_page(routes, next_page_token, total_count, 11, 13)
    }

    fn versioned_page(
        routes: Vec<server_proto::Route>,
        next_page_token: &str,
        total_count: u64,
        epoch: u64,
        generation: u64,
    ) -> server_proto::ListRoutesResponse {
        server_proto::ListRoutesResponse {
            selection_release: None,
            routes,
            next_page_token: next_page_token.to_string(),
            total_count,
            page_version: Some(server_proto::RoutePageVersion { epoch, generation }),
        }
    }

    fn legacy_page(
        routes: Vec<server_proto::Route>,
        next_page_token: &str,
        total_count: u64,
    ) -> server_proto::ListRoutesResponse {
        server_proto::ListRoutesResponse {
            page_version: None,
            ..page(routes, next_page_token, total_count)
        }
    }

    /// Spawn a mock daemon with the standard test peer and the given
    /// canned advertised-route pages.
    async fn server_with_pages(
        pages: Vec<server_proto::ListRoutesResponse>,
    ) -> crate::test_support::MockServerHandle {
        let server = spawn_mock_server(None).await;
        *server.state.list_neighbors_response.lock().await = vec![neighbor(PEER, PEER_ASN)];
        *server.state.list_route_pages.lock().await = pages;
        server
    }

    async fn run_against(
        server: &crate::test_support::MockServerHandle,
        opts: &AdvertisedDiffOpts,
    ) -> Result<(String, i32), CliError> {
        let connection = connect(&server.addr, None).await.unwrap();
        run(connection, opts).await
    }

    async fn wait_for_route_requests(
        server: &crate::test_support::MockServerHandle,
        expected: usize,
    ) {
        tokio::time::timeout(DEADLINE_TEST_OUTER_GUARD, async {
            loop {
                if server.state.list_route_requests.lock().await.len() >= expected {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("mock daemon did not receive route request {expected}"));
    }

    fn prefix(i: usize) -> String {
        format!("10.{}.{}.0/24", i / 250, i % 250)
    }

    // 150 routes cross the historical 100-row pagination boundary.
    fn many_route_lines(n: usize) -> Vec<String> {
        let mut lines = vec![header_line()];
        for i in 0..n {
            lines.push(route_line(&prefix(i), None));
        }
        lines.push(trailer_line(n as u64));
        lines
    }

    fn many_live_pages(n: usize, per_page: usize) -> Vec<server_proto::ListRoutesResponse> {
        let routes: Vec<server_proto::Route> = (0..n)
            .map(|i| {
                let full = prefix(i);
                let (addr, _) = full.split_once('/').unwrap();
                live_route(addr, 0)
            })
            .collect();
        let mut pages = Vec::new();
        let chunks: Vec<&[server_proto::Route]> = routes.chunks(per_page).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let last = idx + 1 == chunks.len();
            let token = if last {
                String::new()
            } else {
                format!("p{}", idx + 1)
            };
            pages.push(page(chunk.to_vec(), &token, n as u64));
        }
        pages
    }

    #[tokio::test]
    async fn in_sync_above_pagination_boundary_exits_zero() {
        let file = snapshot_file(&many_route_lines(150));
        let server = server_with_pages(many_live_pages(150, 100)).await;
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        assert!(rendered.contains("verdict: in_sync"));
        assert!(rendered.contains("matched 150"));
        // The pagination loop advanced through the canned tokens.
        let requests = server.state.list_route_requests.lock().await;
        let tokens: Vec<&str> = requests.iter().map(|r| r.page_token.as_str()).collect();
        assert_eq!(tokens, vec!["", "p1"]);
    }

    /// Load-bearing fence proof: rejecting an equal subsequent page version
    /// in `observe_page_version` makes this multi-page/multi-peer success red.
    #[tokio::test]
    async fn one_page_version_spans_multiple_pages_and_peers() {
        let file = snapshot_file(&[
            header_line(),
            route_line_for(PEER, PEER_ASN, "10.0.0.0/24", None),
            route_line_for(PEER, PEER_ASN, "10.0.1.0/24", None),
            route_line_for(PEER_TWO, PEER_TWO_ASN, "10.0.2.0/24", None),
            trailer_line(3),
        ]);
        let server = spawn_mock_server(None).await;
        *server.state.list_neighbors_response.lock().await =
            vec![neighbor(PEER, PEER_ASN), neighbor(PEER_TWO, PEER_TWO_ASN)];
        *server.state.list_route_pages.lock().await = vec![
            page(vec![live_route("10.0.0.0", 0)], "p1", 2),
            page(vec![live_route("10.0.1.0", 0)], "", 2),
            page(vec![live_route("10.0.2.0", 0)], "", 1),
        ];

        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].neighbor_address, PEER);
        assert_eq!(requests[0].page_token, "");
        assert_eq!(requests[1].neighbor_address, PEER);
        assert_eq!(requests[1].page_token, "p1");
        assert_eq!(requests[2].neighbor_address, PEER_TWO);
        assert_eq!(requests[2].page_token, "");
    }

    /// Load-bearing fence proof: accepting different present values in
    /// `observe_page_version` makes this stale-capture rejection red.
    #[tokio::test]
    async fn changed_page_version_exits_two() {
        let file = snapshot_file(&many_route_lines(2));
        let server = server_with_pages(vec![
            versioned_page(vec![live_route("10.0.0.0", 0)], "p1", 2, 11, 13),
            versioned_page(vec![live_route("10.0.1.0", 0)], "", 2, 11, 14),
        ])
        .await;

        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("page_version changed")
                && err.to_string().contains("mixed-version"),
            "unexpected error: {err}"
        );
    }

    /// Load-bearing presence proof: accepting a missing version after a
    /// present one makes this rejection red.
    #[tokio::test]
    async fn missing_later_page_version_requires_daemon_upgrade() {
        let file = snapshot_file(&many_route_lines(2));
        let server = server_with_pages(vec![
            page(vec![live_route("10.0.0.0", 0)], "p1", 2),
            legacy_page(vec![live_route("10.0.1.0", 0)], "", 2),
        ])
        .await;

        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("page_version is missing")
                && err
                    .to_string()
                    .contains("upgrade the rustbgpd daemon to v0.63.0 or newer"),
            "unexpected error: {err}"
        );
    }

    /// Load-bearing first-page proof: restoring the single-peer legacy
    /// tolerance makes this fail-closed upgrade guidance disappear.
    #[tokio::test]
    async fn missing_first_page_version_requires_daemon_upgrade() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server =
            server_with_pages(vec![legacy_page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("page_version is missing")
                && err
                    .to_string()
                    .contains("upgrade the rustbgpd daemon to v0.63.0 or newer"),
            "unexpected error: {err}"
        );
    }

    /// Load-bearing request proof: forcing `requested_afi_safi` to always use
    /// UNSPECIFIED makes the concrete-family assertion red; sending either
    /// concrete family for the dual-family case makes the last assertion red.
    #[tokio::test]
    async fn advertised_request_uses_concrete_family_only_for_exactly_one() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);

        let single_server =
            server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let mut single = opts(file.path());
        single.families = vec!["ipv4_unicast".to_string()];
        let (_, code) = run_against(&single_server, &single).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC);
        assert_eq!(
            single_server.state.list_route_requests.lock().await[0].afi_safi,
            AddressFamily::Ipv4Unicast as i32
        );

        let both_server =
            server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let mut both = opts(file.path());
        both.families = vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()];
        let (_, code) = run_against(&both_server, &both).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC);
        assert_eq!(
            both_server.state.list_route_requests.lock().await[0].afi_safi,
            AddressFamily::Unspecified as i32
        );

        let default_server =
            server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let (_, code) = run_against(&default_server, &opts(file.path()))
            .await
            .unwrap();
        assert_eq!(code, EXIT_IN_SYNC);
        assert_eq!(
            default_server.state.list_route_requests.lock().await[0].afi_safi,
            AddressFamily::Unspecified as i32
        );
    }

    /// Load-bearing global-ceiling proof: resetting
    /// `LiveCaptureState.returned_rows` in the peer loop makes these two
    /// individually-small walks pass the limit.
    #[tokio::test]
    async fn max_routes_is_global_across_requested_peers() {
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let server = spawn_mock_server(None).await;
        *server.state.list_neighbors_response.lock().await =
            vec![neighbor(PEER, PEER_ASN), neighbor(PEER_TWO, PEER_TWO_ASN)];
        *server.state.list_route_pages.lock().await = vec![
            page(
                vec![live_route("10.0.0.0", 0), live_route("10.0.1.0", 0)],
                "",
                2,
            ),
            page(
                vec![live_route("10.0.2.0", 0), live_route("10.0.3.0", 0)],
                "",
                2,
            ),
        ];
        let mut limited = opts(file.path());
        limited.peers = vec![PEER.to_string(), PEER_TWO.to_string()];
        limited.max_routes = 3;

        let err = run_against(&server, &limited).await.unwrap_err();
        assert!(
            err.to_string().contains("across all requested peers")
                && err.to_string().contains(PEER_TWO),
            "unexpected error: {err}"
        );
        assert_eq!(server.state.list_route_requests.lock().await.len(), 2);
    }

    #[tokio::test]
    async fn divergent_attribute_exits_one() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", Some(10)),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 20)], "", 1)]).await;
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_DIVERGENT, "output was:\n{rendered}");
        assert!(rendered.contains("verdict: divergent"));
        assert!(rendered.contains("med: 10 -> 20"));
    }

    #[tokio::test]
    async fn missing_trailer_is_incomplete_exits_two() {
        // EOF alone is NOT completeness.
        let file = snapshot_file(&[header_line(), route_line("10.0.0.0/24", None)]);
        let server = server_with_pages(vec![]).await;
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("missing completion trailer"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn trailer_count_mismatch_exits_two() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(2),
        ]);
        let server = server_with_pages(vec![]).await;
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("trailer count mismatch"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn malformed_snapshot_exits_two() {
        // Truncated JSON line.
        let file = snapshot_file(&[
            header_line(),
            r#"{"record":"route","peer":"192.0.2.1""#.to_string(),
        ]);
        let server = server_with_pages(vec![]).await;
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("invalid JSON"),
            "unexpected error: {err}"
        );

        // Unknown schema version.
        let file = snapshot_file(&[
            header_line().replace(SNAPSHOT_SCHEMA, "rbgp-ribsnap/99"),
            trailer_line(0),
        ]);
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("unsupported snapshot schema"),
            "unexpected error: {err}"
        );

        // Unknown field in a route record (typo protection: a misspelled
        // attribute must not silently compare as absent).
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", Some(1)).replace("\"med\"", "\"medd\""),
            trailer_line(1),
        ]);
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );

        // Malformed unknown_attrs hex value.
        let file = snapshot_file(&[
            header_line(),
            format!(
                r#"{{"record":"route","peer":"{PEER}","peer_asn":{PEER_ASN},"prefix":"10.0.0.0/24","unknown_attrs":[{{"type_code":35,"flags":192,"value":"0zz0"}}]}}"#
            ),
            trailer_line(1),
        ]);
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string().contains("invalid hex value"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn repeated_page_token_exits_two() {
        // Non-advancing: the server keeps returning the same token.
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let server = server_with_pages(vec![
            page(vec![live_route("10.0.0.0", 0)], "p1", 3),
            page(vec![live_route("10.0.1.0", 0)], "p1", 3),
        ])
        .await;
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.to_string()];
        let err = run_against(&server, &pinned).await.unwrap_err();
        assert!(
            err.to_string().contains("repeated page token"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn cyclic_page_token_exits_two() {
        // Duplicate page: p1 -> p2 -> p1 revisits an already-served page.
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let server = server_with_pages(vec![
            page(vec![live_route("10.0.0.0", 0)], "p1", 9),
            page(vec![live_route("10.0.1.0", 0)], "p2", 9),
            page(vec![live_route("10.0.2.0", 0)], "p1", 9),
        ])
        .await;
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.to_string()];
        let err = run_against(&server, &pinned).await.unwrap_err();
        assert!(
            err.to_string().contains("repeated page token"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn total_count_drift_across_pages_exits_two() {
        // page_version is the primary cross-page fence. total_count remains
        // defense in depth for legacy daemons and contract-violating replies.
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let server = server_with_pages(vec![
            page(vec![live_route("10.0.0.0", 0)], "p1", 2),
            page(vec![live_route("10.0.1.0", 0)], "", 3),
        ])
        .await;
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.to_string()];
        let err = run_against(&server, &pinned).await.unwrap_err();
        assert!(
            err.to_string().contains("changed during pagination"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn live_count_short_of_total_exits_two() {
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 3)]).await;
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.to_string()];
        let err = run_against(&server, &pinned).await.unwrap_err();
        assert!(
            err.to_string().contains("fetched 1 routes")
                && err.to_string().contains("total_count 3"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn max_routes_limit_enforced_exits_two() {
        // Snapshot side.
        let file = snapshot_file(&many_route_lines(5));
        let server = server_with_pages(vec![]).await;
        let mut limited = opts(file.path());
        limited.max_routes = 3;
        let err = run_against(&server, &limited).await.unwrap_err();
        assert!(
            err.to_string().contains("max_routes limit exceeded"),
            "unexpected error: {err}"
        );

        // Live side.
        let file = snapshot_file(&many_route_lines(2));
        let server = server_with_pages(many_live_pages(5, 5)).await;
        let mut limited = opts(file.path());
        limited.max_routes = 2;
        let err = run_against(&server, &limited).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("max_routes limit exceeded while fetching"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn max_input_bytes_limit_enforced_exits_two() {
        let file = snapshot_file(&many_route_lines(50));
        let server = server_with_pages(vec![]).await;
        let mut limited = opts(file.path());
        limited.max_input_bytes = 256;
        let err = run_against(&server, &limited).await.unwrap_err();
        assert!(
            err.to_string().contains("max_input_bytes limit exceeded"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn zero_deadline_exits_two_before_starting_a_live_rpc() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let mut zero = opts(file.path());
        zero.deadline_seconds = 0;

        let code = advertised(connection, &zero).await;

        assert_eq!(code, EXIT_INCOMPARABLE);
        assert_eq!(
            server
                .state
                .list_neighbors_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn overflowing_deadline_exits_two_before_starting_a_live_rpc() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let mut overflowing = opts(file.path());
        overflowing.deadline_seconds = u64::MAX;

        let code = advertised(connection, &overflowing).await;

        assert_eq!(code, EXIT_INCOMPARABLE);
        assert_eq!(
            server
                .state
                .list_neighbors_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_deadline_gives_a_later_query_only_the_remaining_budget() {
        let start = Instant::now();
        let deadline = start.checked_add(Duration::from_secs(10)).unwrap();

        with_remaining_budget(deadline, "running the earlier live query", async {
            tokio::time::sleep(Duration::from_secs(7)).await;
            Ok::<_, tonic::Status>(())
        })
        .await
        .unwrap();
        assert_eq!(Instant::now() - start, Duration::from_secs(7));

        let error = with_remaining_budget(deadline, "running the later live query", async {
            tokio::time::sleep(Duration::from_secs(4)).await;
            Ok::<_, tonic::Status>(())
        })
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("deadline expired while running the later live query"),
            "unexpected error: {error}"
        );
        assert_eq!(
            Instant::now() - start,
            Duration::from_secs(10),
            "the later query must receive only the three seconds left by the earlier query"
        );
    }

    #[tokio::test]
    async fn delayed_list_neighbors_exits_two_within_deadline_guard() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let neighbors_gate = server.state.list_neighbors_response.lock().await;
        let mut delayed = opts(file.path());
        delayed.deadline_seconds = DEADLINE_TEST_SECONDS;

        // Red proof: removing the ListNeighbors deadline wrapper leaves this
        // RPC parked on the mock gate until the outer guard fails.
        let code =
            tokio::time::timeout(DEADLINE_TEST_OUTER_GUARD, advertised(connection, &delayed))
                .await
                .expect("ListNeighbors exceeded the aggregate deadline and outer guard");
        drop(neighbors_gate);

        assert_eq!(code, EXIT_INCOMPARABLE);
        assert_eq!(
            server
                .state
                .list_neighbors_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(server.state.list_route_requests.lock().await.is_empty());
    }

    #[tokio::test]
    async fn unavailable_get_global_refuses_equality_before_comparing_routes() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        server
            .state
            .global_failures_remaining
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let result = run_against(&server, &opts(file.path())).await;
        let mut report = Vec::new();
        assert_eq!(emit_diff_result(result, &mut report), EXIT_INCOMPARABLE);
        assert!(report.is_empty());
        assert_eq!(
            server
                .state
                .global_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(server.state.list_route_requests.lock().await.is_empty());
    }

    #[tokio::test]
    async fn delayed_first_advertised_page_exits_two_within_deadline_guard() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let first_page_gate = server.state.list_route_pages.lock().await;
        let mut delayed = opts(file.path());
        delayed.deadline_seconds = DEADLINE_TEST_SECONDS;

        // Red proof: removing the first-page deadline wrapper leaves this RPC
        // parked on the mock gate until the outer guard fails.
        let code =
            tokio::time::timeout(DEADLINE_TEST_OUTER_GUARD, advertised(connection, &delayed))
                .await
                .expect("first advertised-route page exceeded the deadline and outer guard");
        drop(first_page_gate);

        assert_eq!(code, EXIT_INCOMPARABLE);
        assert_eq!(server.state.list_route_requests.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn delayed_later_advertised_page_exits_two_within_deadline_guard() {
        let file = snapshot_file(&many_route_lines(2));
        let server = server_with_pages(many_live_pages(2, 1)).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let first_page_gate = server.state.list_route_pages.lock().await;
        let mut delayed = opts(file.path());
        delayed.deadline_seconds = DEADLINE_TEST_SECONDS;

        let diff_task = tokio::spawn(async move { advertised(connection, &delayed).await });
        wait_for_route_requests(&server, 1).await;

        // The server is already queued for page one. Queue this gate behind
        // it, then release page one: FIFO mutex ordering lets page one return
        // and deterministically parks page two.
        let state = std::sync::Arc::clone(&server.state);
        let (gate_acquired_tx, gate_acquired_rx) = tokio::sync::oneshot::channel();
        let (gate_release_tx, gate_release_rx) = tokio::sync::oneshot::channel();
        let later_page_gate = tokio::spawn(async move {
            let guard = state.list_route_pages.lock().await;
            let _ = gate_acquired_tx.send(());
            let _ = gate_release_rx.await;
            drop(guard);
        });
        drop(first_page_gate);
        tokio::time::timeout(DEADLINE_TEST_OUTER_GUARD, gate_acquired_rx)
            .await
            .expect("later-page gate was not acquired")
            .expect("later-page gate task exited early");
        wait_for_route_requests(&server, 2).await;

        // Red proof: removing the per-page wrapper lets the second RPC outlive
        // the shared budget and makes this outer guard fail.
        let code = tokio::time::timeout(DEADLINE_TEST_OUTER_GUARD, diff_task)
            .await
            .expect("later advertised-route page exceeded the deadline and outer guard")
            .expect("diff task panicked");
        let _ = gate_release_tx.send(());
        later_page_gate
            .await
            .expect("later-page gate task panicked");

        assert_eq!(code, EXIT_INCOMPARABLE);
        assert_eq!(server.state.list_route_requests.lock().await.len(), 2);
    }

    #[tokio::test]
    async fn unavailable_peer_refuses_equal_verdict() {
        // Snapshot and live route sets would compare clean, but the peer is
        // not configured on the daemon: the aggregate equal verdict must be
        // refused (exit 2), never 0.
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = spawn_mock_server(None).await; // no neighbors configured
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE, "output was:\n{rendered}");
        assert!(rendered.contains("not configured on the daemon"));
        assert!(rendered.contains("incomparable"));
    }

    /// A retention-only row (a down dynamic neighbor whose stale routes the
    /// RIB still retains) has no session to advertise to, so it is refused
    /// as not configured. Treating it as a neighbor compares it instead.
    #[tokio::test]
    async fn retention_only_neighbor_refuses_equal_verdict() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = spawn_mock_server(None).await;
        let mut row = neighbor(PEER, PEER_ASN);
        row.retention_only = Some(true);
        *server.state.list_neighbors_response.lock().await = vec![row];
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE, "output was:\n{rendered}");
        assert!(rendered.contains("not configured on the daemon"));
    }

    #[tokio::test]
    async fn snapshot_asn_mismatch_refuses_equal_verdict() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = spawn_mock_server(None).await;
        *server.state.list_neighbors_response.lock().await = vec![neighbor(PEER, 64999)];
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE, "output was:\n{rendered}");
        assert!(rendered.contains("ASN mismatch"));
    }

    #[tokio::test]
    async fn empty_tables_without_negotiation_refuse_equality() {
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.into()];
        let server = server_with_pages(vec![page(vec![], "", 0)]).await;
        let mut down = neighbor(PEER, PEER_ASN);
        down.state = server_proto::SessionState::Idle as i32;
        down.negotiation_available = Some(false);
        down.negotiated_session = None;
        *server.state.list_neighbors_response.lock().await = vec![down];
        let (reason, code) = run_against(&server, &pinned).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE, "{reason}");
        assert!(reason.contains("negotiation unavailable"));
    }

    #[tokio::test]
    async fn empty_tables_on_a_vpn_only_peer_are_incomparable() {
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.into()];
        let server = server_with_pages(vec![page(vec![], "", 0)]).await;
        let mut peer = neighbor(PEER, PEER_ASN);
        peer.negotiated_session.as_mut().unwrap().families = vec!["l3vpn_ipv4_unicast".into()];
        *server.state.list_neighbors_response.lock().await = vec![peer];
        assert_eq!(
            run_against(&server, &pinned).await.unwrap().1,
            EXIT_INCOMPARABLE
        );
    }

    #[tokio::test]
    async fn empty_tables_with_negotiation_are_in_sync() {
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.into()];
        let server = server_with_pages(vec![page(vec![], "", 0)]).await;
        let (rendered, code) = run_against(&server, &pinned).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "{rendered}");
    }

    #[tokio::test]
    async fn live_routes_without_negotiation_still_compare() {
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let mut pinned = opts(file.path());
        pinned.peers = vec![PEER.into()];
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let mut older = neighbor(PEER, PEER_ASN);
        older.negotiation_available = None;
        older.negotiated_session = None;
        *server.state.list_neighbors_response.lock().await = vec![older];
        let (rendered, code) = run_against(&server, &pinned).await.unwrap();
        assert_eq!(code, EXIT_DIVERGENT, "{rendered}");
    }

    #[tokio::test]
    async fn requested_family_requires_observed_negotiation() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = spawn_mock_server(None).await;
        let mut v6 = opts(file.path());
        v6.peers = vec![PEER.into()];
        v6.families = vec!["ipv6_unicast".into()];
        let mut peer = neighbor(PEER, PEER_ASN);
        peer.negotiated_session
            .as_mut()
            .unwrap()
            .families
            .truncate(1);
        for available in [Some(true), Some(false), None] {
            peer.negotiation_available = available;
            if available != Some(true) {
                peer.negotiated_session = None;
            }
            *server.state.list_neighbors_response.lock().await = vec![peer.clone()];
            *server.state.list_route_pages.lock().await = vec![page(vec![], "", 0)];
            let (rendered, code) = run_against(&server, &v6).await.unwrap();
            assert_eq!(code, EXIT_INCOMPARABLE, "output was:\n{rendered}");
            assert!(rendered.contains("family ipv6_unicast"));
        }
        assert!(server.state.list_route_requests.lock().await.is_empty());
    }

    #[tokio::test]
    async fn requested_family_not_configured_refuses_equal_verdict() {
        let file = snapshot_file(&[header_line(), trailer_line(0)]);
        let server = spawn_mock_server(None).await;
        let mut peer = neighbor(PEER, PEER_ASN);
        peer.config.as_mut().unwrap().families.truncate(1);
        peer.negotiated_session = None;
        *server.state.list_neighbors_response.lock().await = vec![peer];
        let mut v6 = opts(file.path());
        v6.peers = vec![PEER.into()];
        v6.families = vec!["ipv6_unicast".into()];
        let (rendered, code) = run_against(&server, &v6).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE, "output was:\n{rendered}");
        assert!(rendered.contains("family ipv6_unicast"));
    }

    #[tokio::test]
    async fn med_attr_zero_and_absence_compare_exactly() {
        // Load-bearing: dropping `med_attr` loses the explicit zero, and
        // treating an absent MED as 0 makes the absent route diverge.
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", Some(0)),
            route_line("10.0.1.0/24", None),
            trailer_line(2),
        ]);
        let server = server_with_pages(vec![page(
            vec![
                live_route_with_med_attr("10.0.0.0", Some(0)),
                live_route_with_med_attr("10.0.1.0", None),
            ],
            "",
            2,
        )])
        .await;
        let mut json_opts = opts(file.path());
        json_opts.json = true;
        let (rendered, code) = run_against(&server, &json_opts).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        let value: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        let notes = value["live_source_notes"].as_array().unwrap();
        assert!(
            notes
                .iter()
                .all(|n| !n.as_str().unwrap().starts_with("med:")),
            "the retired MED caveat returned: {notes:?}"
        );
        assert!(!notes.is_empty(), "structural notes remain");
    }

    /// The advertised view keeps the `LOCAL_PREF` of an import policy, which no
    /// UPDATE to an eBGP neighbor carries. An iBGP neighbor always gets one.
    #[tokio::test]
    async fn local_pref_compares_as_sent() {
        const IBGP: u32 = 65001; // the mock daemon's own ASN
        for (asn, snapshot, live, ignore, expected) in [
            (PEER_ASN, None, Some(200), None, None),
            (PEER_ASN, Some(100), None, None, None),
            (PEER_ASN, Some(100), Some(200), None, None),
            (IBGP, Some(100), None, None, None),
            (IBGP, None, Some(100), None, None),
            (IBGP, Some(100), None, Some("med"), None),
            (
                IBGP,
                Some(100),
                Some(200),
                None,
                Some("local_pref: 100 -> 200"),
            ),
            (IBGP, Some(200), None, None, Some("local_pref: 200 -> 100")),
            (IBGP, Some(300), Some(200), Some("local_pref"), None),
        ] {
            let case = format!("AS{asn}: {snapshot:?} against {live:?}");
            let mut record: serde_json::Value =
                serde_json::from_str(&route_line("10.0.0.0/24", None)).unwrap();
            record["peer_asn"] = asn.into();
            if let Some(value) = snapshot {
                record["local_pref"] = value.into();
            }
            let file = snapshot_file(&[header_line(), record.to_string(), trailer_line(1)]);
            let mut route = live_route("10.0.0.0", 0);
            route.local_pref_attr = live;
            let server = server_with_pages(vec![page(vec![route], "", 1)]).await;
            *server.state.list_neighbors_response.lock().await = vec![neighbor(PEER, asn)];
            let mut opts = opts(file.path());
            if let Some(name) = ignore {
                opts.ignore_attributes.push(name.to_string());
            }
            let (rendered, code) = run_against(&server, &opts).await.unwrap();
            assert!(rendered.contains("left out on both sides for eBGP neighbors"));
            if let Some(expected) = expected {
                assert_eq!(code, EXIT_DIVERGENT, "{case}: {rendered}");
                assert!(rendered.contains(expected), "{case}: {rendered}");
            } else {
                assert_eq!(code, EXIT_IN_SYNC, "{case}: {rendered}");
            }
        }
    }

    /// What the wire carries for an LLGR-stale route on iBGP depends on the
    /// neighbor's LLGR capability, which the API does not show. On eBGP the
    /// community is always there.
    #[tokio::test]
    async fn llgr_stale_routes_compare_as_sent_or_not_at_all() {
        const IBGP: u32 = 65001; // the mock daemon's own ASN
        const BOTH: &[&str] = &["local_pref", "communities"];
        for (asn, flag, stored, ignore, expected) in [
            (IBGP, true, true, &[][..], EXIT_INCOMPARABLE),
            (IBGP, false, true, &[], EXIT_INCOMPARABLE),
            (IBGP, true, true, &["local_pref"], EXIT_INCOMPARABLE),
            (IBGP, true, true, BOTH, EXIT_IN_SYNC),
            (PEER_ASN, true, true, &[], EXIT_IN_SYNC),
            (PEER_ASN, true, false, &[], EXIT_IN_SYNC),
        ] {
            let mut record: serde_json::Value =
                serde_json::from_str(&route_line("10.0.0.0/24", None)).unwrap();
            record["peer_asn"] = asn.into();
            record["local_pref"] = 100.into();
            record["communities"] = serde_json::json!(["LLGR_STALE"]);
            let file = snapshot_file(&[header_line(), record.to_string(), trailer_line(1)]);
            let mut route = live_route("10.0.0.0", 0);
            route.llgr_stale = flag;
            route.communities = stored.then_some(COMMUNITY_LLGR_STALE).into_iter().collect();
            let server = server_with_pages(vec![page(vec![route], "", 1)]).await;
            *server.state.list_neighbors_response.lock().await = vec![neighbor(PEER, asn)];
            let mut opts = opts(file.path());
            opts.ignore_attributes = ignore.iter().map(|&name| name.to_owned()).collect();
            let (rendered, code) = run_against(&server, &opts).await.unwrap();
            assert_eq!(code, expected, "AS{asn} {ignore:?}: {rendered}");
            assert_eq!(
                rendered.contains("1 LLGR-stale route(s)"),
                expected == EXIT_INCOMPARABLE,
                "{rendered}"
            );
        }
    }

    #[tokio::test]
    async fn partial_flag_of_a_community_is_not_compared_live() {
        let mut record: serde_json::Value =
            serde_json::from_str(&route_line("10.0.0.0/24", None)).unwrap();
        record["communities"] = serde_json::json!(["65001:7"]);
        for (value, expected) in [("", EXIT_IN_SYNC), ("fde90007", EXIT_DIVERGENT)] {
            record["unknown_attrs"] =
                serde_json::json!([{"flags": 224, "type_code": 8, "value": value}]);
            let file = snapshot_file(&[header_line(), record.to_string(), trailer_line(1)]);
            let mut route = live_route("10.0.0.0", 0);
            route.communities = vec![(65001 << 16) | 7];
            let server = server_with_pages(vec![page(vec![route], "", 1)]).await;
            let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
            assert_eq!(code, expected, "{rendered}");
        }
    }

    #[tokio::test]
    async fn ignore_attribute_med_suppresses_divergence_and_is_reported() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", Some(10)),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 20)], "", 1)]).await;
        let mut ignoring = opts(file.path());
        ignoring.ignore_attributes = vec!["med".to_string()];
        ignoring.json = true;
        let (rendered, code) = run_against(&server, &ignoring).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        let value: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(value["ignored_attributes"], serde_json::json!(["med"]));
        assert!(
            value["live_source_notes"]
                .as_array()
                .is_some_and(|n| !n.is_empty())
        );
        assert_eq!(value["schema"], ribdiff::SCHEMA_VERSION);

        // Human output carries the same normalization disclosures.
        let mut human = opts(file.path());
        human.ignore_attributes = vec!["med".to_string()];
        *server.state.list_route_pages.lock().await =
            vec![page(vec![live_route("10.0.0.0", 20)], "", 1)];
        let (rendered, _) = run_against(&server, &human).await.unwrap();
        assert!(rendered.contains("ignored attributes: med"));
        assert!(rendered.contains("live-source notes:"));
    }

    #[tokio::test]
    async fn output_is_byte_identical_across_runs() {
        let lines = [
            header_line(),
            route_line("10.0.0.0/24", Some(10)),
            route_line("10.0.1.0/24", None),
            trailer_line(2),
        ];
        let file = snapshot_file(&lines);
        let pages = || {
            vec![page(
                vec![live_route("10.0.0.0", 20), live_route("10.0.2.0", 0)],
                "",
                2,
            )]
        };
        let server = server_with_pages(pages()).await;
        let (first_human, first_code) = run_against(&server, &opts(file.path())).await.unwrap();
        *server.state.list_route_pages.lock().await = pages();
        let (second_human, second_code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(first_human, second_human);
        assert_eq!(first_code, second_code);
        assert_eq!(first_code, EXIT_DIVERGENT);

        let mut json_opts = opts(file.path());
        json_opts.json = true;
        *server.state.list_route_pages.lock().await = pages();
        let (first_json, _) = run_against(&server, &json_opts).await.unwrap();
        *server.state.list_route_pages.lock().await = pages();
        let (second_json, _) = run_against(&server, &json_opts).await.unwrap();
        assert_eq!(first_json, second_json);
    }

    /// Golden-fixture matrix for the incumbent snapshot adapters
    /// (LAN-308): each converter's output over a raw capture from a real
    /// M83 lab container must match its checked-in golden byte for byte
    /// (upstream schema drift breaks these first), parse as a valid
    /// `rbgp-ribsnap/2` snapshot, and diff clean against a mock daemon
    /// seeded with the same capture's wire-truth values under the
    /// adapter's documented ignore set.
    ///
    /// Fixture provenance + refresh procedure: deploy the M83 lab
    /// (tests/interop/m83-routeserver-multistack.clab.yml), start
    /// BIRD/gobgpd and inject the GoBGP member routes per the M83 test
    /// script, apply the attribute-marking route-map on FRR so the
    /// capture exercises MED + communities
    /// (`route-map RSOUT permit 10` + `set metric 55` +
    /// `set community 65003:99`, applied out toward 10.83.3.1), then:
    ///
    ///   bird:  birdc show route export routeserver all
    ///   frr:   vtysh -c "show ip bgp neighbor 10.83.3.1 \
    ///            advertised-routes detail json"   (and the summary
    ///            form, kept as the refusal fixture)
    ///   gobgp: gobgp neighbor 10.83.2.1 adj-out -j
    ///
    /// BIRD 3.3.1's retained Adj-RIB-Out was captured separately with:
    ///
    ///   birdc show route export table target_member.ipv4 all
    ///
    /// Build `bird:3.3.1` from `tests/interop/Dockerfile.bird3` (upstream
    /// tag commit 695c7b74). The disposable topology is source AS64501
    /// 10.92.6.11 -> RS AS65500 10.92.6.12 -> target AS64502 10.92.6.13;
    /// the RS uses `fixtures/import/bird3.conf`. Source announces
    /// 203.0.113.0/24 with IGP origin, path 64501, next hop 10.92.6.11,
    /// MED 120, community 64501:111, and large community 64501:92:6.
    /// Wait for both RS protocols to reach Established before capture.
    ///
    /// Versions at capture: BIRD 2.0.12 / 3.3.1, FRR 10.3.1,
    /// GoBGP 3.37.0.
    /// The M92 GoBGP 4.7.0 dual-stack fixture was captured toward target
    /// 192.0.2.11 / AS64510 and merged deterministically with:
    ///
    ///   gobgp neighbor 192.0.2.11 adj-out -a ipv4 -j > adj-out-v4.json
    ///   gobgp neighbor 192.0.2.11 adj-out -a ipv6 -j > adj-out-v6.json
    ///   jq -S -s '.[0] * .[1]' adj-out-v4.json adj-out-v6.json \
    ///       > gobgp-v47-m92-adjout.json
    ///
    /// GoBGP's raw `peer-address` fields identify the source paths
    /// (192.0.2.12/.13); the ribsnap `peer` is the export target
    /// (192.0.2.11), supplied with `--peer` during conversion.
    /// M103's GoBGP 4.8 oracle is the archived M92 object with only
    /// recursive `age` deletion. Hosted M103 captures must compare to
    /// both objects after precisely that deletion before conversion.
    /// Regenerate the .expected.ndjson goldens by re-running the
    /// converters with the per-adapter arguments below (`--generation
    /// 7` for M83, `--generation 92` for M92, and `--generation 103`
    /// for M103).
    mod adapters {
        use super::*;

        const GENERATION: &str = "7";

        #[derive(Clone, Copy)]
        struct Converter {
            script: &'static str,
            raw_fixture: &'static str,
            golden: &'static str,
            peer: &'static str,
            peer_asn: u32,
            source: &'static str,
            generation: &'static str,
        }

        const BIRD: Converter = Converter {
            script: "bird2-export-to-ribsnap.py",
            raw_fixture: "bird-m83-export.txt",
            golden: "bird-m83.expected.ndjson",
            peer: "10.83.1.1",
            peer_asn: 65500,
            source: "m83-bird-member",
            generation: GENERATION,
        };
        const BIRD3: Converter = Converter {
            script: "bird2-export-to-ribsnap.py",
            raw_fixture: "bird3-export-table.txt",
            golden: "bird3-export-table.expected.ndjson",
            peer: "10.92.6.13",
            peer_asn: 64502,
            source: "bird-3.3.1-export-table",
            generation: "1",
        };
        const FRR: Converter = Converter {
            script: "frr-advertised-to-ribsnap.py",
            raw_fixture: "frr-m83-advertised-detail.json",
            golden: "frr-m83.expected.ndjson",
            peer: "10.83.3.1",
            peer_asn: 65500,
            source: "m83-frr-member",
            generation: GENERATION,
        };
        const GOBGP: Converter = Converter {
            script: "gobgp-adjout-to-ribsnap.py",
            raw_fixture: "gobgp-m83-adjout.json",
            golden: "gobgp-m83.expected.ndjson",
            peer: "10.83.2.1",
            peer_asn: 65500,
            source: "m83-gobgp-member",
            generation: GENERATION,
        };
        const GOBGP_V47: Converter = Converter {
            script: "gobgp-adjout-to-ribsnap.py",
            raw_fixture: "gobgp-v47-m92-adjout.json",
            golden: "gobgp-v47-m92.expected.ndjson",
            peer: "192.0.2.11",
            peer_asn: 64510,
            source: "m92-gobgp-v4.7-incumbent",
            generation: "92",
        };
        const GOBGP_V48: Converter = Converter {
            script: "gobgp-adjout-to-ribsnap.py",
            raw_fixture: "gobgp-v48-m103-adjout.json",
            golden: "gobgp-v48-m103.expected.ndjson",
            peer: "192.0.2.11",
            peer_asn: 64510,
            source: "m103-gobgp-v4.8-incumbent",
            generation: "103",
        };

        fn fixture_path(name: &str) -> std::path::PathBuf {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/ribsnap")
                .join(name)
        }

        fn converter_output_for_path(
            converter: &Converter,
            input: &std::path::Path,
        ) -> std::process::Output {
            let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../scripts/ribsnap")
                .join(converter.script);
            std::process::Command::new("python3")
                .arg(script)
                .args(["--peer", converter.peer])
                .args(["--peer-asn", &converter.peer_asn.to_string()])
                .args(["--source", converter.source])
                .args(["--generation", converter.generation])
                .arg(input)
                .output()
                .expect("python3 must be runnable for the adapter golden tests")
        }

        fn converter_output(converter: &Converter) -> std::process::Output {
            converter_output_for_path(converter, &fixture_path(converter.raw_fixture))
        }

        fn converter_route_from_text(converter: &Converter, input: &str) -> serde_json::Value {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(input.as_bytes()).unwrap();
            let output = converter_output_for_path(converter, file.path());
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            serde_json::from_slice(output.stdout.split(|byte| *byte == b'\n').nth(1).unwrap())
                .unwrap()
        }

        /// BIRD and GoBGP expose MED presence, so removing either producer's
        /// unconditional assignment makes one of these explicit-zero rows red.
        #[test]
        fn presence_aware_adapters_preserve_explicit_med_zero() {
            let bird = converter_route_from_text(
                &BIRD3,
                "BIRD 3.3.1 ready.\n203.0.113.0/24 [source 01:00:00] * (0) [AS64501i]\n\tbgp_med: 0\n",
            );
            let gobgp = converter_route_from_text(
                &GOBGP,
                r#"{"203.0.113.0/24":[{"attrs":[{"type":4,"metric":0}]}]}"#,
            );
            assert_eq!(bird["med"], 0);
            assert_eq!(gobgp["med"], 0);
        }

        /// Real BIRD 2.19.3 output: a route whose filters removed every
        /// community has blank attribute lines, and one with many
        /// communities continues them on lines with two tabs. The blank
        /// lists compare equal to absent attributes, and no continued value
        /// is lost.
        #[tokio::test]
        async fn bird_blank_and_continued_community_lists_diff_clean() {
            let mut converter = BIRD;
            converter.raw_fixture = "bird-2.19.3-communities.txt";
            let output = converter_output(&converter);
            assert!(output.status.success(), "{output:?}");
            let mut snapshot = tempfile::NamedTempFile::new().unwrap();
            snapshot.write_all(&output.stdout).unwrap();
            let route = |prefix| wire_route(prefix, 24, "", vec![]);
            let routes = vec![
                route("203.0.113.0"),
                server_proto::Route {
                    communities: (1..=120).map(|value| (65001 << 16) | value).collect(),
                    large_communities: (1..=60).map(|value| format!("65001:7:{value}")).collect(),
                    ..route("203.0.114.0")
                },
                server_proto::Route {
                    communities: vec![(65001 << 16) | 111],
                    large_communities: vec!["65001:1:1".to_string()],
                    ..route("203.0.115.0")
                },
                route("203.0.116.0"),
            ];
            let server = wire_truth_server(&converter, routes).await;
            let mut opts = opts(snapshot.path());
            opts.ignore_attributes = ["as_path", "next_hop", "origin"].map(String::from).into();
            let (rendered, code) = run_against(&server, &opts).await.unwrap();
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            assert!(rendered.contains("matched 4"));
        }

        /// A capture cut off inside a community attribute, or with a value
        /// that is no community, is refused with nothing on stdout.
        #[test]
        fn bird_cut_off_or_malformed_communities_are_refused() {
            for (attribute, message) in [
                ("BGP.community: ", "cut off"),
                ("BGP.large_community:", "cut off"),
                ("BGP.community: (65001,1)", "cut off"),
                ("BGP.community: (65001,1) (650\n", "unparseable"),
                ("BGP.community: 65001:1\n", "unparseable"),
                ("BGP.community: (65001,1,1)\n", "unparseable"),
                ("BGP.large_community: (65001,1)\n", "unparseable"),
                ("BGP.community: (65001,1)\n\t\t(65001,x)\n", "unparseable"),
            ] {
                let mut file = tempfile::NamedTempFile::new().unwrap();
                write!(
                    file,
                    "Table master4:\n203.0.113.0/24       unicast [m1 10:14:17.078] * (100)\n\t{attribute}"
                )
                .unwrap();
                let output = converter_output_for_path(&BIRD, file.path());
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(output.status.code(), Some(2), "{attribute:?}: {stderr}");
                assert!(output.stdout.is_empty());
                assert!(stderr.contains(message), "{attribute:?}: {stderr}");
            }
        }

        /// Converter stdout must match the golden byte for byte and the
        /// golden must parse as a complete, valid snapshot.
        fn check_golden(converter: &Converter) -> SnapshotData {
            let output = converter_output(converter);
            assert!(
                output.status.success(),
                "{} failed: {}",
                converter.script,
                String::from_utf8_lossy(&output.stderr)
            );
            let golden_path = fixture_path(converter.golden);
            // BLESS=1 rewrites the golden (fixture refresh; review the diff).
            if std::env::var_os("BLESS").is_some() {
                std::fs::write(&golden_path, &output.stdout).unwrap();
            }
            let golden = std::fs::read(&golden_path).unwrap();
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&golden),
                "{} output diverged from {} — an upstream output-format \
                 change or a converter regression",
                converter.script,
                converter.golden
            );
            let opts = opts(&golden_path);
            parse_snapshot(
                &golden[..],
                &opts.against,
                opts.max_routes,
                opts.max_input_bytes,
                &[],
                &BTreeSet::new(),
                &[],
            )
            .expect("golden snapshot must parse as rbgp-ribsnap/2")
        }

        /// Mock daemon advertising the wire-truth routes captured from
        /// the same lab (what `rbgp rib recv` on the RS reported each
        /// member actually put on the wire).
        async fn wire_truth_server(
            converter: &Converter,
            routes: Vec<server_proto::Route>,
        ) -> crate::test_support::MockServerHandle {
            let server = spawn_mock_server(None).await;
            *server.state.list_neighbors_response.lock().await =
                vec![neighbor(converter.peer, converter.peer_asn)];
            let total = routes.len() as u64;
            *server.state.list_route_pages.lock().await = vec![page(routes, "", total)];
            server
        }

        fn wire_route(
            prefix: &str,
            len: u32,
            next_hop: &str,
            as_path: Vec<u32>,
        ) -> server_proto::Route {
            server_proto::Route {
                prefix: prefix.to_string(),
                prefix_length: len,
                next_hop: next_hop.to_string(),
                origin: 0, // all M83 member routes were IGP-origin
                as_path,
                ..Default::default()
            }
        }

        async fn diff_golden_against(
            converter: &Converter,
            server: &crate::test_support::MockServerHandle,
            ignore: &[&str],
        ) -> (String, i32) {
            let mut opts = opts(&fixture_path(converter.golden));
            opts.ignore_attributes = ignore.iter().map(|s| s.to_string()).collect();
            run_against(server, &opts).await.unwrap()
        }

        #[tokio::test]
        async fn bird_golden_matches_and_diffs_clean() {
            // Pins the golden this test exercises (stable-surface inventory).
            assert_eq!(BIRD.golden, "bird-m83.expected.ndjson");
            check_golden(&BIRD);
            // Wire truth from the lab: BIRD advertised 4 statics with
            // next hop 10.83.1.2 and path [65001]. The BIRD export view
            // omits as_path/next_hop/origin for locally-originated
            // routes (pre-encoding view), hence the documented ignore
            // set; MED and communities compare for real.
            let routes = vec![
                server_proto::Route {
                    communities: vec![(65001 << 16) | 666],
                    ..wire_route("100.65.0.0", 24, "10.83.1.2", vec![65001])
                },
                wire_route("100.69.0.0", 24, "10.83.1.2", vec![65001]),
                wire_route("100.70.0.0", 24, "10.83.1.2", vec![65001]),
                server_proto::Route {
                    med_attr: Some(120),
                    communities: vec![(65001 << 16) | 111],
                    large_communities: vec!["65001:1:1".to_string()],
                    ..wire_route("203.0.113.0", 24, "10.83.1.2", vec![65001])
                },
            ];
            let server = wire_truth_server(&BIRD, routes).await;
            let (rendered, code) =
                diff_golden_against(&BIRD, &server, &["as_path", "next_hop", "origin"]).await;
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            assert!(rendered.contains("matched 4"));
        }

        /// Real BIRD 3.3.1 retained Adj-RIB-Out: lowercase attribute aliases
        /// and its destination-less route head must survive byte-for-byte and
        /// compare deterministically without an ignore set.
        #[tokio::test]
        async fn bird3_export_table_golden_diffs_clean_without_ignores() {
            assert_eq!(BIRD3.golden, "bird3-export-table.expected.ndjson");
            check_golden(&BIRD3);
            let routes = vec![server_proto::Route {
                med_attr: Some(120),
                communities: vec![(64501 << 16) | 111],
                large_communities: vec!["64501:92:6".to_string()],
                ..wire_route("203.0.113.0", 24, "10.92.6.11", vec![64501])
            }];
            let first_server = wire_truth_server(&BIRD3, routes.clone()).await;
            let second_server = wire_truth_server(&BIRD3, routes).await;
            let first = diff_golden_against(&BIRD3, &first_server, &[]).await;
            let second = diff_golden_against(&BIRD3, &second_server, &[]).await;
            assert_eq!(first, second, "identical inputs must render identically");
            assert_eq!(first.1, EXIT_IN_SYNC, "output was:\n{}", first.0);
            assert!(first.0.contains("matched 1"));
        }

        #[tokio::test]
        async fn frr_golden_matches_and_diffs_clean() {
            // Pins the golden this test exercises (stable-surface inventory).
            assert_eq!(FRR.golden, "frr-m83.expected.ndjson");
            check_golden(&FRR);
            // Wire truth: FRR advertised 3 networks with the RSOUT
            // route-map applied (MED 55, community 65003:99), path
            // [65003], next hop 10.83.3.2. The FRR detail view shows
            // pre-prepend AS path and placeholder next hops for
            // self-originated routes, hence the documented ignore set;
            // origin, MED, and communities compare for real.
            let routes = ["100.67.0.0", "100.68.0.0", "100.70.0.0"]
                .into_iter()
                .map(|p| server_proto::Route {
                    med_attr: Some(55),
                    communities: vec![(65003 << 16) | 99],
                    ..wire_route(p, 24, "10.83.3.2", vec![65003])
                })
                .collect();
            let server = wire_truth_server(&FRR, routes).await;
            let (rendered, code) =
                diff_golden_against(&FRR, &server, &["as_path", "next_hop"]).await;
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            assert!(rendered.contains("matched 3"));
        }

        #[tokio::test]
        async fn gobgp_golden_matches_and_diffs_clean() {
            // Pins the golden this test exercises (stable-surface inventory).
            assert_eq!(GOBGP.golden, "gobgp-m83.expected.ndjson");
            check_golden(&GOBGP);
            // GoBGP adj-out is the true post-policy Adj-RIB-Out (own
            // ASN prepended, next hop rewritten): full attribute
            // comparison, no ignores.
            let routes = vec![
                wire_route("100.65.0.0", 24, "10.83.2.2", vec![65002]),
                server_proto::Route {
                    med_attr: Some(77),
                    communities: vec![(65002 << 16) | 222],
                    large_communities: vec!["65002:2:2".to_string()],
                    ..wire_route("100.66.0.0", 24, "10.83.2.2", vec![65002])
                },
            ];
            let server = wire_truth_server(&GOBGP, routes).await;
            let (rendered, code) = diff_golden_against(&GOBGP, &server, &[]).await;
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            assert!(rendered.contains("matched 2"));
        }

        /// GoBGP v4.7 M92 captures both unicast families and full core
        /// attributes; removing MP_REACH handling or this producer's
        /// inventory entry makes the golden/stable-surface gates red.
        #[tokio::test]
        async fn gobgp_v47_golden_matches_and_diffs_clean() {
            assert_eq!(GOBGP_V47.golden, "gobgp-v47-m92.expected.ndjson");
            check_golden(&GOBGP_V47);
            let routes = vec![
                server_proto::Route {
                    med_attr: Some(92),
                    communities: vec![(64501 << 16) | 92],
                    large_communities: vec!["64501:92:4".to_string()],
                    ..wire_route("198.51.100.0", 24, "192.0.2.12", vec![64501])
                },
                wire_route("203.0.113.0", 24, "192.0.2.13", vec![64502]),
                server_proto::Route {
                    med_attr: Some(192),
                    communities: vec![(64501 << 16) | 192],
                    large_communities: vec!["64501:92:6".to_string()],
                    ..wire_route("2001:db8:9201::", 48, "2001:db8:92::12", vec![64501])
                },
                wire_route("2001:db8:9202::", 48, "2001:db8:92::13", vec![64502]),
            ];
            let server = wire_truth_server(&GOBGP_V47, routes).await;
            let mut json_opts = opts(&fixture_path(GOBGP_V47.golden));
            json_opts.json = true;
            let (rendered, code) = run_against(&server, &json_opts).await.unwrap();
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            let report: serde_json::Value = serde_json::from_str(&rendered).unwrap();
            assert_eq!(
                report["summaries"],
                serde_json::json!([
                    {
                        "peer": {
                            "address": "192.0.2.11",
                            "asn": 64510,
                            "distinguisher": null
                        },
                        "family": {"afi": 1, "safi": 1},
                        "matched": 2,
                        "incumbent_only": 0,
                        "rustbgpd_only": 0,
                        "attribute_changed": 0,
                        "multiplicity_changed": 0
                    },
                    {
                        "peer": {
                            "address": "192.0.2.11",
                            "asn": 64510,
                            "distinguisher": null
                        },
                        "family": {"afi": 2, "safi": 1},
                        "matched": 2,
                        "incumbent_only": 0,
                        "rustbgpd_only": 0,
                        "attribute_changed": 0,
                        "multiplicity_changed": 0
                    }
                ])
            );
            assert_eq!(report["entries"], serde_json::json!([]));
            assert_eq!(report["ignored_attributes"], serde_json::json!([]));
        }

        fn remove_recursive_age(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(object) => {
                    object.remove("age");
                    for child in object.values_mut() {
                        remove_recursive_age(child);
                    }
                }
                serde_json::Value::Array(array) => {
                    for child in array {
                        remove_recursive_age(child);
                    }
                }
                _ => {}
            }
        }

        /// M103 keeps M92 immutable and admits no GoBGP 4.7 -> 4.8 raw
        /// delta except recursive `age`. The versioned golden may change
        /// only its header source/generation; route records and trailer
        /// remain byte-identical and still diff clean against wire truth.
        #[tokio::test]
        async fn gobgp_v48_matches_v47_except_age_and_versioned_header() {
            assert_eq!(GOBGP_V48.golden, "gobgp-v48-m103.expected.ndjson");
            check_golden(&GOBGP_V48);

            let v47_text = std::fs::read_to_string(fixture_path(GOBGP_V47.raw_fixture)).unwrap();
            let v48_text = std::fs::read_to_string(fixture_path(GOBGP_V48.raw_fixture)).unwrap();
            assert!(!v48_text.contains("\"age\""));
            let mut v47_raw: serde_json::Value = serde_json::from_str(&v47_text).unwrap();
            let mut v48_raw: serde_json::Value = serde_json::from_str(&v48_text).unwrap();
            remove_recursive_age(&mut v47_raw);
            remove_recursive_age(&mut v48_raw);
            assert_eq!(v47_raw, v48_raw, "non-age GoBGP raw delta");

            let v47_golden = std::fs::read_to_string(fixture_path(GOBGP_V47.golden)).unwrap();
            let v48_golden = std::fs::read_to_string(fixture_path(GOBGP_V48.golden)).unwrap();
            let v47_lines: Vec<_> = v47_golden.lines().collect();
            let v48_lines: Vec<_> = v48_golden.lines().collect();
            assert_eq!(&v47_lines[1..], &v48_lines[1..]);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(v48_lines[0]).unwrap(),
                serde_json::json!({
                    "record": "header",
                    "schema": "rbgp-ribsnap/2",
                    "source": "gobgp-adjout/1 view=adj-rib-out-capture m103-gobgp-v4.8-incumbent",
                    "generation": 103
                })
            );

            let routes = vec![
                server_proto::Route {
                    med_attr: Some(92),
                    communities: vec![(64501 << 16) | 92],
                    large_communities: vec!["64501:92:4".to_string()],
                    ..wire_route("198.51.100.0", 24, "192.0.2.12", vec![64501])
                },
                wire_route("203.0.113.0", 24, "192.0.2.13", vec![64502]),
                server_proto::Route {
                    med_attr: Some(192),
                    communities: vec![(64501 << 16) | 192],
                    large_communities: vec!["64501:92:6".to_string()],
                    ..wire_route("2001:db8:9201::", 48, "2001:db8:92::12", vec![64501])
                },
                wire_route("2001:db8:9202::", 48, "2001:db8:92::13", vec![64502]),
            ];
            let server = wire_truth_server(&GOBGP_V48, routes).await;
            let (rendered, code) = diff_golden_against(&GOBGP_V48, &server, &[]).await;
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            assert!(rendered.contains("ipv4_unicast: matched 2"));
            assert!(rendered.contains("ipv6_unicast: matched 2"));
        }

        /// The explained-difference outcome from the lab: the RS
        /// rejected 100.68.0.0/24 at import (RPKI-invalid per the M83
        /// VRP fixture), so the incumbent-side capture carries one
        /// route the rustbgpd side does not — exit 1 with an
        /// incumbent-only row, never a false "in sync".
        #[tokio::test]
        async fn frr_rov_rejection_reads_as_incumbent_only() {
            let routes = ["100.67.0.0", "100.70.0.0"]
                .into_iter()
                .map(|p| server_proto::Route {
                    med_attr: Some(55),
                    communities: vec![(65003 << 16) | 99],
                    ..wire_route(p, 24, "10.83.3.2", vec![65003])
                })
                .collect();
            let server = wire_truth_server(&FRR, routes).await;
            let (rendered, code) =
                diff_golden_against(&FRR, &server, &["as_path", "next_hop"]).await;
            assert_eq!(code, EXIT_DIVERGENT, "output was:\n{rendered}");
            assert!(rendered.contains("verdict: divergent"));
            assert!(rendered.contains("100.68.0.0/24 [incumbent-only]"));
        }

        /// Drift protection for the refusal path: the FRR summary form
        /// (a real 10.3.1 capture) omits communities entirely, so the
        /// converter must refuse it (exit 2, nothing on stdout) rather
        /// than emit a snapshot that can never show a communities
        /// difference.
        #[test]
        fn frr_summary_form_is_refused() {
            let mut converter = FRR;
            converter.raw_fixture = "frr-m83-advertised-summary.json";
            let output = converter_output(&converter);
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty(), "refusal must not emit a snapshot");
            assert!(String::from_utf8_lossy(&output.stderr).contains("summary form"));
        }

        #[test]
        fn unicast_helpers_refuse_labeled_paths() {
            for (converter, input) in [
                (
                    &BIRD,
                    "Table master4:\n192.0.2.0/24 unicast [peer 12:00]\n\tBGP.mpls_label: 42\n",
                ),
                (
                    &FRR,
                    r#"{"advertisedRoutes":{"192.0.2.0/24":{"paths":[{"bestpath":{"overall":true},"label":42}]}}}"#,
                ),
                (
                    &GOBGP,
                    r#"{"192.0.2.0/24":[{"nlri":{"prefix":"192.0.2.0/24","labels":[42]}}]}"#,
                ),
            ] {
                let file = tempfile::NamedTempFile::new().unwrap();
                std::fs::write(file.path(), input).unwrap();
                let output = converter_output_for_path(converter, file.path());
                assert_eq!(output.status.code(), Some(2), "{output:?}");
                assert!(output.stdout.is_empty());
            }
        }

        /// Malformed input is refused (exit 2, no stdout) by every
        /// converter — EOF-completeness fabrication is impossible
        /// because the trailer is only written after a full parse.
        #[test]
        fn garbage_input_is_refused_by_all_converters() {
            for converter in [&BIRD, &BIRD3, &FRR, &GOBGP] {
                let mut bad = *converter;
                bad.raw_fixture = "bird-m83-export.txt"; // valid for BIRD only
                if converter.script == BIRD.script {
                    bad.raw_fixture = "gobgp-m83-adjout.json"; // JSON is not birdc text
                }
                let output = converter_output(&bad);
                assert_eq!(
                    output.status.code(),
                    Some(2),
                    "{} accepted foreign input",
                    converter.script
                );
                assert!(output.stdout.is_empty());
            }
        }

        /// `rbgp diff snapshot from-mrt` output (the from-mrt golden)
        /// round-trips through the snapshot parser and diffs clean
        /// against a daemon advertising the same routes — Add-Path
        /// duplicates compare by multiplicity, path IDs are never
        /// compared.
        #[tokio::test]
        async fn from_mrt_golden_diffs_clean() {
            let golden = fixture_path("from-mrt.expected.ndjson");
            let v6 = |path_id: u32| server_proto::Route {
                prefix: "2001:db8::".to_string(),
                prefix_length: 32,
                next_hop: "2001:db8::1".to_string(),
                origin: 0,
                as_path: vec![65001],
                path_id,
                ..Default::default()
            };
            let routes = vec![
                server_proto::Route {
                    prefix: "203.0.113.0".to_string(),
                    prefix_length: 24,
                    next_hop: "192.0.2.1".to_string(),
                    origin: 0,
                    as_path: vec![65001, 65002],
                    med_attr: Some(120),
                    local_pref_attr: Some(100),
                    communities: vec![(65001 << 16) | 111],
                    extended_communities: vec![0x0002_FDE9_0000_006F],
                    large_communities: vec!["65001:1:1".to_string()],
                    ..Default::default()
                },
                v6(1),
                v6(2),
            ];
            let server = spawn_mock_server(None).await;
            *server.state.list_neighbors_response.lock().await = vec![neighbor("192.0.2.9", 64501)];
            *server.state.list_route_pages.lock().await = vec![page(routes, "", 3)];
            let (rendered, code) = run_against(&server, &opts(&golden)).await.unwrap();
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            // Per-family summaries count NLRIs: 1 IPv4, 1 IPv6 (whose two
            // Add-Path copies matched as a multiplicity-2 multiset).
            assert!(rendered.contains("ipv4_unicast: matched 1"));
            assert!(rendered.contains("ipv6_unicast: matched 1"));
        }

        /// Wire-truth routes matching the from-bmp golden capture
        /// (crates/cli/src/ribsnap_bmp.rs `golden_capture`,
        /// regenerated with `BLESS=1`).
        fn from_bmp_wire_truth() -> Vec<Vec<server_proto::Route>> {
            let peer_a = vec![
                server_proto::Route {
                    prefix: "100.64.0.0".to_string(),
                    prefix_length: 24,
                    next_hop: "192.0.2.254".to_string(),
                    origin: 1,
                    as_path: vec![65500],
                    local_pref_attr: Some(200),
                    extended_communities: vec![0x0002_FFDC_0000_0064],
                    large_communities: vec!["65500:7:9".to_string()],
                    path_id: 1,
                    ..Default::default()
                },
                server_proto::Route {
                    prefix: "203.0.113.0".to_string(),
                    prefix_length: 24,
                    next_hop: "192.0.2.254".to_string(),
                    origin: 0,
                    as_path: vec![65500, 64999],
                    med_attr: Some(121),
                    communities: vec![(65500 << 16) | 100],
                    path_id: 1,
                    ..Default::default()
                },
                server_proto::Route {
                    prefix: "203.0.113.0".to_string(),
                    prefix_length: 24,
                    next_hop: "192.0.2.253".to_string(),
                    origin: 0,
                    as_path: vec![65500, 64998],
                    path_id: 2,
                    ..Default::default()
                },
            ];
            let peer_b = vec![
                server_proto::Route {
                    prefix: "100.65.0.0".to_string(),
                    prefix_length: 24,
                    next_hop: "192.0.2.254".to_string(),
                    origin: 0,
                    as_path: vec![65500, 64997],
                    ..Default::default()
                },
                server_proto::Route {
                    prefix: "2001:db8:100::".to_string(),
                    prefix_length: 48,
                    next_hop: "2001:db8::1".to_string(),
                    origin: 0,
                    as_path: vec![65500, 64997],
                    med_attr: Some(51),
                    ..Default::default()
                },
            ];
            vec![peer_a, peer_b]
        }

        async fn from_bmp_server(
            pages: Vec<Vec<server_proto::Route>>,
        ) -> crate::test_support::MockServerHandle {
            let server = spawn_mock_server(None).await;
            *server.state.list_neighbors_response.lock().await =
                vec![neighbor("192.0.2.1", 65001), neighbor("2001:db8::2", 65002)];
            *server.state.list_route_pages.lock().await = pages
                .into_iter()
                .map(|routes| {
                    let total = routes.len() as u64;
                    page(routes, "", total)
                })
                .collect();
            server
        }

        /// End-to-end for the from-bmp adapter's in-sync verdict: the
        /// golden snapshot (BMP capture → canonical records) diffs
        /// clean against a daemon advertising the same wire truth.
        /// `--ignore-attribute unknown` reflects the documented live
        /// limitation: the snapshot preserves the capture's OTC and
        /// unknown transitive attributes byte-exact, but they are not
        /// visible over gRPC.
        #[tokio::test]
        async fn from_bmp_golden_diffs_clean() {
            let golden = fixture_path("from-bmp.expected.ndjson");
            let server = from_bmp_server(from_bmp_wire_truth()).await;
            let mut opts = opts(&golden);
            opts.ignore_attributes = vec!["unknown".to_string()];
            let (rendered, code) = run_against(&server, &opts).await.unwrap();
            assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
            assert!(rendered.contains("192.0.2.1 AS65001 ipv4_unicast: matched 2"));
            assert!(rendered.contains("2001:db8::2 AS65002 ipv4_unicast: matched 1"));
            assert!(rendered.contains("2001:db8::2 AS65002 ipv6_unicast: matched 1"));
        }

        /// End-to-end divergent verdict: preserved unknown attributes
        /// surface as divergence when not ignored (the operator must
        /// decide, never a silent drop), and an attribute delta on the
        /// live side reads as attribute-changed.
        #[tokio::test]
        async fn from_bmp_golden_divergence_is_reported() {
            let golden = fixture_path("from-bmp.expected.ndjson");
            // Unignored unknown attributes: the incumbent capture has
            // them, gRPC cannot see them.
            let server = from_bmp_server(from_bmp_wire_truth()).await;
            let (rendered, code) = run_against(&server, &opts(&golden)).await.unwrap();
            assert_eq!(code, EXIT_DIVERGENT, "output was:\n{rendered}");
            assert!(rendered.contains("100.64.0.0/24 [attribute-changed] unknown:"));

            // A real attribute delta (MED drift on the v6 route).
            let mut truth = from_bmp_wire_truth();
            truth[1][1].med_attr = Some(999);
            let server = from_bmp_server(truth).await;
            let mut opts = opts(&golden);
            opts.ignore_attributes = vec!["unknown".to_string()];
            let (rendered, code) = run_against(&server, &opts).await.unwrap();
            assert_eq!(code, EXIT_DIVERGENT, "output was:\n{rendered}");
            assert!(rendered.contains("med: 51 -> 999"));
        }
    }

    #[tokio::test]
    async fn scoped_peer_filter_queries_scoped_adj_rib_out_address() {
        let route = serde_json::json!({
            "record": "route",
            "peer": "fe80::2",
            "peer_asn": PEER_ASN,
            "prefix": "10.0.0.0/24",
            "origin": 0,
            "as_path": [65001],
            "next_hop": "192.0.2.254",
            "communities": ["64501:100"],
        })
        .to_string();
        let file = snapshot_file(&[header_line(), route, trailer_line(1)]);
        let server = spawn_mock_server(None).await;
        // The daemon reports the bare address and the interface separately.
        let mut configured = neighbor("fe80::2", PEER_ASN);
        configured.config.as_mut().unwrap().interface = "eth0".to_string();
        let mut sibling = neighbor("fe80::2", PEER_TWO_ASN);
        sibling.config.as_mut().unwrap().interface = "eth1".into();
        sibling.negotiated_session = None;
        *server.state.list_neighbors_response.lock().await = vec![configured, sibling];
        *server.state.list_route_pages.lock().await =
            vec![page(vec![live_route("10.0.0.0", 0)], "", 1)];
        let mut filtered = opts(file.path());
        filtered.peers = vec!["fe80:0:0:0:0:0:0:2%eth0".to_string()];
        filtered.families = vec!["ipv4_unicast".into()];

        let (rendered, code) = run_against(&server, &filtered).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        assert!(
            rendered.contains("fe80:0:0:0:0:0:0:2%eth0 AS64501"),
            "output was:\n{rendered}"
        );

        *server.state.list_route_pages.lock().await =
            vec![page(vec![live_route("10.0.0.0", 0)], "", 1)];
        filtered.json = true;
        let (rendered, code) = run_against(&server, &filtered).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        let report: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(
            report["summaries"][0]["peer"]["address"],
            "fe80:0:0:0:0:0:0:2%eth0"
        );

        // The requested spelling also reaches the route query.
        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].neighbor_address, "fe80:0:0:0:0:0:0:2%eth0");
        assert_eq!(requests[1].neighbor_address, "fe80:0:0:0:0:0:0:2%eth0");
        drop(requests);

        server.state.list_route_requests.lock().await.clear();
        filtered.json = false;
        for peers in [vec![], vec!["fe80::2".into()]] {
            filtered.peers = peers;
            let (reason, code) = run_against(&server, &filtered).await.unwrap();
            assert_eq!(code, EXIT_INCOMPARABLE);
            assert!(reason.contains("fe80::2%eth0") && reason.contains("fe80::2%eth1"));
        }
        filtered.peers = vec!["fe80::2%eth1".into()];
        let (reason, code) = run_against(&server, &filtered).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE);
        assert!(reason.contains("ASN mismatch"));
        filtered.peers = vec!["fe80::2%missing".into()];
        let (reason, code) = run_against(&server, &filtered).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE);
        assert!(reason.contains("not configured"));
        assert!(server.state.list_route_requests.lock().await.is_empty());

        // Without --neighbor, a unique configured scope selects the neighbor.
        server.state.list_neighbors_response.lock().await.pop();
        *server.state.list_route_pages.lock().await =
            vec![page(vec![live_route("10.0.0.0", 0)], "", 1)];
        filtered.peers.clear();
        let (rendered, _) = run_against(&server, &filtered).await.unwrap();
        assert!(rendered.contains("fe80::2%eth0 AS64501"), "{rendered}");
        filtered.json = true;
        *server.state.list_route_pages.lock().await =
            vec![page(vec![live_route("10.0.0.0", 42)], "", 1)];
        let (json, code) = run_against(&server, &filtered).await.unwrap();
        assert_eq!(code, EXIT_DIVERGENT, "{json}");
        let report: serde_json::Value = serde_json::from_str(&json).unwrap();
        for key in ["summaries", "entries"] {
            assert_eq!(report[key][0]["peer"]["address"], "fe80::2%eth0", "{json}");
        }
        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(
            requests
                .first()
                .map(|request| request.neighbor_address.as_str()),
            Some("fe80::2%eth0"),
            "output was:\n{rendered}"
        );
    }

    /// Red proof: removing the scope-conflict check in `parse_peer_filter`
    /// makes this return `Ok` and silently assigns the first scope to both
    /// filters.
    #[test]
    fn scoped_peer_filter_rejects_conflicting_labels_for_one_address() {
        let result = parse_peer_filter(&[
            "fe80::2%eth0".to_string(),
            "fe80:0:0:0:0:0:0:2%eth1".to_string(),
        ]);

        let Err(error) = result else {
            panic!("conflicting scopes must be rejected");
        };
        assert_eq!(
            error.to_string(),
            "conflicting --neighbor scopes for fe80::2: \"fe80::2%eth0\" and \
             \"fe80:0:0:0:0:0:0:2%eth1\"; specify only one scope per link-local address"
        );
    }

    #[test]
    fn duplicate_scoped_neighbors_with_the_same_zone_are_accepted() {
        let parsed = parse_peer_filter(&[
            "fe80::2%eth0".to_string(),
            "fe80:0:0:0:0:0:0:2%eth0".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.addresses.len(), 1);
        assert_eq!(parsed.scoped_labels.len(), 1);
        assert_eq!(
            parsed.scoped_labels.values().next().unwrap(),
            "fe80::2%eth0"
        );
    }

    #[tokio::test]
    async fn peer_filter_selects_and_content_after_trailer_is_malformed() {
        // --neighbor restricts the comparison to the named peer.
        let other_peer = serde_json::json!({
            "record": "route",
            "peer": "203.0.113.9",
            "peer_asn": 65099,
            "prefix": "10.9.0.0/24",
        })
        .to_string();
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            other_peer.clone(),
            trailer_line(2),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let mut filtered = opts(file.path());
        filtered.peers = vec![PEER.to_string()];
        let (rendered, code) = run_against(&server, &filtered).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        assert!(!rendered.contains("203.0.113.9"));

        let malformed = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            other_peer.replace("10.9.0.0/24", "bad"),
            trailer_line(2),
        ]);
        let mut filtered = opts(malformed.path());
        filtered.peers = vec![PEER.to_string()];
        let err = run_against(&server, &filtered).await.unwrap_err();
        assert!(err.to_string().contains(r#"invalid prefix "bad""#), "{err}");

        let conflict = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            other_peer.replace("65099", "65098"),
            other_peer,
            trailer_line(3),
        ]);
        let mut filtered = opts(conflict.path());
        filtered.peers = vec![PEER.to_string()];
        let err = run_against(&server, &filtered).await.unwrap_err();
        assert!(err.to_string().contains("conflicting ASNs"), "{err}");

        // Records after the trailer are malformed.
        let file = snapshot_file(&[
            header_line(),
            trailer_line(0),
            route_line("10.0.0.0/24", None),
        ]);
        let err = run_against(&server, &opts(file.path())).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("content after the completion trailer"),
            "unexpected error: {err}"
        );
    }

    /// Snapshot prefixes with nonzero host bits canonicalize to the network
    /// prefix so `rbgp diff` reports no false mismatch against live routes.
    #[tokio::test]
    async fn diff_canonicalizes_noncanonical_snapshot_prefix_against_live_route() {
        let mut live_v4 = live_route("10.0.128.0", 0);
        live_v4.prefix_length = 17;
        let mut live_v6 = live_route("2001:db8:8000::", 0);
        live_v6.prefix_length = 33;

        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.255.0/17", None),
            route_line("2001:db8:ff00::/33", None),
            trailer_line(2),
        ]);
        let server = server_with_pages(vec![page(vec![live_v4, live_v6], "", 2)]).await;
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(
            code, EXIT_IN_SYNC,
            "non-canonical host bits in snapshot caused false diff:\n{rendered}"
        );
    }

    #[test]
    fn snapshot_diff_reports_open_failure_and_path_limit() {
        let mut lines = vec![header_line()];
        for _ in 0..65 {
            lines.push(route_line("10.0.0.0/24", None));
        }
        lines.push(trailer_line(65));
        let file = snapshot_file(&lines);
        let limited = SnapshotDiffOpts {
            family: None,
            incumbent: file.path(),
            rustbgpd: file.path(),
            max_routes: 4_000_000,
            max_input_bytes: 1 << 30,
            detail: 20,
            json: false,
        };
        let err = run_snapshots(&limited).unwrap_err();
        assert!(err.to_string().contains("max_paths_per_nlri"), "{err}");

        let missing = Path::new("/definitely/missing-snapshot.ndjson");
        let absent = SnapshotDiffOpts {
            incumbent: missing,
            rustbgpd: file.path(),
            ..limited
        };
        let err = run_snapshots(&absent).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot open snapshot /definitely/missing-snapshot.ndjson"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn external_neighbor_without_established_asn_refuses_equality() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = spawn_mock_server(None).await;
        let mut row = neighbor(PEER, 0);
        row.config.as_mut().unwrap().remote_asn_mode = crate::proto::RemoteAsnMode::External as i32;
        row.negotiated_session = None;
        *server.state.list_neighbors_response.lock().await = vec![row];
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_INCOMPARABLE, "{rendered}");
        assert!(
            rendered.contains("remote_asn is \"external\" or \"internal\""),
            "{rendered}"
        );
    }

    #[tokio::test]
    async fn snapshot_and_live_insert_limits_name_their_side() {
        let mut snapshot_lines = vec![header_line()];
        for _ in 0..65 {
            snapshot_lines.push(route_line("10.0.0.0/24", None));
        }
        snapshot_lines.push(trailer_line(65));
        let snapshot = snapshot_file(&snapshot_lines);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let err = run_against(&server, &opts(snapshot.path()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("snapshot peer 192.0.2.1"), "{err}");

        let snapshot = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let duplicates = vec![live_route("10.0.0.0", 0); 65];
        let server = server_with_pages(vec![page(duplicates, "", 65)]).await;
        let err = run_against(&server, &opts(snapshot.path()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("live peer 192.0.2.1"), "{err}");
    }

    /// A wide first row survives the daemon's 3 MiB page budget, so the live
    /// neighbor listing can exceed tonic's 4 MiB default. The diff must
    /// decode it through the bounded listing client and stay in sync.
    #[tokio::test]
    async fn live_diff_decodes_wide_neighbor_row_over_default_ceiling() {
        let file = snapshot_file(&[
            header_line(),
            route_line("10.0.0.0/24", None),
            trailer_line(1),
        ]);
        let server = server_with_pages(vec![page(vec![live_route("10.0.0.0", 0)], "", 1)]).await;
        let wide_len = 4 * 1024 * 1024 + 64;
        let mut wide = neighbor(PEER, PEER_ASN);
        wide.config.as_mut().unwrap().description = "d".repeat(wide_len);
        *server.state.list_neighbors_response.lock().await = vec![wide];
        let (rendered, code) = run_against(&server, &opts(file.path())).await.unwrap();
        assert_eq!(code, EXIT_IN_SYNC, "output was:\n{rendered}");
        assert!(rendered.contains("matched 1"), "{rendered}");
    }
}
