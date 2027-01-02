use crate::commands::effective_fib_route_protocol;
use crate::commands::fib_table::{lookup_notes, table_id_label};
use crate::commands::neighbor::{bare_ip_rpc_address, scope_address, scope_row_source};
use crate::connection::{Connection, MUTATION_RPC_TIMEOUT, mutation_rpc, read_rpc};
use crate::error::CliError;
use crate::output::{
    self, JsonExplainAdvertisedRoute, JsonExplainModifications, JsonExplainReason,
    JsonOrrExplainCandidate, JsonRouteSourceIdentity, hex_lower, outln,
};
use crate::pager;
use crate::proto::injection_service_client::InjectionServiceClient;
use crate::proto::policy_service_client::PolicyServiceClient;
use crate::proto::rib_service_client::RibServiceClient;
use crate::proto::{
    AddPathRequest, AddressFamily, BgpLsRouteEntry, BlackholeDiscardState, DeletePathRequest,
    ExplainAdvertisedRouteRequest, ExplainBestPathRequest, ExplainBestPathResponse,
    ExplainDecision, ExportGateVerdict, FibRouteState, GetNeighborStateRequest, LabeledRouteEntry,
    ListBgpLsRibRoutesRequest, ListBlackholeDiscardsRequest, ListFibRoutesRequest,
    ListFibRoutesResponse, ListFibTablesRequest, ListLabeledRibRoutesRequest,
    ListPrePolicyRoutesRequest, ListPrePolicyRoutesResponse, ListRejectedRoutesRequest,
    ListRejectedRoutesResponse, ListRoutesRequest, ListRtcRibRoutesRequest,
    ListVpnRibRoutesRequest, LookupBestPathRequest, Route, RtcRouteEntry, VpnRouteEntry,
};
use rustbgpctl::community::{JsonCommunities, from_text};
use serde::Serialize;
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write;

/// Parsed route filter options from CLI flags.
pub struct RouteFilterOpts {
    /// The VRF whose routes to read, `None` for the global table.
    pub vrf: Option<String>,
    pub prefix: Option<String>,
    pub longer: bool,
    pub origin_asn: Option<u32>,
    pub community: Vec<u32>,
    pub large_community: Vec<String>,
    pub rpki_state: Option<crate::RouteRpkiState>,
    pub aspa_state: Option<crate::RouteAspaState>,
    pub as_path_contains: Option<u32>,
    /// Maximum rows returned by a bounded single-page query.
    pub limit: Option<u32>,
    /// Continuation token from a previous bounded page.
    pub page_token: Option<String>,
}

/// Parsed general FIB status filter options from CLI flags.
pub struct FibRouteFilterOpts {
    pub vrf: Option<String>,
    pub table: Option<String>,
    pub state: Option<String>,
    pub reason: Option<String>,
    pub prefix: Option<String>,
    pub peer: Option<String>,
    pub page_size: Option<u32>,
    pub page_token: Option<String>,
}

fn make_route_request(
    neighbor: Option<&str>,
    family: Option<i32>,
    filters: &RouteFilterOpts,
) -> Result<ListRoutesRequest, CliError> {
    let (prefix_filter, prefix_filter_length) = if let Some(ref p) = filters.prefix {
        let (addr, len) = output::parse_prefix(p).map_err(CliError::Argument)?;
        (addr, len)
    } else {
        (String::new(), 0)
    };

    Ok(ListRoutesRequest {
        accept_releasing: false,
        live_paging: false,
        neighbor_address: neighbor.unwrap_or_default().to_string(),
        afi_safi: family.unwrap_or(0),
        page_size: 0,
        page_token: filters.page_token.clone().unwrap_or_default(),
        prefix_filter,
        prefix_filter_length,
        longer_prefixes: filters.longer,
        origin_asn: filters.origin_asn.unwrap_or(0),
        community_filter: filters.community.clone(),
        large_community_filter: filters.large_community.clone(),
        rpki_validation: match filters.rpki_state {
            None => crate::proto::RouteOriginValidation::Unspecified as i32,
            Some(crate::RouteRpkiState::Valid) => crate::proto::RouteOriginValidation::Valid as i32,
            Some(crate::RouteRpkiState::Invalid) => {
                crate::proto::RouteOriginValidation::Invalid as i32
            }
            Some(crate::RouteRpkiState::NotFound) => {
                crate::proto::RouteOriginValidation::NotFound as i32
            }
        },
        aspa_validation: match filters.aspa_state {
            None => crate::proto::RouteAspaValidation::Unspecified as i32,
            Some(crate::RouteAspaState::Valid) => crate::proto::RouteAspaValidation::Valid as i32,
            Some(crate::RouteAspaState::Invalid) => {
                crate::proto::RouteAspaValidation::Invalid as i32
            }
            Some(crate::RouteAspaState::Unknown) => {
                crate::proto::RouteAspaValidation::Unknown as i32
            }
        },
        as_path_contains: filters.as_path_contains,
        vrf: filters.vrf.clone(),
    })
}

pub(crate) type RibClient = RibServiceClient<crate::connection::AuthenticatedChannel>;

pub(crate) type PolicyClient = PolicyServiceClient<crate::connection::AuthenticatedChannel>;

/// Page size the interactive TUI explorer requests from every unicast
/// route-listing RPC.
pub(crate) const TUI_ROUTE_PAGE_SIZE: u32 = 100;

/// Fetch one bounded unicast route page for the interactive TUI explorer.
///
/// The caller supplies the family, prefix filter, and continuation token on
/// `request`; this helper owns the peer scope (`None` = global Best-RIB) and
/// the page size. Pagination tokens are opaque server state: keep the
/// caller's bytes intact and return the server response verbatim, navigation
/// belongs to the view.
pub(crate) async fn fetch_tui_route_page(
    client: &mut RibClient,
    rpc: RouteListRpc,
    peer_address: Option<&str>,
    mut request: ListRoutesRequest,
) -> Result<crate::proto::ListRoutesResponse, tonic::Status> {
    request.neighbor_address = peer_address.unwrap_or_default().to_string();
    request.page_size = TUI_ROUTE_PAGE_SIZE;
    let response = match rpc {
        RouteListRpc::Best => client.list_best_routes(request).await?,
        RouteListRpc::Received => client.list_received_routes(request).await?,
        RouteListRpc::Advertised => client.list_advertised_routes(request).await?,
    };
    let mut response = response.into_inner();
    response.routes.iter_mut().for_each(scope_route);
    Ok(response)
}

fn merge_rejected_routes_page(
    acc: &mut ListRejectedRoutesResponse,
    page: ListRejectedRoutesResponse,
) {
    acc.retention_enabled = page.retention_enabled;
    acc.capacity = page.capacity;
    acc.total_count = page.total_count;
    acc.evictions_since_reset = match (acc.evictions_since_reset, page.evictions_since_reset) {
        (Some(prev), Some(next)) => Some(prev.max(next)),
        _ => None,
    };
    acc.routes.extend(page.routes);
    acc.next_page_token.clear();
}

/// Fetch the selected peer's retained rejected routes for the TUI explorer.
///
/// Pages `ListRejectedRoutes` until complete; the view applies family and
/// prefix filters client-side. Scoped link-local peer rendering follows the
/// CLI path exactly.
pub(crate) async fn fetch_tui_rejected_routes(
    client: &mut PolicyClient,
    peer_address: &str,
) -> Result<ListRejectedRoutesResponse, tonic::Status> {
    let mut combined: Option<ListRejectedRoutesResponse> = None;
    let mut seen_tokens = HashSet::new();
    let mut page_token = String::new();
    loop {
        let page = client
            .list_rejected_routes(ListRejectedRoutesRequest {
                peer_address: peer_address.to_string(),
                page_size: ROUTE_PAGE_SIZE,
                page_token,
            })
            .await?
            .into_inner();
        let next = page.next_page_token.clone();
        if !next.is_empty() && !seen_tokens.insert(next.clone()) {
            return Err(tonic::Status::internal(
                "daemon repeated a ListRejectedRoutes page token",
            ));
        }
        match &mut combined {
            None => combined = Some(page),
            Some(acc) => merge_rejected_routes_page(acc, page),
        }
        if next.is_empty() {
            break;
        }
        page_token = next;
    }
    let mut response = combined.unwrap_or_default();
    response.next_page_token.clear();
    scope_address(&mut response.peer_address, &response.peer_interface);
    Ok(response)
}

/// Explain export of one Best-RIB prefix to the selected TUI peer.
///
/// This is deliberately the unicast winner form: no RD, label, or source
/// identity. Scoped link-local peer rendering follows the CLI path exactly.
pub(crate) async fn fetch_tui_explain_advertised(
    client: &mut RibClient,
    peer_address: &str,
    prefix: String,
    prefix_length: u32,
) -> Result<crate::proto::ExplainAdvertisedRouteResponse, tonic::Status> {
    let mut response = client
        .explain_advertised_route(ExplainAdvertisedRouteRequest {
            peer_address: peer_address.to_string(),
            prefix,
            prefix_length,
            rd: String::new(),
            labeled: false,
            source: None,
            vrf: None,
        })
        .await?
        .into_inner();
    scope_explain_advertised(&mut response);
    Ok(response)
}

/// Unicast rows carry their source neighbor's interface; render the scoped
/// address the CLI prints for link-local neighbors.
fn scope_route(route: &mut Route) {
    scope_address(&mut route.peer_address, &route.peer_interface);
}

fn scope_explain_advertised(response: &mut crate::proto::ExplainAdvertisedRouteResponse) {
    scope_address(&mut response.peer_address, &response.peer_interface);
    scope_address(
        &mut response.route_peer_address,
        &response.route_peer_interface,
    );
    if let Some(source) = &mut response.source {
        scope_address(&mut source.peer_address, &source.peer_interface);
    }
    for candidate in &mut response.orr_candidates {
        scope_address(&mut candidate.peer_address, &candidate.peer_interface);
    }
}

/// Which unicast route-listing RPC [`fetch_route_listing`] and the TUI
/// explorer drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteListRpc {
    Best,
    Received,
    Advertised,
}

/// Requested page size for transparent pagination — matches the
/// server's per-page cap so the loop takes the fewest round trips.
pub(crate) const ROUTE_PAGE_SIZE: u32 = 1000;

/// Reject a repeated continuation before consuming the page it accompanies.
pub(super) fn check_page_token(seen: &mut HashSet<String>, next: &str) -> Result<(), CliError> {
    if !next.is_empty() && !seen.insert(next.to_string()) {
        return Err(CliError::Rpc(
            "daemon returned a repeated page token (non-advancing or cyclic pagination)"
                .to_string(),
        ));
    }
    Ok(())
}

struct RouteListing {
    releasing_families: Option<Vec<&'static str>>,
    routes: Vec<Route>,
    total_count: u64,
    next_page_token: String,
    /// The first request carried a `--page-token`, so this is a later page.
    continued: bool,
    limit: Option<u32>,
}

/// Fetch a route listing.
///
/// Without `limit`, the CLI follows every continuation: human output walks
/// the live table, while JSON output keeps the daemon's fail-closed mutation
/// fence. A bounded query deliberately issues exactly one RPC: the server caps
/// the requested page at 1000, so the result can be useful on a churning full
/// table without presenting a torn snapshot.
async fn fetch_route_listing(
    client: &mut RibClient,
    rpc: &RouteListRpc,
    mut req: ListRoutesRequest,
    limit: Option<u32>,
) -> Result<RouteListing, CliError> {
    let mut routes = Vec::new();
    let continued = !req.page_token.is_empty();
    req.accept_releasing = limit.is_some();
    let (total_count, next_page_token, releasing) =
        walk_route_pages(client, rpc, req, limit, |page| {
            routes.extend(page);
            Ok(())
        })
        .await?;
    Ok(RouteListing {
        releasing_families: releasing.map(|state| {
            state
                .releasing_families
                .into_iter()
                .map(output::format_family)
                .collect()
        }),
        routes,
        total_count,
        next_page_token,
        continued,
        limit,
    })
}

/// Human listings walk the live table. `--json` and `--json-lines` keep the
/// fenced walk, whose `complete` promises one consistent table.
fn interactive_request(request: ListRoutesRequest, json: bool) -> ListRoutesRequest {
    ListRoutesRequest {
        live_paging: !json,
        ..request
    }
}

/// A fenced walk's `ABORTED`, and a page token from another output mode or
/// filter set, name the cause and the way out in CLI terms.
fn route_walk_error(status: tonic::Status) -> CliError {
    if status.code() == tonic::Code::Aborted {
        return CliError::Rpc(
            "aborted: the route table changed during the walk; rerun with --limit or a \
             narrower filter, without --page-token"
                .to_string(),
        );
    }
    if status.code() == tonic::Code::InvalidArgument
        && status
            .message()
            .contains("page_token belongs to different route filters")
    {
        return CliError::Rpc(
            "invalid argument: this page token came from a different output mode \
             (human vs --json) or different filters; start the listing again without \
             --page-token"
                .to_string(),
        );
    }
    status.into()
}

const LARGE_ROUTE_LISTING: u64 = 100_000;

/// Consume each page before requesting its continuation. A failed consumer or
/// RPC stops the walk without retrying an opaque continuation token. Returns
/// the total and the next-page token, which is empty once the walk is complete.
async fn walk_route_pages(
    client: &mut RibClient,
    rpc: &RouteListRpc,
    mut req: ListRoutesRequest,
    limit: Option<u32>,
    mut consume: impl FnMut(Vec<Route>) -> Result<(), CliError>,
) -> Result<(u64, String, Option<crate::proto::SelectionReleaseState>), CliError> {
    req.page_size = limit.unwrap_or(ROUTE_PAGE_SIZE);
    let mut seen_tokens = HashSet::from([req.page_token.clone()]);
    // Only unbounded human listings walk live pages. Tell the operator while
    // we're still fetching, without writing partial route data to stdout.
    let mut offer_streaming_hint = req.live_paging && limit.is_none();
    loop {
        let resp = match rpc {
            RouteListRpc::Best => {
                read_rpc("ListBestRoutes", client.list_best_routes(req.clone())).await
            }
            RouteListRpc::Received => {
                read_rpc(
                    "ListReceivedRoutes",
                    client.list_received_routes(req.clone()),
                )
                .await
            }
            RouteListRpc::Advertised => {
                read_rpc(
                    "ListAdvertisedRoutes",
                    client.list_advertised_routes(req.clone()),
                )
                .await
            }
        }
        .map_err(route_walk_error)?
        .into_inner();
        if limit.is_none() {
            check_page_token(&mut seen_tokens, &resp.next_page_token)?;
        }
        let total_count = resp.total_count;
        if offer_streaming_hint && total_count > LARGE_ROUTE_LISTING {
            let _ = writeln!(
                std::io::stderr().lock(),
                "tip: {total_count} matching routes; use --json-lines to stream or --limit to read one page"
            );
            offer_streaming_hint = false;
        }
        let mut routes = resp.routes;
        routes.iter_mut().for_each(scope_route);
        consume(routes)?;
        if limit.is_some() || resp.next_page_token.is_empty() {
            return Ok((total_count, resp.next_page_token, resp.selection_release));
        }
        req.page_token = resp.next_page_token;
    }
}

// Flush the invariant prefix before the first RPC, so a closed pipe makes
// no route requests. The first row determines the minor version. Only
// fixed protocol tokens (never operator or route text) go into this line.
const JSON_LINES_HEADER_START: &[u8] =
    br#"{"type":"header","format":"rbgp-rib","format_version":""#;

fn finish_json_lines_header(
    writer: &mut impl Write,
    rpc: RouteListRpc,
    tracked: bool,
) -> Result<(), CliError> {
    let view = match rpc {
        RouteListRpc::Best => "best",
        RouteListRpc::Received => "received",
        RouteListRpc::Advertised => "advertised",
    };
    let version = if tracked {
        JSON_LINES_FORMAT_VERSION
    } else {
        "1.2"
    };
    writeln!(writer, r#"{version}","view":"{view}"}}"#)?;
    writer.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct JsonLinesRoute<'a> {
    r#type: &'static str,
    route: JsonRouteRef<'a>,
}

#[derive(Serialize)]
struct JsonLinesEnd {
    r#type: &'static str,
    returned_count: u64,
    total_count: u64,
    complete: bool,
    /// Opaque continuation for `--limit N --page-token`; empty when complete.
    next_page_token: String,
}

/// `rbgp-rib` stream version: 1.3 covers optional next-hop reachability.
/// Version 1.2 covers the optional route lease.
const JSON_LINES_FORMAT_VERSION: &str = "1.3";

async fn write_route_json_lines(
    writer: &mut impl Write,
    client: &mut RibClient,
    rpc: RouteListRpc,
    request: ListRoutesRequest,
    limit: Option<u32>,
) -> Result<(), CliError> {
    output::write_bytes(writer, JSON_LINES_HEADER_START)?;
    let mut header_pending = true;
    let mut returned_count = 0;
    let result = walk_route_pages(client, &rpc, request, limit, |page| {
        for route in page {
            if header_pending {
                header_pending = false;
                finish_json_lines_header(writer, rpc, route.next_hop_unreachable.is_some())?;
            }
            output::write_json_line(
                writer,
                &JsonLinesRoute {
                    r#type: "route",
                    route: JsonRouteRef(&route),
                },
            )?;
            returned_count += 1;
        }
        Ok(())
    })
    .await;
    if header_pending {
        finish_json_lines_header(writer, rpc, false)?;
    }
    let (total_count, next_page_token, _) = result?;
    output::write_json_line(
        writer,
        &JsonLinesEnd {
            r#type: "end",
            returned_count,
            total_count,
            complete: next_page_token.is_empty(),
            next_page_token,
        },
    )
}

/// Stream the accepted unicast view, retaining at most one response page.
pub(crate) async fn json_lines(
    connection: Connection,
    rpc: RouteListRpc,
    peer: Option<&str>,
    family: Option<i32>,
    filters: &RouteFilterOpts,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let request = make_route_request(peer, family, filters)?;
    write_route_json_lines(
        &mut std::io::stdout().lock(),
        &mut client,
        rpc,
        request,
        filters.limit,
    )
    .await
}

/// Fetch only the backend's exact matching-row count for one route
/// view. A one-row page keeps the response bounded; the continuation
/// token and row itself are deliberately ignored because `total_count`
/// describes the complete filtered query.
async fn fetch_route_count(
    client: &mut RibClient,
    rpc: &RouteListRpc,
    mut req: ListRoutesRequest,
) -> Result<u64, CliError> {
    req.page_size = 1;
    req.page_token.clear();
    let resp = match rpc {
        RouteListRpc::Best => read_rpc("ListBestRoutes", client.list_best_routes(req)).await?,
        RouteListRpc::Received => {
            read_rpc("ListReceivedRoutes", client.list_received_routes(req)).await?
        }
        RouteListRpc::Advertised => {
            read_rpc("ListAdvertisedRoutes", client.list_advertised_routes(req)).await?
        }
    }
    .into_inner();
    Ok(resp.total_count)
}

fn route_count_message(total_count: u64) -> String {
    format!("Total matching routes: {total_count}")
}

fn route_count_json(total_count: u64) -> serde_json::Value {
    serde_json::json!({ "total_count": total_count })
}

fn print_route_count(total_count: u64, json: bool) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&route_count_json(total_count))
    } else {
        outln!("{}", route_count_message(total_count))?;
        Ok(())
    }
}

async fn count_routes(
    connection: Connection,
    rpc: RouteListRpc,
    neighbor: Option<&str>,
    family: Option<i32>,
    filters: &RouteFilterOpts,
    json: bool,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let total_count = fetch_route_count(
        &mut client,
        &rpc,
        make_route_request(neighbor, family, filters)?,
    )
    .await?;
    print_route_count(total_count, json)
}

fn parse_fib_state(s: &str) -> Result<i32, CliError> {
    match s {
        "installed" => Ok(FibRouteState::Installed as i32),
        "rejected" => Ok(FibRouteState::Rejected as i32),
        "failed" => Ok(FibRouteState::Failed as i32),
        "unresolved" => Ok(FibRouteState::Unresolved as i32),
        other => Err(CliError::Argument(format!(
            "unsupported FIB route state {other:?}; expected installed, rejected, failed, or unresolved"
        ))),
    }
}

fn make_fib_request(filters: &FibRouteFilterOpts) -> Result<ListFibRoutesRequest, CliError> {
    let page_size = filters.page_size.unwrap_or(0);
    if filters
        .page_token
        .as_ref()
        .is_some_and(|token| !token.is_empty())
        && page_size == 0
    {
        return Err(CliError::Argument(
            "--page-token requires --limit".to_string(),
        ));
    }

    let (prefix, prefix_length) = if let Some(prefix) = &filters.prefix {
        output::parse_prefix(prefix).map_err(CliError::Argument)?
    } else {
        (String::new(), 0)
    };
    let peer_address = if let Some(peer) = &filters.peer {
        bare_ip_rpc_address(peer)
            .parse::<std::net::IpAddr>()
            .map_err(|e| CliError::Argument(format!("invalid --neighbor address: {e}")))?;
        // A link-local neighbor keeps its scope; the daemon requires it.
        peer.clone()
    } else {
        String::new()
    };

    Ok(ListFibRoutesRequest {
        vrf: filters.vrf.clone(),
        table_name: filters.table.clone().unwrap_or_default(),
        state: filters
            .state
            .as_deref()
            .map(parse_fib_state)
            .transpose()?
            .unwrap_or(FibRouteState::Unspecified as i32),
        reason: filters.reason.clone().unwrap_or_default(),
        prefix,
        prefix_length,
        peer_address,
        page_size,
        page_token: filters.page_token.clone().unwrap_or_default(),
    })
}

fn include_fib_page_meta(filters: &FibRouteFilterOpts) -> bool {
    filters.page_size.is_some_and(|page_size| page_size > 0)
}

fn parse_bgpls_family(family: Option<&str>) -> Result<i32, CliError> {
    match family {
        None => Ok(AddressFamily::Unspecified as i32),
        Some(family) => output::parse_family_in(family, output::BGPLS_FAMILIES),
    }
}

fn make_bgpls_request(
    family: Option<&str>,
    peer: Option<String>,
    nlri_type: Option<u32>,
) -> Result<ListBgpLsRibRoutesRequest, CliError> {
    Ok(ListBgpLsRibRoutesRequest {
        view: crate::proto::FamilyRouteView::Best as i32,
        afi_safi: parse_bgpls_family(family)?,
        source_peer_filter: peer.as_deref().unwrap_or_default().to_string(),
        nlri_type_filter: nlri_type.unwrap_or(0),
        page_size: ROUTE_PAGE_SIZE,
        ..Default::default()
    })
}

pub(crate) fn parse_vpn_family(family: Option<&str>) -> Result<String, CliError> {
    match family {
        None => Ok(String::new()),
        Some(family) => Ok(output::family_filter(family, output::VPN_FAMILIES)?.to_string()),
    }
}

pub(crate) fn parse_vpn_rib_family(family: Option<&str>) -> Result<i32, CliError> {
    Ok(match parse_vpn_family(family)?.as_str() {
        "l3vpn_ipv4_unicast" => AddressFamily::L3vpnIpv4Unicast as i32,
        "l3vpn_ipv6_unicast" => AddressFamily::L3vpnIpv6Unicast as i32,
        _ => AddressFamily::Unspecified as i32,
    })
}

fn make_vpn_request(
    family: Option<&str>,
    peer: Option<String>,
) -> Result<ListVpnRibRoutesRequest, CliError> {
    Ok(ListVpnRibRoutesRequest {
        view: crate::proto::FamilyRouteView::Best as i32,
        afi_safi: parse_vpn_rib_family(family)?,
        source_peer_filter: peer.unwrap_or_default(),
        page_size: ROUTE_PAGE_SIZE,
        ..Default::default()
    })
}

pub(crate) fn parse_labeled_family(family: Option<&str>) -> Result<String, CliError> {
    match family {
        None => Ok(String::new()),
        Some(family) => Ok(output::family_filter(family, output::LABELED_FAMILIES)?.to_string()),
    }
}

pub(crate) fn parse_labeled_rib_family(family: Option<&str>) -> Result<i32, CliError> {
    Ok(match parse_labeled_family(family)?.as_str() {
        "ipv4_labeled_unicast" => AddressFamily::Ipv4LabeledUnicast as i32,
        "ipv6_labeled_unicast" => AddressFamily::Ipv6LabeledUnicast as i32,
        _ => AddressFamily::Unspecified as i32,
    })
}

fn make_labeled_request(
    family: Option<&str>,
    peer: Option<String>,
) -> Result<ListLabeledRibRoutesRequest, CliError> {
    Ok(ListLabeledRibRoutesRequest {
        view: crate::proto::FamilyRouteView::Best as i32,
        afi_safi: parse_labeled_rib_family(family)?,
        source_peer_filter: peer.unwrap_or_default(),
        page_size: ROUTE_PAGE_SIZE,
        ..Default::default()
    })
}

fn print_routes(
    routes: &[crate::proto::Route],
    show_age: bool,
    json: bool,
) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&JsonRoutes(routes))?;
    } else if routes.is_empty() {
        outln!("No routes")?;
    } else {
        output::print_route_table(routes, show_age)?;
    }
    Ok(())
}

#[derive(Serialize)]
struct JsonBoundedRoutes<'a> {
    /// Startup selection is publishing these families. Pagination may still be complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    releasing_families: Option<&'a [&'static str]>,
    routes: JsonRoutes<'a>,
    returned_count: u64,
    total_count: u64,
    complete: bool,
    /// Pass to `--page-token` with the same `--limit` and filters; empty when complete.
    next_page_token: &'a str,
}

impl<'a> From<&'a RouteListing> for JsonBoundedRoutes<'a> {
    fn from(listing: &'a RouteListing) -> Self {
        Self {
            releasing_families: listing.releasing_families.as_deref(),
            routes: JsonRoutes(&listing.routes),
            returned_count: listing.routes.len() as u64,
            total_count: listing.total_count,
            complete: listing.next_page_token.is_empty(),
            next_page_token: &listing.next_page_token,
        }
    }
}

fn print_route_listing(
    listing: &RouteListing,
    show_age: bool,
    json: bool,
    pager_mode: pager::PagerMode,
) -> Result<(), CliError> {
    if json {
        if listing.limit.is_none() {
            return print_routes(&listing.routes, show_age, true);
        }
        return output::print_json_pretty(&JsonBoundedRoutes::from(listing));
    }

    pager::write_payload(pager_mode, &render_human_route_listing(listing, show_age))
}

fn render_human_route_listing(listing: &RouteListing, show_age: bool) -> String {
    let Some(limit) = listing.limit else {
        return if listing.routes.is_empty() {
            "No routes\n".to_string()
        } else {
            output::render_route_table_text(&listing.routes, show_age)
        };
    };

    let mut payload = if listing.routes.is_empty() && listing.continued {
        format!(
            "No further matching routes.\nTotal matching rows: {}\n",
            listing.total_count
        )
    } else if listing.routes.is_empty() {
        "No matching routes.\n".to_string()
    } else {
        output::render_route_table_text(&listing.routes, show_age)
    };
    match listing.releasing_families.as_deref() {
        Some([]) => {}
        Some(families) => {
            payload.push_str("Selection releasing: ");
            payload.push_str(&families.join(", "));
            payload.push('\n');
        }
        None => payload.push_str("Startup selection release status unavailable.\n"),
    }
    if listing.routes.is_empty() {
        return payload;
    }

    let returned = listing.routes.len();
    let total = listing.total_count;
    payload.push_str(
        &match (listing.continued, listing.next_page_token.is_empty()) {
            (false, true) => format!("Showing all {total} matching routes.\n"),
            (false, false) => {
                format!("Showing first {returned} of {total} matching routes (--limit {limit}).\n")
            }
            (true, true) => format!("Showing the last {returned} of {total} matching routes.\n"),
            (true, false) => {
                format!("Showing {returned} more of {total} matching routes (--limit {limit}).\n")
            }
        },
    );
    if !listing.next_page_token.is_empty() {
        payload.push_str(&format!("Next page token: {}\n", listing.next_page_token));
    }
    payload
}

/// Leading marker column for a family table, matching the unicast route
/// table: one character (`S` or `L`, or a space for a fresh row) followed
/// by the usual column separator, shown only when at least one row is stale.
fn family_stale_prefix(any_stale: bool, stale: bool, llgr_stale: bool) -> String {
    if any_stale {
        format!("{} ", output::format_stale_marker(stale, llgr_stale))
    } else {
        String::new()
    }
}

fn family_header_prefix(any_stale: bool) -> &'static str {
    if any_stale { "  " } else { "" }
}

fn render_bgpls_routes(routes: &[BgpLsRouteEntry]) -> String {
    let any_stale = routes.iter().any(|route| route.stale || route.llgr_stale);
    let header_prefix = family_header_prefix(any_stale);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{header_prefix}{:<12} {:<18} {:<12} {:<18} {:<18} Payload",
        "Family", "NLRI Type", "RD", "Next Hop", "Peer"
    );
    let _ = writeln!(out, "{header_prefix}{}", "-".repeat(104));
    for route in routes {
        let rd = if route.route_distinguisher.is_empty() {
            "-".to_string()
        } else {
            hex_lower(&route.route_distinguisher)
        };
        let stale_prefix = family_stale_prefix(any_stale, route.stale, route.llgr_stale);
        let _ = writeln!(
            out,
            "{stale_prefix}{:<12} {:<18} {:<12} {:<18} {:<18} {}",
            bgpls_family_display(route),
            bgpls_type_display(route),
            rd,
            route.next_hop,
            route.peer_address,
            hex_lower(&route.payload)
        );
    }
    out
}

fn print_bgpls_routes(routes: &[BgpLsRouteEntry], json: bool) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&JsonBgpLsRoutes(routes))?;
    } else if routes.is_empty() {
        outln!("No BGP-LS routes")?;
    } else {
        output::print_text(&render_bgpls_routes(routes))?;
    }
    Ok(())
}

fn render_vpn_routes(routes: &[VpnRouteEntry]) -> String {
    let any_stale = routes.iter().any(|route| route.stale || route.llgr_stale);
    let header_prefix = family_header_prefix(any_stale);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{header_prefix}{:<16} {:<24} {:<14} {:<18} {:<18} Route Targets",
        "RD", "Prefix", "Labels", "Next Hop", "Peer"
    );
    let _ = writeln!(out, "{header_prefix}{}", "-".repeat(110));
    for route in routes {
        let labels = route
            .labels
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let stale_prefix = family_stale_prefix(any_stale, route.stale, route.llgr_stale);
        let _ = writeln!(
            out,
            "{stale_prefix}{:<16} {:<24} {:<14} {:<18} {:<18} {}",
            route.route_distinguisher_str,
            route.prefix,
            labels,
            output::next_hop_display(&route.next_hop, route.next_hop_unreachable),
            route.peer_address,
            vpn_route_targets(route).join(" ")
        );
        if let Some(view) = &route.prefix_sid {
            let _ = writeln!(
                out,
                "{}  {}",
                family_header_prefix(any_stale),
                output::prefix_sid_summary(view)
            );
        }
    }
    out
}

fn print_vpn_routes(routes: &[VpnRouteEntry], json: bool) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&JsonVpnRoutes(routes))?;
    } else if routes.is_empty() {
        outln!("No VPN routes")?;
    } else {
        output::print_text(&render_vpn_routes(routes))?;
    }
    Ok(())
}

fn render_labeled_routes(routes: &[LabeledRouteEntry]) -> String {
    let any_stale = routes.iter().any(|route| route.stale || route.llgr_stale);
    let header_prefix = family_header_prefix(any_stale);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{header_prefix}{:<24} {:<14} {:<18} {:<18} Path ID",
        "Prefix", "Labels", "Next Hop", "Peer"
    );
    let _ = writeln!(out, "{header_prefix}{}", "-".repeat(88));
    for route in routes {
        let labels = route
            .labels
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let stale_prefix = family_stale_prefix(any_stale, route.stale, route.llgr_stale);
        let _ = writeln!(
            out,
            "{stale_prefix}{:<24} {:<14} {:<18} {:<18} {}",
            route.prefix, labels, route.next_hop, route.peer_address, route.path_id
        );
    }
    out
}

fn print_labeled_routes(routes: &[LabeledRouteEntry], json: bool) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&JsonLabeledRoutes(routes))?;
    } else if routes.is_empty() {
        outln!("No labeled routes")?;
    } else {
        output::print_text(&render_labeled_routes(routes))?;
    }
    Ok(())
}

fn render_rtc_routes(routes: &[RtcRouteEntry]) -> String {
    let any_stale = routes.iter().any(|route| route.stale || route.llgr_stale);
    let header_prefix = family_header_prefix(any_stale);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{header_prefix}{:<10} {:<20} {:<5} {:<18} From-Peer",
        "Origin-AS", "Route-Target", "Len", "Next-Hop"
    );
    let _ = writeln!(out, "{header_prefix}{}", "-".repeat(76));
    for route in routes {
        let (origin_as, route_target) = if route.is_default {
            ("-".to_string(), "default".to_string())
        } else {
            (route.origin_as.to_string(), route.route_target.clone())
        };
        let stale_prefix = family_stale_prefix(any_stale, route.stale, route.llgr_stale);
        let _ = writeln!(
            out,
            "{stale_prefix}{:<10} {:<20} {:<5} {:<18} {}",
            origin_as,
            route_target,
            route.prefix_len,
            route.next_hop,
            rtc_from_peer(route)
        );
    }
    out
}

fn print_rtc_routes(routes: &[RtcRouteEntry], json: bool) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&JsonRtcRoutes(routes))?;
    } else if routes.is_empty() {
        outln!("No RTC routes")?;
    } else {
        output::print_text(&render_rtc_routes(routes))?;
    }
    Ok(())
}

/// The locally-originated default RTC NLRI carries the `LOCAL_PEER`
/// sentinel (unspecified address); render it as `local`.
fn rtc_from_peer(route: &RtcRouteEntry) -> &str {
    if route.peer_address == "0.0.0.0" {
        "local"
    } else {
        &route.peer_address
    }
}

struct JsonRtcRoutes<'a>(&'a [RtcRouteEntry]);

impl Serialize for JsonRtcRoutes<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for route in self.0 {
            seq.serialize_element(&JsonRtcRouteRef(route))?;
        }
        seq.end()
    }
}

struct JsonRtcRouteRef<'a>(&'a RtcRouteEntry);

impl Serialize for JsonRtcRouteRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let route = self.0;
        let mut len = 8;
        if route.path_id != 0 {
            len += 1;
        }
        if route.stale {
            len += 1;
        }
        if route.llgr_stale {
            len += 1;
        }

        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("is_default", &route.is_default)?;
        map.serialize_entry("origin_as", &route.origin_as)?;
        map.serialize_entry("route_target", &route.route_target)?;
        map.serialize_entry("prefix_len", &route.prefix_len)?;
        map.serialize_entry("next_hop", &route.next_hop)?;
        map.serialize_entry("peer_address", &route.peer_address)?;
        map.serialize_entry("as_path", &route.as_path)?;
        map.serialize_entry("communities", &from_text(&route.communities))?;
        if route.path_id != 0 {
            map.serialize_entry("path_id", &route.path_id)?;
        }
        if route.stale {
            map.serialize_entry("stale", &route.stale)?;
        }
        if route.llgr_stale {
            map.serialize_entry("llgr_stale", &route.llgr_stale)?;
        }
        map.end()
    }
}

/// Route targets by wire type, so the hex form of an ambiguous or
/// non-transitive route target is listed too.
fn vpn_route_targets(route: &VpnRouteEntry) -> Vec<&str> {
    route
        .extended_communities
        .iter()
        .filter(|ec| {
            rustbgpctl::extcomm::parse(ec).is_some_and(|raw| {
                rustbgpd_wire::ExtendedCommunity::new(raw)
                    .route_target()
                    .is_some()
            })
        })
        .map(String::as_str)
        .collect()
}

struct JsonLabeledRoutes<'a>(&'a [LabeledRouteEntry]);

impl Serialize for JsonLabeledRoutes<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for route in self.0 {
            seq.serialize_element(&JsonLabeledRouteRef(route))?;
        }
        seq.end()
    }
}

struct JsonLabeledRouteRef<'a>(&'a LabeledRouteEntry);

impl Serialize for JsonLabeledRouteRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let route = self.0;
        let mut len = 8;
        if route.path_id != 0 {
            len += 1;
        }
        if route.stale {
            len += 1;
        }
        if route.llgr_stale {
            len += 1;
        }

        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("afi_safi", &route.afi_safi)?;
        map.serialize_entry("prefix", &route.prefix)?;
        map.serialize_entry("labels", &route.labels)?;
        map.serialize_entry("next_hop", &route.next_hop)?;
        map.serialize_entry("peer_address", &route.peer_address)?;
        map.serialize_entry("as_path", &route.as_path)?;
        map.serialize_entry("communities", &from_text(&route.communities))?;
        map.serialize_entry("extended_communities", &route.extended_communities)?;
        if route.path_id != 0 {
            map.serialize_entry("path_id", &route.path_id)?;
        }
        if route.stale {
            map.serialize_entry("stale", &route.stale)?;
        }
        if route.llgr_stale {
            map.serialize_entry("llgr_stale", &route.llgr_stale)?;
        }
        map.end()
    }
}

struct JsonVpnRoutes<'a>(&'a [VpnRouteEntry]);

impl Serialize for JsonVpnRoutes<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for route in self.0 {
            seq.serialize_element(&JsonVpnRouteRef(route))?;
        }
        seq.end()
    }
}

struct JsonVpnRouteRef<'a>(&'a VpnRouteEntry);

impl Serialize for JsonVpnRouteRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let route = self.0;
        let mut len = 10 + usize::from(route.prefix_sid.is_some());
        if route.path_id != 0 {
            len += 1;
        }
        if route.stale {
            len += 1;
        }
        if route.llgr_stale {
            len += 1;
        }
        if route.next_hop_unreachable.is_some() {
            len += 1;
        }

        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("afi_safi", &route.afi_safi)?;
        map.serialize_entry("route_distinguisher", &route.route_distinguisher_str)?;
        map.serialize_entry(
            "route_distinguisher_bytes",
            &hex_lower(&route.route_distinguisher),
        )?;
        map.serialize_entry("prefix", &route.prefix)?;
        map.serialize_entry("labels", &route.labels)?;
        map.serialize_entry("next_hop", &route.next_hop)?;
        map.serialize_entry("peer_address", &route.peer_address)?;
        map.serialize_entry("as_path", &route.as_path)?;
        map.serialize_entry("communities", &from_text(&route.communities))?;
        map.serialize_entry("extended_communities", &route.extended_communities)?;
        if let Some(view) = &route.prefix_sid {
            map.serialize_entry("prefix_sid", &output::prefix_sid_json(view))?;
        }
        if route.path_id != 0 {
            map.serialize_entry("path_id", &route.path_id)?;
        }
        if route.stale {
            map.serialize_entry("stale", &route.stale)?;
        }
        if route.llgr_stale {
            map.serialize_entry("llgr_stale", &route.llgr_stale)?;
        }
        if let Some(unreachable) = route.next_hop_unreachable {
            map.serialize_entry("next_hop_unreachable", &unreachable)?;
        }
        map.end()
    }
}

struct JsonRoutes<'a>(&'a [Route]);

impl Serialize for JsonRoutes<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for route in self.0 {
            seq.serialize_element(&JsonRouteRef(route))?;
        }
        seq.end()
    }
}

struct JsonBgpLsRoutes<'a>(&'a [BgpLsRouteEntry]);

impl Serialize for JsonBgpLsRoutes<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for route in self.0 {
            seq.serialize_element(&JsonBgpLsRouteRef(route))?;
        }
        seq.end()
    }
}

struct JsonBgpLsRouteRef<'a>(&'a BgpLsRouteEntry);

impl Serialize for JsonBgpLsRouteRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let route = self.0;
        let mut len = 14;
        if route.path_id != 0 {
            len += 1;
        }
        if route.llgr_stale {
            len += 1;
        }
        if route.stale {
            len += 1;
        }

        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("family", bgpls_family_display(route))?;
        map.serialize_entry("nlri_type", &route.nlri_type)?;
        map.serialize_entry("nlri_type_name", &route.nlri_type_name)?;
        map.serialize_entry(
            "route_distinguisher",
            &hex_lower(&route.route_distinguisher),
        )?;
        map.serialize_entry("payload", &hex_lower(&route.payload))?;
        map.serialize_entry("descriptor", &hex_lower(&route.raw_descriptor))?;
        map.serialize_entry("next_hop", &route.next_hop)?;
        map.serialize_entry("peer_address", &route.peer_address)?;
        map.serialize_entry("as_path", &route.as_path)?;
        map.serialize_entry("communities", &JsonCommunities(&route.communities))?;
        map.serialize_entry(
            "extended_communities",
            &rustbgpctl::extcomm::Strings(&route.extended_communities),
        )?;
        map.serialize_entry("bgp_ls_attribute", &hex_lower(&route.bgp_ls_attribute))?;
        if route.path_id != 0 {
            map.serialize_entry("path_id", &route.path_id)?;
        }
        if route.stale {
            map.serialize_entry("stale", &route.stale)?;
        }
        if route.llgr_stale {
            map.serialize_entry("llgr_stale", &route.llgr_stale)?;
        }
        map.end()
    }
}

fn bgpls_family_display(route: &BgpLsRouteEntry) -> &str {
    if route.family.is_empty() {
        output::format_family(route.afi_safi)
    } else {
        &route.family
    }
}

fn bgpls_type_display(route: &BgpLsRouteEntry) -> String {
    if route.nlri_type_name.is_empty() {
        route.nlri_type.to_string()
    } else {
        format!("{} ({})", route.nlri_type, route.nlri_type_name)
    }
}

struct JsonRouteRef<'a>(&'a Route);

#[derive(Serialize)]
struct JsonRouteAggregator<'a> {
    asn: u32,
    router_id: &'a str,
}

impl Serialize for JsonRouteRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let route = self.0;
        let mut len = 12;
        if route.path_id != 0 {
            len += 1;
        }
        if !route.validation_state.is_empty() {
            len += 1;
        }
        if !route.aspa_state.is_empty() {
            len += 1;
        }
        if route.stale {
            len += 1;
        }
        if route.llgr_stale {
            len += 1;
        }
        if route.local_pref_attr.is_some() {
            len += 1;
        }
        if route.aggregator.is_some() {
            len += 1;
        }
        if route.atomic_aggregate {
            len += 1;
        }
        if !route.injection_owner.is_empty() {
            len += 1;
        }
        if route.next_hop_unreachable.is_some() {
            len += 1;
        }
        if route.configured {
            len += 1;
        }

        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("prefix", &JsonRoutePrefix(route))?;
        map.serialize_entry("next_hop", &route.next_hop)?;
        map.serialize_entry("as_path", &route.as_path)?;
        map.serialize_entry("local_pref", &route.local_pref)?;
        if let Some(local_pref) = route.local_pref_attr {
            map.serialize_entry("local_pref_attr", &local_pref)?;
        }
        map.serialize_entry("med", &route.med_attr)?;
        map.serialize_entry("origin", output::format_origin(route.origin))?;
        map.serialize_entry("best", &route.best)?;
        map.serialize_entry("peer_address", &route.peer_address)?;
        map.serialize_entry("communities", &JsonCommunities(&route.communities))?;
        map.serialize_entry(
            "extended_communities",
            &rustbgpctl::extcomm::Strings(&route.extended_communities),
        )?;
        map.serialize_entry("large_communities", &route.large_communities)?;
        if route.path_id != 0 {
            map.serialize_entry("path_id", &route.path_id)?;
        }
        if !route.validation_state.is_empty() {
            map.serialize_entry("validation_state", &route.validation_state)?;
        }
        if !route.aspa_state.is_empty() {
            map.serialize_entry("aspa_state", &route.aspa_state)?;
        }
        map.serialize_entry(
            "received_at_epoch_seconds",
            &route.received_at_epoch_seconds,
        )?;
        if route.stale {
            map.serialize_entry("stale", &route.stale)?;
        }
        if route.llgr_stale {
            map.serialize_entry("llgr_stale", &route.llgr_stale)?;
        }
        if let Some(aggregator) = &route.aggregator {
            map.serialize_entry(
                "aggregator",
                &JsonRouteAggregator {
                    asn: aggregator.asn,
                    router_id: &aggregator.router_id,
                },
            )?;
        }
        if route.atomic_aggregate {
            map.serialize_entry("atomic_aggregate", &route.atomic_aggregate)?;
        }
        if !route.injection_owner.is_empty() {
            map.serialize_entry(
                "lease",
                &output::lease_json(
                    &route.injection_owner,
                    route.lease_generation.as_ref(),
                    route.lease_remaining_ms,
                ),
            )?;
        }
        if let Some(unreachable) = route.next_hop_unreachable {
            map.serialize_entry("next_hop_unreachable", &unreachable)?;
        }
        if route.configured {
            map.serialize_entry("configured", &route.configured)?;
        }
        map.end()
    }
}

struct JsonRoutePrefix<'a>(&'a Route);

impl Serialize for JsonRoutePrefix<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(&format_args!("{}/{}", self.0.prefix, self.0.prefix_length))
    }
}

#[derive(Serialize)]
struct JsonBlackholeDiscard {
    prefix: String,
    peer_address: String,
    state: String,
    reason: String,
}

#[derive(Serialize)]
struct JsonFibRouteStatus {
    table_name: String,
    table_id: u32,
    metric: u32,
    protocol: u32,
    prefix: String,
    next_hop: String,
    /// All equal-cost next-hops (unicast multipath / ECMP), canonical. One
    /// entry == single-path. `next_hop` is the best/representative next-hop and
    /// is a member of this set when non-empty (not necessarily `next_hops[0]`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    next_hops: Vec<String>,
    peer_address: String,
    state: String,
    reason: String,
    /// The other program's route, or the address, that the reason is about.
    #[serde(skip_serializing_if = "String::is_empty")]
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampling: Option<JsonFibRouteSamplingMetadata>,
}

#[derive(Clone, Hash, PartialEq, Eq, Serialize)]
struct JsonFibRouteSamplingMetadata {
    table_name: String,
    table_id: u32,
    metric: u32,
    reason: String,
    sampled_rows: u64,
    suppressed_rows: u64,
    total_rows: u64,
    max_routes: u32,
    sample_limit: u32,
    complete: bool,
}

#[derive(Serialize)]
struct JsonFibRoutePage {
    routes: Vec<JsonFibRouteStatus>,
    next_page_token: String,
    total_count: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sampling: Vec<JsonFibRouteSamplingMetadata>,
}

fn print_blackhole_discards(
    discards: &[crate::proto::BlackholeDiscard],
    json: bool,
) -> Result<(), CliError> {
    if json {
        let out: Vec<JsonBlackholeDiscard> =
            discards.iter().map(blackhole_discard_to_json).collect();
        output::print_json_pretty(&out)?;
    } else if discards.is_empty() {
        outln!("No BLACKHOLE discard routes")?;
    } else {
        outln!("{:<43} {:<18} {:<10} Reason", "Prefix", "Peer", "State")?;
        outln!("{}", "-".repeat(88))?;
        for d in discards {
            outln!(
                "{:<43} {:<18} {:<10} {}",
                format!("{}/{}", d.prefix, d.prefix_length),
                d.peer_address,
                blackhole_state_label(d.state),
                d.reason
            )?;
        }
    }
    Ok(())
}

fn fib_route_page_to_json(
    resp: &ListFibRoutesResponse,
    routes: Vec<JsonFibRouteStatus>,
) -> JsonFibRoutePage {
    JsonFibRoutePage {
        sampling: fib_sampling_metadata(&resp.routes),
        routes,
        next_page_token: resp.next_page_token.clone(),
        total_count: resp.total_count,
    }
}

fn print_fib_routes(
    resp: &ListFibRoutesResponse,
    json: bool,
    include_page_meta: bool,
) -> Result<(), CliError> {
    if json {
        let routes: Vec<JsonFibRouteStatus> =
            resp.routes.iter().map(fib_route_status_to_json).collect();
        if include_page_meta {
            let out = fib_route_page_to_json(resp, routes);
            output::print_json_pretty(&out)?;
        } else {
            output::print_json_pretty(&routes)?;
        }
    } else if resp.routes.is_empty() {
        outln!("{}", empty_fib_routes_message(resp, include_page_meta))?;
    } else {
        outln!(
            "{:<18} {:<10} {:<8} {:<43} {:<39} {:<10} Reason",
            "Table",
            "Metric",
            "Protocol",
            "Prefix",
            "Next hop",
            "State"
        )?;
        outln!("{}", "-".repeat(140))?;
        for r in &resp.routes {
            let detail = if r.detail.is_empty() {
                String::new()
            } else {
                format!(": {}", r.detail)
            };
            outln!(
                "{:<18} {:<10} {:<8} {:<43} {:<39} {:<10} {}{detail}",
                fib_table_display(r),
                r.metric,
                effective_fib_route_protocol(r.protocol),
                format!("{}/{}", r.prefix, r.prefix_length),
                fib_next_hop_display(r),
                fib_state_label(r.state),
                r.reason
            )?;
        }
    }
    if !json {
        if include_page_meta {
            outln!("Total matching rows: {}", resp.total_count)?;
            if !resp.next_page_token.is_empty() {
                outln!("Next page token: {}", resp.next_page_token)?;
            }
        }
        for line in fib_sampling_lines(&resp.routes, include_page_meta) {
            outln!("{line}")?;
        }
    }
    Ok(())
}

fn empty_fib_routes_message(resp: &ListFibRoutesResponse, include_page_meta: bool) -> &'static str {
    if include_page_meta && resp.total_count > 0 {
        "No general FIB routes on this page"
    } else {
        "No general FIB routes"
    }
}

fn blackhole_discard_to_json(d: &crate::proto::BlackholeDiscard) -> JsonBlackholeDiscard {
    JsonBlackholeDiscard {
        prefix: format!("{}/{}", d.prefix, d.prefix_length),
        peer_address: d.peer_address.clone(),
        state: blackhole_state_label(d.state).to_string(),
        reason: d.reason.clone(),
    }
}

fn fib_route_status_to_json(r: &crate::proto::FibRouteStatus) -> JsonFibRouteStatus {
    JsonFibRouteStatus {
        table_name: r.table_name.clone(),
        table_id: r.table_id,
        metric: r.metric,
        protocol: effective_fib_route_protocol(r.protocol),
        prefix: format!("{}/{}", r.prefix, r.prefix_length),
        next_hop: r.next_hop.clone(),
        next_hops: r.next_hops.clone(),
        peer_address: r.peer_address.clone(),
        state: fib_state_label(r.state).to_string(),
        reason: r.reason.clone(),
        detail: r.detail.clone(),
        sampling: fib_route_sampling_metadata(r),
    }
}

/// The table name, and for the main table also its Linux name.
fn fib_table_display(r: &crate::proto::FibRouteStatus) -> String {
    let label = table_id_label(r.table_id);
    if r.table_id != 254 {
        r.table_name.clone()
    } else if r.table_name == "main" {
        label
    } else {
        format!("{} {label}", r.table_name)
    }
}

/// Render the next-hop column from the authoritative next-hop set.
fn fib_next_hop_display(r: &crate::proto::FibRouteStatus) -> String {
    r.next_hops.join(", ")
}

fn fib_sampling_metadata(
    routes: &[crate::proto::FibRouteStatus],
) -> Vec<JsonFibRouteSamplingMetadata> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for sampling in routes.iter().filter_map(fib_route_sampling_metadata) {
        if seen.insert(sampling.clone()) {
            out.push(sampling);
        }
    }
    out
}

fn fib_sampling_lines(
    routes: &[crate::proto::FibRouteStatus],
    include_page_meta: bool,
) -> Vec<String> {
    fib_sampling_metadata(routes)
        .into_iter()
        .filter(|sampling| include_page_meta || sampling.suppressed_rows > 0)
        .map(|sampling| {
            let max_routes = if sampling.max_routes > 0 {
                format!(" max_routes={}", sampling.max_routes)
            } else {
                String::new()
            };
            format!(
                "Sampling: table={} metric={} reason={} sampled={} suppressed={} total={}{} sample_limit={} complete={}",
                sampling.table_name,
                sampling.metric,
                sampling.reason,
                sampling.sampled_rows,
                sampling.suppressed_rows,
                sampling.total_rows,
                max_routes,
                sampling.sample_limit,
                sampling.complete
            )
        })
        .collect()
}

fn fib_route_sampling_metadata(
    route: &crate::proto::FibRouteStatus,
) -> Option<JsonFibRouteSamplingMetadata> {
    if route.sampling_total_rows == 0
        && route.sampling_sampled_rows == 0
        && route.sampling_suppressed_rows == 0
    {
        return None;
    }
    Some(JsonFibRouteSamplingMetadata {
        table_name: route.table_name.clone(),
        table_id: route.table_id,
        metric: route.metric,
        reason: route.reason.clone(),
        sampled_rows: route.sampling_sampled_rows,
        suppressed_rows: route.sampling_suppressed_rows,
        total_rows: route.sampling_total_rows,
        max_routes: route.sampling_max_routes,
        sample_limit: route.sampling_sample_limit,
        complete: route.sampling_complete,
    })
}

fn blackhole_state_label(state: i32) -> &'static str {
    match BlackholeDiscardState::try_from(state) {
        Ok(BlackholeDiscardState::Installed) => "installed",
        Ok(BlackholeDiscardState::Rejected) => "rejected",
        Ok(BlackholeDiscardState::Failed) => "failed",
        Ok(BlackholeDiscardState::Unspecified) | Err(_) => "unknown",
    }
}

fn fib_state_label(state: i32) -> &'static str {
    match FibRouteState::try_from(state) {
        Ok(FibRouteState::Installed) => "installed",
        Ok(FibRouteState::Rejected) => "rejected",
        Ok(FibRouteState::Failed) => "failed",
        Ok(FibRouteState::Unresolved) => "unresolved",
        Ok(FibRouteState::Unspecified) | Err(_) => "unknown",
    }
}

pub(super) fn modifications_to_json(
    modifications: Option<&crate::proto::ExplainModifications>,
) -> JsonExplainModifications {
    modifications.map_or_else(
        || JsonExplainModifications {
            set_local_pref: None,
            set_med: None,
            set_next_hop: String::new(),
            communities_add: vec![],
            communities_remove: vec![],
            extended_communities_add: vec![],
            extended_communities_remove: vec![],
            large_communities_add: vec![],
            large_communities_remove: vec![],
            as_path_prepend: vec![],
        },
        |mods| JsonExplainModifications {
            set_local_pref: mods.set_local_pref,
            set_med: mods.set_med,
            set_next_hop: mods.set_next_hop.clone(),
            communities_add: mods
                .communities_add
                .iter()
                .map(|c| output::format_community(*c))
                .collect(),
            communities_remove: mods
                .communities_remove
                .iter()
                .map(|c| output::format_community(*c))
                .collect(),
            extended_communities_add: rustbgpctl::extcomm::strings(&mods.extended_communities_add),
            extended_communities_remove: rustbgpctl::extcomm::strings(
                &mods.extended_communities_remove,
            ),
            large_communities_add: mods.large_communities_add.clone(),
            large_communities_remove: mods.large_communities_remove.clone(),
            as_path_prepend: mods.as_path_prepend.clone(),
        },
    )
}

fn export_gate_step_to_json(step: &crate::proto::ExportGateStep) -> output::JsonExportGateStep {
    output::JsonExportGateStep {
        gate: step.gate.clone(),
        code: step.code.clone(),
        verdict: gate_verdict_label(step.verdict).to_string(),
        detail: step.detail.clone(),
    }
}

pub(crate) fn explain_to_json(
    explain: &crate::proto::ExplainAdvertisedRouteResponse,
) -> JsonExplainAdvertisedRoute {
    JsonExplainAdvertisedRoute {
        decision: match ExplainDecision::try_from(explain.decision)
            .unwrap_or(ExplainDecision::Unspecified)
        {
            ExplainDecision::Advertise => "advertise",
            ExplainDecision::Deny => "deny",
            ExplainDecision::NoBestRoute => "no_best_route",
            ExplainDecision::UnsupportedFamily => "unsupported_family",
            ExplainDecision::Unspecified => "unspecified",
        }
        .to_string(),
        peer_address: explain.peer_address.clone(),
        prefix: format!("{}/{}", explain.prefix, explain.prefix_length),
        next_hop: explain.next_hop.clone(),
        path_id: explain.path_id,
        add_path_send_max: explain.add_path_send_max,
        route_peer_address: explain.route_peer_address.clone(),
        route_type: explain.route_type.clone(),
        reasons: explain
            .reasons
            .iter()
            .map(|reason| JsonExplainReason {
                code: reason.code.clone(),
                message: reason.message.clone(),
            })
            .collect(),
        modifications: modifications_to_json(explain.modifications.as_ref()),
        orr_vantage: explain.orr_vantage.clone(),
        orr_candidates: explain
            .orr_candidates
            .iter()
            .map(|candidate| JsonOrrExplainCandidate {
                peer_address: candidate.peer_address.clone(),
                path_id: candidate.path_id,
                next_hop: candidate.next_hop.clone(),
                cost: candidate.cost,
                selected: candidate.selected,
            })
            .collect(),
        gates: explain.gates.iter().map(export_gate_step_to_json).collect(),
        prefix_admission: explain
            .prefix_admission
            .as_ref()
            .map(export_gate_step_to_json),
        deny_validation: explain.deny_validation.clone(),
        update_group_id: explain.update_group_id,
        already_advertised: explain.already_advertised,
        rd: explain.rd.clone(),
        source: explain
            .source
            .as_ref()
            .map(|source| JsonRouteSourceIdentity {
                peer_address: source.peer_address.clone(),
                path_id: source.path_id,
            }),
        statements: explain
            .statements
            .iter()
            .map(output::statement_to_json)
            .collect(),
    }
}

/// Render an export gate verdict for text/JSON output.
///
/// This maps the *proto* `ExportGateVerdict` (which has an extra
/// `Unspecified` variant crossing the client/server boundary), so it can't
/// reuse `rustbgpd_rib::ExportGateVerdict::label()` directly. These labels
/// must stay in sync with that server-side `label()`.
fn gate_verdict_label(verdict: i32) -> &'static str {
    match ExportGateVerdict::try_from(verdict).unwrap_or(ExportGateVerdict::Unspecified) {
        ExportGateVerdict::Pass => "pass",
        ExportGateVerdict::Stop => "stop",
        ExportGateVerdict::NotApplicable => "not_applicable",
        ExportGateVerdict::Unspecified => "unspecified",
    }
}

fn export_gate_line(
    step: &crate::proto::ExportGateStep,
    deny_validation: &[String],
    statements: &[crate::proto::ImportExplainStatementStep],
) -> String {
    let mark =
        match ExportGateVerdict::try_from(step.verdict).unwrap_or(ExportGateVerdict::Unspecified) {
            ExportGateVerdict::Pass => "pass",
            ExportGateVerdict::Stop => "STOP",
            ExportGateVerdict::NotApplicable | ExportGateVerdict::Unspecified => "n/a ",
        };
    let mut line = format!("  [{mark}] {:<14} {}", step.gate, step.detail);
    if step.gate == "export_policy" && step.code == "policy_denied" && !deny_validation.is_empty() {
        line.push_str(&format!(" ({})", deny_validation.join(", ")));
    }
    if step.code != "policy_denied" {
        return line;
    }
    // A configured name can itself contain `:` or be called `inline`. Only
    // fall back to simple labels for a daemon that sent no statement trace.
    let policy = match statements.last() {
        Some(last) => {
            (last.action == "deny" && last.term.is_empty() && !last.policy_name.is_empty())
                .then_some(last.policy_name.as_str())
        }
        None => step.detail.split('"').nth(1).filter(|name| {
            *name != "inline"
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        }),
    };
    if let Some(policy) = policy {
        line.push_str(&format!(
            "; for a TOML policy, `rbgp policy get {}` lists its statements",
            super::config::name_argument(policy)
        ));
    }
    line
}

/// Render an ORR vantage cost for text output (`12` / `unreachable`).
pub(crate) fn orr_cost_label(cost: Option<u64>) -> String {
    cost.map_or_else(|| "unreachable".to_string(), |c| c.to_string())
}

pub(crate) fn advertised_path_id_line(
    explain: &crate::proto::ExplainAdvertisedRouteResponse,
) -> Option<String> {
    if explain.source.is_some() {
        Some(format!("Outbound path ID: {}", explain.path_id))
    } else {
        (explain.path_id != 0).then(|| format!("Path ID: {}", explain.path_id))
    }
}

/// A stopped unsourced best candidate can still leave other Add-Path paths
/// sendable to the same peer. Only report it when a candidate was selected:
/// family and no-candidate stops do not establish that any path is sent, a
/// prefix admission stop (missing required export policy or a full outbound
/// prefix limit) blocks every candidate for this prefix, and a refusal after
/// rank assignment at a send limit of one keeps the only slot.
fn other_paths_hint(
    explain: &crate::proto::ExplainAdvertisedRouteResponse,
) -> Option<&'static str> {
    let only_slot_blocked = explain.add_path_send_max == 1
        && explain.gates.iter().any(|step| {
            matches!(
                step.code.as_str(),
                "otc_egress_blocked" | "exact_export_rejected"
            )
        });
    let prefix_blocked = explain.prefix_admission.as_ref().is_some_and(|step| {
        ExportGateVerdict::try_from(step.verdict).unwrap_or(ExportGateVerdict::Unspecified)
            == ExportGateVerdict::Stop
    });
    (explain.source.is_none()
        && explain.decision == ExplainDecision::Deny as i32
        && !explain.route_peer_address.is_empty()
        && explain.add_path_send_max != 0
        && !only_slot_blocked
        && !prefix_blocked
        && !explain.gates.iter().any(|step| {
            matches!(
                step.code.as_str(),
                "rfc8212_missing_export_policy" | "outbound_prefix_limit_reached"
            )
        }))
    .then_some(
        "Other paths for this prefix can still be sent to this peer; use \
         `--source-peer <addr> --source-path-id <id>` to explain each candidate.",
    )
}

/// No route is left to advertise: import policy may have denied it.
fn missing_candidate_hint(
    explain: &crate::proto::ExplainAdvertisedRouteResponse,
) -> Option<&'static str> {
    let missing = explain.decision == ExplainDecision::NoBestRoute as i32
        || explain.reasons.iter().any(|reason| {
            matches!(
                reason.code.as_str(),
                "no_per_client_candidate" | "no_orr_candidate"
            )
        });
    missing.then_some(crate::error::REJECTED_ROUTES_HINT)
}

/// A transparent sender cannot tell whether the receiver accepted the next hop.
fn unicast_next_hop_hint(
    explain: &crate::proto::ExplainAdvertisedRouteResponse,
) -> Option<&'static str> {
    let next_hop = explain.next_hop.parse::<std::net::Ipv6Addr>().ok()?;
    let prefix = explain.prefix.parse::<std::net::IpAddr>().ok()?;
    if prefix.is_ipv6()
        && explain.decision == ExplainDecision::Advertise as i32
        && next_hop.to_ipv4_mapped().is_some()
    {
        return Some(
            "hint: the IPv6 route has an IPv4-mapped next hop. If the session sends it unchanged, \
             as a route server or reflector does, some peers treat the route as withdrawn. \
             Check the receiving router and the IPv6 next hop set by the originator.",
        );
    }
    if prefix.is_ipv4()
        && explain
            .reasons
            .iter()
            .any(|reason| reason.code == "exact_export_rejected")
    {
        return Some(
            "hint: IPv4 with an IPv6 next hop requires Extended Next Hop (RFC 8950). \
             Check the receiving peer's capability and the daemon log for the rejection reason.",
        );
    }
    None
}

fn print_explain_advertised(
    explain: &crate::proto::ExplainAdvertisedRouteResponse,
    json: bool,
    unicast: bool,
) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&explain_to_json(explain))?;
        return Ok(());
    }

    let decision =
        match ExplainDecision::try_from(explain.decision).unwrap_or(ExplainDecision::Unspecified) {
            ExplainDecision::Advertise => "Advertise",
            ExplainDecision::Deny => "Deny",
            ExplainDecision::NoBestRoute => "No Best Route",
            ExplainDecision::UnsupportedFamily => "Unsupported Family",
            ExplainDecision::Unspecified => "Unspecified",
        };
    outln!(
        "{decision}: {}/{} to {}",
        explain.prefix,
        explain.prefix_length,
        explain.peer_address
    )?;
    if !explain.rd.is_empty() {
        outln!("RD:         {}", explain.rd)?;
    }
    if let Some(source) = &explain.source {
        outln!(
            "Source path: {} inbound path ID {}",
            source.peer_address,
            source.path_id
        )?;
    }
    if let Some(group_id) = explain.update_group_id {
        outln!("Update group: {group_id} (shared staging; split horizon applied per member)")?;
    }
    if !explain.route_peer_address.is_empty() {
        outln!("Route peer: {}", explain.route_peer_address)?;
    }
    if !explain.route_type.is_empty() {
        outln!("Route type: {}", explain.route_type)?;
    }
    if !explain.next_hop.is_empty() {
        outln!("Next hop:   {}", explain.next_hop)?;
    }
    if let Some(line) = advertised_path_id_line(explain) {
        outln!("{line}")?;
    }
    if !explain.orr_vantage.is_empty() {
        outln!("ORR vantage: {}", explain.orr_vantage)?;
    }
    if !explain.orr_candidates.is_empty() {
        outln!("ORR candidates (per-vantage best first):")?;
        for candidate in &explain.orr_candidates {
            outln!(
                "- {} next-hop {} cost={}{}",
                candidate.peer_address,
                candidate.next_hop,
                orr_cost_label(candidate.cost),
                if candidate.selected {
                    " (selected)"
                } else {
                    ""
                }
            )?;
        }
    }
    if !explain.gates.is_empty() {
        outln!("Gate ladder (live evaluation order):")?;
        for step in &explain.gates {
            outln!(
                "{}",
                output::escape_controls(&export_gate_line(
                    step,
                    &explain.deny_validation,
                    &explain.statements,
                ))
            )?;
        }
    }
    if !explain.statements.is_empty() {
        outln!("Policy statements:")?;
        for step in &explain.statements {
            outln!("  {}", super::policy::statement_line(step))?;
            for line in &step.unmatched_statements {
                outln!("    {}", output::escape_controls(line))?;
            }
            if step.unmatched_statements_omitted > 0 {
                outln!(
                    "    {}",
                    super::policy::omitted_statements_line(step.unmatched_statements_omitted)
                )?;
            }
            for trace in &step.term_traces {
                outln!("      {}", output::escape_controls(trace))?;
            }
            if step.term_traces_omitted > 0 {
                outln!(
                    "      {}",
                    super::policy::omitted_term_traces_line(step.term_traces_omitted)
                )?;
            }
        }
    }
    if explain.already_advertised {
        outln!(
            "Adj-RIB-Out in sync: identical route already advertised - nothing would be \
             re-sent; remote acceptance is not observable"
        )?;
    }
    if !explain.reasons.is_empty() {
        outln!("Reasons:")?;
        for reason in &explain.reasons {
            outln!(
                "- {}: {}",
                output::escape_controls(&reason.code),
                output::escape_controls(&reason.message)
            )?;
        }
    }
    if let Some(hint) = missing_candidate_hint(explain) {
        outln!("{hint}")?;
    } else if unicast && let Some(hint) = unicast_next_hop_hint(explain) {
        outln!("{hint}")?;
    }
    if let Some(hint) = other_paths_hint(explain) {
        outln!("{hint}")?;
    }
    if let Some(mods) = explain.modifications.as_ref()
        && (mods.set_local_pref.is_some()
            || mods.set_med.is_some()
            || !mods.set_next_hop.is_empty()
            || !mods.communities_add.is_empty()
            || !mods.communities_remove.is_empty()
            || !mods.extended_communities_add.is_empty()
            || !mods.extended_communities_remove.is_empty()
            || !mods.large_communities_add.is_empty()
            || !mods.large_communities_remove.is_empty()
            || !mods.as_path_prepend.is_empty())
    {
        outln!("Modifications:")?;
        if let Some(value) = mods.set_local_pref {
            outln!("- set_local_pref: {value}")?;
        }
        if let Some(value) = mods.set_med {
            outln!("- set_med: {value}")?;
        }
        if !mods.set_next_hop.is_empty() {
            outln!(
                "- set_next_hop: {}",
                output::escape_controls(&mods.set_next_hop)
            )?;
        }
        if !mods.communities_add.is_empty() {
            outln!(
                "- communities_add: {}",
                mods.communities_add
                    .iter()
                    .map(|c| output::format_community(*c))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
        if !mods.communities_remove.is_empty() {
            outln!(
                "- communities_remove: {}",
                mods.communities_remove
                    .iter()
                    .map(|c| output::format_community(*c))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
        if !mods.extended_communities_add.is_empty() {
            outln!(
                "- extended_communities_add: {}",
                mods.extended_communities_add
                    .iter()
                    .map(|ec| rustbgpctl::extcomm::format(*ec))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
        if !mods.extended_communities_remove.is_empty() {
            outln!(
                "- extended_communities_remove: {}",
                mods.extended_communities_remove
                    .iter()
                    .map(|ec| rustbgpctl::extcomm::format(*ec))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
        if !mods.large_communities_add.is_empty() {
            outln!(
                "- large_communities_add: {}",
                output::escape_controls(&mods.large_communities_add.join(", "))
            )?;
        }
        if !mods.large_communities_remove.is_empty() {
            outln!(
                "- large_communities_remove: {}",
                output::escape_controls(&mods.large_communities_remove.join(", "))
            )?;
        }
        if !mods.as_path_prepend.is_empty() {
            outln!(
                "- as_path_prepend: {}",
                crate::output::format_as_path(&mods.as_path_prepend)
            )?;
        }
    }
    Ok(())
}

/// Top-level shape of `--json` best-path explain output. Designed
/// so that a global-view explain (no `--explain-peer`) emits a
/// stable key set across runs — only the Add-Path-related fields
/// (`peer_address`, `add_path_send_max`, per-candidate
/// `advertised_path_id`) are skipped via `skip_serializing_if`
/// when not peer-scoped. The pre-existing `best_route` and
/// per-candidate `route` keys keep emitting as `null` when absent
/// — downstream JSON consumers depend on the key set being stable
/// across global-view runs, regardless of whether a best route
/// exists. The tiebreaker-attribution fields (`best_reason`,
/// `best_reason_detail`, per-candidate `vs_best_detail` and
/// `multipath`) are emitted unconditionally for the same reason:
/// always present, never data-dependent.
struct JsonExplainBestPathRef<'a>(&'a ExplainBestPathResponse);

impl Serialize for JsonExplainBestPathRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let resp = self.0;
        let peer_scoped = !resp.peer_address.is_empty();
        let mut len = 5 + usize::from(resp.best_aspa_invalid_hop.is_some());
        if peer_scoped {
            len += 2;
        }
        if !resp.orr_vantage.is_empty() {
            len += 1;
        }
        if !resp.route_distinguisher.is_empty() {
            len += 1;
        }
        len += usize::from(resp.rank_by_validation.is_some());

        let mut map = serializer.serialize_map(Some(len))?;
        if !resp.route_distinguisher.is_empty() {
            map.serialize_entry("route_distinguisher", &resp.route_distinguisher)?;
        }
        map.serialize_entry("prefix", &JsonExplainPrefix(resp))?;
        if peer_scoped {
            map.serialize_entry("peer_address", &resp.peer_address)?;
            map.serialize_entry("add_path_send_max", &resp.add_path_send_max)?;
        }
        if !resp.orr_vantage.is_empty() {
            map.serialize_entry("orr_vantage", &resp.orr_vantage)?;
        }
        if let Some(ranks) = resp.rank_by_validation {
            map.serialize_entry("rank_by_validation", &ranks)?;
        }
        map.serialize_entry(
            "best_route",
            &JsonOptionalRouteRef(resp.best_route.as_ref()),
        )?;
        if let Some(hop) = &resp.best_aspa_invalid_hop {
            map.serialize_entry("best_aspa_invalid_hop", hop)?;
        }
        map.serialize_entry("best_reason", &resp.best_reason)?;
        map.serialize_entry("best_reason_detail", &resp.best_reason_detail)?;
        map.serialize_entry(
            "candidates",
            &JsonExplainCandidatesRef {
                candidates: &resp.candidates,
                peer_scoped,
            },
        )?;
        map.end()
    }
}

struct JsonExplainPrefix<'a>(&'a ExplainBestPathResponse);

impl Serialize for JsonExplainPrefix<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(&format_args!("{}/{}", self.0.prefix, self.0.prefix_length))
    }
}

struct JsonOptionalRouteRef<'a>(Option<&'a Route>);

impl Serialize for JsonOptionalRouteRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            Some(route) => JsonRouteRef(route).serialize(serializer),
            None => serializer.serialize_none(),
        }
    }
}

struct JsonExplainCandidatesRef<'a> {
    candidates: &'a [crate::proto::BestPathCandidate],
    peer_scoped: bool,
}

impl Serialize for JsonExplainCandidatesRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.candidates.len()))?;
        for candidate in self.candidates {
            seq.serialize_element(&JsonExplainCandidateRef {
                candidate,
                peer_scoped: self.peer_scoped,
            })?;
        }
        seq.end()
    }
}

struct JsonExplainCandidateRef<'a> {
    candidate: &'a crate::proto::BestPathCandidate,
    peer_scoped: bool,
}

impl Serialize for JsonExplainCandidateRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let candidate = self.candidate;
        let mut len = 5 + usize::from(candidate.aspa_invalid_hop.is_some());
        if self.peer_scoped {
            len += 1;
        }

        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("route", &JsonOptionalRouteRef(candidate.route.as_ref()))?;
        if let Some(hop) = &candidate.aspa_invalid_hop {
            map.serialize_entry("aspa_invalid_hop", hop)?;
        }
        map.serialize_entry("vs_best_reason", &candidate.vs_best_reason)?;
        map.serialize_entry("vs_best_detail", &candidate.vs_best_detail)?;
        map.serialize_entry("vs_best_ordering", &candidate.vs_best_ordering)?;
        map.serialize_entry("multipath", &candidate.multipath)?;
        if self.peer_scoped {
            map.serialize_entry("advertised_path_id", &candidate.advertised_path_id)?;
        }
        map.end()
    }
}

fn explain_best_path_to_json(resp: &ExplainBestPathResponse) -> JsonExplainBestPathRef<'_> {
    JsonExplainBestPathRef(resp)
}

/// Render a best-path explanation's neighbors in scoped form from the
/// interfaces the daemon reported. Shared by `--explain` and `lookup`.
fn scope_explain_best_path(resp: &mut crate::proto::ExplainBestPathResponse) {
    scope_address(&mut resp.peer_address, &resp.peer_interface);
    resp.best_route.iter_mut().for_each(scope_route);
    for candidate in &mut resp.candidates {
        candidate.route.iter_mut().for_each(scope_route);
    }
}

fn print_aspa_verdict(
    route: &Route,
    hop: Option<&crate::proto::AspaInvalidHop>,
) -> Result<(), CliError> {
    if let Some(hop) = hop {
        outln!("  ASPA invalid ({hop})")?;
    } else if route.aspa_state == "invalid" {
        outln!("  ASPA invalid (no proven hop)")?;
    } else if !route.aspa_state.is_empty() {
        outln!("  ASPA {}", route.aspa_state)?;
    }
    Ok(())
}

fn print_explain_best_path(
    mut resp: crate::proto::ExplainBestPathResponse,
    json: bool,
) -> Result<(), CliError> {
    scope_explain_best_path(&mut resp);
    let resp = &resp;
    if json {
        output::print_json_pretty(&explain_best_path_to_json(resp))?;
        return Ok(());
    }

    let rd = match resp.route_distinguisher.as_str() {
        "" => String::new(),
        id => format!("RD {id} "),
    };
    outln!(
        "Best-path explanation for {rd}{}/{}",
        resp.prefix,
        resp.prefix_length
    )?;
    if !resp.peer_address.is_empty() {
        outln!(
            "Scope:      peer {} (Add-Path send_max={})",
            resp.peer_address,
            resp.add_path_send_max
        )?;
    }
    if !resp.orr_vantage.is_empty() {
        outln!("ORR vantage: {}", resp.orr_vantage)?;
    }

    if let Some(ref best) = resp.best_route {
        outln!(
            "Best route: peer={}, next_hop={}, as_path={:?}",
            best.peer_address,
            output::next_hop_display(&best.next_hop, best.next_hop_unreachable),
            best.as_path
        )?;
        print_aspa_verdict(best, resp.best_aspa_invalid_hop.as_ref())?;
        if resp.best_reason == "only_path" {
            if resp
                .candidates
                .iter()
                .any(|candidate| candidate.vs_best_reason == "srv6_sid_invalid")
            {
                outln!("Selected:   only eligible path for this prefix")?;
            } else {
                outln!("Selected:   only path for this prefix")?;
            }
        } else if resp.best_reason_detail.is_empty() {
            outln!("Selected:   {}", resp.best_reason)?;
        } else {
            outln!(
                "Selected:   {} ({}) vs runner-up",
                resp.best_reason,
                resp.best_reason_detail
            )?;
        }
    } else {
        outln!("No eligible best route")?;
    }
    if validation_steps_skipped(resp) {
        outln!(
            "Validation: paths differ in RPKI or ASPA state; selection ignores it \
             ([rpki] rank_by_validation is off)"
        )?;
    }

    print_explain_candidates(resp)
}

/// Whether the RPKI and ASPA steps are off and a path that lost has another
/// state than the best path, so the reader may look for those steps.
fn validation_steps_skipped(resp: &ExplainBestPathResponse) -> bool {
    // ASPA Valid and Unknown tie even when the ranking is on.
    let state = |route: &Route| {
        (
            route.validation_state.clone(),
            route.aspa_state == "invalid",
        )
    };
    resp.rank_by_validation == Some(false)
        && resp.best_route.as_ref().is_some_and(|best| {
            (resp.candidates.iter())
                .filter_map(|candidate| candidate.route.as_ref())
                .any(|route| state(route) != state(best))
        })
}

fn print_explain_candidates(resp: &ExplainBestPathResponse) -> Result<(), CliError> {
    if resp.candidates.is_empty() {
        outln!("No candidates")?;
        return Ok(());
    }

    outln!()?;
    let show_path_ids = !resp.peer_address.is_empty() && resp.add_path_send_max > 0;
    if show_path_ids {
        outln!(
            "{:<18} {:<18} {:<22} {:<26} {:<8} {:<10} Adv-PathID",
            "Peer",
            "Next Hop",
            "Reason",
            "Detail",
            "Result",
            "Multipath"
        )?;
        outln!("{}", "-".repeat(118))?;
    } else {
        outln!(
            "{:<18} {:<18} {:<22} {:<26} {:<8} Multipath",
            "Peer",
            "Next Hop",
            "Reason",
            "Detail",
            "Result"
        )?;
        outln!("{}", "-".repeat(106))?;
    }
    for c in &resp.candidates {
        let Some(r) = &c.route else { continue };
        let source = if r.configured {
            format!("{} config", r.peer_address)
        } else {
            r.peer_address.clone()
        };
        if show_path_ids {
            let advert = if c.advertised_path_id == 0 {
                "(filtered)".to_string()
            } else {
                c.advertised_path_id.to_string()
            };
            outln!(
                "{:<18} {:<18} {:<22} {:<26} {:<8} {:<10} {}",
                source,
                output::next_hop_display(&r.next_hop, r.next_hop_unreachable),
                c.vs_best_reason,
                c.vs_best_detail,
                c.vs_best_ordering,
                c.multipath,
                advert
            )?;
        } else {
            outln!(
                "{:<18} {:<18} {:<22} {:<26} {:<8} {}",
                source,
                output::next_hop_display(&r.next_hop, r.next_hop_unreachable),
                c.vs_best_reason,
                c.vs_best_detail,
                c.vs_best_ordering,
                c.multipath
            )?;
        }
        print_aspa_verdict(r, c.aspa_invalid_hop.as_ref())?;
    }
    Ok(())
}

pub async fn explain_best_path(
    connection: Connection,
    vrf: Option<String>,
    prefix: &str,
    peer: Option<&str>,
    rd: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let (addr, len) = output::parse_prefix(prefix).map_err(CliError::Argument)?;
    let mut client = connection.rib_listing_client();
    let resp = read_rpc(
        "ExplainBestPath",
        client.explain_best_path(ExplainBestPathRequest {
            prefix: addr,
            prefix_length: len,
            peer_address: peer.unwrap_or_default().to_string(),
            rd: rd.unwrap_or_default().to_string(),
            vrf,
        }),
    )
    .await?
    .into_inner();
    if rd.is_some() && resp.route_distinguisher.is_empty() {
        return Err(CliError::Rpc(
            "daemon does not support VPN best-path explain".into(),
        ));
    }
    print_explain_best_path(resp, json)
}

/// Find the longest-prefix match in the Loc-RIB, or in that of `vrf`, for an IPv4/IPv6 host or CIDR.
///
/// The daemon performs the bounded lookup and returns its atomic best-path
/// explanation. Keep this as one RPC and reuse the exact explain projection so
/// human and JSON output do not develop a second route-inspection contract.
pub async fn lookup_best_path(
    connection: Connection,
    vrf: Option<String>,
    target: &str,
    json: bool,
) -> Result<(), CliError> {
    let (addr, len) = output::parse_prefix(target).map_err(CliError::Argument)?;
    let mut client = connection.rib_listing_client();
    let resp = read_rpc(
        "LookupBestPath",
        client.lookup_best_path(LookupBestPathRequest {
            prefix: addr,
            prefix_length: len,
            vrf,
        }),
    )
    .await?
    .into_inner();
    print_explain_best_path(resp, json)
}

pub async fn best(
    connection: Connection,
    family: Option<i32>,
    filters: &RouteFilterOpts,
    show_age: bool,
    json: bool,
    pager_mode: pager::PagerMode,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let listing = fetch_route_listing(
        &mut client,
        &RouteListRpc::Best,
        interactive_request(make_route_request(None, family, filters)?, json),
        filters.limit,
    )
    .await?;
    print_route_listing(&listing, show_age, json, pager_mode)
}

pub async fn count_best(
    connection: Connection,
    family: Option<i32>,
    filters: &RouteFilterOpts,
    json: bool,
) -> Result<(), CliError> {
    count_routes(connection, RouteListRpc::Best, None, family, filters, json).await
}

pub async fn blackholes(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let mut resp = read_rpc(
        "ListBlackholeDiscards",
        client.list_blackhole_discards(ListBlackholeDiscardsRequest {}),
    )
    .await?
    .into_inner();
    for discard in &mut resp.discards {
        scope_address(&mut discard.peer_address, &discard.peer_interface);
    }
    print_blackhole_discards(&resp.discards, json)
}

pub async fn fib(
    connection: Connection,
    filters: FibRouteFilterOpts,
    json: bool,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let mut resp = read_rpc(
        "ListFibRoutes",
        client.list_fib_routes(make_fib_request(&filters)?),
    )
    .await?
    .into_inner();
    // A daemon may understand VRF neighbors but ignore this newer selector.
    // Never print global routes as a VRF's, even on an empty page.
    if resp.vrf != filters.vrf {
        return Err(CliError::Argument(
            "daemon did not confirm the requested FIB scope; use rbgp vrf and ip route show table ID".into(),
        ));
    }
    for route in &mut resp.routes {
        scope_row_source(
            &mut route.peer_address,
            &route.peer_interface,
            filters.peer.as_deref(),
        );
    }
    print_fib_routes(&resp, json, include_fib_page_meta(&filters))?;
    if json || resp.routes.is_empty() {
        return Ok(());
    }
    // `installed` does not mean that traffic uses the route. The rows are
    // already out, so a failure here only leaves out the notes.
    if let Ok(tables) = read_rpc(
        "ListFibTables",
        client.list_fib_tables(ListFibTablesRequest {}),
    )
    .await
    {
        for note in lookup_notes(tables.get_ref()) {
            if resp.routes.iter().any(|row| row.table_name == note.table) {
                outln!("{note}")?;
            }
        }
    }
    Ok(())
}

pub async fn bgpls(
    connection: Connection,
    family: Option<&str>,
    peer: Option<String>,
    nlri_type: Option<u32>,
    json: bool,
) -> Result<(), CliError> {
    let requested_peer = peer.clone();
    let mut request = make_bgpls_request(family, peer, nlri_type)?;
    let mut client = connection.rib_listing_client();
    let mut routes = Vec::new();
    let mut seen_tokens = HashSet::new();
    // Walk every page; a failed page stops the walk without retrying its token.
    loop {
        let page = read_rpc(
            "ListBgpLsRibRoutes",
            client.list_bgp_ls_rib_routes(request.clone()),
        )
        .await?
        .into_inner();
        check_page_token(&mut seen_tokens, &page.next_page_token)?;
        routes.extend(page.routes);
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    for route in &mut routes {
        scope_row_source(
            &mut route.peer_address,
            &route.peer_interface,
            requested_peer.as_deref(),
        );
    }
    print_bgpls_routes(&routes, json)
}

fn family_page_json<T: serde::Serialize>(
    rows: T,
    view: i32,
    peer: Option<&str>,
    total: u64,
    next: &str,
    version: Option<&crate::proto::RoutePageVersion>,
) -> serde_json::Value {
    serde_json::json!({
        "view": match crate::proto::FamilyRouteView::try_from(view) {
            Ok(crate::proto::FamilyRouteView::Received) => "received",
            Ok(crate::proto::FamilyRouteView::Advertised) => "advertised",
            _ => "best",
        },
        "neighbor": peer,
        "routes": rows,
        "total_count": total,
        "next_page_token": next,
        "page_version": output::page_version_json(version),
    })
}

fn print_family_page_footer(total: u64, next: &str) -> Result<(), CliError> {
    outln!("Total matching rows: {total}")?;
    if !next.is_empty() {
        outln!("Next page token: {next}")?;
    }
    Ok(())
}

fn family_page_peer(
    view: i32,
    neighbor_address: &mut String,
    source_peer_filter: &mut String,
) -> Result<Option<String>, CliError> {
    let peer = if view == crate::proto::FamilyRouteView::Best as i32 {
        &*source_peer_filter
    } else {
        &*neighbor_address
    };
    let peer = (!peer.is_empty()).then(|| peer.clone());
    if let Some(peer) = &peer {
        crate::commands::evpn::validate_peer_view(peer, None)?;
    }
    Ok(peer)
}

/// The requested neighbor when it is the source of the rows; an advertised
/// view names the destination instead.
fn family_page_source(view: i32, peer: Option<&str>) -> Option<&str> {
    peer.filter(|_| view != crate::proto::FamilyRouteView::Advertised as i32)
}

pub async fn vpn_page(
    connection: Connection,
    mut request: crate::proto::ListVpnRibRoutesRequest,
    json: bool,
) -> Result<(), CliError> {
    let view = request.view;
    let peer = family_page_peer(
        view,
        &mut request.neighbor_address,
        &mut request.source_peer_filter,
    )?;
    let mut client = connection.rib_listing_client();
    let mut response = read_rpc("ListVpnRibRoutes", client.list_vpn_rib_routes(request))
        .await?
        .into_inner();
    let source = family_page_source(view, peer.as_deref());
    for route in &mut response.routes {
        scope_row_source(&mut route.peer_address, &route.peer_interface, source);
    }
    if json {
        output::print_json_pretty(&family_page_json(
            JsonVpnRoutes(&response.routes),
            view,
            peer.as_deref(),
            response.total_count,
            &response.next_page_token,
            response.page_version.as_ref(),
        ))?;
    } else {
        if response.routes.is_empty() && response.total_count > 0 {
            outln!("No further matching VPN routes.")?;
        } else {
            print_vpn_routes(&response.routes, false)?;
        }
        print_family_page_footer(response.total_count, &response.next_page_token)?;
    }
    Ok(())
}

pub async fn labeled_page(
    connection: Connection,
    mut request: crate::proto::ListLabeledRibRoutesRequest,
    json: bool,
) -> Result<(), CliError> {
    let view = request.view;
    let peer = family_page_peer(
        view,
        &mut request.neighbor_address,
        &mut request.source_peer_filter,
    )?;
    let mut client = connection.rib_listing_client();
    let mut response = read_rpc(
        "ListLabeledRibRoutes",
        client.list_labeled_rib_routes(request),
    )
    .await?
    .into_inner();
    let source = family_page_source(view, peer.as_deref());
    for route in &mut response.routes {
        scope_row_source(&mut route.peer_address, &route.peer_interface, source);
    }
    if json {
        output::print_json_pretty(&family_page_json(
            JsonLabeledRoutes(&response.routes),
            view,
            peer.as_deref(),
            response.total_count,
            &response.next_page_token,
            response.page_version.as_ref(),
        ))?;
    } else {
        if response.routes.is_empty() && response.total_count > 0 {
            outln!("No further matching labeled routes.")?;
        } else {
            print_labeled_routes(&response.routes, false)?;
        }
        print_family_page_footer(response.total_count, &response.next_page_token)?;
    }
    Ok(())
}

pub async fn rtc_page(
    connection: Connection,
    mut request: crate::proto::ListRtcRibRoutesRequest,
    json: bool,
) -> Result<(), CliError> {
    let view = request.view;
    let peer = family_page_peer(
        view,
        &mut request.neighbor_address,
        &mut request.source_peer_filter,
    )?;
    let mut client = connection.rib_listing_client();
    let mut response = read_rpc("ListRtcRibRoutes", client.list_rtc_rib_routes(request))
        .await?
        .into_inner();
    let source = family_page_source(view, peer.as_deref());
    for route in &mut response.routes {
        scope_row_source(&mut route.peer_address, &route.peer_interface, source);
    }
    if json {
        output::print_json_pretty(&family_page_json(
            JsonRtcRoutes(&response.routes),
            view,
            peer.as_deref(),
            response.total_count,
            &response.next_page_token,
            response.page_version.as_ref(),
        ))?;
    } else {
        if response.routes.is_empty() && response.total_count > 0 {
            outln!("No further matching RTC routes.")?;
        } else {
            print_rtc_routes(&response.routes, false)?;
        }
        print_family_page_footer(response.total_count, &response.next_page_token)?;
    }
    Ok(())
}

/// Plain best listing: every bounded page, in the daemon's key order.
pub async fn vpn(
    connection: Connection,
    family: Option<&str>,
    peer: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let requested_peer = peer.clone();
    let mut request = make_vpn_request(family, peer)?;
    let mut client = connection.rib_listing_client();
    let mut routes = Vec::new();
    let mut seen_tokens = HashSet::new();
    // Walk every page; a failed page stops the walk without retrying its token.
    loop {
        let page = read_rpc(
            "ListVpnRibRoutes",
            client.list_vpn_rib_routes(request.clone()),
        )
        .await?
        .into_inner();
        check_page_token(&mut seen_tokens, &page.next_page_token)?;
        routes.extend(page.routes);
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    for route in &mut routes {
        scope_row_source(
            &mut route.peer_address,
            &route.peer_interface,
            requested_peer.as_deref(),
        );
    }
    print_vpn_routes(&routes, json)
}

/// Plain best listing: every bounded page, in the daemon's key order.
pub async fn labeled(
    connection: Connection,
    family: Option<&str>,
    peer: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let requested_peer = peer.clone();
    let mut request = make_labeled_request(family, peer)?;
    let mut client = connection.rib_listing_client();
    let mut routes = Vec::new();
    let mut seen_tokens = HashSet::new();
    // Walk every page; a failed page stops the walk without retrying its token.
    loop {
        let page = read_rpc(
            "ListLabeledRibRoutes",
            client.list_labeled_rib_routes(request.clone()),
        )
        .await?
        .into_inner();
        check_page_token(&mut seen_tokens, &page.next_page_token)?;
        routes.extend(page.routes);
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    for route in &mut routes {
        scope_row_source(
            &mut route.peer_address,
            &route.peer_interface,
            requested_peer.as_deref(),
        );
    }
    print_labeled_routes(&routes, json)
}

/// Plain best listing: every bounded page, in the daemon's key order.
pub async fn rtc(connection: Connection, peer: Option<String>, json: bool) -> Result<(), CliError> {
    let mut request = ListRtcRibRoutesRequest {
        view: crate::proto::FamilyRouteView::Best as i32,
        source_peer_filter: peer.clone().unwrap_or_default(),
        page_size: ROUTE_PAGE_SIZE,
        ..Default::default()
    };
    let mut client = connection.rib_listing_client();
    let mut routes = Vec::new();
    let mut seen_tokens = HashSet::new();
    // Walk every page; a failed page stops the walk without retrying its token.
    loop {
        let page = read_rpc(
            "ListRtcRibRoutes",
            client.list_rtc_rib_routes(request.clone()),
        )
        .await?
        .into_inner();
        check_page_token(&mut seen_tokens, &page.next_page_token)?;
        routes.extend(page.routes);
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    for route in &mut routes {
        scope_row_source(
            &mut route.peer_address,
            &route.peer_interface,
            peer.as_deref(),
        );
    }
    print_rtc_routes(&routes, json)
}

pub async fn received(
    connection: Connection,
    address: &str,
    family: Option<i32>,
    filters: &RouteFilterOpts,
    show_age: bool,
    json: bool,
    pager_mode: pager::PagerMode,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let listing = fetch_route_listing(
        &mut client,
        &RouteListRpc::Received,
        interactive_request(make_route_request(Some(address), family, filters)?, json),
        filters.limit,
    )
    .await?;
    print_route_listing(&listing, show_age, json, pager_mode)?;
    if !json
        && listing.routes.is_empty()
        && !listing.continued
        && let Some(note) = rejected_note(connection, address).await
    {
        rustbgpctl::report_err!("{note}");
    }
    Ok(())
}

/// Why a neighbor that sends routes has none here. The session keeps the
/// count, so this reads no table; a failed read says nothing.
async fn rejected_note(connection: Connection, address: &str) -> Option<String> {
    let (address, interface) = crate::commands::neighbor::split_scoped_address(address);
    let mut client = connection.neighbor_listing_client();
    let state = read_rpc(
        "GetNeighborState",
        client.get_neighbor_state(GetNeighborStateRequest {
            address,
            interface,
            ..Default::default()
        }),
    )
    .await
    .ok()?
    .into_inner();
    crate::commands::neighbor::rejected_only_note(&state)
}

pub async fn count_received(
    connection: Connection,
    address: &str,
    family: Option<i32>,
    filters: &RouteFilterOpts,
    json: bool,
) -> Result<(), CliError> {
    count_routes(
        connection,
        RouteListRpc::Received,
        Some(address),
        family,
        filters,
        json,
    )
    .await
}

/// LAN-472: list the retained rejected routes for a peer with their
/// reject reasons — `rbgp rib received <peer> --rejected`. Served by
/// `PolicyService.ListRejectedRoutes` (the retention store lives on the
/// peer's session, not in the RIB).
/// Peer state for the human empty-rejected message; an unavailable state is
/// omitted rather than failing the listing.
async fn rejected_peer_state(connection: &Connection, address: &str) -> Option<String> {
    let (address_only, interface) = crate::commands::neighbor::split_scoped_address(address);
    let mut client = connection.neighbor_listing_client();
    let state = read_rpc(
        "GetNeighborState",
        client.get_neighbor_state(GetNeighborStateRequest {
            address: address_only,
            interface,
            ..Default::default()
        }),
    )
    .await
    .ok()?
    .into_inner();
    Some(output::neighbor_state_label(&state))
}

fn rejected_empty_message(peer_address: &str, peer_state: Option<&str>) -> String {
    match peer_state {
        Some(state) => {
            format!("No rejected routes retained for {peer_address} (peer state: {state})")
        }
        None => format!("No rejected routes retained for {peer_address}"),
    }
}

pub async fn rejected(connection: Connection, address: &str, json: bool) -> Result<(), CliError> {
    let mut client = connection.policy_listing_client();
    let mut combined: Option<ListRejectedRoutesResponse> = None;
    let mut seen_tokens = HashSet::new();
    let mut page_token = String::new();
    loop {
        let page = read_rpc(
            "ListRejectedRoutes",
            client.list_rejected_routes(ListRejectedRoutesRequest {
                peer_address: address.to_string(),
                page_size: ROUTE_PAGE_SIZE,
                page_token,
            }),
        )
        .await?
        .into_inner();
        check_page_token(&mut seen_tokens, &page.next_page_token)?;
        let next = page.next_page_token.clone();
        match &mut combined {
            None => combined = Some(page),
            Some(acc) => merge_rejected_routes_page(acc, page),
        }
        if next.is_empty() {
            break;
        }
        page_token = next;
    }
    let mut resp = combined.unwrap_or_default();
    resp.next_page_token.clear();
    scope_address(&mut resp.peer_address, &resp.peer_interface);
    let peer_state = if !json && resp.retention_enabled && resp.routes.is_empty() {
        rejected_peer_state(&connection, address).await
    } else {
        None
    };
    print_rejected_routes(&resp, json, peer_state.as_deref())
}

#[derive(Serialize)]
struct JsonRejectedRoute<'a> {
    prefix: String,
    path_id: u32,
    reason: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    reason_detail: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    next_hop: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    as_path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    communities: Option<JsonCommunities<'a>>,
    // Retention truncates community lists under a per-entry byte
    // budget; a non-zero count means "…and N more" were dropped.
    #[serde(skip_serializing_if = "dropped_count_is_zero")]
    communities_dropped: u32,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    large_communities: &'a [String],
    #[serde(skip_serializing_if = "dropped_count_is_zero")]
    large_communities_dropped: u32,
    #[serde(skip_serializing_if = "str::is_empty")]
    rpki_validation: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    aspa_validation: &'a str,
    rejected_at_unix_ns: i64,
}

// serde's skip_serializing_if requires a fn(&T) -> bool.
fn dropped_count_is_zero(count: &u32) -> bool {
    *count == 0
}

#[derive(Serialize)]
struct JsonRejectedRoutes<'a> {
    peer_address: &'a str,
    retention_enabled: bool,
    capacity: u32,
    evictions_since_reset: Option<u64>,
    rejected_routes: Vec<JsonRejectedRoute<'a>>,
}

fn rejected_route_cell(value: &str) -> &str {
    if value.is_empty() { "-" } else { value }
}

fn write_rejected_routes_table(
    writer: &mut dyn Write,
    resp: &ListRejectedRoutesResponse,
) -> std::io::Result<()> {
    let detail_width = resp
        .routes
        .iter()
        .map(|r| rejected_route_cell(&r.reason_detail).chars().count())
        .max()
        .unwrap_or(0)
        .max(28);
    let header = format!(
        "{:<22} {:<8} {:<18} {:<detail_width$} {:<18} {:<10} {:<10} AS Path",
        "Prefix", "PathId", "Reason", "Detail", "Next Hop", "RPKI", "ASPA"
    );
    writeln!(writer, "{header}")?;
    writeln!(writer, "{}", "-".repeat(header.chars().count()))?;
    for r in &resp.routes {
        writeln!(
            writer,
            "{:<22} {:<8} {:<18} {:<detail_width$} {:<18} {:<10} {:<10} {}",
            format!("{}/{}", r.prefix, r.prefix_length),
            r.path_id,
            r.reason,
            rejected_route_cell(&r.reason_detail),
            rejected_route_cell(&r.next_hop),
            rejected_route_cell(&r.rpki_validation),
            rejected_route_cell(&r.aspa_validation),
            r.as_path,
        )?;
    }
    writer.flush()
}

fn rejected_routes_completeness_notice(resp: &ListRejectedRoutesResponse) -> Option<String> {
    match resp.evictions_since_reset {
        Some(0) => None,
        Some(count) => Some(format!(
            "WARNING: {count} older rejected route(s) were evicted since session reset; this listing may be incomplete"
        )),
        None => Some(
            "WARNING: rejected-route eviction count is unavailable from this daemon; listing completeness is unknown"
                .to_string(),
        ),
    }
}

fn rejected_routes_to_json(resp: &ListRejectedRoutesResponse) -> JsonRejectedRoutes<'_> {
    let rejected_routes = resp
        .routes
        .iter()
        .map(|r| JsonRejectedRoute {
            prefix: format!("{}/{}", r.prefix, r.prefix_length),
            path_id: r.path_id,
            reason: &r.reason,
            reason_detail: &r.reason_detail,
            next_hop: &r.next_hop,
            as_path: &r.as_path,
            communities: (!r.communities.is_empty()).then_some(JsonCommunities(&r.communities)),
            communities_dropped: r.communities_dropped,
            large_communities: &r.large_communities,
            large_communities_dropped: r.large_communities_dropped,
            rpki_validation: &r.rpki_validation,
            aspa_validation: &r.aspa_validation,
            rejected_at_unix_ns: r.rejected_at_unix_ns,
        })
        .collect();
    JsonRejectedRoutes {
        peer_address: &resp.peer_address,
        retention_enabled: resp.retention_enabled,
        capacity: resp.capacity,
        evictions_since_reset: resp.evictions_since_reset,
        rejected_routes,
    }
}

fn print_rejected_routes(
    resp: &ListRejectedRoutesResponse,
    json: bool,
    peer_state: Option<&str>,
) -> Result<(), CliError> {
    if json {
        return output::print_json_pretty(&rejected_routes_to_json(resp));
    }
    if !resp.retention_enabled {
        outln!(
            "Rejected-route retention is disabled for {} ([policy.reject_retention] enabled = false)",
            resp.peer_address
        )?;
        return Ok(());
    }
    if resp.routes.is_empty() {
        outln!("{}", rejected_empty_message(&resp.peer_address, peer_state))?;
    } else {
        write_rejected_routes_table(&mut std::io::stdout().lock(), resp)?;
    }
    if let Some(notice) = rejected_routes_completeness_notice(resp) {
        outln!("{notice}")?;
    }
    Ok(())
}

/// List the routes a neighbor's session keeps from before import policy:
/// `rbgp rib received <peer> --pre-policy`. Text output is written page by
/// page, so a full table is never held here.
pub async fn pre_policy(
    connection: Connection,
    address: &str,
    family: Option<i32>,
    limit: Option<u32>,
    json: bool,
) -> Result<(), CliError> {
    let mut client = connection.policy_listing_client();
    let mut seen_tokens = HashSet::new();
    let mut request = ListPrePolicyRoutesRequest {
        peer_address: address.to_string(),
        afi_safi: family.unwrap_or_default(),
        ..Default::default()
    };
    let mut shown = 0_u32;
    let mut routes = Vec::new();
    let mut families: Vec<crate::proto::PrePolicyFamily> = Vec::new();
    let last = loop {
        let left = limit.map_or(ROUTE_PAGE_SIZE, |limit| limit - shown);
        request.page_size = left.min(ROUTE_PAGE_SIZE);
        let mut page = read_rpc(
            "ListPrePolicyRoutes",
            client.list_pre_policy_routes(request.clone()),
        )
        .await
        .map_err(CliError::from)
        .and_then(|response| {
            let page = response.into_inner();
            check_page_token(&mut seen_tokens, &page.next_page_token)?;
            Ok(page)
        })
        .inspect_err(|_| {
            if !json && shown != 0 {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "WARNING: pre-policy listing is incomplete; discard the output and retry"
                );
            }
        })?;
        scope_address(&mut page.peer_address, &page.peer_interface);
        // The rows are complete only if every page they came from was.
        for family in &mut page.families {
            let gap = |earlier: &&crate::proto::PrePolicyFamily| {
                earlier.afi_safi == family.afi_safi && !earlier.complete
            };
            if family.complete
                && let Some(earlier) = families.iter().find(gap)
            {
                family.clone_from(earlier);
            }
        }
        families.clone_from(&page.families);
        let mut rows = std::mem::take(&mut page.routes);
        if json {
            for route in rows.iter_mut().filter_map(|row| row.route.as_mut()) {
                scope_row_source(
                    &mut route.peer_address,
                    &route.peer_interface,
                    Some(&page.peer_address),
                );
            }
            shown += u32::try_from(rows.len()).unwrap_or(u32::MAX);
            routes.extend(rows);
        } else {
            let mut stdout = std::io::stdout().lock();
            if shown == 0 && !rows.is_empty() {
                write_pre_policy_header(&mut stdout)?;
            }
            shown += u32::try_from(rows.len()).unwrap_or(u32::MAX);
            write_pre_policy_rows(&mut stdout, &rows)?;
        }
        if page.next_page_token.is_empty() || limit.is_some_and(|limit| shown >= limit) {
            break page;
        }
        request.page_token.clone_from(&page.next_page_token);
    };
    if json {
        return output::print_json_pretty(&pre_policy_to_json(&last, &routes));
    }
    for line in pre_policy_summary(&last, shown) {
        outln!("{line}")?;
    }
    Ok(())
}

fn write_pre_policy_header(writer: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        writer,
        "{:<22} {:<8} {:<9} {:<18} {:<10} {:<10} AS Path",
        "Prefix", "PathId", "Import", "Next Hop", "RPKI", "ASPA"
    )?;
    writeln!(writer, "{}", "-".repeat(100))
}

fn write_pre_policy_rows(
    writer: &mut dyn Write,
    rows: &[crate::proto::PrePolicyRoute],
) -> std::io::Result<()> {
    for row in rows {
        let Some(route) = &row.route else { continue };
        let as_path: Vec<_> = route.as_path.iter().map(ToString::to_string).collect();
        writeln!(
            writer,
            "{:<22} {:<8} {:<9} {:<18} {:<10} {:<10} {}",
            format!("{}/{}", route.prefix, route.prefix_length),
            route.path_id,
            if row.accepted { "accepted" } else { "rejected" },
            route.next_hop,
            route.validation_state,
            route.aspa_state,
            as_path.join(" "),
        )?;
    }
    writer.flush()
}

/// What a text listing ends with: whether the rows above are all there is.
fn pre_policy_summary(page: &ListPrePolicyRoutesResponse, shown: u32) -> Vec<String> {
    let peer = &page.peer_address;
    if !page.retention_enabled {
        return vec![format!(
            "Pre-policy routes are not kept for {peer} (retain_pre_policy is off)"
        )];
    }
    if !page.session_established {
        return vec![format!("The session with {peer} is not established")];
    }
    let mut lines = Vec::new();
    if shown == 0 {
        lines.push(format!("No pre-policy routes for {peer}"));
    } else if !page.next_page_token.is_empty() {
        lines.push(format!("{shown} routes shown; more follow"));
    }
    for family in &page.families {
        let name = output::format_family(family.afi_safi);
        lines.push(if family.complete {
            let pending = if family.end_of_rib_received {
                ""
            } else {
                " received so far (no End-of-RIB yet)"
            };
            format!("{name}: complete, {} routes{pending}", family.routes)
        } else {
            format!(
                "WARNING: {name}: incomplete, {} routes: {}",
                family.routes, family.detail
            )
        });
    }
    lines
}

#[derive(Serialize)]
struct JsonPrePolicyFamily<'a> {
    family: &'static str,
    complete: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    reason: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    action: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    detail: &'a str,
    routes: u64,
    ceiling: u64,
    end_of_rib_received: bool,
}

#[derive(Serialize)]
struct JsonPrePolicyRoute<'a> {
    accepted: bool,
    #[serde(flatten)]
    route: JsonRouteRef<'a>,
}

#[derive(Serialize)]
struct JsonPrePolicyRoutes<'a> {
    peer_address: &'a str,
    retention_enabled: bool,
    session_established: bool,
    families: Vec<JsonPrePolicyFamily<'a>>,
    routes: Vec<JsonPrePolicyRoute<'a>>,
    /// `--limit` stopped the listing before its end.
    truncated: bool,
}

fn pre_policy_to_json<'a>(
    last: &'a ListPrePolicyRoutesResponse,
    routes: &'a [crate::proto::PrePolicyRoute],
) -> JsonPrePolicyRoutes<'a> {
    JsonPrePolicyRoutes {
        peer_address: &last.peer_address,
        retention_enabled: last.retention_enabled,
        session_established: last.session_established,
        families: last
            .families
            .iter()
            .map(|family| JsonPrePolicyFamily {
                family: output::format_family(family.afi_safi),
                complete: family.complete,
                reason: &family.reason,
                action: &family.action,
                detail: &family.detail,
                routes: family.routes,
                ceiling: family.ceiling,
                end_of_rib_received: family.end_of_rib_received,
            })
            .collect(),
        routes: routes
            .iter()
            .filter_map(|row| {
                Some(JsonPrePolicyRoute {
                    accepted: row.accepted,
                    route: JsonRouteRef(row.route.as_ref()?),
                })
            })
            .collect(),
        truncated: !last.next_page_token.is_empty(),
    }
}

pub async fn advertised(
    connection: Connection,
    address: &str,
    family: Option<i32>,
    filters: &RouteFilterOpts,
    show_age: bool,
    json: bool,
    pager_mode: pager::PagerMode,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let listing = fetch_route_listing(
        &mut client,
        &RouteListRpc::Advertised,
        interactive_request(make_route_request(Some(address), family, filters)?, json),
        filters.limit,
    )
    .await?;
    print_route_listing(&listing, show_age, json, pager_mode)
}

pub async fn count_advertised(
    connection: Connection,
    address: &str,
    family: Option<i32>,
    filters: &RouteFilterOpts,
    json: bool,
) -> Result<(), CliError> {
    count_routes(
        connection,
        RouteListRpc::Advertised,
        Some(address),
        family,
        filters,
        json,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI export explain maps the peer, family identity, optional source identity, and output mode"
)]
pub async fn explain_advertised(
    connection: Connection,
    address: &str,
    vrf: Option<String>,
    prefix: &str,
    rd: Option<&str>,
    labeled: bool,
    source_peer: Option<&str>,
    source_path_id: Option<u32>,
    json: bool,
) -> Result<(), CliError> {
    let (addr, len) = output::parse_prefix(prefix).map_err(CliError::Argument)?;
    let mut client = connection.rib_listing_client();
    let mut resp = read_rpc(
        "ExplainAdvertisedRoute",
        client.explain_advertised_route(ExplainAdvertisedRouteRequest {
            peer_address: address.to_string(),
            prefix: addr,
            prefix_length: len,
            rd: rd.unwrap_or_default().to_string(),
            labeled,
            source: source_peer.zip(source_path_id).map(|(peer, path_id)| {
                crate::proto::RouteSourceIdentity {
                    peer_address: peer.to_string(),
                    path_id,
                    peer_interface: String::new(),
                }
            }),
            vrf,
        }),
    )
    .await?
    .into_inner();
    scope_explain_advertised(&mut resp);
    print_explain_advertised(&resp, json, rd.is_none() && !labeled)
}

pub struct AddRouteOpts {
    pub next_hop: String,
    pub origin: Option<u32>,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
    pub as_path: Vec<u32>,
    pub communities: Vec<u32>,
    pub large_communities: Vec<String>,
    pub path_id: Option<u32>,
}

pub async fn add_route(
    connection: Connection,
    prefix: &str,
    opts: AddRouteOpts,
    json: bool,
) -> Result<(), CliError> {
    let (addr, len) = output::parse_prefix(prefix).map_err(CliError::Argument)?;
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = mutation_rpc(
        "AddPath",
        MUTATION_RPC_TIMEOUT,
        &format!(
            "`rbgp rib received 0.0.0.0 --prefix {prefix}` (check path ID {})",
            opts.path_id.unwrap_or(0)
        ),
        client.add_path(AddPathRequest {
            prefix: addr,
            prefix_length: len,
            next_hop: opts.next_hop,
            as_path: opts.as_path,
            origin: opts.origin.unwrap_or(0),
            local_pref: opts.local_pref,
            med: opts.med,
            communities: opts.communities,
            extended_communities: vec![],
            large_communities: opts.large_communities,
            path_id: opts.path_id.unwrap_or(0),
        }),
    )
    .await?
    .into_inner();
    let outcome = super::inject_outcome_name(response.outcome);
    if json {
        output::print_json_pretty(&serde_json::json!({
            "ok": true,
            "action": "add_route",
            "target": prefix,
            "outcome": outcome,
        }))
    } else if outcome == "unknown" {
        output::print_line(&format!("Route {prefix} added"))
    } else {
        output::print_line(&format!("Route {prefix} added ({outcome})"))
    }
}

pub async fn delete_route(
    connection: Connection,
    prefix: &str,
    path_id: Option<u32>,
    allow_missing: bool,
    owner: super::InjectedOwner,
    json: bool,
) -> Result<(), CliError> {
    let (addr, len) = output::parse_prefix(prefix).map_err(CliError::Argument)?;
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = mutation_rpc(
        "DeletePath",
        MUTATION_RPC_TIMEOUT,
        &format!(
            "`rbgp rib received 0.0.0.0 --prefix {prefix}` (check path ID {})",
            path_id.unwrap_or(0)
        ),
        client.delete_path(DeletePathRequest {
            prefix: addr,
            prefix_length: len,
            path_id: path_id.unwrap_or(0),
            allow_missing,
            owner: owner.owner,
            override_owner: owner.override_owner,
        }),
    )
    .await
    .map_err(super::InjectedOwner::delete_error)?
    .into_inner();
    let outcome = super::delete_outcome_name(response.outcome);
    if json {
        output::print_json_pretty(&serde_json::json!({
            "ok": true,
            "action": "delete_route",
            "target": prefix,
            "outcome": outcome,
        }))
    } else {
        output::print_line(&match outcome {
            "not_present" => format!("Route {prefix} not present"),
            // `deleted`, or no outcome: OK without `not_present` means removed.
            _ => format!("Route {prefix} deleted"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::connect;
    use crate::test_support::spawn_mock_server;
    use prost::Message;

    #[tokio::test]
    async fn route_walk_rejects_repeated_and_cyclic_tokens_before_consuming_page() {
        use rustbgpd_api::proto as server_proto;

        for rpc in [
            RouteListRpc::Best,
            RouteListRpc::Received,
            RouteListRpc::Advertised,
        ] {
            for tokens in [vec!["a", "a"], vec!["a", "b", "a"]] {
                let server = spawn_mock_server(None).await;
                *server.state.list_route_pages.lock().await = tokens
                    .iter()
                    .map(|token| server_proto::ListRoutesResponse {
                        routes: vec![server_proto::Route::default()],
                        next_page_token: (*token).into(),
                        ..Default::default()
                    })
                    .collect();
                let mut client = connect(&server.addr, None)
                    .await
                    .unwrap()
                    .rib_listing_client();
                let mut consumed = 0;
                let result = walk_route_pages(
                    &mut client,
                    &rpc,
                    ListRoutesRequest::default(),
                    None,
                    |page| {
                        consumed += page.len();
                        Ok(())
                    },
                )
                .await;
                assert!(
                    matches!(result, Err(CliError::Rpc(ref message)) if message.contains("repeated page token")),
                    "{result:?}"
                );
                assert_eq!(consumed, tokens.len() - 1);
                assert_eq!(
                    server.state.list_route_requests.lock().await.len(),
                    tokens.len()
                );
            }
        }
    }

    #[tokio::test]
    async fn route_walk_rejects_initial_token_reuse_but_preserves_single_page() {
        use rustbgpd_api::proto as server_proto;

        for limit in [None, Some(1)] {
            let server = spawn_mock_server(None).await;
            *server.state.list_route_pages.lock().await = vec![server_proto::ListRoutesResponse {
                routes: vec![server_proto::Route::default()],
                next_page_token: "initial".into(),
                ..Default::default()
            }];
            let mut client = connect(&server.addr, None)
                .await
                .unwrap()
                .rib_listing_client();
            let mut consumed = 0;
            let result = walk_route_pages(
                &mut client,
                &RouteListRpc::Best,
                ListRoutesRequest {
                    page_token: "initial".into(),
                    ..Default::default()
                },
                limit,
                |page| {
                    consumed += page.len();
                    Ok(())
                },
            )
            .await;
            if limit.is_some() {
                assert_eq!(result.unwrap().1, "initial");
                assert_eq!(consumed, 1);
            } else {
                assert!(
                    matches!(result, Err(CliError::Rpc(ref message)) if message.contains("repeated page token")),
                    "{result:?}"
                );
                assert_eq!(consumed, 0);
            }
            assert_eq!(server.state.list_route_requests.lock().await.len(), 1);
        }
    }

    #[tokio::test]
    async fn bgpls_walk_rejects_repeated_and_cyclic_tokens() {
        use rustbgpd_api::proto as server_proto;

        for tokens in [vec!["a", "a"], vec!["a", "b", "a"]] {
            let server = spawn_mock_server(None).await;
            *server.state.bgpls_pages.lock().await = tokens
                .iter()
                .map(|token| server_proto::ListBgpLsRibRoutesResponse {
                    next_page_token: (*token).into(),
                    ..Default::default()
                })
                .collect();
            let result = bgpls(
                connect(&server.addr, None).await.unwrap(),
                None,
                None,
                None,
                true,
            )
            .await;
            assert!(
                matches!(result, Err(CliError::Rpc(ref message)) if message.contains("repeated page token")),
                "{result:?}"
            );
            assert_eq!(
                server.state.bgpls_page_requests.lock().await.len(),
                tokens.len()
            );
        }
    }

    #[tokio::test]
    async fn family_page_adapters_preserve_invalid_views_and_mixed_selectors() {
        let server = spawn_mock_server(None).await;
        *server.state.family_page_error.lock().await = Some((
            tonic::Code::InvalidArgument,
            "invalid view or selectors".into(),
        ));
        for view in [
            crate::proto::FamilyRouteView::Unspecified as i32,
            99,
            crate::proto::FamilyRouteView::Best as i32,
            crate::proto::FamilyRouteView::Received as i32,
            crate::proto::FamilyRouteView::Advertised as i32,
        ] {
            let vpn = crate::proto::ListVpnRibRoutesRequest {
                view,
                neighbor_address: "192.0.2.1".into(),
                source_peer_filter: "192.0.2.2".into(),
                ..Default::default()
            };
            let result = vpn_page(
                connect(&server.addr, None).await.unwrap(),
                vpn.clone(),
                true,
            )
            .await;
            assert!(
                matches!(result, Err(CliError::Rpc(ref message)) if message.starts_with("invalid argument:"))
            );
            assert_eq!(
                server
                    .state
                    .last_list_vpn_page
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .encode_to_vec(),
                vpn.encode_to_vec()
            );
            let labeled = crate::proto::ListLabeledRibRoutesRequest {
                view,
                neighbor_address: "192.0.2.1".into(),
                source_peer_filter: "192.0.2.2".into(),
                ..Default::default()
            };
            let result = labeled_page(
                connect(&server.addr, None).await.unwrap(),
                labeled.clone(),
                true,
            )
            .await;
            assert!(
                matches!(result, Err(CliError::Rpc(ref message)) if message.starts_with("invalid argument:"))
            );
            assert_eq!(
                server
                    .state
                    .last_list_labeled_page
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .encode_to_vec(),
                labeled.encode_to_vec()
            );
            let rtc = crate::proto::ListRtcRibRoutesRequest {
                view,
                neighbor_address: "192.0.2.1".into(),
                source_peer_filter: "192.0.2.2".into(),
                afi_safi: AddressFamily::Ipv4RtConstrain as i32,
                ..Default::default()
            };
            let result = rtc_page(
                connect(&server.addr, None).await.unwrap(),
                rtc.clone(),
                true,
            )
            .await;
            assert!(
                matches!(result, Err(CliError::Rpc(ref message)) if message.starts_with("invalid argument:"))
            );
            assert_eq!(
                server
                    .state
                    .last_list_rtc_page
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .encode_to_vec(),
                rtc.encode_to_vec()
            );
        }
    }

    fn json_lines_records(bytes: &[u8]) -> Vec<serde_json::Value> {
        std::str::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn assert_json_lines_inventory_shape(value: &serde_json::Value, shape: &serde_json::Value) {
        for (key, expected) in shape["required_json_types"].as_object().unwrap() {
            assert!(value.get(key).is_some(), "missing {key}");
            assert_json_lines_field_type(&value[key], expected);
        }
        for (key, expected) in shape["optional_json_types"].as_object().unwrap() {
            if let Some(value) = value.get(key) {
                assert_json_lines_field_type(value, expected);
            }
        }
    }

    fn assert_json_lines_field_type(value: &serde_json::Value, expected: &serde_json::Value) {
        let actual = match value {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "boolean",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::Object(_) => "object",
        };
        assert!(
            expected.as_str() == Some(actual)
                || expected
                    .as_array()
                    .is_some_and(|types| types.iter().any(|value| value == actual)),
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn json_lines_inventory_contract_pins_record_and_route_types() {
        let inventory: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/reference/v1-stable-surface.json"
        ))
        .unwrap();
        let contract = inventory["cli"]["versioned_json_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "rbgp-rib/1.3")
            .unwrap();
        assert_eq!(
            JSON_LINES_FORMAT_VERSION, "1.3",
            "a format bump renames the rbgp-rib inventory contract"
        );
        let shapes = &contract["record_json_contracts"];
        let mut bytes = JSON_LINES_HEADER_START.to_vec();
        finish_json_lines_header(&mut bytes, RouteListRpc::Received, true).unwrap();
        let header = serde_json::from_slice(&bytes).unwrap();
        assert_json_lines_inventory_shape(&header, &shapes["header"]);
        let mut route = route_for_json(7, "Valid");
        route.local_pref_attr = Some(100);
        route.stale = true;
        route.llgr_stale = true;
        route.aggregator = Some(crate::proto::RouteAggregator {
            asn: 64512,
            router_id: "192.0.2.9".into(),
        });
        route.atomic_aggregate = true;
        route.injection_owner = "rtbh-pop1".into();
        route.lease_generation = Some(crate::proto::LeaseGeneration {
            incarnation: u64::MAX,
            sequence: 7,
        });
        route.lease_remaining_ms = Some(9_500);
        route.next_hop_unreachable = Some(true);
        let record = serde_json::to_value(JsonLinesRoute {
            r#type: "route",
            route: JsonRouteRef(&route),
        })
        .unwrap();
        assert_eq!(record["route"]["next_hop_unreachable"], true);
        assert_json_lines_inventory_shape(&record, &shapes["route"]);
        assert_json_lines_inventory_shape(&record["route"], &contract["nested_json_contracts"][0]);
        assert_json_lines_inventory_shape(
            &record["route"]["aggregator"],
            &contract["nested_json_contracts"][1],
        );
        let lease = &record["route"]["lease"];
        assert_json_lines_inventory_shape(lease, &contract["nested_json_contracts"][2]);
        assert_json_lines_inventory_shape(
            &lease["generation"],
            &contract["nested_json_contracts"][3],
        );
        let end = serde_json::to_value(JsonLinesEnd {
            r#type: "end",
            returned_count: 1,
            total_count: 2,
            complete: false,
            next_page_token: "opaque".into(),
        })
        .unwrap();
        assert_json_lines_inventory_shape(&end, &shapes["end"]);
        // The nested route is exactly the existing curated projection.
        assert_eq!(
            record["route"],
            serde_json::to_value(JsonRouteRef(&route)).unwrap()
        );
    }

    #[tokio::test]
    async fn json_lines_preserves_views_filters_paths_and_limits() {
        for rpc in [
            RouteListRpc::Best,
            RouteListRpc::Received,
            RouteListRpc::Advertised,
        ] {
            for limit in [None, Some(1)] {
                let server = spawn_mock_server(None).await;
                // Rows carry the scope the daemon recorded with the route.
                let route = rustbgpd_api::proto::Route {
                    prefix: "2001:db8::".into(),
                    prefix_length: 32,
                    peer_address: "fe80::1".into(),
                    peer_interface: "eth0".into(),
                    path_id: 7,
                    injection_owner: "rtbh-pop1".into(),
                    next_hop_unreachable: (rpc != RouteListRpc::Advertised).then_some(false),
                    ..Default::default()
                };
                *server.state.list_route_pages.lock().await = vec![
                    rustbgpd_api::proto::ListRoutesResponse {
                        selection_release: None,
                        routes: vec![route.clone()],
                        next_page_token: "opaque-second".into(),
                        total_count: 2,
                        page_version: None,
                    },
                    rustbgpd_api::proto::ListRoutesResponse {
                        selection_release: None,
                        routes: vec![rustbgpd_api::proto::Route {
                            path_id: 8,
                            ..route
                        }],
                        next_page_token: String::new(),
                        total_count: 2,
                        page_version: None,
                    },
                ];
                let connection = connect(&server.addr, None).await.unwrap();
                let mut client = RibServiceClient::with_interceptor(
                    connection.channel(),
                    connection.interceptor(),
                );
                let peer = (rpc != RouteListRpc::Best).then_some("fe80::1%eth0");
                let filters = count_filters();
                let request =
                    make_route_request(peer, Some(AddressFamily::Ipv6Unicast as i32), &filters)
                        .unwrap();
                let mut bytes = Vec::new();
                write_route_json_lines(&mut bytes, &mut client, rpc, request, limit)
                    .await
                    .unwrap();
                let records = json_lines_records(&bytes);
                assert_eq!(records[0]["format"], "rbgp-rib");
                assert_eq!(
                    records[0]["format_version"],
                    if rpc == RouteListRpc::Advertised {
                        "1.2"
                    } else {
                        "1.3"
                    }
                );
                let lease = records[1]["route"]["lease"].as_object().unwrap();
                assert_eq!(lease.get("owner"), Some(&serde_json::json!("rtbh-pop1")));
                assert_eq!(lease.get("generation"), Some(&serde_json::Value::Null));
                assert_eq!(lease.get("remaining_ms"), Some(&serde_json::Value::Null));
                assert_eq!(
                    records[0]["view"],
                    match rpc {
                        RouteListRpc::Best => "best",
                        RouteListRpc::Received => "received",
                        RouteListRpc::Advertised => "advertised",
                    }
                );
                assert_eq!(records[1]["route"]["path_id"], 7);
                assert_eq!(
                    records[1]["route"]["next_hop_unreachable"].as_bool(),
                    (rpc != RouteListRpc::Advertised).then_some(false)
                );
                // Every view renders the row's recorded scope, including
                // the unscoped best view.
                assert_eq!(records[1]["route"]["peer_address"], "fe80::1%eth0");
                let returned = if limit.is_some() { 1 } else { 2 };
                assert_eq!(
                    records.last().unwrap(),
                    &serde_json::json!({
                        "type": "end", "returned_count": returned, "total_count": 2,
                        "complete": limit.is_none(),
                        "next_page_token": if limit.is_some() { "opaque-second" } else { "" },
                    })
                );
                if limit.is_none() {
                    assert_eq!(records[2]["route"]["path_id"], 8);
                }
                let requests = server.state.list_route_requests.lock().await;
                assert_eq!(requests.len(), returned);
                for request in requests.iter() {
                    assert_eq!(request.neighbor_address, peer.unwrap_or(""));
                    assert_eq!(request.page_size, limit.unwrap_or(ROUTE_PAGE_SIZE));
                    let mut count_request = request.clone();
                    count_request.page_size = 1;
                    count_request.page_token.clear();
                    assert_count_request(&count_request, peer.unwrap_or(""));
                }
                assert!(requests[0].page_token.is_empty());
                if limit.is_none() {
                    assert_eq!(requests[1].page_token, "opaque-second");
                }
            }
        }
    }

    #[tokio::test]
    async fn json_lines_empty_table_has_successful_end() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let mut client =
            RibServiceClient::with_interceptor(connection.channel(), connection.interceptor());
        let mut bytes = Vec::new();
        write_route_json_lines(
            &mut bytes,
            &mut client,
            RouteListRpc::Best,
            make_route_request(None, None, &no_route_filters()).unwrap(),
            None,
        )
        .await
        .unwrap();
        let records = json_lines_records(&bytes);
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[1],
            serde_json::json!({
                "type": "end", "returned_count": 0, "total_count": 0, "complete": true,
                "next_page_token": "",
            })
        );
    }

    #[tokio::test]
    async fn json_lines_write_failure_stops_before_continuation() {
        struct FailAfterHeader {
            lines: usize,
        }
        impl Write for FailAfterHeader {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.lines != 0 {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.lines += 1;
                Ok(())
            }
        }
        let server = spawn_mock_server(None).await;
        server
            .state
            .list_route_pages
            .lock()
            .await
            .push(count_page(2));
        let connection = connect(&server.addr, None).await.unwrap();
        let mut client =
            RibServiceClient::with_interceptor(connection.channel(), connection.interceptor());
        let result = write_route_json_lines(
            &mut FailAfterHeader { lines: 0 },
            &mut client,
            RouteListRpc::Best,
            make_route_request(None, None, &no_route_filters()).unwrap(),
            None,
        )
        .await;
        assert!(
            matches!(result, Err(CliError::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
        );
        assert_eq!(server.state.list_route_requests.lock().await.len(), 1);
    }

    fn legacy_route_to_json(r: &Route) -> output::JsonRoute {
        output::JsonRoute {
            prefix: format!("{}/{}", r.prefix, r.prefix_length),
            next_hop: r.next_hop.clone(),
            as_path: r.as_path.clone(),
            local_pref: r.local_pref,
            med: r.med_attr,
            origin: output::format_origin(r.origin).to_string(),
            best: r.best,
            peer_address: r.peer_address.clone(),
            communities: r
                .communities
                .iter()
                .map(|c| output::format_community(*c))
                .collect(),
            extended_communities: rustbgpctl::extcomm::strings(&r.extended_communities),
            large_communities: r.large_communities.clone(),
            path_id: r.path_id,
            validation_state: r.validation_state.clone(),
            aspa_state: r.aspa_state.clone(),
            received_at_epoch_seconds: r.received_at_epoch_seconds,
        }
    }

    #[derive(serde::Serialize)]
    struct LegacyJsonExplainBestPath {
        prefix: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        peer_address: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        add_path_send_max: Option<u32>,
        best_route: Option<output::JsonRoute>,
        best_reason: String,
        best_reason_detail: String,
        candidates: Vec<LegacyJsonExplainCandidate>,
    }

    #[derive(serde::Serialize)]
    struct LegacyJsonExplainCandidate {
        route: Option<output::JsonRoute>,
        vs_best_reason: String,
        vs_best_detail: String,
        vs_best_ordering: String,
        multipath: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        advertised_path_id: Option<u32>,
    }

    fn legacy_explain_best_path_to_json(
        resp: &ExplainBestPathResponse,
    ) -> LegacyJsonExplainBestPath {
        let peer_scoped = !resp.peer_address.is_empty();
        LegacyJsonExplainBestPath {
            prefix: format!("{}/{}", resp.prefix, resp.prefix_length),
            peer_address: peer_scoped.then(|| resp.peer_address.clone()),
            add_path_send_max: peer_scoped.then_some(resp.add_path_send_max),
            best_route: resp.best_route.as_ref().map(legacy_route_to_json),
            best_reason: resp.best_reason.clone(),
            best_reason_detail: resp.best_reason_detail.clone(),
            candidates: resp
                .candidates
                .iter()
                .map(|c| LegacyJsonExplainCandidate {
                    route: c.route.as_ref().map(legacy_route_to_json),
                    vs_best_reason: c.vs_best_reason.clone(),
                    vs_best_detail: c.vs_best_detail.clone(),
                    vs_best_ordering: c.vs_best_ordering.clone(),
                    multipath: c.multipath.clone(),
                    advertised_path_id: peer_scoped.then_some(c.advertised_path_id),
                })
                .collect(),
        }
    }

    fn route_for_json(path_id: u32, validation_state: &str) -> Route {
        // Keep this generated message exhaustive: adding an API field must prompt
        // a projection decision and an update to route_json_covers_proto_fields.
        Route {
            peer_interface: Default::default(),
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            next_hop: "198.51.100.1".to_string(),
            as_path: vec![64512, 64496],
            local_pref: 200,
            med_attr: Some(50),
            origin: 0,
            best: true,
            peer_address: "192.0.2.1".to_string(),
            communities: vec![rustbgpd_wire::COMMUNITY_NO_EXPORT, (64512_u32 << 16) | 100],
            extended_communities: vec![0x0002_fc00_0000_0064, 0x4004_c000_0201_0032],
            large_communities: vec!["64512:1:100".to_string()],
            path_id,
            validation_state: validation_state.to_string(),
            aspa_state: "valid".to_string(),
            received_at_epoch_seconds: 1_750_000_000,
            local_pref_attr: None,
            stale: false,
            llgr_stale: false,
            aggregator: None,
            atomic_aggregate: false,
            injection_owner: String::new(),
            lease_generation: None,
            lease_remaining_ms: None,
            next_hop_unreachable: None,
            configured: false,
        }
    }

    /// The two validation columns are independent facts; using the RPKI value
    /// for both, omitting ASPA, or skipping the final flush makes the
    /// corresponding assertion red.
    #[test]
    fn rejected_route_table_distinguishes_rpki_and_aspa() {
        #[derive(Default)]
        struct FlushWriter {
            bytes: Vec<u8>,
            flushed: bool,
        }

        impl Write for FlushWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                self.flushed = true;
                Ok(())
            }
        }

        let response = ListRejectedRoutesResponse {
            routes: vec![
                crate::proto::RejectedRoute {
                    prefix: "198.51.100.0".into(),
                    prefix_length: 24,
                    reason: "policy_reject".into(),
                    reason_detail: "missing required community".into(),
                    next_hop: "192.0.2.1".into(),
                    rpki_validation: "invalid".into(),
                    aspa_validation: "unknown".into(),
                    as_path: "65002 65010".into(),
                    ..Default::default()
                },
                crate::proto::RejectedRoute {
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                    reason: "as_path_loop".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut rendered = FlushWriter::default();
        write_rejected_routes_table(&mut rendered, &response).unwrap();
        assert!(rendered.flushed);
        let rendered = String::from_utf8(rendered.bytes).unwrap();
        let mut lines = rendered.lines();
        assert!(lines.next().unwrap().contains("RPKI       ASPA"));
        lines.next();
        let distinct = lines.next().unwrap();
        assert_eq!(distinct[99..109].trim(), "invalid");
        assert_eq!(distinct[110..120].trim(), "unknown");
        let unavailable = lines.next().unwrap();
        assert_eq!(unavailable[99..109].trim(), "-");
        assert_eq!(unavailable[110..120].trim(), "-");
    }

    #[test]
    fn rejected_route_table_widens_detail_instead_of_shifting_later_columns() {
        let response = ListRejectedRoutesResponse {
            routes: vec![crate::proto::RejectedRoute {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                reason: "policy_reject".into(),
                reason_detail: "reject-special-purpose:reject-non-global".into(),
                next_hop: "172.31.50.13".into(),
                rpki_validation: "not_found".into(),
                aspa_validation: "valid".into(),
                as_path: "64503".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut rendered = Vec::new();
        write_rejected_routes_table(&mut rendered, &response).unwrap();
        let rendered = String::from_utf8(rendered).unwrap();
        let lines: Vec<&str> = rendered.lines().collect();
        let header = lines[0];
        let row = lines[2];
        assert!(!header.contains("reject-special-purpose"));
        let next_hop_column = header.find("Next Hop").unwrap();
        assert_eq!(
            row[next_hop_column..next_hop_column + "172.31.50.13".len()].trim(),
            "172.31.50.13",
            "{rendered}"
        );
        let rpki_column = header.find("RPKI").unwrap();
        assert_eq!(
            row[rpki_column..rpki_column + "not_found".len()].trim(),
            "not_found",
            "{rendered}"
        );
        assert_eq!(lines[1].chars().count(), header.chars().count());
    }

    #[test]
    fn rejected_empty_message_shows_peer_state_only_when_known() {
        assert_eq!(
            rejected_empty_message("192.0.2.1", None),
            "No rejected routes retained for 192.0.2.1"
        );
        assert_eq!(
            rejected_empty_message("192.0.2.1", Some("Idle (Admin)")),
            "No rejected routes retained for 192.0.2.1 (peer state: Idle (Admin))"
        );
    }

    #[test]
    fn rejected_route_completeness_notice_matches_the_cli_readme() {
        let mut response = ListRejectedRoutesResponse {
            capacity: 2,
            routes: vec![Default::default(), Default::default()],
            evictions_since_reset: Some(0),
            ..Default::default()
        };
        assert_eq!(rejected_routes_completeness_notice(&response), None);

        response.evictions_since_reset = Some(3);
        let known_evictions = rejected_routes_completeness_notice(&response).unwrap();
        assert_eq!(
            known_evictions,
            "WARNING: 3 older rejected route(s) were evicted since session reset; this listing may be incomplete"
        );

        response.evictions_since_reset = None;
        let unknown_evictions = rejected_routes_completeness_notice(&response).unwrap();
        assert_eq!(
            unknown_evictions,
            "WARNING: rejected-route eviction count is unavailable from this daemon; listing completeness is unknown"
        );

        let readme = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"));
        assert!(readme.contains(&known_evictions));
        assert!(readme.contains(&unknown_evictions));
        assert!(readme.contains("`evictions_since_reset`"));

        let normalized_readme = readme.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(normalized_readme.contains(
            "`rib received <addr> --rejected` reads a bounded per-peer retention buffer, not a guaranteed complete history of rejected routes."
        ));
        assert!(normalized_readme.contains(
            "JSON output exposes `evictions_since_reset`: zero means no eviction has occurred since the session reset, while a nonzero value means the listing may be incomplete."
        ));
        assert!(normalized_readme.contains(
            "A `null` value means the daemon did not report completeness; it is compatibility evidence from an older or otherwise unreporting daemon, not the normal output from a current server."
        ));
    }

    #[tokio::test]
    async fn explain_advertised_calls_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        explain_advertised(
            connection,
            "fe80::1%eth0",
            None,
            "203.0.113.0/24",
            None,
            false,
            Some("fe80::2%eth1"),
            Some(0),
            false,
        )
        .await
        .unwrap();

        let req = server
            .state
            .last_explain_advertised
            .lock()
            .await
            .clone()
            .expect("explain request captured");
        assert_eq!(req.peer_address, "fe80::1%eth0");
        assert_eq!(req.prefix, "203.0.113.0");
        assert_eq!(req.prefix_length, 24);
        assert_eq!(req.rd, "");
        assert_eq!(req.source.as_ref().map(|source| source.path_id), Some(0));
        assert_eq!(
            req.source
                .as_ref()
                .map(|source| source.peer_address.as_str()),
            Some("fe80::2%eth1")
        );
        // Load-bearing proof: treating zero as absence makes these assertions red.
    }

    #[tokio::test]
    async fn explain_advertised_vpn_passes_rd() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        explain_advertised(
            connection,
            "192.0.2.1",
            None,
            "10.0.7.0/24",
            Some("65000:1"),
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        let req = server
            .state
            .last_explain_advertised
            .lock()
            .await
            .clone()
            .expect("explain request captured");
        assert_eq!(req.rd, "65000:1");
        assert_eq!(req.prefix, "10.0.7.0");
    }

    #[tokio::test]
    async fn explain_best_path_calls_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        explain_best_path(connection, None, "203.0.113.0/24", None, None, true)
            .await
            .unwrap();

        let req = server
            .state
            .last_explain_best_path
            .lock()
            .await
            .clone()
            .expect("explain best-path request captured");
        assert_eq!(req.prefix, "203.0.113.0");
        assert_eq!(req.prefix_length, 24);
        assert!(req.peer_address.is_empty());
    }

    #[tokio::test]
    async fn explain_best_path_scoped_peer_sends_scoped_request() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        explain_best_path(
            connection,
            None,
            "203.0.113.0/24",
            Some("fe80:0:0:0:0:0:0:1%eth0"),
            None,
            true,
        )
        .await
        .unwrap();

        let req = server
            .state
            .last_explain_best_path
            .lock()
            .await
            .clone()
            .expect("explain best-path request captured");
        assert_eq!(req.peer_address, "fe80:0:0:0:0:0:0:1%eth0");
    }

    fn lookup_response(prefix: &str, prefix_length: u32) -> ExplainBestPathResponse {
        let mut best = route_for_json(7, "valid");
        best.prefix = prefix.to_string();
        best.prefix_length = prefix_length;
        let mut alternative = route_for_json(9, "invalid");
        alternative.prefix = prefix.to_string();
        alternative.prefix_length = prefix_length;
        alternative.best = false;
        if prefix.contains(':') {
            best.next_hop = "2001:db8:ffff::1".to_string();
            best.peer_address = "2001:db8:ffff::10".to_string();
            alternative.next_hop = "2001:db8:ffff::2".to_string();
            alternative.peer_address = "2001:db8:ffff::20".to_string();
        }
        ExplainBestPathResponse {
            prefix: prefix.to_string(),
            prefix_length,
            best_route: Some(best),
            candidates: vec![crate::proto::BestPathCandidate {
                aspa_invalid_hop: None,
                route: Some(alternative),
                vs_best_reason: "higher_local_pref".to_string(),
                vs_best_detail: "local_pref 100 < 200".to_string(),
                vs_best_ordering: "worse".to_string(),
                multipath: "none".to_string(),
                advertised_path_id: 0,
            }],
            best_reason: "higher_local_pref".to_string(),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            ..Default::default()
        }
    }

    /// Seed and consume four distinct RPC responses so the request and matched
    /// prefix cannot accidentally share one canned family/shape. The existing
    /// explain JSON projection pins the exact response that the command prints.
    /// `lookup` and `--explain` share one rendering step, which scopes every
    /// neighbor in the explanation from the daemon's interface fields.
    #[test]
    fn best_path_explanations_render_scoped_neighbors() {
        let mut response = lookup_response("203.0.113.0", 24);
        response.best_route.as_mut().unwrap().peer_address = "fe80::1".into();
        response.best_route.as_mut().unwrap().peer_interface = "eth0".into();
        let candidate = response.candidates[0].route.as_mut().unwrap();
        candidate.peer_address = "fe80::2".into();
        candidate.peer_interface = "eth1".into();
        scope_explain_best_path(&mut response);
        let rendered = serde_json::to_value(explain_best_path_to_json(&response)).unwrap();
        assert_eq!(rendered["best_route"]["peer_address"], "fe80::1%eth0");
        assert_eq!(
            rendered["candidates"][0]["route"]["peer_address"],
            "fe80::2%eth1"
        );
    }

    #[tokio::test]
    async fn lookup_best_path_renders_v4_v6_exact_and_less_specific_matches() {
        struct Case {
            target: &'static str,
            request_prefix: &'static str,
            request_length: u32,
            matched_prefix: &'static str,
            matched_length: u32,
        }

        let server = spawn_mock_server(None).await;
        let cases = [
            Case {
                target: "203.0.113.0/24",
                request_prefix: "203.0.113.0",
                request_length: 24,
                matched_prefix: "203.0.113.0",
                matched_length: 24,
            },
            Case {
                target: "203.0.113.99",
                request_prefix: "203.0.113.99",
                request_length: 32,
                matched_prefix: "203.0.112.0",
                matched_length: 23,
            },
            Case {
                target: "2001:0db8:1::/48",
                request_prefix: "2001:db8:1::",
                request_length: 48,
                matched_prefix: "2001:db8:1::",
                matched_length: 48,
            },
            Case {
                target: "2001:db8:1::7",
                request_prefix: "2001:db8:1::7",
                request_length: 128,
                matched_prefix: "2001:db8::",
                matched_length: 32,
            },
        ];

        for case in &cases {
            let response = lookup_response(case.matched_prefix, case.matched_length);
            let rendered = serde_json::to_value(explain_best_path_to_json(&response)).unwrap();
            let expected_match = format!("{}/{}", case.matched_prefix, case.matched_length);
            assert_eq!(rendered["prefix"], expected_match, "{}", case.target);
            assert_eq!(
                rendered["best_route"]["prefix"], expected_match,
                "{}",
                case.target
            );
            assert_eq!(
                rendered["candidates"][0]["route"]["prefix"], expected_match,
                "{}",
                case.target
            );
            assert_eq!(
                rendered["candidates"][0]["vs_best_ordering"], "worse",
                "{}",
                case.target
            );

            let server_response = rustbgpd_api::proto::ExplainBestPathResponse::decode(
                response.encode_to_vec().as_slice(),
            )
            .unwrap();
            *server.state.lookup_best_path_response.lock().await = Some(server_response);
            let calls_before = server
                .state
                .lookup_best_path_calls
                .load(std::sync::atomic::Ordering::SeqCst);
            lookup_best_path(
                connect(&server.addr, None).await.unwrap(),
                None,
                case.target,
                true,
            )
            .await
            .unwrap();
            assert_eq!(
                server
                    .state
                    .lookup_best_path_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                calls_before + 1,
                "{} issued more than one lookup RPC",
                case.target
            );
            assert!(
                server
                    .state
                    .lookup_best_path_response
                    .lock()
                    .await
                    .is_none(),
                "{} did not consume its seeded matched-prefix response",
                case.target
            );
            let request = server
                .state
                .last_lookup_best_path
                .lock()
                .await
                .clone()
                .expect("lookup request captured");
            assert_eq!(request.prefix, case.request_prefix, "{}", case.target);
            assert_eq!(
                request.prefix_length, case.request_length,
                "{}",
                case.target
            );
        }

        assert_eq!(
            server
                .state
                .lookup_best_path_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            cases.len()
        );
        assert_eq!(
            server
                .state
                .list_best_route_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "lookup must not scan the best-route listing"
        );
        assert!(
            server.state.last_explain_best_path.lock().await.is_none(),
            "lookup must not substitute the exact-prefix explain RPC"
        );
    }

    #[tokio::test]
    async fn lookup_best_path_preserves_not_found_and_unimplemented_errors() {
        let server = spawn_mock_server(None).await;
        *server.state.lookup_best_path_error.lock().await = Some((
            tonic::Code::NotFound,
            "no covering Loc-RIB route for 203.0.113.99/32".to_string(),
        ));
        let error = lookup_best_path(
            connect(&server.addr, None).await.unwrap(),
            None,
            "203.0.113.99",
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "not found: no covering Loc-RIB route for 203.0.113.99/32"
        );

        *server.state.lookup_best_path_error.lock().await = Some((
            tonic::Code::Unimplemented,
            "LookupBestPath is unavailable".to_string(),
        ));
        let error = lookup_best_path(
            connect(&server.addr, None).await.unwrap(),
            None,
            "2001:db8::1",
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "not supported by this daemon: LookupBestPath is unavailable"
        );
        assert_eq!(
            server
                .state
                .lookup_best_path_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert_eq!(
            server
                .state
                .list_best_route_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "RPC errors must not trigger a client-side scan"
        );
    }

    #[tokio::test]
    async fn invalid_lookup_target_fails_before_any_lookup_rpc() {
        let server = spawn_mock_server(None).await;
        let error = lookup_best_path(
            connect(&server.addr, None).await.unwrap(),
            None,
            "definitely-not-an-ip",
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid IP address in prefix: definitely-not-an-ip"
        );
        assert_eq!(
            server
                .state
                .lookup_best_path_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn bgpls_sends_filters_and_renders_raw_bytes() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        bgpls(
            connection,
            Some("linkstate"),
            Some("fe80::1%eth0".to_string()),
            Some(1),
            true,
        )
        .await
        .unwrap();

        let requests = server.state.bgpls_page_requests.lock().await.clone();
        let [req] = requests.as_slice() else {
            panic!("one BGP-LS page request expected, got {requests:?}");
        };
        assert_eq!(req.view, crate::proto::FamilyRouteView::Best as i32);
        assert_eq!(req.afi_safi, AddressFamily::BgpLs as i32);
        assert_eq!(req.source_peer_filter, "fe80::1%eth0");
        assert_eq!(req.nlri_type_filter, 1);
        assert_eq!(req.page_size, ROUTE_PAGE_SIZE);
    }

    #[tokio::test]
    async fn labeled_sends_filters_and_accepts_shorthand_family() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        labeled(
            connection,
            Some("labeled-v4"),
            Some("fe80::1%eth0".to_string()),
            true,
        )
        .await
        .unwrap();

        let req = server
            .state
            .last_list_labeled_page
            .lock()
            .await
            .clone()
            .expect("labeled request captured");
        assert_eq!(
            req.encode_to_vec(),
            ListLabeledRibRoutesRequest {
                view: crate::proto::FamilyRouteView::Best as i32,
                afi_safi: AddressFamily::Ipv4LabeledUnicast as i32,
                source_peer_filter: "fe80::1%eth0".into(),
                page_size: ROUTE_PAGE_SIZE,
                ..Default::default()
            }
            .encode_to_vec()
        );
    }

    #[test]
    fn labeled_family_parse_rejects_unknown_and_maps_aliases() {
        assert_eq!(parse_labeled_family(None).unwrap(), "");
        assert_eq!(
            parse_labeled_family(Some("labeled-v6")).unwrap(),
            "ipv6_labeled_unicast"
        );
        assert_eq!(
            parse_labeled_family(Some("ipv4_labeled_unicast")).unwrap(),
            "ipv4_labeled_unicast"
        );
        assert!(parse_labeled_family(Some("vpnv4")).is_err());
        assert_eq!(
            parse_labeled_rib_family(None).unwrap(),
            AddressFamily::Unspecified as i32
        );
        assert!(parse_labeled_rib_family(Some("vpnv4")).is_err());
    }

    #[tokio::test]
    async fn vpn_sends_filters_and_accepts_shorthand_family() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        vpn(
            connection,
            Some("vpnv4"),
            Some("fe80::1%eth0".to_string()),
            true,
        )
        .await
        .unwrap();

        let req = server
            .state
            .last_list_vpn_page
            .lock()
            .await
            .clone()
            .expect("VPN request captured");
        assert_eq!(
            req.encode_to_vec(),
            ListVpnRibRoutesRequest {
                view: crate::proto::FamilyRouteView::Best as i32,
                afi_safi: AddressFamily::L3vpnIpv4Unicast as i32,
                source_peer_filter: "fe80::1%eth0".into(),
                page_size: ROUTE_PAGE_SIZE,
                ..Default::default()
            }
            .encode_to_vec()
        );
    }

    #[tokio::test]
    async fn rtc_sends_peer_filter_and_renders_default_and_local_rows() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        rtc(connection, Some("fe80::1%eth0".to_string()), true)
            .await
            .unwrap();

        let req = server
            .state
            .last_list_rtc_page
            .lock()
            .await
            .clone()
            .expect("RTC request captured");
        assert_eq!(
            req.encode_to_vec(),
            ListRtcRibRoutesRequest {
                view: crate::proto::FamilyRouteView::Best as i32,
                source_peer_filter: "fe80::1%eth0".into(),
                page_size: ROUTE_PAGE_SIZE,
                ..Default::default()
            }
            .encode_to_vec()
        );

        // Row rendering: the default row shows `default` and the locally
        // originated entry (peer 0.0.0.0) renders FROM-PEER as `local`.
        let default_row = RtcRouteEntry {
            is_default: true,
            origin_as: 0,
            route_target: String::new(),
            prefix_len: 0,
            next_hop: "0.0.0.0".to_string(),
            peer_address: "0.0.0.0".to_string(),
            peer_interface: String::new(),
            as_path: vec![],
            communities: vec![],
            stale: false,
            llgr_stale: false,
            path_id: 0,
        };
        assert_eq!(rtc_from_peer(&default_row), "local");
        let full_row = RtcRouteEntry {
            is_default: false,
            origin_as: 65001,
            route_target: "RT:65001:100".to_string(),
            prefix_len: 96,
            next_hop: "192.0.2.1".to_string(),
            peer_address: "198.51.100.1".to_string(),
            peer_interface: String::new(),
            as_path: vec![64512],
            communities: vec![],
            stale: false,
            llgr_stale: false,
            path_id: 0,
        };
        assert_eq!(rtc_from_peer(&full_row), "198.51.100.1");
        print_rtc_routes(&[default_row, full_row], false).unwrap();
    }

    #[test]
    fn vpn_family_parse_rejects_unknown_and_maps_aliases() {
        assert_eq!(parse_vpn_family(None).unwrap(), "");
        assert_eq!(
            parse_vpn_family(Some("vpnv6")).unwrap(),
            "l3vpn_ipv6_unicast"
        );
        assert_eq!(
            parse_vpn_family(Some("l3vpn_ipv4_unicast")).unwrap(),
            "l3vpn_ipv4_unicast"
        );
        assert!(parse_vpn_family(Some("evpn")).is_err());
        assert_eq!(
            parse_vpn_rib_family(None).unwrap(),
            AddressFamily::Unspecified as i32
        );
        assert!(parse_vpn_rib_family(Some("evpn")).is_err());
    }

    #[tokio::test]
    async fn blackholes_calls_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        blackholes(connection, true).await.unwrap();
    }

    #[tokio::test]
    async fn fib_calls_rpc() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        fib(
            connection,
            FibRouteFilterOpts {
                vrf: None,
                table: None,
                state: None,
                reason: None,
                prefix: None,
                peer: Some("fe80::2%eth0".to_string()),
                page_size: None,
                page_token: None,
            },
            true,
        )
        .await
        .unwrap();

        let request = server
            .state
            .last_list_fib
            .lock()
            .await
            .clone()
            .expect("FIB request captured");
        assert_eq!(request.peer_address, "fe80::2%eth0");
    }

    #[tokio::test]
    async fn vrf_fib_refuses_a_daemon_that_returns_global_routes() {
        let server = spawn_mock_server(None).await;
        let err = fib(
            connect(&server.addr, None).await.unwrap(),
            FibRouteFilterOpts {
                vrf: Some("blue".into()),
                table: None,
                state: None,
                reason: None,
                prefix: None,
                peer: None,
                page_size: None,
                page_token: None,
            },
            true,
        )
        .await
        .unwrap_err();
        let request = server.state.last_list_fib.lock().await;
        assert_eq!(request.as_ref().unwrap().vrf.as_deref(), Some("blue"));
        assert!(err.to_string().contains("did not confirm"), "{err}");
    }

    #[test]
    fn fib_request_filters_are_parsed() {
        let request = make_fib_request(&FibRouteFilterOpts {
            vrf: None,
            table: Some("edge".to_string()),
            state: Some("rejected".to_string()),
            reason: Some("route_limit_exceeded".to_string()),
            prefix: Some("203.0.113.0/24".to_string()),
            peer: Some("fe80::2%eth0".to_string()),
            page_size: Some(50),
            page_token: Some("100".to_string()),
        })
        .unwrap();

        assert_eq!(request.table_name, "edge");
        assert_eq!(request.state, FibRouteState::Rejected as i32);
        assert_eq!(request.reason, "route_limit_exceeded");
        assert_eq!(request.prefix, "203.0.113.0");
        assert_eq!(request.prefix_length, 24);
        assert_eq!(request.peer_address, "fe80::2%eth0");
        assert_eq!(request.page_size, 50);
        assert_eq!(request.page_token, "100");
    }

    #[test]
    fn fib_unresolved_state_filter_and_label_are_supported() {
        let request = make_fib_request(&FibRouteFilterOpts {
            vrf: None,
            table: None,
            state: Some("unresolved".to_string()),
            reason: Some("next_hop_unresolved".to_string()),
            prefix: None,
            peer: None,
            page_size: None,
            page_token: None,
        })
        .unwrap();

        assert_eq!(request.state, FibRouteState::Unresolved as i32);
        assert_eq!(request.reason, "next_hop_unresolved");
        assert_eq!(
            fib_state_label(FibRouteState::Unresolved as i32),
            "unresolved"
        );
    }

    #[test]
    fn fib_request_defaults_to_unpaged_snapshot() {
        let request = make_fib_request(&FibRouteFilterOpts {
            vrf: None,
            table: None,
            state: None,
            reason: None,
            prefix: None,
            peer: None,
            page_size: None,
            page_token: None,
        })
        .unwrap();

        assert_eq!(request.page_size, 0);
        assert!(request.page_token.is_empty());
    }

    #[test]
    fn fib_request_rejects_page_token_without_limit() {
        let err = make_fib_request(&FibRouteFilterOpts {
            vrf: None,
            table: None,
            state: None,
            reason: None,
            prefix: None,
            peer: None,
            page_size: None,
            page_token: Some("100".to_string()),
        })
        .unwrap_err();
        assert!(err.to_string().contains("--page-token requires --limit"));

        let err = make_fib_request(&FibRouteFilterOpts {
            vrf: None,
            table: None,
            state: None,
            reason: None,
            prefix: None,
            peer: None,
            page_size: Some(0),
            page_token: Some("100".to_string()),
        })
        .unwrap_err();
        assert!(err.to_string().contains("--page-token requires --limit"));
    }

    #[test]
    fn fib_page_metadata_is_only_enabled_for_nonzero_page_size() {
        let filters = FibRouteFilterOpts {
            vrf: None,
            table: None,
            state: None,
            reason: None,
            prefix: None,
            peer: None,
            page_size: Some(0),
            page_token: None,
        };
        assert!(!include_fib_page_meta(&filters));

        let filters = FibRouteFilterOpts {
            page_size: Some(50),
            ..filters
        };
        assert!(include_fib_page_meta(&filters));
    }

    #[test]
    fn fib_request_rejects_bad_filters() {
        let err = make_fib_request(&FibRouteFilterOpts {
            vrf: None,
            table: None,
            state: Some("stuck".to_string()),
            reason: None,
            prefix: None,
            peer: None,
            page_size: None,
            page_token: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("unsupported FIB route state"));

        let err = make_fib_request(&FibRouteFilterOpts {
            vrf: None,
            table: None,
            state: None,
            reason: None,
            prefix: None,
            peer: Some("not-an-ip".to_string()),
            page_size: None,
            page_token: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("invalid --neighbor address"));
    }

    #[test]
    fn explain_advertised_json_projection_covers_proto_fields() {
        let mut resp = crate::proto::ExplainAdvertisedRouteResponse {
            peer_interface: Default::default(),
            route_peer_interface: Default::default(),
            decision: ExplainDecision::Advertise as i32,
            peer_address: "fe80::1%eth0".into(),
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            next_hop: "192.0.2.1".into(),
            path_id: 31,
            add_path_send_max: 4,
            prefix_admission: None,
            route_peer_address: "192.0.2.2".into(),
            route_type: "ebgp".into(),
            reasons: vec![crate::proto::ExplainReason {
                code: "permit".into(),
                message: "matched export".into(),
            }],
            modifications: Some(crate::proto::ExplainModifications {
                set_local_pref: Some(0),
                set_med: Some(32),
                set_next_hop: "192.0.2.3".into(),
                communities_add: vec![rustbgpd_wire::COMMUNITY_NO_EXPORT],
                communities_remove: vec![(65001 << 16) | 9],
                extended_communities_add: vec![u64::MAX],
                extended_communities_remove: vec![33],
                large_communities_add: vec!["65001:1:2".into()],
                large_communities_remove: vec!["65001:3:4".into()],
                as_path_prepend: vec![65002; 3],
            }),
            orr_vantage: "10.0.1.1".into(),
            orr_candidates: vec![
                crate::proto::OrrExplainCandidate {
                    peer_interface: Default::default(),
                    peer_address: "192.0.2.4".into(),
                    path_id: 34,
                    next_hop: "192.0.2.5".into(),
                    cost: Some(u64::MAX),
                    selected: true,
                },
                crate::proto::OrrExplainCandidate {
                    peer_interface: Default::default(),
                    peer_address: "192.0.2.4".into(),
                    path_id: 35,
                    next_hop: "192.0.2.5".into(),
                    cost: None,
                    selected: false,
                },
            ],
            gates: vec![crate::proto::ExportGateStep {
                gate: "family".into(),
                code: "negotiated".into(),
                verdict: ExportGateVerdict::Pass as i32,
                detail: "unicast enabled".into(),
            }],
            deny_validation: vec![],
            statements: vec![],
            update_group_id: Some(u64::MAX),
            already_advertised: true,
            rd: "65001:36".into(),
            source: Some(crate::proto::RouteSourceIdentity {
                peer_interface: Default::default(),
                peer_address: "192.0.2.8".into(),
                path_id: 0,
            }),
        };
        assert_eq!(
            crate::test_support::extended_community_strings(
                &serde_json::to_value(explain_to_json(&resp)).unwrap()
            ),
            2
        );
        assert_eq!(
            serde_json::to_value(explain_to_json(&resp)).unwrap(),
            serde_json::json!({
                "decision": "advertise", "peer_address": "fe80::1%eth0", "prefix": "203.0.113.0/24",
                "next_hop": "192.0.2.1", "path_id": 31, "add_path_send_max": 4,
                "route_peer_address": "192.0.2.2", "route_type": "ebgp",
                "reasons": [{"code": "permit", "message": "matched export"}],
                "modifications": {
                    "set_local_pref": 0, "set_med": 32, "set_next_hop": "192.0.2.3",
                    "communities_add": ["NO_EXPORT"], "communities_remove": ["65001:9"],
                    "extended_communities_add": ["0xffffffffffffffff"],
                    "extended_communities_remove": ["0x0000000000000021"],
                    "large_communities_add": ["65001:1:2"], "large_communities_remove": ["65001:3:4"],
                    "as_path_prepend": [65002, 65002, 65002]
                },
                "orr_vantage": "10.0.1.1", "orr_candidates": [
                    {"peer_address": "192.0.2.4", "path_id": 34, "next_hop": "192.0.2.5", "cost": u64::MAX, "selected": true},
                    {"peer_address": "192.0.2.4", "path_id": 35, "next_hop": "192.0.2.5", "cost": null, "selected": false}
                ],
                "gates": [{"gate": "family", "code": "negotiated", "verdict": "pass", "detail": "unicast enabled"}],
                "update_group_id": u64::MAX, "already_advertised": true, "rd": "65001:36",
                "source": {"peer_address": "192.0.2.8", "path_id": 0}
            })
        );
        assert_eq!(
            advertised_path_id_line(&resp).as_deref(),
            Some("Outbound path ID: 31")
        );
        // Inbound identity stays present even when Add-Path is not negotiated.
        resp.orr_candidates[0].path_id = 0;
        assert_eq!(
            serde_json::to_value(explain_to_json(&resp)).unwrap()["orr_candidates"][0]["path_id"],
            0
        );
    }

    #[test]
    fn an_export_without_a_candidate_points_to_the_rejected_routes() {
        use crate::proto::{ExplainAdvertisedRouteResponse, ExplainReason};
        let explain = |decision: ExplainDecision, code: &str| {
            missing_candidate_hint(&ExplainAdvertisedRouteResponse {
                decision: decision as i32,
                reasons: vec![ExplainReason {
                    code: code.to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            })
        };
        for hint in [
            explain(ExplainDecision::NoBestRoute, ""),
            explain(ExplainDecision::Deny, "no_per_client_candidate"),
            explain(ExplainDecision::Deny, "no_orr_candidate"),
        ] {
            assert!(hint.unwrap().contains("rbgp rib received PEER --rejected"));
        }
        assert!(explain(ExplainDecision::Deny, "policy_denied").is_none());
        assert!(explain(ExplainDecision::Advertise, "").is_none());
    }

    #[test]
    fn other_paths_hint_only_follows_a_stopped_unsourced_add_path_best() {
        let stopped = || crate::proto::ExplainAdvertisedRouteResponse {
            decision: ExplainDecision::Deny as i32,
            route_peer_address: "198.51.100.2".into(),
            add_path_send_max: 2,
            ..Default::default()
        };
        let hint = other_paths_hint(&stopped()).unwrap();
        assert!(hint.contains("Other paths for this prefix can still be sent"));
        assert!(hint.contains("--source-peer <addr> --source-path-id <id>"));

        // Unlimited Add-Path send is still multiple paths.
        let mut response = stopped();
        response.add_path_send_max = u32::MAX;
        assert!(other_paths_hint(&response).is_some());

        // A denied best consumes no slot. A sibling can take the only one.
        let mut response = stopped();
        response.add_path_send_max = 1;
        assert!(other_paths_hint(&response).is_some());
        response.add_path_send_max = 0;
        assert!(other_paths_hint(&response).is_none());

        // RFC 8212: without an export policy no path is sent to this peer.
        let mut response = stopped();
        response.gates = vec![crate::proto::ExportGateStep {
            code: "rfc8212_missing_export_policy".into(),
            ..Default::default()
        }];
        assert!(other_paths_hint(&response).is_none());

        // A candidate-specific export-policy denial leaves the only slot free.
        let mut response = stopped();
        response.add_path_send_max = 1;
        response.gates = vec![crate::proto::ExportGateStep {
            gate: "export_policy".into(),
            code: "policy_denied".into(),
            verdict: ExportGateVerdict::Stop as i32,
            ..Default::default()
        }];
        assert!(other_paths_hint(&response).is_some());

        // A refusal after rank assignment keeps the only slot at send limit one.
        for (gate, code) in [
            ("otc", "otc_egress_blocked"),
            ("exact_export", "exact_export_rejected"),
        ] {
            let mut response = stopped();
            response.add_path_send_max = 1;
            response.gates = vec![crate::proto::ExportGateStep {
                gate: gate.into(),
                code: code.into(),
                verdict: ExportGateVerdict::Stop as i32,
                ..Default::default()
            }];
            assert!(other_paths_hint(&response).is_none(), "{code}");
            response.add_path_send_max = 2;
            assert!(other_paths_hint(&response).is_some(), "{code}");
        }

        // A denied best path at a full outbound prefix limit: the candidate
        // stops at policy, but prefix admission blocks every sibling too.
        let mut response = stopped();
        response.add_path_send_max = 2;
        response.gates = vec![crate::proto::ExportGateStep {
            gate: "export_policy".into(),
            code: "policy_denied".into(),
            verdict: ExportGateVerdict::Stop as i32,
            ..Default::default()
        }];
        assert!(other_paths_hint(&response).is_some());
        response.prefix_admission = Some(crate::proto::ExportGateStep {
            gate: "outbound_prefix_limit".into(),
            code: "outbound_prefix_limit_reached".into(),
            verdict: ExportGateVerdict::Stop as i32,
            ..Default::default()
        });
        assert!(other_paths_hint(&response).is_none());
        response.prefix_admission = Some(crate::proto::ExportGateStep {
            gate: "export_policy".into(),
            code: "policy_permitted".into(),
            verdict: ExportGateVerdict::Pass as i32,
            ..Default::default()
        });
        assert!(other_paths_hint(&response).is_some());

        // An explicit source already names the candidate; a stop is final
        // for that path and does not describe the peer's other paths.
        let mut response = stopped();
        response.source = Some(crate::proto::RouteSourceIdentity {
            peer_address: "198.51.100.7".into(),
            path_id: 0,
            ..Default::default()
        });
        assert!(other_paths_hint(&response).is_none());

        // No stopped best: either advertised, no candidate selected, or a
        // response state that does not identify a stopped candidate.
        let mut response = stopped();
        response.decision = ExplainDecision::Advertise as i32;
        assert!(other_paths_hint(&response).is_none());
        response.decision = ExplainDecision::NoBestRoute as i32;
        assert!(other_paths_hint(&response).is_none());
        response.decision = ExplainDecision::UnsupportedFamily as i32;
        assert!(other_paths_hint(&response).is_none());
        response.decision = ExplainDecision::Unspecified as i32;
        assert!(other_paths_hint(&response).is_none());
        let mut response = stopped();
        response.route_peer_address.clear();
        assert!(other_paths_hint(&response).is_none());
    }

    #[test]
    fn next_hop_hints_distinguish_receiver_compatibility_from_local_denial() {
        let mut trace = crate::proto::ExplainAdvertisedRouteResponse {
            decision: ExplainDecision::Advertise as i32,
            prefix: "2001:db8::".into(),
            next_hop: "::ffff:192.0.2.1".into(),
            ..Default::default()
        };
        assert!(
            unicast_next_hop_hint(&trace)
                .unwrap()
                .contains("IPv4-mapped")
        );
        trace.next_hop = "2001:db8::1".into();
        assert!(unicast_next_hop_hint(&trace).is_none());
        trace.prefix = "192.0.2.0".into();
        trace.decision = ExplainDecision::Deny as i32;
        trace.reasons.push(crate::proto::ExplainReason {
            code: "policy_denied".into(),
            ..Default::default()
        });
        assert!(unicast_next_hop_hint(&trace).is_none());
        trace.reasons[0].code = "exact_export_rejected".into();
        assert!(unicast_next_hop_hint(&trace).unwrap().contains("RFC 8950"));
        trace.next_hop = "192.0.2.1".into();
        assert!(unicast_next_hop_hint(&trace).is_none());
    }

    #[test]
    fn explain_advertised_json_omits_orr_fields_when_not_orr() {
        // Non-ORR responses keep the pre-ORR JSON shape byte-for-byte.
        let resp = crate::proto::ExplainAdvertisedRouteResponse::default();
        let value = serde_json::to_value(explain_to_json(&resp)).unwrap();
        assert!(value.get("orr_vantage").is_none());
        assert!(value.get("orr_candidates").is_none());
        // The gate-ladder fields are likewise absent when unset, so the
        // pre-ladder JSON shape is unchanged.
        assert!(value.get("gates").is_none());
        assert!(value.get("prefix_admission").is_none());
        assert!(value.get("deny_validation").is_none());
        assert!(value.get("update_group_id").is_none());
        assert!(value.get("already_advertised").is_none());
        assert!(value.get("rd").is_none());
        assert!(value.get("source").is_none());
        assert!(value.get("statements").is_none());
        assert_eq!(advertised_path_id_line(&resp), None);
        assert_eq!(
            value,
            serde_json::json!({
                "decision": "unspecified", "peer_address": "", "prefix": "/0", "reasons": [],
                "modifications": {"communities_add": [], "communities_remove": [],
                    "extended_communities_add": [], "extended_communities_remove": [],
                    "large_communities_add": [], "large_communities_remove": []}
            })
        );
    }

    #[test]
    fn explain_advertised_json_maps_gate_ladder_fields() {
        let resp = crate::proto::ExplainAdvertisedRouteResponse {
            decision: ExplainDecision::Deny as i32,
            peer_address: "10.0.0.3".to_string(),
            prefix: "198.51.100.0".to_string(),
            prefix_length: 24,
            rd: "65000:1".to_string(),
            update_group_id: Some(2),
            already_advertised: true,
            gates: vec![
                crate::proto::ExportGateStep {
                    gate: "family".to_string(),
                    code: "family".to_string(),
                    verdict: crate::proto::ExportGateVerdict::Pass as i32,
                    detail: "peer negotiated ipv4 mpls_vpn".to_string(),
                },
                crate::proto::ExportGateStep {
                    gate: "rt_membership".to_string(),
                    code: "rt_membership_miss".to_string(),
                    verdict: crate::proto::ExportGateVerdict::Stop as i32,
                    detail: "no Route Target of this route falls inside the peer's \
                             advertised RT-Constrain membership (RFC 4684)"
                        .to_string(),
                },
                crate::proto::ExportGateStep {
                    gate: "orf".to_string(),
                    code: "orf".to_string(),
                    verdict: crate::proto::ExportGateVerdict::NotApplicable as i32,
                    detail: "peer installed no Outbound Route Filter".to_string(),
                },
            ],
            ..Default::default()
        };

        let value = serde_json::to_value(explain_to_json(&resp)).unwrap();
        assert_eq!(value["rd"], "65000:1");
        assert_eq!(value["update_group_id"], 2);
        assert_eq!(value["already_advertised"], true);
        assert_eq!(value["gates"][0]["gate"], "family");
        assert_eq!(value["gates"][0]["verdict"], "pass");
        assert_eq!(value["gates"][1]["code"], "rt_membership_miss");
        assert_eq!(value["gates"][1]["verdict"], "stop");
        assert_eq!(value["gates"][2]["verdict"], "not_applicable");
        assert!(value.get("prefix_admission").is_none());
    }

    #[test]
    fn explain_advertised_json_maps_prefix_admission_when_present() {
        let mut resp = crate::proto::ExplainAdvertisedRouteResponse {
            decision: ExplainDecision::Deny as i32,
            gates: vec![crate::proto::ExportGateStep {
                gate: "export_policy".into(),
                code: "policy_denied".into(),
                verdict: ExportGateVerdict::Stop as i32,
                detail: "export policy denied this route".into(),
            }],
            ..Default::default()
        };
        assert!(
            serde_json::to_value(explain_to_json(&resp))
                .unwrap()
                .get("prefix_admission")
                .is_none()
        );
        resp.prefix_admission = Some(crate::proto::ExportGateStep {
            gate: "outbound_prefix_limit".into(),
            code: "outbound_prefix_limit_reached".into(),
            verdict: ExportGateVerdict::Stop as i32,
            detail: "IPv4 unicast outbound prefix limit reached for peer 192.0.2.1: \
                     limit 1, usage 1"
                .into(),
        });
        let value = serde_json::to_value(explain_to_json(&resp)).unwrap();
        assert_eq!(
            value["prefix_admission"],
            serde_json::json!({
                "gate": "outbound_prefix_limit",
                "code": "outbound_prefix_limit_reached",
                "verdict": "stop",
                "detail": "IPv4 unicast outbound prefix limit reached for peer \
                           192.0.2.1: limit 1, usage 1",
            })
        );
        assert_eq!(value["gates"][0]["code"], "policy_denied");
    }

    #[test]
    fn export_policy_stop_places_validation_codes_beside_reason() {
        let step = crate::proto::ExportGateStep {
            gate: "export_policy".into(),
            code: "policy_denied".into(),
            verdict: ExportGateVerdict::Stop as i32,
            detail: "export policy denied this route".into(),
        };
        let codes = vec!["rpki_invalid".into(), "aspa_unknown".into()];
        assert_eq!(
            export_gate_line(&step, &codes, &[]),
            "  [STOP] export_policy  export policy denied this route (rpki_invalid, aspa_unknown)"
        );
        assert!(!export_gate_line(&step, &[], &[]).contains("rpki_invalid"));
        let permitted = crate::proto::ExportGateStep {
            code: "policy_permitted".into(),
            ..step
        };
        assert!(!export_gate_line(&permitted, &codes, &[]).contains("rpki_invalid"));
        for (label, argument) in [
            ("transparent", Some("transparent")),
            // A TOML policy, or an rpol policy with only `default-action reject`.
            ("reject-all", Some("reject-all")),
            ("-h", Some("-- -h")),
            ("edge-out:reject-long", None),
            ("inline", None),
            ("chain_default_permit:block-doc", None),
        ] {
            let step = crate::proto::ExportGateStep {
                gate: "export_policy".into(),
                code: "policy_denied".into(),
                verdict: ExportGateVerdict::Stop as i32,
                detail: format!("export policy {label:?} denied this route"),
            };
            let hint = argument.map_or_else(String::new, |argument| {
                format!("; for a TOML policy, `rbgp policy get {argument}` lists its statements")
            });
            assert_eq!(
                export_gate_line(&step, &[], &[]),
                format!("  [STOP] export_policy  {}{hint}", step.detail)
            );
        }
    }

    #[test]
    fn bgpls_json_projection_covers_proto_fields() {
        // afi_safi is intentionally rendered through the family fallback;
        // raw bytes are lowercase hex and standard communities are labels.
        let mut route = BgpLsRouteEntry {
            afi_safi: AddressFamily::BgpLs as i32,
            family: "bgp-ls-vpn".into(),
            nlri_type: 99,
            nlri_type_name: "future-type".into(),
            route_distinguisher: vec![0, 255],
            payload: vec![1, 171],
            raw_descriptor: vec![2, 205],
            next_hop: "2001:db8::1".into(),
            peer_address: "fe80::2%eth0".into(),
            peer_interface: String::new(),
            as_path: vec![65001, 65002],
            communities: vec![rustbgpd_wire::COMMUNITY_NO_EXPORT, (65001 << 16) | 7],
            extended_communities: vec![u64::MAX, 5],
            stale: true,
            llgr_stale: true,
            path_id: 17,
            bgp_ls_attribute: vec![3, 239],
        };
        let mut expected = serde_json::json!({
            "family": "bgp-ls-vpn", "nlri_type": 99, "nlri_type_name": "future-type",
            "route_distinguisher": "00ff", "payload": "01ab", "descriptor": "02cd",
            "next_hop": "2001:db8::1", "peer_address": "fe80::2%eth0",
            "as_path": [65001, 65002], "communities": ["NO_EXPORT", "65001:7"],
            "extended_communities": ["0xffffffffffffffff", "0x0000000000000005"], "stale": true, "llgr_stale": true,
            "path_id": 17, "bgp_ls_attribute": "03ef"
        });
        assert_eq!(
            crate::test_support::extended_community_strings(
                &serde_json::to_value(JsonBgpLsRouteRef(&route)).unwrap()
            ),
            2
        );
        assert_eq!(
            serde_json::to_value(JsonBgpLsRouteRef(&route)).unwrap(),
            expected
        );
        route.family.clear();
        route.route_distinguisher.clear();
        route.path_id = 0;
        route.stale = false;
        route.llgr_stale = false;
        expected["family"] = "linkstate".into();
        expected["route_distinguisher"] = "".into();
        for key in ["path_id", "stale", "llgr_stale"] {
            expected.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(
            serde_json::to_value(JsonBgpLsRoutes(&[route])).unwrap(),
            serde_json::json!([expected])
        );
        assert_eq!(
            serde_json::to_value(JsonBgpLsRoutes(&[])).unwrap(),
            serde_json::json!([])
        );
    }

    #[test]
    fn vpn_json_projection_covers_proto_fields() {
        let mut route = VpnRouteEntry {
            afi_safi: "ipv6_mpls_vpn".into(),
            route_distinguisher: vec![0, 1, 0xab, 0xff],
            route_distinguisher_str: "65001:77".into(),
            prefix: "2001:db8::/48".into(),
            labels: vec![16000, 17000],
            next_hop: "2001:db8::1".into(),
            peer_address: "fe80::2%eth0".into(),
            peer_interface: String::new(),
            as_path: vec![65001, 65002],
            communities: vec!["65535:65281".into(), "65001:8".into()],
            extended_communities: vec!["RT:65001:9".into(), "SoO:65002:10".into()],
            stale: true,
            llgr_stale: true,
            path_id: 18,
            next_hop_unreachable: Some(false),
            // Detailed PrefixSidView projection has its own exhaustive test in
            // output.rs; this wrapper must still retain the optional object.
            prefix_sid: Some(Box::new(crate::proto::PrefixSidView {
                raw_value: vec![0xde, 0xad],
                flags: 192,
                services: vec![],
                decode_error: "malformed framing".into(),
            })),
        };
        let mut expected = serde_json::json!({
            "afi_safi": "ipv6_mpls_vpn", "route_distinguisher": "65001:77",
            "route_distinguisher_bytes": "0001abff", "prefix": "2001:db8::/48",
            "labels": [16000, 17000], "next_hop": "2001:db8::1", "peer_address": "fe80::2%eth0",
            "as_path": [65001, 65002], "communities": ["NO_EXPORT", "65001:8"],
            "extended_communities": ["RT:65001:9", "SoO:65002:10"],
            "stale": true, "llgr_stale": true, "path_id": 18,
            "next_hop_unreachable": false,
            "prefix_sid": {"raw_value": "dead", "flags": 192, "services": [], "decode_error": "malformed framing"}
        });
        assert_eq!(
            serde_json::to_value(JsonVpnRouteRef(&route)).unwrap(),
            expected
        );
        route.prefix_sid = None;
        route.path_id = 0;
        route.stale = false;
        route.llgr_stale = false;
        route.next_hop_unreachable = None;
        for key in [
            "prefix_sid",
            "path_id",
            "stale",
            "llgr_stale",
            "next_hop_unreachable",
        ] {
            expected.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(
            serde_json::to_value(JsonVpnRoutes(&[route])).unwrap(),
            serde_json::json!([expected])
        );
        assert_eq!(
            serde_json::to_value(JsonVpnRoutes(&[])).unwrap(),
            serde_json::json!([])
        );
    }

    #[test]
    fn labeled_json_projection_covers_proto_fields() {
        let mut route = LabeledRouteEntry {
            afi_safi: "ipv4_labeled_unicast".into(),
            prefix: "203.0.113.0/24".into(),
            labels: vec![16001, 17001],
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.2".into(),
            peer_interface: String::new(),
            as_path: vec![65003, 65004],
            communities: vec!["65003:1".into(), "65535:65282".into()],
            extended_communities: vec!["RT:65003:2".into()],
            stale: true,
            llgr_stale: true,
            path_id: 19,
        };
        let mut expected = serde_json::json!({
            "afi_safi": "ipv4_labeled_unicast", "prefix": "203.0.113.0/24",
            "labels": [16001, 17001], "next_hop": "192.0.2.1", "peer_address": "192.0.2.2",
            "as_path": [65003, 65004], "communities": ["65003:1", "NO_ADVERTISE"],
            "extended_communities": ["RT:65003:2"], "stale": true, "llgr_stale": true, "path_id": 19
        });
        assert_eq!(
            serde_json::to_value(JsonLabeledRouteRef(&route)).unwrap(),
            expected
        );
        route.path_id = 0;
        route.stale = false;
        route.llgr_stale = false;
        for key in ["path_id", "stale", "llgr_stale"] {
            expected.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(
            serde_json::to_value(JsonLabeledRoutes(&[route])).unwrap(),
            serde_json::json!([expected])
        );
        assert_eq!(
            serde_json::to_value(JsonLabeledRoutes(&[])).unwrap(),
            serde_json::json!([])
        );
    }

    #[test]
    fn rtc_json_projection_covers_proto_fields() {
        let mut route = RtcRouteEntry {
            is_default: false,
            origin_as: 65005,
            route_target: "RT:65005:3".into(),
            prefix_len: 96,
            next_hop: "192.0.2.3".into(),
            peer_address: "192.0.2.4".into(),
            peer_interface: String::new(),
            as_path: vec![65005, 65006],
            communities: vec!["65535:0".into()],
            stale: true,
            llgr_stale: true,
            path_id: 20,
        };
        let mut expected = serde_json::json!({
            "is_default": false, "origin_as": 65005, "route_target": "RT:65005:3", "prefix_len": 96,
            "next_hop": "192.0.2.3", "peer_address": "192.0.2.4", "as_path": [65005, 65006],
            "communities": ["GRACEFUL_SHUTDOWN"], "stale": true, "llgr_stale": true, "path_id": 20
        });
        assert_eq!(
            serde_json::to_value(JsonRtcRouteRef(&route)).unwrap(),
            expected
        );
        route.is_default = true;
        route.path_id = 0;
        route.stale = false;
        route.llgr_stale = false;
        expected["is_default"] = true.into();
        for key in ["path_id", "stale", "llgr_stale"] {
            expected.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(
            serde_json::to_value(JsonRtcRoutes(&[route])).unwrap(),
            serde_json::json!([expected])
        );
        assert_eq!(
            serde_json::to_value(JsonRtcRoutes(&[])).unwrap(),
            serde_json::json!([])
        );
    }

    #[test]
    fn rejected_json_projection_covers_proto_fields_and_omissions() {
        let route = crate::proto::RejectedRoute {
            prefix: "2001:db8::".into(),
            prefix_length: 48,
            path_id: 21,
            // The existing curated schema expresses family through prefix;
            // it intentionally has no separate afi_safi key.
            afi_safi: AddressFamily::Ipv6Unicast as i32,
            reason: "policy".into(),
            reason_detail: "term denied".into(),
            next_hop: "2001:db8::1".into(),
            as_path: "65001 65002".into(),
            communities: vec![u32::MAX, 7],
            large_communities: vec!["65001:2:3".into()],
            communities_dropped: 22,
            large_communities_dropped: 23,
            rpki_validation: "invalid".into(),
            aspa_validation: "unknown".into(),
            rejected_at_unix_ns: i64::MAX,
        };
        let mut response = ListRejectedRoutesResponse {
            peer_interface: Default::default(),
            peer_address: "fe80::2%eth0".into(),
            retention_enabled: true,
            capacity: 24,
            routes: vec![route],
            evictions_since_reset: Some(u64::MAX),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(rejected_routes_to_json(&response)).unwrap(),
            serde_json::json!({
                "peer_address": "fe80::2%eth0", "retention_enabled": true, "capacity": 24,
                "evictions_since_reset": u64::MAX, "rejected_routes": [{
                    "prefix": "2001:db8::/48", "path_id": 21, "reason": "policy", "reason_detail": "term denied",
                    "next_hop": "2001:db8::1", "as_path": "65001 65002", "communities": ["65535:65535", "0:7"],
                    "large_communities": ["65001:2:3"], "communities_dropped": 22, "large_communities_dropped": 23,
                    "rpki_validation": "invalid", "aspa_validation": "unknown", "rejected_at_unix_ns": i64::MAX
                }]
            })
        );
        response.routes = vec![crate::proto::RejectedRoute {
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            path_id: 0,
            afi_safi: AddressFamily::Ipv4Unicast as i32,
            reason: "import".into(),
            reason_detail: String::new(),
            next_hop: String::new(),
            as_path: String::new(),
            communities: vec![],
            large_communities: vec![],
            communities_dropped: 0,
            large_communities_dropped: 0,
            rpki_validation: String::new(),
            aspa_validation: String::new(),
            rejected_at_unix_ns: -1,
        }];
        response.evictions_since_reset = None;
        assert_eq!(
            serde_json::to_value(rejected_routes_to_json(&response)).unwrap(),
            serde_json::json!({
                "peer_address": "fe80::2%eth0", "retention_enabled": true, "capacity": 24,
                "evictions_since_reset": null,
                "rejected_routes": [{"prefix": "203.0.113.0/24", "path_id": 0, "reason": "import", "rejected_at_unix_ns": -1}]
            })
        );
        response.routes.clear();
        response.retention_enabled = false;
        assert_eq!(
            serde_json::to_value(rejected_routes_to_json(&response)).unwrap(),
            serde_json::json!({
                "peer_address": "fe80::2%eth0", "retention_enabled": false, "capacity": 24,
                "evictions_since_reset": null, "rejected_routes": []
            })
        );
    }

    #[test]
    fn blackhole_json_projection_covers_proto_fields() {
        let discard = crate::proto::BlackholeDiscard {
            prefix: "203.0.113.66".to_string(),
            prefix_length: 32,
            peer_address: "192.0.2.1".to_string(),
            peer_interface: String::new(),
            state: crate::proto::BlackholeDiscardState::Rejected as i32,
            reason: "not_ebgp".to_string(),
        };

        let value = serde_json::to_value(blackhole_discard_to_json(&discard)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "prefix": "203.0.113.66/32", "peer_address": "192.0.2.1",
                "state": "rejected", "reason": "not_ebgp"
            })
        );

        for reason in ["active_limit_exceeded", "install_rate_limited"] {
            let mut limited = discard.clone();
            limited.reason = reason.to_string();
            let value = serde_json::to_value(blackhole_discard_to_json(&limited)).unwrap();
            assert_eq!(value["state"], "rejected");
            assert_eq!(value["reason"], reason);
        }
    }

    #[test]
    fn fib_json_shape_is_stable() {
        let route = crate::proto::FibRouteStatus {
            table_name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            next_hop: "192.0.2.1".to_string(),
            peer_address: "198.51.100.1".to_string(),
            state: crate::proto::FibRouteState::Failed as i32,
            reason: "install_failed:EPERM".to_string(),
            ..Default::default()
        };

        let value = serde_json::to_value(fib_route_status_to_json(&route)).unwrap();
        assert_eq!(value["table_name"], "edge");
        assert_eq!(value["table_id"], 1000);
        assert_eq!(value["metric"], 200);
        assert_eq!(value["prefix"], "203.0.113.0/24");
        assert_eq!(value["next_hop"], "192.0.2.1");
        assert_eq!(value["peer_address"], "198.51.100.1");
        assert_eq!(value["state"], "failed");
        assert_eq!(value["reason"], "install_failed:EPERM");
        assert_eq!(value["protocol"], 186);
        assert!(value.get("sampling").is_none());
    }

    #[test]
    fn fib_json_and_display_render_multipath_next_hops() {
        let route = crate::proto::FibRouteStatus {
            table_name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            next_hop: "192.0.2.1".to_string(),
            next_hops: vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()],
            peer_address: "198.51.100.1".to_string(),
            state: crate::proto::FibRouteState::Installed as i32,
            reason: "owned".to_string(),
            ..Default::default()
        };

        let value = serde_json::to_value(fib_route_status_to_json(&route)).unwrap();
        assert_eq!(value["next_hop"], "192.0.2.1");
        assert_eq!(value["next_hops"][0], "192.0.2.1");
        assert_eq!(value["next_hops"][1], "192.0.2.2");
        assert_eq!(fib_next_hop_display(&route), "192.0.2.1, 192.0.2.2");

        // A single-path row keeps the scalar JSON shape while display uses the
        // authoritative repeated field.
        let mut single = route.clone();
        single.next_hops = vec!["192.0.2.1".to_string()];
        assert_eq!(fib_next_hop_display(&single), "192.0.2.1");
        let mut legacy = route;
        legacy.next_hops = vec![];
        assert_eq!(fib_next_hop_display(&legacy), "");
        let legacy_value = serde_json::to_value(fib_route_status_to_json(&legacy)).unwrap();
        assert!(legacy_value.get("next_hops").is_none());
    }

    #[test]
    fn fib_json_projection_covers_proto_fields_and_page() {
        let route = crate::proto::FibRouteStatus {
            table_name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            next_hop: "192.0.2.1".to_string(),
            next_hops: vec!["192.0.2.1".to_string()],
            peer_address: "198.51.100.1".to_string(),
            protocol: 201,
            peer_interface: String::new(),
            state: crate::proto::FibRouteState::Rejected as i32,
            reason: "route_limit_exceeded".to_string(),
            detail: "why".to_string(),
            sampling_sampled_rows: 128,
            sampling_suppressed_rows: 22,
            sampling_total_rows: 150,
            sampling_max_routes: 1,
            sampling_sample_limit: 128,
            sampling_complete: false,
        };

        let value = serde_json::to_value(fib_route_status_to_json(&route)).unwrap();
        let sampling = serde_json::json!({
            "table_name": "edge", "table_id": 1000, "metric": 200,
            "reason": "route_limit_exceeded", "sampled_rows": 128, "suppressed_rows": 22,
            "total_rows": 150, "max_routes": 1, "sample_limit": 128, "complete": false
        });
        let expected = serde_json::json!({
            "table_name": "edge", "table_id": 1000, "metric": 200,
            "protocol": 201,
            "prefix": "203.0.113.0/24", "next_hop": "192.0.2.1", "next_hops": ["192.0.2.1"],
            "peer_address": "198.51.100.1", "state": "rejected", "reason": "route_limit_exceeded",
            "detail": "why", "sampling": sampling
        });
        assert_eq!(value, expected);
        let response = ListFibRoutesResponse {
            vrf: None,
            routes: vec![route],
            next_page_token: "opaque-next".into(),
            total_count: u64::MAX,
        };
        let routes = response
            .routes
            .iter()
            .map(fib_route_status_to_json)
            .collect();
        assert_eq!(
            serde_json::to_value(fib_route_page_to_json(&response, routes)).unwrap(),
            serde_json::json!({
                "routes": [expected], "next_page_token": "opaque-next", "total_count": u64::MAX,
                "sampling": [sampling]
            })
        );
    }

    #[test]
    fn fib_sampling_metadata_deduplicates_with_stable_order() {
        let first = crate::proto::FibRouteStatus {
            table_name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            reason: "route_limit_exceeded".to_string(),
            sampling_sampled_rows: 128,
            sampling_suppressed_rows: 22,
            sampling_total_rows: 150,
            sampling_max_routes: 1,
            sampling_sample_limit: 128,
            sampling_complete: false,
            ..Default::default()
        };
        let mut duplicate = first.clone();
        duplicate.prefix = "203.0.113.1".to_string();
        let mut second = first.clone();
        second.table_name = "core".to_string();
        second.table_id = 2000;

        let sampling = fib_sampling_metadata(&[first, duplicate, second]);
        assert_eq!(sampling.len(), 2);
        assert_eq!(sampling[0].table_name, "edge");
        assert_eq!(sampling[1].table_name, "core");
    }

    #[test]
    fn fib_sampling_lines_surface_omitted_projection_drops_with_and_without_page_meta() {
        let peer_drop = crate::proto::FibRouteStatus {
            table_name: "t0".to_string(),
            table_id: 1000,
            metric: 200,
            prefix: "10.0.0.0".to_string(),
            prefix_length: 24,
            peer_address: "198.51.100.2".to_string(),
            state: crate::proto::FibRouteState::Rejected as i32,
            reason: "peer_not_allowed".to_string(),
            sampling_sampled_rows: 128,
            sampling_suppressed_rows: 1747,
            sampling_total_rows: 1875,
            sampling_max_routes: 0,
            sampling_sample_limit: 128,
            sampling_complete: false,
            ..Default::default()
        };
        let complete_limit_drop = crate::proto::FibRouteStatus {
            table_name: "edge".to_string(),
            table_id: 2000,
            metric: 200,
            reason: "route_limit_exceeded".to_string(),
            sampling_sampled_rows: 2,
            sampling_suppressed_rows: 0,
            sampling_total_rows: 2,
            sampling_max_routes: 1,
            sampling_sample_limit: 128,
            sampling_complete: true,
            ..Default::default()
        };

        let unpaged = fib_sampling_lines(&[peer_drop.clone(), complete_limit_drop.clone()], false);
        assert_eq!(
            unpaged,
            vec![
                "Sampling: table=t0 metric=200 reason=peer_not_allowed sampled=128 suppressed=1747 total=1875 sample_limit=128 complete=false"
            ]
        );

        let paged = fib_sampling_lines(&[peer_drop.clone(), complete_limit_drop], true);
        assert_eq!(
            paged,
            vec![
                "Sampling: table=t0 metric=200 reason=peer_not_allowed sampled=128 suppressed=1747 total=1875 sample_limit=128 complete=false",
                "Sampling: table=edge metric=200 reason=route_limit_exceeded sampled=2 suppressed=0 total=2 max_routes=1 sample_limit=128 complete=true",
            ]
        );

        let json_row = serde_json::to_value(fib_route_status_to_json(&peer_drop)).unwrap();
        assert_eq!(
            json_row["sampling"],
            serde_json::json!({
                "table_name": "t0",
                "table_id": 1000,
                "metric": 200,
                "reason": "peer_not_allowed",
                "sampled_rows": 128,
                "suppressed_rows": 1747,
                "total_rows": 1875,
                "max_routes": 0,
                "sample_limit": 128,
                "complete": false
            })
        );
    }

    #[test]
    fn route_json_covers_proto_fields() {
        let mut route = route_for_json(7, "valid");
        route.local_pref_attr = Some(200);
        route.stale = true;
        route.llgr_stale = true;
        // This nested generated message must also remain exhaustive.
        route.aggregator = Some(crate::proto::RouteAggregator {
            asn: 65551,
            router_id: "192.0.2.9".to_string(),
        });
        route.atomic_aggregate = true;
        route.next_hop_unreachable = Some(true);
        let expected = serde_json::json!({
            "prefix": "203.0.113.0/24",
            "next_hop": "198.51.100.1",
            "as_path": [64512, 64496],
            "local_pref": 200,
            "local_pref_attr": 200,
            "med": 50,
            "origin": "igp",
            "best": true,
            "peer_address": "192.0.2.1",
            "communities": ["NO_EXPORT", "64512:100"],
            "extended_communities": ["RT:64512:100", "0x4004c00002010032"],
            "large_communities": ["64512:1:100"],
            "path_id": 7,
            "validation_state": "valid",
            "aspa_state": "valid",
            "received_at_epoch_seconds": 1_750_000_000,
            "stale": true,
            "llgr_stale": true,
            "aggregator": {"asn": 65551, "router_id": "192.0.2.9"},
            "atomic_aggregate": true,
            "next_hop_unreachable": true,
        });
        assert_eq!(
            crate::test_support::extended_community_strings(
                &serde_json::to_value(JsonRouteRef(&route)).unwrap()
            ),
            2
        );
        assert_eq!(
            serde_json::to_value(JsonRouteRef(&route)).unwrap(),
            expected
        );

        // Two paths for the same prefix stay separate, including their own
        // attribute presence. An aggregate need not carry ATOMIC_AGGREGATE.
        let mut second = route.clone();
        second.path_id = 8;
        second.best = false;
        second.atomic_aggregate = false;
        let routes = [route.clone(), second];
        let value = serde_json::to_value(JsonRoutes(&routes)).unwrap();
        assert_eq!(value.as_array().unwrap().len(), 2);
        assert_eq!(value[0], expected);
        assert_eq!(value[1]["prefix"], expected["prefix"]);
        assert_eq!(value[1]["path_id"], 8);
        assert_eq!(value[1]["aggregator"], expected["aggregator"]);
        assert!(value[1].get("atomic_aggregate").is_none());

        let resp = ExplainBestPathResponse {
            best_route: Some(route.clone()),
            candidates: vec![crate::proto::BestPathCandidate {
                route: Some(route),
                ..Default::default()
            }],
            ..Default::default()
        };
        let value = serde_json::to_value(explain_best_path_to_json(&resp)).unwrap();
        assert_eq!(value["best_route"], expected);
        assert_eq!(value["candidates"][0]["route"], expected);
    }

    /// ADR-0141: an owned injected route carries its lease, with the
    /// incarnation as a string; an unowned route has no `lease` key.
    #[test]
    fn route_json_reports_lease_only_when_owned() {
        let mut route = route_for_json(0, "");
        assert!(
            serde_json::to_value(JsonRouteRef(&route))
                .unwrap()
                .get("lease")
                .is_none()
        );
        route.injection_owner = "rtbh-pop1".to_string();
        route.lease_generation = Some(crate::proto::LeaseGeneration {
            incarnation: u64::MAX,
            sequence: 7,
        });
        route.lease_remaining_ms = Some(9_500);
        assert_eq!(
            serde_json::to_value(JsonRouteRef(&route)).unwrap()["lease"],
            serde_json::json!({
                "owner": "rtbh-pop1",
                "generation": {"incarnation": "18446744073709551615", "sequence": 7},
                "remaining_ms": 9_500,
            })
        );
    }

    #[test]
    fn route_json_marks_only_configured_routes() {
        let mut route = route_for_json(u32::MAX, "");
        let value = serde_json::to_value(JsonRouteRef(&route)).unwrap();
        assert!(value.get("configured").is_none());
        route.configured = true;
        let value = serde_json::to_value(JsonRouteRef(&route)).unwrap();
        assert_eq!(value["configured"], true);
    }

    #[test]
    fn route_json_omits_absent_aggregate_attributes() {
        let mut route = route_for_json(0, "");
        let value = serde_json::to_value(JsonRouteRef(&route)).unwrap();
        assert!(value.get("aggregator").is_none());
        assert!(value.get("atomic_aggregate").is_none());

        // The two attributes have independent presence semantics.
        route.atomic_aggregate = true;
        let value = serde_json::to_value(JsonRouteRef(&route)).unwrap();
        assert!(value.get("aggregator").is_none());
        assert_eq!(value["atomic_aggregate"], true);
    }

    #[test]
    fn route_list_json_matches_legacy_owned_builder() {
        let mut second = route_for_json(42, "valid");
        second.prefix = "2001:db8::".to_string();
        second.prefix_length = 32;
        second.next_hop = "2001:db8::1".to_string();
        second.best = false;
        let routes = vec![route_for_json(0, ""), second];

        let direct = serde_json::to_string_pretty(&JsonRoutes(&routes)).unwrap();
        let legacy: Vec<_> = routes.iter().map(legacy_route_to_json).collect();
        let legacy = serde_json::to_string_pretty(&legacy).unwrap();

        assert_eq!(direct, legacy);
    }

    /// Load-bearing native-route fact proof: dropping the raw extended
    /// communities or receive epoch, reordering the extended communities,
    /// omitting the genuine ASPA `unknown` state, or emitting the empty
    /// compatibility sentinel makes an exact assertion red.
    #[test]
    fn route_list_json_exposes_native_route_facts_without_collapsing_unknowns() {
        let mut absent = route_for_json(0, "");
        absent.extended_communities = vec![9, 3, 7];
        absent.aspa_state.clear();
        absent.received_at_epoch_seconds = 0;
        let mut unknown = route_for_json(0, "");
        unknown.extended_communities = vec![11, 5];
        unknown.aspa_state = "unknown".to_string();
        unknown.received_at_epoch_seconds = 42;

        let value: serde_json::Value =
            serde_json::to_value(JsonRoutes(&[absent, unknown])).unwrap();
        assert_eq!(
            value[0]["extended_communities"],
            serde_json::json!([
                "0x0000000000000009",
                "0x0000000000000003",
                "0x0000000000000007"
            ])
        );
        assert!(value[0].get("aspa_state").is_none());
        assert_eq!(value[0]["received_at_epoch_seconds"], 0);
        assert_eq!(
            value[1]["extended_communities"],
            serde_json::json!(["0x000000000000000b", "0x0000000000000005"])
        );
        assert_eq!(value[1]["aspa_state"], "unknown");
        assert_eq!(value[1]["received_at_epoch_seconds"], 42);
    }

    #[test]
    fn route_list_json_honors_med_absence_marker() {
        // `med_attr` is the only MED source: an explicit MED 0 stays 0 and
        // an absent MED serializes as null.
        let mut zero = route_for_json(0, "");
        zero.med_attr = Some(0);
        let mut absent = route_for_json(0, "");
        absent.med_attr = None;
        let value: serde_json::Value = serde_json::to_value(JsonRoutes(&[zero, absent])).unwrap();
        assert_eq!(value[0]["med"], 0);
        assert_eq!(value[1]["med"], serde_json::Value::Null);
    }

    #[test]
    fn route_json_reports_next_hop_unreachable_only_when_present() {
        let mut route = route_for_json(0, "");
        assert!(
            serde_json::to_value(JsonRouteRef(&route))
                .unwrap()
                .get("next_hop_unreachable")
                .is_none()
        );
        route.next_hop_unreachable = Some(false);
        assert_eq!(
            serde_json::to_value(JsonRouteRef(&route)).unwrap()["next_hop_unreachable"],
            false
        );
        route.next_hop_unreachable = Some(true);
        assert_eq!(
            serde_json::to_value(JsonRouteRef(&route)).unwrap()["next_hop_unreachable"],
            true
        );

        let mut candidate = route.clone();
        candidate.best = false;
        candidate.next_hop_unreachable = Some(false);
        let resp = ExplainBestPathResponse {
            best_route: Some(route),
            candidates: vec![crate::proto::BestPathCandidate {
                route: Some(candidate),
                vs_best_reason: "next_hop_unreachable".into(),
                ..Default::default()
            }],
            best_reason: "next_hop_unreachable".into(),
            ..Default::default()
        };
        let value = serde_json::to_value(explain_best_path_to_json(&resp)).unwrap();
        assert_eq!(value["best_route"]["next_hop_unreachable"], true);
        assert_eq!(
            value["candidates"][0]["route"]["next_hop_unreachable"],
            false
        );
        assert_eq!(
            value["candidates"][0]["vs_best_reason"],
            "next_hop_unreachable"
        );
        assert_eq!(value["best_reason"], "next_hop_unreachable");
    }

    #[test]
    fn vpn_json_reports_next_hop_unreachable_only_when_present() {
        let mut route = VpnRouteEntry::default();
        assert!(
            serde_json::to_value(JsonVpnRoutes(&[route.clone()])).unwrap()[0]
                .get("next_hop_unreachable")
                .is_none()
        );
        route.next_hop_unreachable = Some(false);
        assert_eq!(
            serde_json::to_value(JsonVpnRoutes(&[route.clone()])).unwrap()[0]["next_hop_unreachable"],
            false
        );
        route.next_hop_unreachable = Some(true);
        assert_eq!(
            serde_json::to_value(JsonVpnRoutes(&[route])).unwrap()[0]["next_hop_unreachable"],
            true
        );
    }

    #[test]
    fn vpn_text_marks_unreachable_next_hop_only_when_reported() {
        owo_colors::set_override(false);
        let route = |unreachable| VpnRouteEntry {
            route_distinguisher_str: "65000:100".into(),
            prefix: "10.0.0.0/24".into(),
            labels: vec![16],
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.9".into(),
            next_hop_unreachable: unreachable,
            ..Default::default()
        };
        assert!(!render_vpn_routes(&[route(None)]).contains("unreachable"));
        assert!(!render_vpn_routes(&[route(Some(false))]).contains("unreachable"));
        assert!(render_vpn_routes(&[route(Some(true))]).contains("192.0.2.1 (unreachable)"));
    }

    #[test]
    fn explain_json_honors_authoritative_med_presence() {
        let mut absent = route_for_json(0, "");
        absent.med_attr = None;
        let mut candidate_absent = route_for_json(0, "");
        candidate_absent.med_attr = None;
        let resp = ExplainBestPathResponse {
            best_route: Some(absent),
            candidates: vec![crate::proto::BestPathCandidate {
                route: Some(candidate_absent),
                ..Default::default()
            }],
            ..Default::default()
        };

        let value = serde_json::to_value(explain_best_path_to_json(&resp)).unwrap();
        assert_eq!(value["best_route"]["med"], serde_json::Value::Null);
        assert_eq!(
            value["candidates"][0]["route"]["med"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn route_list_json_exposes_explicit_local_pref_presence() {
        let mut explicit_zero = route_for_json(0, "");
        explicit_zero.local_pref = 0;
        explicit_zero.local_pref_attr = Some(0);
        let mut absent = route_for_json(0, "");
        absent.local_pref = 0;
        let value: serde_json::Value =
            serde_json::to_value(JsonRoutes(&[explicit_zero, absent])).unwrap();

        assert_eq!(value[0]["local_pref_attr"], 0);
        assert!(value[1].get("local_pref_attr").is_none());
    }

    /// GR stale flags serialize only when set, matching the VPN /
    /// labeled / RTC / BGP-LS route JSON convention (LAN-347).
    #[test]
    fn route_list_json_emits_stale_flags_only_when_set() {
        let fresh = route_for_json(0, "");
        let mut stale = route_for_json(0, "");
        stale.stale = true;
        let mut llgr = route_for_json(0, "");
        llgr.stale = true;
        llgr.llgr_stale = true;
        let value: serde_json::Value =
            serde_json::to_value(JsonRoutes(&[fresh, stale, llgr])).unwrap();
        assert!(value[0].get("stale").is_none());
        assert!(value[0].get("llgr_stale").is_none());
        assert_eq!(value[1]["stale"], true);
        assert!(value[1].get("llgr_stale").is_none());
        assert_eq!(value[2]["stale"], true);
        assert_eq!(value[2]["llgr_stale"], true);
    }

    #[test]
    fn explain_best_path_json_projection_matches_legacy_and_exact_shape() {
        let mut candidate_route = route_for_json(9, "invalid");
        candidate_route.best = false;
        let resp = ExplainBestPathResponse {
            rank_by_validation: None,
            best_aspa_invalid_hop: None,
            peer_interface: Default::default(),
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            peer_address: "192.0.2.99".to_string(),
            add_path_send_max: 4,
            orr_vantage: String::new(),
            best_route: Some(route_for_json(7, "valid")),
            best_reason: "higher_local_pref".to_string(),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            candidates: vec![
                crate::proto::BestPathCandidate {
                    aspa_invalid_hop: None,
                    route: Some(candidate_route),
                    vs_best_reason: "higher_local_pref".to_string(),
                    vs_best_detail: "local_pref 100 < 200".to_string(),
                    vs_best_ordering: "worse".to_string(),
                    multipath: "none".to_string(),
                    advertised_path_id: 2,
                },
                crate::proto::BestPathCandidate {
                    aspa_invalid_hop: None,
                    route: None,
                    vs_best_reason: "only_path".to_string(),
                    vs_best_detail: String::new(),
                    vs_best_ordering: "equal".to_string(),
                    multipath: "eligible".to_string(),
                    advertised_path_id: 0,
                },
            ],
            route_distinguisher: String::new(),
        };

        let direct = serde_json::to_string_pretty(&explain_best_path_to_json(&resp)).unwrap();
        let legacy =
            serde_json::to_string_pretty(&legacy_explain_best_path_to_json(&resp)).unwrap();

        assert_eq!(direct, legacy);
        // Route itself has exhaustive exact coverage above; this assertion
        // independently pins every wrapper/candidate field and null branch.
        let mut expected = serde_json::json!({
            "prefix": "203.0.113.0/24", "peer_address": "192.0.2.99", "add_path_send_max": 4,
            "best_route": serde_json::to_value(JsonRouteRef(resp.best_route.as_ref().unwrap())).unwrap(),
            "best_reason": "higher_local_pref", "best_reason_detail": "local_pref 200 > 100",
            "candidates": [
                {"route": serde_json::to_value(JsonRouteRef(resp.candidates[0].route.as_ref().unwrap())).unwrap(),
                 "vs_best_reason": "higher_local_pref", "vs_best_detail": "local_pref 100 < 200",
                 "vs_best_ordering": "worse", "multipath": "none", "advertised_path_id": 2},
                {"route": null, "vs_best_reason": "only_path", "vs_best_detail": "",
                 "vs_best_ordering": "equal", "multipath": "eligible", "advertised_path_id": 0}
            ]
        });
        assert_eq!(
            serde_json::to_value(explain_best_path_to_json(&resp)).unwrap(),
            expected
        );
        let mut scoped = resp;
        scoped.orr_vantage = "10.0.0.1".into();
        expected["orr_vantage"] = "10.0.0.1".into();
        assert_eq!(
            serde_json::to_value(explain_best_path_to_json(&scoped)).unwrap(),
            expected
        );
    }

    #[test]
    fn fib_paginated_json_projection_includes_metadata() {
        let response = ListFibRoutesResponse {
            vrf: None,
            routes: vec![],
            next_page_token: "100".into(),
            total_count: 250,
        };
        assert_eq!(
            serde_json::to_value(fib_route_page_to_json(&response, vec![])).unwrap(),
            serde_json::json!({"routes": [], "next_page_token": "100", "total_count": 250})
        );
    }

    #[test]
    fn paginated_empty_fib_page_uses_page_specific_message() {
        let resp = ListFibRoutesResponse {
            vrf: None,
            routes: vec![],
            next_page_token: String::new(),
            total_count: 250,
        };

        assert_eq!(
            empty_fib_routes_message(&resp, true),
            "No general FIB routes on this page"
        );
        assert_eq!(
            empty_fib_routes_message(&resp, false),
            "No general FIB routes"
        );
    }

    /// Pre-existing `best_route` and per-candidate `route` keys
    /// must emit as `null` when absent — that's the v0.7.0 shape.
    /// This test would fail if `skip_serializing_if = "Option::is_none"`
    /// ever leaks back onto those fields.
    #[test]
    fn json_absent_best_route_emits_null_not_omitted() {
        let resp = crate::proto::ExplainBestPathResponse {
            rank_by_validation: None,
            best_aspa_invalid_hop: None,
            peer_interface: Default::default(),
            prefix: "10.0.0.0".to_string(),
            prefix_length: 24,
            best_route: None,
            candidates: vec![crate::proto::BestPathCandidate {
                aspa_invalid_hop: None,
                route: None,
                vs_best_reason: "higher_local_pref".to_string(),
                vs_best_ordering: "worse".to_string(),
                advertised_path_id: 0,
                vs_best_detail: "local_pref 100 < 200".to_string(),
                multipath: "none".to_string(),
            }],
            peer_address: String::new(),
            add_path_send_max: 0,
            orr_vantage: String::new(),
            best_reason: "higher_local_pref".to_string(),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            route_distinguisher: String::new(),
        };
        let out = explain_best_path_to_json(&resp);
        let v: serde_json::Value = serde_json::to_value(&out).unwrap();
        let obj = v.as_object().unwrap();
        assert!(
            obj.contains_key("best_route"),
            "best_route key must always be present (as null when absent)"
        );
        assert!(
            obj.get("best_route").unwrap().is_null(),
            "absent best_route must serialize to JSON null"
        );
        let cand = obj
            .get("candidates")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(serde_json::Value::as_object)
            .unwrap();
        assert!(
            cand.contains_key("route"),
            "candidate.route must always be present"
        );
        assert!(
            cand.get("route").unwrap().is_null(),
            "absent candidate.route must serialize to JSON null"
        );
    }

    /// Global-view JSON output omits `peer_address` /
    /// `add_path_send_max` (and per-candidate `advertised_path_id`)
    /// so the v0.7.0 JSON shape contract stays intact for clients
    /// that haven't migrated to the peer-scoped form. Peer-scoped
    /// JSON output emits all three.
    #[test]
    fn json_global_view_omits_addpath_keys() {
        let resp = crate::proto::ExplainBestPathResponse {
            rank_by_validation: None,
            best_aspa_invalid_hop: None,
            peer_interface: Default::default(),
            prefix: "10.0.0.0".to_string(),
            prefix_length: 24,
            best_route: None,
            candidates: vec![crate::proto::BestPathCandidate {
                aspa_invalid_hop: None,
                route: None,
                vs_best_reason: "higher_local_pref".to_string(),
                vs_best_ordering: "worse".to_string(),
                advertised_path_id: 0,
                vs_best_detail: "local_pref 100 < 200".to_string(),
                multipath: "none".to_string(),
            }],
            peer_address: String::new(),
            add_path_send_max: 0,
            orr_vantage: String::new(),
            best_reason: "higher_local_pref".to_string(),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            route_distinguisher: String::new(),
        };
        let out = explain_best_path_to_json(&resp);
        let v: serde_json::Value = serde_json::to_value(&out).unwrap();
        let obj = v.as_object().unwrap();
        assert!(
            !obj.contains_key("peer_address"),
            "global view must not expose peer_address"
        );
        assert!(
            !obj.contains_key("add_path_send_max"),
            "global view must not expose add_path_send_max"
        );
        let cand = obj
            .get("candidates")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(serde_json::Value::as_object)
            .unwrap();
        assert!(
            !cand.contains_key("advertised_path_id"),
            "global view must not expose advertised_path_id on candidates"
        );
    }

    #[test]
    fn json_peer_scoped_emits_addpath_keys() {
        let resp = crate::proto::ExplainBestPathResponse {
            rank_by_validation: None,
            best_aspa_invalid_hop: None,
            peer_interface: Default::default(),
            prefix: "10.0.0.0".to_string(),
            prefix_length: 24,
            best_route: None,
            candidates: vec![crate::proto::BestPathCandidate {
                aspa_invalid_hop: None,
                route: None,
                vs_best_reason: "higher_local_pref".to_string(),
                vs_best_ordering: "worse".to_string(),
                advertised_path_id: 2,
                vs_best_detail: "local_pref 100 < 200".to_string(),
                multipath: "none".to_string(),
            }],
            peer_address: "10.0.0.99".to_string(),
            add_path_send_max: 4,
            orr_vantage: "10.0.1.99".to_string(),
            best_reason: "higher_local_pref".to_string(),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            route_distinguisher: String::new(),
        };
        let out = explain_best_path_to_json(&resp);
        let v: serde_json::Value = serde_json::to_value(&out).unwrap();
        assert_eq!(v["peer_address"], "10.0.0.99");
        assert_eq!(v["add_path_send_max"], 4);
        assert_eq!(v["orr_vantage"], "10.0.1.99");
        assert_eq!(v["candidates"][0]["advertised_path_id"], 2);
    }

    /// The tiebreaker-attribution keys (`best_reason`,
    /// `best_reason_detail`, per-candidate `vs_best_detail` and
    /// `multipath`) are emitted unconditionally — global view and
    /// peer-scoped alike — so the JSON key set stays run-stable.
    #[test]
    fn json_emits_tiebreaker_attribution_keys() {
        let resp = crate::proto::ExplainBestPathResponse {
            rank_by_validation: None,
            best_aspa_invalid_hop: None,
            peer_interface: Default::default(),
            prefix: "10.0.0.0".to_string(),
            prefix_length: 24,
            best_route: None,
            candidates: vec![crate::proto::BestPathCandidate {
                aspa_invalid_hop: None,
                route: None,
                vs_best_reason: "higher_local_pref".to_string(),
                vs_best_ordering: "worse".to_string(),
                advertised_path_id: 0,
                vs_best_detail: "local_pref 100 < 200".to_string(),
                multipath: "relax_only".to_string(),
            }],
            peer_address: String::new(),
            add_path_send_max: 0,
            orr_vantage: String::new(),
            best_reason: "higher_local_pref".to_string(),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            route_distinguisher: String::new(),
        };
        let out = explain_best_path_to_json(&resp);
        let v: serde_json::Value = serde_json::to_value(&out).unwrap();
        assert_eq!(v["best_reason"], "higher_local_pref");
        assert_eq!(v["best_reason_detail"], "local_pref 200 > 100");
        assert_eq!(v["candidates"][0]["vs_best_detail"], "local_pref 100 < 200");
        assert_eq!(v["candidates"][0]["multipath"], "relax_only");
    }

    fn no_route_filters() -> RouteFilterOpts {
        RouteFilterOpts {
            vrf: None,
            prefix: None,
            longer: false,
            origin_asn: None,
            community: vec![],
            large_community: vec![],
            rpki_state: None,
            aspa_state: None,
            as_path_contains: None,
            limit: None,
            page_token: None,
        }
    }

    fn mock_route_page(
        prefix: &str,
        next_page_token: &str,
    ) -> rustbgpd_api::proto::ListRoutesResponse {
        rustbgpd_api::proto::ListRoutesResponse {
            selection_release: None,
            routes: vec![rustbgpd_api::proto::Route {
                prefix: prefix.to_string(),
                prefix_length: 24,
                ..Default::default()
            }],
            next_page_token: next_page_token.to_string(),
            total_count: 2,
            page_version: None,
        }
    }

    fn count_filters() -> RouteFilterOpts {
        RouteFilterOpts {
            vrf: None,
            prefix: Some("2001:db8::/32".to_string()),
            longer: true,
            origin_asn: Some(64512),
            community: vec![(64512_u32 << 16) | 100],
            large_community: vec!["64512:1:100".to_string()],
            rpki_state: Some(crate::RouteRpkiState::Invalid),
            aspa_state: Some(crate::RouteAspaState::Unknown),
            as_path_contains: Some(64496),
            limit: None,
            page_token: None,
        }
    }

    fn count_page(total_count: u64) -> rustbgpd_api::proto::ListRoutesResponse {
        rustbgpd_api::proto::ListRoutesResponse {
            selection_release: None,
            routes: vec![rustbgpd_api::proto::Route {
                prefix: "2001:db8::".to_string(),
                prefix_length: 32,
                ..Default::default()
            }],
            // A count client must not follow this deliberately poisoned
            // continuation: `total_count` already covers the query.
            next_page_token: "poison-if-followed".to_string(),
            total_count,
            page_version: None,
        }
    }

    fn assert_count_request(request: &rustbgpd_api::proto::ListRoutesRequest, neighbor: &str) {
        assert!(!request.accept_releasing);
        assert_eq!(request.neighbor_address, neighbor);
        assert_eq!(request.afi_safi, AddressFamily::Ipv6Unicast as i32);
        assert_eq!(request.page_size, 1);
        assert!(request.page_token.is_empty());
        assert_eq!(request.prefix_filter, "2001:db8::");
        assert_eq!(request.prefix_filter_length, 32);
        assert!(request.longer_prefixes);
        assert_eq!(request.origin_asn, 64512);
        assert_eq!(request.community_filter, vec![(64512_u32 << 16) | 100]);
        assert_eq!(request.large_community_filter, vec!["64512:1:100"]);
        assert_eq!(
            request.rpki_validation,
            crate::proto::RouteOriginValidation::Invalid as i32
        );
        assert_eq!(
            request.aspa_validation,
            crate::proto::RouteAspaValidation::Unknown as i32
        );
        assert_eq!(request.as_path_contains, Some(64496));
    }

    /// Load-bearing output proof: changing the human label, JSON key, or
    /// dropping a zero count makes these exact assertions red.
    #[test]
    fn route_count_output_is_exact_for_zero_and_nonzero_totals() {
        assert_eq!(route_count_message(0), "Total matching routes: 0");
        assert_eq!(route_count_message(27), "Total matching routes: 27");
        assert_eq!(route_count_json(0), serde_json::json!({ "total_count": 0 }));
        assert_eq!(
            route_count_json(27),
            serde_json::json!({ "total_count": 27 })
        );
    }

    /// Load-bearing response proof: replacing the backend total with the
    /// returned row count (one) or following the poison continuation makes
    /// the value/call-count assertions red.
    #[tokio::test]
    async fn route_count_uses_backend_total_not_returned_row_count() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .list_route_pages
            .lock()
            .await
            .push(count_page(73));
        server
            .state
            .list_route_pages
            .lock()
            .await
            .push(count_page(999));
        let connection = connect(&server.addr, None).await.unwrap();
        let mut client =
            RibServiceClient::with_interceptor(connection.channel(), connection.interceptor());

        let total = fetch_route_count(
            &mut client,
            &RouteListRpc::Best,
            make_route_request(
                None,
                Some(AddressFamily::Ipv6Unicast as i32),
                &count_filters(),
            )
            .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(total, 73);
        assert_eq!(
            server
                .state
                .list_best_route_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let remaining = server.state.list_route_pages.lock().await;
        assert_eq!(remaining.len(), 1, "poison continuation was consumed");
        assert_eq!(remaining[0].total_count, 999);
    }

    /// Load-bearing transport proof: selecting the wrong RPC, requesting
    /// more than one row, dropping any filter/scope, or following the poison
    /// continuation changes a counter/request assertion and makes this red.
    #[tokio::test]
    async fn count_uses_one_view_correct_filtered_rpc_for_each_route_view() {
        let server = spawn_mock_server(None).await;
        {
            let mut pages = server.state.list_route_pages.lock().await;
            pages.push(count_page(11));
            pages.push(count_page(22));
            pages.push(count_page(33));
        }
        let family = Some(AddressFamily::Ipv6Unicast as i32);
        let filters = count_filters();

        count_best(
            connect(&server.addr, None).await.unwrap(),
            family,
            &filters,
            false,
        )
        .await
        .unwrap();
        count_received(
            connect(&server.addr, None).await.unwrap(),
            "fe80::1%eth0",
            family,
            &filters,
            true,
        )
        .await
        .unwrap();
        count_advertised(
            connect(&server.addr, None).await.unwrap(),
            "fe80::2%eth1",
            family,
            &filters,
            false,
        )
        .await
        .unwrap();

        assert_eq!(
            server
                .state
                .list_best_route_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            server
                .state
                .list_received_route_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            server
                .state
                .list_advertised_route_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 3, "exactly one request per view");
        assert_count_request(&requests[0], "");
        assert_count_request(&requests[1], "fe80::1%eth0");
        assert_count_request(&requests[2], "fe80::2%eth1");
    }

    #[tokio::test]
    async fn scoped_route_lists_and_rejected_query_send_scoped_addresses() {
        let server = spawn_mock_server(None).await;
        let filters = no_route_filters();

        received(
            connect(&server.addr, None).await.unwrap(),
            "fe80::1%eth0",
            None,
            &filters,
            false,
            true,
            pager::PagerMode::Never,
        )
        .await
        .unwrap();
        advertised(
            connect(&server.addr, None).await.unwrap(),
            "fe80::2%eth1",
            None,
            &filters,
            false,
            true,
            pager::PagerMode::Never,
        )
        .await
        .unwrap();
        rejected(
            connect(&server.addr, None).await.unwrap(),
            "fe80::3%eth2",
            true,
        )
        .await
        .unwrap();

        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].neighbor_address, "fe80::1%eth0");
        assert_eq!(requests[1].neighbor_address, "fe80::2%eth1");
        drop(requests);
        let rejected = server
            .state
            .last_list_rejected
            .lock()
            .await
            .clone()
            .expect("rejected-route request captured");
        assert_eq!(rejected.peer_address, "fe80::3%eth2");
    }

    #[tokio::test]
    async fn rejected_note_looks_up_the_scoped_peer() {
        use rustbgpd_api::proto::{NeighborConfig, NeighborState};

        let server = spawn_mock_server(None).await;
        *server.state.neighbor_state_response.lock().await = Some(NeighborState {
            config: Some(NeighborConfig {
                address: "fe80::1".into(),
                interface: "eth0".into(),
                ..Default::default()
            }),
            rejected_routes_retained: Some(3),
            ..Default::default()
        });
        let connection = connect(&server.addr, None).await.unwrap();
        let note = rejected_note(connection, "fe80::1%eth0").await.unwrap();
        assert!(note.contains("rbgp rib received fe80::1%eth0 --rejected"));
        let lookup = server
            .state
            .last_get_neighbor_state
            .lock()
            .await
            .take()
            .unwrap();
        assert_eq!(lookup.address, "fe80::1");
        assert_eq!(lookup.interface, "eth0");
    }

    /// `rbgp rib received` follows `next_page_token` until the listing
    /// completes — no silent truncation at the server's page size.
    #[tokio::test]
    async fn received_paginates_transparently() {
        let server = spawn_mock_server(None).await;
        {
            let mut pages = server.state.list_route_pages.lock().await;
            pages.push(mock_route_page("10.0.0.0", "10.0.0.0/24|192.0.2.1|0"));
            pages.push(mock_route_page("10.0.1.0", ""));
        }

        let connection = connect(&server.addr, None).await.unwrap();
        received(
            connection,
            "fe80::1%eth0",
            None,
            &no_route_filters(),
            false,
            false,
            pager::PagerMode::Never,
        )
        .await
        .unwrap();

        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 2, "one RPC per page");
        assert!(requests[0].page_token.is_empty());
        assert_eq!(requests[0].neighbor_address, "fe80::1%eth0");
        assert!(requests[0].page_size > 0, "CLI requests bounded pages");
        assert_eq!(requests[1].page_token, "10.0.0.0/24|192.0.2.1|0");
    }

    /// A bounded listing never follows a continuation token. This is the
    /// live-table escape hatch: one server-fenced page with explicit
    /// completeness, rather than a torn multi-page snapshot.
    #[tokio::test]
    async fn received_limit_stops_after_one_page() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .list_route_pages
            .lock()
            .await
            .push(mock_route_page("10.0.0.0", "poison-if-followed"));
        let mut filters = no_route_filters();
        filters.limit = Some(1);

        received(
            connect(&server.addr, None).await.unwrap(),
            "192.0.2.1",
            None,
            &filters,
            false,
            true,
            pager::PagerMode::Never,
        )
        .await
        .unwrap();

        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 1, "bounded query must issue one RPC");
        assert_eq!(requests[0].page_size, 1);
        assert!(requests[0].page_token.is_empty());
    }

    #[tokio::test]
    async fn bounded_listing_marks_an_empty_releasing_family() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .list_route_pages
            .lock()
            .await
            .push(rustbgpd_api::proto::ListRoutesResponse {
                selection_release: Some(rustbgpd_api::proto::SelectionReleaseState {
                    releasing_families: vec![
                        rustbgpd_api::proto::AddressFamily::Ipv6Unicast as i32,
                    ],
                }),
                ..Default::default()
            });
        let mut client = connect(&server.addr, None)
            .await
            .unwrap()
            .rib_listing_client();
        let listing = fetch_route_listing(
            &mut client,
            &RouteListRpc::Best,
            ListRoutesRequest::default(),
            Some(1),
        )
        .await
        .unwrap();
        assert!(server.state.list_route_requests.lock().await[0].accept_releasing);
        assert_eq!(
            listing.releasing_families.as_deref(),
            Some(["ipv6_unicast"].as_slice())
        );
        assert_eq!(
            render_human_route_listing(&listing, false),
            "No matching routes.\nSelection releasing: ipv6_unicast\n"
        );
        let page = serde_json::to_value(JsonBoundedRoutes::from(&listing)).unwrap();
        assert_eq!(
            page["releasing_families"],
            serde_json::json!(["ipv6_unicast"])
        );
        assert_eq!(page["complete"], true);
    }

    #[test]
    fn empty_continuation_reports_matches_before_cursor() {
        let listing = RouteListing {
            releasing_families: Some(vec![]),
            routes: vec![],
            total_count: 1,
            next_page_token: String::new(),
            continued: true,
            limit: Some(1),
        };
        let text = render_human_route_listing(&listing, false);
        assert!(
            text.contains("No further") && text.contains("Total matching rows: 1"),
            "{text}"
        );
    }

    /// `--limit` + `--page-token` round trip: the first page prints the
    /// server's continuation, and passing it back resumes from it.
    #[tokio::test]
    async fn bounded_listing_round_trips_the_page_token() {
        let server = spawn_mock_server(None).await;
        server.state.list_route_pages.lock().await.extend([
            mock_route_page("10.0.0.0", "opaque-2"),
            mock_route_page("10.0.1.0", ""),
        ]);
        let connection = connect(&server.addr, None).await.unwrap();
        let mut client =
            RibServiceClient::with_interceptor(connection.channel(), connection.interceptor());
        let mut filters = no_route_filters();
        filters.limit = Some(1);

        let first = fetch_route_listing(
            &mut client,
            &RouteListRpc::Best,
            make_route_request(None, None, &filters).unwrap(),
            filters.limit,
        )
        .await
        .unwrap();
        assert_eq!(first.next_page_token, "opaque-2");
        assert!(render_human_route_listing(&first, false).ends_with(
            "Showing first 1 of 2 matching routes (--limit 1).\nNext page token: opaque-2\n"
        ));

        filters.page_token = Some(first.next_page_token);
        let second = fetch_route_listing(
            &mut client,
            &RouteListRpc::Best,
            make_route_request(None, None, &filters).unwrap(),
            filters.limit,
        )
        .await
        .unwrap();
        assert!(second.next_page_token.is_empty());
        assert!(
            render_human_route_listing(&second, false)
                .ends_with("Showing the last 1 of 2 matching routes.\n")
        );

        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 2);
        assert!(requests[0].page_token.is_empty());
        assert_eq!(requests[1].page_token, "opaque-2");
        assert!(requests.iter().all(|request| request.page_size == 1));
    }

    #[test]
    fn bounded_route_json_exposes_completeness() {
        let listing = RouteListing {
            releasing_families: None,
            routes: vec![crate::proto::Route {
                prefix: "10.0.0.0".to_string(),
                prefix_length: 24,
                ..Default::default()
            }],
            total_count: 42,
            next_page_token: "opaque-next".to_string(),
            continued: false,
            limit: Some(1),
        };
        assert!(render_human_route_listing(&listing, false).contains("release status unavailable"));
        let value = serde_json::to_value(JsonBoundedRoutes::from(&listing)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "returned_count": 1, "total_count": 42, "complete": false,
                "next_page_token": "opaque-next",
                "routes": [serde_json::to_value(JsonRouteRef(&listing.routes[0])).unwrap()]
            })
        );
    }

    #[test]
    fn bounded_human_listing_keeps_table_then_footer_bytes() {
        let listing = RouteListing {
            releasing_families: Some(Vec::new()),
            routes: vec![crate::proto::Route {
                prefix: "10.0.0.0".to_string(),
                prefix_length: 24,
                ..Default::default()
            }],
            total_count: 42,
            next_page_token: "opaque-next".to_string(),
            continued: false,
            limit: Some(1),
        };
        let page = serde_json::to_value(JsonBoundedRoutes::from(&listing)).unwrap();
        assert_eq!(page["releasing_families"], serde_json::json!([]));
        let table = output::render_route_table_text(&listing.routes, false);
        assert_eq!(
            render_human_route_listing(&listing, false),
            format!(
                "{table}Showing first 1 of 42 matching routes (--limit 1).\n\
                 Next page token: opaque-next\n"
            )
        );
    }

    /// `rbgp best` stops after a single page when the server reports
    /// the listing complete (empty `next_page_token`).
    #[tokio::test]
    async fn best_stops_on_final_page() {
        let server = spawn_mock_server(None).await;
        {
            let mut pages = server.state.list_route_pages.lock().await;
            pages.push(mock_route_page("10.0.0.0", ""));
        }

        let connection = connect(&server.addr, None).await.unwrap();
        best(
            connection,
            None,
            &no_route_filters(),
            false,
            false,
            pager::PagerMode::Never,
        )
        .await
        .unwrap();

        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].accept_releasing);
    }

    #[test]
    fn make_route_request_maps_every_rpki_and_aspa_filter_state() {
        let mut filters = no_route_filters();
        filters.rpki_state = Some(crate::RouteRpkiState::Valid);
        filters.aspa_state = Some(crate::RouteAspaState::Valid);
        let request = make_route_request(None, None, &filters).unwrap();
        assert_eq!(
            request.rpki_validation,
            crate::proto::RouteOriginValidation::Valid as i32
        );
        assert_eq!(
            request.aspa_validation,
            crate::proto::RouteAspaValidation::Valid as i32
        );
        filters.rpki_state = Some(crate::RouteRpkiState::NotFound);
        filters.aspa_state = Some(crate::RouteAspaState::Invalid);
        let request = make_route_request(None, None, &filters).unwrap();
        assert_eq!(
            request.rpki_validation,
            crate::proto::RouteOriginValidation::NotFound as i32
        );
        assert_eq!(
            request.aspa_validation,
            crate::proto::RouteAspaValidation::Invalid as i32
        );
    }

    #[test]
    fn scope_explain_advertised_scopes_orr_candidates() {
        let mut response = crate::proto::ExplainAdvertisedRouteResponse {
            peer_address: "fe80::1".into(),
            peer_interface: "eth0".into(),
            route_peer_address: "fe80::2".into(),
            route_peer_interface: "eth1".into(),
            source: Some(crate::proto::RouteSourceIdentity {
                peer_address: "fe80::3".into(),
                peer_interface: "eth2".into(),
                path_id: 4,
            }),
            orr_candidates: vec![crate::proto::OrrExplainCandidate {
                peer_address: "fe80::4".into(),
                peer_interface: "eth3".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        scope_explain_advertised(&mut response);
        assert_eq!(response.peer_address, "fe80::1%eth0");
        assert_eq!(response.route_peer_address, "fe80::2%eth1");
        assert_eq!(
            response.source.as_ref().unwrap().peer_address,
            "fe80::3%eth2"
        );
        assert_eq!(response.orr_candidates[0].peer_address, "fe80::4%eth3");
    }

    #[test]
    fn parse_fib_state_covers_all_labels_and_rejects_unknown() {
        for (name, state) in [
            ("installed", FibRouteState::Installed),
            ("rejected", FibRouteState::Rejected),
            ("failed", FibRouteState::Failed),
            ("unresolved", FibRouteState::Unresolved),
        ] {
            assert_eq!(parse_fib_state(name).unwrap(), state as i32);
        }
        let error = parse_fib_state("bogus").unwrap_err();
        assert!(
            error.to_string().contains("unsupported FIB route state"),
            "{error}"
        );
    }

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FailOnRowWriter {
        newlines: usize,
    }

    impl Write for FailOnRowWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.newlines >= 2 {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            self.newlines += bytes.iter().filter(|&&byte| byte == b'\n').count();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn pre_policy_and_rejected_tables_propagate_write_errors() {
        assert!(write_pre_policy_header(&mut FailingWriter).is_err());
        assert!(
            write_pre_policy_rows(
                &mut FailingWriter,
                &[crate::proto::PrePolicyRoute {
                    accepted: true,
                    route: Some(crate::proto::Route {
                        prefix: "10.0.0.0".into(),
                        prefix_length: 24,
                        ..Default::default()
                    }),
                }]
            )
            .is_err()
        );
        let response = ListRejectedRoutesResponse {
            routes: vec![crate::proto::RejectedRoute::default()],
            ..Default::default()
        };
        assert!(write_rejected_routes_table(&mut FailingWriter, &response).is_err());
        let mut writer = FailOnRowWriter { newlines: 0 };
        assert!(write_rejected_routes_table(&mut writer, &response).is_err());
        assert_eq!(writer.newlines, 2);
    }

    #[tokio::test]
    async fn rejected_note_ignores_a_failed_neighbor_lookup() {
        let server = spawn_mock_server(Some("required-token")).await;
        let connection = connect(&server.addr, None).await.unwrap();
        assert!(rejected_note(connection, "10.0.0.2").await.is_none());
        assert!(server.state.last_get_neighbor_state.lock().await.is_none());
    }

    #[test]
    fn export_gate_lines_render_stop_reasons() {
        // Non-policy stops show the gate column and never the validation labels.
        for (gate, detail, expected) in [
            (
                "rs_control",
                "route-server control stop",
                "  [STOP] rs_control     route-server control stop",
            ),
            ("orf", "filtered", "  [STOP] orf            filtered"),
            (
                "outbound_prefix_limit",
                "limit reached",
                "  [STOP] outbound_prefix_limit limit reached",
            ),
            ("llgr", "stale", "  [STOP] llgr           stale"),
        ] {
            let step = crate::proto::ExportGateStep {
                gate: gate.into(),
                code: "any_stop".into(),
                verdict: ExportGateVerdict::Stop as i32,
                detail: detail.into(),
            };
            let labels = ["rpki_invalid".to_string()];
            assert_eq!(export_gate_line(&step, &labels, &[]), expected);
        }

        let step = crate::proto::ExportGateStep {
            gate: "export_policy".into(),
            code: "policy_denied".into(),
            verdict: ExportGateVerdict::Stop as i32,
            detail: "export policy denied this route".into(),
        };
        let statements = [crate::proto::ImportExplainStatementStep {
            action: "deny".into(),
            policy_name: "edge-out".into(),
            ..Default::default()
        }];
        assert_eq!(
            export_gate_line(&step, &[], &statements),
            "  [STOP] export_policy  export policy denied this route; for a TOML policy, `rbgp policy get edge-out` lists its statements"
        );
    }

    #[test]
    fn family_human_listings_mark_stale_rows_only_when_any_is_stale() {
        owo_colors::set_override(false);
        let bgpls = |stale, llgr_stale| BgpLsRouteEntry {
            family: "linkstate".into(),
            nlri_type: 1,
            nlri_type_name: "node".into(),
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.9".into(),
            payload: vec![0xab],
            stale,
            llgr_stale,
            ..Default::default()
        };
        let vpn = |stale, llgr_stale| VpnRouteEntry {
            route_distinguisher_str: "65000:100".into(),
            prefix: "10.0.0.0/24".into(),
            labels: vec![16],
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.9".into(),
            extended_communities: vec!["RT:65000:100".into()],
            stale,
            llgr_stale,
            ..Default::default()
        };
        let labeled = |stale, llgr_stale| LabeledRouteEntry {
            prefix: "10.0.0.0/24".into(),
            labels: vec![16],
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.9".into(),
            stale,
            llgr_stale,
            ..Default::default()
        };
        let rtc = |stale, llgr_stale| RtcRouteEntry {
            origin_as: 65001,
            route_target: "RT:65000:100".into(),
            prefix_len: 96,
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.9".into(),
            stale,
            llgr_stale,
            ..Default::default()
        };
        let cases = [
            (
                "Family",
                "linkstate",
                render_bgpls_routes(&[bgpls(false, false)]),
                render_bgpls_routes(&[bgpls(false, false), bgpls(true, false), bgpls(true, true)]),
            ),
            (
                "RD",
                "65000:100",
                render_vpn_routes(&[vpn(false, false)]),
                render_vpn_routes(&[vpn(false, false), vpn(true, false), vpn(true, true)]),
            ),
            (
                "Prefix",
                "10.0.0.0/24",
                render_labeled_routes(&[labeled(false, false)]),
                render_labeled_routes(&[
                    labeled(false, false),
                    labeled(true, false),
                    labeled(true, true),
                ]),
            ),
            (
                "Origin-AS",
                "65001",
                render_rtc_routes(&[rtc(false, false)]),
                render_rtc_routes(&[rtc(false, false), rtc(true, false), rtc(true, true)]),
            ),
        ];
        for (header, first_field, fresh, stale) in cases {
            let fresh_lines: Vec<_> = fresh.lines().collect();
            assert!(fresh_lines[0].starts_with(header), "{fresh_lines:?}");
            assert!(fresh_lines[2].starts_with(first_field), "{fresh_lines:?}");
            assert!(!fresh_lines[0].starts_with("  "), "{fresh_lines:?}");
            let stale_lines: Vec<_> = stale.lines().collect();
            assert!(
                stale_lines[0].starts_with(&format!("  {header}")),
                "{stale_lines:?}"
            );
            assert!(stale_lines[1].starts_with("  -"), "{stale_lines:?}");
            assert!(
                stale_lines[2].starts_with(&format!("  {first_field}")),
                "{stale_lines:?}"
            );
            assert!(
                stale_lines[3].starts_with(&format!("S {first_field}")),
                "{stale_lines:?}"
            );
            assert!(
                stale_lines[4].starts_with(&format!("L {first_field}")),
                "{stale_lines:?}"
            );
        }

        let mut sid = vpn(false, false);
        sid.prefix_sid = Some(Default::default());
        let fresh = render_vpn_routes(std::slice::from_ref(&sid));
        let continuation = fresh.lines().nth(3).expect("prefix_sid line");
        assert!(continuation.starts_with("  ") && !continuation.starts_with("    "));
        sid.stale = true;
        let stale = render_vpn_routes(std::slice::from_ref(&sid));
        let continuation = stale.lines().nth(3).expect("prefix_sid line");
        assert!(continuation.starts_with("    "), "{continuation:?}");
    }
}
