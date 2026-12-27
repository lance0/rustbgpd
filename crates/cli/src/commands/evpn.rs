use crate::commands::neighbor::{
    bare_ip_rpc_address, restore_matching_scoped_address, scope_address, scope_row_source,
};
use crate::commands::rib::{ROUTE_PAGE_SIZE, check_page_token};
use crate::connection::{Connection, MUTATION_RPC_TIMEOUT, mutation_rpc, read_rpc};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::evpn_service_client::EvpnServiceClient;
use crate::proto::injection_service_client::InjectionServiceClient;
use crate::proto::{
    AddEvpnRouteRequest, ClearDuplicateMacQuarantineRequest, DeleteEvpnRouteRequest,
    EthernetSegmentState, EvpnInstanceReadinessState, EvpnInstanceState, EvpnRuntimeLifecycle,
    EvpnRuntimeMutationState, EvpnRuntimeState, GetEvpnRuntimeRequest, GetIpVrfRequest,
    IpVrfReadinessState, IpVrfState, ListBestEvpnRoutesRequest, ListDuplicateMacQuarantinesRequest,
    ListEthernetSegmentsRequest, ListEthernetSegmentsResponse, ListEvpnInstancesRequest,
    ListEvpnNexthopsRequest, ListIpVrfsRequest, ListManagedNetdevsRequest, ManagedNetdevClass,
    ManagedNetdevLifecycleState, ManagedNetdevState, MetricsRequest,
    SetEthernetSegmentDrainRequest,
};
use std::collections::HashSet;

const EVPN_DIAGNOSE_METRIC_PREFIXES: &[&str] = &[
    "evpn_local_originations_total",
    "evpn_local_origination_errors_total",
    "evpn_local_observations_dropped_total",
    "evpn_duplicate_mac_moves_total",
    "evpn_duplicate_mac_first_move_timestamp_seconds",
    "evpn_current_apply_failures",
];

fn route_type_label(t: u32) -> &'static str {
    match t {
        1 => "ead",
        2 => "mac-ip",
        3 => "imet",
        4 => "es",
        5 => "ip-prefix",
        6 => "smet",
        _ => "unknown",
    }
}

pub async fn list_best_page(
    connection: Connection,
    mut request: crate::proto::ListBestEvpnRoutesRequest,
    json: bool,
) -> Result<(), CliError> {
    let peer = (!request.source_peer_filter.is_empty()).then(|| request.source_peer_filter.clone());
    if let Some(peer) = &peer {
        validate_peer_view(peer, None)?;
    }
    request.source_peer_filter = peer.as_deref().unwrap_or_default().to_string();
    let mut client = connection.rib_listing_client();
    let mut response = read_rpc("ListBestEvpnRoutes", client.list_best_evpn_routes(request))
        .await?
        .into_inner();
    scope_routes(&mut response.routes, peer.as_deref());
    if json {
        output::print_json_pretty(&serde_json::json!({
            "view": "best", "neighbor": peer, "routes": JsonEvpnRoutes(&response.routes),
            "total_count": response.total_count, "next_page_token": response.next_page_token,
            "page_version": response.page_version.as_ref().map(|v| serde_json::json!({"epoch": v.epoch, "generation": v.generation})),
        }))?;
    } else {
        print_routes(&response.routes, false)?;
        outln!("Total matching rows: {}", response.total_count)?;
        if !response.next_page_token.is_empty() {
            outln!("Next page token: {}", response.next_page_token)?;
        }
    }
    Ok(())
}

/// Plain best listing: every bounded page, in the daemon's key order.
pub async fn list(
    connection: Connection,
    route_type: Option<u32>,
    peer: Option<String>,
    rd: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let mut request = ListBestEvpnRoutesRequest {
        route_type_filter: route_type.unwrap_or(0),
        source_peer_filter: peer.clone().unwrap_or_default(),
        rd_filter: rd.unwrap_or_default(),
        page_size: ROUTE_PAGE_SIZE,
        ..Default::default()
    };
    let mut client = connection.rib_listing_client();
    let mut routes = Vec::new();
    let mut seen_tokens = HashSet::new();
    // Walk every page; a failed page stops the walk without retrying its token.
    loop {
        let page = read_rpc(
            "ListBestEvpnRoutes",
            client.list_best_evpn_routes(request.clone()),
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
    scope_routes(&mut routes, peer.as_deref());

    print_routes(&routes, json)
}

/// Render each row's source neighbor in scoped form. An older daemon reports
/// no interface; there only `source`, the neighbor the rows were requested
/// from, can name one.
fn scope_routes<'a>(
    routes: impl IntoIterator<Item = &'a mut crate::proto::EvpnRouteEntry>,
    source: Option<&str>,
) {
    for route in routes {
        scope_row_source(&mut route.peer_address, &route.peer_interface, source);
    }
}

#[cfg(test)]
thread_local! {
    static PROJECTED_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct JsonEvpnRoutes<'a>(&'a [crate::proto::EvpnRouteEntry]);

impl serde::Serialize for JsonEvpnRoutes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The full listing already owns the decoded routes. Project one row at a time.
        serializer.collect_seq(self.0.iter().map(route_to_json))
    }
}

fn route_to_json(r: &crate::proto::EvpnRouteEntry) -> serde_json::Value {
    #[cfg(test)]
    PROJECTED_ROWS.set(PROJECTED_ROWS.get() + 1);
    let mut row = serde_json::json!({
        "route_type": r.route_type,
        "route_type_name": route_type_label(r.route_type),
        "rd": r.rd,
        "esi": r.esi,
        "ethernet_tag": r.ethernet_tag,
        "mac": r.mac,
        "ip": r.ip,
        "prefix": r.prefix,
        "gateway": r.gateway,
        "label": r.label,
        "label2": r.label2,
        "tunnel_type": r.tunnel_type,
        "next_hop": r.next_hop,
        "peer_address": r.peer_address,
        "as_path": r.as_path,
        "communities": r
            .communities
            .iter()
            .map(|c| output::format_community(*c))
            .collect::<Vec<_>>(),
        "extended_communities": rustbgpctl::extcomm::strings(&r.extended_communities),
    });
    if let Some(view) = &r.prefix_sid {
        row["prefix_sid"] = output::prefix_sid_json(view);
    }
    if let Some(view) = &r.smet {
        row["smet"] = smet_json(view);
    }
    if r.stale {
        row["stale"] = serde_json::json!(true);
    }
    if r.llgr_stale {
        row["llgr_stale"] = serde_json::json!(true);
    }
    row
}

fn print_routes(routes: &[crate::proto::EvpnRouteEntry], json: bool) -> Result<(), CliError> {
    if json {
        output::print_json_pretty(&JsonEvpnRoutes(routes))?;
    } else if routes.is_empty() {
        outln!("No EVPN routes")?;
    } else {
        // Two distinct concepts both spell "tag" in EVPN-land: the
        // route-type label (RFC 7432 §7) is `mac-ip` / `imet` / etc.,
        // and `ethernet_tag` is the EVI/bridge-domain identifier
        // pushed into `detail` as `tag=N`. Use `route_label` for the
        // local variable so the bracket prefix and the `tag=` field
        // don't both render via something named `tag` in the same
        // function — the operator-facing column header `tag=N`
        // matches FRR / Cisco convention and stays untouched.
        // GR/LLGR stale marker ("S" = RFC 4724 GR stale, "L" = RFC 9494 LLGR
        // stale), prepended only when at least one route carries a flag so the
        // everyday output stays unchanged.
        let any_stale = routes.iter().any(|r| r.stale || r.llgr_stale);
        for r in routes {
            let route_label = route_type_label(r.route_type);
            let mut detail = Vec::new();
            detail.push(format!("rd={}", r.rd));
            if !r.esi.is_empty() {
                detail.push(format!("esi={}", r.esi));
            }
            if !r.ethernet_tag.is_empty() {
                detail.push(format!("tag={}", r.ethernet_tag));
            }
            if !r.mac.is_empty() {
                detail.push(format!("mac={}", r.mac));
            }
            if !r.ip.is_empty() {
                detail.push(format!("ip={}", r.ip));
            }
            if !r.prefix.is_empty() {
                detail.push(format!("prefix={}", r.prefix));
            }
            if !r.gateway.is_empty() {
                detail.push(format!("gw={}", r.gateway));
            }
            if let Some(view) = &r.smet {
                detail.push(smet_summary(view));
            }
            if r.label != 0 {
                detail.push(format!("label={}", r.label));
            }
            if r.label2 != 0 {
                detail.push(format!("label2={}", r.label2));
            }
            if r.tunnel_type == 8 {
                detail.push("encap=vxlan".to_string());
            } else if r.tunnel_type != 0 {
                detail.push(format!("encap-type={}", r.tunnel_type));
            }
            let stale_prefix = if any_stale {
                format!("{} ", output::format_stale_marker(r.stale, r.llgr_stale))
            } else {
                String::new()
            };
            outln!(
                "{stale_prefix}[{route_label}] {} via {} from {}",
                detail.join(" "),
                r.next_hop,
                r.peer_address,
            )?;
            if let Some(view) = &r.prefix_sid {
                outln!("  {}", output::prefix_sid_summary(view))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_peer_view(peer: &str, rd: Option<&str>) -> Result<(), CliError> {
    bare_ip_rpc_address(peer)
        .parse::<std::net::IpAddr>()
        .map_err(|_| {
            CliError::Argument(
                "EVPN peer must be an IP address; an IPv6 link-local address needs its interface, as fe80::1%eth0".into(),
            )
        })?;
    if let Some(rd) = rd {
        parse_rd(rd).map_err(CliError::Argument)?;
    }
    Ok(())
}

pub async fn list_peer(
    connection: Connection,
    received: bool,
    mut request: crate::proto::ListPeerEvpnRoutesRequest,
    json: bool,
) -> Result<(), CliError> {
    let filters_requested = !request.mac_filter.is_empty()
        || !request.esi_filter.is_empty()
        || request.vni_filter.is_some();
    let peer = request.neighbor_address.clone();
    validate_peer_view(&peer, None)?;
    if !request.rd_filter.is_empty() {
        request.rd_filter = parse_page_rd(&request.rd_filter).map_err(CliError::Argument)?;
    }
    let mut client = connection.rib_listing_client();
    let response = if received {
        read_rpc(
            "ListReceivedEvpnRoutes",
            client.list_received_evpn_routes(request),
        )
        .await?
    } else {
        read_rpc(
            "ListAdvertisedEvpnRoutes",
            client.list_advertised_evpn_routes(request),
        )
        .await?
    };
    if filters_requested
        && response
            .metadata()
            .get("x-rustbgpd-evpn-peer-filters")
            .and_then(|value| value.to_str().ok())
            != Some("mac,esi,vni")
    {
        return Err(CliError::Rpc(
            "daemon does not acknowledge EVPN peer filters; upgrade it before using --mac, --esi or --vni".into(),
        ));
    }
    let mut response = response.into_inner();
    scope_routes(&mut response.routes, received.then_some(peer.as_str()));
    if json {
        output::print_json_pretty(&peer_page_to_json(&response, &peer, received))?;
    } else {
        if received {
            outln!("Accepted post-policy EVPN routes from {peer}")?;
        } else {
            outln!("Committed EVPN routes advertised to {peer}")?;
        }
        print_routes(&response.routes, false)?;
        outln!("Total matching rows: {}", response.total_count)?;
        if !response.next_page_token.is_empty() {
            outln!("Next page token: {}", response.next_page_token)?;
        }
    }
    Ok(())
}

fn peer_page_to_json(
    response: &crate::proto::ListPeerEvpnRoutesResponse,
    peer: &str,
    received: bool,
) -> serde_json::Value {
    serde_json::json!({
        "view": if received { "received" } else { "advertised" },
        "neighbor": peer,
        "routes": JsonEvpnRoutes(&response.routes),
        "next_page_token": response.next_page_token,
        "total_count": response.total_count,
        "page_version": response.page_version.as_ref().map(|version| serde_json::json!({
            "epoch": version.epoch.to_string(),
            "generation": version.generation,
        })),
    })
}

pub(crate) fn parse_rd(value: &str) -> Result<String, String> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex.len() != 16 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("raw RD requires 0x followed by exactly 16 hexadecimal digits".into());
        }
        return Ok(value.to_ascii_lowercase());
    }
    value
        .parse::<rustbgpd_wire::RouteDistinguisher>()
        .map(|rd| rd.to_string())
        .map_err(|err| format!("invalid EVPN RD: {err}"))
}

pub(crate) fn parse_page_rd(value: &str) -> Result<String, String> {
    parse_rd(value)
}

pub(crate) fn parse_smet_address(value: &str) -> Result<crate::proto::EvpnSmetAddress, String> {
    use crate::proto::evpn_smet_address::Address;
    let address = if value == "*" {
        Address::Wildcard(true)
    } else {
        Address::Ip(
            value
                .parse::<std::net::IpAddr>()
                .map_err(|error| format!("invalid SMET address: {error}"))?
                .to_string(),
        )
    };
    Ok(crate::proto::EvpnSmetAddress {
        address: Some(address),
    })
}

fn smet_address_text(address: Option<&crate::proto::EvpnSmetAddress>) -> &str {
    match address.and_then(|address| address.address.as_ref()) {
        Some(crate::proto::evpn_smet_address::Address::Wildcard(true)) => "*",
        Some(crate::proto::evpn_smet_address::Address::Ip(ip)) => ip,
        _ => "unknown",
    }
}

pub(crate) fn smet_json(view: &crate::proto::EvpnSmetView) -> serde_json::Value {
    serde_json::json!({
        "source": smet_address_text(view.source.as_ref()),
        "group": smet_address_text(view.group.as_ref()),
        "originator_ip": view.originator_ip,
        "flags": view.flags,
    })
}

pub(crate) fn smet_summary(view: &crate::proto::EvpnSmetView) -> String {
    format!(
        "source={} group={} originator_ip={} flags=0x{:02x}",
        smet_address_text(view.source.as_ref()),
        smet_address_text(view.group.as_ref()),
        view.originator_ip,
        view.flags
    )
}

fn parse_hex_octets(value: &str, length: usize) -> Result<String, String> {
    let octets: Vec<_> = value.split(':').collect();
    if octets.len() != length
        || octets
            .iter()
            .any(|octet| octet.len() != 2 || !octet.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(format!(
            "expected {length} colon-separated hexadecimal octets"
        ));
    }
    Ok(value.to_ascii_lowercase())
}

pub(crate) fn parse_mac(value: &str) -> Result<String, String> {
    parse_hex_octets(value, 6)
}

pub(crate) fn parse_esi(value: &str) -> Result<String, String> {
    parse_hex_octets(value, 10)
}

pub(crate) fn parse_argument_esi(value: &str) -> Result<String, String> {
    let esi = parse_esi(value)?;
    if esi == "00:00:00:00:00:00:00:00:00:00" {
        return Err("SRv6 Argument companion ESI must be nonzero".into());
    }
    Ok(esi)
}

pub(crate) fn parse_exact_prefix(value: &str) -> Result<String, String> {
    if !value.contains('/') {
        return Err("exact prefix must include a CIDR length".into());
    }
    let (ip, length) = output::parse_prefix_addr(value)?;
    let host_bits = match ip {
        std::net::IpAddr::V4(ip) => u32::from(ip).checked_shl(length).unwrap_or(0) != 0,
        std::net::IpAddr::V6(ip) => u128::from(ip).checked_shl(length).unwrap_or(0) != 0,
    };
    if host_bits {
        return Err("exact prefix must have zero host bits".into());
    }
    Ok(format!("{ip}/{length}"))
}

fn selector_to_json(key: &crate::proto::EvpnRouteSelector) -> serde_json::Value {
    use crate::proto::evpn_route_selector::Route;
    let mut value = serde_json::json!({"rd": key.rd});
    match &key.route {
        Some(Route::MacIp(r)) => {
            value["mac_ip"] =
                serde_json::json!({"ethernet_tag": r.ethernet_tag, "mac": r.mac, "ip": r.ip})
        }
        Some(Route::Imet(r)) => {
            value["imet"] = serde_json::json!({"ethernet_tag": r.ethernet_tag, "originator_ip": r.originator_ip})
        }
        Some(Route::Es(r)) => {
            value["es"] = serde_json::json!({"esi": r.esi, "originator_ip": r.originator_ip})
        }
        Some(Route::IpPrefix(r)) => {
            value["ip_prefix"] =
                serde_json::json!({"ethernet_tag": r.ethernet_tag, "prefix": r.prefix})
        }
        Some(Route::Smet(r)) => {
            value["smet"] = serde_json::json!({
                "ethernet_tag": r.ethernet_tag,
                "source": smet_address_text(r.source.as_ref()),
                "group": smet_address_text(r.group.as_ref()),
                "originator_ip": r.originator_ip,
            });
        }
        Some(Route::EadPerEs(r)) => {
            value["ead_per_es"] = serde_json::json!({"esi": r.esi, "ethernet_tag": r.ethernet_tag})
        }
        Some(Route::EadPerEvi(r)) => {
            value["ead_per_evi"] = serde_json::json!({"esi": r.esi, "ethernet_tag": r.ethernet_tag})
        }
        None => {}
    }
    value
}

fn export_decision(decision: i32) -> &'static str {
    use crate::proto::ExplainDecision;
    match ExplainDecision::try_from(decision) {
        Ok(ExplainDecision::Advertise) => "advertise",
        Ok(ExplainDecision::Deny) => "deny",
        Ok(ExplainDecision::NoBestRoute) => "no_best_route",
        Ok(ExplainDecision::UnsupportedFamily) => "unsupported_family",
        _ => "unspecified",
    }
}

fn gate_verdict(verdict: i32) -> &'static str {
    use crate::proto::ExportGateVerdict;
    match ExportGateVerdict::try_from(verdict) {
        Ok(ExportGateVerdict::Pass) => "pass",
        Ok(ExportGateVerdict::Stop) => "stop",
        Ok(ExportGateVerdict::NotApplicable) => "not_applicable",
        _ => "unspecified",
    }
}

fn reason_to_json(reason: &crate::proto::ExplainReason) -> serde_json::Value {
    serde_json::json!({"code": reason.code, "message": reason.message})
}

fn srv6_argument_status(status: i32) -> &'static str {
    use crate::proto::Srv6ArgumentStatus;
    match Srv6ArgumentStatus::try_from(status) {
        Ok(Srv6ArgumentStatus::Composed) => "composed",
        Ok(Srv6ArgumentStatus::LocFuncOnly) => "loc_func_only",
        Ok(Srv6ArgumentStatus::Conflict) => "conflict",
        Ok(Srv6ArgumentStatus::Unavailable) => "unavailable",
        Ok(Srv6ArgumentStatus::Ambiguous) => "ambiguous",
        _ => "unspecified",
    }
}

fn srv6_argument_to_json(argument: &crate::proto::ExplainSrv6Argument) -> serde_json::Value {
    let mut value = serde_json::json!({
        "companion_key": argument.companion_key.as_ref().map(selector_to_json),
        "companion": argument.companion.as_ref().map(route_to_json),
        "scope": argument.scope,
        "scope_peer": argument.scope_peer,
        "status": srv6_argument_status(argument.status),
        "detail": argument.detail,
        "association": argument.association,
    });
    if let Some(sid) = &argument.sid {
        value["sid"] = serde_json::json!(sid);
    }
    value
}

fn explain_to_json(response: &crate::proto::ExplainEvpnRouteResponse) -> serde_json::Value {
    let mut value = serde_json::json!({
        "key": response.key.as_ref().map(selector_to_json),
        "received_from": response.received_from,
        "received": response.received.as_ref().map(route_to_json),
        "best": response.best.as_ref().map(route_to_json),
        "selection_best": response.selection_best.as_ref().map(route_to_json),
        "compared": response.compared.as_ref().map(route_to_json),
        "candidate_count": response.candidate_count,
        "selection_reason": response.selection_reason.as_ref().map(reason_to_json),
        "selection_deferred": response.selection_deferred,
        "export": response.export.as_ref().map(|export| serde_json::json!({
            "peer_address": export.peer_address,
            "decision": export_decision(export.decision),
            "reasons": export.reasons.iter().map(reason_to_json).collect::<Vec<_>>(),
            "gates": export.gates.iter().map(|gate| serde_json::json!({
                "gate": gate.gate, "code": gate.code, "verdict": gate_verdict(gate.verdict), "detail": gate.detail,
            })).collect::<Vec<_>>(),
            "modifications": export.modifications.as_ref().map(|mods| super::rib::modifications_to_json(Some(mods))),
            "staged": export.staged.as_ref().map(route_to_json),
            "advertised": export.advertised.as_ref().map(route_to_json),
            "already_advertised": export.already_advertised,
            "outbound_dirty": export.outbound_dirty,
        })),
    });
    if let Some(argument) = &response.srv6_argument {
        value["srv6_argument"] = srv6_argument_to_json(argument);
    }
    value
}

fn print_explain_route(
    label: &str,
    route: Option<&crate::proto::EvpnRouteEntry>,
) -> Result<(), CliError> {
    if let Some(route) = route {
        outln!("{label}:")?;
        print_routes(std::slice::from_ref(route), false)
    } else {
        outln!("{label}: absent")?;
        Ok(())
    }
}

fn print_srv6_argument(argument: &crate::proto::ExplainSrv6Argument) -> Result<(), CliError> {
    outln!("SRv6 Argument inspection for requested pair:")?;
    outln!(
        "  scope={} peer={} association={}",
        argument.scope,
        argument.scope_peer,
        argument.association
    )?;
    outln!("  Computed for requested pair; original egress identity not established.")?;
    if let Some(key) = &argument.companion_key {
        outln!("  Exact companion key: {}", selector_to_json(key))?;
    }
    print_explain_route("Companion snapshot", argument.companion.as_ref())?;
    outln!(
        "  Requested-pair status: {} ({})",
        srv6_argument_status(argument.status),
        argument.detail
    )?;
    if let Some(sid) = &argument.sid {
        outln!("  Candidate SID for requested pair: {sid}")?;
    }
    Ok(())
}

pub async fn explain(
    connection: Connection,
    request: crate::proto::ExplainEvpnRouteRequest,
    json: bool,
) -> Result<(), CliError> {
    let received_from = request.received_from.clone();
    let advertised_to = request.advertised_to.clone();
    let argument_requested = request.srv6_argument_companion.is_some();
    let mut response = read_rpc(
        "ExplainEvpnRoute",
        connection.rib_listing_client().explain_evpn_route(request),
    )
    .await?
    .into_inner();
    if argument_requested && response.srv6_argument.is_none() {
        return Err(tonic::Status::unimplemented(
            "SRv6 Argument pair inspection requires a newer daemon",
        )
        .into());
    }
    scope_address(
        &mut response.received_from,
        &response.received_from_interface,
    );
    restore_matching_scoped_address(Some(&received_from), &mut response.received_from);
    scope_routes(&mut response.received, Some(&received_from));
    scope_routes(&mut response.best, None);
    scope_routes(&mut response.selection_best, None);
    scope_routes(&mut response.compared, None);
    if let Some(export) = &mut response.export {
        scope_address(&mut export.peer_address, &export.peer_interface);
        restore_matching_scoped_address(Some(&advertised_to), &mut export.peer_address);
        scope_routes(&mut export.staged, None);
        scope_routes(&mut export.advertised, None);
    }
    if let Some(argument) = &mut response.srv6_argument {
        let scope_peer = match argument.scope.as_str() {
            "received" => &received_from,
            "advertised" => &advertised_to,
            _ => "",
        };
        scope_address(&mut argument.scope_peer, &argument.scope_peer_interface);
        restore_matching_scoped_address(Some(scope_peer), &mut argument.scope_peer);
        scope_routes(
            &mut argument.companion,
            (argument.scope == "received").then_some(received_from.as_str()),
        );
    }
    if json {
        return output::print_json_pretty(&explain_to_json(&response));
    }
    if let Some(key) = &response.key {
        outln!("Exact EVPN key: {}", selector_to_json(key))?;
    }
    outln!("Accepted candidates: {}", response.candidate_count)?;
    print_explain_route("Installed best", response.best.as_ref())?;
    print_explain_route("Fresh selection", response.selection_best.as_ref())?;
    if !response.received_from.is_empty() {
        print_explain_route(
            &format!("Retained accepted source {}", response.received_from),
            response.received.as_ref(),
        )?;
        if response.received.is_none() {
            outln!(
                "Import rejection history is not retained; absence does not prove the peer never sent this key."
            )?;
        }
    }
    print_explain_route("Compared candidate", response.compared.as_ref())?;
    if let Some(reason) = &response.selection_reason {
        outln!("Selection reason [{}]: {}", reason.code, reason.message)?;
    }
    outln!("Selection deferred: {}", response.selection_deferred)?;
    if let Some(export) = &response.export {
        outln!(
            "Current export to {}: {} (dry run; no state changed)",
            export.peer_address,
            export_decision(export.decision)
        )?;
        for gate in &export.gates {
            outln!(
                "  [{}] {} [{}]: {}",
                gate_verdict(gate.verdict),
                gate.gate,
                gate.code,
                gate.detail
            )?;
        }
        for reason in &export.reasons {
            outln!("Export reason [{}]: {}", reason.code, reason.message)?;
        }
        if let Some(modifications) = &export.modifications
            && modifications != &crate::proto::ExplainModifications::default()
        {
            outln!(
                "Policy modifications: {}",
                serde_json::to_string(&super::rib::modifications_to_json(Some(modifications)))?
            )?;
        }
        print_explain_route("Current staged export", export.staged.as_ref())?;
        print_explain_route("Committed local Adj-RIB-Out", export.advertised.as_ref())?;
        outln!(
            "Already advertised: {}; outbound dirty: {}",
            export.already_advertised,
            export.outbound_dirty
        )?;
        outln!("Committed state does not prove remote receipt or installation.")?;
    }
    if let Some(argument) = &response.srv6_argument {
        print_srv6_argument(argument)?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI arguments map directly to one EVPN route request"
)]
pub async fn add_mac_ip(
    connection: Connection,
    rd: String,
    ethernet_tag: u32,
    mac: String,
    ip: String,
    label: u32,
    label2: u32,
    next_hop: String,
    route_targets: Vec<String>,
    disable_vxlan_encap: bool,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "AddEvpnRoute",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn`",
        client.add_evpn_route(AddEvpnRouteRequest {
            route_type: 2,
            rd,
            ethernet_tag,
            mac,
            ip,
            label,
            label2,
            next_hop,
            route_targets,
            disable_vxlan_encap,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        }),
    )
    .await?;
    output::print_result(json, "add_evpn", "", "EVPN Type 2 route added")
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI arguments map directly to one EVPN route request"
)]
pub async fn add_imet(
    connection: Connection,
    rd: String,
    ethernet_tag: u32,
    ip: String,
    next_hop: String,
    route_targets: Vec<String>,
    disable_vxlan_encap: bool,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "AddEvpnRoute",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn`",
        client.add_evpn_route(AddEvpnRouteRequest {
            route_type: 3,
            rd,
            ethernet_tag,
            mac: String::new(),
            ip,
            label: 0,
            label2: 0,
            next_hop,
            route_targets,
            disable_vxlan_encap,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        }),
    )
    .await?;
    output::print_result(json, "add_evpn", "", "EVPN Type 3 route added")
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI arguments map directly to one EVPN route request"
)]
pub async fn add_ip_prefix(
    connection: Connection,
    rd: String,
    ethernet_tag: u32,
    prefix: String,
    label: u32,
    next_hop: String,
    gateway: Option<String>,
    router_mac: Option<String>,
    route_targets: Vec<String>,
    disable_vxlan_encap: bool,
    json: bool,
) -> Result<(), CliError> {
    let router_mac = router_mac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let gateway = gateway
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    validate_ip_prefix_ethernet_tag(ethernet_tag)?;
    validate_add_ip_prefix_args(router_mac.as_deref(), &route_targets, disable_vxlan_encap)?;
    let (prefix, prefix_length) = output::parse_prefix(&prefix).map_err(CliError::Argument)?;
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "AddEvpnRoute",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn`",
        client.add_evpn_route(AddEvpnRouteRequest {
            route_type: 5,
            rd,
            ethernet_tag,
            mac: String::new(),
            ip: String::new(),
            label,
            label2: 0,
            next_hop,
            route_targets,
            disable_vxlan_encap,
            prefix,
            prefix_length,
            router_mac: router_mac.unwrap_or_default(),
            gateway: gateway.unwrap_or_default(),
        }),
    )
    .await?;
    output::print_result(json, "add_evpn", "", "EVPN Type 5 route added")
}

fn validate_ip_prefix_ethernet_tag(ethernet_tag: u32) -> Result<(), CliError> {
    if ethernet_tag != 0 {
        return Err(CliError::Argument(
            "EVPN Type 5 requires --ethernet-tag 0".into(),
        ));
    }
    Ok(())
}

fn validate_add_ip_prefix_args(
    router_mac: Option<&str>,
    route_targets: &[String],
    disable_vxlan_encap: bool,
) -> Result<(), CliError> {
    let router_mac = router_mac.map(str::trim).filter(|s| !s.is_empty());
    if route_targets.is_empty() {
        return Err(CliError::Argument(
            "at least one --rt is required for EVPN Type 5 IP Prefix".into(),
        ));
    }
    match (disable_vxlan_encap, router_mac) {
        (false, None) => Err(CliError::Argument(
            "--router-mac is required unless --no-vxlan-encap is set".into(),
        )),
        (true, Some(_)) => Err(CliError::Argument(
            "--router-mac cannot be used with --no-vxlan-encap".into(),
        )),
        _ => Ok(()),
    }
}

pub async fn delete_mac_ip(
    connection: Connection,
    rd: String,
    ethernet_tag: u32,
    mac: String,
    ip: String,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "DeleteEvpnRoute",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn`",
        client.delete_evpn_route(DeleteEvpnRouteRequest {
            route_type: 2,
            rd,
            ethernet_tag,
            mac,
            ip,
            prefix: String::new(),
            prefix_length: 0,
        }),
    )
    .await?;
    output::print_result(json, "delete_evpn", "", "EVPN Type 2 route deleted")
}

pub async fn delete_imet(
    connection: Connection,
    rd: String,
    ethernet_tag: u32,
    ip: String,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "DeleteEvpnRoute",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn`",
        client.delete_evpn_route(DeleteEvpnRouteRequest {
            route_type: 3,
            rd,
            ethernet_tag,
            mac: String::new(),
            ip,
            prefix: String::new(),
            prefix_length: 0,
        }),
    )
    .await?;
    output::print_result(json, "delete_evpn", "", "EVPN Type 3 route deleted")
}

pub async fn delete_ip_prefix(
    connection: Connection,
    rd: String,
    ethernet_tag: u32,
    prefix: String,
    json: bool,
) -> Result<(), CliError> {
    validate_ip_prefix_ethernet_tag(ethernet_tag)?;
    let (prefix, prefix_length) = output::parse_prefix(&prefix).map_err(CliError::Argument)?;
    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "DeleteEvpnRoute",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn`",
        client.delete_evpn_route(DeleteEvpnRouteRequest {
            route_type: 5,
            rd,
            ethernet_tag,
            mac: String::new(),
            ip: String::new(),
            prefix,
            prefix_length,
        }),
    )
    .await?;
    output::print_result(json, "delete_evpn", "", "EVPN Type 5 route deleted")
}

fn clear_duplicate_mac_json(
    vni: u32,
    mac: &str,
    resp: &crate::proto::ClearDuplicateMacQuarantineResponse,
) -> serde_json::Value {
    serde_json::json!({
            "vni": vni,
            "mac": mac,
            "cleared": resp.cleared,
            "message": resp.message,
    })
}

/// Clear one RFC 7432 duplicate-MAC local-origin quarantine.
pub async fn clear_duplicate_mac(
    connection: Connection,
    vni: u32,
    mac: String,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = mutation_rpc(
        "ClearDuplicateMacQuarantine",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn duplicate-mac-quarantines`",
        client.clear_duplicate_mac_quarantine(ClearDuplicateMacQuarantineRequest {
            vni,
            mac: mac.clone(),
        }),
    )
    .await?
    .into_inner();
    if json {
        output::print_json_pretty(&clear_duplicate_mac_json(vni, &mac, &resp))?;
    } else if resp.cleared {
        outln!("EVPN duplicate-MAC quarantine cleared: {mac} on VNI {vni}")?;
    } else {
        outln!("No active EVPN duplicate-MAC quarantine: {mac} on VNI {vni}")?;
    }
    Ok(())
}

fn duplicate_mac_quarantines_json(
    resp: &crate::proto::ListDuplicateMacQuarantinesResponse,
) -> serde_json::Value {
    serde_json::json!({
        "quarantines": resp.quarantines.iter().map(|row| serde_json::json!({
            "vni": row.vni,
            "mac": row.mac,
        })).collect::<Vec<_>>(),
        "omitted": resp.omitted,
        "complete": resp.complete,
    })
}

/// List the bounded current duplicate-MAC local-origin quarantine snapshot.
pub async fn list_duplicate_mac_quarantines(
    connection: Connection,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = read_rpc(
        "ListDuplicateMacQuarantines",
        client.list_duplicate_mac_quarantines(ListDuplicateMacQuarantinesRequest {}),
    )
    .await?
    .into_inner();
    if json {
        output::print_json_pretty(&duplicate_mac_quarantines_json(&resp))?;
    } else if resp.quarantines.is_empty() {
        outln!("No active EVPN duplicate-MAC quarantines")?;
    } else {
        outln!("VNI\tMAC")?;
        for row in resp.quarantines {
            outln!("{}\t{}", row.vni, row.mac)?;
        }
        if !resp.complete {
            outln!("... {} additional quarantines omitted", resp.omitted)?;
        }
    }
    Ok(())
}

fn es_drain_json(
    esi: &str,
    resp: &crate::proto::SetEthernetSegmentDrainResponse,
) -> serde_json::Value {
    serde_json::json!({
            "esi": esi,
            "drained": resp.drained,
            "changed": resp.changed,
            "member_vni_count": resp.member_vni_count,
            "reasons": resp.reasons,
            "message": resp.message,
    })
}

/// Drain or undrain one configured Ethernet Segment (ADR-0084).
///
/// Draining withdraws the ES's Type 4 + EAD routes and the member
/// VNIs' local Type 2 routes ahead of access-circuit maintenance;
/// undraining re-originates and replays. This command owns the
/// `operator` drain reason only (ADR-0085): a segment whose bound
/// attachment-circuit link is down keeps its `link` reason — and
/// stays drained — across an operator undrain. The response reports
/// the composed state and the reason set. Drain state is in-memory:
/// a daemon restart clears it (bound segments re-evaluate carrier at
/// startup).
pub async fn set_es_drain(
    connection: Connection,
    esi: String,
    drained: bool,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = mutation_rpc(
        "SetEthernetSegmentDrain",
        MUTATION_RPC_TIMEOUT,
        "`rbgp evpn es list`",
        client.set_ethernet_segment_drain(SetEthernetSegmentDrainRequest {
            esi: esi.clone(),
            drained,
        }),
    )
    .await?
    .into_inner();
    if json {
        output::print_json_pretty(&es_drain_json(&esi, &resp))?;
    } else {
        outln!("{}", resp.message)?;
    }
    Ok(())
}

/// List configured Ethernet Segments joined with live multi-homing state.
pub async fn list_ethernet_segments(
    connection: Connection,
    esi: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let filter = esi.unwrap_or_default();
    let resp = read_rpc(
        "ListEthernetSegments",
        client.list_ethernet_segments(ListEthernetSegmentsRequest {
            esi: filter.clone(),
        }),
    )
    .await?
    .into_inner();

    if json {
        output::print_json_pretty(&ethernet_segments_to_json(&resp))?;
    } else if resp.segments.is_empty() {
        if filter.is_empty() {
            outln!("No Ethernet Segments configured")?;
        } else {
            outln!("No Ethernet Segment matching {filter}")?;
        }
    } else {
        for segment in &resp.segments {
            outln!("{}", format_ethernet_segment_human(segment))?;
        }
    }
    Ok(())
}

/// Read the committed ADR-0063 EVPN runtime generation.
pub async fn runtime(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let state = read_rpc(
        "GetEvpnRuntime",
        client.get_evpn_runtime(GetEvpnRuntimeRequest {}),
    )
    .await?
    .into_inner();

    if json {
        output::print_json_pretty(&runtime_to_json(&state))?;
    } else {
        outln!(
            "EVPN runtime generation={} lifecycle={} mutation={} l2-instances={} ip-vrfs={} ethernet-segments={} es-member-vnis={}",
            state.generation,
            runtime_lifecycle_label(state.lifecycle),
            runtime_mutation_label(state.mutation_state),
            state.evpn_instances_count,
            state.evpn_ip_vrfs_count,
            state.ethernet_segments_count,
            state.ethernet_segment_member_vnis_count,
        )?;
        if !state.message.is_empty() {
            outln!("{}", state.message)?;
        }
    }
    Ok(())
}

/// List local EVPN instances (Phase 2 VTEP foundation).
///
/// Read-only. Surfaces the daemon's resolved `EvpnInstanceTable` —
/// the same data the operator put in `[[evpn_instances]]` blocks,
/// already normalized through RD/RT parsing and uniqueness checks,
/// joined with the latest L2 dataplane readiness report when present.
pub async fn list_instances(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = read_rpc(
        "ListEvpnInstances",
        client.list_evpn_instances(ListEvpnInstancesRequest {}),
    )
    .await?
    .into_inner();

    if json {
        let out: Vec<serde_json::Value> =
            resp.instances.iter().map(evpn_instance_to_json).collect();
        output::print_json_pretty(&out)?;
    } else if resp.instances.is_empty() {
        outln!("No local EVPN instances configured")?;
    } else {
        for inst in &resp.instances {
            outln!("{}", format_evpn_instance_human(inst))?;
        }
    }
    if !json && resp.unscoped_apply_failure_count > 0 {
        outln!("{}", format_unscoped_apply_failures(&resp))?;
    }
    Ok(())
}

fn format_unscoped_apply_failures(resp: &crate::proto::ListEvpnInstancesResponse) -> String {
    format!(
        "Host-wide L2 apply failures: {} latest-permanent-error=[{}]",
        resp.unscoped_apply_failure_count,
        resp.latest_unscoped_permanent_apply_error
            .chars()
            .flat_map(char::escape_default)
            .collect::<String>()
    )
}

fn format_evpn_instance_human(inst: &EvpnInstanceState) -> String {
    let mut detail = vec![
        format!("vni={}", inst.vni),
        format!("rd={}", inst.rd),
        format!("vtep={}", inst.local_vtep_ip),
        format!("rts=[{}]", inst.route_targets.join(",")),
        format!(
            "readiness={}",
            evpn_instance_readiness_label(inst.readiness_state)
        ),
    ];
    if !inst.bridge.is_empty() {
        detail.push(format!("bridge={}", inst.bridge));
    }
    if let Some(bridge_vlan) = inst.bridge_vlan {
        detail.push(format!("bridge-vlan={bridge_vlan}"));
    }
    if inst.service_interface == "vlan_aware_bundle" {
        detail.push(format!(
            "service=vlan-aware-bundle ethernet-tag={}",
            inst.ethernet_tag
        ));
    }
    if inst.advertise_svi_mac {
        detail.push("advertise-svi-mac".to_string());
    }
    detail.push(format!(
        "originated-local-macs={}",
        inst.originated_local_macs_count
    ));
    detail.push(format!(
        "current-apply-failures={}",
        inst.current_apply_failure_count
    ));
    if !inst.latest_permanent_apply_error.is_empty() {
        detail.push(format!(
            "latest-permanent-apply-error=[{}]",
            inst.latest_permanent_apply_error
                .chars()
                .flat_map(char::escape_default)
                .collect::<String>()
        ));
    }
    if !inst.remote_route_drop_counts.is_empty() {
        let drops = inst
            .remote_route_drop_counts
            .iter()
            .map(|row| format!("{}={}", row.reason, row.count))
            .collect::<Vec<_>>()
            .join(",");
        detail.push(format!("remote-route-drops=[{drops}]"));
    }
    if !inst.not_ready_reason.is_empty() {
        detail.push(format!("reason=[{}]", inst.not_ready_reason));
    }
    detail.join(" ")
}

fn evpn_instance_readiness_label(state: i32) -> &'static str {
    match EvpnInstanceReadinessState::try_from(state) {
        Ok(EvpnInstanceReadinessState::EvpnInstanceReadinessReady) => "ready",
        Ok(EvpnInstanceReadinessState::EvpnInstanceReadinessNotReady) => "not-ready",
        Ok(EvpnInstanceReadinessState::EvpnInstanceReadinessUnbound) => "unbound",
        Ok(EvpnInstanceReadinessState::EvpnInstanceReadinessUnknown) | Err(_) => "unknown",
    }
}

fn evpn_instance_to_json(instance: &EvpnInstanceState) -> serde_json::Value {
    serde_json::json!({
        "vni": instance.vni,
        "rd": instance.rd,
        "route_targets": instance.route_targets,
        "local_vtep_ip": instance.local_vtep_ip,
        "bridge": instance.bridge,
        "bridge_vlan": instance
            .bridge_vlan
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        // A daemon without the field reports VLAN-Based service.
        "service_interface": if instance.service_interface.is_empty() {
            "vlan_based"
        } else {
            instance.service_interface.as_str()
        },
        "ethernet_tag": instance.ethernet_tag,
        "advertise_svi_mac": instance.advertise_svi_mac,
        "originated_local_macs_count": instance.originated_local_macs_count,
        "readiness": evpn_instance_readiness_label(instance.readiness_state),
        "not_ready_reason": instance.not_ready_reason,
        "current_apply_failure_count": instance.current_apply_failure_count,
        "latest_permanent_apply_error": instance.latest_permanent_apply_error,
        "remote_route_drop_counts": instance.remote_route_drop_counts.iter().map(|row| {
            serde_json::json!({
                "reason": row.reason,
                "count": row.count,
            })
        }).collect::<Vec<_>>(),
    })
}

/// List ADR-0091 managed EVPN netdev status rows.
///
/// Read-only. Surfaces the configured `[managed_netdevs]` bridge rows
/// joined with the latest Linux link snapshot, plus rustbgpd-stamped
/// orphan rows observed by the dataplane actor.
pub async fn list_managed_netdevs(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = read_rpc(
        "ListManagedNetdevs",
        client.list_managed_netdevs(ListManagedNetdevsRequest {}),
    )
    .await?
    .into_inner();

    if json {
        let out: Vec<serde_json::Value> = resp.netdevs.iter().map(managed_netdev_to_json).collect();
        output::print_json_pretty(&out)?;
    } else if resp.netdevs.is_empty() {
        outln!("No managed EVPN netdevs configured or observed")?;
    } else {
        for row in &resp.netdevs {
            let mut detail = vec![
                format!("class={}", managed_netdev_class_label(row.class)),
                format!("name={}", row.name),
                format!("state={}", managed_netdev_state_label(row.state)),
                format!("desired={}", row.desired),
            ];
            if !row.ownership_stamp.is_empty() {
                detail.push(format!("stamp={}", row.ownership_stamp));
            }
            if let Some(ifindex) = row.ifindex {
                detail.push(format!("ifindex={ifindex}"));
            }
            if let Some(vlan_filtering) = row.observed_vlan_filtering {
                detail.push(format!("vlan-filtering={vlan_filtering}"));
            }
            if let Some(vni) = row.observed_vni {
                detail.push(format!("vni={vni}"));
            }
            if let Some(vlan) = row.observed_vlan {
                detail.push(format!("vlan={vlan}"));
            }
            if let Some(local) = row.observed_local.as_deref() {
                detail.push(format!("local={local}"));
            }
            if let Some(dstport) = row.observed_dstport {
                detail.push(format!("dstport={dstport}"));
            }
            if let Some(learning_disabled) = row.observed_learning_disabled {
                detail.push(format!("learning-disabled={learning_disabled}"));
            }
            if let Some(collect_metadata) = row.observed_collect_metadata {
                detail.push(format!("collect-metadata={collect_metadata}"));
            }
            if let Some(vnifilter) = row.observed_vnifilter {
                detail.push(format!("vnifilter={vnifilter}"));
            }
            if let Some(bridge) = row.observed_bridge.as_deref() {
                detail.push(format!("bridge={bridge}"));
            }
            if let Some(table_id) = row.observed_table_id {
                detail.push(format!("table-id={table_id}"));
            }
            if let Some(up) = row.observed_up {
                detail.push(format!("up={up}"));
            }
            if let Some(master) = row.observed_master.as_deref() {
                detail.push(format!("master={master}"));
            }
            if let Some(router_mac) = row.observed_router_mac.as_deref() {
                detail.push(format!("router-mac={router_mac}"));
            }
            if !row.observed_stamps.is_empty() {
                detail.push(format!(
                    "observed-stamps=[{}]",
                    row.observed_stamps.join(",")
                ));
            }
            if !row.reason.is_empty() {
                detail.push(format!("reason=[{}]", row.reason));
            }
            outln!("{}", detail.join(" "))?;
        }
    }
    Ok(())
}

fn managed_netdev_class_label(class: i32) -> &'static str {
    match ManagedNetdevClass::try_from(class) {
        Ok(ManagedNetdevClass::Bridge) => "bridge",
        Ok(ManagedNetdevClass::Vxlan) => "vxlan",
        Ok(ManagedNetdevClass::SvdVxlan) => "svd-vxlan",
        Ok(ManagedNetdevClass::Vrf) => "vrf",
        Ok(ManagedNetdevClass::L3vxlan) => "l3vxlan",
        Ok(ManagedNetdevClass::VlanUpper) => "vlan-upper",
        Ok(ManagedNetdevClass::Unknown) | Err(_) => "unknown",
    }
}

fn managed_netdev_state_label(state: i32) -> &'static str {
    match ManagedNetdevLifecycleState::try_from(state) {
        Ok(ManagedNetdevLifecycleState::ManagedNetdevStateDesiredAbsent) => "desired-absent",
        Ok(ManagedNetdevLifecycleState::ManagedNetdevStateOwnedSafe) => "owned-safe",
        Ok(ManagedNetdevLifecycleState::ManagedNetdevStateForeignPresent) => "foreign-present",
        Ok(ManagedNetdevLifecycleState::ManagedNetdevStateOwnedUnsafe) => "owned-unsafe",
        Ok(ManagedNetdevLifecycleState::ManagedNetdevStateOrphaned) => "orphaned",
        Ok(ManagedNetdevLifecycleState::ManagedNetdevStateUnknown) | Err(_) => "unknown",
    }
}

fn managed_netdev_to_json(row: &ManagedNetdevState) -> serde_json::Value {
    serde_json::json!({
        "class": managed_netdev_class_label(row.class),
        "name": row.name,
        "desired": row.desired,
        "ownership_stamp": if row.ownership_stamp.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::String(row.ownership_stamp.clone())
        },
        "state": managed_netdev_state_label(row.state),
        "reason": row.reason,
        "ifindex": row
            .ifindex
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_vlan_filtering": row
            .observed_vlan_filtering
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_vni": row
            .observed_vni
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_vlan": row
            .observed_vlan
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_local": row
            .observed_local
            .as_ref()
            .map_or(serde_json::Value::Null, |value| serde_json::Value::String(value.clone())),
        "observed_dstport": row
            .observed_dstport
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_learning_disabled": row
            .observed_learning_disabled
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_collect_metadata": row
            .observed_collect_metadata
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_vnifilter": row
            .observed_vnifilter
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_bridge": row
            .observed_bridge
            .as_ref()
            .map_or(serde_json::Value::Null, |value| serde_json::Value::String(value.clone())),
        "observed_table_id": row
            .observed_table_id
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_up": row
            .observed_up
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "observed_master": row
            .observed_master
            .as_ref()
            .map_or(serde_json::Value::Null, |value| serde_json::Value::String(value.clone())),
        "observed_router_mac": row
            .observed_router_mac
            .as_ref()
            .map_or(serde_json::Value::Null, |value| serde_json::Value::String(value.clone())),
        "observed_stamps": row.observed_stamps,
    })
}

/// List owned ADR-0059 FDB nexthop groups.
///
/// Read-only. Surfaces the reconciler's actor-owned view of FDB-NHG
/// groups, per-VTEP member IDs, MAC refs, and orphan / pending-delete
/// cleanup counters. Empty in RR-only deployments and on VTEPs with no
/// multi-homed Type 2 state currently installed.
pub async fn list_nexthops(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = read_rpc(
        "ListEvpnNexthops",
        client.list_evpn_nexthops(ListEvpnNexthopsRequest {}),
    )
    .await?
    .into_inner();

    if json {
        output::print_json_pretty(&fdb_nexthops_to_json(&resp))?;
    } else {
        // Print the latch directly rather than label it as
        // "enabled" / "disabled" — `drift_recovery_disabled = false`
        // is also the default state of an empty snapshot (RR-only,
        // non-Linux build, pre-first-report) where no drift loop is
        // running at all, so a derived "enabled" label would
        // misrepresent those cases.
        outln!("{}", fdb_nexthops_header(&resp))?;
        if resp.groups.is_empty() {
            outln!("No owned FDB nexthop groups")?;
        } else {
            for group in &resp.groups {
                // Use `nh_id=N via <gw>` per-member so IPv6 gateways
                // (which contain colons natively) don't collide with
                // any `gateway:nh_id` delimiter.
                let members = group
                    .members
                    .iter()
                    .map(|m| format!("nh_id={} via {}", m.nexthop_id, m.gateway))
                    .collect::<Vec<_>>()
                    .join(", ");
                outln!(
                    "vni={} esi={} tag={} group-id={} members=[{}] mac-refs=[{}]",
                    group.vni,
                    group.esi,
                    group.ethernet_tag,
                    group.group_id,
                    members,
                    group.ref_macs.join(","),
                )?;
            }
        }
    }
    Ok(())
}

fn fdb_nexthops_header(resp: &crate::proto::ListEvpnNexthopsResponse) -> String {
    format!(
        "FDB nexthop groups: {} orphan-nexthops={} pending-deletes={} drift-recovery-disabled={} l3-orphan-nexthops={} l3-pending-deletes={}",
        resp.groups.len(),
        resp.orphan_nexthops_count,
        resp.pending_delete_count,
        resp.drift_recovery_disabled,
        resp.l3_orphan_nexthops_count,
        resp.l3_pending_delete_count,
    )
}

fn fdb_nexthops_to_json(resp: &crate::proto::ListEvpnNexthopsResponse) -> serde_json::Value {
    let groups: Vec<serde_json::Value> = resp
        .groups
        .iter()
        .map(|g| {
            serde_json::json!({
                "vni": g.vni,
                "esi": g.esi,
                "ethernet_tag": g.ethernet_tag,
                "group_id": g.group_id,
                "members": g.members.iter().map(|m| {
                    serde_json::json!({
                        "gateway": m.gateway,
                        "nexthop_id": m.nexthop_id,
                    })
                }).collect::<Vec<_>>(),
                "ref_macs": g.ref_macs,
            })
        })
        .collect();
    serde_json::json!({
        "groups": groups,
        "orphan_nexthops_count": resp.orphan_nexthops_count,
        "pending_delete_count": resp.pending_delete_count,
        "l3_orphan_nexthops_count": resp.l3_orphan_nexthops_count,
        "l3_pending_delete_count": resp.l3_pending_delete_count,
        "drift_recovery_disabled": resp.drift_recovery_disabled,
    })
}

fn ethernet_segments_to_json(resp: &ListEthernetSegmentsResponse) -> serde_json::Value {
    let segments: Vec<serde_json::Value> = resp
        .segments
        .iter()
        .map(|segment| {
            serde_json::json!({
                "esi": segment.esi,
                "member_vnis": segment.member_vnis,
                "redundancy_mode": segment.redundancy_mode,
                "df_algorithm": segment.df_algorithm,
                "df_preference": segment.df_preference,
                "df_dont_preempt": segment.df_dont_preempt,
                "advertised_df_preference": segment.advertised_df_preference,
                "advertised_df_dont_preempt": segment.advertised_df_dont_preempt,
                "df_recovery_pending": segment.df_recovery_pending,
                "df_recovery_remaining_ms": segment.df_recovery_remaining_ms,
                "originator_ip": segment.originator_ip,
                "drained": segment.drained,
                "drain_reasons": segment.drain_reasons,
                "members": segment.members.iter().map(|member| {
                    serde_json::json!({
                        "vni": member.vni,
                        "df_role": member.df_role,
                        "bum_forwarding_action": member.bum_forwarding_action,
                        "bridge": member.bridge,
                        "same_esi_bias_eligible": member.same_esi_bias_eligible,
                    })
                }).collect::<Vec<_>>(),
                "ac_gate_state": segment.ac_gate_state,
                "ac_gate_interface": segment.ac_gate_interface,
                "fdb_nexthop_groups_count": segment.fdb_nexthop_groups_count,
                "fdb_nexthop_ref_macs_count": segment.fdb_nexthop_ref_macs_count,
            })
        })
        .collect();
    serde_json::json!({ "segments": segments })
}

fn format_ethernet_segment_human(segment: &EthernetSegmentState) -> String {
    let reasons = if segment.drain_reasons.is_empty() {
        "none".to_string()
    } else {
        segment.drain_reasons.join(",")
    };
    let ac_gate = if segment.ac_gate_state.is_empty() {
        "none".to_string()
    } else if segment.ac_gate_interface.is_empty() {
        segment.ac_gate_state.clone()
    } else {
        format!("{}:{}", segment.ac_gate_state, segment.ac_gate_interface)
    };
    let recovery = if segment.df_recovery_pending {
        format!("pending:{}ms", segment.df_recovery_remaining_ms)
    } else {
        "none".to_string()
    };
    let members = segment
        .members
        .iter()
        .map(format_ethernet_segment_member_human)
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        "esi={} mode={} df-alg={} df-pref={} dont-preempt={} originator={} drained={} reasons=[{}] ac-gate={} fdb-groups={} fdb-mac-refs={} members=[{}] adv-df-pref={} adv-dont-preempt={} df-recovery={}",
        segment.esi,
        segment.redundancy_mode,
        segment.df_algorithm,
        segment.df_preference,
        segment.df_dont_preempt,
        segment.originator_ip,
        segment.drained,
        reasons,
        ac_gate,
        segment.fdb_nexthop_groups_count,
        segment.fdb_nexthop_ref_macs_count,
        members,
        segment.advertised_df_preference,
        segment.advertised_df_dont_preempt,
        recovery,
    )
}

fn format_ethernet_segment_member_human(
    member: &crate::proto::EthernetSegmentMemberState,
) -> String {
    let mut parts = vec![format!("vni={}", member.vni)];
    if !member.df_role.is_empty() {
        parts.push(format!("role={}", member.df_role));
    }
    if !member.bum_forwarding_action.is_empty() {
        parts.push(format!("bum={}", member.bum_forwarding_action));
    }
    if !member.bridge.is_empty() {
        parts.push(format!("bridge={}", member.bridge));
    }
    if member.same_esi_bias_eligible {
        parts.push("same-esi-bias".to_string());
    }
    parts.join("/")
}

fn runtime_to_json(state: &EvpnRuntimeState) -> serde_json::Value {
    serde_json::json!({
        "generation": state.generation,
        "lifecycle": runtime_lifecycle_label(state.lifecycle),
        "mutation_state": runtime_mutation_label(state.mutation_state),
        "evpn_instances_count": state.evpn_instances_count,
        "evpn_ip_vrfs_count": state.evpn_ip_vrfs_count,
        "ethernet_segments_count": state.ethernet_segments_count,
        "ethernet_segment_member_vnis_count": state.ethernet_segment_member_vnis_count,
        "message": state.message,
    })
}

fn runtime_lifecycle_label(state: i32) -> &'static str {
    match EvpnRuntimeLifecycle::try_from(state) {
        Ok(EvpnRuntimeLifecycle::Active) => "active",
        Ok(EvpnRuntimeLifecycle::Activating) => "activating",
        Ok(EvpnRuntimeLifecycle::Deleting) => "deleting",
        Ok(EvpnRuntimeLifecycle::Degraded) => "degraded",
        Ok(EvpnRuntimeLifecycle::Unknown) | Err(_) => "unknown",
    }
}

fn runtime_mutation_label(state: i32) -> &'static str {
    match EvpnRuntimeMutationState::try_from(state) {
        Ok(EvpnRuntimeMutationState::EvpnRuntimeMutationDisabled) => "disabled",
        Ok(EvpnRuntimeMutationState::EvpnRuntimeMutationIdle) => "idle",
        Ok(EvpnRuntimeMutationState::EvpnRuntimeMutationInProgress) => "in-progress",
        Ok(EvpnRuntimeMutationState::EvpnRuntimeMutationFailed) => "failed",
        Ok(EvpnRuntimeMutationState::EvpnRuntimeMutationUnknown) | Err(_) => "unknown",
    }
}

/// List configured IP-VRFs and their readiness (Gate 9, ADR-0058).
///
/// Read-only. Returns one row per `[[evpn_ip_vrfs]]` entry the daemon
/// has resolved, joined with the latest readiness verdict from the
/// reconcile actor's `probe_ip_vrfs` pass. Deployments without any
/// `[[evpn_ip_vrfs]]` get an empty list; deployments that have IP-VRFs
/// configured but no reconcile actor running (RR-only mode) see each
/// row with `readiness=unknown` and the config fields populated.
pub async fn list_ip_vrfs(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = read_rpc("ListIpVrfs", client.list_ip_vrfs(ListIpVrfsRequest {}))
        .await?
        .into_inner();

    if json {
        let out: Vec<serde_json::Value> = resp.ip_vrfs.iter().map(ip_vrf_to_json).collect();
        output::print_json_pretty(&out)?;
    } else if resp.ip_vrfs.is_empty() {
        outln!("No IP-VRFs configured")?;
    } else {
        for vrf in &resp.ip_vrfs {
            outln!("{}", format_ip_vrf_human(vrf))?;
        }
    }
    Ok(())
}

/// Fetch one IP-VRF by name (Gate 9, ADR-0058). Returns `NotFound`
/// if the operator-facing handle isn't in the resolved table.
pub async fn get_ip_vrf(connection: Connection, name: String, json: bool) -> Result<(), CliError> {
    let mut client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let vrf = read_rpc("GetIpVrf", client.get_ip_vrf(GetIpVrfRequest { name }))
        .await?
        .into_inner();

    if json {
        output::print_json_pretty(&ip_vrf_to_json(&vrf))?;
    } else {
        outln!("{}", format_ip_vrf_human(&vrf))?;
        // In the detail view we also print each not-ready reason on
        // its own indented line so operators can scan the failures
        // without parsing the parenthesized list.
        if !vrf.not_ready_reasons.is_empty() {
            for reason in &vrf.not_ready_reasons {
                outln!("  - {reason}")?;
            }
        }
    }
    Ok(())
}

fn readiness_label(state: i32) -> &'static str {
    match IpVrfReadinessState::try_from(state) {
        Ok(IpVrfReadinessState::IpVrfReadinessReady) => "ready",
        Ok(IpVrfReadinessState::IpVrfReadinessNotReady) => "not-ready",
        Ok(IpVrfReadinessState::IpVrfReadinessUnknown) => "unknown",
        Err(_) => "unknown",
    }
}

fn ip_vrf_to_json(vrf: &IpVrfState) -> serde_json::Value {
    serde_json::json!({
        "name": vrf.name,
        "vni": vrf.vni,
        "rd": vrf.rd,
        "route_targets": vrf.route_targets,
        "local_vtep_ip": vrf.local_vtep_ip,
        "router_mac": vrf.router_mac,
        "vrf_device": vrf.vrf_device,
        "l3vxlan_device": vrf.l3vxlan_device,
        "table_id": vrf.table_id,
        "readiness": readiness_label(vrf.readiness_state),
        "vrf_ifindex": vrf.vrf_ifindex,
        "l3vxlan_ifindex": vrf.l3vxlan_ifindex,
        "not_ready_reasons": vrf.not_ready_reasons,
        "originated_routes_count": vrf.originated_routes_count,
        "installed_routes_count": vrf.installed_routes_count,
        "remote_prefix_drop_counts": vrf.remote_prefix_drop_counts.iter().map(|row| {
            serde_json::json!({
                "reason": row.reason,
                "count": row.count,
            })
        }).collect::<Vec<_>>(),
    })
}

fn format_ip_vrf_human(vrf: &IpVrfState) -> String {
    let mut parts = vec![
        format!("name={}", vrf.name),
        format!("vni={}", vrf.vni),
        format!("rd={}", vrf.rd),
        format!("rts=[{}]", vrf.route_targets.join(",")),
        format!("vtep={}", vrf.local_vtep_ip),
        format!("router-mac={}", vrf.router_mac),
        format!("vrf-device={}", vrf.vrf_device),
        format!("l3vxlan-device={}", vrf.l3vxlan_device),
        format!("table-id={}", vrf.table_id),
        format!("readiness={}", readiness_label(vrf.readiness_state)),
    ];
    if matches!(
        IpVrfReadinessState::try_from(vrf.readiness_state),
        Ok(IpVrfReadinessState::IpVrfReadinessReady)
    ) {
        parts.push(format!("vrf-ifindex={}", vrf.vrf_ifindex));
        parts.push(format!("l3vxlan-ifindex={}", vrf.l3vxlan_ifindex));
    }
    if !vrf.not_ready_reasons.is_empty() {
        parts.push(format!("reasons=[{}]", vrf.not_ready_reasons.join("; ")));
    }
    parts.push(format!("originated-routes={}", vrf.originated_routes_count));
    parts.push(format!("installed-routes={}", vrf.installed_routes_count));
    if !vrf.remote_prefix_drop_counts.is_empty() {
        let drops = vrf
            .remote_prefix_drop_counts
            .iter()
            .map(|row| format!("{}={}", row.reason, row.count))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("remote-prefix-drops=[{drops}]"));
    }
    parts.join(" ")
}

fn diagnose_json(
    instance_count: usize,
    originated_local_macs: u64,
    type2_route_count: u64,
    type3_route_count: u64,
    key_metrics: &[String],
    failed_instances: &[&EvpnInstanceState],
    unscoped: (u64, &str),
) -> serde_json::Value {
    serde_json::json!({
        "instance_count": instance_count,
        "originated_local_macs_count": originated_local_macs,
        "type2_route_count": type2_route_count,
        "type2_present": type2_route_count != 0,
        "type3_route_count": type3_route_count,
        "type3_present": type3_route_count != 0,
        "key_metrics": key_metrics,
        "current_apply_failure_count": failed_instances.iter().map(|inst| inst.current_apply_failure_count).sum::<u64>(),
        "apply_failed_instances": failed_instances.iter().map(|inst| serde_json::json!({
            "vni": inst.vni,
            "count": inst.current_apply_failure_count,
            "latest_permanent_error": inst.latest_permanent_apply_error,
        })).collect::<Vec<_>>(),
        "unscoped_apply_failure_count": unscoped.0,
        "latest_unscoped_permanent_apply_error": unscoped.1,
    })
}

/// Read-only EVPN alpha health summary.
pub async fn diagnose(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut evpn_client =
        EvpnServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let instance_response = read_rpc(
        "ListEvpnInstances",
        evpn_client.list_evpn_instances(ListEvpnInstancesRequest {}),
    )
    .await?
    .into_inner();
    let instances = &instance_response.instances;

    // `total_count` covers every best route of the type whatever the page
    // size, so one smallest page per type answers without a walk.
    let mut rib_client = connection.rib_listing_client();
    let mut type_counts = [0u64; 2];
    for (count, route_type_filter) in type_counts.iter_mut().zip([2, 3]) {
        *count = read_rpc(
            "ListBestEvpnRoutes",
            rib_client.list_best_evpn_routes(ListBestEvpnRoutesRequest {
                route_type_filter,
                page_size: 1,
                ..Default::default()
            }),
        )
        .await?
        .into_inner()
        .total_count;
    }
    let [type2_route_count, type3_route_count] = type_counts;

    let mut control_client = connection.metrics_client();
    let metrics = read_rpc("GetMetrics", control_client.get_metrics(MetricsRequest {}))
        .await?
        .into_inner()
        .prometheus_text;
    let key_metrics = extract_key_evpn_metric_lines(&metrics);

    let originated_local_macs: u64 = instances
        .iter()
        .map(|i| i.originated_local_macs_count)
        .sum();
    let failed_instances: Vec<_> = instances
        .iter()
        .filter(|inst| inst.current_apply_failure_count > 0)
        .collect();

    if json {
        output::print_json_pretty(&diagnose_json(
            instances.len(),
            originated_local_macs,
            type2_route_count,
            type3_route_count,
            &key_metrics,
            &failed_instances,
            (
                instance_response.unscoped_apply_failure_count,
                &instance_response.latest_unscoped_permanent_apply_error,
            ),
        ))?;
    } else {
        outln!("EVPN diagnose")?;
        outln!("Instances: {}", instances.len())?;
        outln!("Originated local MACs: {originated_local_macs}")?;
        outln!(
            "Current per-instance L2 apply failures: {}",
            failed_instances
                .iter()
                .map(|inst| inst.current_apply_failure_count)
                .sum::<u64>()
        )?;
        for inst in &failed_instances {
            outln!(
                "  vni={} count={} latest-permanent-error=[{}]",
                inst.vni,
                inst.current_apply_failure_count,
                inst.latest_permanent_apply_error
                    .chars()
                    .flat_map(char::escape_default)
                    .collect::<String>()
            )?;
        }
        outln!(
            "Host-wide L2 apply failures: {} latest-permanent-error=[{}]",
            instance_response.unscoped_apply_failure_count,
            instance_response
                .latest_unscoped_permanent_apply_error
                .chars()
                .flat_map(char::escape_default)
                .collect::<String>()
        )?;
        outln!(
            "Type 2 routes: {} ({})",
            type2_route_count,
            if type2_route_count == 0 {
                "missing"
            } else {
                "present"
            }
        )?;
        outln!(
            "Type 3 IMET routes: {} ({})",
            type3_route_count,
            if type3_route_count == 0 {
                "missing"
            } else {
                "present"
            }
        )?;
        outln!("Key EVPN metrics:")?;
        if key_metrics.is_empty() {
            outln!("  none observed")?;
        } else {
            for line in key_metrics {
                outln!("  {line}")?;
            }
        }
    }

    Ok(())
}

fn extract_key_evpn_metric_lines(prometheus_text: &str) -> Vec<String> {
    prometheus_text
        .lines()
        .filter(|line| {
            !line.starts_with('#')
                && EVPN_DIAGNOSE_METRIC_PREFIXES
                    .iter()
                    .any(|prefix| line.starts_with(prefix))
        })
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    //! End-to-end integration tests for the EVPN VTEP foundation slice.
    //!
    //! Drives a *real* `rustbgpd_api::EvpnService` (not a mock) over a
    //! UDS, backed by an `EvpnInstanceTable` populated from the same
    //! domain types operator config resolves into. Asserts both the
    //! gRPC wire shape (via the generated client) and that the CLI
    //! command function (`list_instances`) exits cleanly against a
    //! real server. Together this proves the seam from the resolved
    //! domain table → gRPC service → wire serialization → CLI client
    //! → CLI render works end-to-end.
    //!
    //! The remaining seam — daemon binary `main()` wiring through to
    //! `ServeConfig.evpn_instances` — is pinned by
    //! `tests/evpn_instances_binary.rs`: it boots the real daemon binary
    //! and drives `rbgp evpn instances` as a subprocess before
    //! kernel reconciliation grows the internals (see
    //! `docs/project/evpn-enablement.md` Gate 7b).
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::sync::oneshot;
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::Request;
    use tonic::transport::Server;
    use tower::service_fn;

    use rustbgpd_api::EvpnService;
    use rustbgpd_api::proto::evpn_service_server::EvpnServiceServer;
    use rustbgpd_evpn::{BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, RouteTarget};
    use rustbgpd_wire::RouteDistinguisher;

    use crate::proto::ListEvpnInstancesRequest;
    use crate::proto::evpn_service_client::EvpnServiceClient;
    use crate::test_support::spawn_mock_server;

    #[test]
    fn evpn_diagnose_json_projection_preserves_derived_counts() {
        assert_eq!(
            super::diagnose_json(3, u64::MAX, 0, 2, &["metric 9".into()], &[], (0, "")),
            serde_json::json!({
                "instance_count":3,"originated_local_macs_count":u64::MAX,"type2_route_count":0,
                "type2_present":false,"type3_route_count":2,"type3_present":true,"key_metrics":["metric 9"],
                "current_apply_failure_count":0,"apply_failed_instances":[],
                "unscoped_apply_failure_count":0,"latest_unscoped_permanent_apply_error":""
            })
        );
    }

    #[test]
    fn current_apply_failure_projection_handles_counts_and_control_characters() {
        let inst = crate::proto::EvpnInstanceState {
            vni: 100,
            current_apply_failure_count: 3,
            latest_permanent_apply_error: "bad\nerror".into(),
            ..Default::default()
        };
        let human = super::format_evpn_instance_human(&inst);
        assert!(human.contains("current-apply-failures=3"));
        assert!(human.contains("latest-permanent-apply-error=[bad\\nerror]"));
        assert!(!human.contains('\n'));
        let json = super::evpn_instance_to_json(&inst);
        assert_eq!(json["current_apply_failure_count"], 3);
        assert_eq!(json["latest_permanent_apply_error"], "bad\nerror");
        let diagnosed = super::diagnose_json(1, 0, 0, 0, &[], &[&inst], (2, "unscoped error"));
        assert_eq!(diagnosed["current_apply_failure_count"], 3);
        assert_eq!(diagnosed["apply_failed_instances"][0]["vni"], 100);
        assert_eq!(diagnosed["unscoped_apply_failure_count"], 2);
        assert_eq!(
            diagnosed["latest_unscoped_permanent_apply_error"],
            "unscoped error"
        );
        let response = crate::proto::ListEvpnInstancesResponse {
            instances: Vec::new(),
            unscoped_apply_failure_count: 2,
            latest_unscoped_permanent_apply_error: "unscoped\nerror".into(),
        };
        let human = super::format_unscoped_apply_failures(&response);
        assert!(human.contains("latest-permanent-error=[unscoped\\nerror]"));
        assert!(!human.contains('\n'));
        let no_evi = super::diagnose_json(0, 0, 0, 0, &[], &[], (2, "unscoped error"));
        assert_eq!(no_evi["instance_count"], 0);
        assert_eq!(no_evi["unscoped_apply_failure_count"], 2);
    }

    #[test]
    fn smet_addresses_and_views_preserve_identity_and_raw_flags() {
        use crate::proto::evpn_smet_address::Address;
        for (input, expected) in [
            ("*", Address::Wildcard(true)),
            ("0.0.0.0", Address::Ip("0.0.0.0".into())),
            ("192.0.2.1", Address::Ip("192.0.2.1".into())),
            ("2001:0DB8::1", Address::Ip("2001:db8::1".into())),
        ] {
            assert_eq!(
                super::parse_smet_address(input).unwrap().address,
                Some(expected)
            );
        }
        for invalid in [
            "",
            "any",
            "*.*",
            "192.0.2.256",
            "192.0.2.1/32",
            "ff3e::/64",
            "fe80::1%eth0",
        ] {
            assert!(super::parse_smet_address(invalid).is_err(), "{invalid}");
        }
        for (source, group, originator) in [
            ("*", "*", "192.0.2.9"),
            ("*", "239.1.1.1", "2001:db8::9"),
            ("192.0.2.1", "239.1.1.1", "2001:db8::9"),
            ("2001:db8::1", "ff3e::1", "192.0.2.9"),
        ] {
            let view = crate::proto::EvpnSmetView {
                source: Some(super::parse_smet_address(source).unwrap()),
                group: Some(super::parse_smet_address(group).unwrap()),
                originator_ip: originator.into(),
                flags: 0xe5,
            };
            let route = crate::proto::EvpnRouteEntry {
                route_type: 6,
                rd: "65000:100".into(),
                ethernet_tag: "7".into(),
                smet: Some(Box::new(view.clone())),
                ..Default::default()
            };
            let expected = serde_json::json!({
                "source": source, "group": group, "originator_ip": originator, "flags": 229
            });
            let row = super::route_to_json(&route);
            assert_eq!(row["route_type_name"], "smet");
            assert_eq!(row["smet"], expected);
            for received in [true, false] {
                let page = crate::proto::ListPeerEvpnRoutesResponse {
                    routes: vec![route.clone()],
                    ..Default::default()
                };
                assert_eq!(
                    super::peer_page_to_json(&page, "192.0.2.2", received)["routes"][0]["smet"],
                    expected
                );
            }
            assert_eq!(
                super::smet_summary(&view),
                format!("source={source} group={group} originator_ip={originator} flags=0xe5")
            );
            super::print_routes(&[route], false).unwrap();
            let key = crate::proto::EvpnRouteSelector {
                rd: "65000:100".into(),
                route: Some(crate::proto::evpn_route_selector::Route::Smet(
                    crate::proto::EvpnSmetSelector {
                        ethernet_tag: 7,
                        source: view.source,
                        group: view.group,
                        originator_ip: view.originator_ip,
                    },
                )),
            };
            assert_eq!(
                super::selector_to_json(&key),
                serde_json::json!({
                    "rd": "65000:100", "smet": {
                        "ethernet_tag": 7, "source": source, "group": group, "originator_ip": originator
                    }
                })
            );
        }
        assert!(
            super::route_to_json(&crate::proto::EvpnRouteEntry::default())
                .get("smet")
                .is_none()
        );
    }

    #[tokio::test]
    async fn smet_listing_requests_forward_type_six_for_all_views() {
        let server = spawn_mock_server(None).await;
        super::list(
            crate::connection::connect(&server.addr, None)
                .await
                .unwrap(),
            Some(6),
            None,
            Some("65000:100".into()),
            true,
        )
        .await
        .unwrap();
        let request = server
            .state
            .last_list_evpn_page
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.route_type_filter, 6);
        assert_eq!(request.rd_filter, "65000:100");
        for received in [true, false] {
            super::list_peer(
                crate::connection::connect(&server.addr, None)
                    .await
                    .unwrap(),
                received,
                crate::proto::ListPeerEvpnRoutesRequest {
                    neighbor_address: "192.0.2.2".into(),
                    route_type_filter: 6,
                    rd_filter: "65000:100".into(),
                    page_size: 25,
                    page_token: "opaque".into(),
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
            let request = if received {
                server
                    .state
                    .last_list_received_evpn
                    .lock()
                    .await
                    .clone()
                    .unwrap()
            } else {
                server
                    .state
                    .last_list_advertised_evpn
                    .lock()
                    .await
                    .clone()
                    .unwrap()
            };
            assert_eq!(request.route_type_filter, 6);
            assert_eq!(request.rd_filter, "65000:100");
            assert_eq!(request.page_size, 25);
            assert_eq!(request.page_token, "opaque");
        }
    }

    #[test]
    fn evpn_selector_json_projection_covers_variants() {
        use crate::proto::evpn_route_selector::Route;
        use crate::proto::{
            EvpnEadSelector, EvpnEsSelector, EvpnImetSelector, EvpnIpPrefixSelector,
            EvpnMacIpSelector,
        };
        let cases = [
            (
                Route::EadPerEs(EvpnEadSelector {
                    esi: "esi".into(),
                    ethernet_tag: u32::MAX,
                }),
                serde_json::json!({"rd":"65000:1","ead_per_es":{"esi":"esi","ethernet_tag":u32::MAX}}),
            ),
            (
                Route::EadPerEvi(EvpnEadSelector {
                    esi: "esi".into(),
                    ethernet_tag: 7,
                }),
                serde_json::json!({"rd":"65000:1","ead_per_evi":{"esi":"esi","ethernet_tag":7}}),
            ),
            (
                Route::MacIp(EvpnMacIpSelector {
                    ethernet_tag: 8,
                    mac: "02:00:00:00:00:01".into(),
                    ip: "".into(),
                }),
                serde_json::json!({"rd":"65000:1","mac_ip":{"ethernet_tag":8,"mac":"02:00:00:00:00:01","ip":""}}),
            ),
            (
                Route::Imet(EvpnImetSelector {
                    ethernet_tag: 9,
                    originator_ip: "192.0.2.1".into(),
                }),
                serde_json::json!({"rd":"65000:1","imet":{"ethernet_tag":9,"originator_ip":"192.0.2.1"}}),
            ),
            (
                Route::Es(EvpnEsSelector {
                    esi: "esi".into(),
                    originator_ip: "192.0.2.2".into(),
                }),
                serde_json::json!({"rd":"65000:1","es":{"esi":"esi","originator_ip":"192.0.2.2"}}),
            ),
            (
                Route::IpPrefix(EvpnIpPrefixSelector {
                    ethernet_tag: 10,
                    prefix: "2001:db8::/32".into(),
                }),
                serde_json::json!({"rd":"65000:1","ip_prefix":{"ethernet_tag":10,"prefix":"2001:db8::/32"}}),
            ),
        ];
        for (route, expected) in cases {
            let key = crate::proto::EvpnRouteSelector {
                rd: "65000:1".into(),
                route: Some(route),
            };
            assert_eq!(super::selector_to_json(&key), expected);
        }
        assert_eq!(
            super::selector_to_json(&crate::proto::EvpnRouteSelector {
                rd: "65000:1".into(),
                route: None
            }),
            serde_json::json!({"rd":"65000:1"})
        );
    }

    #[test]
    fn evpn_page_and_explain_json_projection_covers_envelopes() {
        // Route payloads and modifications have their own exhaustive projection
        // fixtures. Distinct rows here detect accidentally swapping their roles.
        let route = |peer: &str| crate::proto::EvpnRouteEntry {
            peer_address: peer.into(),
            ..Default::default()
        };
        let row = |peer: &str| super::route_to_json(&route(peer));
        let mut page = crate::proto::ListPeerEvpnRoutesResponse {
            routes: vec![route("first"), route("second")],
            next_page_token: "opaque".into(),
            total_count: u64::MAX,
            page_version: Some(crate::proto::RoutePageVersion {
                epoch: 17,
                generation: 19,
            }),
        };
        assert_eq!(
            super::peer_page_to_json(&page, "fe80::2%eth0", true),
            serde_json::json!({
                "view":"received","neighbor":"fe80::2%eth0","routes":[row("first"),row("second")],
                "next_page_token":"opaque","total_count":u64::MAX,"page_version":{"epoch":"17","generation":19}
            })
        );
        page.routes.clear();
        page.next_page_token.clear();
        page.total_count = 0;
        page.page_version = None;
        assert_eq!(
            super::peer_page_to_json(&page, "192.0.2.1", false),
            serde_json::json!({
                "view":"advertised","neighbor":"192.0.2.1","routes":[],"next_page_token":"","total_count":0,"page_version":null
            })
        );
        let response = crate::proto::ExplainEvpnRouteResponse {
            key: Some(crate::proto::EvpnRouteSelector {
                rd: "65000:1".into(),
                route: None,
            }),
            received_from: "received-from".into(),
            received_from_interface: String::new(),
            received: Some(route("received")),
            best: Some(route("best")),
            selection_best: Some(route("selection")),
            compared: Some(route("compared")),
            candidate_count: u64::MAX,
            selection_reason: Some(crate::proto::ExplainReason {
                code: "best-code".into(),
                message: "selection message".into(),
            }),
            selection_deferred: true,
            export: Some(crate::proto::ExplainEvpnExport {
                peer_address: "destination".into(),
                peer_interface: String::new(),
                decision: crate::proto::ExplainDecision::Deny as i32,
                reasons: vec![crate::proto::ExplainReason {
                    code: "deny-code".into(),
                    message: "export message".into(),
                }],
                gates: vec![crate::proto::ExportGateStep {
                    gate: "gate".into(),
                    code: "gate-code".into(),
                    verdict: crate::proto::ExportGateVerdict::Stop as i32,
                    detail: "gate detail".into(),
                }],
                modifications: Some(crate::proto::ExplainModifications::default()),
                staged: Some(route("staged")),
                advertised: Some(route("advertised")),
                already_advertised: true,
                outbound_dirty: false,
            }),
            srv6_argument: None,
        };
        assert_eq!(
            super::explain_to_json(&response),
            serde_json::json!({
                "key":{"rd":"65000:1"},"received_from":"received-from","received":row("received"),
                "best":row("best"),"selection_best":row("selection"),"compared":row("compared"),
                "candidate_count":u64::MAX,"selection_reason":{"code":"best-code","message":"selection message"},
                "selection_deferred":true,"export":{"peer_address":"destination","decision":"deny",
                    "reasons":[{"code":"deny-code","message":"export message"}],
                    "gates":[{"gate":"gate","code":"gate-code","verdict":"stop","detail":"gate detail"}],
                    "modifications":serde_json::to_value(crate::commands::rib::modifications_to_json(Some(&crate::proto::ExplainModifications::default()))).unwrap(),"staged":row("staged"),"advertised":row("advertised"),
                    "already_advertised":true,"outbound_dirty":false}
            })
        );
        assert_eq!(
            super::explain_to_json(&crate::proto::ExplainEvpnRouteResponse::default()),
            serde_json::json!({
                "key":null,"received_from":"","received":null,"best":null,"selection_best":null,"compared":null,
                "candidate_count":0,"selection_reason":null,"selection_deferred":false,"export":null
            })
        );
    }

    fn assert_evpn_peer_page_floor(value: &serde_json::Value, shape: &serde_json::Value) {
        let json_type = |value: &serde_json::Value| match value {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "boolean",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::Object(_) => "object",
        };
        let object = value.as_object().expect("pinned EVPN JSON is an object");
        for (required, floor) in [
            (true, &shape["required_json_types"]),
            (false, &shape["optional_json_types"]),
        ] {
            for (key, expected) in floor.as_object().unwrap() {
                let Some(field) = object.get(key) else {
                    assert!(
                        !required,
                        "required evpn-peer-page-v1 field {key:?} is absent"
                    );
                    continue;
                };
                let allowed: Vec<&str> = match expected {
                    serde_json::Value::String(kind) => vec![kind.as_str()],
                    serde_json::Value::Array(kinds) => {
                        kinds.iter().map(|kind| kind.as_str().unwrap()).collect()
                    }
                    _ => panic!("invalid evpn-peer-page-v1 type floor for {key:?}"),
                };
                assert!(
                    allowed.contains(&json_type(field)),
                    "evpn-peer-page-v1 field {key:?} changed JSON type: expected {allowed:?}, got {}",
                    json_type(field)
                );
            }
        }
    }

    #[test]
    fn evpn_peer_page_json_matches_inventory_floor() {
        let inventory: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/reference/v1-stable-surface.json"
        ))
        .unwrap();
        let contract = inventory["cli"]["test_pinned_json_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|contract| contract["id"] == "evpn-peer-page-v1")
            .expect("evpn-peer-page-v1 is inventoried");
        let experimental = contract["explicitly_experimental_json_fields"]
            .as_array()
            .unwrap();
        // The scoped RR role covers type-filtered Type 1-5 pages only.
        let routes: Vec<_> = (1..=5)
            .map(|route_type| crate::proto::EvpnRouteEntry {
                route_type,
                rd: "65000:100".into(),
                next_hop: "192.0.2.1".into(),
                peer_address: "192.0.2.2".into(),
                ..Default::default()
            })
            .collect();
        for (received, page_version) in [
            (
                true,
                Some(crate::proto::RoutePageVersion {
                    epoch: 1,
                    generation: 2,
                }),
            ),
            (false, None),
        ] {
            let page = crate::proto::ListPeerEvpnRoutesResponse {
                routes: routes.clone(),
                next_page_token: String::new(),
                total_count: 5,
                page_version,
            };
            let value = super::peer_page_to_json(&page, "192.0.2.2", received);
            assert_evpn_peer_page_floor(&value, contract);
            for nested in contract["nested_json_contracts"].as_array().unwrap() {
                match nested["path"].as_str().unwrap() {
                    "page_version" => {
                        if !value["page_version"].is_null() {
                            assert_evpn_peer_page_floor(&value["page_version"], nested);
                        }
                    }
                    "routes[]" => {
                        let rows = value["routes"].as_array().unwrap();
                        assert_eq!(rows.len(), 5);
                        for row in rows {
                            assert_evpn_peer_page_floor(row, nested);
                            assert_ne!(row["route_type_name"], "unknown");
                            for field in experimental {
                                assert!(row.get(field.as_str().unwrap()).is_none());
                            }
                        }
                    }
                    path => panic!("unhandled evpn-peer-page-v1 nested path {path}"),
                }
            }
        }
    }

    #[test]
    fn evpn_runtime_json_projection_covers_all_fields() {
        // Exhaustive fixtures fence new API fields; full expected documents
        // fence renamed, dropped, or incorrectly sourced projected fields.
        let response = crate::proto::EvpnRuntimeState {
            generation: 101,
            lifecycle: 999,
            mutation_state: 999,
            evpn_instances_count: 104,
            evpn_ip_vrfs_count: 105,
            ethernet_segments_count: 106,
            ethernet_segment_member_vnis_count: 107,
            message: "message-value".to_string(),
        };
        assert_eq!(
            super::runtime_to_json(&response),
            serde_json::json!({
              "generation": 101,
              "lifecycle": "unknown",
              "mutation_state": "unknown",
              "evpn_instances_count": 104,
              "evpn_ip_vrfs_count": 105,
              "ethernet_segments_count": 106,
              "ethernet_segment_member_vnis_count": 107,
              "message": "message-value"
            })
        );
        let response = crate::proto::ManagedNetdevState {
            class: 999,
            name: "name-value".to_string(),
            desired: false,
            ownership_stamp: "ownership_stamp-value".to_string(),
            state: 999,
            reason: "reason-value".to_string(),
            ifindex: Some(107),
            observed_vlan_filtering: Some(true),
            observed_stamps: vec!["observed_stamps-value".to_string()],
            observed_vni: Some(110),
            observed_local: Some("observed_local-value".to_string()),
            observed_dstport: Some(112),
            observed_learning_disabled: Some(false),
            observed_collect_metadata: Some(true),
            observed_vnifilter: Some(false),
            observed_bridge: Some("observed_bridge-value".to_string()),
            observed_table_id: Some(117),
            observed_up: Some(true),
            observed_master: Some("observed_master-value".to_string()),
            observed_router_mac: Some("observed_router_mac-value".to_string()),
            observed_vlan: Some(121),
        };
        let response = crate::proto::ListManagedNetdevsResponse {
            netdevs: vec![response],
        };
        let response = &response.netdevs[0];
        assert_eq!(
            super::managed_netdev_to_json(response),
            serde_json::json!({
              "class": "unknown",
              "name": "name-value",
              "desired": false,
              "ownership_stamp": "ownership_stamp-value",
              "state": "unknown",
              "reason": "reason-value",
              "ifindex": 107,
              "observed_vlan_filtering": true,
              "observed_stamps": [
                "observed_stamps-value"
              ],
              "observed_vni": 110,
              "observed_local": "observed_local-value",
              "observed_dstport": 112,
              "observed_learning_disabled": false,
              "observed_collect_metadata": true,
              "observed_vnifilter": false,
              "observed_bridge": "observed_bridge-value",
              "observed_table_id": 117,
              "observed_up": true,
              "observed_master": "observed_master-value",
              "observed_router_mac": "observed_router_mac-value",
              "observed_vlan": 121
            })
        );
        let response = crate::proto::ListEvpnNexthopsResponse {
            groups: vec![crate::proto::EvpnFdbNexthopGroup {
                vni: 101,
                esi: "esi-value".to_string(),
                ethernet_tag: "ethernet_tag-value".to_string(),
                group_id: 104,
                members: vec![crate::proto::EvpnFdbNexthopMember {
                    gateway: "gateway-value".to_string(),
                    nexthop_id: 102,
                }],
                ref_macs: vec!["ref_macs-value".to_string()],
            }],
            orphan_nexthops_count: 102,
            pending_delete_count: 103,
            drift_recovery_disabled: true,
            l3_orphan_nexthops_count: 105,
            l3_pending_delete_count: 106,
        };
        assert_eq!(
            super::fdb_nexthops_to_json(&response),
            serde_json::json!({
              "groups": [
                {
                  "vni": 101,
                  "esi": "esi-value",
                  "ethernet_tag": "ethernet_tag-value",
                  "group_id": 104,
                  "members": [
                    {
                      "gateway": "gateway-value",
                      "nexthop_id": 102
                    }
                  ],
                  "ref_macs": [
                    "ref_macs-value"
                  ]
                }
              ],
              "orphan_nexthops_count": 102,
              "pending_delete_count": 103,
              "l3_orphan_nexthops_count": 105,
              "l3_pending_delete_count": 106,
              "drift_recovery_disabled": true
            })
        );
        let response = crate::proto::ListEthernetSegmentsResponse {
            segments: vec![crate::proto::EthernetSegmentState {
                esi: "esi-value".to_string(),
                member_vnis: vec![102],
                redundancy_mode: "redundancy_mode-value".to_string(),
                df_algorithm: "df_algorithm-value".to_string(),
                df_preference: 105,
                df_dont_preempt: true,
                originator_ip: "originator_ip-value".to_string(),
                drained: true,
                drain_reasons: vec!["drain_reasons-value".to_string()],
                members: vec![crate::proto::EthernetSegmentMemberState {
                    vni: 101,
                    df_role: "df_role-value".to_string(),
                    bum_forwarding_action: "bum_forwarding_action-value".to_string(),
                    bridge: "bridge-value".to_string(),
                    same_esi_bias_eligible: false,
                }],
                ac_gate_state: "ac_gate_state-value".to_string(),
                ac_gate_interface: "ac_gate_interface-value".to_string(),
                fdb_nexthop_groups_count: 113,
                fdb_nexthop_ref_macs_count: 114,
                advertised_df_preference: 115,
                advertised_df_dont_preempt: false,
                df_recovery_pending: true,
                df_recovery_remaining_ms: 118,
            }],
        };
        assert_eq!(
            super::ethernet_segments_to_json(&response),
            serde_json::json!({
              "segments": [
                {
                  "esi": "esi-value",
                  "member_vnis": [
                    102
                  ],
                  "redundancy_mode": "redundancy_mode-value",
                  "df_algorithm": "df_algorithm-value",
                  "df_preference": 105,
                  "df_dont_preempt": true,
                  "advertised_df_preference": 115,
                  "advertised_df_dont_preempt": false,
                  "df_recovery_pending": true,
                  "df_recovery_remaining_ms": 118,
                  "originator_ip": "originator_ip-value",
                  "drained": true,
                  "drain_reasons": [
                    "drain_reasons-value"
                  ],
                  "members": [
                    {
                      "vni": 101,
                      "df_role": "df_role-value",
                      "bum_forwarding_action": "bum_forwarding_action-value",
                      "bridge": "bridge-value",
                      "same_esi_bias_eligible": false
                    }
                  ],
                  "ac_gate_state": "ac_gate_state-value",
                  "ac_gate_interface": "ac_gate_interface-value",
                  "fdb_nexthop_groups_count": 113,
                  "fdb_nexthop_ref_macs_count": 114
                }
              ]
            })
        );
        let response = crate::proto::IpVrfState {
            name: "name-value".to_string(),
            vni: 102,
            rd: "rd-value".to_string(),
            route_targets: vec!["route_targets-value".to_string()],
            local_vtep_ip: "local_vtep_ip-value".to_string(),
            router_mac: "router_mac-value".to_string(),
            vrf_device: "vrf_device-value".to_string(),
            l3vxlan_device: "l3vxlan_device-value".to_string(),
            table_id: 109,
            readiness_state: 999,
            vrf_ifindex: 111,
            l3vxlan_ifindex: 112,
            not_ready_reasons: vec!["not_ready_reasons-value".to_string()],
            originated_routes_count: 114,
            installed_routes_count: 115,
            remote_prefix_drop_counts: vec![crate::proto::IpVrfRemotePrefixDropCount {
                reason: "reason-value".to_string(),
                count: 102,
            }],
        };
        let response = crate::proto::ListIpVrfsResponse {
            ip_vrfs: vec![response],
        };
        let response = &response.ip_vrfs[0];
        assert_eq!(
            super::ip_vrf_to_json(response),
            serde_json::json!({
              "name": "name-value",
              "vni": 102,
              "rd": "rd-value",
              "route_targets": [
                "route_targets-value"
              ],
              "local_vtep_ip": "local_vtep_ip-value",
              "router_mac": "router_mac-value",
              "vrf_device": "vrf_device-value",
              "l3vxlan_device": "l3vxlan_device-value",
              "table_id": 109,
              "vrf_ifindex": 111,
              "l3vxlan_ifindex": 112,
              "not_ready_reasons": [
                "not_ready_reasons-value"
              ],
              "originated_routes_count": 114,
              "installed_routes_count": 115,
              "remote_prefix_drop_counts": [
                {
                  "reason": "reason-value",
                  "count": 102
                }
              ],
              "readiness": "unknown"
            })
        );
        let response = crate::proto::EvpnInstanceState {
            vni: 101,
            rd: "rd-value".to_string(),
            route_targets: vec!["route_targets-value".to_string()],
            local_vtep_ip: "local_vtep_ip-value".to_string(),
            bridge: "bridge-value".to_string(),
            advertise_svi_mac: true,
            originated_local_macs_count: 107,
            readiness_state: 999,
            not_ready_reason: "not_ready_reason-value".to_string(),
            bridge_vlan: Some(110),
            remote_route_drop_counts: vec![crate::proto::EvpnInstanceRemoteRouteDropCount {
                reason: "reason-value".to_string(),
                count: 111,
            }],
            service_interface: "service_interface-value".to_string(),
            ethernet_tag: 113,
            current_apply_failure_count: 2,
            latest_permanent_apply_error: "permission denied".into(),
        };
        let response = crate::proto::ListEvpnInstancesResponse {
            instances: vec![response],
            ..Default::default()
        };
        let response = &response.instances[0];
        assert_eq!(
            super::evpn_instance_to_json(response),
            serde_json::json!({
              "vni": 101,
              "rd": "rd-value",
              "route_targets": [
                "route_targets-value"
              ],
              "local_vtep_ip": "local_vtep_ip-value",
              "bridge": "bridge-value",
              "service_interface": "service_interface-value",
              "ethernet_tag": 113,
              "advertise_svi_mac": true,
              "originated_local_macs_count": 107,
              "not_ready_reason": "not_ready_reason-value",
              "bridge_vlan": 110,
              "remote_route_drop_counts": [
                {
                  "reason": "reason-value",
                  "count": 111
                }
              ],
              "readiness": "unknown",
              "current_apply_failure_count":2,
              "latest_permanent_apply_error":"permission denied"
            })
        );
    }

    #[test]
    fn evpn_mutation_and_quarantine_json_projection_covers_responses() {
        let clear = crate::proto::ClearDuplicateMacQuarantineResponse {
            cleared: false,
            message: "already clear".into(),
        };
        assert_eq!(
            super::clear_duplicate_mac_json(100, "02:00:00:00:00:01", &clear),
            serde_json::json!({"vni":100,"mac":"02:00:00:00:00:01","cleared":false,"message":"already clear"})
        );
        let drain = crate::proto::SetEthernetSegmentDrainResponse {
            drained: true,
            changed: false,
            member_vni_count: 3,
            message: "link remains down".into(),
            reasons: vec!["link".into()],
        };
        assert_eq!(
            super::es_drain_json("03:00:00:00:00:00:00:00:00:01", &drain),
            serde_json::json!({"esi":"03:00:00:00:00:00:00:00:00:01", "drained":true,
                "changed":false,"member_vni_count":3,"message":"link remains down","reasons":["link"]})
        );
        let mut response = crate::proto::ListDuplicateMacQuarantinesResponse {
            quarantines: vec![crate::proto::DuplicateMacQuarantine {
                vni: 100,
                mac: "02:00:00:00:00:01".into(),
            }],
            omitted: u64::MAX,
            complete: false,
        };
        assert_eq!(
            super::duplicate_mac_quarantines_json(&response),
            serde_json::json!({
                "quarantines":[{"vni":100,"mac":"02:00:00:00:00:01"}],"omitted":u64::MAX,"complete":false
            })
        );
        response.quarantines.clear();
        response.omitted = 0;
        response.complete = true;
        assert_eq!(
            super::duplicate_mac_quarantines_json(&response),
            serde_json::json!({"quarantines":[],"omitted":0,"complete":true})
        );
    }

    #[test]
    fn evpn_json_projects_only_rows_the_serializer_reaches() {
        for count in [8, 32] {
            let routes = vec![crate::proto::EvpnRouteEntry::default(); count];
            super::PROJECTED_ROWS.set(0);
            // Allow the sequence and first object to open, then fail the writer.
            let mut bytes = [0; 2];
            let error =
                serde_json::to_writer(&mut bytes[..], &super::JsonEvpnRoutes(&routes)).unwrap_err();
            assert!(error.is_io());
            assert_eq!(super::PROJECTED_ROWS.get(), 1);
        }
    }

    #[test]
    fn route_json_covers_proto_fields() {
        use prost::Message;
        let prefix_sid = crate::proto::PrefixSidView::decode(
            crate::test_support::mock_prefix_sid()
                .encode_to_vec()
                .as_slice(),
        )
        .unwrap();
        // Enumerate every generated field so API additions require an explicit
        // projection decision. The shared Prefix-SID fixture is exhaustive too.
        let routes = [
            crate::proto::EvpnRouteEntry {
                route_type: 2,
                rd: "65000:100".into(),
                esi: "00:01:02:03:04:05:06:07:08:09".into(),
                ethernet_tag: "7".into(),
                mac: "02:00:00:00:00:01".into(),
                ip: "192.0.2.10".into(),
                prefix: "192.0.2.0/24".into(),
                gateway: "192.0.2.1".into(),
                label: 100,
                label2: 200,
                next_hop: "198.51.100.1".into(),
                peer_address: "198.51.100.2".into(),
                // Rendered as part of `peer_address`, not as its own key.
                peer_interface: "eth0".into(),
                as_path: vec![65001, 65002],
                communities: vec![(65000 << 16) | 100, rustbgpd_wire::COMMUNITY_NO_EXPORT],
                extended_communities: vec![0x0002_fde8_0000_0064, u64::MAX],
                tunnel_type: 8,
                prefix_sid: Some(Box::new(prefix_sid.clone())),
                smet: None,
                stale: true,
                llgr_stale: true,
            },
            crate::proto::EvpnRouteEntry::default(),
        ];
        let rows = serde_json::to_value(super::JsonEvpnRoutes(&routes)).unwrap();
        assert_eq!(crate::test_support::extended_community_strings(&rows), 2);
        let rows = rows.as_array().unwrap();
        assert_eq!(
            rows[0],
            serde_json::json!({
                "route_type": 2,
                "route_type_name": "mac-ip",
                "rd": "65000:100",
                "esi": "00:01:02:03:04:05:06:07:08:09",
                "ethernet_tag": "7",
                "mac": "02:00:00:00:00:01",
                "ip": "192.0.2.10",
                "prefix": "192.0.2.0/24",
                "gateway": "192.0.2.1",
                "label": 100,
                "label2": 200,
                "next_hop": "198.51.100.1",
                "peer_address": "198.51.100.2",
                "as_path": [65001, 65002],
                "communities": ["65000:100", "NO_EXPORT"],
                "extended_communities": ["RT:65000:100", "0xffffffffffffffff"],
                "tunnel_type": 8,
                // Nested fields are pinned by the shared output projection test.
                "prefix_sid": crate::output::prefix_sid_json(&prefix_sid),
                "stale": true,
                "llgr_stale": true,
            })
        );
        assert_eq!(rows[1]["communities"], serde_json::json!([]));
        assert_eq!(rows[1]["extended_communities"], serde_json::json!([]));
        assert!(rows[1].get("prefix_sid").is_none());
        assert!(rows[1].get("stale").is_none());
        assert!(rows[1].get("llgr_stale").is_none());
        for (route, row) in routes.iter().zip(rows) {
            assert_eq!(&super::route_to_json(route), row);
        }
    }

    /// Build a realistic `EvpnInstanceTable` covering the field surface
    /// operators actually use: minimal instance, instance with bridge,
    /// instance with `advertise_svi_mac`, multi-RT instance.
    fn fixture_table() -> EvpnInstanceTable {
        let mut t = EvpnInstanceTable::new();
        t.insert(
            EvpnInstance::new(
                EvpnInstanceId::new(100).unwrap(),
                "65000:100".parse::<RouteDistinguisher>().unwrap(),
                vec!["65000:100".parse().unwrap()],
                "10.0.0.10".parse().unwrap(),
                None,
                false,
            )
            .unwrap(),
        )
        .unwrap();
        t.insert(
            EvpnInstance::new(
                EvpnInstanceId::new(200).unwrap(),
                "65000:200".parse::<RouteDistinguisher>().unwrap(),
                vec![
                    "65000:200".parse::<RouteTarget>().unwrap(),
                    "65000:201".parse().unwrap(),
                ],
                "10.0.0.10".parse().unwrap(),
                Some("br200".into()),
                true,
            )
            .unwrap()
            .with_bridge_vlan(Some(BridgeVlan::new(20).unwrap())),
        )
        .unwrap();
        t
    }

    #[tokio::test]
    async fn list_scoped_peer_sends_scoped_filter() {
        let server = spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();

        super::list(
            connection,
            Some(2),
            Some("fe80:0:0:0:0:0:0:2%eth0".to_string()),
            None,
            true,
        )
        .await
        .unwrap();

        let request = server
            .state
            .last_list_evpn_page
            .lock()
            .await
            .clone()
            .expect("EVPN request captured");
        assert_eq!(request.source_peer_filter, "fe80:0:0:0:0:0:0:2%eth0");
        assert_eq!(request.route_type_filter, 2);
        assert_eq!(request.page_size, crate::commands::rib::ROUTE_PAGE_SIZE);
    }

    #[tokio::test]
    async fn peer_views_forward_filters_and_one_page_without_legacy_fallback() {
        for received in [true, false] {
            let server = spawn_mock_server(None).await;
            server
                .state
                .list_peer_evpn_response
                .lock()
                .await
                .next_page_token = "next-page".into();
            let connection = crate::connection::connect(&server.addr, None)
                .await
                .unwrap();
            super::list_peer(
                connection,
                received,
                crate::proto::ListPeerEvpnRoutesRequest {
                    neighbor_address: "fe80:0:0:0:0:0:0:2%eth0".into(),
                    route_type_filter: 4,
                    rd_filter: "65000:100".into(),
                    page_size: 25,
                    page_token: "previous-page".into(),
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
            let received_request = server.state.last_list_received_evpn.lock().await.clone();
            let advertised_request = server.state.last_list_advertised_evpn.lock().await.clone();
            let request = if received {
                assert!(advertised_request.is_none());
                received_request.unwrap()
            } else {
                assert!(received_request.is_none());
                advertised_request.unwrap()
            };
            assert_eq!(request.neighbor_address, "fe80:0:0:0:0:0:0:2%eth0");
            assert_eq!(request.route_type_filter, 4);
            assert_eq!(request.rd_filter, "65000:100");
            assert_eq!(request.page_size, 25);
            assert_eq!(request.page_token, "previous-page");
        }
    }

    fn unique_uds_path() -> (TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix("rustbgpd-cli-evpn-it-")
            .tempdir()
            .unwrap();
        let path = dir.path().join("evpn.sock");
        (dir, path)
    }

    /// Spawn a real `EvpnServiceServer` over the given UDS path with the
    /// supplied table, returning a shutdown oneshot. The caller drops
    /// the sender to terminate the server.
    fn spawn_real_evpn_server(path: PathBuf, table: Arc<EvpnInstanceTable>) -> oneshot::Sender<()> {
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let svc = EvpnService::new(table);
        tokio::spawn(async move {
            Server::builder()
                .add_service(EvpnServiceServer::new(svc))
                .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        shutdown_tx
    }

    /// Wait briefly for the server to start accepting connections so
    /// the test isn't racy on cold startup.
    async fn wait_for_uds(path: &std::path::Path) {
        for _ in 0..50 {
            if path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("UDS at {} did not appear within 500ms", path.display());
    }

    /// Build a tonic channel hitting the given UDS path. Mirrors the
    /// production `connection::connect` UDS path without the auth /
    /// rendering layers.
    async fn uds_channel(path: PathBuf) -> tonic::transport::Channel {
        let connector = service_fn(move |_: tonic::transport::Uri| {
            let path = path.clone();
            async move {
                let stream = tokio::net::UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        });
        tonic::transport::Endpoint::try_from("http://[::]:0")
            .unwrap()
            .connect_with_connector(connector)
            .await
            .unwrap()
    }

    /// Direct gRPC-client integration: asserts the wire shape end-to-end
    /// (resolved domain table → tonic service → proto bytes → generated
    /// client → deserialized response). This is the structural test —
    /// every operator-visible field lives at exactly the expected
    /// position with the expected canonical formatting.
    #[tokio::test]
    async fn evpn_service_returns_resolved_table_over_grpc() {
        let (_dir, path) = unique_uds_path();
        let table = Arc::new(fixture_table());
        let _shutdown = spawn_real_evpn_server(path.clone(), table);
        wait_for_uds(&path).await;

        let channel = uds_channel(path.clone()).await;
        let mut client = EvpnServiceClient::new(channel);
        let resp = client
            .list_evpn_instances(Request::new(ListEvpnInstancesRequest {}))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.instances.len(), 2, "fixture installs two instances");

        // Sorted by VNI ascending — pin the contract that EvpnService
        // surfaces in stable VNI order so CLI output and any
        // diff-against-prior tooling stays deterministic.
        let row100 = &resp.instances[0];
        assert_eq!(row100.vni, 100);
        assert_eq!(row100.rd, "65000:100");
        assert_eq!(row100.local_vtep_ip, "10.0.0.10");
        assert_eq!(row100.route_targets, vec!["65000:100"]);
        assert!(row100.bridge.is_empty(), "no bridge on minimal instance");
        assert!(!row100.advertise_svi_mac);
        assert_eq!(row100.originated_local_macs_count, 0);
        assert_eq!(
            row100.readiness_state,
            crate::proto::EvpnInstanceReadinessState::EvpnInstanceReadinessUnbound as i32
        );
        assert!(row100.not_ready_reason.is_empty());

        let row200 = &resp.instances[1];
        assert_eq!(row200.vni, 200);
        assert_eq!(row200.rd, "65000:200");
        assert_eq!(row200.bridge, "br200");
        assert_eq!(row200.bridge_vlan, Some(20));
        assert!(row200.advertise_svi_mac);
        assert_eq!(row200.originated_local_macs_count, 0);
        assert_eq!(
            row200.readiness_state,
            crate::proto::EvpnInstanceReadinessState::EvpnInstanceReadinessUnknown as i32
        );
        // RTs preserved in the canonicalized order EvpnInstance::new
        // produces (sorted + deduped).
        assert_eq!(row200.route_targets, vec!["65000:200", "65000:201"]);

        let _ = std::fs::remove_file(&path);
    }

    /// CLI render integration: drives the real `list_instances` command
    /// function against the real server. Doesn't assert stdout (would
    /// require redirection plumbing the existing CLI tests don't have)
    /// — proves the command's gRPC client construction, request
    /// serialization, response deserialization, and render branches all
    /// execute without panic / error against a populated table.
    #[tokio::test]
    async fn list_instances_command_runs_against_real_service() {
        let (_dir, path) = unique_uds_path();
        let table = Arc::new(fixture_table());
        let _shutdown = spawn_real_evpn_server(path.clone(), table);
        wait_for_uds(&path).await;

        let addr = format!("unix://{}", path.display());
        let connection = crate::connection::connect(&addr, None).await.unwrap();

        // Both render branches: human and JSON.
        super::list_instances(connection, false).await.unwrap();
        let connection = crate::connection::connect(&addr, None).await.unwrap();
        super::list_instances(connection, true).await.unwrap();

        let _ = std::fs::remove_file(&path);
    }

    /// Empty-table case: `[[evpn_instances]]` is empty (RR-only
    /// deployment). The service must surface an empty list cleanly,
    /// not error or panic on the empty Arc.
    #[tokio::test]
    async fn empty_table_returns_empty_list() {
        let (_dir, path) = unique_uds_path();
        let table = Arc::new(EvpnInstanceTable::new());
        let _shutdown = spawn_real_evpn_server(path.clone(), table);
        wait_for_uds(&path).await;

        let channel = uds_channel(path.clone()).await;
        let mut client = EvpnServiceClient::new(channel);
        let resp = client
            .list_evpn_instances(Request::new(ListEvpnInstancesRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(resp.instances.is_empty());

        // CLI render of empty list shouldn't error either.
        let connection = crate::connection::connect(&format!("unix://{}", path.display()), None)
            .await
            .unwrap();
        super::list_instances(connection, false).await.unwrap();

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn diagnose_metric_filter_keeps_only_key_evpn_samples() {
        let text = r#"
# HELP evpn_local_originations_total help
evpn_local_originations_total{action="inject"} 3
bgp_messages_sent_total{peer="10.0.0.1",type="update"} 4
evpn_duplicate_mac_first_move_timestamp_seconds{vni="100",mac="02:aa:bb:cc:dd:01"} 1778188000
evpn_duplicate_mac_moves_total{vni="100",mac="02:aa:bb:cc:dd:01"} 2
"#;

        assert_eq!(
            super::extract_key_evpn_metric_lines(text),
            vec![
                "evpn_local_originations_total{action=\"inject\"} 3",
                "evpn_duplicate_mac_first_move_timestamp_seconds{vni=\"100\",mac=\"02:aa:bb:cc:dd:01\"} 1778188000",
                "evpn_duplicate_mac_moves_total{vni=\"100\",mac=\"02:aa:bb:cc:dd:01\"} 2",
            ]
        );
    }

    #[tokio::test]
    async fn diagnose_command_runs_against_real_mock_services() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::diagnose(connection, false).await.unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::diagnose(connection, true).await.unwrap();
    }

    #[tokio::test]
    async fn runtime_command_runs_against_mock_service() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::runtime(connection, false).await.unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::runtime(connection, true).await.unwrap();
    }

    #[tokio::test]
    async fn list_nexthops_command_runs_against_mock_service() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_nexthops(connection, false).await.unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_nexthops(connection, true).await.unwrap();
    }

    #[tokio::test]
    async fn list_managed_netdevs_command_runs_against_mock_service() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_managed_netdevs(connection, false)
            .await
            .unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_managed_netdevs(connection, true).await.unwrap();
    }

    #[test]
    fn managed_netdev_json_shape_is_stable() {
        let value = super::managed_netdev_to_json(&crate::proto::ManagedNetdevState {
            class: crate::proto::ManagedNetdevClass::Bridge as i32,
            name: "br100".to_string(),
            desired: true,
            ownership_stamp: "rustbgpd:bridge:leaf-1:br100".to_string(),
            state: crate::proto::ManagedNetdevLifecycleState::ManagedNetdevStateOwnedSafe as i32,
            reason: String::new(),
            ifindex: Some(10),
            observed_vlan_filtering: Some(false),
            observed_stamps: vec!["rustbgpd:bridge:leaf-1:br100".to_string()],
            observed_vni: None,
            observed_vlan: None,
            observed_local: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
        });

        assert_eq!(value["class"], "bridge");
        assert_eq!(value["name"], "br100");
        assert_eq!(value["desired"], true);
        assert_eq!(value["ownership_stamp"], "rustbgpd:bridge:leaf-1:br100");
        assert_eq!(value["state"], "owned-safe");
        assert_eq!(value["ifindex"], 10);
        assert_eq!(value["observed_vlan_filtering"], false);
        assert!(value["observed_vni"].is_null());
        assert_eq!(value["observed_stamps"][0], "rustbgpd:bridge:leaf-1:br100");

        let vxlan = super::managed_netdev_to_json(&crate::proto::ManagedNetdevState {
            class: crate::proto::ManagedNetdevClass::Vxlan as i32,
            name: "vxlan100".to_string(),
            desired: true,
            ownership_stamp: "rustbgpd:vxlan:leaf-1:vxlan100".to_string(),
            state: crate::proto::ManagedNetdevLifecycleState::ManagedNetdevStateOwnedSafe as i32,
            reason: String::new(),
            ifindex: Some(20),
            observed_vlan_filtering: None,
            observed_stamps: vec!["rustbgpd:vxlan:leaf-1:vxlan100".to_string()],
            observed_vni: Some(100),
            observed_vlan: None,
            observed_local: Some("10.0.0.1".to_string()),
            observed_dstport: Some(4789),
            observed_learning_disabled: Some(true),
            observed_collect_metadata: Some(false),
            observed_vnifilter: Some(false),
            observed_bridge: Some("br100".to_string()),
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
        });
        assert_eq!(vxlan["class"], "vxlan");
        assert_eq!(vxlan["observed_vni"], 100);
        assert_eq!(vxlan["observed_local"], "10.0.0.1");
        assert_eq!(vxlan["observed_dstport"], 4789);
        assert_eq!(vxlan["observed_learning_disabled"], true);
        assert_eq!(vxlan["observed_collect_metadata"], false);
        assert_eq!(vxlan["observed_vnifilter"], false);
        assert_eq!(vxlan["observed_bridge"], "br100");

        let vrf = super::managed_netdev_to_json(&crate::proto::ManagedNetdevState {
            class: crate::proto::ManagedNetdevClass::Vrf as i32,
            name: "vrf100".to_string(),
            desired: true,
            ownership_stamp: "rustbgpd:vrf:leaf-1:vrf100".to_string(),
            state: crate::proto::ManagedNetdevLifecycleState::ManagedNetdevStateOwnedSafe as i32,
            reason: String::new(),
            ifindex: Some(30),
            observed_vlan_filtering: None,
            observed_stamps: vec!["rustbgpd:vrf:leaf-1:vrf100".to_string()],
            observed_vni: None,
            observed_vlan: None,
            observed_local: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: Some(5000),
            observed_up: Some(true),
            observed_master: None,
            observed_router_mac: None,
        });
        assert_eq!(vrf["class"], "vrf");
        assert_eq!(vrf["observed_table_id"], 5000);
        assert_eq!(vrf["observed_up"], true);

        let l3vxlan = super::managed_netdev_to_json(&crate::proto::ManagedNetdevState {
            class: crate::proto::ManagedNetdevClass::L3vxlan as i32,
            name: "l3vxlan100".to_string(),
            desired: true,
            ownership_stamp: "rustbgpd:l3vxlan:leaf-1:l3vxlan100".to_string(),
            state: crate::proto::ManagedNetdevLifecycleState::ManagedNetdevStateOwnedSafe as i32,
            reason: String::new(),
            ifindex: Some(40),
            observed_vlan_filtering: None,
            observed_stamps: vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan100".to_string()],
            observed_vni: Some(5000),
            observed_vlan: None,
            observed_local: Some("10.0.0.1".to_string()),
            observed_dstport: Some(4789),
            observed_learning_disabled: Some(true),
            observed_collect_metadata: Some(false),
            observed_vnifilter: Some(false),
            observed_bridge: None,
            observed_table_id: None,
            observed_up: Some(true),
            observed_master: Some("vrf100".to_string()),
            observed_router_mac: Some("02:00:00:00:00:01".to_string()),
        });
        assert_eq!(l3vxlan["class"], "l3vxlan");
        assert_eq!(l3vxlan["observed_master"], "vrf100");
        assert_eq!(l3vxlan["observed_router_mac"], "02:00:00:00:00:01");

        let vlan_upper = super::managed_netdev_to_json(&crate::proto::ManagedNetdevState {
            class: crate::proto::ManagedNetdevClass::VlanUpper as i32,
            name: "br100.10".to_string(),
            desired: true,
            ownership_stamp: "rustbgpd:vlan-upper:leaf-1:br100.10".to_string(),
            state: crate::proto::ManagedNetdevLifecycleState::ManagedNetdevStateOwnedSafe as i32,
            reason: String::new(),
            ifindex: Some(50),
            observed_vlan_filtering: None,
            observed_stamps: vec!["rustbgpd:vlan-upper:leaf-1:br100.10".to_string()],
            observed_vni: None,
            observed_vlan: Some(10),
            observed_local: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: Some("br100".to_string()),
            observed_table_id: None,
            observed_up: Some(true),
            observed_master: None,
            observed_router_mac: None,
        });
        assert_eq!(vlan_upper["class"], "vlan-upper");
        assert_eq!(vlan_upper["observed_bridge"], "br100");
        assert_eq!(vlan_upper["observed_vlan"], 10);
        assert_eq!(vlan_upper["observed_up"], true);
    }

    #[tokio::test]
    async fn clear_duplicate_mac_command_runs_against_mock_service() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::clear_duplicate_mac(connection, 100, "aa:bb:cc:dd:ee:ff".to_string(), false)
            .await
            .unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::clear_duplicate_mac(connection, 100, "aa:bb:cc:dd:ee:ff".to_string(), true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn duplicate_mac_quarantines_command_runs_in_human_and_json_modes() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_duplicate_mac_quarantines(connection, false)
            .await
            .unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_duplicate_mac_quarantines(connection, true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn es_drain_commands_run_against_mock_service() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::set_es_drain(
            connection,
            "00:11:22:33:44:55:66:77:88:99".to_string(),
            true,
            false,
        )
        .await
        .unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::set_es_drain(
            connection,
            "00:11:22:33:44:55:66:77:88:99".to_string(),
            false,
            true,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn es_list_command_runs_against_mock_service() {
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_ethernet_segments(connection, None, false)
            .await
            .unwrap();

        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        super::list_ethernet_segments(
            connection,
            Some("03:00:00:00:00:00:00:00:00:07".to_string()),
            true,
        )
        .await
        .unwrap();
    }

    #[test]
    fn fdb_nexthops_header_appends_l3_counts() {
        let header = super::fdb_nexthops_header(&crate::proto::ListEvpnNexthopsResponse {
            groups: Vec::new(),
            orphan_nexthops_count: 2,
            pending_delete_count: 1,
            l3_orphan_nexthops_count: 4,
            l3_pending_delete_count: 3,
            drift_recovery_disabled: true,
        });
        assert_eq!(
            header,
            "FDB nexthop groups: 0 orphan-nexthops=2 pending-deletes=1 \
             drift-recovery-disabled=true l3-orphan-nexthops=4 l3-pending-deletes=3"
        );
    }

    #[test]
    fn fdb_nexthops_json_shape_is_stable() {
        let value = super::fdb_nexthops_to_json(&crate::proto::ListEvpnNexthopsResponse {
            groups: vec![crate::proto::EvpnFdbNexthopGroup {
                vni: 100,
                esi: "03:00:00:00:00:00:00:00:00:07".to_string(),
                ethernet_tag: "0".to_string(),
                group_id: 0x4000_0001,
                members: vec![crate::proto::EvpnFdbNexthopMember {
                    gateway: "10.0.0.2".to_string(),
                    nexthop_id: 0x3000_0001,
                }],
                ref_macs: vec!["02:aa:bb:cc:dd:01".to_string()],
            }],
            orphan_nexthops_count: 2,
            pending_delete_count: 1,
            l3_orphan_nexthops_count: 4,
            l3_pending_delete_count: 3,
            drift_recovery_disabled: true,
        });

        assert_eq!(value["orphan_nexthops_count"], 2);
        assert_eq!(value["pending_delete_count"], 1);
        assert_eq!(value["l3_orphan_nexthops_count"], 4);
        assert_eq!(value["l3_pending_delete_count"], 3);
        assert_eq!(value["drift_recovery_disabled"], true);
        assert_eq!(value["groups"][0]["vni"], 100);
        assert_eq!(value["groups"][0]["esi"], "03:00:00:00:00:00:00:00:00:07");
        assert_eq!(value["groups"][0]["ethernet_tag"], "0");
        assert_eq!(value["groups"][0]["group_id"], 0x4000_0001);
        assert_eq!(value["groups"][0]["members"][0]["gateway"], "10.0.0.2");
        assert_eq!(value["groups"][0]["members"][0]["nexthop_id"], 0x3000_0001);
        assert_eq!(value["groups"][0]["ref_macs"][0], "02:aa:bb:cc:dd:01");
    }

    #[test]
    fn ethernet_segments_json_shape_is_stable() {
        let value = super::ethernet_segments_to_json(&crate::proto::ListEthernetSegmentsResponse {
            segments: vec![crate::proto::EthernetSegmentState {
                esi: "03:00:00:00:00:00:00:00:00:07".to_string(),
                member_vnis: vec![100],
                redundancy_mode: "single-active".to_string(),
                df_algorithm: "highest-preference".to_string(),
                df_preference: 500,
                df_dont_preempt: true,
                originator_ip: "10.0.0.1".to_string(),
                drained: true,
                drain_reasons: vec!["operator".to_string(), "link".to_string()],
                members: vec![crate::proto::EthernetSegmentMemberState {
                    vni: 100,
                    df_role: "nondf".to_string(),
                    bum_forwarding_action: "suppress".to_string(),
                    bridge: "br100".to_string(),
                    same_esi_bias_eligible: false,
                }],
                ac_gate_state: "blocked".to_string(),
                ac_gate_interface: "eth1".to_string(),
                fdb_nexthop_groups_count: 1,
                fdb_nexthop_ref_macs_count: 2,
                advertised_df_preference: 200,
                advertised_df_dont_preempt: false,
                df_recovery_pending: false,
                df_recovery_remaining_ms: 0,
            }],
        });

        assert_eq!(value["segments"][0]["esi"], "03:00:00:00:00:00:00:00:00:07");
        assert_eq!(value["segments"][0]["member_vnis"][0], 100);
        assert_eq!(value["segments"][0]["redundancy_mode"], "single-active");
        assert_eq!(value["segments"][0]["df_algorithm"], "highest-preference");
        assert_eq!(value["segments"][0]["df_preference"], 500);
        assert_eq!(value["segments"][0]["advertised_df_preference"], 200);
        assert_eq!(value["segments"][0]["advertised_df_dont_preempt"], false);
        assert_eq!(value["segments"][0]["df_recovery_pending"], false);
        assert_eq!(value["segments"][0]["drained"], true);
        assert_eq!(value["segments"][0]["drain_reasons"][0], "operator");
        assert_eq!(value["segments"][0]["members"][0]["df_role"], "nondf");
        assert_eq!(value["segments"][0]["members"][0]["bridge"], "br100");
        assert_eq!(value["segments"][0]["ac_gate_state"], "blocked");
        assert_eq!(value["segments"][0]["fdb_nexthop_ref_macs_count"], 2);
    }

    #[test]
    fn ethernet_segment_human_shows_advertised_df_and_recovery() {
        let mut segment = crate::proto::EthernetSegmentState {
            df_preference: 500,
            df_dont_preempt: true,
            advertised_df_preference: 200,
            df_recovery_pending: true,
            df_recovery_remaining_ms: 1500,
            ..Default::default()
        };
        let line = super::format_ethernet_segment_human(&segment);
        assert!(
            line.contains("df-pref=500 dont-preempt=true originator="),
            "{line}"
        );
        assert!(
            line.ends_with("adv-df-pref=200 adv-dont-preempt=false df-recovery=pending:1500ms"),
            "new fields append after existing columns: {line}"
        );
        segment.df_recovery_pending = false;
        assert!(super::format_ethernet_segment_human(&segment).ends_with("df-recovery=none"));
    }

    #[test]
    fn ip_vrf_json_shape_includes_route_counts_and_readiness() {
        let value = super::ip_vrf_to_json(&crate::proto::IpVrfState {
            name: "blue".to_string(),
            vni: 5000,
            rd: "65000:5000".to_string(),
            route_targets: vec!["65000:5000".to_string()],
            local_vtep_ip: "10.0.0.1".to_string(),
            router_mac: "02:00:00:00:00:01".to_string(),
            vrf_device: "vrf-blue".to_string(),
            l3vxlan_device: "vni5000".to_string(),
            table_id: 5000,
            readiness_state: crate::proto::IpVrfReadinessState::IpVrfReadinessReady as i32,
            vrf_ifindex: 11,
            l3vxlan_ifindex: 12,
            not_ready_reasons: vec![],
            originated_routes_count: 3,
            installed_routes_count: 2,
            remote_prefix_drop_counts: vec![crate::proto::IpVrfRemotePrefixDropCount {
                reason: "unresolved_overlay_index_gateway".to_string(),
                count: 4,
            }],
        });

        assert_eq!(value["name"], "blue");
        assert_eq!(value["vni"], 5000);
        assert_eq!(value["readiness"], "ready");
        assert_eq!(value["originated_routes_count"], 3);
        assert_eq!(value["installed_routes_count"], 2);
        assert_eq!(
            value["remote_prefix_drop_counts"][0]["reason"],
            "unresolved_overlay_index_gateway"
        );
        assert_eq!(value["remote_prefix_drop_counts"][0]["count"], 4);
    }

    #[test]
    fn evpn_instance_human_and_json_render_remote_route_drop_counts() {
        let mut inst = crate::proto::EvpnInstanceState {
            vni: 100,
            rd: "65000:100".to_string(),
            route_targets: vec!["65000:100".to_string()],
            local_vtep_ip: "10.0.0.1".to_string(),
            bridge: "br100".to_string(),
            bridge_vlan: None,
            advertise_svi_mac: false,
            originated_local_macs_count: 3,
            readiness_state: crate::proto::EvpnInstanceReadinessState::EvpnInstanceReadinessReady
                as i32,
            not_ready_reason: String::new(),
            remote_route_drop_counts: vec![
                crate::proto::EvpnInstanceRemoteRouteDropCount {
                    reason: "ethernet_tag_mismatch".to_string(),
                    count: 2,
                },
                crate::proto::EvpnInstanceRemoteRouteDropCount {
                    reason: "vni_mismatch".to_string(),
                    count: 1,
                },
            ],
            service_interface: "vlan_based".to_string(),
            ethernet_tag: 0,
            current_apply_failure_count: 0,
            latest_permanent_apply_error: String::new(),
        };

        assert_eq!(
            super::format_evpn_instance_human(&inst),
            "vni=100 rd=65000:100 vtep=10.0.0.1 rts=[65000:100] readiness=ready bridge=br100 \
             originated-local-macs=3 current-apply-failures=0 remote-route-drops=[ethernet_tag_mismatch=2,vni_mismatch=1]"
        );
        let value = super::evpn_instance_to_json(&inst);
        assert_eq!(
            value["remote_route_drop_counts"],
            serde_json::json!([
                {"reason": "ethernet_tag_mismatch", "count": 2},
                {"reason": "vni_mismatch", "count": 1},
            ])
        );

        // No drops: the human field is omitted and JSON keeps an empty list.
        inst.remote_route_drop_counts.clear();
        assert!(!super::format_evpn_instance_human(&inst).contains("remote-route-drops"));
        assert_eq!(
            super::evpn_instance_to_json(&inst)["remote_route_drop_counts"],
            serde_json::json!([])
        );
    }

    /// ADR-0092 amendment D: a bundle member shows its service interface and
    /// Ethernet Tag; a VLAN-Based row keeps its human line unchanged, and a
    /// daemon that predates the fields reads as VLAN-Based in JSON.
    #[test]
    fn evpn_instance_human_and_json_render_service_interface_and_tag() {
        let mut inst = crate::proto::EvpnInstanceState {
            vni: 10010,
            rd: "65000:10010".to_string(),
            route_targets: vec!["65000:100".to_string()],
            local_vtep_ip: "10.0.0.1".to_string(),
            bridge: "br0".to_string(),
            bridge_vlan: Some(10),
            readiness_state: crate::proto::EvpnInstanceReadinessState::EvpnInstanceReadinessReady
                as i32,
            service_interface: "vlan_aware_bundle".to_string(),
            ethernet_tag: 10,
            ..Default::default()
        };
        assert_eq!(
            super::format_evpn_instance_human(&inst),
            "vni=10010 rd=65000:10010 vtep=10.0.0.1 rts=[65000:100] readiness=ready bridge=br0 \
             bridge-vlan=10 service=vlan-aware-bundle ethernet-tag=10 originated-local-macs=0 current-apply-failures=0"
        );
        let value = super::evpn_instance_to_json(&inst);
        assert_eq!(value["service_interface"], "vlan_aware_bundle");
        assert_eq!(value["ethernet_tag"], 10);

        inst.service_interface = String::new();
        inst.ethernet_tag = 0;
        assert!(!super::format_evpn_instance_human(&inst).contains("service="));
        let value = super::evpn_instance_to_json(&inst);
        assert_eq!(value["service_interface"], "vlan_based");
        assert_eq!(value["ethernet_tag"], 0);
    }

    #[test]
    fn evpn_instance_json_shape_includes_readiness() {
        let value = super::evpn_instance_to_json(&crate::proto::EvpnInstanceState {
            vni: 100,
            rd: "65000:100".to_string(),
            route_targets: vec!["65000:100".to_string()],
            local_vtep_ip: "10.0.0.1".to_string(),
            bridge: "br100".to_string(),
            bridge_vlan: Some(10),
            remote_route_drop_counts: vec![],
            advertise_svi_mac: true,
            originated_local_macs_count: 5,
            readiness_state: crate::proto::EvpnInstanceReadinessState::EvpnInstanceReadinessNotReady
                as i32,
            not_ready_reason: "bridge br100 is VLAN-aware (vlan_filtering=1)".to_string(),
            service_interface: "vlan_based".to_string(),
            ethernet_tag: 0,
            current_apply_failure_count: 0,
            latest_permanent_apply_error: String::new(),
        });

        assert_eq!(value["vni"], 100);
        assert_eq!(value["bridge"], "br100");
        assert_eq!(value["bridge_vlan"], 10);
        assert_eq!(value["advertise_svi_mac"], true);
        assert_eq!(value["originated_local_macs_count"], 5);
        assert_eq!(value["readiness"], "not-ready");
        assert_eq!(
            value["not_ready_reason"],
            "bridge br100 is VLAN-aware (vlan_filtering=1)"
        );
    }

    #[test]
    fn add_ip_prefix_args_require_route_target_and_router_mac_for_vxlan() {
        let rt = vec!["65000:5000".to_string()];

        let err = super::validate_add_ip_prefix_args(None, &rt, false).unwrap_err();
        assert!(err.to_string().contains("--router-mac"));

        let err = super::validate_add_ip_prefix_args(Some("   "), &rt, false).unwrap_err();
        assert!(err.to_string().contains("--router-mac"));

        let err =
            super::validate_add_ip_prefix_args(Some("02:00:00:00:50:00"), &[], false).unwrap_err();
        assert!(err.to_string().contains("--rt"));

        let err =
            super::validate_add_ip_prefix_args(Some("02:00:00:00:50:00"), &rt, true).unwrap_err();
        assert!(err.to_string().contains("--no-vxlan-encap"));

        super::validate_add_ip_prefix_args(None, &rt, true).unwrap();
        super::validate_add_ip_prefix_args(Some("02:00:00:00:50:00"), &rt, false).unwrap();
    }

    #[test]
    fn ip_prefix_args_reject_nonzero_ethernet_tag() {
        let err = super::validate_ip_prefix_ethernet_tag(100).unwrap_err();
        assert!(err.to_string().contains("--ethernet-tag 0"));
        super::validate_ip_prefix_ethernet_tag(0).unwrap();
    }
    #[test]
    fn exact_selector_parser_boundaries() {
        use super::{parse_esi, parse_exact_prefix, parse_mac, parse_page_rd, parse_rd};
        use crate::commands::neighbor::parse_peer_address;
        for value in [
            "0.0.0.0/0",
            "192.0.2.1/32",
            "::/0",
            "2001:db8::1/128",
            "2001:DB8::/32",
        ] {
            assert!(parse_exact_prefix(value).is_ok(), "{value}");
        }
        for value in [
            "192.0.2.1/0",
            "::1/0",
            "2001:db8::1/64",
            "192.0.2.1/31",
            "192.0.2.0/-1",
        ] {
            assert!(parse_exact_prefix(value).is_err(), "{value}");
        }
        assert_eq!(parse_mac("AA:BB:CC:DD:EE:FF").unwrap(), "aa:bb:cc:dd:ee:ff");
        for value in [
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "a:bb:cc:dd:ee:ff",
            "+a:bb:cc:dd:ee:ff",
        ] {
            assert!(parse_mac(value).is_err(), "{value}");
        }
        assert!(parse_esi("00:11:22:33:44:55:66:77:88:99").is_ok());
        assert!(parse_esi("00:11:22:33:44:55:66:77:88:9z").is_err());
        assert_eq!(parse_rd("65000:100").unwrap(), "65000:100");
        assert_eq!(parse_page_rd("65000:100").unwrap(), "65000:100");
        assert_eq!(
            parse_page_rd("0x00020000FDE80064").unwrap(),
            "0x00020000fde80064"
        );
        assert_eq!(
            parse_rd("0X00020000FDE80064").unwrap(),
            "0x00020000fde80064"
        );
        assert!(super::validate_peer_view("192.0.2.1", Some("0X00020000FDE80064")).is_ok());
        assert!(parse_page_rd("0x0002").is_err());
        assert!(parse_page_rd("0x00020000fde800zz").is_err());
        assert!(parse_rd("65536:65536").is_err());
        assert!(parse_peer_address("fe80::1%eth0").is_ok());
        for value in ["fe80::1%", "fe80::1%eth0%eth1", "192.0.2.1%eth0", "invalid"] {
            assert!(parse_peer_address(value).is_err(), "{value}");
        }
    }
}
