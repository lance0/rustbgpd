//! Entry point of the `api_ingress` fuzz target into the request parsers.

use std::net::IpAddr;

use prost::Message;
use tonic::Status;

use crate::event_service::filters;
use crate::{injection_service, neighbor_service, policy_service, proto, rib_service};

/// Number of request kinds that [`check_request`] knows.
pub const REQUEST_KINDS: u8 = 14;

fn decode<M: Message + Default>(bytes: &[u8]) -> Result<M, Status> {
    M::decode(bytes)
        .map_err(|error| Status::invalid_argument(format!("malformed request: {error}")))
}

/// Decode `payload` as the request `kind`, run the validation its handler
/// runs, and compare what was accepted with the request.
///
/// # Errors
/// The handler's status for a request it refuses.
///
/// # Panics
/// When an accepted request was converted to something else.
pub fn check_request(kind: u8, payload: &[u8]) -> Result<(), Status> {
    match kind {
        0 => filters::parse_watch_events_filter(&decode(payload)?, None).map(drop),
        1 => filters::parse_list_session_events_filter(&decode(payload)?).map(drop),
        2 => filters::parse_list_policy_events_filter(&decode(payload)?).map(drop),
        3 => filters::parse_list_evpn_events_filter(&decode(payload)?).map(drop),
        4 => route_distinguisher(payload),
        5 => {
            let line = crate::json_format::bgp_event_to_json_line(&decode(payload)?);
            let value: serde_json::Value = serde_json::from_str(&line).expect("event JSON");
            assert!(value.is_object() && !line.trim_end().contains('\n'));
            Ok(())
        }
        6 => crate::gnmi_service::validate_stream_subscription_list(&decode(payload)?).map(drop),
        7 => {
            let request: proto::SoftResetInRequest = decode(payload)?;
            if !request.families.is_empty() {
                neighbor_service::parse_families_proto(&request.families)?;
            }
            crate::peer_selector::parse_neighbor(
                "address",
                &request.address,
                &request.interface,
                None,
            )
            .map(drop)
        }
        8 => {
            let definition: proto::PolicyDefinition = decode(payload)?;
            let input = policy_service::proto_definition_to_input(definition.clone())?;
            assert_eq!(
                policy_service::input_definition_to_proto(&input),
                definition
            );
            Ok(())
        }
        9 => add_path(&decode(payload)?),
        10 => add_flowspec(decode(payload)?),
        11 => rib_service::RouteFilters::from_request(&decode(payload)?).map(drop),
        12 => rib_service::FibRouteFilters::from_request(&decode(payload)?, None).map(drop),
        _ => {
            let request: proto::AddNeighborRequest = decode(payload)?;
            let intent = request
                .intent
                .ok_or_else(|| Status::invalid_argument("intent is required"))?;
            neighbor_service::parse_presence_aware_create(intent).map(drop)
        }
    }
}

fn route_distinguisher(payload: &[u8]) -> Result<(), Status> {
    use crate::route_distinguisher::{format_rd, parse_family_rd, parse_originated_rd, parse_rd};

    let text = std::str::from_utf8(payload)
        .map_err(|error| Status::invalid_argument(format!("invalid RD text: {error}")))?;
    let rd = parse_rd(text)?;
    assert_eq!(parse_family_rd(text)?, Some(rd));
    assert_eq!(parse_rd(&format_rd(rd))?, rd);
    parse_originated_rd(text).map(drop)
}

fn add_path(request: &proto::AddPathRequest) -> Result<(), Status> {
    let route = injection_service::build_injected_route(request.clone())?;
    let served = rib_service::route_to_proto(&route, false);
    let address = |text: &str| text.parse::<IpAddr>().expect("accepted address");
    // The API contract: host bits are masked.
    let prefix = match address(&request.prefix) {
        IpAddr::V4(ip) => {
            let mask = u32::MAX.checked_shl(32 - request.prefix_length);
            IpAddr::V4((ip.to_bits() & mask.unwrap_or(0)).into())
        }
        IpAddr::V6(ip) => {
            let mask = u128::MAX.checked_shl(128 - request.prefix_length);
            IpAddr::V6((ip.to_bits() & mask.unwrap_or(0)).into())
        }
    };
    assert_eq!(address(&served.prefix), prefix);
    assert_eq!(served.prefix_length, request.prefix_length);
    let next_hop = address(&request.next_hop);
    let served_next_hop = address(&served.next_hop);
    assert!(
        served_next_hop == next_hop
            || served_next_hop.is_unspecified() && next_hop.is_unspecified(),
        "next hop {next_hop} became {served_next_hop}"
    );
    let large = |values: &[String]| -> Vec<Vec<u32>> {
        let parts = |value: &String| value.split(':').map(|part| part.parse().unwrap()).collect();
        values.iter().map(parts).collect()
    };
    assert_eq!(
        large(&served.large_communities),
        large(&request.large_communities)
    );
    assert_eq!(served.path_id, request.path_id);
    assert_eq!(served.origin, request.origin);
    assert_eq!(served.as_path, request.as_path);
    assert_eq!(served.med_attr, request.med);
    assert_eq!(served.local_pref_attr, request.local_pref);
    assert_eq!(served.communities, request.communities);
    assert_eq!(served.extended_communities, request.extended_communities);
    Ok(())
}

fn add_flowspec(request: proto::AddFlowSpecRequest) -> Result<(), Status> {
    let afi_safi = request.afi_safi;
    let route = injection_service::build_injected_flowspec(request)?;
    let served = rib_service::flowspec_route_to_proto(&route);
    let again = injection_service::build_injected_flowspec(proto::AddFlowSpecRequest {
        afi_safi,
        rd: served.rd,
        components: served.components,
        ..Default::default()
    })?;
    assert_eq!(
        (again.afi, again.rd, again.rule),
        (route.afi, route.rd, route.rule),
        "a served rule must inject as itself"
    );
    Ok(())
}
