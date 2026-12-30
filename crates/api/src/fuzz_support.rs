//! Entry point of the `api_ingress` fuzz target into the request parsers.

use std::net::{IpAddr, Ipv4Addr};

use prost::Message;
use tonic::Status;

use crate::event_service::filters;
use crate::proto::flow_spec_action::Action;
use crate::{
    authz_principal, credential_file, injection_service, list_page, neighbor_service,
    policy_service, proto, rib_service,
};

/// Number of request kinds that [`check_request`] knows.
pub const REQUEST_KINDS: u8 = 17;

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
        10 => add_flowspec(&decode(payload)?),
        11 => rib_service::RouteFilters::from_request(&decode(payload)?).map(drop),
        12 => rib_service::FibRouteFilters::from_request(&decode(payload)?, None).map(drop),
        13 => {
            let request: proto::AddNeighborRequest = decode(payload)?;
            let intent = request
                .intent
                .ok_or_else(|| Status::invalid_argument("intent is required"))?;
            neighbor_service::parse_presence_aware_create(intent).map(drop)
        }
        14 => list_page_params(payload),
        15 => bearer_token(payload),
        _ => principal(payload),
    }
}

const MAX_SIGNED_CURSOR_KEY_BYTES: usize = 1024;

fn list_page_params(payload: &[u8]) -> Result<(), Status> {
    let Some((&selector, rest)) = payload.split_first() else {
        return Err(Status::invalid_argument("page parameters are empty"));
    };
    let kinds = ["neighbors", "peer_groups"];
    let kind = kinds[usize::from(selector & 1)];
    let other_kind = kinds[usize::from((selector & 1) ^ 1)];
    let scope = "fuzz-list";
    let page_size = u32::from(selector >> 1);
    let token = if selector & 0x80 != 0 {
        // Signed mode: build a bounded cursor from the input, sign it, and
        // require that the list parser accepts it.
        let key = bounded_page_key(rest);
        let encoded_key = list_page::encode_string_cursor(&key);
        let signed = list_page::encode_list_page_token(kind, scope, &encoded_key);
        let parsed = list_page::parse_list_page_params(page_size, &signed, kind, scope, |value| {
            list_page::decode_string_cursor(value)
        })
        .expect("a freshly signed page token was refused");
        let (limit, key_again) = parsed.expect("a freshly signed page token has no cursor");
        let key_again = key_again.expect("a freshly signed page token has no key");
        assert_eq!(key_again, key, "freshly signed page token key changed");
        check_page_token(kind, other_kind, scope, limit, &key_again);
        return Ok(());
    } else {
        std::str::from_utf8(rest).map_err(|error| {
            Status::invalid_argument(format!("invalid page_token text: {error}"))
        })?
    };
    let parsed = list_page::parse_list_page_params(page_size, token, kind, scope, |value| {
        list_page::decode_string_cursor(value)
    })?;
    if let Some((limit, Some(key))) = parsed {
        check_page_token(kind, other_kind, scope, limit, &key);
    }
    Ok(())
}

fn bounded_page_key(bytes: &[u8]) -> String {
    let mut key = String::new();
    for character in String::from_utf8_lossy(bytes).chars() {
        if key.len() + character.len_utf8() > MAX_SIGNED_CURSOR_KEY_BYTES {
            break;
        }
        key.push(character);
    }
    key
}

/// An accepted cursor must re-encode to a token this list accepts with the
/// same key, while another list kind or scope refuses it.
fn check_page_token(kind: &str, other_kind: &str, scope: &str, limit: usize, key: &str) {
    assert!(
        (1..=1000).contains(&limit),
        "paged limit out of range: {limit}"
    );
    let encoded_key = list_page::encode_string_cursor(key);
    let reencoded = list_page::encode_list_page_token(kind, scope, &encoded_key);
    let again = list_page::parse_list_page_params(5, &reencoded, kind, scope, |value| {
        list_page::decode_string_cursor(value)
    })
    .expect("a freshly encoded page token was refused");
    let again = again.and_then(|(_, key)| key);
    assert_eq!(
        again.as_deref(),
        Some(key),
        "page token key changed on re-encode"
    );
    let wrong = list_page::parse_list_page_params(5, &reencoded, other_kind, scope, |value| {
        list_page::decode_string_cursor(value)
    });
    assert!(
        wrong.is_err(),
        "a page token was accepted by a different list kind"
    );
    let wrong_scope = list_page::parse_list_page_params(5, &reencoded, kind, "other", |value| {
        list_page::decode_string_cursor(value)
    });
    assert!(
        wrong_scope.is_err(),
        "a page token was accepted by a different list scope"
    );
}

fn bearer_token(payload: &[u8]) -> Result<(), Status> {
    let token = credential_file::bearer_token_text(payload)
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
    assert!(!token.is_empty(), "accepted bearer token is empty");
    assert!(
        token
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte) || byte == b'\t'),
        "accepted bearer token has a byte an HTTP header cannot carry"
    );
    assert_eq!(
        token,
        std::str::from_utf8(payload)
            .expect("accepted token is UTF-8")
            .trim_end(),
        "accepted bearer token text changed"
    );
    Ok(())
}

fn principal(payload: &[u8]) -> Result<(), Status> {
    match authz_principal::principal_from_der(payload) {
        Ok(value) => {
            assert!(!value.is_empty(), "accepted principal is empty");
            assert!(value.len() <= 256, "accepted principal exceeds the limit");
            assert!(
                !value.chars().any(char::is_control),
                "accepted principal has a control character"
            );
            assert_eq!(
                value.trim(),
                value,
                "accepted principal has surrounding space"
            );
            Ok(())
        }
        Err(error) => Err(Status::invalid_argument(error.to_string())),
    }
}

fn route_distinguisher(payload: &[u8]) -> Result<(), Status> {
    use crate::route_distinguisher::{format_rd, parse_family_rd, parse_originated_rd, parse_rd};

    let text = std::str::from_utf8(payload)
        .map_err(|error| Status::invalid_argument(format!("invalid RD text: {error}")))?;
    let rd = parse_rd(text)?;
    assert_eq!(parse_family_rd(text).expect("a valid RD"), Some(rd));
    assert_eq!(parse_rd(&format_rd(rd)).expect("a printed RD"), rd);
    parse_originated_rd(text).map(drop)
}

fn add_path(request: &proto::AddPathRequest) -> Result<(), Status> {
    let route = injection_service::build_injected_route(request.clone())?;
    let served = rib_service::route_to_proto(&route, false);
    let address = |text: &str| text.parse::<IpAddr>().expect("accepted address");
    // The API contract: host bits are masked.
    let prefix = match address(&request.prefix) {
        IpAddr::V4(ip) => {
            IpAddr::V4((ip.to_bits() & network_mask_v4(request.prefix_length)).into())
        }
        IpAddr::V6(ip) => {
            IpAddr::V6((ip.to_bits() & network_mask_v6(request.prefix_length)).into())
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

fn add_flowspec(request: &proto::AddFlowSpecRequest) -> Result<(), Status> {
    let route = injection_service::build_injected_flowspec(request.clone())?;
    let served = rib_service::flowspec_route_to_proto(&route);

    // The key: family, distinguisher and components.
    assert_eq!(served.afi_safi, request.afi_safi);
    let rd = |text: &str| crate::route_distinguisher::parse_family_rd(text).expect("accepted RD");
    assert_eq!(rd(&served.rd), rd(&request.rd));
    assert_eq!(served.components.len(), request.components.len());
    for (served, asked) in served.components.iter().zip(&request.components) {
        assert_eq!(
            (served.r#type, served.offset),
            (asked.r#type, asked.offset),
            "component"
        );
        if matches!(asked.r#type, 1 | 2) {
            let (address, length) = flowspec_prefix(&asked.prefix);
            let address = match address {
                IpAddr::V4(ip) => IpAddr::V4((ip.to_bits() & network_mask_v4(length)).into()),
                IpAddr::V6(ip) => {
                    // RFC 8956 section 3.1: the bits before the offset do not count.
                    let mask =
                        network_mask_v6(length) & u128::MAX.checked_shr(asked.offset).unwrap_or(0);
                    IpAddr::V6((ip.to_bits() & mask).into())
                }
            };
            assert_eq!(flowspec_prefix(&served.prefix), (address, length));
        } else {
            let bitmask = matches!(asked.r#type, 9 | 12);
            assert_eq!(
                flowspec_terms(&served.value, bitmask),
                flowspec_terms(&asked.value, bitmask)
            );
        }
    }

    // The payload: typed entries and raw communities, each reported once.
    assert_eq!(served.communities, request.communities);
    let raw = &request.extended_communities;
    let raw_ipv6 = &request.ipv6_extended_communities;
    let typed = flowspec_actions(&request.actions);
    let typed_ipv6 = typed.iter().filter(
        |action| matches!(action, Action::RedirectIp(target) if target.address.contains(':')),
    );
    let typed_ipv6 = typed_ipv6.count();
    let built = without(served.extended_communities.clone(), raw);
    let targets = &request.route_targets;
    assert_eq!(built.len(), typed.len() - typed_ipv6 + targets.len());
    let built = without(served.ipv6_extended_communities.clone(), raw_ipv6);
    assert_eq!(built.len(), typed_ipv6);
    let decoded = without(flowspec_actions(&served.actions), &typed);
    assert!(decoded.is_empty() || !raw.is_empty() || !raw_ipv6.is_empty());
    let normalized = |targets: &[String]| -> Vec<_> {
        targets.iter().map(|target| route_target(target)).collect()
    };
    let decoded = without(normalized(&served.route_targets), &normalized(targets));
    // Raw route targets (RFC 4360 and 5668) scope a VPN rule as well.
    let scopes = |value: &&u64| matches!(**value >> 48, 0x0002 | 0x0102 | 0x0202);
    let scopes = if served.rd.is_empty() {
        0
    } else {
        raw.iter().filter(scopes).count()
    };
    assert_eq!(decoded.len(), scopes, "raw route targets");

    // What a listing shows can be sent back.
    let again = injection_service::build_injected_flowspec(proto::AddFlowSpecRequest {
        afi_safi: served.afi_safi,
        rd: served.rd,
        components: served.components,
        communities: served.communities,
        extended_communities: served.extended_communities,
        ipv6_extended_communities: served.ipv6_extended_communities,
        ..Default::default()
    })
    .expect("a served rule can be injected");
    assert_eq!(
        (again.afi, again.rd, again.rule),
        (route.afi, route.rd, route.rule)
    );
    assert!(again.attributes == route.attributes, "attributes changed");
    Ok(())
}

fn network_mask_v4(length: u32) -> u32 {
    u32::MAX.checked_shl(32 - length).unwrap_or(0)
}

fn network_mask_v6(length: u32) -> u128 {
    u128::MAX.checked_shl(128 - length).unwrap_or(0)
}

/// Remove each of `some` once.
fn without<T: PartialEq + std::fmt::Debug>(mut all: Vec<T>, some: &[T]) -> Vec<T> {
    for value in some {
        let found = all.iter().position(|other| other == value);
        all.remove(found.unwrap_or_else(|| panic!("{value:?} is missing from {all:?}")));
    }
    all
}

fn flowspec_prefix(text: &str) -> (IpAddr, u32) {
    let (address, length) = text.split_once('/').expect("accepted prefix");
    (address.parse().unwrap(), length.parse().unwrap())
}

/// The terms of a component value in any accepted spelling: whether AND joins
/// one to the previous term, its operator bits, and the operand. The bits are
/// less, greater and equal, or for a bitmask NOT and "any bit".
fn flowspec_terms(text: &str, bitmask: bool) -> Vec<(bool, [bool; 3], u64)> {
    let mut and = false;
    let terms = text.split_inclusive([',', '&']).map(|piece| {
        let joined = std::mem::replace(&mut and, piece.ends_with('&'));
        let term = piece.trim_end_matches([',', '&']).trim();
        let operand = term.trim_start_matches(|c: char| "=<>!".contains(c) || c.is_whitespace());
        let operators = &term[..term.len() - operand.len()];
        let has = |operator: char| operators.contains(operator);
        let (number, suffix) = operand.split_once('/').unwrap_or((operand, "match"));
        let number = number.trim();
        let hex = number
            .strip_prefix("0x")
            .or_else(|| number.strip_prefix("0X"));
        let number = hex.map_or_else(|| number.parse(), |hex| u64::from_str_radix(hex, 16));
        let bits = if bitmask {
            [has('!'), suffix == "any", false]
        } else {
            let not = has('!');
            let equal = operators.is_empty() || has('=') && !not;
            [has('<') || not, has('>') || not, equal]
        };
        (joined, bits, number.expect("accepted operand"))
    });
    terms.collect()
}

/// Form, administrator and value of a route target in any accepted spelling.
fn route_target(text: &str) -> (u8, u32, u32) {
    let number = |text: &str| text.parse::<u32>().expect("accepted number");
    let (admin, value) = text.split_once(':').expect("accepted route target");
    let (form, admin) = match admin.split('.').collect::<Vec<_>>().as_slice() {
        [asn] if number(asn) > 0xffff => (2, number(asn)),
        [asn] => (0, number(asn)),
        [high, low] => (2, (number(high) << 16) | number(low)),
        _ => (1, admin.parse::<Ipv4Addr>().unwrap().into()),
    };
    (form, admin, number(value))
}

/// The set actions, with their addresses and route targets in one spelling.
fn flowspec_actions(actions: &[proto::FlowSpecAction]) -> Vec<Action> {
    let mut actions: Vec<_> = actions
        .iter()
        .filter_map(|action| action.action.clone())
        .collect();
    for action in &mut actions {
        match action {
            Action::Redirect(target) => {
                target.route_target = format!("{:?}", route_target(&target.route_target));
            }
            Action::RedirectIp(target) => {
                let address: IpAddr = target.address.parse().expect("accepted address");
                target.address = address.to_string();
            }
            _ => {}
        }
    }
    actions
}
