//! Entry point of the `api_ingress` fuzz target into the request parsers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use prost::Message;
use tonic::Status;

use crate::event_service::filters;
use crate::peer_types::SessionEvent;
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

fn fuzz_runtime() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("create fuzz current-thread tokio runtime")
    })
}

fn fuzz_peer_info(
    address: IpAddr,
    asn: u32,
    state: rustbgpd_fsm::SessionState,
) -> crate::peer_types::PeerInfo {
    crate::peer_types::PeerInfo {
        address,
        interface: None,
        vrf: None,
        remote_asn: asn,
        description: "fuzz-peer".to_string(),
        peer_group: Some("transit".to_string()),
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        state,
        enabled: true,
        admin_down_reason: None,
        graceful_shutdown_advertise_intent: false,
        prefix_count: 10,
        rejected_routes_retained: Some(0),
        prefix_count_ipv4: 10,
        prefix_count_ipv6: 0,
        inbound_prefix_limits: Vec::new(),
        hold_time: Some(90),
        min_hold_time: None,
        send_hold_time: 0,
        max_prefixes: None,
        max_prefix_action: "shutdown".to_string(),
        max_prefix_restart_seconds: None,
        max_prefix_restart_remaining_millis: None,
        families: Vec::new(),
        required_families: Vec::new(),
        negotiated_session: None,
        remove_private_as: rustbgpd_transport::RemovePrivateAs::Disabled,
        discard_path_attributes: std::sync::Arc::from([]),
        route_server_client: false,
        per_client_best: false,
        next_hop_ownership_strict_peer: false,
        interpret_rfc1997: true,
        accept_origin_validation_state: false,
        rs_control_communities: false,
        orr_vantage: None,
        local_role: None,
        strict_role: false,
        remote_role: None,
        role_negotiated: false,
        add_path_receive: false,
        add_path_send: false,
        add_path_send_max: 0,
        paths_limit_receive_max: 0,
        peer_paths_limits: Vec::new(),
        effective_add_path_send_limits: Vec::new(),
        updates_received: 7,
        updates_sent: 5,
        notifications_received: 1,
        notifications_sent: 0,
        messages_received: 8,
        messages_sent: 5,
        route_reflector_client: false,
        otc_routes_blocked: 0,
        import_policy_routes_permitted: 10,
        import_policy_routes_denied: 0,
        export_policy_routes_permitted: 5,
        export_policy_routes_denied: 0,
        flap_count: 1,
        uptime_secs: 60,
        reconnect_in_secs: 0,
        last_error: String::new(),
        last_error_unix_ms: 0,
        authentication: "plaintext".to_string(),
        tcp_ao_info: None,
        tcp_ao_rotation: rustbgpd_transport::TcpAoRotationStatus::default(),
        is_dynamic: false,
        accepted_dynamic_range: None,
        stale: false,
        slow_peer: false,
        bmp_identity_excluded: false,
        rfc8212_import_policy: crate::peer_types::Rfc8212PolicyStatus::NotRequired,
        rfc8212_export_policy: crate::peer_types::Rfc8212PolicyStatus::NotRequired,
        remote_asn_mode: crate::peer_types::RemoteAsnMode::Numeric,
        negotiated_remote_asn: Some(asn),
        interface_only: None,
    }
}

/// Drive the real `GNmi::set` handler in-memory with a caller-supplied hook.
///
/// # Errors
/// Returns the gRPC `Status` produced by `GNmi::set`.
pub fn gnmi_set_call(
    read_only: bool,
    request: crate::gnmi::SetRequest,
    handler: Option<crate::server::GnmiSetFn>,
) -> Result<crate::gnmi::SetResponse, Status> {
    use crate::gnmi::g_nmi_server::GNmi as _;

    let tier = if read_only {
        crate::authz::AuthTier::SensitiveRead
    } else {
        crate::authz::AuthTier::OperatorOnly
    };
    let service =
        crate::gnmi_service::GnmiService::with_peer_snapshot(65001, "192.0.2.1", || async {
            Ok(Vec::new())
        })
        .with_max_tier_for_fuzz(tier)
        .with_set_handler(handler);
    fuzz_runtime()
        .block_on(service.set(tonic::Request::new(request)))
        .map(tonic::Response::into_inner)
}

const FIXTURE_PEER_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const FIXTURE_PEER_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10));
const FIXTURE_PEERS: [IpAddr; 2] = [FIXTURE_PEER_V4, FIXTURE_PEER_V6];

/// Upper bound on responses drained from one subscription attempt.
const MAX_DRAIN_RESPONSES: usize = 64;
/// Virtual-time horizon for STREAM periodic deadlines and heartbeats.
const MAX_VIRTUAL_STREAM_TIME: Duration = Duration::from_secs(4);
/// Virtual-time step used while advancing the paused clock.
const VIRTUAL_TIME_STEP: Duration = Duration::from_millis(250);
const FIXTURE_EVENT_TIMESTAMP_UNIX_MS: i64 = 1_000;

#[derive(Default)]
struct StreamFixture {
    on_change: bool,
    sample: bool,
    /// Earliest requested STREAM periodic deadline (sample or heartbeat).
    earliest_deadline: Option<Duration>,
    /// Earliest plain `SAMPLE` tick that renders fixture data within the bound.
    expected_sample_deadline: Option<Duration>,
    /// Fixture peers targeted by an `ON_CHANGE` subscription.
    on_change_targets: [bool; 2],
}

impl StreamFixture {
    fn note_deadline(&mut self, deadline: Duration) {
        self.earliest_deadline = Some(match self.earliest_deadline {
            Some(existing) => existing.min(deadline),
            None => deadline,
        });
    }
}

/// Inspect an accepted STREAM request to learn which fixture updates it must
/// exercise. Returns `None` for non-STREAM or non-Subscribe requests.
fn stream_fixture(requests: &[crate::gnmi::SubscribeRequest]) -> Option<StreamFixture> {
    let first = requests.first()?;
    let Some(crate::gnmi::subscribe_request::Request::Subscribe(list)) = &first.request else {
        return None;
    };
    if crate::gnmi::subscription_list::Mode::try_from(list.mode).ok()?
        != crate::gnmi::subscription_list::Mode::Stream
    {
        return None;
    }
    let mut fixture = StreamFixture::default();
    for subscription in &list.subscription {
        let Ok(mode) = crate::gnmi::SubscriptionMode::try_from(subscription.mode) else {
            continue;
        };
        match mode {
            crate::gnmi::SubscriptionMode::OnChange => {
                fixture.on_change = true;
                let mut targets_present = false;
                for (targeted, peer) in fixture.on_change_targets.iter_mut().zip(FIXTURE_PEERS) {
                    if subscription_targets_peer(list, subscription, peer) {
                        *targeted = true;
                        targets_present = true;
                    }
                }
                if targets_present && subscription.heartbeat_interval != 0 {
                    fixture.note_deadline(Duration::from_nanos(subscription.heartbeat_interval));
                }
            }
            crate::gnmi::SubscriptionMode::Sample => {
                fixture.sample = true;
                let deadline = if subscription.sample_interval != 0 {
                    Duration::from_nanos(subscription.sample_interval)
                } else {
                    Duration::from_secs(1)
                };
                if subscription_renders_fixture(list, subscription) {
                    if !subscription.suppress_redundant {
                        fixture.note_deadline(deadline);
                        fixture.expected_sample_deadline =
                            Some(match fixture.expected_sample_deadline {
                                Some(existing) => existing.min(deadline),
                                None => deadline,
                            });
                    }
                    if subscription.heartbeat_interval != 0 {
                        let heartbeat = Duration::from_nanos(subscription.heartbeat_interval);
                        fixture.note_deadline(heartbeat);
                        fixture.expected_sample_deadline =
                            Some(match fixture.expected_sample_deadline {
                                Some(existing) => existing.min(heartbeat),
                                None => heartbeat,
                            });
                    }
                }
            }
            crate::gnmi::SubscriptionMode::TargetDefined => {}
        }
    }
    Some(fixture)
}

#[cfg(test)]
static SUBSCRIPTION_ELEMS_CALLS: AtomicUsize = AtomicUsize::new(0);

fn subscription_elems(
    list: &crate::gnmi::SubscriptionList,
    subscription: &crate::gnmi::Subscription,
) -> Vec<crate::gnmi::PathElem> {
    #[cfg(test)]
    SUBSCRIPTION_ELEMS_CALLS.fetch_add(1, Ordering::Relaxed);
    let mut elems = Vec::new();
    if let Some(prefix) = &list.prefix {
        elems.extend(prefix.elem.iter().cloned());
    }
    if let Some(path) = &subscription.path {
        elems.extend(path.elem.iter().cloned());
    }
    elems
}

fn neighbor_targets_peer(elems: &[crate::gnmi::PathElem], peer: IpAddr) -> Option<bool> {
    let neighbors_pos = elems.iter().position(|elem| elem.name == "neighbors")?;
    let tail = &elems[neighbors_pos + 1..];
    let Some(neighbor) = tail.iter().find(|elem| elem.name == "neighbor") else {
        // Bare `.../bgp/neighbors` selects every fixture neighbor.
        return Some(true);
    };
    Some(match neighbor.key.get("neighbor-address") {
        None => true,
        Some(address) if address == "*" => true,
        Some(address) => address.parse::<IpAddr>() == Ok(peer),
    })
}

fn subscription_targets_peer(
    list: &crate::gnmi::SubscriptionList,
    subscription: &crate::gnmi::Subscription,
    peer: IpAddr,
) -> bool {
    let elems = subscription_elems(list, subscription);
    neighbor_targets_peer(&elems, peer).unwrap_or(false)
}

fn subscription_renders_fixture(
    list: &crate::gnmi::SubscriptionList,
    subscription: &crate::gnmi::Subscription,
) -> bool {
    let elems = subscription_elems(list, subscription);
    if elems.iter().any(|elem| elem.name == "global") {
        return true;
    }
    neighbor_targets_peer(&elems, FIXTURE_PEER_V4).unwrap_or(false)
        || neighbor_targets_peer(&elems, FIXTURE_PEER_V6).unwrap_or(false)
        || elems
            .iter()
            .position(|elem| elem.name == "neighbors")
            .is_some_and(|pos| pos + 1 == elems.len())
}

#[derive(Default)]
struct DrainState {
    responses: usize,
    syncs: usize,
    post_sync_updates: usize,
    on_change_peers_seen: [bool; 2],
    saw_err: bool,
}

fn fixture_session_event(peer: IpAddr, new_state: rustbgpd_fsm::SessionState) -> Arc<SessionEvent> {
    Arc::new(SessionEvent::Lifecycle(
        crate::peer_types::SessionLifecycleEvent {
            event_type: crate::peer_types::SessionLifecycleEventType::StateChanged,
            peer,
            peer_label: None,
            timestamp_unix_ms: FIXTURE_EVENT_TIMESTAMP_UNIX_MS,
            old_state: Some(rustbgpd_fsm::SessionState::Established),
            new_state: Some(new_state),
            session_role: Some("primary".to_string()),
            reason: "gNMI fixture event".to_string(),
        },
    ))
}

fn fixture_peer_of_update(update: &crate::gnmi::Update) -> Option<usize> {
    let path = update.path.as_ref()?;
    if path
        .elem
        .last()
        .is_none_or(|elem| elem.name != "session-state")
    {
        return None;
    }
    let neighbor = path.elem.iter().find(|elem| elem.name == "neighbor")?;
    let address = neighbor.key.get("neighbor-address")?;
    FIXTURE_PEERS
        .iter()
        .position(|peer| *address == peer.to_string())
}

fn record_drain_response(
    response: crate::gnmi::SubscribeResponse,
    state: &mut DrainState,
    on_change: bool,
) {
    state.responses += 1;
    match response.response {
        Some(crate::gnmi::subscribe_response::Response::SyncResponse(true)) => {
            state.syncs += 1;
        }
        Some(crate::gnmi::subscribe_response::Response::SyncResponse(false)) => {}
        #[allow(deprecated)]
        Some(crate::gnmi::subscribe_response::Response::Error(error)) => {
            panic!("SubscribeResponse carried the deprecated error variant: {error:?}");
        }
        Some(crate::gnmi::subscribe_response::Response::Update(notification)) => {
            assert!(
                !notification.update.is_empty() || !notification.delete.is_empty(),
                "Subscribe Update notification carried neither updates nor deletes"
            );
            for update in &notification.update {
                assert!(
                    update.path.is_some(),
                    "Subscribe Update was missing its path"
                );
                assert!(
                    update.val.is_some(),
                    "Subscribe Update was missing its value"
                );
                if on_change {
                    let peer = fixture_peer_of_update(update).unwrap_or_else(|| {
                        panic!("ON_CHANGE update did not target a fixture session-state leaf: {update:?}")
                    });
                    state.on_change_peers_seen[peer] = true;
                }
            }
            for path in &notification.delete {
                assert!(
                    !path.elem.is_empty(),
                    "Subscribe Delete was missing its path"
                );
            }
            state.post_sync_updates += 1;
        }
        None => panic!("SubscribeResponse was missing its payload"),
    }
}

fn fixture_stream_error(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::InvalidArgument
            | tonic::Code::NotFound
            | tonic::Code::ResourceExhausted
            | tonic::Code::DataLoss
            | tonic::Code::Unavailable
    )
}

/// Poll the stream until it has no ready item, bounded by
/// [`MAX_DRAIN_RESPONSES`]. With the clock paused, a zero-duration timeout polls
/// without waiting on wall-clock time.
async fn drain_ready<S>(stream: &mut S, state: &mut DrainState, on_change: bool)
where
    S: tokio_stream::Stream<Item = Result<crate::gnmi::SubscribeResponse, tonic::Status>> + Unpin,
{
    use tokio_stream::StreamExt as _;

    for _ in 0..MAX_DRAIN_RESPONSES {
        tokio::task::yield_now().await;
        match tokio::time::timeout(Duration::ZERO, stream.next()).await {
            Ok(Some(Ok(response))) => {
                record_drain_response(response, state, on_change);
                if state.responses >= MAX_DRAIN_RESPONSES {
                    break;
                }
            }
            Ok(Some(Err(err))) => {
                let code = err.code();
                assert!(
                    fixture_stream_error(code),
                    "unexpected gNMI Subscribe stream error {code:?}: {}",
                    err.message()
                );
                state.saw_err = true;
                assert!(
                    !err.message().is_empty(),
                    "stream error status had empty message: {code:?}"
                );
                break;
            }
            Ok(None) | Err(_) => break,
        }
    }
}

async fn advance_stream_clock<S>(
    stream: &mut S,
    state: &mut DrainState,
    on_change: bool,
    horizon: Duration,
) where
    S: tokio_stream::Stream<Item = Result<crate::gnmi::SubscribeResponse, tonic::Status>> + Unpin,
{
    let mut elapsed = Duration::ZERO;
    while elapsed < horizon && !state.saw_err {
        let step = VIRTUAL_TIME_STEP.min(horizon.saturating_sub(elapsed));
        tokio::time::sleep(step).await;
        elapsed += step;
        drain_ready(stream, state, on_change).await;
    }
}

/// Restore the fuzz runtime's clock if the subscribe check panics mid-drain.
struct ResumeTimeOnDrop;

impl Drop for ResumeTimeOnDrop {
    fn drop(&mut self) {
        tokio::time::resume();
    }
}

/// Drive the real `GnmiService::subscribe_from_stream` handler over a sequence
/// of decoded `SubscribeRequest` messages and verify refusal codes, determinism,
/// slot-permit conservation, and post-refusal baseline health.
///
/// # Errors
/// Returns the initial refusal `Status` when the subscription setup is refused.
fn drain_subscribe_once(
    service: &crate::gnmi_service::GnmiService,
    requests: &[crate::gnmi::SubscribeRequest],
    event_tx: Option<&tokio::sync::broadcast::Sender<Arc<SessionEvent>>>,
) -> Result<usize, Status> {
    let owned_requests: Vec<_> = requests.to_vec();
    fuzz_runtime().block_on(async move {
        let _resume = ResumeTimeOnDrop;
        tokio::time::pause();
        let inbound = tokio_stream::iter(owned_requests.into_iter().map(Ok));
        drain_subscribe_inner(service, inbound, requests, event_tx).await
    })
}

async fn drain_subscribe_inner<S>(
    service: &crate::gnmi_service::GnmiService,
    inbound: S,
    requests: &[crate::gnmi::SubscribeRequest],
    event_tx: Option<&tokio::sync::broadcast::Sender<Arc<SessionEvent>>>,
) -> Result<usize, Status>
where
    S: tokio_stream::Stream<Item = Result<crate::gnmi::SubscribeRequest, Status>>
        + Unpin
        + Send
        + 'static,
{
    let mut stream = service.subscribe_from_stream(inbound).await?;
    let fixture = stream_fixture(requests);
    let on_change = fixture.as_ref().is_some_and(|fixture| fixture.on_change);
    let mut state = DrainState::default();
    drain_ready(&mut stream, &mut state, on_change).await;

    if let Some(fixture) = &fixture
        && !state.saw_err
        && state.syncs > 0
    {
        state.post_sync_updates = 0;
        state.on_change_peers_seen = [false; 2];
        if fixture.on_change {
            if let Some(tx) = event_tx {
                for peer in FIXTURE_PEERS {
                    let _ = tx.send(fixture_session_event(
                        peer,
                        rustbgpd_fsm::SessionState::Idle,
                    ));
                }
                drain_ready(&mut stream, &mut state, true).await;
                for (index, targeted) in fixture.on_change_targets.iter().enumerate() {
                    if *targeted {
                        assert!(
                            state.on_change_peers_seen[index],
                            "accepted ON_CHANGE stream missed the fixture session event for {}",
                            FIXTURE_PEERS[index]
                        );
                    }
                }
            }
            if let Some(earliest) = fixture.earliest_deadline
                && earliest <= MAX_VIRTUAL_STREAM_TIME
            {
                let before = state.post_sync_updates;
                let horizon = earliest.saturating_mul(2).min(MAX_VIRTUAL_STREAM_TIME);
                advance_stream_clock(&mut stream, &mut state, true, horizon).await;
                if fixture.on_change_targets.iter().any(|targeted| *targeted) && !state.saw_err {
                    assert!(
                        state.post_sync_updates > before,
                        "accepted ON_CHANGE stream produced no heartbeat update within {horizon:?}"
                    );
                }
            }
        } else if fixture.sample
            && let Some(earliest) = fixture.earliest_deadline
            && earliest <= MAX_VIRTUAL_STREAM_TIME
        {
            let horizon = earliest.saturating_mul(2).min(MAX_VIRTUAL_STREAM_TIME);
            advance_stream_clock(&mut stream, &mut state, false, horizon).await;
            if let Some(guaranteed) = fixture.expected_sample_deadline
                && guaranteed <= horizon
                && !state.saw_err
            {
                assert!(
                    state.post_sync_updates > 0,
                    "accepted SAMPLE stream produced no update within {horizon:?}"
                );
            }
        }
    }

    drop(stream);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    if !state.saw_err {
        assert!(
            state.syncs > 0,
            "accepted Subscribe ended without sync_response"
        );
    }
    Ok(state.responses)
}

fn verify_control_once_probe(service: &crate::gnmi_service::GnmiService) {
    use tokio_stream::StreamExt as _;

    let control_path = crate::gnmi::Path {
        #[allow(deprecated)]
        element: Vec::new(),
        origin: "openconfig".to_string(),
        target: String::new(),
        elem: vec![
            crate::gnmi::PathElem {
                name: "network-instances".to_string(),
                key: std::collections::HashMap::new(),
            },
            crate::gnmi::PathElem {
                name: "network-instance".to_string(),
                key: [("name".to_string(), "DEFAULT".to_string())].into(),
            },
            crate::gnmi::PathElem {
                name: "protocols".to_string(),
                key: std::collections::HashMap::new(),
            },
            crate::gnmi::PathElem {
                name: "protocol".to_string(),
                key: [
                    ("identifier".to_string(), "BGP".to_string()),
                    ("name".to_string(), "BGP".to_string()),
                ]
                .into(),
            },
            crate::gnmi::PathElem {
                name: "bgp".to_string(),
                key: std::collections::HashMap::new(),
            },
            crate::gnmi::PathElem {
                name: "global".to_string(),
                key: std::collections::HashMap::new(),
            },
            crate::gnmi::PathElem {
                name: "state".to_string(),
                key: std::collections::HashMap::new(),
            },
            crate::gnmi::PathElem {
                name: "as".to_string(),
                key: std::collections::HashMap::new(),
            },
        ],
    };
    let control_req = crate::gnmi::SubscribeRequest {
        request: Some(crate::gnmi::subscribe_request::Request::Subscribe(
            crate::gnmi::SubscriptionList {
                prefix: None,
                subscription: vec![crate::gnmi::Subscription {
                    path: Some(control_path),
                    mode: crate::gnmi::SubscriptionMode::TargetDefined as i32,
                    sample_interval: 0,
                    suppress_redundant: false,
                    heartbeat_interval: 0,
                }],
                qos: None,
                mode: crate::gnmi::subscription_list::Mode::Once as i32,
                allow_aggregation: false,
                use_models: Vec::new(),
                encoding: crate::gnmi::Encoding::JsonIetf as i32,
                updates_only: false,
            },
        )),
        extension: Vec::new(),
    };
    fuzz_runtime().block_on(async {
        let mut stream = service
            .subscribe_from_stream(tokio_stream::iter([Ok(control_req)]))
            .await
            .expect("control ONCE probe failed after fuzzed Subscribe");
        let mut got_as = false;
        let mut got_sync = false;
        while let Some(item) = stream.next().await {
            let resp = item.expect("control ONCE item failed");
            match resp.response {
                Some(crate::gnmi::subscribe_response::Response::Update(n)) => {
                    for u in n.update {
                        if let Some(crate::gnmi::TypedValue {
                            value: Some(crate::gnmi::typed_value::Value::JsonIetfVal(bytes)),
                        }) = u.val
                            && bytes == b"65001"
                        {
                            got_as = true;
                        }
                    }
                }
                Some(crate::gnmi::subscribe_response::Response::SyncResponse(true)) => {
                    got_sync = true;
                }
                _ => {}
            }
        }
        assert!(got_as && got_sync, "control ONCE baseline corrupted");
    });
}

///
/// # Panics
/// When slot permits leak, `ONCE` misses `sync_response`, refusal status codes
/// violate the contract, or the post-call control `ONCE` probe changes.
pub fn gnmi_subscribe_sequence(
    requests: &[crate::gnmi::SubscribeRequest],
    with_on_change: bool,
) -> Result<usize, Status> {
    let peers = vec![
        fuzz_peer_info(
            FIXTURE_PEER_V4,
            65002,
            rustbgpd_fsm::SessionState::Established,
        ),
        fuzz_peer_info(FIXTURE_PEER_V6, 65003, rustbgpd_fsm::SessionState::Active),
    ];
    let (event_tx, _event_rx) = tokio::sync::broadcast::channel(8);
    let mut service =
        crate::gnmi_service::GnmiService::with_peer_snapshot(65001, "192.0.2.1", move || {
            let peers = peers.clone();
            async move { Ok(peers) }
        });
    if with_on_change {
        let tx = event_tx.clone();
        service = service.with_session_events_for_fuzz(move || {
            let rx = tx.subscribe();
            async move { Ok(rx) }
        });
    }

    let fixture_events = with_on_change.then_some(&event_tx);
    let first = drain_subscribe_once(&service, requests, fixture_events);

    // Wait briefly if a spawned task is still unwinding its permit drop.
    fuzz_runtime().block_on(async {
        for _ in 0..16 {
            let (avail_sub, max_sub) = service.subscribe_slot_permits();
            let (avail_ren, max_ren) = service.render_slot_permits();
            if avail_sub == max_sub && avail_ren == max_ren {
                break;
            }
            tokio::task::yield_now().await;
        }
    });
    let (avail_sub, max_sub) = service.subscribe_slot_permits();
    let (avail_ren, max_ren) = service.render_slot_permits();
    assert_eq!(
        avail_sub, max_sub,
        "gNMI Subscribe leaked subscribe_slots permits"
    );
    assert_eq!(
        avail_ren, max_ren,
        "gNMI Subscribe leaked render_slots permits"
    );

    if let Err(err) = &first {
        let second = drain_subscribe_once(&service, requests, fixture_events)
            .expect_err("refused Subscribe succeeded on replay");
        assert_eq!(
            (err.code(), err.message()),
            (second.code(), second.message()),
            "refused Subscribe was non-deterministic"
        );
    }

    verify_control_once_probe(&service);
    first
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gnmi::{
        Path, PathElem, SubscribeRequest, Subscription, SubscriptionList, SubscriptionMode,
        subscribe_request,
    };
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn path_elem(name: &str, key: &[(&str, &str)]) -> PathElem {
        PathElem {
            name: name.to_string(),
            key: key
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
        }
    }

    fn neighbor_state_path(address: &str) -> Path {
        Path {
            #[allow(deprecated)]
            element: Vec::new(),
            origin: "openconfig".to_string(),
            target: String::new(),
            elem: vec![
                path_elem("network-instances", &[]),
                path_elem("network-instance", &[("name", "DEFAULT")]),
                path_elem("protocols", &[]),
                path_elem("protocol", &[("identifier", "BGP"), ("name", "BGP")]),
                path_elem("bgp", &[]),
                path_elem("neighbors", &[]),
                path_elem("neighbor", &[("neighbor-address", address)]),
                path_elem("state", &[]),
                path_elem("session-state", &[]),
            ],
        }
    }

    fn subscription(path: Path, mode: SubscriptionMode) -> Subscription {
        Subscription {
            path: Some(path),
            mode: mode as i32,
            sample_interval: 1_000_000_000,
            suppress_redundant: false,
            heartbeat_interval: 0,
        }
    }

    fn stream_request(subscriptions: Vec<Subscription>) -> SubscribeRequest {
        SubscribeRequest {
            request: Some(subscribe_request::Request::Subscribe(SubscriptionList {
                prefix: None,
                subscription: subscriptions,
                qos: None,
                mode: crate::gnmi::subscription_list::Mode::Stream as i32,
                allow_aggregation: false,
                use_models: Vec::new(),
                encoding: crate::gnmi::Encoding::JsonIetf as i32,
                updates_only: false,
            })),
            extension: Vec::new(),
        }
    }

    #[test]
    fn suppressing_sample_with_heartbeat_requires_heartbeat_update() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut subscription =
            subscription(neighbor_state_path("192.0.2.10"), SubscriptionMode::Sample);
        subscription.suppress_redundant = true;
        subscription.heartbeat_interval = 3_000_000_000;
        let request = stream_request(vec![subscription]);
        let fixture = stream_fixture(std::slice::from_ref(&request)).expect("fixture");
        assert_eq!(
            fixture.earliest_deadline,
            Some(Duration::from_secs(3)),
            "a suppressing sample is driven by its heartbeat"
        );
        assert_eq!(
            fixture.expected_sample_deadline,
            Some(Duration::from_secs(3))
        );
        let result = gnmi_subscribe_sequence(&[request], false);
        assert!(
            result.is_ok(),
            "suppressing sample missed its heartbeat: {result:?}"
        );
    }

    #[test]
    fn noncanonical_neighbor_address_selects_fixture_peer() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let subscription = subscription(
            neighbor_state_path("2001:0db8::10"),
            SubscriptionMode::OnChange,
        );
        let fixture = stream_fixture(&[stream_request(vec![subscription])]).expect("fixture");
        assert!(
            fixture.on_change_targets[1],
            "the formatted address targets the IPv6 fixture neighbor"
        );
    }

    #[test]
    #[should_panic(expected = "unexpected gNMI Subscribe stream error")]
    fn internal_stream_error_is_not_a_good_end() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let service =
            crate::gnmi_service::GnmiService::with_peer_snapshot(65001, "192.0.2.1", || async {
                Err::<Vec<crate::peer_types::PeerInfo>, Status>(Status::internal(
                    "planted internal failure",
                ))
            });
        let request = stream_request(vec![subscription(
            neighbor_state_path("192.0.2.10"),
            SubscriptionMode::Sample,
        )]);
        let _ = drain_subscribe_once(&service, &[request], None);
    }

    #[test]
    fn rejected_large_subscription_list_is_not_inspected() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        SUBSCRIPTION_ELEMS_CALLS.store(0, Ordering::Relaxed);
        let subscriptions = (1..=17)
            .map(|index| {
                subscription(
                    neighbor_state_path(&format!("192.0.2.{index}")),
                    SubscriptionMode::Sample,
                )
            })
            .collect();
        let error = gnmi_subscribe_sequence(&[stream_request(subscriptions)], false)
            .expect_err("more than 16 paths is refused");
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            SUBSCRIPTION_ELEMS_CALLS.load(Ordering::Relaxed),
            0,
            "a refused request must not be inspected"
        );
    }

    #[test]
    fn absent_neighbor_heartbeat_does_not_require_an_update() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut absent = subscription(
            neighbor_state_path("203.0.113.9"),
            SubscriptionMode::OnChange,
        );
        absent.heartbeat_interval = 1_000_000_000;
        let present = subscription(
            neighbor_state_path("192.0.2.10"),
            SubscriptionMode::OnChange,
        );
        let result = gnmi_subscribe_sequence(&[stream_request(vec![absent, present])], true);
        assert!(
            result.is_ok(),
            "a present neighbor without a heartbeat owes no heartbeat update"
        );
    }
}
