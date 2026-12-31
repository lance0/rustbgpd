use std::collections::{HashMap, HashSet};

use crate::commands::rib::{ROUTE_PAGE_SIZE, check_page_token};
use crate::connection::{Connection, MUTATION_RPC_TIMEOUT, mutation_rpc, read_rpc};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::injection_service_client::InjectionServiceClient;
use crate::proto::{
    AddFlowSpecRequest, DeleteFlowSpecRequest, FlowSpecAction, FlowSpecComponent, FlowSpecRedirect,
    FlowSpecTrafficAction, FlowSpecTrafficMarking, FlowSpecTrafficRate, FlowSpecTrafficRatePackets,
    ListFlowSpecRequest, ListFlowSpecResponse,
};

fn format_component(c: &FlowSpecComponent) -> String {
    let type_name = match c.r#type {
        1 => "dest",
        2 => "src",
        3 => "proto",
        4 => "port",
        5 => "dst-port",
        6 => "src-port",
        7 => "icmp-type",
        8 => "icmp-code",
        9 => "tcp-flags",
        10 => "pkt-len",
        11 => "dscp",
        12 => "fragment",
        13 => "flow-label",
        _ => "unknown",
    };
    if !c.prefix.is_empty() {
        format!("{type_name}={}", c.prefix)
    } else if type_name == "unknown" {
        format!("unknown={}", c.value)
    } else if c.value.starts_with(['=', '<', '>']) || c.value.starts_with("!=") {
        // Numeric terms already carry their operator; a bitmask value keeps
        // the separator (`tcp-flags=!0x0004`).
        format!("{type_name}{}", c.value)
    } else {
        format!("{type_name}={}", c.value)
    }
}

fn format_action(a: &FlowSpecAction) -> String {
    match &a.action {
        Some(crate::proto::flow_spec_action::Action::TrafficRate(r)) => {
            if r.rate == 0.0 {
                "drop".into()
            } else {
                format!("rate={}", r.rate)
            }
        }
        Some(crate::proto::flow_spec_action::Action::TrafficAction(a)) => {
            let mut parts = Vec::new();
            if a.sample {
                parts.push("sample");
            }
            if a.terminal {
                parts.push("terminal");
            }
            parts.join(",")
        }
        Some(crate::proto::flow_spec_action::Action::TrafficMarking(m)) => {
            format!("mark-dscp={}", m.dscp)
        }
        Some(crate::proto::flow_spec_action::Action::Redirect(r)) => {
            format!("redirect={}", r.route_target)
        }
        Some(crate::proto::flow_spec_action::Action::RedirectIp(r)) => {
            format!(
                "{}={}",
                if r.copy {
                    "copy-to-ip"
                } else {
                    "redirect-to-ip"
                },
                r.address
            )
        }
        Some(crate::proto::flow_spec_action::Action::TrafficRatePackets(r)) => {
            format!("rate-pps={}", r.rate)
        }
        None => "none".into(),
    }
}

fn route_to_json(
    route: &crate::proto::FlowSpecRouteEntry,
    include_components: bool,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "components": route.components.iter().map(format_component).collect::<Vec<_>>(),
        "component_details": route.components.iter().map(|component| serde_json::json!({
            "type": component.r#type,
            "prefix": component.prefix,
            "value": component.value,
            "offset": component.offset,
        })).collect::<Vec<_>>(),
        "actions": route.actions.iter().map(format_action).collect::<Vec<_>>(),
        "peer_address": route.peer_address,
        "afi_safi": output::format_family(route.afi_safi),
        "as_path": route.as_path,
        "communities": route.communities.iter().map(|c| output::format_community(*c)).collect::<Vec<_>>(),
        "extended_communities": rustbgpctl::extcomm::strings(&route.extended_communities),
    });
    if !include_components && let Some(object) = value.as_object_mut() {
        object.remove("components");
    }
    if !route.ipv6_extended_communities.is_empty() {
        value["ipv6_extended_communities"] = serde_json::json!(route.ipv6_extended_communities);
    }
    if !route.rd.is_empty() {
        value["rd"] = serde_json::json!(route.rd);
    }
    if !route.route_targets.is_empty() {
        value["route_targets"] = serde_json::json!(route.route_targets);
    }
    if !route.injection_owner.is_empty() {
        value["lease"] = output::lease_json(
            &route.injection_owner,
            route.lease_generation.as_ref(),
            route.lease_remaining_ms,
        );
    }
    if route.stale {
        value["stale"] = serde_json::json!(true);
    }
    if route.llgr_stale {
        value["llgr_stale"] = serde_json::json!(true);
    }
    value
}

fn validation_name(validation: i32) -> &'static str {
    use crate::proto::FlowSpecValidationStatus;
    match FlowSpecValidationStatus::try_from(validation) {
        Ok(FlowSpecValidationStatus::Disabled) => "disabled",
        Ok(FlowSpecValidationStatus::Pending) => "pending",
        Ok(FlowSpecValidationStatus::Local) => "local",
        Ok(FlowSpecValidationStatus::Feasible) => "feasible",
        Ok(FlowSpecValidationStatus::Infeasible) => "infeasible",
        Ok(FlowSpecValidationStatus::Unspecified) | Err(_) => "unknown",
    }
}

fn received_route_to_json(
    row: &crate::proto::ReceivedFlowSpecRouteEntry,
    include_components: bool,
) -> serde_json::Value {
    serde_json::json!({
        "route": row.route.as_ref().map(|route| route_to_json(route, include_components)),
        "path_id": row.path_id,
        "selected": row.selected,
        "validation": validation_name(row.validation),
        "reason": row.reason,
        "pending": row.pending,
    })
}

/// How a listed rule separates its components.
fn join_components(components: &[String]) -> String {
    components.join(", ")
}

fn print_route(route: &crate::proto::FlowSpecRouteEntry) -> Result<(), CliError> {
    let components: Vec<String> = route.components.iter().map(format_component).collect();
    let actions: Vec<String> = route.actions.iter().map(format_action).collect();
    let scope = if route.rd.is_empty() {
        String::new()
    } else {
        format!(" rd {} rt [{}]", route.rd, route.route_targets.join(", "))
    };
    let lease = if route.injection_owner.is_empty() {
        String::new()
    } else {
        format!(
            " lease {}",
            output::lease_text(&route.injection_owner, route.lease_remaining_ms)
        )
    };
    let marker = output::format_stale_marker(route.stale, route.llgr_stale);
    outln!(
        "{marker} match [{}] action [{}] from {} ({}){scope}{lease}",
        join_components(&components),
        actions.join(", "),
        route.peer_address,
        output::format_family(route.afi_safi),
    )?;
    Ok(())
}

/// Walks of `rbgp flowspec` tried before an ABORTED page fails the command.
const FLOWSPEC_WALK_ATTEMPTS: usize = 3;

pub async fn list(
    connection: Connection,
    family: Option<i32>,
    received_peer: Option<String>,
    advertised_peer: Option<String>,
    json: bool,
    include_components: bool,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    // Selectors go out as given: a link-local peer keeps its scope, which
    // the daemon requires.
    let mut request = ListFlowSpecRequest {
        afi_safi: family.unwrap_or(0),
        advertised_peer_address: advertised_peer.clone().unwrap_or_default(),
        received_peer_address: received_peer.clone().unwrap_or_default(),
        page_size: ROUTE_PAGE_SIZE,
        ..Default::default()
    };
    // Walk every page. A rule change between pages (ABORTED), common while
    // a mitigation controller is active, restarts the whole walk, at most
    // FLOWSPEC_WALK_ATTEMPTS times in all; any other failed page stops it
    // without retrying its token. A partial set is never printed. A daemon
    // that predates paging answers whole with no token.
    let mut attempt = 1;
    let mut resp = ListFlowSpecResponse::default();
    let mut seen_tokens = HashSet::new();
    loop {
        let page = match read_rpc(
            "ListFlowSpecRoutes",
            client.list_flow_spec_routes(request.clone()),
        )
        .await
        {
            Ok(page) => page.into_inner(),
            Err(status)
                if status.code() == tonic::Code::Aborted && attempt < FLOWSPEC_WALK_ATTEMPTS =>
            {
                attempt += 1;
                resp = ListFlowSpecResponse::default();
                seen_tokens.clear();
                request.page_token.clear();
                continue;
            }
            Err(status) => return Err(status.into()),
        };
        check_page_token(&mut seen_tokens, &page.next_page_token)?;
        resp.routes.extend(page.routes);
        resp.received_routes.extend(page.received_routes);
        resp.received_view = page.received_view;
        resp.advertised_view = page.advertised_view;
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    // `received_peer` is set only for a received view, whose rows all come
    // from that neighbor.
    let received = resp.received_routes.iter_mut();
    for route in received
        .filter_map(|row| row.route.as_mut())
        .chain(&mut resp.routes)
    {
        crate::commands::neighbor::scope_row_source(
            &mut route.peer_address,
            &route.peer_interface,
            received_peer.as_deref(),
        );
    }

    if advertised_peer.is_some() && !resp.advertised_view {
        return Err(tonic::Status::unimplemented(
            "advertised FlowSpec view requires a newer daemon",
        )
        .into());
    }
    if received_peer.is_some() {
        if !resp.received_view {
            return Err(tonic::Status::unimplemented(
                "received FlowSpec diagnostics require a newer daemon",
            )
            .into());
        }
        if json {
            let rows: Vec<_> = resp
                .received_routes
                .iter()
                .map(|row| received_route_to_json(row, include_components))
                .collect();
            output::print_json_pretty(&rows)?;
        } else if resp.received_routes.is_empty() {
            outln!("No received FlowSpec routes")?;
        } else {
            for row in &resp.received_routes {
                if let Some(route) = &row.route {
                    print_route(route)?;
                }
                outln!(
                    "    path-id={} selected={} validation={} pending={} reason={}",
                    row.path_id,
                    row.selected,
                    validation_name(row.validation),
                    row.pending,
                    if row.reason.is_empty() {
                        "-"
                    } else {
                        &row.reason
                    },
                )?;
            }
        }
    } else if json {
        let out: Vec<_> = resp
            .routes
            .iter()
            .map(|route| route_to_json(route, include_components))
            .collect();
        output::print_json_pretty(&out)?;
    } else if resp.routes.is_empty() {
        outln!("No FlowSpec routes")?;
    } else {
        for route in &resp.routes {
            print_route(route)?;
        }
    }
    Ok(())
}

/// Component names the CLI accepts, with their API type codes. Longest name
/// wins, so `src-port` is not read as `src`.
const COMPONENT_TYPES: [(&str, u32); 14] = [
    ("dest", 1),
    ("src", 2),
    ("proto", 3),
    ("protocol", 3),
    ("port", 4),
    ("dst-port", 5),
    ("src-port", 6),
    ("icmp-type", 7),
    ("icmp-code", 8),
    ("tcp-flags", 9),
    ("pkt-len", 10),
    ("dscp", 11),
    ("fragment", 12),
    ("flow-label", 13),
];

fn component_type(token: &str) -> Option<(&'static str, u32, &str)> {
    COMPONENT_TYPES
        .iter()
        .filter_map(|(name, code)| {
            let rest = token.strip_prefix(name)?;
            let boundary = rest.is_empty()
                || rest.starts_with(['=', '<', '>', '!'])
                || rest.starts_with(char::is_whitespace);
            boundary.then_some((*name, *code, rest))
        })
        .max_by_key(|(name, _, _)| name.len())
}

/// Parse a component like "dest=10.0.0.0/24" or "port==80".
fn parse_component(s: &str) -> Result<FlowSpecComponent, String> {
    let text = s.trim();
    if text.is_empty() {
        return Err("--match value is empty".into());
    }
    let (type_name, type_code, rest) = component_type(text).ok_or_else(|| {
        let candidate = text
            .split(['=', '<', '>', '!'])
            .next()
            .unwrap_or(text)
            .trim();
        format!("unknown component type: {candidate}")
    })?;
    let value = rest.trim_start();
    // A single `=` is the legacy separator; `==` is the operator the daemon
    // renders. Dropping one `=` from `==80` would change `==` to a plain `=`
    // (same meaning), but `=>80` must keep its `>`; only the legacy form loses
    // its separator.
    let value = if value.starts_with("==") {
        value
    } else {
        value.strip_prefix('=').unwrap_or(value)
    }
    .trim();
    if value.is_empty() {
        return Err(format!("component {type_name} has no value"));
    }
    if type_code <= 2 {
        Ok(FlowSpecComponent {
            r#type: type_code,
            prefix: value.to_string(),
            value: String::new(),
            offset: 0,
        })
    } else {
        Ok(FlowSpecComponent {
            r#type: type_code,
            prefix: String::new(),
            value: value.to_string(),
            offset: 0,
        })
    }
}

/// Split `--match` occurrences into one component each. Repeated flags are
/// separate components; inside one flag, a token that starts with a component
/// name begins the next component, so `dest=... port==80` and a quoted
/// `port >=1024 & <=65535` both parse.
fn split_components(raw: &[String]) -> Vec<String> {
    let mut components = Vec::new();
    for occurrence in raw {
        let mut current = String::new();
        for token in occurrence.split_whitespace() {
            if component_type(token).is_some() && !current.is_empty() {
                // The listing's ", " between components is not part of the
                // value. Commas inside an expression (`==80, ==443`) stay,
                // and so does any comma that is not the single one glued to
                // the value (`a , b`, `a,, b`): the daemon refuses those.
                if let Some(value) = current.strip_suffix(',')
                    && !value.ends_with(|c: char| c == ',' || c.is_whitespace())
                {
                    current.pop();
                }
                components.push(std::mem::take(&mut current));
            }
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(token);
        }
        // A blank occurrence stays as an empty component so parsing refuses
        // it; dropping it would widen the rule.
        if !current.is_empty() || occurrence.trim().is_empty() {
            components.push(current);
        }
    }
    components
}

/// Parse every `--match` of `add` and `delete` into components.
fn parse_match(raw: &[String]) -> Result<Vec<FlowSpecComponent>, String> {
    split_components(raw)
        .iter()
        .map(|text| parse_component(text))
        .collect()
}

/// Parse every `--action`. The daemon takes one rate, packet rate, DSCP
/// marking and sample/terminal action per rule; only redirects may repeat.
fn parse_actions(actions: &[String]) -> Result<Vec<FlowSpecAction>, String> {
    let mut seen = HashMap::new();
    let mut parsed = Vec::with_capacity(actions.len());
    for text in actions {
        let action = parse_action(text)?;
        if let Some(inner) = &action.action
            && !matches!(inner, crate::proto::flow_spec_action::Action::Redirect(_))
            && let Some(first) = seen.insert(std::mem::discriminant(inner), text)
        {
            return Err(format!(
                "--action {text} conflicts with {first}: only redirect may repeat"
            ));
        }
        parsed.push(action);
    }
    Ok(parsed)
}

/// Parse an action like "drop", "rate=1000", "rate-pps=500", "redirect=65001:100",
/// "mark-dscp=46".
fn parse_action(s: &str) -> Result<FlowSpecAction, String> {
    if s == "drop" {
        return Ok(FlowSpecAction {
            action: Some(crate::proto::flow_spec_action::Action::TrafficRate(
                FlowSpecTrafficRate { rate: 0.0 },
            )),
        });
    }
    if let Some(val) = s.strip_prefix("rate=") {
        let rate: f32 = val.parse().map_err(|_| format!("invalid rate: {val}"))?;
        return Ok(FlowSpecAction {
            action: Some(crate::proto::flow_spec_action::Action::TrafficRate(
                FlowSpecTrafficRate { rate },
            )),
        });
    }
    if let Some(val) = s.strip_prefix("rate-pps=") {
        let rate: f32 = val.parse().map_err(|_| format!("invalid rate: {val}"))?;
        return Ok(FlowSpecAction {
            action: Some(crate::proto::flow_spec_action::Action::TrafficRatePackets(
                FlowSpecTrafficRatePackets { rate },
            )),
        });
    }
    if let Some(val) = s.strip_prefix("redirect=") {
        return Ok(FlowSpecAction {
            action: Some(crate::proto::flow_spec_action::Action::Redirect(
                FlowSpecRedirect {
                    route_target: val.to_string(),
                },
            )),
        });
    }
    if let Some(val) = s.strip_prefix("mark-dscp=") {
        let dscp: u32 = val.parse().map_err(|_| format!("invalid DSCP: {val}"))?;
        if dscp > 63 {
            return Err(format!("invalid DSCP: {dscp} (expected 0-63)"));
        }
        return Ok(FlowSpecAction {
            action: Some(crate::proto::flow_spec_action::Action::TrafficMarking(
                FlowSpecTrafficMarking { dscp },
            )),
        });
    }
    if s == "sample" || s == "terminal" || s == "sample,terminal" {
        return Ok(FlowSpecAction {
            action: Some(crate::proto::flow_spec_action::Action::TrafficAction(
                FlowSpecTrafficAction {
                    sample: s.contains("sample"),
                    terminal: s.contains("terminal"),
                },
            )),
        });
    }
    Err(format!("unknown action: {s}"))
}

fn validate_vpn_scope(family: i32, rd: &str, route_targets: &[String]) -> Result<(), CliError> {
    use crate::proto::AddressFamily::{L3vpnIpv4Flowspec, L3vpnIpv6Flowspec};

    // Older daemons ignore scope fields on otherwise valid global requests.
    if !matches!(
        crate::proto::AddressFamily::try_from(family),
        Ok(L3vpnIpv4Flowspec | L3vpnIpv6Flowspec)
    ) && (!rd.is_empty() || !route_targets.is_empty())
    {
        return Err(CliError::Argument(
            "--rd and --route-target require l3vpn_ipv4_flowspec or l3vpn_ipv6_flowspec".into(),
        ));
    }
    Ok(())
}

pub async fn add(
    connection: Connection,
    family: i32,
    rd: String,
    route_targets: Vec<String>,
    components: &[String],
    actions: &[String],
    json: bool,
) -> Result<(), CliError> {
    validate_vpn_scope(family, &rd, &route_targets)?;
    let parsed_components = parse_match(components).map_err(CliError::Argument)?;
    let parsed_actions = parse_actions(actions).map_err(CliError::Argument)?;

    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = mutation_rpc(
        "AddFlowSpec",
        MUTATION_RPC_TIMEOUT,
        &format!(
            "`rbgp flowspec received 0.0.0.0 -a {}`",
            output::format_family(family)
        ),
        client.add_flow_spec(AddFlowSpecRequest {
            afi_safi: family,
            components: parsed_components,
            actions: parsed_actions,
            communities: vec![],
            extended_communities: vec![],
            ipv6_extended_communities: vec![],
            rd,
            route_targets,
        }),
    )
    .await?
    .into_inner();
    let outcome = super::inject_outcome_name(response.outcome);
    if json {
        output::print_json_pretty(&serde_json::json!({
            "ok": true,
            "action": "add_flowspec",
            "target": "",
            "outcome": outcome,
        }))
    } else if outcome == "unknown" {
        output::print_line("FlowSpec rule added")
    } else {
        output::print_line(&format!("FlowSpec rule added ({outcome})"))
    }
}

pub async fn delete(
    connection: Connection,
    family: i32,
    rd: String,
    components: &[String],
    allow_missing: bool,
    owner: super::InjectedOwner,
    json: bool,
) -> Result<(), CliError> {
    validate_vpn_scope(family, &rd, &[])?;
    let parsed_components = parse_match(components).map_err(CliError::Argument)?;

    let mut client =
        InjectionServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = mutation_rpc(
        "DeleteFlowSpec",
        MUTATION_RPC_TIMEOUT,
        &format!(
            "`rbgp flowspec received 0.0.0.0 -a {}`",
            output::format_family(family)
        ),
        client.delete_flow_spec(DeleteFlowSpecRequest {
            afi_safi: family,
            components: parsed_components,
            allow_missing,
            owner: owner.owner,
            override_owner: owner.override_owner,
            rd,
        }),
    )
    .await
    .map_err(super::InjectedOwner::delete_error)?
    .into_inner();
    let outcome = super::delete_outcome_name(response.outcome);
    if json {
        output::print_json_pretty(&serde_json::json!({
            "ok": true,
            "action": "delete_flowspec",
            "target": "",
            "outcome": outcome,
        }))
    } else {
        output::print_line(match outcome {
            "not_present" => "FlowSpec rule not present",
            // `deleted`, or no outcome: OK without `not_present` means removed.
            _ => "FlowSpec rule deleted",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_actions_refuses_a_repeated_single_valued_type() {
        let actions = |list: &[&str]| -> Vec<String> { list.iter().map(|s| (*s).into()).collect() };
        for list in [
            &["drop", "rate=1000"][..],
            &["rate=1000", "sample", "drop"],
            &["rate-pps=1", "rate-pps=2"],
            &["mark-dscp=10", "mark-dscp=46"],
            &["sample", "terminal"],
        ] {
            let error = parse_actions(&actions(list)).unwrap_err();
            assert!(
                error.contains(list[0])
                    && error.contains(list.last().unwrap())
                    && error.contains("only redirect may repeat"),
                "{list:?}: {error}"
            );
        }
        let parsed = parse_actions(&actions(&[
            "rate=1000",
            "rate-pps=10",
            "mark-dscp=46",
            "sample",
            "redirect=65001:100",
            "redirect=65001:200",
        ]))
        .unwrap();
        assert_eq!(parsed.len(), 6);
    }

    #[test]
    fn parse_action_rejects_out_of_range_dscp() {
        assert!(parse_action("mark-dscp=64").is_err());
    }

    #[test]
    fn parse_action_accepts_max_dscp() {
        assert!(parse_action("mark-dscp=63").is_ok());
    }

    /// A displayed rate parses back to the same action: rounding a fractional
    /// rate to 0 would turn a rate limit into discard (RFC 8955 §7.3).
    #[test]
    fn rate_actions_round_trip_through_display() {
        for text in [
            "rate=0.25",
            "rate=1.5",
            "rate=1000",
            "rate=3.4028235e38",
            "rate-pps=0.25",
            "rate-pps=1.5",
            "rate-pps=500",
            "rate-pps=3.4028235e38",
            "rate-pps=0",
            "drop",
        ] {
            let action = parse_action(text).unwrap();
            let shown = format_action(&action);
            assert_eq!(
                parse_action(&shown).unwrap(),
                action,
                "{text} shown as {shown}"
            );
        }
        assert_eq!(
            format_action(&parse_action("rate=0.25").unwrap()),
            "rate=0.25"
        );
        assert_eq!(
            format_action(&parse_action("rate-pps=1.5").unwrap()),
            "rate-pps=1.5"
        );
        assert!(parse_action("rate-pps=fast").is_err());
    }

    fn component(kind: u32, prefix: &str, value: &str) -> FlowSpecComponent {
        FlowSpecComponent {
            r#type: kind,
            prefix: prefix.into(),
            value: value.into(),
            offset: 0,
        }
    }

    /// Component text preserves the API expression, including bitmask suffixes.
    #[test]
    fn listed_components_paste_back() {
        let cases = [
            component(1, "203.0.113.0/24", ""),
            component(2, "2001:db8::/32", ""),
            component(3, "", "==6"),
            component(4, "", "==80"),
            component(5, "", "==443"),
            component(6, "", "==1024"),
            component(7, "", "==3"),
            component(8, "", "==0"),
            component(9, "", "!0x0012/any"),
            component(9, "", "0x0002/match"),
            component(9, "", "0x0002/match & 0x0004/any"),
            component(3, "", "!=17"),
            component(10, "", "==1280"),
            component(11, "", "==46"),
            component(12, "", "0x0002/match"),
            component(12, "", "0x0006/any"),
            component(13, "", "==12345"),
            component(4, "", ">=1024 & <=65535"),
            component(4, "", "==80, ==443"),
        ];
        for case in cases {
            let listed = format_component(&case);
            let parsed = parse_component(&listed)
                .unwrap_or_else(|error| panic!("{listed:?} does not paste back: {error}"));
            assert_eq!(parsed, case, "listed as {listed:?}");
        }
    }

    /// The legacy `type=value` separator drops one `=`, so these inputs send
    /// what they sent before the type-name parser; only `==` keeps both.
    #[test]
    fn legacy_separators_keep_their_meaning() {
        let cases = [
            ("port=80", "80"),
            ("port=>80", ">80"),
            ("port=<80", "<80"),
            ("port=>=1024&<=65535", ">=1024&<=65535"),
            ("port=!=80", "!=80"),
            ("port==80", "==80"),
            ("port>=6", ">=6"),
            ("port!=80", "!=80"),
            ("tcp-flags=0x02", "0x02"),
            ("tcp-flags=!0x04", "!0x04"),
        ];
        let mut wrong = Vec::new();
        for (text, sent) in cases {
            let value = parse_component(text).unwrap().value;
            if value != sent {
                wrong.push(format!("{text}: main sent {sent:?}, now sends {value:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn component_names_need_a_boundary() {
        for text in ["destination=10.0.0.0/8", "portfoo=80"] {
            assert!(
                parse_component(text)
                    .unwrap_err()
                    .contains("unknown component type"),
                "{text}"
            );
            assert!(component_type(text).is_none(), "{text}");
        }
    }

    #[test]
    fn a_whole_listed_rule_pastes_back_as_one_match() {
        let originals = [
            component(1, "192.0.2.0/24", ""),
            component(4, "", ">=1024 & <=65535"),
            component(4, "", "==80, ==443"),
            component(3, "", "==6"),
            component(9, "", "0x0012/any & !0x0004/match, 0x0028/any"),
        ];
        let listed = join_components(&originals.each_ref().map(format_component));
        let parsed: Vec<_> = split_components(std::slice::from_ref(&listed))
            .iter()
            .map(|text| parse_component(text).unwrap())
            .collect();
        assert_eq!(parsed, originals, "listed as {listed:?}");
    }

    #[test]
    fn a_blank_match_is_refused_alone_and_beside_a_valid_one() {
        // `add` and `delete` both parse through `parse_match`.
        for blank in ["", "  ", "\t"] {
            let alone = parse_match(&[blank.to_string()]).unwrap_err();
            assert_eq!(alone, "--match value is empty", "{blank:?}");
            for raw in [
                [blank.to_string(), "port==80".to_string()],
                ["port==80".to_string(), blank.to_string()],
            ] {
                assert_eq!(parse_match(&raw).unwrap_err(), alone, "{raw:?}");
            }
        }
    }

    #[test]
    fn stray_commas_are_kept_for_the_daemon_to_refuse() {
        for (text, kept) in [
            ("dest=10.0.0.0/8 , port==80", "dest=10.0.0.0/8 ,"),
            ("dest=10.0.0.0/8,, port==80", "dest=10.0.0.0/8,,"),
            ("dest=10.0.0.0/8, port==80", "dest=10.0.0.0/8"),
        ] {
            assert_eq!(
                split_components(&[text.to_string()]),
                vec![kept, "port==80"],
                "{text}"
            );
        }
    }

    #[test]
    fn match_values_split_into_components() {
        assert_eq!(
            split_components(&["dest=10.0.0.0/8 port==80".into()]),
            vec!["dest=10.0.0.0/8", "port==80"]
        );
        assert_eq!(
            split_components(&["port >=1024 & <=65535".into()]),
            vec!["port >=1024 & <=65535"]
        );
        assert_eq!(
            split_components(&["dest=10.0.0.0/8".into(), "port==80".into()]),
            vec!["dest=10.0.0.0/8", "port==80"]
        );
        let listed = [
            component(4, "", ">=1024 & <=65535"),
            component(3, "", "==6"),
        ]
        .map(|c| format_component(&c))
        .join(" ");
        assert_eq!(
            split_components(&[listed]),
            vec!["port>=1024 & <=65535", "proto==6"]
        );
    }
}
