use std::io::Write;

use crate::commands::config::{neighbor_command, shell_quote};
use crate::connection::{
    Connection, MUTATION_RPC_TIMEOUT, SETTLED_MUTATION_RPC_TIMEOUT, mutation_rpc, read_rpc,
};
use crate::error::CliError;
use crate::output::{
    self, JsonEffectiveNeighborPosture, JsonGrRetentionFamily, JsonInboundPrefixLimit,
    JsonNegotiatedGracefulRestart, JsonNegotiatedSession, JsonNeighbor, JsonNeighborDetail,
    JsonOutboundPrefixLimit, JsonPathsLimit, JsonSelectionDeferralFamily, JsonTcpAoKeyState,
    JsonTcpAoState, JsonUpdateGroupComparison, outln,
};
use crate::proto::neighbor_service_client::NeighborServiceClient;
use crate::proto::{
    AddNeighborRequest, DeleteNeighborRequest, DisableNeighborRequest, EnableNeighborRequest,
    GetNeighborStateRequest, ListDynamicNeighborsRequest, ListNeighborsRequest, NeighborConfig,
    NeighborCreateIntent, RefreshOutboundRequest, ReplayOutboundRequest, ResetNeighborRequest,
    SetGracefulShutdownRequest, SoftResetInRequest,
};

pub(super) fn bare_ip_rpc_address(address: &str) -> &str {
    let Some((bare, zone)) = address.split_once('%') else {
        return address;
    };
    if zone.is_empty() || zone.contains('%') {
        return address;
    }
    match bare.parse::<std::net::Ipv6Addr>() {
        Ok(ip) if ip.is_unicast_link_local() => bare,
        _ => address,
    }
}

pub(crate) fn parse_peer_address(value: &str) -> Result<String, String> {
    bare_ip_rpc_address(value)
        .parse::<std::net::IpAddr>()
        .map_err(|_| {
            "expected a peer IP address; an IPv6 link-local address needs its interface, as fe80::1%eth0"
                .to_string()
        })?;
    Ok(value.to_string())
}

/// The `rbgp neighbor` action names, the removed `softreset` spelling, and
/// the `list`, `show` and `help` verbs operators type from habit. A positional equal to one of these,
/// or one edit away from one, is a usage error rather than an interface name,
/// so a mistyped command such as `rbgp neighbor lst` never becomes a lookup of
/// an interface called `lst`.
pub(crate) const NEIGHBOR_RESERVED_WORDS: &[&str] = &[
    "add",
    "delete",
    "enable",
    "disable",
    "reset",
    "refresh-in",
    "softreset",
    "refresh-out",
    "replay-out",
    "prefix-limits",
    "help",
    "list",
    "show",
];

const NEIGHBOR_SELECTOR_HINT: &str = "select a peer by IP address (192.0.2.1), \
    scoped link-local address (fe80::1%eth0) or, for an unnumbered peer, its \
    interface name, then the action, as `rbgp neighbor swp1 delete`";

/// The `rbgp neighbor` positional: anything [`parse_peer_address`] accepts,
/// or the interface name of an interface-only (unnumbered) neighbor, which
/// [`split_scoped_address`] sends as an empty address plus the interface.
pub(crate) fn parse_neighbor_selector(value: &str) -> Result<String, String> {
    if parse_peer_address(value).is_ok() {
        return Ok(value.to_string());
    }
    if let Some(word) = NEIGHBOR_RESERVED_WORDS
        .iter()
        .find(|word| within_one_edit(value, word))
    {
        return Err(format!(
            "`{value}` looks like the command word `{word}`, not a neighbor; \
             {NEIGHBOR_SELECTOR_HINT}; `rbgp neighbor` alone lists peers"
        ));
    }
    if !is_interface_name(value) {
        return Err(format!(
            "expected a peer IP address or interface name; {NEIGHBOR_SELECTOR_HINT}"
        ));
    }
    Ok(value.to_string())
}

/// A Linux interface name as the kernel's `dev_valid_name` accepts it: 1 to
/// 15 bytes (`IFNAMSIZ - 1`), not `.` or `..`, no `/`, `:` or whitespace.
/// Two further rules keep address typos usage errors: no `%`, the scope
/// separator, and at least one ASCII letter, so `999.999.999.999` is refused.
fn is_interface_name(value: &str) -> bool {
    (1..=15).contains(&value.len())
        && value != "."
        && value != ".."
        && value.bytes().any(|byte| byte.is_ascii_alphabetic())
        && !value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | ':' | '%'))
}

/// Whether `a` and `b` differ by at most one substitution, insertion,
/// deletion or adjacent transposition.
fn within_one_edit(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let common = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[common..], &b[common..]);
    match a.len().abs_diff(b.len()) {
        0 if a.is_empty() => true,
        0 => a[1..] == b[1..] || (a.len() >= 2 && a[..2] == [b[1], b[0]] && a[2..] == b[2..]),
        1 if a.len() > b.len() => a[1..] == *b,
        1 => *a == b[1..],
        _ => false,
    }
}

pub(super) fn restore_matching_scoped_address(requested: Option<&str>, response: &mut String) {
    let Some(address) = requested else {
        return;
    };
    let bare = bare_ip_rpc_address(address);
    if bare == address {
        return;
    }
    if matches!(
        (
            bare.parse::<std::net::IpAddr>(),
            response.parse::<std::net::IpAddr>(),
        ),
        (Ok(requested_ip), Ok(response_ip)) if requested_ip == response_ip
    ) {
        address.clone_into(response);
    }
}

/// Render a bare `address` in the scoped `fe80::1%eth0` form when the daemon
/// reported its interface scope beside it; numbered peers are unchanged.
pub(crate) fn scope_address(address: &mut String, interface: &str) {
    if !interface.is_empty() && !address.is_empty() && !address.contains('%') {
        address.push('%');
        address.push_str(interface);
    }
}

/// Render a route row's source neighbor in its scoped form. A daemon that
/// predates the row's interface field leaves `interface` empty; the scope of
/// the `requested` neighbor the row matches then stands in.
pub(super) fn scope_row_source(address: &mut String, interface: &str, requested: Option<&str>) {
    scope_address(address, interface);
    restore_matching_scoped_address(requested, address);
}

/// `address` in the scoped `fe80::1%eth0` form when `interface` is set.
pub(crate) fn scoped_address(address: &str, interface: &str) -> String {
    let mut address = address.to_string();
    scope_address(&mut address, interface);
    address
}

/// A neighbor argument as the request's address and interface: an IP
/// address, a scoped `fe80::1%eth0`, or an interface name, which selects
/// that interface's interface-only neighbor (empty address).
pub(crate) fn split_scoped_address(address: &str) -> (String, String) {
    if let Some((addr, iface)) = address.rsplit_once('%') {
        return (addr.to_string(), iface.to_string());
    }
    if address.parse::<std::net::IpAddr>().is_err() {
        return (String::new(), address.to_string());
    }
    (address.to_string(), String::new())
}

fn json_neighbor(n: &crate::proto::NeighborState) -> JsonNeighbor {
    let cfg = n.config.as_ref();
    JsonNeighbor {
        address: cfg.map(|c| c.address.clone()).unwrap_or_default(),
        interface: cfg.map(|c| c.interface.clone()).unwrap_or_default(),
        vrf: cfg.and_then(|c| c.vrf.clone()),
        local_address: cfg
            .and_then(|c| c.local_address.as_deref())
            .filter(|addr| !addr.is_empty())
            .map(ToOwned::to_owned),
        local_asn: cfg.and_then(|c| c.local_asn),
        local_asn_mode: cfg
            .and_then(|c| c.local_asn_mode.as_deref())
            .filter(|m| !m.is_empty())
            .map(ToOwned::to_owned),
        remote_asn: cfg.map(|c| c.remote_asn).unwrap_or(0),
        remote_asn_mode: output::remote_asn_mode_label(cfg),
        learned_peer_address: n.learned_peer_address.clone(),
        discovery_state: output::discovery_state_label(n),
        state: output::format_state_with_stale(n.state, n.stale).to_string(),
        admin_state: output::admin_state_label(n),
        stale: n.stale,
        slow_peer: n.slow_peer,
        uptime_seconds: n.uptime_seconds,
        prefixes_received: n.prefixes_received,
        prefixes_sent: n.observed_prefixes_sent(),
        rib_status: n.rib_status_label(),
        prefixes_sent_pending: n.prefixes_sent_pending == Some(true),
        messages_received: n.messages_received,
        messages_sent: n.messages_sent,
        flap_count: n.flap_count,
        last_error: n.last_error.clone(),
        last_error_unix_ms: (n.last_error_unix_ms != 0).then_some(n.last_error_unix_ms),
        is_dynamic: n.is_dynamic,
        retention_only: n.retention_only,
        accepted_dynamic_range: output::json_accepted_dynamic_range(
            n.accepted_dynamic_range.as_ref(),
        ),
        route_reflector_client: n.route_reflector_client,
        description: cfg.map(|c| c.description.clone()).unwrap_or_default(),
        gr_retention: json_gr_retention(&n.gr_retention),
        gr_retention_available: n.gr_retention_available,
    }
}

/// Retention rows for JSON, in the list, detail and doctor-bundle views.
pub(crate) fn json_gr_retention(
    rows: &[crate::proto::GracefulRestartRetentionState],
) -> Vec<JsonGrRetentionFamily> {
    rows.iter()
        .map(|row| JsonGrRetentionFamily {
            family: row.family.clone(),
            phase: row.phase.clone(),
            remaining_seconds: row.remaining_seconds,
            stale_routes: row.stale_routes,
        })
        .collect()
}

/// `rbgp summary --state` / `rbgp neighbor --state` filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum NeighborStateFilter {
    Established,
    NotEstablished,
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
}

impl NeighborStateFilter {
    fn matches(self, neighbor: &crate::proto::NeighborState) -> bool {
        let state = crate::proto::SessionState::try_from(neighbor.state)
            .unwrap_or(crate::proto::SessionState::Unspecified);
        let established = !neighbor.stale && state == crate::proto::SessionState::Established;
        match self {
            Self::Established => established,
            Self::NotEstablished => !established,
            // The table shows a stale row as `Stale`, not as its placeholder.
            _ if neighbor.stale => false,
            Self::Idle => state == crate::proto::SessionState::Idle,
            Self::Connect => state == crate::proto::SessionState::Connect,
            Self::Active => state == crate::proto::SessionState::Active,
            Self::OpenSent => state == crate::proto::SessionState::OpenSent,
            Self::OpenConfirm => state == crate::proto::SessionState::OpenConfirm,
        }
    }
}

fn neighbor_matches_filter(
    neighbor: &crate::proto::NeighborState,
    state: Option<NeighborStateFilter>,
    peer_group: Option<&str>,
) -> bool {
    state.is_none_or(|filter| filter.matches(neighbor))
        && peer_group.is_none_or(|group| {
            neighbor
                .config
                .as_ref()
                .is_some_and(|config| config.peer_group == group)
        })
}

enum NeighborListView {
    Json(Vec<JsonNeighbor>),
    Empty(String),
    Table(Vec<crate::proto::NeighborState>),
}

impl NeighborListView {
    /// The neighbors of `vrf` only, when one is given.
    fn in_vrf(self, vrf: Option<&str>) -> Self {
        let Some(vrf) = vrf else { return self };
        match self {
            Self::Json(mut rows) => {
                rows.retain(|row| row.vrf.as_deref() == Some(vrf));
                Self::Json(rows)
            }
            Self::Table(mut rows) => {
                rows.retain(|row| row.vrf() == Some(vrf));
                if rows.is_empty() {
                    Self::Empty(format!("no matching neighbors in VRF {vrf}"))
                } else {
                    Self::Table(rows)
                }
            }
            Self::Empty(_) => Self::Empty(format!("no matching neighbors in VRF {vrf}")),
        }
    }
}

async fn neighbor_list_view(
    connection: Connection,
    json: bool,
) -> Result<NeighborListView, CliError> {
    neighbor_list_view_filtered(connection, json, None, None).await
}

async fn neighbor_list_view_filtered(
    connection: Connection,
    json: bool,
    state: Option<NeighborStateFilter>,
    peer_group: Option<&str>,
) -> Result<NeighborListView, CliError> {
    read_neighbor_list_filtered(
        connection,
        json,
        |msg| eprintln!("{msg}"),
        state,
        peer_group,
    )
    .await
}

#[cfg(test)]
async fn read_neighbor_list(
    connection: Connection,
    json: bool,
    warn: impl FnOnce(&str),
) -> Result<NeighborListView, CliError> {
    read_neighbor_list_filtered(connection, json, warn, None, None).await
}

async fn read_neighbor_list_filtered(
    connection: Connection,
    json: bool,
    warn: impl FnOnce(&str),
    state: Option<NeighborStateFilter>,
    peer_group: Option<&str>,
) -> Result<NeighborListView, CliError> {
    let mut client = connection.neighbor_listing_client();
    let mut neighbors = Vec::new();
    let mut seen_tokens = std::collections::HashSet::new();
    let mut page_token = String::new();
    let mut partial = false;
    loop {
        let page = read_rpc(
            "ListNeighbors",
            client.list_neighbors(ListNeighborsRequest {
                page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                page_token,
            }),
        )
        .await?
        .into_inner();
        crate::commands::rib::check_page_token(&mut seen_tokens, &page.next_page_token)?;
        partial |= crate::neighbor_observation::merge_rib_status("available", page.rib_status)
            != "available";
        neighbors.extend(page.neighbors);
        if page.next_page_token.is_empty() {
            break;
        }
        page_token = page.next_page_token;
    }

    if partial {
        warn(
            "warning: RIB summary unavailable; sent counts and retention are incomplete, and retention-only neighbors may be missing",
        );
    }
    let unfiltered = neighbors.len();
    neighbors.retain(|neighbor| neighbor_matches_filter(neighbor, state, peer_group));
    let filtered_out = unfiltered - neighbors.len();
    if json {
        let out = neighbors.iter().map(json_neighbor).collect();
        Ok(NeighborListView::Json(out))
    } else if neighbors.is_empty() && filtered_out > 0 {
        Ok(NeighborListView::Empty(
            "no neighbors match the filter".into(),
        ))
    } else if neighbors.is_empty() && partial {
        Ok(NeighborListView::Empty(
            "no managed neighbors; retention unknown".into(),
        ))
    } else if neighbors.is_empty() {
        // The range count only refines the empty-state line, so its failure
        // degrades the line instead of failing the read; `-j` exits 0 here
        // too. `ListDynamicNeighbors` uses the ordinary peer-manager queue,
        // not the operator lane that served `ListNeighbors`.
        let message = match fetch_dynamic_neighbor_ranges(&mut client).await {
            Ok(ranges) => empty_neighbor_list_message(ranges.len()),
            Err(status) => format!(
                "no active neighbors; dynamic-neighbor range count unavailable: {}",
                status.message()
            ),
        };
        Ok(NeighborListView::Empty(message))
    } else {
        Ok(NeighborListView::Table(neighbors))
    }
}

async fn fetch_dynamic_neighbor_ranges(
    client: &mut NeighborServiceClient<crate::connection::AuthenticatedChannel>,
) -> Result<Vec<crate::proto::DynamicNeighborRange>, tonic::Status> {
    let mut ranges = Vec::new();
    let mut seen_tokens = std::collections::HashSet::new();
    let mut page_token = String::new();
    loop {
        let page = read_rpc(
            "ListDynamicNeighbors",
            client.list_dynamic_neighbors(ListDynamicNeighborsRequest {
                page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                page_token,
            }),
        )
        .await?
        .into_inner();
        if !page.next_page_token.is_empty() && !seen_tokens.insert(page.next_page_token.clone()) {
            return Err(tonic::Status::internal(
                "daemon repeated a ListDynamicNeighbors page token",
            ));
        }
        ranges.extend(page.ranges);
        if page.next_page_token.is_empty() {
            break;
        }
        page_token = page.next_page_token;
    }
    Ok(ranges)
}

/// `vrf` lists the neighbors of that VRF only.
pub async fn list(
    connection: Connection,
    vrf: Option<&str>,
    json: bool,
    wide: bool,
    state: Option<NeighborStateFilter>,
    peer_group: Option<&str>,
) -> Result<(), CliError> {
    let view = neighbor_list_view_filtered(connection, json, state, peer_group).await?;
    match view.in_vrf(vrf) {
        // `--wide` is display-only: JSON is unaffected by it and may omit
        // optional false healthy-state fields.
        NeighborListView::Json(out) => output::print_json_pretty(&out)?,
        human => {
            let notes = match &human {
                NeighborListView::Table(neighbors) => rejected_only_notes(neighbors),
                _ => Vec::new(),
            };
            let stdout = std::io::stdout();
            write_human_neighbor_list(&mut stdout.lock(), human, wide)?;
            for note in notes {
                rustbgpctl::report_err!("{note}");
            }
        }
    }
    Ok(())
}

/// Says where the routes of a neighbor are that has no accepted route and at
/// least one rejected route. The session reports both counts.
pub(crate) fn rejected_only_note(state: &crate::proto::NeighborState) -> Option<String> {
    let rejected = state.rejected_routes_retained.filter(|count| *count > 0)?;
    let config = state.config.as_ref()?;
    // The rejected routes of a neighbor in a VRF cannot be listed.
    if state.stale || state.prefixes_received > 0 || config.vrf.is_some() {
        return None;
    }
    let address = if config.address.is_empty() {
        &state.learned_peer_address
    } else {
        &config.address
    };
    if address.is_empty() {
        return None;
    }
    let address = scoped_address(address, &config.interface);
    Some(format!(
        "{address}: no route accepted, {rejected} rejected; see `rbgp rib received {address} --rejected`"
    ))
}

fn rejected_only_notes(neighbors: &[crate::proto::NeighborState]) -> Vec<String> {
    const SHOWN: usize = 5;
    let mut notes: Vec<_> = neighbors.iter().filter_map(rejected_only_note).collect();
    if notes.len() > SHOWN {
        let more = notes.len() - SHOWN;
        notes.truncate(SHOWN);
        notes.push(format!("{more} more neighbors have only rejected routes"));
    }
    notes
}

fn write_human_neighbor_list<W: Write + ?Sized>(
    writer: &mut W,
    view: NeighborListView,
    wide: bool,
) -> Result<(), CliError> {
    match view {
        NeighborListView::Empty(message) => {
            output::write_bytes(writer, format!("{message}\n").as_bytes())
        }
        NeighborListView::Table(neighbors) => {
            output::write_neighbor_table(writer, &neighbors, wide)
        }
        NeighborListView::Json(_) => unreachable!("JSON is emitted before the human writer"),
    }
}

/// Friendly empty state: what happened, plus the one command that
/// changes it.
const EMPTY_NEIGHBOR_LIST: &str =
    "no neighbors configured — add one: rbgp neighbor <addr> add --remote-asn <asn>";

fn empty_neighbor_list_message(dynamic_range_count: usize) -> String {
    match dynamic_range_count {
        0 => EMPTY_NEIGHBOR_LIST.to_string(),
        1 => "no active neighbors; 1 dynamic-neighbor acceptance range configured".to_string(),
        count => {
            format!("no active neighbors; {count} dynamic-neighbor acceptance ranges configured")
        }
    }
}

fn json_update_group_comparison(
    primary_neighbor: &str,
    comparison_neighbor: &str,
    value: Option<&crate::proto::UpdateGroupComparison>,
) -> Result<JsonUpdateGroupComparison, CliError> {
    let value = value.ok_or_else(|| {
        CliError::Rpc("update-group comparison is not supported by this daemon".into())
    })?;
    Ok(JsonUpdateGroupComparison {
        primary_neighbor: primary_neighbor.to_string(),
        comparison_neighbor: comparison_neighbor.to_string(),
        verdict: comparison_verdict_label(value.verdict).to_string(),
        primary_membership: comparison_membership_label(value.primary_membership).to_string(),
        comparison_membership: comparison_membership_label(value.comparison_membership).to_string(),
        differences: value
            .differences
            .iter()
            .map(|value| comparison_difference_label(*value).to_string())
            .collect(),
    })
}

#[derive(Debug)]
enum NeighborShow {
    Comparison(JsonUpdateGroupComparison),
    Detail(Box<crate::proto::NeighborState>),
}

async fn query_neighbor(
    connection: Connection,
    address: &str,
    vrf: Option<&str>,
    compare: Option<&str>,
) -> Result<NeighborShow, CliError> {
    let mut client = connection.neighbor_listing_client();
    let (address_only, interface) = split_scoped_address(address);
    let (compare_address, compare_interface) =
        compare.map(split_scoped_address).unwrap_or_default();
    let state = read_rpc(
        "GetNeighborState",
        client.get_neighbor_state(GetNeighborStateRequest {
            address: address_only,
            interface,
            compare_address,
            compare_interface,
            vrf: vrf.map(Into::into),
        }),
    )
    .await?
    .into_inner();
    match compare {
        Some(_) if matches!(state.rib_status_label(), "timeout" | "unavailable") => {
            Err(CliError::Rpc(format!(
                "update-group comparison unavailable (RIB: {})",
                state.rib_status_label()
            )))
        }
        Some(comparison) => json_update_group_comparison(
            address,
            comparison,
            state.update_group_comparison.as_ref(),
        )
        .map(NeighborShow::Comparison),
        None => Ok(NeighborShow::Detail(Box::new(state))),
    }
}

/// Full state rows of every neighbor, or of the one at `address`.
pub(super) async fn states(
    connection: Connection,
    address: Option<&str>,
) -> Result<Vec<crate::proto::NeighborState>, CliError> {
    let Some(address) = address else {
        return match neighbor_list_view(connection, false).await? {
            NeighborListView::Table(neighbors) => Ok(neighbors),
            NeighborListView::Empty(_) | NeighborListView::Json(_) => Ok(Vec::new()),
        };
    };
    match query_neighbor(connection, address, None, None).await? {
        NeighborShow::Detail(state) => Ok(vec![*state]),
        NeighborShow::Comparison(_) => unreachable!("no comparison was requested"),
    }
}

fn render_update_group_comparison(value: &JsonUpdateGroupComparison) -> String {
    let mut output = format!(
        "Update Group Compare: {} vs {} — {} ({} / {})\n",
        value.primary_neighbor,
        value.comparison_neighbor,
        value.verdict,
        value.primary_membership,
        value.comparison_membership
    );
    if !value.differences.is_empty() {
        output.push_str(&format!(
            "Differences:          {}\n",
            value.differences.join(", ")
        ));
    }
    output
}

#[cfg(test)]
std::thread_local! {
    static NEIGHBOR_SHOW_CAPTURE: std::cell::RefCell<Option<Vec<u8>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn begin_neighbor_show_capture() {
    NEIGHBOR_SHOW_CAPTURE.with(|slot| {
        assert!(slot.replace(Some(Vec::new())).is_none());
    });
}

#[cfg(test)]
fn take_neighbor_show_capture() -> Vec<u8> {
    NEIGHBOR_SHOW_CAPTURE.with(|slot| slot.replace(None).expect("neighbor show capture is active"))
}

fn emit_neighbor_detail_json(
    value: &JsonNeighborDetail,
    negotiated: Option<&crate::proto::NegotiatedSessionState>,
) -> Result<(), CliError> {
    let mut value = serde_json::to_value(value)?;
    if let (Some(transport), Some(session)) = (
        negotiated,
        value
            .get_mut("negotiated_session")
            .and_then(serde_json::Value::as_object_mut),
    ) {
        if let Some(withheld) = transport.ipv6_unicast_withheld {
            session.insert("ipv6_unicast_withheld".into(), withheld.into());
        }
        if let Some(address) = &transport.local_address {
            session.insert("local_address".to_string(), address.clone().into());
        }
        if let Some(seconds) = transport.keepalive_interval_seconds {
            session.insert("keepalive_interval_seconds".to_string(), seconds.into());
        }
    }
    #[cfg(test)]
    if let Some(result) = NEIGHBOR_SHOW_CAPTURE.with(|slot| {
        slot.borrow_mut()
            .as_mut()
            .map(|bytes| output::write_json_pretty(bytes, &value))
    }) {
        return result;
    }
    output::print_json_pretty(&value)
}

fn emit_neighbor_detail_human(value: &str) -> Result<(), CliError> {
    #[cfg(test)]
    if NEIGHBOR_SHOW_CAPTURE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(bytes) = slot.as_mut() else {
            return false;
        };
        bytes.extend_from_slice(value.as_bytes());
        true
    }) {
        return Ok(());
    }
    output::print_text(value)
}

fn json_neighbor_detail(n: &crate::proto::NeighborState) -> JsonNeighborDetail {
    let cfg = n.config.as_ref();
    let distribution_mode = effective_distribution_mode_label(n.effective_distribution_mode);
    let max_prefix_action = max_prefix_action_label(&n.max_prefix_action);
    let (negotiation_available, negotiated_session) = negotiated_session_json(n);
    JsonNeighborDetail {
        address: cfg.map(|c| c.address.clone()).unwrap_or_default(),
        interface: cfg.map(|c| c.interface.clone()).unwrap_or_default(),
        vrf: cfg.and_then(|c| c.vrf.clone()),
        local_address: cfg
            .and_then(|c| c.local_address.as_deref())
            .filter(|addr| !addr.is_empty())
            .map(ToOwned::to_owned),
        local_asn: cfg.and_then(|c| c.local_asn),
        local_asn_mode: cfg
            .and_then(|c| c.local_asn_mode.as_deref())
            .filter(|m| !m.is_empty())
            .map(ToOwned::to_owned),
        allow_own_as: cfg.and_then(|c| c.allow_own_as),
        as_override: cfg.and_then(|c| c.as_override),
        remote_port: cfg.and_then(|c| c.remote_port),
        passive: cfg.and_then(|c| c.passive),
        connect_retry_time: cfg.and_then(|c| c.connect_retry_time),
        remote_asn: cfg.map(|c| c.remote_asn).unwrap_or(0),
        remote_asn_mode: output::remote_asn_mode_label(cfg),
        learned_peer_address: n.learned_peer_address.clone(),
        discovery_state: output::discovery_state_label(n),
        state: output::format_state_with_stale(n.state, n.stale).to_string(),
        admin_state: output::admin_state_label(n),
        stale: n.stale,
        slow_peer: n.slow_peer,
        graceful_shutdown_advertise_intent: n.graceful_shutdown_advertise_intent,
        uptime_seconds: n.uptime_seconds,
        reconnect_in_seconds: n.reconnect_in_seconds.filter(|seconds| *seconds > 0),
        prefixes_received: n.prefixes_received,
        prefixes_received_ipv4: n.prefixes_received_ipv4,
        prefixes_received_ipv6: n.prefixes_received_ipv6,
        prefixes_sent: n.observed_prefixes_sent(),
        rib_status: n.rib_status_label(),
        prefixes_sent_pending: n.prefixes_sent_pending,
        prefixes_sent_by_family: n
            .prefixes_sent_by_family
            .iter()
            .map(|row| output::JsonFamilyRouteCount {
                family: row.family.clone(),
                count: row.count,
            })
            .collect(),
        rtc_memberships_received: n.rtc_memberships_received,
        outbound_resync_pending: n.outbound_resync_pending,
        outbound_dirty_seconds: n.outbound_dirty_seconds,
        update_group_recovery_fallback: n.update_group_recovery_fallback.clone(),
        updates_received: n.updates_received,
        updates_sent: n.updates_sent,
        notifications_received: n.notifications_received,
        notifications_sent: n.notifications_sent,
        messages_received: n.messages_received,
        messages_sent: n.messages_sent,
        flap_count: n.flap_count,
        last_error: n.last_error.clone(),
        last_error_unix_ms: (n.last_error_unix_ms != 0).then_some(n.last_error_unix_ms),
        is_dynamic: n.is_dynamic,
        retention_only: n.retention_only,
        accepted_dynamic_range: output::json_accepted_dynamic_range(
            n.accepted_dynamic_range.as_ref(),
        ),
        max_prefix_action: max_prefix_action.to_string(),
        max_prefix_restart_seconds: cfg.and_then(|c| c.max_prefix_restart_seconds),
        max_prefix_restart_remaining_millis: n.max_prefix_restart_remaining_millis,
        authentication: authentication_label(n.authentication).to_string(),
        tcp_ao_health: tcp_ao_health_label(n.tcp_ao_health).to_string(),
        tcp_ao_desired_generation: n.tcp_ao_desired_generation,
        tcp_ao_applied_generation: n.tcp_ao_applied_generation,
        tcp_ao_rotation_phase: n.tcp_ao_rotation_phase.clone(),
        tcp_ao_rotation_error: n.tcp_ao_rotation_error.clone(),
        tcp_ao: n.tcp_ao.as_ref().map(|ao| JsonTcpAoState {
            current_key_id: ao.current_key_id,
            rnext_key_id: ao.rnext_key_id,
            ao_required: ao.ao_required,
            accept_icmps: ao.accept_icmps,
            packets_good: ao.packets_good,
            packets_bad: ao.packets_bad,
            packets_key_not_found: ao.packets_key_not_found,
            packets_ao_required: ao.packets_ao_required,
            packets_dropped_icmp: ao.packets_dropped_icmp,
            keys: ao
                .keys
                .iter()
                .map(|key| JsonTcpAoKeyState {
                    peer_address: scoped_address(&key.peer_address, &key.peer_interface),
                    prefix_length: key.prefix_length,
                    send_id: key.send_id,
                    recv_id: key.recv_id,
                    algorithm: key.algorithm.clone(),
                    is_current: key.is_current,
                    is_rnext: key.is_rnext,
                    preferred: key.preferred,
                    deprecated: key.deprecated,
                    vrf_ifindex: key.vrf_ifindex,
                    packets_good: key.packets_good,
                    packets_bad: key.packets_bad,
                })
                .collect(),
        }),
        description: cfg.map(|c| c.description.clone()).unwrap_or_default(),
        hold_time: cfg.map(|c| c.hold_time).unwrap_or(0),
        min_hold_time: cfg.and_then(|c| c.min_hold_time),
        send_hold_time: cfg.and_then(|c| c.send_hold_time).unwrap_or(0),
        families: cfg.map(|c| c.families.clone()).unwrap_or_default(),
        required_families: cfg.map(|c| c.required_families.clone()).unwrap_or_default(),
        discard_path_attributes: cfg
            .map(|config| config.discard_path_attributes.clone())
            .unwrap_or_default(),
        negotiation_available,
        negotiated_session,
        peer_group: cfg.map(|c| c.peer_group.clone()).unwrap_or_default(),
        route_reflector_client: n.route_reflector_client,
        route_server_client: cfg.map(|c| c.route_server_client).unwrap_or(false),
        per_client_best: cfg.map(|c| c.per_client_best).unwrap_or(false),
        effective_posture: json_effective_posture(n.effective_posture.as_ref()),
        distribution_mode: distribution_mode.to_string(),
        add_path_receive: cfg.map(|c| c.add_path_receive).unwrap_or(false),
        add_path_send: cfg.map(|c| c.add_path_send).unwrap_or(false),
        add_path_send_max: cfg.map(|c| c.add_path_send_max).unwrap_or(0),
        paths_limits: n.paths_limits.iter().map(json_paths_limit).collect(),
        role: cfg.map(|c| c.role.clone()).unwrap_or_default(),
        strict_role: cfg.map(|c| c.strict_role).unwrap_or(false),
        remote_role: n.remote_role.clone(),
        role_negotiated: n.role_negotiated,
        otc_routes_blocked: n.otc_routes_blocked,
        import_policy_routes_permitted: n.import_policy_routes_permitted,
        import_policy_routes_denied: n.import_policy_routes_denied,
        export_policy_routes_permitted: n.export_policy_routes_permitted,
        export_policy_routes_denied: n.export_policy_routes_denied,
        update_group: n.update_group.clone(),
        selection_deferral: n
            .selection_deferral
            .iter()
            .map(|row| JsonSelectionDeferralFamily {
                afi: row.afi,
                safi: row.safi,
                family: row.family.clone(),
                active: row.active,
                waiter_state: row.waiter_state.clone(),
                waiter_session_id: row.waiter_session_id,
                blocking_waiters: row.blocking_waiters,
                remaining_millis: row.remaining_millis,
                release_reason: row.release_reason.clone(),
            })
            .collect(),
        rfc8212_import_policy: rfc8212_policy_status_label(n.rfc8212_import_policy).to_string(),
        rfc8212_export_policy: rfc8212_policy_status_label(n.rfc8212_export_policy).to_string(),
        outbound_prefix_limits: n
            .outbound_prefix_limits
            .iter()
            .map(|row| JsonOutboundPrefixLimit {
                family: row.family.clone(),
                usage: row.usage,
                limit: row.limit,
                headroom: row.headroom,
                blocking: row.blocking,
                reason: row.reason.clone(),
            })
            .collect(),
        inbound_prefix_limits: n
            .inbound_prefix_limits
            .iter()
            .map(|row| JsonInboundPrefixLimit {
                family: row.family.clone(),
                stage: row.stage.clone(),
                usage: row.usage,
                limit: row.limit,
                headroom: row.headroom,
                blocking: row.blocking,
                reason: row.reason.clone(),
            })
            .collect(),
        gr_retention: json_gr_retention(&n.gr_retention),
        gr_retention_available: n.gr_retention_available,
    }
}

pub async fn show(
    connection: Connection,
    address: &str,
    vrf: Option<&str>,
    compare: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let n = match query_neighbor(connection, address, vrf, compare).await? {
        NeighborShow::Comparison(comparison) => {
            if json {
                output::print_json_pretty(&comparison)?;
            } else {
                output::print_text(&render_update_group_comparison(&comparison))?;
            }
            return Ok(());
        }
        NeighborShow::Detail(state) => *state,
    };

    if json {
        emit_neighbor_detail_json(&json_neighbor_detail(&n), n.negotiated_session.as_ref())
    } else {
        emit_neighbor_detail_human(&render_neighbor_detail_human(&n))
    }
}

/// Human neighbor-detail rows. Labeled rows share one value column derived
/// from the longest label, indentation included, so a long label cannot
/// overflow into its value. Unlabeled rows (section headers and multi-field
/// records) keep their own text.
#[derive(Default)]
struct DetailRows(Vec<(usize, String, Option<String>)>);

impl DetailRows {
    fn field(&mut self, indent: usize, label: &str, value: impl std::fmt::Display) {
        self.0
            .push((indent, label.to_string(), Some(value.to_string())));
    }

    fn line(&mut self, indent: usize, text: impl Into<String>) {
        self.0.push((indent, text.into(), None));
    }

    fn render(&self) -> String {
        let width = self
            .0
            .iter()
            .filter(|(_, _, value)| value.is_some())
            .map(|(indent, label, _)| indent * 2 + label.len() + 1)
            .max()
            .unwrap_or(0);
        let mut out = String::new();
        for (indent, label, value) in &self.0 {
            let head = format!("{:pad$}{label}", "", pad = indent * 2);
            let line = match value {
                Some(value) => format!("{:width$} {value}", format!("{head}:")),
                None => head,
            };
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }
}

fn render_neighbor_detail_human(n: &crate::proto::NeighborState) -> String {
    let cfg = n.config.as_ref();
    let retained = n.retention_only == Some(true);
    let absent = absent_posture_label(n);
    let mut rows = DetailRows::default();
    // An interface-only neighbor has no address of its own; its interface
    // names it, and Learned Address below carries the endpoint.
    rows.field(
        0,
        "Neighbor",
        cfg.map(|c| {
            if c.address.is_empty() {
                c.interface.as_str()
            } else {
                c.address.as_str()
            }
        })
        .unwrap_or(""),
    );
    let interface = cfg.map(|c| c.interface.as_str()).unwrap_or("");
    if !interface.is_empty() {
        rows.field(0, "Interface", interface);
    }
    if let Some(vrf) = n.vrf() {
        rows.field(0, "VRF", vrf);
    }
    if !retained
        && let Some(local_addr) = cfg
            .and_then(|c| c.local_address.as_deref())
            .filter(|addr| !addr.is_empty())
    {
        rows.field(0, "Local Address", local_addr);
    }
    if !retained && let Some(local_asn) = cfg.and_then(|c| c.local_asn) {
        rows.field(0, "Local ASN", local_asn);
        if let Some(mode) = cfg
            .and_then(|c| c.local_asn_mode.as_deref())
            .filter(|m| !m.is_empty())
        {
            rows.field(0, "Local ASN Mode", mode);
        }
    }
    if !retained && let Some(times) = cfg.and_then(|c| c.allow_own_as) {
        rows.field(0, "Allow Own AS", times);
    }
    if !retained && let Some(on) = cfg.and_then(|c| c.as_override) {
        rows.field(0, "AS Override", on);
    }
    if !retained && let Some(value) = cfg.and_then(|c| c.remote_port) {
        rows.field(0, "Remote Port", value);
    }
    if !retained && let Some(value) = cfg.and_then(|c| c.passive) {
        rows.field(0, "Passive", value);
    }
    if !retained && let Some(value) = cfg.and_then(|c| c.connect_retry_time) {
        rows.field(0, "Connect Retry Time", value);
    }
    if let Some(discovery) = output::discovery_state_label(n) {
        let learned = if n.learned_peer_address.is_empty() {
            "-"
        } else {
            n.learned_peer_address.as_str()
        };
        rows.field(0, "Learned Address", learned);
        rows.field(0, "Discovery", discovery);
    }
    rows.field(
        0,
        "Remote ASN",
        output::remote_asn_with_session(n).unwrap_or_default(),
    );
    rows.field(
        0,
        "Description",
        if retained {
            absent.to_string()
        } else {
            cfg.map(|c| c.description.clone()).unwrap_or_default()
        },
    );
    rows.field(0, "Peer Source", output::neighbor_source_label(n));
    rows.field(
        0,
        "Hold Time",
        if retained {
            absent.to_string()
        } else {
            cfg.map_or(0, |c| c.hold_time).to_string()
        },
    );
    if let Some(minimum) = cfg.and_then(|c| c.min_hold_time) {
        rows.field(0, "Minimum Hold Time", minimum);
    }
    rows.field(
        0,
        "Send Hold Time",
        if retained {
            absent.to_string()
        } else {
            cfg.and_then(|c| c.send_hold_time).unwrap_or(0).to_string()
        },
    );
    rows.field(
        0,
        "Max-Prefix Action",
        configured_max_prefix_action_label(&n.max_prefix_action),
    );
    if let Some(seconds) = cfg.and_then(|c| c.max_prefix_restart_seconds) {
        rows.field(0, "Max-Prefix Restart", format!("{seconds}s configured"));
    }
    if let Some(remaining) = n.max_prefix_restart_remaining_millis {
        rows.field(
            0,
            "Max-Prefix Hold-Down",
            format!("{remaining}ms remaining"),
        );
    }
    rows.field(
        0,
        "Families",
        if retained {
            absent.to_string()
        } else {
            cfg.map(|c| c.families.join(", ")).unwrap_or_default()
        },
    );
    if let Some(required) = cfg
        .map(|c| &c.required_families)
        .filter(|required| !required.is_empty())
    {
        rows.field(0, "Required Families", required.join(", "));
    }
    rows.field(0, "Negotiation", negotiation_status_label(n));
    if let Some(negotiated) = n.negotiated_session.as_ref() {
        push_negotiated_transport_details(&mut rows, negotiated);
        rows.field(
            1,
            "Remote Router ID",
            negotiated.remote_router_id.as_deref().unwrap_or("unknown"),
        );
        rows.field(
            1,
            "Four-Octet AS",
            optional_bool_label(negotiated.four_octet_as),
        );
        push_negotiated_capability_details(&mut rows, negotiated);
        rows.field(
            1,
            "Negotiated Families",
            negotiated_families_label(&negotiated.families),
        );
        if negotiated.ipv6_unicast_withheld == Some(true) {
            rows.field(
                2,
                "ipv6_unicast export",
                "withheld: no usable IPv6 next hop; set local_ipv6_nexthop",
            );
        }
        rows.field(
            1,
            "GR When Peer Restarts",
            graceful_restart_status_label(negotiated.graceful_restart.as_ref()),
        );
        if let Some(gr) = negotiated.graceful_restart.as_ref() {
            rows.field(
                2,
                "Peer Families",
                negotiated_families_label(&gr.peer_families),
            );
            rows.field(
                2,
                "Peer Restart Time",
                optional_seconds_label(gr.peer_restart_time_seconds),
            );
            rows.field(
                2,
                "Effective Retention",
                gr.effective_retention_time_seconds.map_or_else(
                    || "disabled locally".to_string(),
                    |seconds| format!("{seconds}s"),
                ),
            );
        }
        rows.field(
            1,
            "GR When We Restart",
            "listed by `rbgp prepare-restart` (`--cancel` undoes it)",
        );
    }
    if retained {
        rows.field(0, "Peer Group", absent);
    } else {
        let peer_group = cfg.map(|c| c.peer_group.as_str()).unwrap_or("");
        if !peer_group.is_empty() {
            rows.field(0, "Peer Group", peer_group);
        }
    }
    rows.field(0, "RR Client", n.route_reflector_client);
    rows.field(
        0,
        "Route Server Client",
        if retained {
            absent.to_string()
        } else {
            cfg.is_some_and(|c| c.route_server_client).to_string()
        },
    );
    if let Some(codes) = cfg
        .map(|config| config.discard_path_attributes.as_slice())
        .filter(|codes| !codes.is_empty())
    {
        rows.field(0, "Discard Attributes", format!("{codes:?}"));
    }
    if cfg.map(|c| c.per_client_best).unwrap_or(false) {
        rows.field(0, "Per-Client Best", true);
    }
    push_effective_posture(&mut rows, n);
    rows.field(
        0,
        "Distribution Mode",
        effective_distribution_mode_label(n.effective_distribution_mode),
    );
    let role = cfg.map(|c| c.role.as_str()).unwrap_or("");
    if !role.is_empty() {
        rows.field(0, "BGP Role", role);
        rows.field(
            0,
            "Strict Role",
            cfg.map(|c| c.strict_role).unwrap_or(false),
        );
        rows.field(
            0,
            "Remote Role",
            if n.remote_role.is_empty() {
                "not advertised"
            } else {
                n.remote_role.as_str()
            },
        );
        rows.field(0, "Role Negotiated", n.role_negotiated);
    }
    rows.field(
        0,
        "Add-Path Receive",
        cfg.map(|c| c.add_path_receive).unwrap_or(false),
    );
    rows.field(
        0,
        "Add-Path Send",
        cfg.map(|c| c.add_path_send).unwrap_or(false),
    );
    let add_path_send_max = cfg.map(|c| c.add_path_send_max).unwrap_or(0);
    if add_path_send_max > 0 {
        rows.field(0, "Add-Path Send Max", add_path_send_max);
    }
    if !n.paths_limits.is_empty() {
        rows.line(0, "Paths-Limit:");
        for limit in &n.paths_limits {
            rows.line(
                1,
                format!(
                    "{}: configured={} advertised={} received={} effective-send={}",
                    limit.family,
                    limit.configured_receive_max,
                    limit.advertised_receive_max,
                    limit.received_receive_max,
                    paths_limit_effective_send_label(limit.effective_send_limit)
                ),
            );
        }
    }
    rows.field(0, "State", output::colored_neighbor_state(n));
    if let Some(admin) = output::admin_down_detail(n) {
        rows.field(0, "Admin State", admin);
    }
    if n.slow_peer {
        rows.field(
            0,
            "Slow Peer",
            "true (outbound queue persistently backlogged)",
        );
    }
    rows.field(
        0,
        "GShut Advertise Intent",
        optional_bool_label(n.graceful_shutdown_advertise_intent),
    );
    rows.field(0, "Uptime", output::format_duration(n.uptime_seconds));
    if let Some(seconds) = n.reconnect_in_seconds.filter(|seconds| *seconds > 0) {
        rows.field(0, "Reconnect In", output::format_duration(seconds));
    }
    rows.field(0, "Prefixes Received", n.prefixes_received);
    rows.field(1, "IPv4 Unicast", n.prefixes_received_ipv4);
    rows.field(1, "IPv6 Unicast", n.prefixes_received_ipv6);
    let other_families = n.prefixes_received.saturating_sub(
        n.prefixes_received_ipv4
            .saturating_add(n.prefixes_received_ipv6),
    );
    if other_families > 0 && has_non_unicast_family(n) {
        rows.field(1, "Other Families", other_families);
    }
    rows.field(0, "Prefixes Sent", prefixes_sent_label(n));
    if let Some(families) = sent_by_family_label(n) {
        rows.field(0, "Sent by Family", families);
    }
    if let Some(count) = n.rtc_memberships_received {
        let none = "0 (no VPN or EVPN routes are sent: the neighbor asked for no route target, or import policy denied it)";
        let count = Some(count).filter(|count| *count > 0);
        rows.field(
            0,
            "Route Target Memberships",
            count.map_or_else(|| none.to_string(), |count| count.to_string()),
        );
    }
    if n.outbound_resync_pending == Some(true) {
        rows.field(
            0,
            "Outbound Resync",
            n.outbound_dirty_seconds.map_or_else(
                || "pending".to_string(),
                |seconds| format!("pending for {}", output::format_duration(seconds)),
            ),
        );
    }
    if !n.update_group_recovery_fallback.is_empty() {
        rows.field(
            0,
            "Recovery Fallback",
            format!(
                "{} (resync withdraws conservatively)",
                n.update_group_recovery_fallback
            ),
        );
    }
    rows.field(0, "Updates Received", n.updates_received);
    rows.field(0, "Updates Sent", n.updates_sent);
    rows.field(0, "Notifications Received", n.notifications_received);
    rows.field(0, "Notifications Sent", n.notifications_sent);
    rows.field(0, "Messages Received", n.messages_received);
    rows.field(0, "Messages Sent", n.messages_sent);
    rows.field(0, "Authentication", authentication_label(n.authentication));
    if matches!(
        crate::proto::AuthenticationMode::try_from(n.authentication),
        Ok(crate::proto::AuthenticationMode::TcpAo)
    ) {
        rows.field(1, "TCP-AO Health", tcp_ao_health_label(n.tcp_ao_health));
        rows.field(
            1,
            "TCP-AO Rotation",
            format!(
                "desired={} applied={} phase={}",
                n.tcp_ao_desired_generation, n.tcp_ao_applied_generation, n.tcp_ao_rotation_phase
            ),
        );
        if !n.tcp_ao_rotation_error.is_empty() {
            rows.field(1, "TCP-AO Rotation Error", &n.tcp_ao_rotation_error);
        }
    }
    if let Some(ao) = &n.tcp_ao {
        rows.field(
            1,
            "TCP-AO Keys",
            format!(
                "current={} rnext={}",
                ao.current_key_id
                    .map_or_else(|| "none".to_string(), |v| v.to_string()),
                ao.rnext_key_id
                    .map_or_else(|| "none".to_string(), |v| v.to_string())
            ),
        );
        rows.field(
            1,
            "TCP-AO Packets",
            format!(
                "good={} bad={} key-not-found={} unsigned-required={}",
                ao.packets_good, ao.packets_bad, ao.packets_key_not_found, ao.packets_ao_required
            ),
        );
        for key in &ao.keys {
            rows.line(
                2,
                format!(
                    "MKT {}/{}: send={} recv={} algorithm={} current={} rnext={} preferred={} deprecated={} vrf-ifindex={} good={} bad={}",
                    scoped_address(&key.peer_address, &key.peer_interface),
                    key.prefix_length,
                    key.send_id,
                    key.recv_id,
                    key.algorithm,
                    key.is_current,
                    key.is_rnext,
                    key.preferred,
                    key.deprecated,
                    key.vrf_ifindex
                        .map_or_else(|| "unbound".to_string(), |value| value.to_string()),
                    key.packets_good,
                    key.packets_bad
                ),
            );
        }
    }
    rows.field(0, "OTC Routes Blocked", n.otc_routes_blocked);
    // ADR-0112: two rows, never one. A peer with an import policy and no
    // export policy is a real and common half-configured state, and
    // collapsing it would hide the denied half.
    rows.line(0, "RFC 8212 Policy:");
    rows.field(
        1,
        "Import",
        rfc8212_policy_status_label(n.rfc8212_import_policy),
    );
    rows.field(
        1,
        "Export",
        rfc8212_policy_status_label(n.rfc8212_export_policy),
    );
    rows.line(0, "Policy Stats:");
    rows.field(
        1,
        "Import",
        format!(
            "permitted={} denied={}",
            n.import_policy_routes_permitted, n.import_policy_routes_denied
        ),
    );
    rows.field(
        1,
        "Export",
        format!(
            "permitted={} denied={}",
            n.export_policy_routes_permitted, n.export_policy_routes_denied
        ),
    );
    if !n.update_group.is_empty() {
        rows.field(0, "Update Group", &n.update_group);
    }
    if !n.selection_deferral.is_empty() {
        rows.line(0, "Selection Deferral:");
        for row in &n.selection_deferral {
            let session = row
                .waiter_session_id
                .map_or_else(|| "none".to_string(), |id| id.to_string());
            let state = if row.active {
                format!(
                    "active; waiter={}; session={session}; blocking={}; remaining={}ms",
                    row.waiter_state, row.blocking_waiters, row.remaining_millis
                )
            } else if row.release_reason.is_empty() {
                format!("dormant; waiter={}; session={session}", row.waiter_state)
            } else {
                format!(
                    "released={}; waiter={}; session={session}",
                    row.release_reason, row.waiter_state
                )
            };
            let family = if row.family.is_empty() {
                format!("AFI {}/SAFI {}", row.afi, row.safi)
            } else {
                row.family.clone()
            };
            rows.line(1, format!("{family} — {state}"));
        }
    }
    if !n.outbound_prefix_limits.is_empty() {
        rows.line(0, "Outbound Prefix Limits:");
        for row in &n.outbound_prefix_limits {
            // Unlimited prints as `unlimited`, never a synthetic 0, and a
            // blocking family names the stable reason it is withholding.
            let usage = if row.usage == u64::MAX {
                "unknown".to_string()
            } else {
                row.usage.to_string()
            };
            let capacity = match (row.limit, row.headroom) {
                (Some(limit), Some(headroom)) if row.usage != u64::MAX => {
                    format!("limit={limit}; headroom={headroom}")
                }
                (Some(limit), _) => format!("limit={limit}; headroom=unknown"),
                (None, _) => "limit=unlimited".to_string(),
            };
            let blocking = row
                .reason
                .as_deref()
                .map_or_else(String::new, |reason| format!("; blocking={reason}"));
            rows.line(
                1,
                format!("{:<14} usage={}; {capacity}{blocking}", row.family, usage),
            );
        }
    }
    if !n.inbound_prefix_limits.is_empty() {
        // A latched session has no routes left: name the count that ended it.
        let latched = n.admin_state == crate::proto::NeighborAdminState::MaxPrefixLatched as i32
            && !n.last_error.is_empty();
        rows.line(
            0,
            if latched {
                format!("Inbound Prefix Limits (now, after: {}):", n.last_error)
            } else {
                "Inbound Prefix Limits:".to_string()
            },
        );
        for row in &n.inbound_prefix_limits {
            let blocking = row
                .reason
                .as_deref()
                .map_or_else(String::new, |reason| format!("; blocking={reason}"));
            rows.line(
                1,
                format!(
                    "{:<22} stage={}; usage={}; limit={}; headroom={}{blocking}",
                    row.family, row.stage, row.usage, row.limit, row.headroom
                ),
            );
        }
    }
    if !n.gr_retention.is_empty() {
        rows.line(0, "Stale Route Retention:");
        for row in &n.gr_retention {
            rows.line(
                1,
                format!(
                    "{:<14} phase={}; remaining={}; stale_routes={}",
                    row.family,
                    row.phase,
                    retention_remaining_label(row.remaining_seconds),
                    row.stale_routes
                        .map_or_else(|| "unknown".to_string(), |n| n.to_string())
                ),
            );
        }
    }
    rows.field(0, "Flap Count", n.flap_count);
    if !n.last_error.is_empty() {
        // An administrative hold-down sends a Cease without replacing the
        // error, so outside a latch it predates the hold.
        let label = match crate::proto::NeighborAdminState::try_from(n.admin_state) {
            Ok(
                crate::proto::NeighborAdminState::OperatorDisabled
                | crate::proto::NeighborAdminState::ConfigAdminDown,
            ) => "Error Before Disable",
            _ => "Last Error",
        };
        if n.last_error_unix_ms == 0 {
            rows.field(0, label, &n.last_error);
        } else {
            rows.field(
                0,
                label,
                format!(
                    "{} (at {})",
                    n.last_error,
                    super::watch::human_timestamp(n.last_error_unix_ms)
                ),
            );
        }
    }
    rows.render()
}

fn has_non_unicast_family(n: &crate::proto::NeighborState) -> bool {
    n.config.as_ref().is_some_and(|config| {
        let unicast = |family: &String| matches!(family.as_str(), "ipv4_unicast" | "ipv6_unicast");
        !config.families.iter().all(unicast)
    })
}

/// The update group's desired count is not delivery evidence for a member
/// awaiting resync; `rbgp rib advertised` reads its admitted state instead.
fn prefixes_sent_label(n: &crate::proto::NeighborState) -> String {
    let Some(count) = n.observed_prefixes_sent() else {
        return format!("? (RIB: {})", n.rib_status_label());
    };
    match (
        has_non_unicast_family(n),
        n.prefixes_sent_pending == Some(true),
    ) {
        (true, true) => format!("{count} (unicast only, pending outbound resync)"),
        (true, false) => format!("{count} (unicast only)"),
        (false, true) => format!("{count} (pending outbound resync)"),
        (false, false) => count.to_string(),
    }
}

/// `Prefixes Sent` counts unicast only, so name every family once another one
/// has routes. `Prefixes Received` counts them all.
fn sent_by_family_label(n: &crate::proto::NeighborState) -> Option<String> {
    let rows = &n.prefixes_sent_by_family;
    let unicast = |family: &str| matches!(family, "ipv4_unicast" | "ipv6_unicast");
    if n.observed_prefixes_sent().is_none() || rows.iter().all(|row| unicast(&row.family)) {
        return None;
    }
    let rows = rows
        .iter()
        .map(|row| format!("{} {}", row.family, row.count));
    Some(rows.collect::<Vec<_>>().join(", "))
}

pub(crate) fn negotiation_status_label(state: &crate::proto::NeighborState) -> &'static str {
    match state.negotiation_available {
        _ if state.retention_only == Some(true) => "unavailable (retention-only row: no session)",
        None => "unknown (not exposed by daemon)",
        Some(false) if state.stale => "unknown (stale state)",
        Some(false) => "unavailable (session not Established)",
        Some(true) if state.negotiated_session.is_some() => "negotiated",
        Some(true) => "unknown (incomplete daemon response)",
    }
}

fn negotiated_session_json(
    state: &crate::proto::NeighborState,
) -> (Option<bool>, Option<JsonNegotiatedSession>) {
    let negotiated = state
        .negotiated_session
        .as_ref()
        .map(|negotiated| JsonNegotiatedSession {
            remote_asn: negotiated.remote_asn,
            hold_time_seconds: negotiated.hold_time_seconds,
            remote_router_id: negotiated.remote_router_id.clone(),
            four_octet_as: negotiated.four_octet_as,
            families: negotiated.families.clone(),
            peer_route_refresh: negotiated.peer_route_refresh,
            peer_enhanced_route_refresh: negotiated.peer_enhanced_route_refresh,
            peer_extended_message: negotiated.peer_extended_message,
            outbound_max_message_bytes: negotiated.outbound_max_message_bytes,
            notification_graceful_restart: negotiated.notification_graceful_restart,
            graceful_restart: negotiated.graceful_restart.as_ref().map(|gr| {
                JsonNegotiatedGracefulRestart {
                    peer_families: gr.peer_families.clone(),
                    peer_restart_time_seconds: gr.peer_restart_time_seconds,
                    effective_retention_time_seconds: gr.effective_retention_time_seconds,
                }
            }),
        });
    (state.negotiation_available, negotiated)
}

/// Remaining GR/LLGR retention as `HH:MM:SS` or days, or `unknown`.
pub(crate) fn retention_remaining_label(seconds: Option<u64>) -> String {
    seconds.map_or_else(|| "unknown".to_string(), crate::output::format_duration)
}

pub(crate) fn optional_seconds_label(value: Option<u32>) -> String {
    value.map_or_else(|| "unknown".to_string(), |seconds| format!("{seconds}s"))
}

fn optional_bool_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
}

fn push_negotiated_capability_details(
    rows: &mut DetailRows,
    negotiated: &crate::proto::NegotiatedSessionState,
) {
    rows.field(
        1,
        "Peer Route Refresh",
        optional_bool_label(negotiated.peer_route_refresh),
    );
    rows.field(
        1,
        "Peer Enhanced RR",
        optional_bool_label(negotiated.peer_enhanced_route_refresh),
    );
    rows.field(
        1,
        "Peer Extended Msgs",
        optional_bool_label(negotiated.peer_extended_message),
    );
    rows.field(
        1,
        "Outbound Max Message",
        negotiated
            .outbound_max_message_bytes
            .map_or_else(|| "unknown".to_string(), |bytes| format!("{bytes} bytes")),
    );
    rows.field(
        1,
        "Notification GR",
        optional_bool_label(negotiated.notification_graceful_restart),
    );
}

fn push_negotiated_transport_details(
    rows: &mut DetailRows,
    session: &crate::proto::NegotiatedSessionState,
) {
    rows.field(
        1,
        "Local Address",
        session.local_address.as_deref().unwrap_or("unknown"),
    );
    rows.field(
        1,
        "Negotiated Hold Time",
        optional_seconds_label(session.hold_time_seconds),
    );
    rows.field(
        1,
        "Keepalive Interval",
        optional_seconds_label(session.keepalive_interval_seconds),
    );
}

pub(crate) fn negotiated_families_label(families: &[String]) -> String {
    if families.is_empty() {
        "none".to_string()
    } else {
        families.join(", ")
    }
}

fn graceful_restart_status_label(
    state: Option<&crate::proto::NegotiatedGracefulRestartState>,
) -> &'static str {
    match state.and_then(|gr| gr.effective_retention_time_seconds) {
        None if state.is_none() => "unsupported for negotiated families",
        None => "peer capable; disabled locally",
        Some(_) => "peer capable; helper active",
    }
}

fn comparison_verdict_label(value: i32) -> &'static str {
    match crate::proto::UpdateGroupComparisonVerdict::try_from(value) {
        Ok(crate::proto::UpdateGroupComparisonVerdict::Unknown) => "unknown",
        Ok(crate::proto::UpdateGroupComparisonVerdict::Private) => "private",
        Ok(crate::proto::UpdateGroupComparisonVerdict::Shared) => "shared",
        Ok(crate::proto::UpdateGroupComparisonVerdict::Separate) => "separate",
        Ok(crate::proto::UpdateGroupComparisonVerdict::Unspecified) | Err(_) => "unknown",
    }
}

fn comparison_membership_label(value: i32) -> &'static str {
    use crate::proto::UpdateGroupComparisonMembership as M;
    match M::try_from(value) {
        Ok(M::Grouped) => "grouped",
        Ok(M::PolicyPeerContext) => "policy_peer_context",
        Ok(M::AddPathSend) => "add_path_send",
        Ok(M::PerClientBest) => "per_client_best",
        Ok(M::OrrVantage) => "orr_vantage",
        Ok(M::OrfInstalled) => "orf_installed",
        Ok(M::ConditionalAdvertisement) => "conditional_advertisement",
        Ok(M::SlowPeer) => "slow_peer",
        Ok(M::SoleNeighbor) => "sole_neighbor",
        Ok(M::Unknown | M::Unspecified) | Err(_) => "unknown",
    }
}

fn comparison_difference_label(value: i32) -> &'static str {
    use crate::proto::UpdateGroupComparisonDifference as D;
    match D::try_from(value) {
        Ok(D::ExportPolicy) => "export_policy",
        Ok(D::SessionKind) => "session_kind",
        Ok(D::RouteReflectorClient) => "route_reflector_client",
        Ok(D::LocalRole) => "local_role",
        Ok(D::Rfc1997Mode) => "rfc1997_mode",
        Ok(D::NegotiatedFamilies) => "negotiated_families",
        Ok(D::LlgrFamilies) => "llgr_families",
        Ok(D::PerClientBest) => "per_client_best",
        Ok(D::Unspecified) | Err(_) => "unknown",
    }
}

fn authentication_label(value: i32) -> &'static str {
    match crate::proto::AuthenticationMode::try_from(value) {
        Ok(crate::proto::AuthenticationMode::TcpAo) => "tcp_ao",
        Ok(crate::proto::AuthenticationMode::Md5) => "md5",
        Ok(crate::proto::AuthenticationMode::Plaintext) => "plaintext",
        Ok(crate::proto::AuthenticationMode::Unspecified) | Err(_) => "unknown",
    }
}

pub(crate) fn next_hop_ownership_label(value: i32) -> &'static str {
    match crate::proto::NextHopOwnershipMode::try_from(value) {
        Ok(crate::proto::NextHopOwnershipMode::Disabled) => "disabled",
        Ok(crate::proto::NextHopOwnershipMode::StrictPeer) => "strict_peer",
        Ok(crate::proto::NextHopOwnershipMode::Unspecified) | Err(_) => "unknown",
    }
}

fn json_effective_posture(
    posture: Option<&crate::proto::EffectiveNeighborPosture>,
) -> Option<JsonEffectiveNeighborPosture> {
    posture.map(|posture| JsonEffectiveNeighborPosture {
        next_hop_ownership: next_hop_ownership_label(posture.next_hop_ownership).to_string(),
        interpret_rfc1997: posture.interpret_rfc1997,
        accept_origin_validation_state: posture.accept_origin_validation_state,
        rs_control_communities: posture.rs_control_communities,
        orr_vantage: posture.orr_vantage.clone(),
    })
}

/// Why a row carries no effective posture.
pub(crate) fn absent_posture_label(state: &crate::proto::NeighborState) -> &'static str {
    if state.retention_only == Some(true) {
        "none (retention-only row: no configuration)"
    } else {
        "unknown (not exposed by daemon)"
    }
}

fn push_effective_posture(rows: &mut DetailRows, state: &crate::proto::NeighborState) {
    let Some(posture) = state.effective_posture.as_ref() else {
        rows.field(0, "Effective Posture", absent_posture_label(state));
        return;
    };
    rows.line(0, "Effective Posture:");
    rows.field(
        1,
        "NEXT_HOP Ownership",
        next_hop_ownership_label(posture.next_hop_ownership),
    );
    rows.field(1, "Interpret RFC 1997", posture.interpret_rfc1997);
    rows.field(
        1,
        "Accept OV State from eBGP",
        optional_bool_label(posture.accept_origin_validation_state),
    );
    rows.field(1, "RS Control Communities", posture.rs_control_communities);
    rows.field(
        1,
        "ORR Vantage",
        posture.orr_vantage.as_deref().unwrap_or("none"),
    );
}

fn max_prefix_action_label(reported: &str) -> &str {
    if reported.is_empty() {
        "unknown"
    } else {
        reported
    }
}

/// The configured action for the human detail. The daemon reports `restart`
/// when shutdown carries a timed auto-restart; show the configured action and
/// the separate restart timer instead of a value no config accepts.
fn configured_max_prefix_action_label(reported: &str) -> &str {
    match reported {
        "restart" => "shutdown",
        other => max_prefix_action_label(other),
    }
}

fn tcp_ao_health_label(value: i32) -> &'static str {
    match crate::proto::TcpAoHealth::try_from(value) {
        Ok(crate::proto::TcpAoHealth::NotApplicable) => "not_applicable",
        Ok(crate::proto::TcpAoHealth::Unavailable) => "unavailable",
        Ok(crate::proto::TcpAoHealth::Healthy) => "healthy",
        Ok(crate::proto::TcpAoHealth::Degraded) => "degraded",
        Ok(crate::proto::TcpAoHealth::Unspecified) | Err(_) => "unknown",
    }
}

/// ADR-0112 directional status label.
///
/// `UNSPECIFIED` is what an older daemon leaves behind, and an unrecognized
/// value is what a newer one may send; both render `unknown` rather than being
/// folded into `not_required`. Treating either as "no requirement" would make
/// a rolling upgrade quietly report a peer as fine while its reserved deny is
/// live on the other side.
pub(crate) fn rfc8212_policy_status_label(value: i32) -> &'static str {
    match crate::proto::Rfc8212PolicyStatus::try_from(value) {
        Ok(crate::proto::Rfc8212PolicyStatus::NotRequired) => "not_required",
        Ok(crate::proto::Rfc8212PolicyStatus::Present) => "present",
        Ok(crate::proto::Rfc8212PolicyStatus::Missing) => "missing",
        Ok(
            crate::proto::Rfc8212PolicyStatus::Unspecified
            | crate::proto::Rfc8212PolicyStatus::Unknown,
        )
        | Err(_) => "unknown",
    }
}

fn effective_distribution_mode_label(value: i32) -> &'static str {
    match crate::proto::EffectiveDistributionMode::try_from(value) {
        Ok(crate::proto::EffectiveDistributionMode::SingleBest) => "single_best",
        Ok(crate::proto::EffectiveDistributionMode::AddPath) => "add_path",
        Ok(crate::proto::EffectiveDistributionMode::Orr) => "orr",
        Ok(crate::proto::EffectiveDistributionMode::PerClientBest) => "per_client_best",
        Ok(
            crate::proto::EffectiveDistributionMode::Unspecified
            | crate::proto::EffectiveDistributionMode::Unknown,
        )
        | Err(_) => "unknown",
    }
}

fn paths_limit_effective_send_label(limit: Option<u32>) -> String {
    match limit {
        None => "inactive".to_string(),
        Some(0) => "unlimited".to_string(),
        Some(finite) => finite.to_string(),
    }
}

fn json_paths_limit(limit: &crate::proto::PathsLimitState) -> JsonPathsLimit {
    JsonPathsLimit {
        family: limit.family.clone(),
        configured_receive_max: limit.configured_receive_max,
        advertised_receive_max: limit.advertised_receive_max,
        received_receive_max: limit.received_receive_max,
        effective_send_limit: limit.effective_send_limit,
        effective_send_active: limit.effective_send_limit.is_some(),
    }
}

/// `--remote-asn`: an AS number, `external` (any ASN but the local one) or
/// `internal` (the local ASN), as in the configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAsnArg {
    Number(u32),
    External,
    Internal,
}

impl RemoteAsnArg {
    /// The request's `remote_asn` and `remote_asn_mode`.
    fn to_request(self) -> (u32, crate::proto::RemoteAsnMode) {
        match self {
            Self::Number(asn) => (asn, crate::proto::RemoteAsnMode::Numeric),
            Self::External => (0, crate::proto::RemoteAsnMode::External),
            Self::Internal => (0, crate::proto::RemoteAsnMode::Internal),
        }
    }
}

/// Parse `--remote-asn`: a number, `external` or `internal`.
pub fn parse_remote_asn(value: &str) -> Result<RemoteAsnArg, String> {
    match value {
        "external" => Ok(RemoteAsnArg::External),
        "internal" => Ok(RemoteAsnArg::Internal),
        number => number
            .parse()
            .map(RemoteAsnArg::Number)
            .map_err(|_| format!("{value:?} is not an AS number, \"external\" or \"internal\"")),
    }
}

pub struct AddNeighborOpts {
    pub asn: RemoteAsnArg,
    pub description: Option<String>,
    pub hold_time: Option<u32>,
    pub min_hold_time: Option<u32>,
    pub send_hold_time: Option<u32>,
    pub max_prefixes: Option<u32>,
    pub peer_group: Option<String>,
    pub local_address: Option<String>,
    pub local_asn: Option<u32>,
    pub local_asn_mode: Option<String>,
    pub allow_own_as: Option<u32>,
    pub as_override: Option<bool>,
    pub remote_port: Option<u32>,
    pub passive: Option<bool>,
    pub connect_retry_time: Option<u32>,
    pub max_prefix_restart_seconds: Option<u32>,
    pub families: Vec<String>,
    pub required_families: Vec<String>,
    pub route_server_client: Option<bool>,
    pub per_client_best: Option<bool>,
    pub role: Option<String>,
    pub strict_role: Option<bool>,
    pub add_path: Option<AddPathOpts>,
}

pub struct AddPathOpts {
    pub receive: bool,
    pub send: bool,
    pub send_max: u32,
    pub paths_limit_receive_max: u16,
}

fn add_neighbor_request(address: &str, opts: AddNeighborOpts) -> AddNeighborRequest {
    let (address, interface) = split_scoped_address(address);
    let mut override_paths = Vec::new();
    if !opts.families.is_empty() {
        override_paths.push("families".to_string());
    }
    if !opts.required_families.is_empty() {
        override_paths.push("required_families".to_string());
    }
    if opts.route_server_client.is_some() {
        override_paths.push("route_server_client".to_string());
    }
    if opts.per_client_best.is_some() {
        override_paths.push("per_client_best".to_string());
    }
    if opts.strict_role.is_some() {
        override_paths.push("strict_role".to_string());
    }
    if opts.add_path.is_some() {
        override_paths.extend(
            [
                "add_path_receive",
                "add_path_send",
                "add_path_send_max",
                "paths_limit_receive_max",
            ]
            .map(str::to_string),
        );
    }
    let add_path = opts.add_path.unwrap_or(AddPathOpts {
        receive: false,
        send: false,
        send_max: 0,
        paths_limit_receive_max: 0,
    });
    let (remote_asn, remote_asn_mode) = opts.asn.to_request();
    AddNeighborRequest {
        intent: Some(NeighborCreateIntent {
            config: Some(NeighborConfig {
                address,
                interface,
                remote_asn,
                remote_asn_mode: remote_asn_mode.into(),
                local_address: opts.local_address,
                local_asn: opts.local_asn,
                local_asn_mode: opts.local_asn_mode,
                allow_own_as: opts.allow_own_as,
                as_override: opts.as_override,
                remote_port: opts.remote_port,
                passive: opts.passive,
                connect_retry_time: opts.connect_retry_time,
                description: opts.description.unwrap_or_default(),
                hold_time: opts.hold_time.unwrap_or(0),
                min_hold_time: opts.min_hold_time,
                send_hold_time: opts.send_hold_time,
                max_prefixes: opts.max_prefixes,
                families: opts.families,
                required_families: opts.required_families,
                peer_group: opts.peer_group.unwrap_or_default(),
                remove_private_as: String::new(),
                discard_path_attributes: Vec::new(),
                route_server_client: opts.route_server_client.unwrap_or(false),
                per_client_best: opts.per_client_best.unwrap_or(false),
                role: opts.role.unwrap_or_default(),
                strict_role: opts.strict_role.unwrap_or(false),
                add_path_receive: add_path.receive,
                add_path_send: add_path.send,
                add_path_send_max: add_path.send_max,
                paths_limit_receive_max: u32::from(add_path.paths_limit_receive_max),
                max_prefix_restart_seconds: opts.max_prefix_restart_seconds,
                vrf: None,
            }),
            override_mask: Some(prost_types::FieldMask {
                paths: override_paths,
            }),
        }),
    }
}

fn normalize_neighbor_families(families: &[String]) -> Result<Vec<String>, CliError> {
    let mut normalized = Vec::new();
    for family in families {
        let canonical = output::family_filter(family, &[])?;
        if !normalized
            .iter()
            .any(|existing: &String| existing == canonical)
        {
            normalized.push(canonical.to_string());
        }
    }
    Ok(normalized)
}

/// Client wait for the state behind the missing-policy warning of `add`.
const ADDED_STATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

pub async fn add(
    connection: Connection,
    address: &str,
    opts: AddNeighborOpts,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    let mut opts = opts;
    opts.families = normalize_neighbor_families(&opts.families)?;
    opts.required_families = normalize_neighbor_families(&opts.required_families)?;
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "AddNeighbor",
        SETTLED_MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {address}`"),
        client.add_neighbor(add_neighbor_request(address, opts)),
    )
    .await
    .map_err(add_refusal)?;
    output::print_result(
        json,
        "add_neighbor",
        address,
        &format!("Neighbor {address} added"),
    )?;
    // The neighbor is added: a slow answer must not hold up the command.
    if let Ok(Ok(state)) = tokio::time::timeout(
        ADDED_STATE_TIMEOUT,
        fetch_neighbor_state(&connection, address),
    )
    .await
        && let Some(warning) = missing_policy_warning(address, &state, connection_options)
    {
        rustbgpctl::report_err!("{warning}");
    }
    output::print_next_step(json, &add_next_step(address, connection_options));
    Ok(())
}

async fn fetch_neighbor_state(
    connection: &Connection,
    address: &str,
) -> Result<crate::proto::NeighborState, CliError> {
    let mut client = connection.neighbor_listing_client();
    let (address_only, interface) = split_scoped_address(address);
    Ok(read_rpc(
        "GetNeighborState",
        client.get_neighbor_state(GetNeighborStateRequest {
            address: address_only,
            interface,
            ..Default::default()
        }),
    )
    .await?
    .into_inner())
}

/// Warn when the daemon says the new peer has the reserved RFC 8212 deny.
fn missing_policy_warning(
    address: &str,
    state: &crate::proto::NeighborState,
    connection_options: &str,
) -> Option<String> {
    let missing = crate::proto::Rfc8212PolicyStatus::Missing as i32;
    let mut directions = Vec::new();
    if state.rfc8212_import_policy == missing {
        directions.push("import");
    }
    if state.rfc8212_export_policy == missing {
        directions.push("export");
    }
    if directions.is_empty() {
        return None;
    }
    let selector = shell_quote(address);
    let commands: Vec<String> = directions
        .iter()
        .map(|direction| {
            format!(
                "`rbgp{connection_options} policy chain set-{direction} --neighbor {selector} POLICY`"
            )
        })
        .collect();
    Some(format!(
        "warning: neighbor {address} has no {} policy and carries no routes in that direction \
         (RFC 8212); attach one: {}",
        directions.join(" or "),
        commands.join(" and ")
    ))
}

/// `rbgp` has no command that edits a neighbor.
pub(crate) const CHANGE_EXISTING: &str = "to change an existing neighbor, edit it in the daemon's \
     config file and run `rbgp reload`; or edit a copy and run `rbgp config plan FILE`";

fn add_refusal(status: tonic::Status) -> CliError {
    let exists = status.code() == tonic::Code::AlreadyExists;
    let error = CliError::from(status);
    if exists {
        CliError::Rpc(format!("{error}\n  hint: {CHANGE_EXISTING}"))
    } else {
        error
    }
}

/// The follow-up after `add`. `rbgp watch` takes only an IP or scoped
/// address, so an interface-only neighbor is checked through
/// `rbgp neighbor`, which shows its discovery state and session.
fn add_next_step(address: &str, connection_options: &str) -> String {
    let command = neighbor_command(connection_options, address);
    if split_scoped_address(address).0.is_empty() {
        format!("check discovery and the session: {command}")
    } else {
        format!(
            "check the session: {command} \
             (watch route updates: rbgp{connection_options} watch {})",
            shell_quote(address)
        )
    }
}

/// Refuse `--vrf` on a daemon without VRF neighbors. It would ignore the
/// request's VRF and answer for the global table: `disable` would close the
/// global neighbor at that address. A daemon that knows the field refuses an
/// empty one.
pub async fn require_vrf_support(connection: &Connection) -> Result<(), CliError> {
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let probe = GetNeighborStateRequest {
        address: "192.0.2.1".into(),
        vrf: Some(String::new()),
        ..GetNeighborStateRequest::default()
    };
    match read_rpc("GetNeighborState", client.get_neighbor_state(probe)).await {
        Err(status) if status.code() == tonic::Code::InvalidArgument => Ok(()),
        Err(status) if status.code() != tonic::Code::NotFound => Err(status.into()),
        _ => Err(CliError::Argument(
            "VRF neighbors are not supported by this daemon".into(),
        )),
    }
}

/// How results name a neighbor: as the daemon's logs and metrics do.
pub(crate) fn target_label(address: &str, vrf: Option<&str>) -> String {
    vrf.map_or_else(|| address.to_string(), |vrf| format!("vrf={vrf}/{address}"))
}

/// The arguments of `rbgp neighbor` that select the neighbor, to copy.
fn target_arguments(address: &str, vrf: Option<&str>) -> String {
    let address = shell_quote(address);
    match vrf {
        Some(vrf) => format!("{address} --vrf {}", shell_quote(vrf)),
        None => address,
    }
}

pub async fn delete(connection: Connection, address: &str, json: bool) -> Result<(), CliError> {
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let (address_only, interface) = split_scoped_address(address);
    mutation_rpc(
        "DeleteNeighbor",
        SETTLED_MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {address}`"),
        client.delete_neighbor(DeleteNeighborRequest {
            address: address_only,
            interface,
        }),
    )
    .await?;
    output::print_result(
        json,
        "delete_neighbor",
        address,
        &format!("Neighbor {address} deleted"),
    )
}

pub async fn enable(
    connection: Connection,
    address: &str,
    vrf: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let (address_only, interface) = split_scoped_address(address);
    let target = target_label(address, vrf);
    mutation_rpc(
        "EnableNeighbor",
        MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {}`", target_arguments(address, vrf)),
        client.enable_neighbor(EnableNeighborRequest {
            address: address_only,
            interface,
            vrf: vrf.map(Into::into),
        }),
    )
    .await?;
    output::print_result(
        json,
        "enable_neighbor",
        &target,
        &format!("Neighbor {target} enabled"),
    )
}

pub async fn disable(
    connection: Connection,
    address: &str,
    vrf: Option<&str>,
    reason: Option<String>,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let (address_only, interface) = split_scoped_address(address);
    let target = target_label(address, vrf);
    mutation_rpc(
        "DisableNeighbor",
        MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {}`", target_arguments(address, vrf)),
        client.disable_neighbor(DisableNeighborRequest {
            address: address_only,
            reason: reason.unwrap_or_default(),
            interface,
            vrf: vrf.map(Into::into),
        }),
    )
    .await?;
    output::print_result(
        json,
        "disable_neighbor",
        &target,
        &format!("Neighbor {target} disabled"),
    )?;
    output::print_next_step(
        json,
        &format!(
            "re-enable when ready: rbgp{connection_options} neighbor {} enable",
            target_arguments(address, vrf)
        ),
    );
    Ok(())
}

pub async fn reset(
    connection: Connection,
    address: &str,
    vrf: Option<&str>,
    reason: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let (address_only, interface) = split_scoped_address(address);
    let target = target_label(address, vrf);
    mutation_rpc(
        "ResetNeighbor",
        MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {}`", target_arguments(address, vrf)),
        client.reset_neighbor(ResetNeighborRequest {
            address: address_only,
            reason: reason.unwrap_or_default(),
            interface,
            vrf: vrf.map(Into::into),
        }),
    )
    .await?;
    output::print_result(
        json,
        "reset_neighbor",
        &target,
        &format!("Neighbor {target} reset"),
    )
}

pub async fn softreset(
    connection: Connection,
    address: &str,
    vrf: Option<&str>,
    family: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let families = family
        .map(|family| output::family_filter(&family, &[]).map(ToOwned::to_owned))
        .transpose()?
        .into_iter()
        .collect();
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let (address_only, interface) = split_scoped_address(address);
    let target = target_label(address, vrf);
    mutation_rpc(
        "SoftResetIn",
        MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {}`", target_arguments(address, vrf)),
        client.soft_reset_in(SoftResetInRequest {
            address: address_only,
            families,
            interface,
            vrf: vrf.map(Into::into),
        }),
    )
    .await?;
    output::print_result(
        json,
        "refresh_inbound",
        &target,
        &format!("Soft reset requested for {target}"),
    )
}

fn refresh_outbound_json(address: &str, scheduled: bool) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "action": "refresh_outbound",
        "target": address,
        "scheduled": scheduled,
    })
}

fn refresh_outbound_message(address: &str) -> String {
    format!("Outbound refresh scheduled for {address}")
}

pub async fn refresh_outbound(
    connection: Connection,
    address: &str,
    vrf: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let (address_only, interface) = split_scoped_address(address);
    let target = target_label(address, vrf);
    let response = mutation_rpc(
        "RefreshOutbound",
        MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {}`", target_arguments(address, vrf)),
        client.refresh_outbound(RefreshOutboundRequest {
            address: address_only,
            interface,
            vrf: vrf.map(Into::into),
        }),
    )
    .await?
    .into_inner();
    if !response.scheduled {
        return Err(CliError::Rpc(
            "daemon did not schedule the outbound refresh".into(),
        ));
    }
    if json {
        output::print_json_pretty(&refresh_outbound_json(&target, response.scheduled))
    } else {
        outln!("{}", refresh_outbound_message(&target))?;
        Ok(())
    }
}

fn replay_outbound_json(address: &str, scheduled: bool) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "action": "replay_outbound",
        "target": address,
        "scheduled": scheduled,
    })
}

fn replay_outbound_message(address: &str) -> String {
    format!("Outbound replay scheduled for {address}")
}

pub async fn replay_outbound(
    connection: Connection,
    address: &str,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let (address_only, interface) = split_scoped_address(address);
    let response = mutation_rpc(
        "ReplayOutbound",
        MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {address}`"),
        client.replay_outbound(ReplayOutboundRequest {
            address: address_only,
            interface,
        }),
    )
    .await?
    .into_inner();
    if !response.scheduled {
        return Err(CliError::Rpc(
            "daemon did not schedule the outbound replay".into(),
        ));
    }
    if json {
        output::print_json_pretty(&replay_outbound_json(address, response.scheduled))
    } else {
        outln!("{}", replay_outbound_message(address))?;
        Ok(())
    }
}

/// The request for one neighbor, or for every peer when `peer` is `None`.
/// An empty address and interface is the daemon's every-peer form, so a
/// named neighbor that would send one is refused instead.
fn graceful_shutdown_request(
    peer: Option<&str>,
    vrf: Option<String>,
    enabled: bool,
) -> Result<SetGracefulShutdownRequest, CliError> {
    let (address, interface) = peer.map(split_scoped_address).unwrap_or_default();
    if peer.is_some() && address.is_empty() && interface.trim().is_empty() {
        return Err(CliError::Argument(
            "--neighbor needs an address or an interface name".into(),
        ));
    }
    Ok(SetGracefulShutdownRequest {
        address,
        enabled,
        interface,
        vrf,
    })
}

/// Toggle the RFC 8326 GRACEFUL_SHUTDOWN community on outbound updates.
/// `peer = None` applies to every currently-managed peer (operator
/// running planned maintenance on the whole router).
pub async fn set_graceful_shutdown(
    connection: Connection,
    peer: Option<String>,
    vrf: Option<String>,
    enabled: bool,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    let request = graceful_shutdown_request(peer.as_deref(), vrf.clone(), enabled)?;
    let arguments = (peer.as_deref()).map(|peer| target_arguments(peer, vrf.as_deref()));
    let peer = peer.map(|peer| target_label(&peer, vrf.as_deref()));
    let mut client =
        NeighborServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "SetGracefulShutdown",
        MUTATION_RPC_TIMEOUT,
        &arguments.as_deref().map_or_else(
            || "`rbgp neighbor`".to_string(),
            |arguments| format!("`rbgp neighbor {arguments}`"),
        ),
        client.set_graceful_shutdown(request),
    )
    .await?;
    let scope = peer.as_deref().unwrap_or("all peers");
    let verb = if enabled { "enabled" } else { "cleared" };
    output::print_result_with(
        json,
        "set_graceful_shutdown",
        scope,
        Some(("enabled", enabled.into())),
        &format!("GRACEFUL_SHUTDOWN advertise {verb} for {scope}"),
    )?;
    let status_cmd = match arguments {
        Some(arguments) => format!("rbgp{connection_options} neighbor {arguments}"),
        None => format!("rbgp{connection_options} neighbor"),
    };
    output::print_next_step(json, &format!("check session status: {status_cmd}"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link-local TCP-AO key address renders in scoped form; a numbered
    /// one is unchanged.
    #[test]
    fn tcp_ao_key_address_renders_scoped() {
        let key = |address: &str, interface: &str| crate::proto::TcpAoKeyState {
            peer_address: address.to_string(),
            peer_interface: interface.to_string(),
            ..Default::default()
        };
        let state = crate::proto::NeighborState {
            tcp_ao: Some(crate::proto::TcpAoState {
                keys: vec![key("fe80::1", "eth0"), key("192.0.2.1", "")],
                ..Default::default()
            }),
            ..Default::default()
        };
        let keys: Vec<String> = json_neighbor_detail(&state)
            .tcp_ao
            .unwrap()
            .keys
            .into_iter()
            .map(|key| key.peer_address)
            .collect();
        assert_eq!(keys, ["fe80::1%eth0", "192.0.2.1"]);
    }
    use crate::connection::connect;
    use crate::test_support::spawn_mock_server;

    #[test]
    fn neighbor_selector_accepts_addresses_and_interface_names() {
        for value in [
            "192.0.2.1",
            "2001:db8::1",
            "fe80::1%eth0",
            "fe80::1%7",
            "swp1",
            "eth0",
            "lo",
            "bond0",
            "enp3s0f1",
            "Ethernet0",
            "PortChannel01",
            "br-lan",
            "a23456789012345",
        ] {
            assert_eq!(parse_neighbor_selector(value).as_deref(), Ok(value));
        }
    }

    #[test]
    fn neighbor_selector_rejects_command_words_and_malformed_tokens() {
        // Command words and near misses read as typos, not interfaces.
        for value in [
            "lst",
            "list",
            "lsit",
            "lists",
            "show",
            "shw",
            "help",
            "delete",
            "delte",
            "reste",
            "enabel",
            "disable",
            "add",
            "ad",
            "softreset",
            "refresh-ot",
            "replay-out",
        ] {
            let error = parse_neighbor_selector(value).unwrap_err();
            assert!(
                error.contains("looks like the command word"),
                "{value}: {error}"
            );
            assert!(
                error.contains("rbgp neighbor swp1 delete"),
                "{value}: {error}"
            );
        }
        for value in [
            "",
            ".",
            "..",
            "fe80::1%",
            "fe80::1%eth0%eth1",
            "192.0.2.1%eth0",
            "999.999.999.999",
            "a234567890123456",
            "sw p1",
            "swp1/0",
            "swp1:0",
        ] {
            let error = parse_neighbor_selector(value).unwrap_err();
            assert!(
                error.starts_with("expected a peer IP address or interface name"),
                "{value:?}: {error}"
            );
        }
    }

    /// `rbgp watch` rejects an interface name, so only address selectors
    /// are pointed at it after `add`.
    #[test]
    fn add_next_step_suggests_watch_only_for_address_selectors() {
        assert_eq!(
            add_next_step("swp1", ""),
            "check discovery and the session: rbgp neighbor swp1"
        );
        for address in ["192.0.2.1", "fe80::2%swp1"] {
            assert_eq!(
                add_next_step(address, ""),
                format!(
                    "check the session: rbgp neighbor {address} \
                     (watch route updates: rbgp watch {address})"
                )
            );
        }
        assert_eq!(
            add_next_step(
                "192.0.2.1",
                " -s https://192.0.2.9:50051 --tls-ca ca.pem --tls-cert ops.pem --tls-key ops.key"
            ),
            "check the session: rbgp -s https://192.0.2.9:50051 --tls-ca ca.pem \
             --tls-cert ops.pem --tls-key ops.key neighbor 192.0.2.1 (watch route updates: \
             rbgp -s https://192.0.2.9:50051 --tls-ca ca.pem --tls-cert ops.pem --tls-key \
             ops.key watch 192.0.2.1)"
        );
    }

    #[test]
    fn missing_policy_warning_names_missing_directions() {
        let mut state = neighbor_projection_fixture();
        let missing = crate::proto::Rfc8212PolicyStatus::Missing as i32;
        let present = crate::proto::Rfc8212PolicyStatus::Present as i32;
        state.rfc8212_import_policy = present;
        state.rfc8212_export_policy = present;
        assert_eq!(missing_policy_warning("192.0.2.1", &state, ""), None);
        state.rfc8212_import_policy = missing;
        let warning = missing_policy_warning("192.0.2.1", &state, "").unwrap();
        assert_eq!(
            warning,
            "warning: neighbor 192.0.2.1 has no import policy and carries no routes in that \
             direction (RFC 8212); attach one: \
             `rbgp policy chain set-import --neighbor 192.0.2.1 POLICY`"
        );
        state.rfc8212_export_policy = missing;
        let warning = missing_policy_warning("192.0.2.1", &state, " -s host:1").unwrap();
        assert!(warning.contains("no import or export policy"), "{warning}");
        assert!(
            warning.contains("rbgp -s host:1 policy chain set-export --neighbor 192.0.2.1"),
            "{warning}"
        );
    }

    /// An interface name may hold any byte but `/`, `:`, `%` and whitespace.
    #[test]
    fn printed_neighbor_commands_quote_the_selector() {
        let mut state = neighbor_projection_fixture();
        state.rfc8212_import_policy = crate::proto::Rfc8212PolicyStatus::Missing as i32;
        let warning = missing_policy_warning("o'eth", &state, "").unwrap();
        assert!(
            warning.contains(r"set-import --neighbor 'o'\''eth' POLICY"),
            "{warning}"
        );
        assert_eq!(
            add_next_step("a;b", " -s host:1"),
            "check discovery and the session: rbgp -s host:1 neighbor 'a;b'"
        );
        let scoped = add_next_step("fe80::1%a;b", "");
        assert!(scoped.contains("neighbor 'fe80::1%a;b' "), "{scoped}");
        assert!(scoped.contains("watch 'fe80::1%a;b')"), "{scoped}");
        assert_eq!(target_arguments("a;b", None), "'a;b'");
        let in_vrf = target_arguments("fe80::1%a;b", Some("b;c"));
        assert_eq!(in_vrf, "'fe80::1%a;b' --vrf 'b;c'");
    }

    #[tokio::test]
    async fn a_slow_neighbor_read_does_not_hold_up_add() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .neighbor_read_stall
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            add(connection, "192.0.2.1", base_add_opts(), true, ""),
        )
        .await
        .expect("the added neighbor's state was waited for")
        .unwrap();
    }

    // Exhaustive generated-message literals intentionally avoid Default so new
    // API fields require an explicit curated-output decision.
    #[test]
    fn a_neighbor_argument_that_is_not_an_address_is_an_interface() {
        // Mutation-red: passing it through as an address fails the request.
        assert_eq!(
            split_scoped_address("swp1"),
            (String::new(), "swp1".to_string())
        );
        assert_eq!(
            split_scoped_address("fe80::2%swp1"),
            ("fe80::2".to_string(), "swp1".to_string())
        );
        assert_eq!(
            split_scoped_address("10.0.0.2"),
            ("10.0.0.2".to_string(), String::new())
        );
    }

    /// Only `None` sends the every-peer form; a named neighbor never does,
    /// and an interface name selects that interface's neighbor.
    #[test]
    fn graceful_shutdown_broadcasts_only_without_a_neighbor() {
        let all = graceful_shutdown_request(None, None, true).unwrap();
        assert_eq!((all.address.as_str(), all.interface.as_str()), ("", ""));
        let swp1 = graceful_shutdown_request(Some("swp1"), None, true).unwrap();
        assert_eq!(
            (swp1.address.as_str(), swp1.interface.as_str()),
            ("", "swp1")
        );
        // Mutation-red: passing the split through sends the broadcast form.
        for empty in ["", " "] {
            let error = graceful_shutdown_request(Some(empty), None, true).unwrap_err();
            assert!(matches!(error, CliError::Argument(_)), "{empty:?}");
        }
    }

    #[test]
    fn remote_asn_accepts_a_number_external_or_internal() {
        assert_eq!(parse_remote_asn("65002"), Ok(RemoteAsnArg::Number(65002)));
        assert_eq!(parse_remote_asn("external"), Ok(RemoteAsnArg::External));
        assert_eq!(parse_remote_asn("internal"), Ok(RemoteAsnArg::Internal));
        assert!(parse_remote_asn("ebgp").is_err());
        let request = add_neighbor_request(
            "10.0.0.9",
            AddNeighborOpts {
                asn: RemoteAsnArg::External,
                ..base_add_opts()
            },
        );
        let config = request.intent.unwrap().config.unwrap();
        assert_eq!(config.remote_asn, 0);
        assert_eq!(
            config.remote_asn_mode,
            crate::proto::RemoteAsnMode::External as i32
        );
    }

    /// An interface-only neighbor reads as its interface with the learned
    /// address (or `-`), and a non-numeric `remote_asn` as its mode with the
    /// session's ASN beside it.
    #[test]
    fn interface_only_and_external_neighbors_render_by_identity_and_mode() {
        let mut state = neighbor_projection_fixture();
        let config = state.config.as_mut().unwrap();
        config.address = String::new();
        config.interface = "swp1".into();
        config.remote_asn = 0;
        config.remote_asn_mode = crate::proto::RemoteAsnMode::External as i32;
        state.learned_peer_address = "fe80::2".into();
        state.discovery_state = crate::proto::NeighborDiscoveryState::Bound as i32;
        state.negotiated_session.as_mut().unwrap().remote_asn = Some(65009);
        assert_eq!(output::neighbor_identity(&state), "swp1 (fe80::2)");
        assert_eq!(
            output::remote_asn_label(state.config.as_ref().unwrap()),
            "external"
        );
        let detail = render_neighbor_detail_human(&state);
        // Mutation-red: the empty address leaves the Neighbor row blank.
        assert!(
            detail
                .lines()
                .next()
                .is_some_and(|row| row.contains("swp1")),
            "{detail}"
        );
        assert!(detail.contains("Learned Address:"), "{detail}");
        assert!(detail.contains("fe80::2"), "{detail}");
        assert!(detail.contains("Discovery:"), "{detail}");
        assert!(detail.contains("bound"), "{detail}");
        assert!(detail.contains("external (session 65009)"), "{detail}");
        let json = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert_eq!(json["remote_asn_mode"], "external");
        assert_eq!(json["learned_peer_address"], "fe80::2");
        assert_eq!(json["discovery_state"], "bound");

        state.learned_peer_address.clear();
        state.discovery_state = crate::proto::NeighborDiscoveryState::AwaitingDiscovery as i32;
        assert_eq!(output::neighbor_identity(&state), "swp1 (-)");
    }

    /// `last_error` is sticky, so its record time is shown in the detail view
    /// and JSON when the daemon reports one, and omitted when it does not.
    #[test]
    fn last_error_time_renders_when_reported() {
        let mut state = neighbor_projection_fixture();
        state.last_error = "hold timer expired".into();
        state.last_error_unix_ms = 1_700_000_000_000;
        let detail = render_neighbor_detail_human(&state);
        assert!(
            detail.contains("hold timer expired (at 2023-11-14T22:13:20Z)"),
            "{detail}"
        );
        let json = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert_eq!(json["last_error_unix_ms"], 1_700_000_000_000_i64);

        state.last_error_unix_ms = 0;
        let detail = render_neighbor_detail_human(&state);
        assert!(!detail.contains("(at "), "{detail}");
        let json = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert!(json.get("last_error_unix_ms").is_none());
    }

    /// A held-down neighbor reads as disabled with its owner, in the table,
    /// the detail view and JSON, instead of a plain Idle; outside a
    /// max-prefix latch its error is labeled as predating the hold.
    #[test]
    fn administratively_held_neighbors_render_their_owner() {
        use crate::proto::NeighborAdminState as Admin;
        let mut state = neighbor_projection_fixture();
        state.state = crate::proto::SessionState::Idle as i32;
        state.stale = false;
        state.last_error = "hold timer expired".into();
        for (admin, suffix, detail_row, json_value, error_label) in [
            (
                Admin::OperatorDisabled,
                Some("Idle (Admin)"),
                Some("disabled by operator"),
                Some("operator_disabled"),
                "Error Before Disable:",
            ),
            (
                Admin::ConfigAdminDown,
                Some("Idle (Admin)"),
                Some("disabled by config admin_down"),
                Some("config_admin_down"),
                "Error Before Disable:",
            ),
            (
                Admin::SessionCrashLatched,
                Some("Idle (Crash)"),
                Some("latched down after repeated session task crashes"),
                Some("session_crash_latched"),
                "Last Error:",
            ),
            (
                Admin::MaxPrefixLatched,
                Some("Idle (PfxCt)"),
                Some("latched down after max-prefix shutdown"),
                Some("max_prefix_latched"),
                "Last Error:",
            ),
            (Admin::Enabled, None, None, Some("enabled"), "Last Error:"),
            (Admin::Unspecified, None, None, None, "Last Error:"),
        ] {
            state.admin_state = admin as i32;
            let mut table = Vec::new();
            output::write_neighbor_table(&mut table, std::slice::from_ref(&state), false).unwrap();
            let table = String::from_utf8(table).unwrap();
            let detail = render_neighbor_detail_human(&state);
            match suffix {
                Some(label) => {
                    assert!(table.contains(label), "{admin:?}: {table}");
                    assert!(detail.contains(label), "{admin:?}: {detail}");
                }
                None => {
                    assert!(!table.contains("Idle ("), "{admin:?}: {table}");
                    assert!(!detail.contains("Idle ("), "{admin:?}: {detail}");
                }
            }
            match detail_row {
                Some(row) => {
                    assert!(detail.contains("Admin State:"), "{admin:?}: {detail}");
                    assert!(detail.contains(row), "{admin:?}: {detail}");
                }
                None => assert!(!detail.contains("Admin State:"), "{admin:?}: {detail}"),
            }
            assert!(detail.contains(error_label), "{admin:?}: {detail}");
            assert_eq!(
                detail.contains("Inbound Prefix Limits (now, after: hold timer expired):"),
                admin == Admin::MaxPrefixLatched,
                "{detail}"
            );
            let row = serde_json::to_value(json_neighbor(&state)).unwrap();
            let captured = captured_neighbor_detail(&state);
            for json in [&row, &captured] {
                // `state` keeps its session-state vocabulary.
                assert_eq!(json["state"], "Idle", "{admin:?}");
                assert_eq!(json["last_error"], "hold timer expired", "{admin:?}");
                match json_value {
                    Some(value) => assert_eq!(json["admin_state"], value, "{admin:?}"),
                    None => assert!(json.get("admin_state").is_none(), "{admin:?}"),
                }
            }
        }
        // A stale row's placeholder state is not dressed up as a hold-down.
        state.stale = true;
        state.admin_state = Admin::OperatorDisabled as i32;
        assert_eq!(output::neighbor_state_label(&state), "Stale");
    }

    fn neighbor_projection_fixture() -> crate::proto::NeighborState {
        crate::proto::NeighborState {
            discovery_state: 0,
            learned_peer_address: String::new(),
            config: Some(crate::proto::NeighborConfig {
                vrf: None,
                remote_asn_mode: 0,
                address: "fe80::2".to_string(),
                remote_asn: 65002,
                description: "description-value".to_string(),
                hold_time: 104,
                max_prefixes: Some(105),
                families: vec!["families-value".to_string()],
                remove_private_as: "remove_private_as-value".to_string(),
                peer_group: "peer_group-value".to_string(),
                route_server_client: false,
                add_path_receive: true,
                add_path_send: false,
                add_path_send_max: 112,
                interface: "eth0".to_string(),
                role: "route_server".to_string(),
                strict_role: false,
                send_hold_time: Some(116),
                per_client_best: true,
                paths_limit_receive_max: 118,
                max_prefix_restart_seconds: Some(119),
                required_families: vec!["required_families-value".to_string()],
                min_hold_time: Some(121),
                discard_path_attributes: vec![122],
                local_address: None,
                local_asn: None,
                local_asn_mode: None,
                allow_own_as: None,
                as_override: None,
                remote_port: None,
                passive: None,
                connect_retry_time: None,
            }),
            state: 6,
            uptime_seconds: u64::MAX,
            prefixes_received: 104,
            prefixes_sent: Some(105),
            prefixes_sent_by_family: vec![crate::proto::FamilyRouteCount {
                family: "family-value".to_string(),
                count: 172,
            }],
            rtc_memberships_received: Some(173),
            rib_status: crate::proto::NeighborRibStatus::Available.into(),
            updates_received: 106,
            updates_sent: 107,
            notifications_received: 108,
            notifications_sent: 109,
            flap_count: 110,
            last_error: "last_error-value".to_string(),
            last_error_unix_ms: 0,
            is_dynamic: true,
            stale: false,
            local_role: "deliberately-not-config-role".to_string(),
            remote_role: "remote_role-value".to_string(),
            role_negotiated: true,
            otc_routes_blocked: 117,
            import_policy_routes_permitted: 118,
            import_policy_routes_denied: 119,
            export_policy_routes_permitted: 120,
            export_policy_routes_denied: 121,
            update_group: "update_group-value".to_string(),
            messages_received: 123,
            messages_sent: 124,
            route_reflector_client: true,
            paths_limits: vec![crate::proto::PathsLimitState {
                family: "family-value".to_string(),
                configured_receive_max: 102,
                advertised_receive_max: 103,
                received_receive_max: 104,
                effective_send_limit: Some(0),
            }],
            authentication: 3,
            tcp_ao: Some(crate::proto::TcpAoState {
                current_key_id: Some(101),
                rnext_key_id: Some(102),
                ao_required: false,
                accept_icmps: true,
                packets_good: 105,
                packets_bad: 106,
                packets_key_not_found: 107,
                packets_ao_required: 108,
                packets_dropped_icmp: 109,
                keys: vec![crate::proto::TcpAoKeyState {
                    peer_address: "peer_address-value".to_string(),
                    peer_interface: String::new(),
                    prefix_length: 102,
                    send_id: 103,
                    recv_id: 104,
                    algorithm: "algorithm-value".to_string(),
                    is_current: true,
                    is_rnext: false,
                    preferred: true,
                    deprecated: false,
                    packets_good: 110,
                    packets_bad: 111,
                    vrf_ifindex: Some(112),
                }],
            }),
            tcp_ao_health: 4,
            effective_distribution_mode: 3,
            selection_deferral: vec![crate::proto::SelectionDeferralFamilyState {
                afi: 101,
                safi: 102,
                active: false,
                waiter_state: "waiter_state-value".to_string(),
                waiter_session_id: Some(105),
                blocking_waiters: 106,
                remaining_millis: 107,
                release_reason: "release_reason-value".to_string(),
                family: "family-value".to_string(),
            }],
            tcp_ao_desired_generation: 132,
            tcp_ao_applied_generation: 133,
            tcp_ao_rotation_phase: "tcp_ao_rotation_phase-value".to_string(),
            tcp_ao_rotation_error: "tcp_ao_rotation_error-value".to_string(),
            slow_peer: true,
            bmp_identity_excluded: true,
            admin_state: crate::proto::NeighborAdminState::Enabled as i32,
            graceful_shutdown_advertise_intent: Some(false),
            max_prefix_action: "max_prefix_action-value".to_string(),
            max_prefix_restart_remaining_millis: Some(139),
            update_group_comparison: Some(crate::proto::UpdateGroupComparison {
                verdict: 3,
                primary_membership: 2,
                comparison_membership: 3,
                differences: vec![1, 999, 2],
            }),
            prefixes_received_ipv4: 141,
            prefixes_received_ipv6: 142,
            negotiation_available: Some(true),
            negotiated_session: Some(crate::proto::NegotiatedSessionState {
                remote_asn: None,
                hold_time_seconds: Some(0),
                remote_router_id: Some("remote_router_id-value".to_string()),
                four_octet_as: Some(false),
                families: vec!["families-value".to_string()],
                graceful_restart: Some(crate::proto::NegotiatedGracefulRestartState {
                    peer_families: vec!["peer_families-value".to_string()],
                    peer_restart_time_seconds: Some(0),
                    effective_retention_time_seconds: Some(103),
                }),
                peer_route_refresh: Some(true),
                peer_enhanced_route_refresh: Some(false),
                peer_extended_message: Some(true),
                outbound_max_message_bytes: Some(109),
                notification_graceful_restart: Some(true),
                ipv6_unicast_withheld: None,
                local_address: Some("fe80::1".to_string()),
                keepalive_interval_seconds: Some(0),
            }),
            rfc8212_import_policy: 3,
            rfc8212_export_policy: 4,
            outbound_prefix_limits: vec![crate::proto::OutboundPrefixLimitState {
                family: "family-value".to_string(),
                usage: 102,
                limit: Some(103),
                headroom: Some(104),
                blocking: false,
                reason: Some("reason-value".to_string()),
            }],
            effective_posture: Some(crate::proto::EffectiveNeighborPosture {
                next_hop_ownership: 2,
                interpret_rfc1997: true,
                accept_origin_validation_state: Some(false),
                rs_control_communities: false,
                orr_vantage: Some("orr_vantage-value".to_string()),
            }),
            accepted_dynamic_range: Some(crate::proto::AcceptedDynamicNeighborRange {
                prefix: "prefix-value".to_string(),
                peer_group: "peer_group-value".to_string(),
            }),
            rejected_routes_retained: Some(156),
            reconnect_in_seconds: Some(157),
            inbound_prefix_limits: vec![crate::proto::InboundPrefixLimitState {
                family: "family-value".to_string(),
                stage: "stage-value".to_string(),
                usage: 102,
                limit: 103,
                headroom: 104,
                blocking: false,
                reason: Some("reason-value".to_string()),
            }],
            gr_retention: vec![crate::proto::GracefulRestartRetentionState {
                family: "family-value".to_string(),
                phase: "phase-value".to_string(),
                remaining_seconds: Some(159),
                stale_routes: Some(160),
            }],
            gr_retention_available: Some(true),
            retention_only: None,
            outbound_resync_pending: Some(true),
            outbound_dirty_seconds: Some(163),
            update_group_recovery_fallback: "update_group_recovery_fallback-value".to_string(),
            prefixes_sent_pending: Some(true),
        }
    }

    fn render_negotiated_transport_details(
        session: &crate::proto::NegotiatedSessionState,
    ) -> String {
        let mut rows = DetailRows::default();
        push_negotiated_transport_details(&mut rows, session);
        rows.render()
    }

    fn render_negotiated_capability_details(
        negotiated: &crate::proto::NegotiatedSessionState,
    ) -> String {
        let mut rows = DetailRows::default();
        push_negotiated_capability_details(&mut rows, negotiated);
        rows.render()
    }

    /// Keep each line's indent but collapse the label-to-value padding, so a
    /// wiring test does not depend on the column width the golden test pins.
    fn collapse_value_padding(captured: &[u8]) -> String {
        std::str::from_utf8(captured)
            .unwrap()
            .lines()
            .map(|line| {
                let body = line.trim_start();
                let indent = &line[..line.len() - body.len()];
                format!(
                    "{indent}{}\n",
                    body.split_whitespace().collect::<Vec<_>>().join(" ")
                )
            })
            .collect()
    }

    fn captured_neighbor_detail(state: &crate::proto::NeighborState) -> serde_json::Value {
        begin_neighbor_show_capture();
        emit_neighbor_detail_json(
            &json_neighbor_detail(state),
            state.negotiated_session.as_ref(),
        )
        .unwrap();
        serde_json::from_slice(&take_neighbor_show_capture()).unwrap()
    }

    /// The list JSON carries the retention rows the list RPC already returns,
    /// in the detail view's shape, stale count included. Availability is
    /// presence-aware: an older daemon omits both fields, and a daemon that
    /// predates list counts omits `stale_routes`.
    #[test]
    fn neighbor_list_json_carries_gr_retention_rows() {
        let mut state = crate::proto::NeighborState {
            gr_retention_available: Some(true),
            gr_retention: vec![crate::proto::GracefulRestartRetentionState {
                family: "ipv4_unicast".to_string(),
                phase: "gr_restart".to_string(),
                remaining_seconds: Some(100),
                stale_routes: Some(7),
            }],
            ..Default::default()
        };
        let value = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert_eq!(
            value["gr_retention"],
            serde_json::json!([
                {
                    "family": "ipv4_unicast",
                    "phase": "gr_restart",
                    "remaining_seconds": 100,
                    "stale_routes": 7
                }
            ])
        );
        state.gr_retention[0].stale_routes = None;
        let value = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert!(value["gr_retention"][0].get("stale_routes").is_none());
        assert_eq!(value["gr_retention_available"], true);

        state.gr_retention.clear();
        let value = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert!(value.get("gr_retention").is_none());
        assert_eq!(value["gr_retention_available"], true);
        state.gr_retention_available = None;
        let value = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert!(value.get("gr_retention_available").is_none());
    }

    /// A grouped member's desired count is marked in every neighbor view
    /// while its delivery awaits resync. Red proof: dropping the marker in
    /// any one view fails below.
    #[test]
    fn pending_prefixes_sent_is_marked_in_detail_list_and_table() {
        let mut state = crate::proto::NeighborState {
            config: Some(crate::proto::NeighborConfig {
                address: "10.0.0.1".to_string(),
                ..Default::default()
            }),
            prefixes_sent: Some(42),
            prefixes_sent_pending: Some(true),
            outbound_resync_pending: Some(true),
            outbound_dirty_seconds: Some(75),
            update_group_recovery_fallback: "daemon_limit".to_string(),
            ..Default::default()
        };
        let human = collapse_value_padding(render_neighbor_detail_human(&state).as_bytes());
        assert!(
            human.contains("Prefixes Sent: 42 (pending outbound resync)\n"),
            "{human}"
        );
        assert!(
            human.contains("Outbound Resync: pending for 00:01:15\n"),
            "{human}"
        );
        assert!(
            human.contains("Recovery Fallback: daemon_limit (resync withdraws conservatively)\n"),
            "{human}"
        );
        assert_eq!(
            serde_json::to_value(json_neighbor(&state)).unwrap()["prefixes_sent_pending"],
            true
        );
        let detail = captured_neighbor_detail(&state);
        assert_eq!(detail["prefixes_sent_pending"], true);
        assert_eq!(detail["outbound_resync_pending"], true);
        assert_eq!(detail["outbound_dirty_seconds"], 75);
        assert_eq!(detail["update_group_recovery_fallback"], "daemon_limit");
        let mut table = Vec::new();
        output::write_neighbor_table(&mut table, std::slice::from_ref(&state), false).unwrap();
        assert!(String::from_utf8(table).unwrap().contains(" ~42 "));

        state.prefixes_sent_pending = Some(false);
        state.outbound_resync_pending = Some(false);
        state.outbound_dirty_seconds = None;
        state.update_group_recovery_fallback.clear();
        let human = collapse_value_padding(render_neighbor_detail_human(&state).as_bytes());
        assert!(human.contains("Prefixes Sent: 42\n"), "{human}");
        assert!(!human.contains("Outbound Resync"));
        assert!(!human.contains("Recovery Fallback"));
        assert!(
            serde_json::to_value(json_neighbor(&state))
                .unwrap()
                .get("prefixes_sent_pending")
                .is_none()
        );
        let detail = captured_neighbor_detail(&state);
        assert_eq!(detail["prefixes_sent_pending"], false);
        assert_eq!(detail["outbound_resync_pending"], false);
        assert!(detail.get("outbound_dirty_seconds").is_none());
        assert!(detail.get("update_group_recovery_fallback").is_none());
        let mut table = Vec::new();
        output::write_neighbor_table(&mut table, std::slice::from_ref(&state), false).unwrap();
        assert!(!String::from_utf8(table).unwrap().contains('~'));
    }

    #[test]
    fn neighbor_detail_keeps_the_negotiated_family_when_export_is_withheld() {
        let mut state = neighbor_projection_fixture();
        let negotiated = state.negotiated_session.as_mut().unwrap();
        negotiated.families = vec!["ipv6_unicast".into()];
        for withheld in [Some(true), Some(false), None] {
            state
                .negotiated_session
                .as_mut()
                .unwrap()
                .ipv6_unicast_withheld = withheld;
            let text = render_neighbor_detail_human(&state);
            let json = captured_neighbor_detail(&state);
            let session = &json["negotiated_session"];
            assert_eq!(session["families"][0], "ipv6_unicast");
            assert_eq!(
                session
                    .get("ipv6_unicast_withheld")
                    .and_then(serde_json::Value::as_bool),
                withheld
            );
            assert_eq!(
                text.contains("local_ipv6_nexthop"),
                withheld == Some(true),
                "{text}"
            );
            assert!(
                text.lines()
                    .any(|line| line.contains("Negotiated Families")
                        && line.contains("ipv6_unicast"))
            );
        }
    }

    /// `Prefixes Sent` is unicast only, beside a received count of all families.
    #[test]
    fn neighbor_detail_names_each_family_that_was_sent() {
        let row = |family: &str, count| crate::proto::FamilyRouteCount {
            family: family.to_string(),
            count,
        };
        let mut state = crate::proto::NeighborState {
            prefixes_received: 4,
            prefixes_received_ipv4: 2,
            prefixes_sent: Some(2),
            rib_status: crate::proto::NeighborRibStatus::Available.into(),
            prefixes_sent_by_family: vec![row("ipv4_unicast", 2), row("l3vpn_ipv4_unicast", 2)],
            ..Default::default()
        };
        let human = |state: &crate::proto::NeighborState| {
            collapse_value_padding(render_neighbor_detail_human(state).as_bytes())
        };
        let text = human(&state);
        let line = "Sent by Family: ipv4_unicast 2, l3vpn_ipv4_unicast 2\n";
        assert!(text.contains(line), "{text}");

        // Unicast alone is already in `Prefixes Sent`.
        state.prefixes_sent_by_family.pop();
        assert!(!human(&state).contains("Sent by Family"));
        let json = captured_neighbor_detail(&state);
        assert_eq!(
            json["prefixes_sent_by_family"],
            serde_json::json!([{"family": "ipv4_unicast", "count": 2}])
        );
        // An older daemon and a missing RIB observation both leave it out.
        state.prefixes_sent_by_family.clear();
        assert!(!human(&state).contains("Sent by Family"));
        let json = captured_neighbor_detail(&state);
        assert!(json.get("prefixes_sent_by_family").is_none());
    }

    /// A session that negotiated `rtc` and asked for nothing looks healthy but
    /// is sent no VPN route.
    #[test]
    fn neighbor_detail_shows_missing_route_target_memberships() {
        let mut state = crate::proto::NeighborState {
            rtc_memberships_received: Some(0),
            ..Default::default()
        };
        let line = |state: &crate::proto::NeighborState| {
            let text = collapse_value_padding(render_neighbor_detail_human(state).as_bytes());
            text.lines()
                .find(|line| line.starts_with("Route Target Memberships"))
                .map(ToOwned::to_owned)
        };
        assert_eq!(
            line(&state).unwrap(),
            "Route Target Memberships: 0 (no VPN or EVPN routes are sent: the neighbor asked for no \
             route target, or import policy denied it)"
        );
        state.rtc_memberships_received = Some(3);
        assert_eq!(line(&state).unwrap(), "Route Target Memberships: 3");
        let json = captured_neighbor_detail(&state);
        assert_eq!(json["rtc_memberships_received"], 3);
        state.rtc_memberships_received = None;
        assert_eq!(line(&state), None);
    }

    #[test]
    fn non_unicast_neighbor_detail_shows_other_families_and_unicast_only_sent() {
        let state = crate::proto::NeighborState {
            config: Some(crate::proto::NeighborConfig {
                address: "10.0.0.1".to_string(),
                families: vec!["ipv4_unicast".to_string(), "l3vpn_ipv4_unicast".to_string()],
                ..Default::default()
            }),
            prefixes_received: 4,
            prefixes_received_ipv4: 2,
            prefixes_received_ipv6: 0,
            prefixes_sent: Some(2),
            prefixes_sent_pending: Some(false),
            ..Default::default()
        };
        let human = collapse_value_padding(render_neighbor_detail_human(&state).as_bytes());
        assert!(human.contains("Prefixes Received: 4\n"), "{human}");
        assert!(human.contains("  IPv4 Unicast: 2\n"), "{human}");
        assert!(human.contains("  IPv6 Unicast: 0\n"), "{human}");
        assert!(human.contains("  Other Families: 2\n"), "{human}");
        assert!(
            human.contains("Prefixes Sent: 2 (unicast only)\n"),
            "{human}"
        );
    }

    #[test]
    fn neighbor_json_projection_covers_curated_state() {
        let response = crate::proto::ListNeighborsResponse {
            neighbors: vec![neighbor_projection_fixture()],
            ..Default::default()
        };
        let state = response.neighbors.into_iter().next().unwrap();
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/neighbor-detail.json"))
                .unwrap();
        assert_eq!(captured_neighbor_detail(&state), expected);
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/neighbor-list-row.json"))
                .unwrap();
        assert_eq!(
            serde_json::to_value(json_neighbor(&state)).unwrap(),
            expected
        );
        // Configured role and effective capacity/paths are the curated view;
        // local_role, rejected_routes_retained, raw max_prefixes,
        // remove_private_as and paths_limit_receive_max are not detail keys.
        // Comparison is a separate command view, not a nested detail field.
        assert_eq!(
            serde_json::to_value(
                json_update_group_comparison(
                    "fe80::2%eth0",
                    "fe80::3%eth1",
                    state.update_group_comparison.as_ref()
                )
                .unwrap()
            )
            .unwrap(),
            serde_json::json!({
                "primary_neighbor": "fe80::2%eth0", "comparison_neighbor": "fe80::3%eth1",
                "verdict": "shared", "primary_membership": "grouped",
                "comparison_membership": "policy_peer_context",
                "differences": ["export_policy", "unknown", "session_kind"]
            })
        );
    }

    #[test]
    fn neighbor_json_projection_preserves_absence_and_unknown_state() {
        let mut state = neighbor_projection_fixture();
        state.stale = true;
        state.state = 999;
        assert_eq!(captured_neighbor_detail(&state)["state"], "Stale");
        assert_eq!(
            serde_json::to_value(json_neighbor(&state)).unwrap()["state"],
            "Stale"
        );
        state.stale = false;
        state.slow_peer = false;
        state.config = None;
        state.reconnect_in_seconds = Some(0);
        state.negotiation_available = Some(false);
        state.negotiated_session = None;
        state.effective_posture = None;
        state.accepted_dynamic_range = None;
        state.tcp_ao = None;
        state.authentication = 999;
        state.tcp_ao_health = 999;
        state.effective_distribution_mode = 999;
        state.rfc8212_import_policy = 999;
        state.rfc8212_export_policy = 999;
        let value = captured_neighbor_detail(&state);
        for key in [
            "interface",
            "stale",
            "slow_peer",
            "reconnect_in_seconds",
            "negotiated_session",
            "effective_posture",
            "accepted_dynamic_range",
            "tcp_ao",
            "required_families",
            "discard_path_attributes",
            "min_hold_time",
            "peer_group",
        ] {
            assert!(value.get(key).is_none(), "unexpected key {key}");
        }
        for key in [
            "authentication",
            "tcp_ao_health",
            "distribution_mode",
            "rfc8212_import_policy",
            "rfc8212_export_policy",
        ] {
            assert_eq!(value[key], "unknown", "{key}");
        }
        assert_eq!(value["state"], "Unknown");
        assert_eq!(value["negotiation_available"], false);
        assert_eq!(value["remote_asn"], 0);
        assert_eq!(value["families"], serde_json::json!([]));
        state.negotiation_available = None;
        assert!(
            captured_neighbor_detail(&state)
                .get("negotiation_available")
                .is_none()
        );
        // An older daemon omits retention entirely; a current daemon with
        // nothing retained reports availability without rows.
        state.gr_retention.clear();
        assert_eq!(
            captured_neighbor_detail(&state)["gr_retention_available"],
            true
        );
        assert!(
            captured_neighbor_detail(&state)
                .get("gr_retention")
                .is_none()
        );
        state.gr_retention_available = None;
        assert!(
            captured_neighbor_detail(&state)
                .get("gr_retention_available")
                .is_none()
        );
    }

    #[derive(Default)]
    struct TestWriter {
        bytes: Vec<u8>,
        flushes: usize,
        fail_write: bool,
        fail_flush: bool,
    }

    impl Write for TestWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.fail_write {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            if self.fail_flush {
                return Err(std::io::Error::other("flush failed"));
            }
            Ok(())
        }
    }

    fn human_views() -> [NeighborListView; 2] {
        [
            NeighborListView::Empty("empty".to_string()),
            NeighborListView::Table(Vec::new()),
        ]
    }

    #[test]
    fn a_neighbor_with_only_rejected_routes_is_named_with_its_command() {
        let state = |address: &str, accepted, rejected| crate::proto::NeighborState {
            config: Some(NeighborConfig {
                address: address.to_string(),
                ..Default::default()
            }),
            prefixes_received: accepted,
            rejected_routes_retained: rejected,
            ..Default::default()
        };
        assert_eq!(
            rejected_only_notes(&[
                state("192.0.2.1", 0, Some(12)),
                state("192.0.2.2", 3, Some(12)),
                state("192.0.2.3", 0, Some(0)),
                state("192.0.2.4", 0, None),
            ]),
            ["192.0.2.1: no route accepted, 12 rejected; see \
              `rbgp rib received 192.0.2.1 --rejected`"]
        );
        let mut bound = state("", 0, Some(1));
        bound.config.as_mut().unwrap().interface = "swp1".into();
        bound.learned_peer_address = "fe80::1".into();
        assert_eq!(
            rejected_only_note(&bound).as_deref(),
            Some(
                "fe80::1%swp1: no route accepted, 1 rejected; see `rbgp rib received fe80::1%swp1 --rejected`"
            )
        );
        bound.learned_peer_address.clear();
        assert!(rejected_only_note(&bound).is_none());
        let many: Vec<_> = (0..8).map(|_| state("192.0.2.1", 0, Some(1))).collect();
        let notes = rejected_only_notes(&many);
        assert_eq!(notes.len(), 6);
        assert_eq!(notes[5], "3 more neighbors have only rejected routes");
    }

    #[test]
    fn an_add_over_an_existing_neighbor_names_the_way_to_change_it() {
        let hint = add_refusal(tonic::Status::already_exists(
            "peer 192.0.2.1 already exists",
        ))
        .to_string();
        assert_eq!(
            hint,
            format!("already exists: peer 192.0.2.1 already exists\n  hint: {CHANGE_EXISTING}")
        );
        assert!(CHANGE_EXISTING.contains("rbgp reload"));
        let other = add_refusal(tonic::Status::invalid_argument("bad address")).to_string();
        assert!(!other.contains("hint"), "{other}");
    }

    #[test]
    fn human_neighbor_list_propagates_writes_and_flushes_once() {
        for (fail_write, fail_flush) in [(true, false), (false, true)] {
            for view in human_views() {
                let mut writer = TestWriter {
                    fail_write,
                    fail_flush,
                    ..Default::default()
                };
                let error = write_human_neighbor_list(&mut writer, view, false).unwrap_err();
                assert!(matches!(error, CliError::Io(_)));
            }
        }

        for (index, view) in human_views().into_iter().enumerate() {
            let mut writer = TestWriter::default();
            write_human_neighbor_list(&mut writer, view, false).unwrap();
            assert_eq!(writer.flushes, 1);
            if index == 0 {
                assert_eq!(writer.bytes, b"empty\n");
            }
        }
    }

    #[test]
    fn bare_ip_rpc_address_strips_only_one_valid_link_local_zone() {
        let cases = [
            ("fe80::1%eth0", "fe80::1"),
            ("febf::abcd%swp1", "febf::abcd"),
            ("FE80::1%Ethernet1", "FE80::1"),
            ("fe80::1", "fe80::1"),
            ("fe80::gg%eth0", "fe80::gg%eth0"),
            ("fe80::1%", "fe80::1%"),
            ("fe80::1%eth0%extra", "fe80::1%eth0%extra"),
            ("192.0.2.1%eth0", "192.0.2.1%eth0"),
            ("2001:db8::1%eth0", "2001:db8::1%eth0"),
            ("ff02::1%eth0", "ff02::1%eth0"),
        ];
        for (input, expected) in cases {
            assert_eq!(bare_ip_rpc_address(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn scoped_output_restores_matching_filtered_identity() {
        let mut canonical = "fe80::9".to_string();
        restore_matching_scoped_address(Some("fe80:0:0:0:0:0:0:9%eth0"), &mut canonical);
        assert_eq!(canonical, "fe80:0:0:0:0:0:0:9%eth0");
    }

    #[test]
    fn scoped_output_leaves_unrelated_rows_unchanged() {
        let mut unrelated = "fe80::10".to_string();
        restore_matching_scoped_address(Some("fe80::9%eth0"), &mut unrelated);
        assert_eq!(unrelated, "fe80::10");
    }

    #[test]
    fn scoped_output_leaves_unfiltered_rows_unchanged() {
        let mut unfiltered = "fe80::9".to_string();
        restore_matching_scoped_address(None, &mut unfiltered);
        assert_eq!(unfiltered, "fe80::9");
    }

    /// ADR-0112 rolling-version contract. Zero is what an older daemon leaves
    /// behind and a future variant is what a newer one may send; both must
    /// render `unknown`. Mapping either onto `not_required` would tell an
    /// operator mid-upgrade that a peer has no requirement while its reserved
    /// deny is live on the other side, so both halves are load-bearing.
    #[test]
    fn rfc8212_policy_status_renders_absent_and_future_values_as_unknown() {
        assert_eq!(rfc8212_policy_status_label(0), "unknown");
        assert_eq!(rfc8212_policy_status_label(i32::MAX), "unknown");
        assert_eq!(
            rfc8212_policy_status_label(crate::proto::Rfc8212PolicyStatus::Unknown as i32),
            "unknown"
        );
        assert_eq!(
            rfc8212_policy_status_label(crate::proto::Rfc8212PolicyStatus::NotRequired as i32),
            "not_required"
        );
        assert_eq!(
            rfc8212_policy_status_label(crate::proto::Rfc8212PolicyStatus::Present as i32),
            "present"
        );
        assert_eq!(
            rfc8212_policy_status_label(crate::proto::Rfc8212PolicyStatus::Missing as i32),
            "missing"
        );
    }

    #[test]
    fn effective_distribution_mode_preserves_known_and_unknown_values() {
        assert_eq!(
            effective_distribution_mode_label(
                crate::proto::EffectiveDistributionMode::AddPath as i32
            ),
            "add_path"
        );
        assert_eq!(
            effective_distribution_mode_label(
                crate::proto::EffectiveDistributionMode::PerClientBest as i32
            ),
            "per_client_best"
        );
        assert_eq!(
            effective_distribution_mode_label(
                crate::proto::EffectiveDistributionMode::Unknown as i32
            ),
            "unknown"
        );
        assert_eq!(effective_distribution_mode_label(i32::MAX), "unknown");
        assert_eq!(
            effective_distribution_mode_label(
                crate::proto::EffectiveDistributionMode::Unspecified as i32
            ),
            "unknown"
        );
        assert_eq!(
            effective_distribution_mode_label(
                crate::proto::EffectiveDistributionMode::SingleBest as i32
            ),
            "single_best"
        );
        assert_eq!(
            effective_distribution_mode_label(crate::proto::EffectiveDistributionMode::Orr as i32),
            "orr"
        );
    }

    #[test]
    fn max_prefix_action_empty_is_unknown_and_reported_values_pass_through() {
        assert_eq!(max_prefix_action_label(""), "unknown");
        assert_eq!(max_prefix_action_label("restart"), "restart");
        assert_eq!(max_prefix_action_label("shutdown"), "shutdown");
        assert_eq!(configured_max_prefix_action_label(""), "unknown");
        assert_eq!(configured_max_prefix_action_label("restart"), "shutdown");
        assert_eq!(configured_max_prefix_action_label("shutdown"), "shutdown");
        assert_eq!(configured_max_prefix_action_label("block"), "block");
    }

    #[test]
    fn paths_limit_effective_send_distinguishes_inactive_and_unlimited() {
        // Load-bearing: collapsing absent and present-zero, or interpreting a
        // finite value as a sentinel, changes an operator-facing label.
        assert_eq!(paths_limit_effective_send_label(None), "inactive");
        assert_eq!(paths_limit_effective_send_label(Some(0)), "unlimited");
        assert_eq!(paths_limit_effective_send_label(Some(4)), "4");
    }

    #[test]
    fn paths_limit_json_projection_is_presence_aware() {
        let row = |limit| crate::proto::PathsLimitState {
            effective_send_limit: limit,
            ..Default::default()
        };

        // Load-bearing: deriving activity from a numeric sentinel instead of
        // field-6 presence makes at least one exact pair red.
        for (limit, expected) in [
            (None, (false, None)),
            (Some(0), (true, Some(0))),
            (Some(4), (true, Some(4))),
        ] {
            let projected = json_paths_limit(&row(limit));
            assert_eq!(
                (
                    projected.effective_send_active,
                    projected.effective_send_limit
                ),
                expected
            );
        }
    }

    #[test]
    fn neighbor_detail_distinguishes_dormant_active_and_released_selection() {
        for (active, release_reason, waiter_state, session, expected) in [
            (
                false,
                "",
                "awaiting_session",
                None,
                "  family-value — dormant; waiter=awaiting_session; session=none",
            ),
            (
                true,
                "",
                "awaiting_eor",
                Some(105),
                "  family-value — active; waiter=awaiting_eor; session=105; blocking=106; remaining=107ms",
            ),
            (
                false,
                "release_reason-value",
                "waiter_state-value",
                Some(105),
                "  family-value — released=release_reason-value; waiter=waiter_state-value; session=105",
            ),
        ] {
            let mut state = neighbor_projection_fixture();
            let row = &mut state.selection_deferral[0];
            row.active = active;
            row.release_reason = release_reason.into();
            row.waiter_state = waiter_state.into();
            row.waiter_session_id = session;
            let rendered = render_neighbor_detail_human(&state);
            let (_, section) = rendered.split_once("Selection Deferral:\n").unwrap();
            assert_eq!(section.lines().next().unwrap(), expected);
        }
    }

    #[test]
    fn outbound_capacity_unknown_retains_numeric_json_and_known_limits() {
        let mut state = neighbor_projection_fixture();
        state.outbound_prefix_limits = vec![crate::proto::OutboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            usage: u64::MAX,
            limit: Some(100),
            headroom: None,
            blocking: false,
            reason: None,
        }];
        let human = render_neighbor_detail_human(&state);
        assert!(human.contains("usage=unknown; limit=100; headroom=unknown"));
        assert!(!human.contains(&u64::MAX.to_string()));
        let json = captured_neighbor_detail(&state);
        assert_eq!(
            json["outbound_prefix_limits"][0]["usage"].as_u64(),
            Some(u64::MAX)
        );
        assert_eq!(json["outbound_prefix_limits"][0]["limit"], 100);
        assert!(json["outbound_prefix_limits"][0].get("headroom").is_none());

        state.outbound_prefix_limits[0].limit = None;
        let human = render_neighbor_detail_human(&state);
        assert!(human.contains("usage=unknown; limit=unlimited"));
        state.outbound_prefix_limits[0].usage = 0;
        state.outbound_prefix_limits[0].limit = Some(100);
        state.outbound_prefix_limits[0].headroom = Some(100);
        let human = render_neighbor_detail_human(&state);
        assert!(human.contains("usage=0; limit=100; headroom=100"));
    }

    /// Golden human layout over the exhaustive fixture: one value column
    /// derived from the longest label (indent included), every sub-block
    /// indented two spaces per level, and `true`/`false` for every boolean.
    /// Hard-coding a column, dropping an indent, or reverting GShut intent to
    /// `enabled`/`disabled` changes this text.
    #[test]
    fn neighbor_detail_human_layout_is_golden() {
        let rendered = render_neighbor_detail_human(&neighbor_projection_fixture());
        assert_eq!(
            rendered,
            r"Neighbor:                    fe80::2
Interface:                   eth0
Remote ASN:                  65002
Description:                 description-value
Peer Source:                 dynamic (prefix-value, group peer_group-value)
Hold Time:                   104
Minimum Hold Time:           121
Send Hold Time:              116
Max-Prefix Action:           max_prefix_action-value
Max-Prefix Restart:          119s configured
Max-Prefix Hold-Down:        139ms remaining
Families:                    families-value
Required Families:           required_families-value
Negotiation:                 negotiated
  Local Address:             fe80::1
  Negotiated Hold Time:      0s
  Keepalive Interval:        0s
  Remote Router ID:          remote_router_id-value
  Four-Octet AS:             false
  Peer Route Refresh:        true
  Peer Enhanced RR:          false
  Peer Extended Msgs:        true
  Outbound Max Message:      109 bytes
  Notification GR:           true
  Negotiated Families:       families-value
  GR When Peer Restarts:     peer capable; helper active
    Peer Families:           peer_families-value
    Peer Restart Time:       0s
    Effective Retention:     103s
  GR When We Restart:        listed by `rbgp prepare-restart` (`--cancel` undoes it)
Peer Group:                  peer_group-value
RR Client:                   true
Route Server Client:         false
Discard Attributes:          [122]
Per-Client Best:             true
Effective Posture:
  NEXT_HOP Ownership:        strict_peer
  Interpret RFC 1997:        true
  Accept OV State from eBGP: false
  RS Control Communities:    false
  ORR Vantage:               orr_vantage-value
Distribution Mode:           add_path
BGP Role:                    route_server
Strict Role:                 false
Remote Role:                 remote_role-value
Role Negotiated:             true
Add-Path Receive:            true
Add-Path Send:               false
Add-Path Send Max:           112
Paths-Limit:
  family-value: configured=102 advertised=103 received=104 effective-send=unlimited
State:                       Established
Slow Peer:                   true (outbound queue persistently backlogged)
GShut Advertise Intent:      false
Uptime:                      213503982334601d 7h
Reconnect In:                00:02:37
Prefixes Received:           104
  IPv4 Unicast:              141
  IPv6 Unicast:              142
Prefixes Sent:               105 (unicast only, pending outbound resync)
Sent by Family:              family-value 172
Route Target Memberships:    173
Outbound Resync:             pending for 00:02:43
Recovery Fallback:           update_group_recovery_fallback-value (resync withdraws conservatively)
Updates Received:            106
Updates Sent:                107
Notifications Received:      108
Notifications Sent:          109
Messages Received:           123
Messages Sent:               124
Authentication:              tcp_ao
  TCP-AO Health:             degraded
  TCP-AO Rotation:           desired=132 applied=133 phase=tcp_ao_rotation_phase-value
  TCP-AO Rotation Error:     tcp_ao_rotation_error-value
  TCP-AO Keys:               current=101 rnext=102
  TCP-AO Packets:            good=105 bad=106 key-not-found=107 unsigned-required=108
    MKT peer_address-value/102: send=103 recv=104 algorithm=algorithm-value current=true rnext=false preferred=true deprecated=false vrf-ifindex=112 good=110 bad=111
OTC Routes Blocked:          117
RFC 8212 Policy:
  Import:                    present
  Export:                    missing
Policy Stats:
  Import:                    permitted=118 denied=119
  Export:                    permitted=120 denied=121
Update Group:                update_group-value
Selection Deferral:
  family-value — released=release_reason-value; waiter=waiter_state-value; session=105
Outbound Prefix Limits:
  family-value   usage=102; limit=103; headroom=104; blocking=reason-value
Inbound Prefix Limits:
  family-value           stage=stage-value; usage=102; limit=103; headroom=104; blocking=reason-value
Stale Route Retention:
  family-value   phase=phase-value; remaining=00:02:39; stale_routes=160
Flap Count:                  110
Last Error:                  last_error-value
"
        );
    }

    /// Load-bearing production-wiring proof: removing either `show` emitter,
    /// replacing its JSON field with `None`, or collapsing old-daemon absence
    /// changes the captured operator output.
    #[tokio::test]
    async fn show_effective_posture_output_is_presence_aware() {
        let server = spawn_mock_server(None).await;
        let posture = rustbgpd_api::proto::EffectiveNeighborPosture {
            next_hop_ownership: crate::proto::NextHopOwnershipMode::StrictPeer.into(),
            interpret_rfc1997: false,
            accept_origin_validation_state: Some(false),
            rs_control_communities: true,
            orr_vantage: Some("192.0.2.7".to_string()),
        };
        *server.state.neighbor_effective_posture.lock().await = Some(posture.clone());
        server
            .state
            .neighbor_is_dynamic
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *server.state.neighbor_accepted_dynamic_range.lock().await =
            Some(rustbgpd_api::proto::AcceptedDynamicNeighborRange {
                prefix: "10.0.0.0/24".to_string(),
                peer_group: "ix-members".to_string(),
            });

        begin_neighbor_show_capture();
        show(
            connect(&server.addr, None).await.unwrap(),
            "10.0.0.2",
            None,
            None,
            true,
        )
        .await
        .unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&take_neighbor_show_capture()).unwrap();
        let posture_json = &json["effective_posture"];
        assert_eq!(posture_json["next_hop_ownership"], "strict_peer");
        assert_eq!(posture_json["interpret_rfc1997"], false);
        assert_eq!(posture_json["accept_origin_validation_state"], false);
        assert_eq!(posture_json["rs_control_communities"], true);
        assert_eq!(posture_json["orr_vantage"], "192.0.2.7");
        assert_eq!(json["is_dynamic"], true);
        assert_eq!(json["accepted_dynamic_range"]["prefix"], "10.0.0.0/24");
        assert_eq!(json["accepted_dynamic_range"]["peer_group"], "ix-members");
        assert_eq!(json["negotiated_session"]["local_address"], "127.0.0.1");
        assert_eq!(json["negotiated_session"]["keepalive_interval_seconds"], 29);

        begin_neighbor_show_capture();
        show(
            connect(&server.addr, None).await.unwrap(),
            "10.0.0.2",
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let human = collapse_value_padding(&take_neighbor_show_capture());
        assert!(human.contains("\nPeer Source: dynamic (10.0.0.0/24, group ix-members)\n"));
        assert!(human.contains(
            "\nEffective Posture:\n  NEXT_HOP Ownership: strict_peer\n  \
             Interpret RFC 1997: false\n  Accept OV State from eBGP: false\n  \
             RS Control Communities: true\n  ORR Vantage: 192.0.2.7\n"
        ));

        let mut older = posture;
        older.accept_origin_validation_state = None;
        *server.state.neighbor_effective_posture.lock().await = Some(older);
        begin_neighbor_show_capture();
        show(
            connect(&server.addr, None).await.unwrap(),
            "10.0.0.2",
            None,
            None,
            true,
        )
        .await
        .unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&take_neighbor_show_capture()).unwrap();
        assert!(
            json["effective_posture"]
                .get("accept_origin_validation_state")
                .is_none()
        );
        begin_neighbor_show_capture();
        show(
            connect(&server.addr, None).await.unwrap(),
            "10.0.0.2",
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let human = collapse_value_padding(&take_neighbor_show_capture());
        assert!(human.contains("\n  Accept OV State from eBGP: unknown\n"));

        *server.state.neighbor_effective_posture.lock().await = None;
        begin_neighbor_show_capture();
        show(
            connect(&server.addr, None).await.unwrap(),
            "10.0.0.2",
            None,
            None,
            true,
        )
        .await
        .unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&take_neighbor_show_capture()).unwrap();
        assert!(json.get("effective_posture").is_none());

        *server.state.neighbor_accepted_dynamic_range.lock().await = None;
        begin_neighbor_show_capture();
        show(
            connect(&server.addr, None).await.unwrap(),
            "10.0.0.2",
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let human = collapse_value_padding(&take_neighbor_show_capture());
        assert!(human.contains("\nPeer Source: dynamic\n"));
        assert!(human.contains("\nEffective Posture: unknown (not exposed by daemon)\n"));
        assert_eq!(next_hop_ownership_label(i32::MAX), "unknown");
    }

    #[test]
    fn retention_only_human_detail_has_no_configuration() {
        let state = crate::proto::NeighborState {
            config: Some(crate::proto::NeighborConfig {
                address: "198.51.100.2".into(),
                ..Default::default()
            }),
            retention_only: Some(true),
            ..Default::default()
        };
        let human = collapse_value_padding(render_neighbor_detail_human(&state).as_bytes());
        for line in [
            "\nDescription: none (retention-only row: no configuration)\n",
            "\nHold Time: none (retention-only row: no configuration)\n",
            "\nSend Hold Time: none (retention-only row: no configuration)\n",
            "\nFamilies: none (retention-only row: no configuration)\n",
            "\nPeer Group: none (retention-only row: no configuration)\n",
            "\nRoute Server Client: none (retention-only row: no configuration)\n",
        ] {
            assert!(human.contains(line), "{line:?} in {human}");
        }
    }

    /// Load-bearing proof: collapsing protobuf presence, ignoring stale, or
    /// treating peer GR capability as local helper activation, dropping a
    /// negotiated-capability mapping/row, or inventing an answer for an older
    /// daemon changes an exact JSON value or human label below.
    #[test]
    fn negotiated_runtime_labels_cover_rolling_upgrade_and_gr_states() {
        let mut state = crate::proto::NeighborState::default();
        assert_eq!(
            negotiation_status_label(&state),
            "unknown (not exposed by daemon)"
        );
        assert_eq!(negotiated_session_json(&state).0, None);
        assert!(negotiated_session_json(&state).1.is_none());
        assert_eq!(
            absent_posture_label(&state),
            "unknown (not exposed by daemon)"
        );

        // A current daemon's retention-only row omits both fields too.
        state.retention_only = Some(true);
        assert_eq!(
            negotiation_status_label(&state),
            "unavailable (retention-only row: no session)"
        );
        assert_eq!(negotiated_session_json(&state).0, None);
        assert_eq!(
            absent_posture_label(&state),
            "none (retention-only row: no configuration)"
        );
        let human = collapse_value_padding(render_neighbor_detail_human(&state).as_bytes());
        for line in [
            "\nNegotiation: unavailable (retention-only row: no session)\n",
            "\nEffective Posture: none (retention-only row: no configuration)\n",
        ] {
            assert!(human.contains(line), "{line:?} in {human}");
        }
        assert!(!human.contains("not exposed by daemon"), "{human}");
        state.retention_only = None;

        state.negotiation_available = Some(false);
        state.stale = true;
        assert_eq!(negotiation_status_label(&state), "unknown (stale state)");
        assert_eq!(negotiated_session_json(&state).0, Some(false));
        assert!(negotiated_session_json(&state).1.is_none());

        state.stale = false;
        assert_eq!(
            negotiation_status_label(&state),
            "unavailable (session not Established)"
        );
        assert_eq!(negotiated_session_json(&state).0, Some(false));
        assert!(negotiated_session_json(&state).1.is_none());

        state.negotiation_available = Some(true);
        state.negotiated_session = Some(crate::proto::NegotiatedSessionState {
            local_address: Some("127.0.0.1".to_string()),
            hold_time_seconds: Some(0),
            keepalive_interval_seconds: Some(0),
            remote_router_id: Some("192.0.2.7".to_string()),
            four_octet_as: Some(false),
            families: vec!["ipv4_unicast".to_string()],
            peer_route_refresh: Some(false),
            peer_enhanced_route_refresh: Some(false),
            peer_extended_message: Some(false),
            outbound_max_message_bytes: Some(4096),
            notification_graceful_restart: None,
            ipv6_unicast_withheld: None,
            graceful_restart: None,
            remote_asn: None,
        });
        assert_eq!(negotiation_status_label(&state), "negotiated");
        let negotiated = state.negotiated_session.as_ref().unwrap();
        assert_eq!(
            graceful_restart_status_label(negotiated.graceful_restart.as_ref()),
            "unsupported for negotiated families"
        );
        assert_eq!(optional_seconds_label(negotiated.hold_time_seconds), "0s");
        assert_eq!(optional_bool_label(negotiated.four_octet_as), "false");
        assert_eq!(
            render_negotiated_transport_details(negotiated),
            "  Local Address:        127.0.0.1\n  Negotiated Hold Time: 0s\n  Keepalive Interval:   0s\n"
        );
        let mut older = negotiated.clone();
        older.local_address = None;
        older.keepalive_interval_seconds = None;
        assert_eq!(
            render_negotiated_transport_details(&older),
            "  Local Address:        unknown\n  Negotiated Hold Time: 0s\n  Keepalive Interval:   unknown\n"
        );
        let (available, json) = negotiated_session_json(&state);
        assert_eq!(available, Some(true));
        let json = json.unwrap();
        assert_eq!(json.hold_time_seconds, Some(0));
        assert_eq!(json.four_octet_as, Some(false));
        assert_eq!(json.peer_route_refresh, Some(false));
        assert_eq!(json.peer_enhanced_route_refresh, Some(false));
        assert_eq!(json.peer_extended_message, Some(false));
        assert_eq!(json.outbound_max_message_bytes, Some(4096));
        assert!(json.notification_graceful_restart.is_none());
        assert!(json.graceful_restart.is_none());
        let rendered = render_negotiated_capability_details(negotiated);
        assert!(rendered.contains("Peer Route Refresh:   false\n"));
        assert!(rendered.contains("Peer Enhanced RR:     false\n"));
        assert!(rendered.contains("Peer Extended Msgs:   false\n"));
        assert!(rendered.contains("Outbound Max Message: 4096 bytes\n"));

        let negotiated = state.negotiated_session.as_mut().unwrap();
        negotiated.peer_route_refresh = Some(true);
        negotiated.peer_enhanced_route_refresh = Some(true);
        negotiated.peer_extended_message = Some(true);
        negotiated.outbound_max_message_bytes = Some(65_535);
        let json = negotiated_session_json(&state).1.unwrap();
        assert_eq!(json.peer_route_refresh, Some(true));
        assert_eq!(json.peer_enhanced_route_refresh, Some(true));
        assert_eq!(json.peer_extended_message, Some(true));
        assert_eq!(json.outbound_max_message_bytes, Some(65_535));
        let rendered =
            render_negotiated_capability_details(state.negotiated_session.as_ref().unwrap());
        assert!(rendered.contains("Peer Route Refresh:   true\n"));
        assert!(rendered.contains("Peer Enhanced RR:     true\n"));
        assert!(rendered.contains("Peer Extended Msgs:   true\n"));
        assert!(rendered.contains("Outbound Max Message: 65535 bytes\n"));

        let negotiated = state.negotiated_session.as_mut().unwrap();
        negotiated.peer_route_refresh = None;
        negotiated.peer_enhanced_route_refresh = None;
        negotiated.peer_extended_message = None;
        negotiated.outbound_max_message_bytes = None;
        let json = negotiated_session_json(&state).1.unwrap();
        assert_eq!(json.peer_route_refresh, None);
        assert_eq!(json.peer_enhanced_route_refresh, None);
        assert_eq!(json.peer_extended_message, None);
        assert_eq!(json.outbound_max_message_bytes, None);
        let rendered =
            render_negotiated_capability_details(state.negotiated_session.as_ref().unwrap());
        assert!(rendered.contains("Peer Route Refresh:   unknown\n"));
        assert!(rendered.contains("Peer Enhanced RR:     unknown\n"));
        assert!(rendered.contains("Peer Extended Msgs:   unknown\n"));
        assert!(rendered.contains("Outbound Max Message: unknown\n"));

        state.negotiated_session.as_mut().unwrap().graceful_restart =
            Some(crate::proto::NegotiatedGracefulRestartState {
                peer_families: vec!["ipv4_unicast".to_string()],
                peer_restart_time_seconds: Some(0),
                effective_retention_time_seconds: None,
            });
        state
            .negotiated_session
            .as_mut()
            .unwrap()
            .notification_graceful_restart = Some(false);
        let gr = state
            .negotiated_session
            .as_ref()
            .unwrap()
            .graceful_restart
            .as_ref();
        assert_eq!(
            graceful_restart_status_label(gr),
            "peer capable; disabled locally"
        );
        let json = negotiated_session_json(&state).1.unwrap();
        let json_gr = json.graceful_restart.unwrap();
        assert_eq!(json_gr.peer_restart_time_seconds, Some(0));
        assert_eq!(json_gr.effective_retention_time_seconds, None);
        assert_eq!(json.notification_graceful_restart, Some(false));
        let human = collapse_value_padding(render_neighbor_detail_human(&state).as_bytes());
        assert!(human.contains("Notification GR: false\n"), "{human}");

        state
            .negotiated_session
            .as_mut()
            .unwrap()
            .graceful_restart
            .as_mut()
            .unwrap()
            .effective_retention_time_seconds = Some(300);
        state
            .negotiated_session
            .as_mut()
            .unwrap()
            .notification_graceful_restart = Some(true);
        let gr = state
            .negotiated_session
            .as_ref()
            .unwrap()
            .graceful_restart
            .as_ref();
        assert_eq!(
            graceful_restart_status_label(gr),
            "peer capable; helper active"
        );
        assert_eq!(
            negotiated_session_json(&state)
                .1
                .unwrap()
                .graceful_restart
                .unwrap()
                .effective_retention_time_seconds,
            Some(300)
        );
        assert_eq!(
            negotiated_session_json(&state)
                .1
                .unwrap()
                .notification_graceful_restart,
            Some(true)
        );
    }

    /// A daemon that predates the field answers the probe as if it named the
    /// global neighbor, whether that one exists or not.
    #[tokio::test]
    async fn an_older_daemon_refuses_a_vrf() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let answer = async |error: Option<(tonic::Code, &str)>| {
            *server.state.neighbor_state_error.lock().await =
                error.map(|(code, text)| (code, text.to_string()));
            require_vrf_support(&connection).await
        };
        for old in [None, Some((tonic::Code::NotFound, "peer not found"))] {
            assert_eq!(
                answer(old).await.unwrap_err().to_string(),
                "VRF neighbors are not supported by this daemon"
            );
        }
        let probe = server.state.last_get_neighbor_state.lock().await.clone();
        assert_eq!(probe.unwrap().vrf.as_deref(), Some(""));
        let denied = answer(Some((tonic::Code::PermissionDenied, "no"))).await;
        assert!(denied.unwrap_err().to_string().contains("no"));
        answer(Some((tonic::Code::InvalidArgument, "vrf is empty")))
            .await
            .unwrap();

        // A daemon that never answers does not hold the command.
        let _held = server.state.neighbor_state_error.lock().await;
        tokio::time::pause();
        let probe = require_vrf_support(&connection);
        let ended = tokio::time::timeout(2 * crate::connection::READ_RPC_TIMEOUT, probe).await;
        assert!(ended.expect("the probe ends").is_err());
    }

    #[tokio::test]
    #[rustfmt::skip]
    async fn comparison_request_mapping_and_output_branch_are_exact() {
        use crate::proto::{UpdateGroupComparisonDifference as D,
            UpdateGroupComparisonMembership as M, UpdateGroupComparisonVerdict as V};
        use rustbgpd_api::proto::{GetNeighborStateRequest as ServerRequest, UpdateGroupComparison as P};
        let value = P {
            verdict: V::Separate.into(),
            primary_membership: M::AddPathSend.into(),
            comparison_membership: M::SlowPeer.into(),
            differences: vec![D::ExportPolicy.into(), D::SessionKind.into(), D::RouteReflectorClient.into(),
                D::LocalRole.into(), D::Rfc1997Mode.into(), D::NegotiatedFamilies.into(), D::LlgrFamilies.into()],
        };
        let server = spawn_mock_server(None).await;
        *server.state.neighbor_comparison.lock().await = Some(value);
        // The mock pins CLI scope splitting; daemon scope rejection is tested separately.
        let connection = connect(&server.addr, None).await.unwrap();
        let NeighborShow::Comparison(comparison) = query_neighbor(
            connection.clone(), "fe80::1%eth0", None, Some("fe80::2%eth1")).await.unwrap() else {
            panic!("comparison request selected neighbor detail output");
        };
        let request = server.state.last_get_neighbor_state.lock().await.clone().unwrap();
        assert_eq!(request, ServerRequest { vrf: None,  address: "fe80::1".into(), interface: "eth0".into(),
            compare_address: "fe80::2".into(), compare_interface: "eth1".into() });
        assert_eq!(comparison, JsonUpdateGroupComparison { primary_neighbor: "fe80::1%eth0".into(),
            comparison_neighbor: "fe80::2%eth1".into(), verdict: "separate".into(),
            primary_membership: "add_path_send".into(), comparison_membership: "slow_peer".into(),
            differences: "export_policy session_kind route_reflector_client local_role rfc1997_mode negotiated_families llgr_families"
                .split_whitespace().map(str::to_string).collect() });
        assert_eq!(render_update_group_comparison(&comparison),
            "Update Group Compare: fe80::1%eth0 vs fe80::2%eth1 — separate (add_path_send / slow_peer)\n\
             Differences:          export_policy, session_kind, route_reflector_client, local_role, rfc1997_mode, negotiated_families, llgr_families\n"
        );
        assert!(matches!(query_neighbor(connection, "192.0.2.1", None, None).await.unwrap(), NeighborShow::Detail(_)));
        *server.state.neighbor_comparison.lock().await = None;
        let error = query_neighbor(connect(&server.addr, None).await.unwrap(), "192.0.2.1", None, Some("192.0.2.2")).await.unwrap_err();
        assert_eq!(error.to_string(), "update-group comparison is not supported by this daemon");

        macro_rules! labels {
            ($mapper:expr; $($input:expr => $expected:literal),+ $(,)?) => {
                $(assert_eq!($mapper($input.into()), $expected);)+
            };
        }
        labels!(comparison_verdict_label; V::Unknown => "unknown", V::Private => "private", V::Shared => "shared", V::Separate => "separate", V::Unspecified => "unknown", i32::MAX => "unknown");
        labels!(comparison_membership_label; M::Unknown => "unknown", M::Grouped => "grouped", M::PolicyPeerContext => "policy_peer_context", M::AddPathSend => "add_path_send", M::PerClientBest => "per_client_best", M::OrrVantage => "orr_vantage", M::OrfInstalled => "orf_installed", M::SlowPeer => "slow_peer", M::ConditionalAdvertisement => "conditional_advertisement", M::SoleNeighbor => "sole_neighbor", M::Unspecified => "unknown", i32::MAX => "unknown");
        labels!(comparison_difference_label; D::ExportPolicy => "export_policy", D::SessionKind => "session_kind", D::RouteReflectorClient => "route_reflector_client", D::LocalRole => "local_role", D::Rfc1997Mode => "rfc1997_mode", D::NegotiatedFamilies => "negotiated_families", D::LlgrFamilies => "llgr_families", D::PerClientBest => "per_client_best", D::Unspecified => "unknown", i32::MAX => "unknown");
    }

    fn base_add_opts() -> AddNeighborOpts {
        AddNeighborOpts {
            asn: RemoteAsnArg::Number(65002),
            description: None,
            hold_time: None,
            min_hold_time: None,
            send_hold_time: None,
            max_prefixes: None,
            peer_group: None,
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            allow_own_as: None,
            as_override: None,
            remote_port: None,
            passive: None,
            connect_retry_time: None,
            max_prefix_restart_seconds: None,
            families: Vec::new(),
            required_families: Vec::new(),
            route_server_client: None,
            per_client_best: None,
            role: None,
            strict_role: None,
            add_path: None,
        }
    }

    #[test]
    fn neighbor_families_resolve_aliases_once() {
        let families = ["vpnv4", "l3vpn_ipv4_unicast", "evpn"].map(String::from);
        assert_eq!(
            normalize_neighbor_families(&families).unwrap(),
            ["l3vpn_ipv4_unicast", "l2vpn_evpn"]
        );
    }

    #[tokio::test]
    async fn add_always_sends_wrapper_only_with_a_present_empty_mask() {
        // Load-bearing: omitting the intent or its mask changes the captured
        // request and makes this red.
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        add(connection, "fe80::2%eth0", base_add_opts(), true, "")
            .await
            .unwrap();
        let request = server.state.last_add_neighbor.lock().await.clone().unwrap();
        let intent = request.intent.unwrap();
        assert_eq!(intent.override_mask.unwrap().paths, Vec::<String>::new());
        let config = intent.config.unwrap();
        assert_eq!(config.address, "fe80::2");
        assert_eq!(config.interface, "eth0");
        assert_eq!(config.remote_asn, 65002);
        assert!(config.families.is_empty());
        assert!(!config.route_server_client);
        assert!(!config.add_path_receive);
        assert_eq!(
            server
                .state
                .add_neighbor_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn add_masks_only_nonempty_families_and_exact_standalone_values() {
        // Load-bearing: selecting an empty family field, omitting a nonempty
        // one, or losing explicit false makes an exact assertion red.
        let mut families = base_add_opts();
        families.families = vec!["ipv4_unicast".into()];
        families.required_families = vec!["ipv4_unicast".into()];
        let intent = add_neighbor_request("10.0.0.2", families).intent.unwrap();
        assert_eq!(
            intent.override_mask.unwrap().paths,
            ["families", "required_families"]
        );

        for field in ["route_server_client", "per_client_best", "strict_role"] {
            for value in [false, true] {
                let mut opts = base_add_opts();
                match field {
                    "route_server_client" => opts.route_server_client = Some(value),
                    "per_client_best" => opts.per_client_best = Some(value),
                    "strict_role" => opts.strict_role = Some(value),
                    _ => unreachable!(),
                }
                let intent = add_neighbor_request("10.0.0.2", opts).intent.unwrap();
                assert_eq!(intent.override_mask.unwrap().paths, [field]);
                let config = intent.config.unwrap();
                let actual = match field {
                    "route_server_client" => config.route_server_client,
                    "per_client_best" => config.per_client_best,
                    "strict_role" => config.strict_role,
                    _ => unreachable!(),
                };
                assert_eq!(actual, value, "{field} did not preserve {value}");
            }
        }
    }

    /// Load-bearing human empty-state proof: removing the conditional range
    /// query leaves its counter at zero; treating zero ranges as dormant
    /// changes the exact first-deploy guidance.
    #[tokio::test]
    async fn empty_human_neighbor_list_distinguishes_zero_ranges() {
        let server = spawn_mock_server(None).await;
        let view = neighbor_list_view(connect(&server.addr, None).await.unwrap(), false)
            .await
            .unwrap();
        assert_eq!(
            server
                .state
                .list_dynamic_neighbors_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let NeighborListView::Empty(message) = view else {
            panic!("empty human result must render the empty-state message")
        };
        assert_eq!(
            message,
            "no neighbors configured — add one: rbgp neighbor <addr> add --remote-asn <asn>"
        );
    }

    /// Load-bearing dormant-range proof: deleting the range RPC or ignoring
    /// its result emits first-deploy guidance for an already configured
    /// dynamic-only daemon.
    #[tokio::test]
    async fn empty_human_neighbor_list_reports_dormant_dynamic_ranges() {
        let server = spawn_mock_server(None).await;
        *server.state.list_dynamic_neighbors_response.lock().await = vec![
            rustbgpd_api::proto::DynamicNeighborRange {
                prefix: "192.0.2.0/24".to_string(),
                peer_group: "edge".to_string(),
                remote_asn: 65002,
                description: String::new(),
            },
            rustbgpd_api::proto::DynamicNeighborRange {
                prefix: "198.51.100.0/24".to_string(),
                peer_group: "edge".to_string(),
                remote_asn: 65003,
                description: String::new(),
            },
        ];
        let view = neighbor_list_view(connect(&server.addr, None).await.unwrap(), false)
            .await
            .unwrap();
        assert_eq!(
            server
                .state
                .list_dynamic_neighbors_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let NeighborListView::Empty(message) = view else {
            panic!("dormant human result must render the empty-state message")
        };
        assert_eq!(
            message,
            "no active neighbors; 2 dynamic-neighbor acceptance ranges configured"
        );
    }

    /// Load-bearing degradation proof: restoring `?` on the range query makes
    /// the human read fail (exit 1, no output) while `-j` succeeds with `[]`.
    #[tokio::test]
    async fn empty_neighbor_list_survives_a_failed_range_query_in_both_modes() {
        let server = spawn_mock_server(None).await;
        *server.state.list_dynamic_neighbors_error.lock().await =
            Some((tonic::Code::Unavailable, "peer manager busy".to_string()));
        let view = neighbor_list_view(connect(&server.addr, None).await.unwrap(), false)
            .await
            .expect("human empty state must not fail on the range query");
        let NeighborListView::Empty(message) = view else {
            panic!("empty human result must render the empty-state message")
        };
        assert_eq!(
            message,
            "no active neighbors; dynamic-neighbor range count unavailable: peer manager busy"
        );
        let view = neighbor_list_view(connect(&server.addr, None).await.unwrap(), true)
            .await
            .expect("JSON read must succeed");
        assert!(matches!(view, NeighborListView::Json(ref out) if out.is_empty()));
        for json in [false, true] {
            list(
                connect(&server.addr, None).await.unwrap(),
                None,
                json,
                false,
                None,
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("json={json}: {error}"));
        }
    }

    /// Load-bearing JSON compatibility proof: moving the range query before
    /// JSON dispatch increments the counter, while any appended human context
    /// changes the pinned empty payload away from `[]`.
    #[tokio::test]
    async fn empty_json_neighbor_list_stays_exact_and_skips_range_rpc() {
        let server = spawn_mock_server(None).await;
        *server.state.list_dynamic_neighbors_response.lock().await =
            vec![rustbgpd_api::proto::DynamicNeighborRange {
                prefix: "192.0.2.0/24".to_string(),
                peer_group: "edge".to_string(),
                remote_asn: 65002,
                description: String::new(),
            }];
        let view = neighbor_list_view(connect(&server.addr, None).await.unwrap(), true)
            .await
            .unwrap();
        assert_eq!(
            server
                .state
                .list_dynamic_neighbors_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        let NeighborListView::Json(neighbors) = view else {
            panic!("JSON result must bypass human empty-state rendering")
        };
        let json = serde_json::to_string_pretty(&neighbors).expect("serialize");
        assert_eq!(json, "[]");
    }

    #[tokio::test]
    async fn neighbor_timeout_preserves_complete_rows_and_distinguishes_zero_from_null() {
        use rustbgpd_api::proto::{ListNeighborsResponse, NeighborRibStatus, NeighborState};
        let server = spawn_mock_server(None).await;
        let mut pages = server.state.list_neighbors_pages.lock().await;
        for (token, unavailable) in [("a", false), ("b", true), ("", true)] {
            let status = if unavailable {
                NeighborRibStatus::Timeout
            } else {
                NeighborRibStatus::Available
            };
            pages.push_back(ListNeighborsResponse {
                neighbors: vec![NeighborState {
                    prefixes_received: 17,
                    rib_status: status.into(),
                    prefixes_sent: (!unavailable).then_some(0),
                    gr_retention_available: Some(!unavailable),
                    ..Default::default()
                }],
                next_page_token: token.into(),
                total_count: 3,
                rib_status: status.into(),
            });
        }
        drop(pages);
        let NeighborListView::Json(rows) =
            neighbor_list_view(connect(&server.addr, None).await.unwrap(), true)
                .await
                .unwrap()
        else {
            panic!("expected JSON");
        };
        let rows = serde_json::to_value(rows).unwrap();
        assert_eq!(rows[0]["prefixes_sent"], 0);
        assert_eq!(rows[0]["rib_status"], "available");
        for i in [1, 2] {
            assert_eq!(rows[i]["rib_status"], "timeout");
            assert_eq!(rows[i]["gr_retention_available"], false);
            assert_eq!(rows[i]["prefixes_received"], 17);
            assert_eq!(rows[i].get("prefixes_sent"), Some(&serde_json::Value::Null));
        }
    }

    #[test]
    fn neighbor_detail_shows_legacy_zero_but_not_a_missing_rib_observation() {
        let mut state = crate::proto::NeighborState::default();
        assert_eq!(prefixes_sent_label(&state), "0");
        state.rib_status = crate::proto::NeighborRibStatus::Unavailable.into();
        let row = captured_neighbor_detail(&state);
        assert_eq!(row.get("prefixes_sent"), Some(&serde_json::Value::Null));
        assert_eq!(row["rib_status"], "unavailable");
        assert!(render_neighbor_detail_human(&state).contains("? (RIB: unavailable)"));
    }

    #[tokio::test]
    async fn empty_partial_suffix_warns_without_changing_the_complete_rows() {
        use rustbgpd_api::proto::{ListNeighborsResponse, NeighborState};
        let server = spawn_mock_server(None).await;
        server.state.list_neighbors_pages.lock().await.extend([
            ListNeighborsResponse {
                neighbors: vec![NeighborState {
                    prefixes_sent: Some(42),
                    ..Default::default()
                }],
                next_page_token: "retained".into(),
                total_count: 2,
                ..Default::default()
            },
            ListNeighborsResponse {
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout.into(),
                total_count: 1,
                ..Default::default()
            },
        ]);
        let mut warning = String::new();
        let NeighborListView::Json(rows) =
            read_neighbor_list(connect(&server.addr, None).await.unwrap(), true, |s| {
                warning.push_str(s)
            })
            .await
            .unwrap()
        else {
            panic!("expected JSON")
        };
        let rows = serde_json::to_value(rows).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["prefixes_sent"], 42);
        assert_eq!(rows[0]["rib_status"], "available");
        assert!(warning.contains("retention-only neighbors may be missing"));
    }

    #[tokio::test]
    async fn empty_partial_neighbor_list_does_not_claim_nothing_is_configured() {
        let server = spawn_mock_server(None).await;
        server.state.list_neighbors_pages.lock().await.push_back(
            rustbgpd_api::proto::ListNeighborsResponse {
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout.into(),
                ..Default::default()
            },
        );
        let NeighborListView::Empty(message) =
            neighbor_list_view(connect(&server.addr, None).await.unwrap(), false)
                .await
                .unwrap()
        else {
            panic!("expected empty result");
        };
        assert!(message.contains("retention unknown"));
    }

    /// Load-bearing mutation proof: replacing `slow_peer: n.slow_peer` with
    /// false, or removing either provenance projection, makes an exact
    /// assertion red. False slow state remains omitted.
    #[test]
    fn neighbor_list_json_preserves_slow_state_and_dynamic_provenance() {
        let mut state = crate::proto::NeighborState {
            config: Some(crate::proto::NeighborConfig {
                address: "10.0.0.2".to_string(),
                remote_asn: 65002,
                ..Default::default()
            }),
            slow_peer: true,
            is_dynamic: true,
            accepted_dynamic_range: Some(crate::proto::AcceptedDynamicNeighborRange {
                prefix: "10.0.0.0/24".to_string(),
                peer_group: "ix-members".to_string(),
            }),
            ..Default::default()
        };

        let value = serde_json::to_value(json_neighbor(&state)).expect("serialize neighbor");
        assert_eq!(value["slow_peer"], true);
        assert_eq!(value["is_dynamic"], true);
        assert_eq!(value["accepted_dynamic_range"]["prefix"], "10.0.0.0/24");
        assert_eq!(value["accepted_dynamic_range"]["peer_group"], "ix-members");

        state.slow_peer = false;
        state.is_dynamic = false;
        state.accepted_dynamic_range = None;
        let value = serde_json::to_value(json_neighbor(&state)).expect("serialize neighbor");
        assert!(value.get("slow_peer").is_none());
        assert_eq!(value["is_dynamic"], false);
        assert!(value.get("accepted_dynamic_range").is_none());
    }

    #[tokio::test]
    async fn softreset_sends_family_filter() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        softreset(
            connection,
            "10.0.0.2",
            None,
            Some("vpnv6".to_string()),
            true,
        )
        .await
        .unwrap();

        // The daemon accepts only the config label, so the alias is resolved here.
        let request = server.state.last_softreset.lock().await.clone().unwrap();
        assert_eq!(request.address, "10.0.0.2");
        assert_eq!(request.families, vec!["l3vpn_ipv6_unicast".to_string()]);
    }

    /// Load-bearing CLI proof: removing scoped-address splitting or dropping
    /// the operator's reason from the request makes this test red.
    #[tokio::test]
    async fn reset_sends_scoped_peer_and_reason() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        reset(
            connection,
            "fe80::2%eth1",
            None,
            Some("maintenance window".to_string()),
            true,
        )
        .await
        .unwrap();

        let request = server
            .state
            .last_reset_neighbor
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.address, "fe80::2");
        assert_eq!(request.interface, "eth1");
        assert_eq!(request.reason, "maintenance window");
    }

    /// Load-bearing CLI proof: removing scoped-address splitting, duplicating
    /// the RPC, or changing the exact human/JSON receipt makes this test red.
    #[tokio::test]
    async fn refresh_outbound_sends_scoped_peer_and_has_explicit_json_receipt() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        refresh_outbound(connection, "fe80::2%eth1", None, true)
            .await
            .unwrap();

        let request = server
            .state
            .last_refresh_outbound
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.address, "fe80::2");
        assert_eq!(request.interface, "eth1");
        assert_eq!(
            server
                .state
                .refresh_outbound_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one CLI invocation must issue exactly one RPC"
        );
        assert_eq!(
            refresh_outbound_message("fe80::2%eth1"),
            "Outbound refresh scheduled for fe80::2%eth1"
        );
        assert_eq!(
            refresh_outbound_json("fe80::2%eth1", true),
            serde_json::json!({
                "ok": true,
                "action": "refresh_outbound",
                "target": "fe80::2%eth1",
                "scheduled": true,
            })
        );
    }

    /// Removing the fail-closed `scheduled` check makes this test return
    /// success against a daemon that explicitly declined the operation.
    #[tokio::test]
    async fn refresh_outbound_rejects_unscheduled_response() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .refresh_outbound_declined
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        let error = refresh_outbound(connection, "192.0.2.1", None, false)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "daemon did not schedule the outbound refresh"
        );
    }
    /// Load-bearing CLI proof: removing scoped-address splitting, duplicating
    /// the RPC, or changing the exact human/JSON receipt makes this test red.
    #[tokio::test]
    async fn replay_outbound_sends_scoped_peer_and_has_explicit_json_receipt() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        replay_outbound(connection, "fe80::2%eth1", true)
            .await
            .unwrap();

        let request = server
            .state
            .last_replay_outbound
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.address, "fe80::2");
        assert_eq!(request.interface, "eth1");
        assert_eq!(
            server
                .state
                .replay_outbound_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one CLI invocation must issue exactly one RPC"
        );
        assert_eq!(
            replay_outbound_message("fe80::2%eth1"),
            "Outbound replay scheduled for fe80::2%eth1"
        );
        assert_eq!(
            replay_outbound_json("fe80::2%eth1", true),
            serde_json::json!({
                "ok": true,
                "action": "replay_outbound",
                "target": "fe80::2%eth1",
                "scheduled": true,
            })
        );
    }

    /// Removing the fail-closed `scheduled` check makes this test return
    /// success against a daemon that explicitly declined the operation.
    #[tokio::test]
    async fn replay_outbound_rejects_unscheduled_response() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .replay_outbound_declined
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();

        let error = replay_outbound(connection, "192.0.2.1", false)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "daemon did not schedule the outbound replay"
        );
    }
    #[tokio::test]
    async fn replay_outbound_does_not_fallback_when_old_server_is_unimplemented() {
        let server = spawn_mock_server(None).await;
        *server.state.replay_outbound_error.lock().await = Some((
            tonic::Code::Unimplemented,
            "unknown method ReplayOutbound".into(),
        ));
        let connection = connect(&server.addr, None).await.unwrap();
        let error = replay_outbound(connection, "192.0.2.1", true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unknown method ReplayOutbound"));
        assert_eq!(
            server
                .state
                .refresh_outbound_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "an older server must never silently schedule ordinary refresh"
        );
    }

    #[test]
    fn neighbor_json_emission_without_transport_fields() {
        let mut state = neighbor_projection_fixture();
        let negotiated = state.negotiated_session.as_mut().unwrap();
        negotiated.local_address = None;
        negotiated.keepalive_interval_seconds = None;
        begin_neighbor_show_capture();
        emit_neighbor_detail_json(
            &json_neighbor_detail(&state),
            state.negotiated_session.as_ref(),
        )
        .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&take_neighbor_show_capture()).unwrap();
        assert!(value["negotiated_session"].get("local_address").is_none());
        assert!(
            value["negotiated_session"]
                .get("keepalive_interval_seconds")
                .is_none()
        );
        emit_neighbor_detail_json(
            &json_neighbor_detail(&state),
            state.negotiated_session.as_ref(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn refresh_and_replay_outbound_human_receipts() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        refresh_outbound(connection, "192.0.2.1", None, false)
            .await
            .unwrap();
        let captured = server
            .state
            .last_refresh_outbound
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(captured.address, "192.0.2.1");

        let connection = connect(&server.addr, None).await.unwrap();
        replay_outbound(connection, "192.0.2.1", false)
            .await
            .unwrap();
        let captured = server
            .state
            .last_replay_outbound
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(captured.address, "192.0.2.1");
    }

    #[tokio::test]
    async fn states_returns_empty_and_detail() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        assert!(states(connection, None).await.unwrap().is_empty());
        let connection = connect(&server.addr, None).await.unwrap();
        let rows = states(connection, Some("192.0.2.1")).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].config.as_ref().unwrap().address, "10.0.0.2");
    }

    #[test]
    fn neighbor_detail_shows_local_address_only_when_configured() {
        let mut state = neighbor_projection_fixture();
        // Unset: omitted from both JSON detail and top-level human output.
        let unset_json = captured_neighbor_detail(&state);
        assert!(unset_json.get("local_address").is_none());

        state.config.as_mut().unwrap().local_address = Some("10.255.0.1".to_string());
        let set_json = captured_neighbor_detail(&state);
        assert_eq!(set_json["local_address"], "10.255.0.1");
        let human = render_neighbor_detail_human(&state);
        assert!(
            human.contains("Local Address:") && human.contains("10.255.0.1"),
            "expected Local Address row in human detail:\n{human}"
        );

        let mut opts = base_add_opts();
        opts.local_address = Some("10.255.0.1".to_string());
        let req = add_neighbor_request("10.255.0.3", opts);
        assert_eq!(
            req.intent.unwrap().config.unwrap().local_address.as_deref(),
            Some("10.255.0.1")
        );
    }

    #[tokio::test]
    async fn neighbor_list_filters_by_state_and_peer_group() {
        let server = spawn_mock_server(None).await;
        let peer = |address: &str, group: &str, state: crate::proto::SessionState, stale: bool| {
            use prost::Message as _;
            let mut state_value = neighbor_projection_fixture();
            state_value.state = state as i32;
            state_value.stale = stale;
            let config = state_value.config.as_mut().unwrap();
            config.address = address.to_string();
            config.interface.clear();
            config.peer_group = group.to_string();
            rustbgpd_api::proto::NeighborState::decode(state_value.encode_to_vec().as_slice())
                .unwrap()
        };
        *server.state.list_neighbors_response.lock().await = vec![
            peer(
                "10.0.0.1",
                "group-a",
                crate::proto::SessionState::Established,
                false,
            ),
            peer(
                "10.0.0.2",
                "group-b",
                crate::proto::SessionState::Idle,
                false,
            ),
            peer(
                "10.0.0.3",
                "group-a",
                crate::proto::SessionState::Idle,
                false,
            ),
            // A stale Established placeholder is not an established session.
            peer(
                "10.0.0.4",
                "group-b",
                crate::proto::SessionState::Established,
                true,
            ),
        ];

        let view = neighbor_list_view_filtered(
            connect(&server.addr, None).await.unwrap(),
            false,
            Some(NeighborStateFilter::NotEstablished),
            None,
        )
        .await
        .unwrap();
        let NeighborListView::Table(rows) = view else {
            panic!("expected table view");
        };
        assert_eq!(
            rows.len(),
            3,
            "stale Established placeholder stays out of Established"
        );

        let view = neighbor_list_view_filtered(
            connect(&server.addr, None).await.unwrap(),
            false,
            Some(NeighborStateFilter::Established),
            None,
        )
        .await
        .unwrap();
        let NeighborListView::Table(rows) = view else {
            panic!("expected table view");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].config.as_ref().unwrap().address, "10.0.0.1");

        // The table prints `Stale` for a stale Idle row, so `idle` skips it.
        let mut stale_idle = neighbor_projection_fixture();
        stale_idle.state = crate::proto::SessionState::Idle as i32;
        assert!(NeighborStateFilter::Idle.matches(&stale_idle));
        stale_idle.stale = true;
        assert!(!NeighborStateFilter::Idle.matches(&stale_idle));
        assert!(NeighborStateFilter::NotEstablished.matches(&stale_idle));

        let view = neighbor_list_view_filtered(
            connect(&server.addr, None).await.unwrap(),
            false,
            Some(NeighborStateFilter::Idle),
            Some("group-a"),
        )
        .await
        .unwrap();
        let NeighborListView::Table(rows) = view else {
            panic!("expected table view");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].config.as_ref().unwrap().address, "10.0.0.3");

        let view = neighbor_list_view_filtered(
            connect(&server.addr, None).await.unwrap(),
            true,
            Some(NeighborStateFilter::NotEstablished),
            Some("group-a"),
        )
        .await
        .unwrap();
        let NeighborListView::Json(rows) = view else {
            panic!("expected JSON view");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].address, "10.0.0.3");

        let view = neighbor_list_view_filtered(
            connect(&server.addr, None).await.unwrap(),
            false,
            Some(NeighborStateFilter::Idle),
            Some("absent-group"),
        )
        .await
        .unwrap();
        let NeighborListView::Empty(message) = &view else {
            panic!("expected empty filtered view");
        };
        assert_eq!(message, "no neighbors match the filter");
        // The VRF can still have neighbors that the filter left out.
        let NeighborListView::Empty(message) = view.in_vrf(Some("blue")) else {
            panic!("expected empty filtered view");
        };
        assert_eq!(message, "no matching neighbors in VRF blue");
    }

    #[test]
    fn json_neighbor_keeps_a_long_description() {
        let mut state = neighbor_projection_fixture();
        let long = "y".repeat(60);
        state.config.as_mut().unwrap().description = long.clone();
        let json = serde_json::to_value(json_neighbor(&state)).unwrap();
        assert_eq!(json["description"], long);
    }
}
