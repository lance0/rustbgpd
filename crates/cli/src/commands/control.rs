use crate::connection::{
    Connection, MRT_DUMP_RPC_TIMEOUT, MUTATION_RPC_TIMEOUT, mutation_budget, mutation_rpc,
    no_outcome, read_rpc, rpc_with_timeout,
};
use crate::error::CliError;
use crate::output::{self, JsonHealth, outln};
use crate::proto::control_service_client::ControlServiceClient;
use crate::proto::{
    CheckLivenessRequest, HealthRequest, MetricsRequest, PrepareRestartRequest,
    PrepareRestartResponse, PreparedRestartNeighbor, ShutdownRequest, TriggerMrtDumpRequest,
};
use std::collections::BTreeMap;

/// The daemon-gate reason (`DAEMON_SHUTTING_DOWN`,
/// `RUNTIME_CONFIG_RECOVERY_FENCE`, ...) of a `GetHealth` `UNAVAILABLE`:
/// the `google.rpc.ErrorInfo` reason in the `rustbgpd` domain. `None` for a
/// probe deadline miss or any other status. A gate fault lasts until the
/// daemon exits, so a caller should not retry it.
pub(crate) fn health_gate_reason(status: &tonic::Status) -> Option<String> {
    crate::error::error_info_reason(status, tonic::Code::Unavailable)
}

/// `rbgp health` error for a `GetHealth` status: a daemon-gate fault names
/// its reason instead of reading as a temporary miss.
fn health_error(status: tonic::Status) -> CliError {
    match health_gate_reason(&status) {
        Some(reason) => CliError::Rpc(format!("daemon not ready ({reason}): {}", status.message())),
        None => status.into(),
    }
}

/// Sum a complete, unique, valid IPv4 + IPv6 RPKI VRP gauge snapshot.
/// `Some(0)` distinguishes a synchronized empty table from an unusable snapshot.
pub(crate) fn rpki_vrp_count_sum(prometheus_text: &str) -> Option<u64> {
    const NAME: &str = "bgp_rpki_vrps";

    let mut by_family = [None, None];
    for line in prometheus_text.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix(NAME) else {
            continue;
        };
        let family = if let Some(value) = rest.strip_prefix(r#"{afi="ipv4"}"#) {
            Some((0, value))
        } else if let Some(value) = rest.strip_prefix(r#"{afi="ipv6"}"#) {
            Some((1, value))
        } else if rest.is_empty()
            || rest.starts_with('{')
            || rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
        {
            return None;
        } else {
            continue;
        };
        let (index, value_text) = family?;
        if by_family[index].is_some()
            || !value_text
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_whitespace)
        {
            return None;
        };
        let mut fields = value_text.split_ascii_whitespace();
        let value = fields.next()?.parse::<u64>().ok()?;
        if fields.next().is_some() {
            return None;
        }
        by_family[index] = Some(value);
    }
    by_family[0]?.checked_add(by_family[1]?)
}

#[path = "../../../../src/rpki_address.rs"]
mod rpki_address;

/// Normalize and validate a cache identity from an RPKI metric label without
/// DNS. Numeric endpoints become canonical `SocketAddr` text so equivalent
/// spellings collide; a DNS `host:port` keeps its exact configured text.
pub(crate) fn rpki_cache_label_key(label: &str) -> Option<String> {
    use rpki_address::RpkiCacheAddress;
    Some(match rpki_address::parse_rpki_cache_address(label).ok()? {
        RpkiCacheAddress::Numeric(addr) => addr.to_string(),
        RpkiCacheAddress::Named(text) => text.to_owned(),
    })
}

/// Parse the exact per-cache retained End-of-Data readiness gauge family.
/// Any malformed exact-name row invalidates the snapshot; similarly-prefixed
/// metric families are unrelated and ignored.
pub(crate) fn rpki_cache_end_of_data_readiness(
    prometheus_text: &str,
) -> Option<BTreeMap<String, bool>> {
    rpki_cache_flags(prometheus_text, "bgp_rpki_cache_end_of_data_ready")
}

pub(crate) fn rpki_cache_flags(
    prometheus_text: &str,
    name: &str,
) -> Option<BTreeMap<String, bool>> {
    rpki_cache_samples(prometheus_text, name, |value| match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    })
}

pub(crate) fn rpki_cache_samples<T>(
    prometheus_text: &str,
    name: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Option<BTreeMap<String, T>> {
    let mut samples = BTreeMap::new();

    for line in prometheus_text.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix(name) else {
            continue;
        };
        if !rest.starts_with('{') {
            if rest.is_empty() || rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace) {
                return None;
            }
            continue;
        }
        let labels_and_value = rest.strip_prefix(r#"{cache=""#)?;
        let (cache, value_text) = labels_and_value.split_once(r#""}"#)?;
        if cache.is_empty()
            || !value_text
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_whitespace)
        {
            return None;
        }
        let cache = rpki_cache_label_key(cache)?;
        let mut fields = value_text.split_ascii_whitespace();
        let value = parse(fields.next()?)?;
        if fields.next().is_some() || samples.insert(cache, value).is_some() {
            return None;
        }
    }
    Some(samples)
}

/// Parse the exact per-cache routed RPKI record-limit refusal counter family.
/// Any malformed exact-name row invalidates the snapshot; similarly-prefixed
/// metric families are unrelated and ignored.
pub(crate) fn rpki_rtr_record_limit_refusals(
    prometheus_text: &str,
) -> Option<BTreeMap<String, BTreeMap<&'static str, u64>>> {
    rpki_cache_values(
        prometheus_text,
        "bgp_rpki_rtr_record_limit_refusals_total",
        "limit",
        &["per_cache", "total"],
    )
}

/// Sum complete contributions only. A missing family is not a zero count.
pub(crate) fn rpki_cache_record_totals(text: &str) -> Option<BTreeMap<String, u128>> {
    let kinds = ["ipv4", "ipv6", "aspa"];
    rpki_cache_values(text, "bgp_rpki_cache_records", "kind", &kinds)?
        .into_iter()
        .map(|(addr, counts)| {
            (counts.len() == kinds.len())
                .then(|| (addr, counts.into_values().map(u128::from).sum()))
        })
        .collect()
}

fn rpki_cache_values(
    prometheus_text: &str,
    name: &str,
    label: &str,
    allowed: &[&'static str],
) -> Option<BTreeMap<String, BTreeMap<&'static str, u64>>> {
    let mut samples: BTreeMap<String, BTreeMap<&'static str, u64>> = BTreeMap::new();

    for line in prometheus_text.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix(name) else {
            continue;
        };
        if !rest.starts_with('{') {
            if rest.is_empty() || rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace) {
                return None;
            }
            continue;
        }
        let (labels_text, value_text) = rest.strip_prefix('{')?.split_once('}')?;
        if !value_text
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_whitespace)
        {
            return None;
        }
        let mut cache = None;
        let mut category = None;
        for field in labels_text.split(',') {
            let (key, value) = field.split_once('=')?;
            let value = value.strip_prefix('"')?.strip_suffix('"')?;
            match key {
                "cache" => {
                    if cache.replace(rpki_cache_label_key(value)?).is_some() {
                        return None;
                    }
                }
                key if key == label => {
                    let known = allowed.iter().copied().find(|&s| s == value)?;
                    if category.replace(known).is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        let (cache, category) = (cache?, category?);
        let mut fields = value_text.split_ascii_whitespace();
        let value = fields.next()?.parse::<u64>().ok()?;
        if fields.next().is_some() {
            return None;
        }
        if samples
            .entry(cache)
            .or_default()
            .insert(category, value)
            .is_some()
        {
            return None;
        }
    }
    Some(samples)
}

pub(super) fn vrf_routes(resp: &crate::proto::HealthResponse) -> BTreeMap<String, Option<u64>> {
    resp.vrf_routes
        .iter()
        .map(|row| (row.name.clone(), row.total_routes))
        .collect()
}

pub(super) fn vrf_count(row: &crate::proto::VrfRouteCount) -> String {
    row.total_routes
        .map_or_else(|| "unavailable".into(), |count| count.to_string())
}

fn json_health(resp: &crate::proto::HealthResponse) -> JsonHealth {
    JsonHealth {
        healthy: resp.healthy,
        uptime_seconds: resp.uptime_seconds,
        active_peers: resp.active_peers,
        total_routes: resp.total_routes,
        vrf_routes: vrf_routes(resp),
        daemon_version: (!resp.daemon_version.is_empty()).then(|| resp.daemon_version.clone()),
        fib_tables_error: (!resp.fib_tables_error.is_empty())
            .then(|| resp.fib_tables_error.clone()),
    }
}

pub async fn health(connection: Connection, json: bool, liveness: bool) -> Result<(), CliError> {
    let mut client =
        ControlServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    if liveness {
        read_rpc(
            "CheckLiveness",
            client.check_liveness(CheckLivenessRequest {}),
        )
        .await?;
        if json {
            output::print_json_pretty(&serde_json::json!({"alive": true}))?;
        } else {
            outln!("alive")?;
        }
        return Ok(());
    }
    let resp = read_rpc("GetHealth", client.get_health(HealthRequest {}))
        .await
        .map_err(health_error)?
        .into_inner();

    if json {
        let out = json_health(&resp);
        output::print_json_pretty(&out)?;
    } else {
        // `active_peers` counts configured peers whose session reports
        // Established.
        outln!(
            "Status:            {}",
            output::colored_health(resp.healthy)
        )?;
        outln!(
            "Uptime:            {}",
            output::format_duration(resp.uptime_seconds)
        )?;
        outln!("Established peers: {}", resp.active_peers)?;
        outln!("Routes (global):   {}", resp.total_routes)?;
        for row in &resp.vrf_routes {
            outln!("Routes (VRF {}): {}", row.name, vrf_count(row))?;
        }
        // The running process, which can differ from the binary on disk
        // after a package upgrade without a restart.
        if !resp.daemon_version.is_empty() {
            outln!("Version:           {}", resp.daemon_version)?;
        }
        if !resp.fib_tables_error.is_empty() {
            outln!("Kernel tables:     not working: {}", resp.fib_tables_error)?;
        }
    }
    Ok(())
}

pub async fn metrics(connection: Connection) -> Result<(), CliError> {
    let mut client = connection.control_listing_client();
    let resp = read_rpc("GetMetrics", client.get_metrics(MetricsRequest {}))
        .await?
        .into_inner();
    output::print_text(&resp.prometheus_text)?;
    Ok(())
}

pub async fn shutdown(
    connection: Connection,
    reason: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        ControlServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "Shutdown",
        MUTATION_RPC_TIMEOUT,
        "the daemon log or its service status",
        client.shutdown(ShutdownRequest {
            reason: reason.unwrap_or_default(),
        }),
    )
    .await?;
    output::print_result(json, "shutdown", "", "Shutdown requested")
}

pub async fn prepare_restart(
    connection: Connection,
    cancel: bool,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    let mut client = connection.control_listing_client();
    let mut prepared = mutation_rpc(
        "PrepareRestart",
        MUTATION_RPC_TIMEOUT,
        "the daemon log",
        client.prepare_restart(PrepareRestartRequest { cancel }),
    )
    .await?
    .into_inner();
    for neighbor in &mut prepared.neighbors {
        crate::commands::neighbor::scope_address(&mut neighbor.address, &neighbor.interface);
        neighbor.address =
            crate::commands::neighbor::target_label(&neighbor.address, neighbor.vrf.as_deref());
    }
    if json {
        return output::print_json_pretty(&prepared_restart_json(&prepared));
    }
    for line in prepared_restart_lines(&prepared, connection_options) {
        outln!("{line}")?;
    }
    Ok(())
}

fn prepared_restart_json(prepared: &PrepareRestartResponse) -> serde_json::Value {
    let neighbors: Vec<_> = prepared
        .neighbors
        .iter()
        .map(|neighbor| {
            serde_json::json!({
                "address": neighbor.address,
                "without_notification": neighbor.without_notification,
                "keeps_routes_seconds": neighbor.keeps_routes_seconds,
                "reason": neighbor.reason,
                "is_dynamic": neighbor.is_dynamic,
                "kernel_routes": neighbor.kernel_routes,
            })
        })
        .collect();
    serde_json::json!({
        "prepared": prepared.valid_seconds != 0,
        "valid_seconds": prepared.valid_seconds,
        "neighbors": neighbors,
    })
}

/// The daemon's reasons for a neighbor with plain graceful restart that also
/// matter to one that keeps the routes.
const DYNAMIC_NEIGHBOR: &str = "dynamic neighbor";
const KERNEL_ROUTES: &str = "routes installed in the kernel";

/// The neighbor goes on sending traffic here while nothing forwards it.
fn loses_traffic(neighbor: &PreparedRestartNeighbor) -> bool {
    neighbor.kernel_routes == Some(true) && neighbor.keeps_routes_seconds > 0
}

fn prepared_restart_lines(
    prepared: &PrepareRestartResponse,
    connection_options: &str,
) -> Vec<String> {
    if prepared.valid_seconds == 0 {
        return vec!["No restart is prepared. The next stop is an ordinary one.".to_owned()];
    }
    let mut lines = vec![
        format!(
            "Restart prepared. On the daemon's host, stop it with SIGTERM/SIGINT, for example with `systemctl restart rustbgpd`, within {}. This is not the time neighbors keep routes.",
            output::format_duration(prepared.valid_seconds.into())
        ),
        format!(
            "`rbgp shutdown` does not use this preparation. `rbgp{connection_options} prepare-restart --cancel` cancels it."
        ),
        String::new(),
        format!("{:<40} {:<13} Reason", "Neighbor", "Keeps routes"),
        "-".repeat(80),
    ];
    for neighbor in &prepared.neighbors {
        let keeps = match neighbor.keeps_routes_seconds {
            0 => "no".to_owned(),
            seconds => output::format_duration(seconds),
        };
        // The daemon gives one reason, and other ones can come first.
        let mut reason = neighbor.reason.clone();
        if loses_traffic(neighbor) {
            reason = format!("{reason}, {KERNEL_ROUTES}");
        }
        if neighbor.is_dynamic == Some(true) && neighbor.reason != DYNAMIC_NEIGHBOR {
            reason = format!("{reason}, {DYNAMIC_NEIGHBOR}");
        }
        lines.push(format!("{:<40} {keeps:<13} {reason}", neighbor.address));
    }
    let keeps = prepared.neighbors.iter().map(|n| n.keeps_routes_seconds);
    if let Some(shortest) = keeps.filter(|seconds| *seconds > 0).min() {
        lines.push(String::new());
        lines.push(format!(
            "After the stop, the daemon and its sessions must be back within {} at most, or the first neighbor removes its routes.",
            output::format_duration(shortest)
        ));
        lines.push(
            "A neighbor's own limits can be shorter, and it may not keep every address family."
                .to_owned(),
        );
    } else if !prepared.neighbors.is_empty() {
        lines.push(String::new());
        lines.push(
            "No neighbor keeps routes through the stop: move the traffic away first, or check that the neighbors have the routes from another router or reflector."
                .to_owned(),
        );
    }
    if prepared.neighbors.iter().any(loses_traffic) {
        lines.push(
            "Only the routes of fib_tables stay in the kernel, and they do not follow changes: move the traffic of these neighbors away first, or it can be lost until the daemon is back."
                .to_owned(),
        );
    }
    if prepared.neighbors.iter().any(|n| n.kernel_routes.is_none()) {
        lines.push(
            "This daemon does not report whether routes installed in the kernel go away at the stop."
                .to_owned(),
        );
    }
    if prepared
        .neighbors
        .iter()
        .any(|n| n.is_dynamic == Some(true))
    {
        lines.push(
            "The daemon cannot connect to a dynamic neighbor: allow time until it connects again."
                .to_owned(),
        );
    }
    lines
}

/// Caller disconnection cancels a dump before publication; a file that has
/// already been published remains available for the operator to verify.
fn mrt_dump_no_outcome(status: tonic::Status) -> tonic::Status {
    let Some((code, cause)) = no_outcome(&status) else {
        return status;
    };
    tonic::Status::new(
        code,
        format!(
            "{cause}; disconnecting requests cancellation of an unfinished dump; a file \
             already published is preserved; check for a new file in the \
             `[mrt] output_dir` directory"
        ),
    )
}

pub async fn mrt_dump(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        ControlServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let resp = rpc_with_timeout(
        "TriggerMrtDump",
        mutation_budget(MRT_DUMP_RPC_TIMEOUT),
        client.trigger_mrt_dump(TriggerMrtDumpRequest {}),
    )
    .await
    .map_err(mrt_dump_no_outcome)?
    .into_inner();

    if json {
        output::print_json_line(&serde_json::json!({ "file_path": resp.file_path }))?;
    } else {
        outln!("MRT dump written: {}", resp.file_path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::connection::connect;
    use crate::test_support::{spawn_mock_server, spawn_mock_uds_server};

    #[test]
    fn health_json_projection_covers_curated_response() {
        let state = crate::proto::HealthResponse {
            healthy: false,
            uptime_seconds: u64::MAX,
            active_peers: 17,
            total_routes: 19,
            vrf_routes: vec![
                crate::proto::VrfRouteCount {
                    name: "blue".into(),
                    total_routes: Some(0),
                },
                crate::proto::VrfRouteCount {
                    name: "red".into(),
                    total_routes: None,
                },
            ],
            daemon_version: "test-version".into(),
            fib_tables_error: "no CAP_NET_ADMIN".into(),
        };
        assert_eq!(
            serde_json::to_value(json_health(&state)).unwrap(),
            serde_json::json!({
                "healthy": false, "uptime_seconds": u64::MAX, "active_peers": 17, "total_routes": 19,
                "vrf_routes": { "blue": 0, "red": null },
                "daemon_version": "test-version", "fib_tables_error": "no CAP_NET_ADMIN"
            })
        );
    }

    #[tokio::test]
    async fn health_calls_rpc_on_token_protected_server() {
        let server = spawn_mock_server(Some("secret")).await;
        let token_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token_file.path(), "secret\n").unwrap();
        let connection = connect(&server.addr, Some(token_file.path().to_str().unwrap()))
            .await
            .unwrap();

        health(connection, true, false).await.unwrap();

        assert_eq!(server.state.health_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn health_calls_rpc_over_uds() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("rustbgpd.sock");
        let server = spawn_mock_uds_server(&socket_path, None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        health(connection, true, false).await.unwrap();

        assert_eq!(server.state.health_calls.load(Ordering::SeqCst), 1);
    }

    /// A daemon-gate fault names its machine-readable reason instead of
    /// reading as a temporary miss; any other `UNAVAILABLE` keeps the
    /// shared mapping.
    #[tokio::test]
    async fn health_names_the_daemon_gate_reason() {
        let server = spawn_mock_server(None).await;
        *server.state.health_gate_reason.lock().await = Some("DAEMON_SHUTTING_DOWN");
        let connection = connect(&server.addr, None).await.unwrap();

        let error = health(connection, true, false).await.unwrap_err();

        assert_eq!(
            error.to_string(),
            "daemon not ready (DAEMON_SHUTTING_DOWN): daemon is shutting down"
        );
        assert_eq!(server.state.health_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            health_gate_reason(&tonic::Status::unavailable("RIB manager probe timed out")),
            None
        );
    }

    #[test]
    fn prepared_restart_output_names_each_neighbor() {
        let neighbor = |address: &str, silent, seconds, reason: &str| PreparedRestartNeighbor {
            address: address.to_owned(),
            interface: String::new(),
            without_notification: silent,
            keeps_routes_seconds: seconds,
            reason: reason.to_owned(),
            is_dynamic: Some(address.starts_with("198.51.100.")),
            kernel_routes: Some(["192.0.2.6", "192.0.2.7"].contains(&address)),
            vrf: None,
        };
        let mut prepared = PrepareRestartResponse {
            valid_seconds: 300,
            neighbors: vec![
                neighbor("192.0.2.1", true, 120, "graceful restart"),
                neighbor("192.0.2.2", false, 0, "no graceful restart"),
                neighbor("192.0.2.3", false, 40, "notification graceful restart"),
                neighbor("198.51.100.4", false, 60, "notification graceful restart"),
                neighbor("198.51.100.5", false, 0, "dynamic neighbor"),
                neighbor("192.0.2.6", false, 60, "notification graceful restart"),
                neighbor("192.0.2.7", false, 0, "routes installed in the kernel"),
            ],
        };
        assert_eq!(
            prepared_restart_lines(&prepared, " -s host:1"),
            [
                "Restart prepared. On the daemon's host, stop it with SIGTERM/SIGINT, for example with `systemctl restart rustbgpd`, within 00:05:00. This is not the time neighbors keep routes.",
                "`rbgp shutdown` does not use this preparation. `rbgp -s host:1 prepare-restart --cancel` cancels it.",
                "",
                "Neighbor                                 Keeps routes  Reason",
                "--------------------------------------------------------------------------------",
                "192.0.2.1                                00:02:00      graceful restart",
                "192.0.2.2                                no            no graceful restart",
                "192.0.2.3                                00:00:40      notification graceful restart",
                "198.51.100.4                             00:01:00      notification graceful restart, dynamic neighbor",
                "198.51.100.5                             no            dynamic neighbor",
                "192.0.2.6                                00:01:00      notification graceful restart, routes installed in the kernel",
                "192.0.2.7                                no            routes installed in the kernel",
                "",
                "After the stop, the daemon and its sessions must be back within 00:00:40 at most, or the first neighbor removes its routes.",
                "A neighbor's own limits can be shorter, and it may not keep every address family.",
                "Only the routes of fib_tables stay in the kernel, and they do not follow changes: move the traffic of these neighbors away first, or it can be lost until the daemon is back.",
                "The daemon cannot connect to a dynamic neighbor: allow time until it connects again.",
            ]
        );
        assert_eq!(
            prepared_restart_json(&prepared),
            serde_json::json!({
                "prepared": true,
                "valid_seconds": 300,
                "neighbors": [
                    {"address": "192.0.2.1", "without_notification": true,
                     "keeps_routes_seconds": 120, "reason": "graceful restart",
                     "is_dynamic": false, "kernel_routes": false},
                    {"address": "192.0.2.2", "without_notification": false,
                     "keeps_routes_seconds": 0, "reason": "no graceful restart",
                     "is_dynamic": false, "kernel_routes": false},
                    {"address": "192.0.2.3", "without_notification": false,
                     "keeps_routes_seconds": 40, "reason": "notification graceful restart",
                     "is_dynamic": false, "kernel_routes": false},
                    {"address": "198.51.100.4", "without_notification": false,
                     "keeps_routes_seconds": 60, "reason": "notification graceful restart",
                     "is_dynamic": true, "kernel_routes": false},
                    {"address": "198.51.100.5", "without_notification": false,
                     "keeps_routes_seconds": 0, "reason": "dynamic neighbor",
                     "is_dynamic": true, "kernel_routes": false},
                    {"address": "192.0.2.6", "without_notification": false,
                     "keeps_routes_seconds": 60, "reason": "notification graceful restart",
                     "is_dynamic": false, "kernel_routes": true},
                    {"address": "192.0.2.7", "without_notification": false,
                     "keeps_routes_seconds": 0, "reason": "routes installed in the kernel",
                     "is_dynamic": false, "kernel_routes": true},
                ],
            })
        );
        // No neighbor keeps routes, so there is no time to be back in; the
        // last line says what to do instead.
        prepared
            .neighbors
            .retain(|neighbor| neighbor.address == "192.0.2.2");
        assert_eq!(
            prepared_restart_lines(&prepared, "")[5..],
            [
                "192.0.2.2                                no            no graceful restart",
                "",
                "No neighbor keeps routes through the stop: move the traffic away first, or check that the neighbors have the routes from another router or reflector.",
            ]
        );
        prepared.neighbors.clear();
        assert_eq!(prepared_restart_lines(&prepared, "").len(), 5);
        let canceled = PrepareRestartResponse::default();
        assert_eq!(
            prepared_restart_lines(&canceled, ""),
            ["No restart is prepared. The next stop is an ordinary one."]
        );
        assert_eq!(prepared_restart_json(&canceled)["prepared"], false);
    }

    #[test]
    fn prepared_restart_reports_unreported_fields_as_unknown() {
        let prepared = PrepareRestartResponse {
            valid_seconds: 300,
            neighbors: vec![PreparedRestartNeighbor {
                address: "192.0.2.1".to_owned(),
                interface: String::new(),
                without_notification: true,
                keeps_routes_seconds: 120,
                reason: "graceful restart".to_owned(),
                is_dynamic: None,
                kernel_routes: None,
                vrf: None,
            }],
        };
        let lines = prepared_restart_lines(&prepared, "");
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.as_str()
                    == "This daemon does not report whether routes installed in the kernel go away at the stop.")
                .count(),
            1
        );
        let json = prepared_restart_json(&prepared);
        assert_eq!(json["neighbors"][0]["is_dynamic"], serde_json::Value::Null);
        assert_eq!(
            json["neighbors"][0]["kernel_routes"],
            serde_json::Value::Null
        );
    }

    #[tokio::test]
    async fn prepare_restart_fails_when_the_daemon_refuses() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let error = prepare_restart(connection, false, false, "")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("the last start is not finished"),
            "{error}"
        );
        let connection = connect(&server.addr, None).await.unwrap();
        prepare_restart(connection, true, true, "").await.unwrap();
    }

    #[tokio::test]
    async fn liveness_calls_only_liveness_rpc_over_uds() {
        let dir = tempfile::tempdir().unwrap();
        let server = spawn_mock_uds_server(&dir.path().join("grpc.sock"), None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        health(connection, true, true).await.unwrap();
        assert_eq!(server.state.liveness_calls.load(Ordering::SeqCst), 1);
        assert_eq!(server.state.health_calls.load(Ordering::SeqCst), 0);
    }

    /// Red proof: the old unprefixed, single-sample parser fails this aggregate.
    #[test]
    fn rpki_vrp_count_sums_only_valid_exact_name_samples() {
        let production = r#"
# HELP bgp_rpki_vrps Number of RPKI VRP entries by address family
# TYPE bgp_rpki_vrps gauge
bgp_rpki_vrps{afi="ipv4"} 120
bgp_rpki_vrps{afi="ipv6"} 30
bgp_rpki_vrps_total{afi="ipv4"} 9000
unrelated_metric 7
"#;
        assert_eq!(rpki_vrp_count_sum(production), Some(150));
        assert_eq!(
            rpki_vrp_count_sum("bgp_rpki_vrpsing 9\nbgp_rpki_vrps_extra{afi=\"ipv4\"} 8"),
            None
        );
        assert_eq!(
            rpki_vrp_count_sum("bgp_rpki_vrps{afi=\"ipv4\"} 0\nbgp_rpki_vrps{afi=\"ipv6\"} 0"),
            Some(0)
        );
        for invalid in [
            "bgp_rpki_vrps{afi=\"ipv4\"} 1",
            "bgp_rpki_vrps{afi=\"ipv4\"} 1\nbgp_rpki_vrps{afi=\"ipv4\"} 2\nbgp_rpki_vrps{afi=\"ipv6\"} 3",
            "bgp_rpki_vrps{afi=\"other\"} 1",
            "bgp_rpki_vrps 1",
            "bgp_rpki_vrps{afi=\"ipv4\" not-a-number",
            "bgp_rpki_vrps{afi=\"ipv4\"} 18446744073709551615\nbgp_rpki_vrps{afi=\"ipv6\"} 1",
        ] {
            assert_eq!(rpki_vrp_count_sum(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn rpki_record_limit_refusals_require_exact_labels_and_values() {
        let parsed = rpki_rtr_record_limit_refusals(
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"per_cache\"} 2\n\
             bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"total\"} 0\n\
             bgp_rpki_rtr_record_limit_refusals_total{cache=\"[2001:db8::1]:8282\",limit=\"total\"} 3\n\
             bgp_rpki_rtr_record_limit_refusals_total_extra{cache=\"192.0.2.1:8282\",limit=\"total\"} 9",
        )
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["192.0.2.1:8282"].get("per_cache"), Some(&2));
        assert_eq!(parsed["192.0.2.1:8282"].get("total"), Some(&0));
        assert_eq!(parsed["[2001:db8::1]:8282"].get("total"), Some(&3));
        for invalid in [
            "bgp_rpki_rtr_record_limit_refusals_total 1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\"} 1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"other\"} 1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"not-an-address\",limit=\"total\"} 1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"cache.example:0\",limit=\"total\"} 1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"cache.example\",limit=\"total\"} 1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"total\",extra=\"x\"} 1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"total\"} -1",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"total\"} 1 extra",
            "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"total\"} 1\n\
             bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"total\"} 2",
        ] {
            assert_eq!(rpki_rtr_record_limit_refusals(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn rpki_cache_readiness_requires_exact_typed_unique_samples() {
        let parsed = rpki_cache_end_of_data_readiness(
            "bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"} 1\n\
             bgp_rpki_cache_end_of_data_ready{cache=\"[2001:db8::1]:8282\"} 0\n\
             bgp_rpki_cache_end_of_data_ready{cache=\"rtr.example.net:8282\"} 1\n\
             bgp_rpki_cache_end_of_data_ready_total{cache=\"192.0.2.1:8282\"} 9",
        )
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert!(parsed["192.0.2.1:8282"]);
        assert!(!parsed["[2001:db8::1]:8282"]);
        assert!(parsed["rtr.example.net:8282"]);

        for invalid in [
            "bgp_rpki_cache_end_of_data_ready 1",
            "bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\",extra=\"x\"} 1",
            "bgp_rpki_cache_end_of_data_ready{other=\"192.0.2.1:8282\"} 1",
            "bgp_rpki_cache_end_of_data_ready{cache=\"not-an-address\"} 1",
            "bgp_rpki_cache_end_of_data_ready{cache=\"cache.example:0\"} 1",
            "bgp_rpki_cache_end_of_data_ready{cache=\"cache.example\"} 1",
            "bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"} 2",
            "bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"} 1 extra",
            "bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"} 1\n\
             bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"} 1",
            "bgp_rpki_cache_end_of_data_ready{cache=\"[2001:db8::1]:8282\"} 1\n\
             bgp_rpki_cache_end_of_data_ready{cache=\"[2001:0db8:0:0:0:0:0:1]:8282\"} 1",
        ] {
            assert_eq!(rpki_cache_end_of_data_readiness(invalid), None, "{invalid}");
        }
        assert_eq!(
            rpki_cache_end_of_data_readiness(
                "bgp_rpki_cache_end_of_data_readiness{cache=\"bad\"} 7"
            ),
            Some(BTreeMap::new())
        );
    }

    #[test]
    fn rpki_cache_parsers_reject_trailing_fields_and_duplicate_labels() {
        assert_eq!(
            rpki_vrp_count_sum(
                "bgp_rpki_vrps{afi=\"ipv4\"} 1 extra\nbgp_rpki_vrps{afi=\"ipv6\"} 2"
            ),
            None
        );
        for invalid in [
            "bgp_rpki_cache_end_of_data_ready{cache=\"\"} 1",
            "bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"}1",
        ] {
            assert_eq!(rpki_cache_end_of_data_readiness(invalid), None, "{invalid}");
        }
        for invalid in [
            "m{cache=\"192.0.2.1:8282\",k=\"a\"}1",
            "m{cache=\"192.0.2.1:8282\",cache=\"192.0.2.2:8282\",k=\"a\"} 1",
            "m{cache=\"192.0.2.1:8282\",k=\"a\",k=\"b\"} 1",
        ] {
            assert_eq!(
                rpki_cache_values(invalid, "m", "k", &["a", "b"]),
                None,
                "{invalid}"
            );
        }
    }

    #[test]
    fn mrt_dump_no_outcome_preserves_non_outcome_statuses() {
        let status = mrt_dump_no_outcome(tonic::Status::invalid_argument("bad request"));
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.message(), "bad request");

        let expanded = mrt_dump_no_outcome(tonic::Status::deadline_exceeded("dump timed out"));
        assert_eq!(expanded.code(), tonic::Code::DeadlineExceeded);
        assert!(
            expanded
                .message()
                .contains("disconnecting requests cancellation"),
            "{expanded:?}"
        );
    }
}
