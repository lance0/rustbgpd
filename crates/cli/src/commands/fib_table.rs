//! `rbgp fib-table ...` — runtime `[[fib_tables]]` CRUD.
//!
//! Wraps RibService's `SetFibTable` / `DeleteFibTable` / `ListFibTables`.
//! `set` is a create-or-replace upsert keyed on table name (the request carries
//! the full table definition, not a patch); `delete` removes by name. Both
//! hot-apply through the FIB reconciler and persist to the TOML config, and
//! require the reconciler to be running (at least one table present at startup).

use std::collections::BTreeMap;

use serde::Serialize;

use crate::commands::effective_fib_table_protocol;
use crate::connection::{Connection, SETTLED_MUTATION_RPC_TIMEOUT, mutation_rpc, read_rpc};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::{
    DeleteFibTableRequest, FibLookupRule, FibTableConfig, ListFibTablesRequest,
    ListFibTablesResponse, SetFibTableRequest,
};

/// Route protocol reserved for `SRv6`; a general FIB table may not use it.
const RESERVED_SRV6_PROTOCOL: u32 = 197;

/// Parse `--protocol` before any RPC so reserved values never reach a daemon.
pub(crate) fn parse_fib_protocol(raw: &str) -> Result<u32, String> {
    let value = raw
        .parse::<u32>()
        .map_err(|_| "protocol must be an integer in 5..=255 (default 186, bgp)".to_string())?;
    validate_fib_protocol(value)
}

/// Validate one route protocol number; reserved 197 belongs to `SRv6`.
pub(crate) fn validate_fib_protocol(protocol: u32) -> Result<u32, String> {
    if protocol == RESERVED_SRV6_PROTOCOL {
        return Err(
            "protocol 197 is reserved for SRv6; choose a free number in 5..=255 (default 186, bgp)"
                .to_string(),
        );
    }
    if !(5..=255).contains(&protocol) {
        return Err(format!(
            "protocol {protocol} is outside the allowed range 5..=255 (default 186, bgp)"
        ));
    }
    Ok(protocol)
}

/// Parse `--resolve-via-table` before any RPC so invalid tables never reach a daemon.
pub(crate) fn parse_fib_resolve_via_table(raw: &str) -> Result<u32, String> {
    let value = raw.parse::<u32>().map_err(|_| {
        "resolve_via_table must be an integer in 1..=254 or 256..=4294967295 (255 local is reserved; omit to disable)".to_string()
    })?;
    validate_fib_resolve_via_table(value)
}

/// Validate a recursive next-hop lookup table; 0 and 255 (`local`) are refused.
pub(crate) fn validate_fib_resolve_via_table(table: u32) -> Result<u32, String> {
    if table == 0 || table == 255 {
        return Err(format!(
            "resolve_via_table {table} is invalid; use 1..=254 or 256..=4294967295 (255 local is reserved; omit to disable)"
        ));
    }
    Ok(table)
}

#[derive(Debug, Serialize)]
struct JsonFibTable {
    name: String,
    table_id: u32,
    metric: u32,
    protocol: u32,
    resolve_via_table: Option<u32>,
    families: Vec<String>,
    allowed_peer_groups: Vec<String>,
    allowed_neighbors: Vec<String>,
    max_routes: Option<u32>,
    maximum_paths: Option<u32>,
    maximum_paths_ebgp: Option<u32>,
    maximum_paths_ibgp: Option<u32>,
    policy: Option<String>,
    allow_default_route: bool,
    preferred_sources: Vec<String>,
    /// Per family of the table: does an `ip rule` look it up?
    lookup_rule: BTreeMap<&'static str, &'static str>,
}

#[derive(Debug, Serialize)]
struct JsonFibTableList {
    runtime_available: bool,
    tables: Vec<JsonFibTable>,
}

const FAMILIES: [(&str, &str, &str); 2] = [
    ("ipv4_unicast", "IPv4", "-4"),
    ("ipv6_unicast", "IPv6", "-6"),
];

/// Linux table ids as `ip route` users know them.
pub(crate) fn table_id_label(table_id: u32) -> String {
    match table_id {
        254 => "main (254)".to_string(),
        id => id.to_string(),
    }
}

/// The lookup-rule answer for each family of `table`.
fn lookup_rules(
    resp: &ListFibTablesResponse,
    table: &FibTableConfig,
) -> impl Iterator<Item = ((&'static str, &'static str, &'static str), FibLookupRule)> {
    let lookup = resp
        .lookups
        .iter()
        .find(|lookup| lookup.table_id == table.table_id);
    let answers = lookup.map_or([FibLookupRule::Unspecified; 2], |lookup| {
        [lookup.ipv4(), lookup.ipv6()]
    });
    FAMILIES.into_iter().zip(answers).filter(|((name, ..), _)| {
        table.families.is_empty() || table.families.iter().any(|family| family == name)
    })
}

/// Tables whose routes carry no traffic, and tables whose rules the daemon
/// could not read. An older daemon reports neither.
pub(crate) fn lookup_notes(resp: &ListFibTablesResponse) -> Vec<LookupNote<'_>> {
    if resp.lookups.is_empty() {
        return Vec::new();
    }
    let mut notes = Vec::new();
    for table in &resp.tables {
        for ((_, family, flag), rule) in lookup_rules(resp, table) {
            let id = table.table_id;
            let label = table_id_label(id);
            let name = &table.name;
            let text = match rule {
                FibLookupRule::Present => continue,
                FibLookupRule::None => format!(
                    "no ip rule looks up table {label} ({name}) for {family}, so traffic does not \
                     use its routes. Add one: ip {flag} rule add priority 1000 lookup {id}"
                ),
                FibLookupRule::Unspecified => format!(
                    "unknown whether an ip rule looks up table {label} ({name}) for {family}: the \
                     daemon could not read the rules. Check: ip {flag} rule show"
                ),
            };
            notes.push(LookupNote {
                table: name,
                family: if flag == "-4" { "ipv4" } else { "ipv6" },
                unused: rule == FibLookupRule::None,
                text,
            });
        }
    }
    notes
}

pub(crate) struct LookupNote<'a> {
    pub(crate) table: &'a str,
    /// As in metric labels: `ipv4` or `ipv6`.
    pub(crate) family: &'static str,
    /// `false`: not known.
    pub(crate) unused: bool,
    pub(crate) text: String,
}

impl std::fmt::Display for LookupNote<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = if self.unused { "Warning" } else { "Note" };
        write!(f, "{label}: {}", self.text)
    }
}

impl JsonFibTable {
    fn new(resp: &ListFibTablesResponse, t: &FibTableConfig) -> Self {
        Self {
            name: t.name.clone(),
            table_id: t.table_id,
            metric: t.metric,
            protocol: effective_fib_table_protocol(t.protocol),
            resolve_via_table: t.resolve_via_table,
            families: t.families.clone(),
            allowed_peer_groups: t.allowed_peer_groups.clone(),
            allowed_neighbors: t.allowed_neighbors.clone(),
            max_routes: t.max_routes,
            maximum_paths: t.maximum_paths,
            maximum_paths_ebgp: t.maximum_paths_ebgp,
            maximum_paths_ibgp: t.maximum_paths_ibgp,
            policy: t.policy.clone(),
            allow_default_route: t.allow_default_route,
            preferred_sources: t.preferred_sources.clone(),
            lookup_rule: lookup_rules(resp, t)
                .map(|((name, ..), rule)| {
                    let rule = match rule {
                        FibLookupRule::Present => "present",
                        FibLookupRule::None => "none",
                        FibLookupRule::Unspecified => "unknown",
                    };
                    (name, rule)
                })
                .collect(),
        }
    }
}

fn render(resp: &ListFibTablesResponse, json: bool) -> Result<(), CliError> {
    if json {
        let out = json_fib_tables(resp);
        output::print_json_pretty(&out)?;
        return Ok(());
    }
    if !resp.runtime_available {
        outln!(
            "FIB reconciler not running (no [[fib_tables]] at startup, or non-Linux / netlink \
             unavailable); a restart is required to start it."
        )?;
    }
    if resp.tables.is_empty() {
        outln!("No FIB tables configured")?;
        return Ok(());
    }
    outln!(
        "{:<16} {:<10} {:<8} {:<7} {:<11} {:<24} {:<10} POLICY",
        "NAME",
        "TABLE_ID",
        "PROTOCOL",
        "METRIC",
        "RESOLVE_VIA",
        "FAMILIES",
        "MAX_ROUTES"
    )?;
    for t in &resp.tables {
        let families = if t.families.is_empty() {
            "(default)".to_string()
        } else {
            t.families.join(",")
        };
        let max_routes = t
            .max_routes
            .map_or_else(|| "-".to_string(), |m| m.to_string());
        let policy = t.policy.as_deref().unwrap_or("-");
        let resolve_via = t
            .resolve_via_table
            .map_or_else(|| "-".to_string(), |table| table.to_string());
        outln!(
            "{:<16} {:<10} {:<8} {:<7} {:<11} {:<24} {:<10} {}",
            t.name,
            table_id_label(t.table_id),
            effective_fib_table_protocol(t.protocol),
            t.metric,
            resolve_via,
            families,
            max_routes,
            policy
        )?;
    }
    for note in lookup_notes(resp) {
        outln!("{note}")?;
    }
    Ok(())
}

fn json_fib_tables(resp: &crate::proto::ListFibTablesResponse) -> JsonFibTableList {
    JsonFibTableList {
        runtime_available: resp.runtime_available,
        tables: resp
            .tables
            .iter()
            .map(|table| JsonFibTable::new(resp, table))
            .collect(),
    }
}

pub async fn list(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let resp = read_rpc(
        "ListFibTables",
        client.list_fib_tables(ListFibTablesRequest {}),
    )
    .await?
    .into_inner();
    render(&resp, json)
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI arguments map directly to one FIB-table request"
)]
pub async fn set(
    connection: Connection,
    name: &str,
    table_id: u32,
    metric: u32,
    protocol: Option<u32>,
    policy: Option<String>,
    resolve_via_table: Option<u32>,
    families: Vec<String>,
    allowed_peer_groups: Vec<String>,
    allowed_neighbors: Vec<String>,
    max_routes: Option<u32>,
    maximum_paths: Option<u32>,
    maximum_paths_ebgp: Option<u32>,
    maximum_paths_ibgp: Option<u32>,
    allow_default_route: bool,
    preferred_sources: Vec<std::net::IpAddr>,
    json: bool,
) -> Result<(), CliError> {
    let protocol = protocol
        .map(validate_fib_protocol)
        .transpose()
        .map_err(CliError::Argument)?;
    let requested_policy = policy.clone();
    let families = families
        .iter()
        .map(|family| output::family_filter(family, output::UNICAST_FAMILIES).map(str::to_string))
        .collect::<Result<Vec<_>, _>>()?;
    let resolve_via_table = resolve_via_table
        .map(validate_fib_resolve_via_table)
        .transpose()
        .map_err(CliError::Argument)?;
    let preferred_sources: Vec<String> =
        preferred_sources.iter().map(ToString::to_string).collect();
    let mut client = connection.rib_listing_client();
    let resp = mutation_rpc(
        "SetFibTable",
        SETTLED_MUTATION_RPC_TIMEOUT,
        "`rbgp fib-table list`",
        client.set_fib_table(SetFibTableRequest {
            table: Some(FibTableConfig {
                name: name.to_string(),
                table_id,
                metric,
                protocol,
                policy,
                resolve_via_table,
                families,
                allowed_peer_groups,
                allowed_neighbors,
                max_routes,
                maximum_paths,
                maximum_paths_ebgp,
                maximum_paths_ibgp,
                allow_default_route,
                preferred_sources: preferred_sources.clone(),
            }),
        }),
    )
    .await?
    .into_inner();
    // Older daemons silently discard unknown protobuf fields on a full upsert.
    if let Some(requested) = protocol
        && !resp.tables.iter().any(|table| {
            table.name == name && effective_fib_table_protocol(table.protocol) == requested
        })
    {
        return Err(CliError::Rpc(format!(
            "daemon did not confirm protocol {requested} for FIB table {name}; the table may have changed. Check `rbgp fib-table list` and the daemon version"
        )));
    }
    if let Some(requested) = requested_policy.as_deref()
        && !resp
            .tables
            .iter()
            .any(|table| table.name == name && table.policy.as_deref() == Some(requested))
    {
        return Err(CliError::Rpc(format!(
            "daemon did not confirm policy {requested} for FIB table {name}; the table may have changed. Check `rbgp fib-table list` and the daemon version"
        )));
    }
    if let Some(requested) = resolve_via_table
        && !resp
            .tables
            .iter()
            .any(|table| table.name == name && table.resolve_via_table == Some(requested))
    {
        return Err(CliError::Rpc(format!(
            "daemon did not confirm resolve_via_table {requested} for FIB table {name}; the table may have changed. Check `rbgp fib-table list` and the daemon version"
        )));
    }
    if !(resp.tables.iter())
        .any(|table| table.name == name && table.preferred_sources == preferred_sources)
    {
        return Err(CliError::Rpc(format!(
            "daemon did not confirm the preferred sources for FIB table {name}; the table may have changed. Check `rbgp fib-table list` and the daemon version"
        )));
    }
    if json {
        render(&resp, true)?;
    } else {
        outln!(
            "FIB table {name} applied ({} table(s) now active)",
            resp.tables.len()
        )?;
        for note in lookup_notes(&resp) {
            if note.table == name {
                outln!("{note}")?;
            }
        }
    }
    Ok(())
}

pub async fn delete(connection: Connection, name: &str, json: bool) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let resp = mutation_rpc(
        "DeleteFibTable",
        SETTLED_MUTATION_RPC_TIMEOUT,
        "`rbgp fib-table list`",
        client.delete_fib_table(DeleteFibTableRequest {
            name: name.to_string(),
        }),
    )
    .await?
    .into_inner();
    if json {
        render(&resp, true)?;
    } else {
        outln!(
            "FIB table {name} deleted ({} table(s) now active)",
            resp.tables.len()
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::connect;
    use crate::proto::FibTableLookup;
    use crate::test_support::spawn_mock_server;

    #[test]
    fn fib_table_json_projection_covers_response_and_null_limits() {
        let table = FibTableConfig {
            name: "edge".into(),
            table_id: 1000,
            metric: 200,
            protocol: Some(201),
            resolve_via_table: Some(254),
            families: vec!["ipv6_unicast".into(), "ipv4_unicast".into()],
            allowed_peer_groups: vec!["customers".into()],
            allowed_neighbors: vec!["fe80::1%eth0".into()],
            max_routes: Some(u32::MAX),
            maximum_paths: Some(8),
            maximum_paths_ebgp: Some(4),
            maximum_paths_ibgp: Some(2),
            policy: Some("kernel-only".into()),
            allow_default_route: false,
            preferred_sources: Vec::new(),
        };
        let mut response = ListFibTablesResponse {
            runtime_available: false,
            tables: vec![table],
            lookups: vec![],
        };
        assert_eq!(
            serde_json::to_value(json_fib_tables(&response)).unwrap(),
            serde_json::json!({
                "runtime_available": false, "tables": [{"name":"edge", "table_id":1000, "metric":200, "protocol":201,
                    "resolve_via_table":254,
                    "families":["ipv6_unicast","ipv4_unicast"], "allowed_peer_groups":["customers"],
                    "allowed_neighbors":["fe80::1%eth0"], "max_routes":u32::MAX, "maximum_paths":8,
                    "maximum_paths_ebgp":4, "maximum_paths_ibgp":2, "policy":"kernel-only", "allow_default_route":false, "preferred_sources":[],
                    "lookup_rule":{"ipv4_unicast":"unknown", "ipv6_unicast":"unknown"}}]
            })
        );
        response.tables[0] = FibTableConfig::default();
        assert_eq!(
            serde_json::to_value(json_fib_tables(&response)).unwrap(),
            serde_json::json!({
                "runtime_available":false, "tables":[{"name":"", "table_id":0, "metric":0, "protocol":186,
                    "resolve_via_table":null,
                    "families":[], "allowed_peer_groups":[], "allowed_neighbors":[], "max_routes":null,
                    "maximum_paths":null, "maximum_paths_ebgp":null, "maximum_paths_ibgp":null, "policy":null, "allow_default_route":false, "preferred_sources":[],
                    "lookup_rule":{"ipv4_unicast":"unknown", "ipv6_unicast":"unknown"}}]
            })
        );
        response.tables.clear();
        assert_eq!(
            serde_json::to_value(json_fib_tables(&response)).unwrap(),
            serde_json::json!({"runtime_available":false, "tables":[]})
        );
    }

    #[test]
    fn a_table_without_a_rule_is_named_per_family() {
        let table = |name: &str, table_id, families: &[&str]| FibTableConfig {
            name: name.into(),
            table_id,
            families: families.iter().map(ToString::to_string).collect(),
            ..Default::default()
        };
        let lookup = |table_id, ipv4: FibLookupRule, ipv6: FibLookupRule| FibTableLookup {
            table_id,
            ipv4: ipv4.into(),
            ipv6: ipv6.into(),
        };
        let mut resp = ListFibTablesResponse {
            runtime_available: true,
            tables: vec![
                table("edge", 1000, &[]),
                table("four", 1001, &["ipv4_unicast"]),
            ],
            lookups: vec![
                lookup(1000, FibLookupRule::Present, FibLookupRule::None),
                // IPv6 isn't a family of this table.
                lookup(1001, FibLookupRule::Unspecified, FibLookupRule::None),
            ],
        };
        let notes: Vec<_> = lookup_notes(&resp)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].starts_with("Warning: no ip rule looks up table 1000 (edge) for IPv6"));
        assert!(notes[0].ends_with("ip -6 rule add priority 1000 lookup 1000"));
        assert!(
            notes[1].starts_with("Note: unknown whether"),
            "{}",
            notes[1]
        );
        assert_eq!(
            serde_json::to_value(json_fib_tables(&resp)).unwrap()["tables"][0]["lookup_rule"],
            serde_json::json!({"ipv4_unicast": "present", "ipv6_unicast": "none"})
        );
        resp.lookups.clear();
        assert!(
            lookup_notes(&resp).is_empty(),
            "an older daemon says nothing"
        );
    }

    #[tokio::test]
    async fn list_renders_tables() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        list(connection, true).await.unwrap();
    }

    #[tokio::test]
    async fn set_sends_full_table() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        set(
            connection,
            "edge",
            1000,
            200,
            Some(201),
            Some("kernel-only".to_string()),
            Some(254),
            vec!["ipv4".to_string()],
            vec![],
            vec![],
            Some(50_000),
            None,
            None,
            None,
            false,
            vec![],
            true,
        )
        .await
        .unwrap();
        let captured = server
            .state
            .last_set_fib_table
            .lock()
            .await
            .clone()
            .unwrap();
        let table = captured.table.unwrap();
        assert_eq!(table.name, "edge");
        assert_eq!(table.table_id, 1000);
        assert_eq!(table.metric, 200);
        assert_eq!(table.protocol, Some(201));
        assert_eq!(table.resolve_via_table, Some(254));
        assert_eq!(table.families, vec!["ipv4_unicast"]);
        assert_eq!(table.allowed_peer_groups, Vec::<String>::new());
        assert_eq!(table.allowed_neighbors, Vec::<String>::new());
        assert_eq!(table.max_routes, Some(50_000));
        assert_eq!(table.maximum_paths, None);
        assert_eq!(table.maximum_paths_ebgp, None);
        assert_eq!(table.maximum_paths_ibgp, None);
        assert_eq!(table.policy.as_deref(), Some("kernel-only"));
    }

    #[tokio::test]
    async fn delete_sends_name() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        delete(connection, "edge", true).await.unwrap();
        let captured = server
            .state
            .last_delete_fib_table
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(captured.name, "edge");
    }

    #[test]
    fn fib_protocol_parser_refuses_reserved_and_out_of_range() {
        assert_eq!(parse_fib_protocol("186"), Ok(186));
        assert_eq!(parse_fib_protocol("201"), Ok(201));
        let srv6 = parse_fib_protocol("197").unwrap_err();
        assert!(srv6.contains("197") && srv6.contains("SRv6"), "{srv6}");
        for raw in ["0", "4", "256", "65536", "not-a-number"] {
            let error = parse_fib_protocol(raw).unwrap_err();
            assert!(error.contains("5..=255"), "{raw}: {error}");
        }
    }

    #[test]
    fn fib_resolve_via_table_parser_refuses_zero_and_local() {
        assert_eq!(parse_fib_resolve_via_table("1"), Ok(1));
        assert_eq!(parse_fib_resolve_via_table("254"), Ok(254));
        assert_eq!(parse_fib_resolve_via_table("256"), Ok(256));
        assert_eq!(parse_fib_resolve_via_table("4294967295"), Ok(u32::MAX));
        for raw in ["0", "255", "not-a-number", "4294967296"] {
            let error = parse_fib_resolve_via_table(raw).unwrap_err();
            assert!(error.contains("resolve_via_table"), "{raw}: {error}");
        }
    }

    #[tokio::test]
    async fn set_rejects_invalid_protocol_before_rpc() {
        let server = spawn_mock_server(None).await;
        for protocol in [0, 4, 197, 256] {
            let connection = connect(&server.addr, None).await.unwrap();
            let error = set(
                connection,
                "edge",
                1000,
                200,
                Some(protocol),
                None,
                None,
                vec![],
                vec![],
                vec![],
                None,
                None,
                None,
                None,
                false,
                vec![],
                true,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&error, CliError::Argument(message) if message.contains("protocol")),
                "{protocol}: {error}"
            );
            assert!(
                server.state.last_set_fib_table.lock().await.is_none(),
                "protocol {protocol} reached the daemon"
            );
        }
    }

    #[tokio::test]
    async fn set_rejects_invalid_resolve_via_table_before_rpc() {
        let server = spawn_mock_server(None).await;
        for table in [0, 255] {
            let connection = connect(&server.addr, None).await.unwrap();
            let error = set(
                connection,
                "edge",
                1000,
                200,
                None,
                None,
                Some(table),
                vec![],
                vec![],
                vec![],
                None,
                None,
                None,
                None,
                false,
                vec![],
                true,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&error, CliError::Argument(message) if message.contains("resolve_via_table")),
                "{table}: {error}"
            );
            assert!(
                server.state.last_set_fib_table.lock().await.is_none(),
                "resolve_via_table {table} reached the daemon"
            );
        }
    }

    #[tokio::test]
    async fn set_does_not_report_a_custom_protocol_ignored_by_an_older_daemon() {
        let server = spawn_mock_server(None).await;
        *server.state.fib_table_response.lock().await =
            Some(rustbgpd_api::proto::ListFibTablesResponse {
                tables: vec![rustbgpd_api::proto::FibTableConfig {
                    name: "edge".into(),
                    ..Default::default()
                }],
                runtime_available: true,
                lookups: vec![],
            });
        let error = set(
            connect(&server.addr, None).await.unwrap(),
            "edge",
            1000,
            200,
            Some(201),
            None,
            None,
            vec![],
            vec![],
            vec![],
            None,
            None,
            None,
            None,
            false,
            vec![],
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, CliError::Rpc(reason) if reason.contains("protocol 201")));
    }

    #[tokio::test]
    async fn set_does_not_report_a_resolve_via_table_ignored_by_an_older_daemon() {
        let server = spawn_mock_server(None).await;
        *server.state.fib_table_response.lock().await =
            Some(rustbgpd_api::proto::ListFibTablesResponse {
                tables: vec![rustbgpd_api::proto::FibTableConfig {
                    name: "edge".into(),
                    ..Default::default()
                }],
                runtime_available: true,
                lookups: vec![],
            });
        let error = set(
            connect(&server.addr, None).await.unwrap(),
            "edge",
            1000,
            200,
            None,
            None,
            Some(254),
            vec![],
            vec![],
            vec![],
            None,
            None,
            None,
            None,
            false,
            vec![],
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, CliError::Rpc(reason) if reason.contains("resolve_via_table 254")));
    }

    #[tokio::test]
    async fn set_without_protocol_leaves_field_unset_for_older_daemons() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        set(
            connection,
            "edge",
            1000,
            200,
            None,
            None,
            None,
            vec![],
            vec![],
            vec![],
            None,
            None,
            None,
            None,
            false,
            vec![],
            true,
        )
        .await
        .unwrap();
        let captured = server
            .state
            .last_set_fib_table
            .lock()
            .await
            .clone()
            .unwrap();
        let table = captured.table.unwrap();
        assert_eq!(table.protocol, None);
        assert_eq!(table.policy, None);
    }

    #[tokio::test]
    async fn set_does_not_report_a_policy_ignored_by_an_older_daemon() {
        let server = spawn_mock_server(None).await;
        *server.state.fib_table_response.lock().await =
            Some(rustbgpd_api::proto::ListFibTablesResponse {
                tables: vec![rustbgpd_api::proto::FibTableConfig {
                    name: "edge".into(),
                    ..Default::default()
                }],
                runtime_available: true,
                lookups: vec![],
            });
        let error = set(
            connect(&server.addr, None).await.unwrap(),
            "edge",
            1000,
            200,
            None,
            Some("kernel-only".to_string()),
            None,
            vec![],
            vec![],
            vec![],
            None,
            None,
            None,
            None,
            false,
            vec![],
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, CliError::Rpc(reason) if reason.contains("policy kernel-only")));
    }
}
