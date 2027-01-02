//! Compare inbound prefix limits with the counts they are enforced against.
//!
//! Every count and limit here is an `inbound_prefix_limits` row from the
//! daemon: the session's own enforcement count, so a `received` limit is
//! compared with routes counted before import policy and an `accepted` limit
//! with routes counted after it. Nothing is written back.
//!
//! The thresholds are project choices, not a published recommendation.

use std::fmt::Write as _;

use serde::Serialize;

use crate::connection::Connection;
use crate::error::CliError;
use crate::{output, proto};

/// A limit more than this many times the count is reported as high. One order
/// of magnitude leaves room for ordinary growth and seasonal change, and still
/// catches a limit that a near-full-table leak would pass under.
const HIGH_LIMIT_MULTIPLE: u64 = 10;

/// Routes a suggestion adds at the least. This is the absolute increment
/// arouteserver adds to PeeringDB numbers by default
/// (`max_prefix.peering_db.increment.absolute`). Its relative increment, 15%,
/// is not used: it applies to a maximum the member declares, not to one
/// reading of a current count, and would put the count above the 80% mark of
/// the shipped `BgpMaxPrefixNearLimit` alert. A suggestion doubles instead.
/// The high-limit test also treats counts below this as this many routes, so
/// a limit of 1,000 or less is never high, nor is any suggested value.
const MARGIN_ROUTES: u64 = 100;

/// Below this count `doctor` stays quiet: the multiple says little about a
/// neighbor with a handful of routes.
const MIN_JUDGED_ROUTES: u64 = 10;

/// A session younger than this may still be sending its table. Same length as
/// doctor's outbound registration grace.
const SETTLE_SECS: u64 = 300;

/// High limits named in the doctor detail; the command lists all of them.
const DOCTOR_EXAMPLES: usize = 3;

const MARGIN: &str = "twice the current count, and at least 100 above it";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Ok,
    High,
    FewRoutes,
    NoRoutes,
    JustEstablished,
    SessionDown,
    Unavailable,
    #[serde(rename = "unavailable")]
    OlderDaemon,
    NoLimit,
}

impl Status {
    fn note(self) -> &'static str {
        match self {
            Self::Ok => "",
            Self::High => "limit is more than 10 times the count",
            Self::FewRoutes => "limit is high, but too few routes to warn",
            Self::NoRoutes => "no suggestion: no routes counted",
            Self::JustEstablished => "no suggestion: session up for less than 5 minutes",
            Self::SessionDown => "no suggestion: session is down",
            Self::Unavailable => "no suggestion: session did not answer",
            Self::OlderDaemon => {
                "no suggestion: limits not reported; the daemon is probably older than this rbgp"
            }
            Self::NoLimit => "no inbound prefix limit",
        }
    }
}

/// One limit of one neighbor, or one row saying why the neighbor has none to
/// show. `count` is absent while it means nothing (the session is down).
#[derive(Debug, Serialize)]
struct Row {
    address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    interface: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf: Option<String>,
    remote_asn: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u32>,
    /// `limit / count`, to one decimal place.
    #[serde(skip_serializing_if = "Option::is_none")]
    ratio: Option<f64>,
    /// Only ever below `limit`: a count that has grown close to its limit may
    /// be a leak in progress, so nothing here argues for a higher one.
    #[serde(skip_serializing_if = "Option::is_none")]
    suggested_limit: Option<u32>,
    status: Status,
    /// `status` in words, as the table shows it.
    #[serde(skip_serializing_if = "str::is_empty")]
    note: &'static str,
    #[serde(skip)]
    neighbor: String,
    #[serde(skip)]
    route_server_client: bool,
}

/// Status and suggestion for a settled session's limit.
fn judge(count: u64, limit: u32) -> (Status, Option<u32>) {
    if count == 0 {
        return (Status::NoRoutes, None);
    }
    let suggested = count
        .saturating_mul(2)
        .max(count.saturating_add(MARGIN_ROUTES));
    let suggested = u32::try_from(suggested).ok().filter(|s| *s < limit);
    let high = u64::from(limit) > count.max(MARGIN_ROUTES).saturating_mul(HIGH_LIMIT_MULTIPLE);
    let status = match (high, count < MIN_JUDGED_ROUTES) {
        (false, _) => Status::Ok,
        (true, true) => Status::FewRoutes,
        (true, false) => Status::High,
    };
    (status, suggested)
}

fn rows(neighbors: &[proto::NeighborState]) -> Vec<Row> {
    neighbors.iter().flat_map(neighbor_rows).collect()
}

/// Whether the daemon reports its inbound limits by family, so that a missing
/// row means no limit. Rows first shipped in 0.69.0 together with
/// `reconnect_in_seconds`, which a daemon always sets; before 0.79.0 they
/// named a scope this CLI no longer reads.
pub(super) fn limits_reported(n: &proto::NeighborState) -> bool {
    n.reconnect_in_seconds.is_some()
        && n.inbound_prefix_limits
            .iter()
            .all(|bound| !bound.family.is_empty())
}

fn neighbor_rows(n: &proto::NeighborState) -> Vec<Row> {
    let blank = |status| {
        let config = n.config.as_ref();
        Row {
            address: config.map(|c| c.address.clone()).unwrap_or_default(),
            interface: config.map(|c| c.interface.clone()).unwrap_or_default(),
            vrf: n.vrf().map(str::to_owned),
            remote_asn: config.map_or(0, |c| c.remote_asn),
            family: None,
            stage: None,
            count: None,
            limit: None,
            ratio: None,
            suggested_limit: None,
            status,
            note: status.note(),
            neighbor: super::neighbor::target_label(&output::neighbor_identity(n), n.vrf()),
            route_server_client: config.is_some_and(|c| c.route_server_client),
        }
    };
    // A down session still reports its limits, with a count of zero.
    let unsettled = if n.stale {
        Some(Status::Unavailable)
    } else if n.state != proto::SessionState::Established as i32 {
        Some(Status::SessionDown)
    } else if n.uptime_seconds < SETTLE_SECS {
        Some(Status::JustEstablished)
    } else {
        None
    };
    if !limits_reported(n) {
        return vec![blank(unsettled.unwrap_or(Status::OlderDaemon))];
    }
    if n.inbound_prefix_limits.is_empty() {
        return vec![blank(unsettled.unwrap_or(Status::NoLimit))];
    }
    n.inbound_prefix_limits
        .iter()
        .map(|bound| {
            let (status, suggested_limit) =
                unsettled.map_or_else(|| judge(bound.usage, bound.limit), |status| (status, None));
            let count = (!matches!(status, Status::Unavailable | Status::SessionDown))
                .then_some(bound.usage);
            Row {
                family: Some(bound.family.clone()),
                stage: Some(bound.stage.clone()),
                count,
                limit: Some(bound.limit),
                ratio: count
                    .filter(|count| *count > 0)
                    .map(|count| (f64::from(bound.limit) / count as f64 * 10.0).round() / 10.0),
                suggested_limit,
                ..blank(status)
            }
        })
        .collect()
}

/// The doctor warning for high limits, one for the whole daemon: a shared
/// peer-group or generated default limit is usually high for many neighbors
/// at once.
pub(super) fn high_limit_detail(neighbors: &[proto::NeighborState]) -> Option<String> {
    let mut high = rows(neighbors);
    high.retain(|row| row.status == Status::High);
    if high.is_empty() {
        return None;
    }
    high.sort_by(|a, b| b.ratio.unwrap_or(0.0).total_cmp(&a.ratio.unwrap_or(0.0)));
    let examples: Vec<String> = high
        .iter()
        .take(DOCTOR_EXAMPLES)
        .map(|row| {
            format!(
                "{} {} ({}) limit {}, count {}, suggested {}",
                row.neighbor,
                row.family.as_deref().unwrap_or("-"),
                row.stage.as_deref().unwrap_or("-"),
                number(row.limit),
                number(row.count),
                number(row.suggested_limit),
            )
        })
        .collect();
    let more = match high.len().saturating_sub(DOCTOR_EXAMPLES) {
        0 => String::new(),
        more => format!("; and {more} more"),
    };
    Some(format!(
        "{} inbound prefix limit{} more than {HIGH_LIMIT_MULTIPLE} times the current count, so a \
         large route leak could stay under the limit: {}{more}. Suggested is {MARGIN}; \
         `rbgp neighbor prefix-limits` lists every neighbor",
        high.len(),
        if high.len() == 1 { " is" } else { "s are" },
        examples.join("; "),
    ))
}

fn number<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}

fn render_table(rows: &[Row]) -> String {
    let mut cells = vec![
        [
            "Neighbor",
            "Family",
            "Counted",
            "Count",
            "Limit",
            "Ratio",
            "Suggested",
            "Note",
        ]
        .map(String::from),
    ];
    cells.extend(rows.iter().map(|row| {
        [
            row.neighbor.clone(),
            number(row.family.as_ref()),
            number(row.stage.as_ref()),
            number(row.count),
            number(row.limit),
            number(row.ratio.map(|ratio| format!("{ratio:.1}x"))),
            number(row.suggested_limit),
            row.note.to_string(),
        ]
    }));
    let width = |column: usize| cells.iter().map(|row| row[column].len()).max().unwrap_or(0);
    let widths: [usize; 8] = std::array::from_fn(width);
    let mut text = String::new();
    for row in &cells {
        let mut line = String::new();
        for (column, (cell, width)) in row.iter().zip(widths).enumerate() {
            // Numbers align right, words left.
            let _ = if (3..7).contains(&column) {
                write!(line, "{cell:>width$}  ")
            } else {
                write!(line, "{cell:<width$}  ")
            };
        }
        let _ = writeln!(text, "{}", line.trim_end());
    }
    let _ = writeln!(
        text,
        "\nSuggested is {MARGIN}, shown when it is below the limit.\n\
         It comes from one reading: compare it with the neighbor's peak before lowering a limit."
    );
    text
}

/// Suggestions as arouteserver `clients.yml` entries. arouteserver holds one
/// IPv4 and one IPv6 unicast limit per client and one counting stage for both.
/// A suggestion outside that shape is named in a comment instead, and so is
/// every suggestion of a client whose limits use both stages: writing one
/// stage would change how its other limit counts.
fn render_clients_yml(rows: &[Row]) -> String {
    let mut entries = String::new();
    let mut omitted = String::new();
    for client in rows.chunk_by(|a, b| a.neighbor == b.neighbor) {
        let mut stages = client
            .iter()
            .filter(|row| row.family.as_deref().and_then(limit_key).is_some())
            .map(|row| row.stage.as_deref());
        let stage = stages.next().flatten();
        let refused = if client[0].vrf.is_some() {
            Some("the neighbor is in a VRF")
        } else if !client[0].route_server_client
            || client[0].remote_asn == 0
            || client[0].address.is_empty()
            || !client[0].interface.is_empty()
        {
            Some("not a route-server client with a fixed address and AS number")
        } else if stages.any(|other| other != stage) {
            Some(
                "the client's limits use both counting stages, and arouteserver has one for \
                 both families",
            )
        } else {
            None
        };
        let mut limits = String::new();
        for row in client {
            let (Some(suggested), Some(family)) = (row.suggested_limit, &row.family) else {
                continue;
            };
            let reason = match (refused, limit_key(family)) {
                (None, Some(key)) => {
                    let _ = writeln!(limits, "          {key}: {suggested}");
                    continue;
                }
                (Some(reason), _) => reason,
                (None, None) => "arouteserver has no such limit",
            };
            let _ = writeln!(
                omitted,
                "# Not included: {} {family} ({}), suggested {suggested}: {reason}",
                row.neighbor,
                number(row.stage.as_ref()),
            );
        }
        if !limits.is_empty() {
            let _ = write!(
                entries,
                "  - asn: {}\n    ip: \"{}\"\n    cfg:\n      filtering:\n        max_prefix:\n          \
                 count_rejected_routes: {}\n{limits}",
                client[0].remote_asn,
                client[0].address,
                stage == Some("received")
            );
        }
    }
    let clients = if entries.is_empty() {
        "clients: []\n".to_string()
    } else {
        format!("clients:\n{entries}")
    };
    format!(
        "# Suggested limits: {MARGIN}.\n\
         # They come from one reading; compare them with each client's peak first.\n\
         # Add these keys to the client's existing max_prefix block and keep its other\n\
         # keys, such as action. count_rejected_routes covers both address families.\n\
         {omitted}{clients}"
    )
}

/// The arouteserver key for a family's limit.
fn limit_key(family: &str) -> Option<&'static str> {
    match family {
        "ipv4_unicast" => Some("limit_ipv4"),
        "ipv6_unicast" => Some("limit_ipv6"),
        _ => None,
    }
}

pub(crate) async fn run(
    connection: Connection,
    address: Option<&str>,
    clients_yml: bool,
    json: bool,
) -> Result<(), CliError> {
    if clients_yml && json {
        return Err(CliError::Argument(
            "--clients-yml prints YAML and cannot be combined with --json".into(),
        ));
    }
    let neighbors = super::neighbor::states(connection, address).await?;
    let rows = rows(&neighbors);
    if json {
        return output::print_json_pretty(&rows);
    }
    let text = if clients_yml {
        render_clients_yml(&rows)
    } else if rows.is_empty() {
        "no active neighbors\n".to_string()
    } else {
        render_table(&rows)
    };
    output::write_bytes(&mut std::io::stdout().lock(), text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn neighbor(address: &str, bounds: &[(&str, &str, u64, u32)]) -> proto::NeighborState {
        proto::NeighborState {
            config: Some(proto::NeighborConfig {
                address: address.to_string(),
                remote_asn: 64500,
                route_server_client: true,
                ..Default::default()
            }),
            state: proto::SessionState::Established as i32,
            uptime_seconds: SETTLE_SECS,
            reconnect_in_seconds: Some(0),
            inbound_prefix_limits: bounds
                .iter()
                .map(
                    |&(family, stage, usage, limit)| proto::InboundPrefixLimitState {
                        family: family.to_string(),
                        stage: stage.to_string(),
                        usage,
                        limit,
                        ..Default::default()
                    },
                )
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn judge_pins_every_threshold_from_both_sides() {
        // The two members the check exists to tell apart.
        assert_eq!(judge(400, 50_000), (Status::High, Some(800)));
        assert_eq!(judge(3, 100), (Status::Ok, None));
        // Ten times the count, exactly and one above.
        assert_eq!(judge(400, 4_000), (Status::Ok, Some(800)));
        assert_eq!(judge(400, 4_001), (Status::High, Some(800)));
        // Counts below 100 are judged as 100.
        assert_eq!(judge(10, 1_000), (Status::Ok, Some(110)));
        assert_eq!(judge(10, 1_001), (Status::High, Some(110)));
        assert_eq!(judge(101, 1_010), (Status::Ok, Some(202)));
        assert_eq!(judge(101, 1_011), (Status::High, Some(202)));
        // A handful of routes gets a suggestion but no warning.
        assert_eq!(judge(9, 170_000), (Status::FewRoutes, Some(109)));
        assert_eq!(judge(0, 170_000), (Status::NoRoutes, None));
        // A suggestion never raises or repeats the limit.
        assert_eq!(judge(400, 801), (Status::Ok, Some(800)));
        assert_eq!(judge(400, 800), (Status::Ok, None));
        assert_eq!(judge(400, 300), (Status::Ok, None));
        assert_eq!(judge(u64::MAX, u32::MAX), (Status::Ok, None));
        // An accepted suggestion is never high itself.
        for count in 1..5_000 {
            let (_, Some(suggested)) = judge(count, u32::MAX) else {
                panic!("no suggestion for {count}");
            };
            assert_eq!(judge(count, suggested), (Status::Ok, None), "{count}");
        }
    }

    #[test]
    fn only_a_settled_established_session_is_judged() {
        let settled = neighbor("192.0.2.1", &[("ipv4_unicast", "received", 400, 50_000)]);
        assert_eq!(neighbor_rows(&settled)[0].status, Status::High);

        let mut young = settled.clone();
        young.uptime_seconds = SETTLE_SECS - 1;
        let mut down = settled.clone();
        down.state = proto::SessionState::Active as i32;
        let mut stale = settled.clone();
        stale.stale = true;
        for (state, status, count) in [
            (&young, Status::JustEstablished, Some(400)),
            (&down, Status::SessionDown, None),
            (&stale, Status::Unavailable, None),
        ] {
            let row = &neighbor_rows(state)[0];
            assert_eq!(row.status, status);
            assert_eq!(row.count, count);
            assert_eq!(row.limit, Some(50_000));
            assert_eq!(row.suggested_limit, None);
            assert!(row.note.starts_with("no suggestion: "));
            assert_eq!(high_limit_detail(std::slice::from_ref(state)), None);
        }

        let unlimited = neighbor("192.0.2.1", &[]);
        assert_eq!(neighbor_rows(&unlimited)[0].status, Status::NoLimit);
        let mut down = unlimited;
        down.state = proto::SessionState::Idle as i32;
        assert_eq!(neighbor_rows(&down)[0].status, Status::SessionDown);
    }

    /// Each limit uses its own row's count: a received limit is not compared
    /// with the smaller accepted count.
    #[test]
    fn received_and_accepted_limits_keep_their_own_counts() {
        let rows = neighbor_rows(&neighbor(
            "192.0.2.1",
            &[
                ("ipv4_unicast", "accepted", 40, 5_000),
                ("ipv4_unicast", "received", 600, 5_000),
            ],
        ));
        assert_eq!(rows[0].status, Status::High);
        assert_eq!(rows[0].suggested_limit, Some(140));
        assert_eq!(rows[1].status, Status::Ok);
        assert_eq!(rows[1].suggested_limit, Some(1_200));
    }

    /// Neighbors of a VRF and of the global table can share an address.
    #[test]
    fn a_neighbor_in_a_vrf_is_named_by_it() {
        let global = neighbor("192.0.2.1", &[("ipv4_unicast", "accepted", 40, 5_000)]);
        let mut blue = global.clone();
        blue.config.as_mut().unwrap().vrf = Some("blue".into());
        let rows = rows(&[global, blue]);
        let json = serde_json::to_value(&rows).unwrap();
        assert!(json[0].get("vrf").is_none(), "{json}");
        assert_eq!(json[1]["vrf"], "blue");
        assert!(render_table(&rows).contains("vrf=blue/192.0.2.1"));
        let yml = render_clients_yml(&rows);
        assert!(
            yml.contains("# Not included: vrf=blue/192.0.2.1 ipv4_unicast"),
            "{yml}"
        );
    }

    #[test]
    fn doctor_names_the_worst_limits_once() {
        let peers: Vec<_> = (1..=5_u64)
            .map(|i| {
                neighbor(
                    &format!("192.0.2.{i}"),
                    &[("ipv4_unicast", "accepted", 100 * i, 50_000)],
                )
            })
            .collect();
        let detail = high_limit_detail(&peers).unwrap();
        assert!(
            detail.starts_with(
                "5 inbound prefix limits are more than 10 times the current count, so a large \
                 route leak could stay under the limit: \
                 192.0.2.1 ipv4_unicast (accepted) limit 50000, count 100, suggested 200; \
                 192.0.2.2 "
            ),
            "{detail}"
        );
        assert!(detail.contains("192.0.2.3 "), "{detail}");
        assert!(!detail.contains("192.0.2.4 "), "{detail}");
        assert!(
            detail.contains(
                "; and 2 more. Suggested is twice the current count, and at least 100 above it;"
            ),
            "{detail}"
        );
        assert!(
            high_limit_detail(&peers[..1])
                .unwrap()
                .starts_with("1 inbound prefix limit is more")
        );
    }

    #[test]
    fn clients_yml_omits_what_arouteserver_cannot_express() {
        let member = neighbor(
            "192.0.2.1",
            &[
                ("aggregate", "accepted", 400, 50_000),
                ("ipv4_unicast", "accepted", 400, 50_000),
            ],
        );
        let mut transit = neighbor("192.0.2.2", &[("ipv4_unicast", "accepted", 400, 50_000)]);
        transit.config.as_mut().unwrap().route_server_client = false;
        let mut any_asn = neighbor("192.0.2.3", &[("ipv4_unicast", "accepted", 400, 50_000)]);
        any_asn.config.as_mut().unwrap().remote_asn = 0;
        let mut scoped = neighbor("fe80::1", &[("ipv6_unicast", "accepted", 400, 50_000)]);
        scoped.config.as_mut().unwrap().interface = "eth0".to_string();
        let text = render_clients_yml(&rows(&[member, transit, any_asn, scoped]));
        assert!(
            text.ends_with(
                "\
# Not included: 192.0.2.1 aggregate (accepted), suggested 800: arouteserver has no such limit
# Not included: 192.0.2.2 ipv4_unicast (accepted), suggested 800: not a route-server client with a fixed address and AS number
# Not included: 192.0.2.3 ipv4_unicast (accepted), suggested 800: not a route-server client with a fixed address and AS number
# Not included: fe80::1%eth0 ipv6_unicast (accepted), suggested 800: not a route-server client with a fixed address and AS number
clients:
  - asn: 64500
    ip: \"192.0.2.1\"
    cfg:
      filtering:
        max_prefix:
          count_rejected_routes: false
          limit_ipv4: 800
"
            ),
            "{text}"
        );
        assert!(render_clients_yml(&[]).ends_with("\nclients: []\n"));
    }

    /// arouteserver has one counting stage per client. A limit that keeps its
    /// value must keep its stage too, so it counts here without a suggestion.
    #[test]
    fn clients_yml_leaves_out_a_client_with_two_counting_stages() {
        for (high, high_stage, other, other_stage) in [
            ("ipv4_unicast", "received", "ipv6_unicast", "accepted"),
            ("ipv4_unicast", "accepted", "ipv6_unicast", "received"),
            ("ipv6_unicast", "received", "ipv4_unicast", "accepted"),
            ("ipv6_unicast", "accepted", "ipv4_unicast", "received"),
        ] {
            // The unchanged limit, above and below its own count of 100.
            for limit in [150, 50] {
                let peer = neighbor(
                    "192.0.2.1",
                    &[
                        (high, high_stage, 400, 50_000),
                        (other, other_stage, 100, limit),
                    ],
                );
                let text = render_clients_yml(&rows(&[peer]));
                assert!(
                    text.ends_with(&format!(
                        "# Not included: 192.0.2.1 {high} ({high_stage}), suggested 800: the \
                         client's limits use both counting stages, and arouteserver has one for \
                         both families\nclients: []\n"
                    )),
                    "{text}"
                );
            }
            // The same stage, or no limit, on the other family changes nothing.
            for bounds in [
                &[
                    (high, high_stage, 400, 50_000),
                    (other, high_stage, 100, 150),
                ][..],
                &[(high, high_stage, 400, 50_000)],
            ] {
                let text = render_clients_yml(&rows(&[neighbor("192.0.2.1", bounds)]));
                let limit = high.replace("_unicast", "");
                assert!(
                    text.ends_with(&format!(
                        "count_rejected_routes: {}\n          limit_{limit}: 800\n",
                        high_stage == "received"
                    )),
                    "{text}"
                );
            }
        }
    }

    /// A daemon that predates the rows, or their family labels, is not taken
    /// for one without limits.
    #[test]
    fn an_older_daemon_does_not_read_as_no_limit() {
        let mut no_rows = neighbor("192.0.2.1", &[]);
        assert_eq!(neighbor_rows(&no_rows)[0].status, Status::NoLimit);
        no_rows.config.as_mut().unwrap().max_prefixes = Some(50_000);
        no_rows.reconnect_in_seconds = None;
        let unlabeled = neighbor("192.0.2.1", &[("", "", 400, 50_000)]);
        for state in [no_rows, unlabeled] {
            assert_eq!(
                serde_json::to_value(neighbor_rows(&state)).unwrap(),
                serde_json::json!([{
                    "address": "192.0.2.1",
                    "remote_asn": 64500,
                    "status": "unavailable",
                    "note": "no suggestion: limits not reported; \
                             the daemon is probably older than this rbgp",
                }])
            );
            assert_eq!(high_limit_detail(std::slice::from_ref(&state)), None);
        }
    }
}
