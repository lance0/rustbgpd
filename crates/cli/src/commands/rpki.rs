//! Bounded RPKI origin, provider-set, and AS_PATH diagnostics.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::IpAddr;

use serde::Serialize;

use crate::connection::{Connection, read_rpc};
use crate::error::CliError;
use crate::output;
use crate::proto::rpki_service_client::RpkiServiceClient;
use crate::proto::{
    AspaLocalRole, AspaPathSegment, AspaSegmentKind, CoveringVrp, ListRpkiCachesRequest,
    ListRpkiCachesResponse, ListVrpsRequest, ListedVrp, LookupAspaRequest, LookupAspaResponse,
    RouteAspaValidation, RouteOriginValidation, ValidateRouteOriginRequest,
    ValidateRouteOriginResponse, VerifyAsPathRequest, VerifyAsPathResponse,
};

#[derive(Debug, Serialize)]
struct JsonCache<'a> {
    address: &'a str,
    connected: bool,
    accepted: Option<JsonAcceptedCache>,
    /// Null from a daemon that predates the field or has no recorded failure.
    last_error: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct JsonAcceptedCache {
    protocol_version: Option<u32>,
    session_id: Option<u32>,
    serial: Option<u32>,
    vrp_v4_count: u64,
    vrp_v6_count: u64,
    aspa_count: u64,
    age_seconds: u64,
    /// Null from a daemon that predates the field.
    effective_expire_seconds: Option<u64>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct JsonCoveringVrp {
    prefix: String,
    max_length: u32,
    origin_asn: u32,
    authorizes: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct JsonValidation {
    prefix: String,
    origin_asn: u32,
    validation: String,
    complete: bool,
    omitted: u64,
    covering_vrps: Vec<JsonCoveringVrp>,
}

fn validation_label(value: i32) -> &'static str {
    match RouteOriginValidation::try_from(value).unwrap_or(RouteOriginValidation::Unspecified) {
        RouteOriginValidation::Valid => "valid",
        RouteOriginValidation::Invalid => "invalid",
        RouteOriginValidation::NotFound => "not_found",
        RouteOriginValidation::Unspecified => "unspecified",
    }
}

fn row_prefix(row: &CoveringVrp) -> String {
    format!("{}/{}", row.prefix, row.prefix_length)
}

fn to_json(response: &ValidateRouteOriginResponse) -> JsonValidation {
    JsonValidation {
        prefix: response.prefix.clone(),
        origin_asn: response.origin_asn,
        validation: validation_label(response.validation).to_string(),
        complete: response.complete,
        omitted: response.omitted,
        covering_vrps: response
            .covering_vrps
            .iter()
            .map(|row| JsonCoveringVrp {
                prefix: row_prefix(row),
                max_length: row.max_length,
                origin_asn: row.origin_asn,
                authorizes: row.authorizes,
            })
            .collect(),
    }
}

fn render_human(response: &ValidateRouteOriginResponse) -> String {
    let mut rendered = String::new();
    writeln!(rendered, "Prefix: {}", response.prefix).expect("writing to String cannot fail");
    writeln!(rendered, "Origin ASN: {}", response.origin_asn)
        .expect("writing to String cannot fail");
    writeln!(
        rendered,
        "Validation: {}",
        validation_label(response.validation)
    )
    .expect("writing to String cannot fail");
    if response.covering_vrps.is_empty() {
        writeln!(rendered, "Covering VRPs: none").expect("writing to String cannot fail");
    } else {
        writeln!(rendered, "Covering VRPs:").expect("writing to String cannot fail");
        writeln!(
            rendered,
            "{:<43} {:>10} {:>12} {:>10}",
            "Prefix", "MaxLength", "Origin ASN", "Authorizes"
        )
        .expect("writing to String cannot fail");
        for row in &response.covering_vrps {
            writeln!(
                rendered,
                "{:<43} {:>10} {:>12} {:>10}",
                row_prefix(row),
                row.max_length,
                row.origin_asn,
                if row.authorizes { "yes" } else { "no" }
            )
            .expect("writing to String cannot fail");
        }
    }
    if response.complete {
        writeln!(rendered, "Listing: complete").expect("writing to String cannot fail");
    } else {
        writeln!(
            rendered,
            "Listing: incomplete ({} omitted)",
            response.omitted
        )
        .expect("writing to String cannot fail");
    }
    rendered
}

fn split_prefix(prefix: &str) -> Result<(String, u32), CliError> {
    let (address, length) = prefix.split_once('/').ok_or_else(|| {
        CliError::Argument("PREFIX must be CIDR text such as 192.0.2.0/24".to_string())
    })?;
    if length.contains('/') {
        return Err(CliError::Argument(
            "PREFIX must contain exactly one slash".to_string(),
        ));
    }
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| CliError::Argument("PREFIX address must be valid IPv4 or IPv6".to_string()))?;
    let length = length
        .parse::<u32>()
        .map_err(|_| CliError::Argument("PREFIX length must be an integer".to_string()))?;
    let valid = match address {
        IpAddr::V4(_) => length <= 32,
        IpAddr::V6(_) => length <= 128,
    };
    if !valid {
        return Err(CliError::Argument(format!(
            "PREFIX length {length} is out of range for {address}"
        )));
    }
    Ok((address.to_string(), length))
}

async fn fetch(
    connection: Connection,
    prefix: &str,
    origin_asn: u32,
) -> Result<ValidateRouteOriginResponse, CliError> {
    let (prefix, prefix_length) = split_prefix(prefix)?;
    let mut client =
        RpkiServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    Ok(read_rpc(
        "ValidateRouteOrigin",
        client.validate_route_origin(ValidateRouteOriginRequest {
            prefix,
            prefix_length: Some(prefix_length),
            origin_asn,
        }),
    )
    .await?
    .into_inner())
}

/// Validate one route prefix and origin against the daemon's current VRPs.

#[derive(Debug, Serialize, PartialEq, Eq)]
struct JsonListedVrp {
    prefix: String,
    max_length: u32,
    origin_asn: u32,
}

fn listed_vrp_prefix(row: &ListedVrp) -> String {
    format!("{}/{}", row.prefix, row.prefix_length)
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct JsonVrps {
    vrps: Vec<JsonListedVrp>,
}

fn vrps_json(rows: &[ListedVrp]) -> JsonVrps {
    JsonVrps {
        vrps: rows
            .iter()
            .map(|row| JsonListedVrp {
                prefix: listed_vrp_prefix(row),
                max_length: row.max_length,
                origin_asn: row.origin_asn,
            })
            .collect(),
    }
}

fn render_vrps_human(rows: &[ListedVrp]) -> String {
    let mut rendered = String::new();
    if rows.is_empty() {
        rendered.push_str("VRPs: none\n");
        return rendered;
    }
    writeln!(
        rendered,
        "{:<43} {:>10} {:>12}",
        "Prefix", "MaxLength", "Origin ASN"
    )
    .expect("writing to String cannot fail");
    for row in rows {
        writeln!(
            rendered,
            "{:<43} {:>10} {:>12}",
            listed_vrp_prefix(row),
            row.max_length,
            row.origin_asn
        )
        .expect("writing to String cannot fail");
    }
    rendered
}

fn list_walk_error(status: tonic::Status) -> CliError {
    if status.code() == tonic::Code::Aborted {
        return CliError::Rpc(
            "aborted: the VRP table changed during the list; start again".to_string(),
        );
    }
    if status.code() == tonic::Code::InvalidArgument && status.message().contains("page_token") {
        return CliError::Rpc(format!(
            "invalid argument: {}; start the list again",
            status.message()
        ));
    }
    status.into()
}

/// List effective VRPs, walking every page of the daemon's current table.
pub async fn list(
    connection: Connection,
    prefix: Option<&str>,
    below: bool,
    origin_asn: Option<u32>,
    json: bool,
) -> Result<(), CliError> {
    let (prefix, prefix_length) = match prefix {
        Some(prefix) => {
            let (address, length) = split_prefix(prefix)?;
            (address, Some(length))
        }
        None => (String::new(), None),
    };
    let mut client =
        RpkiServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let mut request = ListVrpsRequest {
        prefix,
        prefix_length,
        below,
        origin_asn,
        page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
        page_token: String::new(),
    };
    let mut vrps = Vec::new();
    let mut seen_tokens = HashSet::from([String::new()]);
    loop {
        let page = read_rpc("ListVrps", client.list_vrps(request.clone()))
            .await
            .map_err(list_walk_error)?
            .into_inner();
        crate::commands::rib::check_page_token(&mut seen_tokens, &page.next_page_token)?;
        vrps.extend(page.vrps);
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    if json {
        output::print_json_pretty(&vrps_json(&vrps))?;
    } else {
        output::print_text(&render_vrps_human(&vrps))?;
    }
    Ok(())
}

pub async fn validate(
    connection: Connection,
    prefix: &str,
    origin_asn: u32,
    json: bool,
) -> Result<(), CliError> {
    let response = fetch(connection, prefix, origin_asn).await?;
    if json {
        output::print_json_pretty(&to_json(&response))?;
    } else {
        output::print_text(&render_human(&response))?;
    }
    Ok(())
}

fn render_caches_human(response: &ListRpkiCachesResponse) -> String {
    let mut rendered = String::new();
    if response.caches.is_empty() {
        rendered.push_str("RPKI caches: none\n");
    } else {
        writeln!(
            rendered,
            "{:<45} {:<12} {:>10} {:>10} {:>10} {:>10} {:>10}",
            "Address", "State", "VRP v4", "VRP v6", "ASPAs", "Age(s)", "Expire(s)"
        )
        .unwrap();
        for cache in &response.caches {
            if let Some(accepted) = &cache.accepted {
                writeln!(
                    rendered,
                    "{:<45} {:<12} {:>10} {:>10} {:>10} {:>10} {:>10}",
                    cache.address,
                    if cache.connected {
                        "connected"
                    } else {
                        "retained"
                    },
                    accepted.vrp_v4_count,
                    accepted.vrp_v6_count,
                    accepted.aspa_count,
                    accepted.age_seconds,
                    accepted
                        .effective_expire_seconds
                        .map_or_else(|| "-".to_string(), |seconds| seconds.to_string())
                )
                .unwrap();
            } else {
                writeln!(
                    rendered,
                    "{:<45} {:<12} {:>10} {:>10} {:>10} {:>10} {:>10}",
                    cache.address,
                    if cache.connected {
                        "syncing"
                    } else {
                        "disconnected"
                    },
                    "-",
                    "-",
                    "-",
                    "-",
                    "-"
                )
                .unwrap();
            }
            if let Some(last_error) = &cache.last_error {
                writeln!(rendered, "  Last error: {last_error}").unwrap();
            }
        }
    }
    if response.complete {
        rendered.push_str("Listing: complete\n");
    } else {
        writeln!(
            rendered,
            "Listing: incomplete ({} omitted)",
            response.omitted
        )
        .unwrap();
    }
    rendered
}

fn caches_json(response: &ListRpkiCachesResponse) -> serde_json::Value {
    let rows: Vec<_> = response
        .caches
        .iter()
        .map(|cache| JsonCache {
            address: &cache.address,
            connected: cache.connected,
            accepted: cache.accepted.as_ref().map(|state| JsonAcceptedCache {
                protocol_version: state.protocol_version,
                session_id: state.session_id,
                serial: state.serial,
                vrp_v4_count: state.vrp_v4_count,
                vrp_v6_count: state.vrp_v6_count,
                aspa_count: state.aspa_count,
                age_seconds: state.age_seconds,
                effective_expire_seconds: state.effective_expire_seconds,
            }),
            last_error: cache.last_error.as_deref(),
        })
        .collect();
    serde_json::json!({ "caches": rows, "complete": response.complete, "omitted": response.omitted })
}

pub async fn caches(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        RpkiServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = read_rpc("ListCaches", client.list_caches(ListRpkiCachesRequest {}))
        .await?
        .into_inner();
    if json {
        output::print_json_pretty(&caches_json(&response))?;
    } else {
        output::print_text(&render_caches_human(&response))?;
    }
    Ok(())
}

/// The receiving speaker's local role, with an explicit unconfigured choice.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum LocalRole {
    None,
    Provider,
    Customer,
    Peer,
    #[value(name = "route_server", alias = "rs")]
    RouteServer,
    #[value(name = "route_server_client", alias = "rs-client")]
    RsClient,
}

impl LocalRole {
    const fn to_proto(self) -> AspaLocalRole {
        match self {
            Self::None => AspaLocalRole::None,
            Self::Provider => AspaLocalRole::Provider,
            Self::Customer => AspaLocalRole::Customer,
            Self::Peer => AspaLocalRole::Peer,
            Self::RouteServer => AspaLocalRole::RouteServer,
            Self::RsClient => AspaLocalRole::RsClient,
        }
    }
}

/// Validate literal syntax in Clap so malformed input exits with usage status.
pub fn parse_aspa_literal(path: &str) -> Result<String, String> {
    parse_aspa_path(path)
        .map(|_| path.to_owned())
        .map_err(|error| error.to_string())
}

/// Parse the display grammar: decimal ASNs, whitespace, and `{ASN ASN}` sets.
/// Empty input is a legitimate empty path whose ASPA verdict is Invalid.
fn parse_aspa_path(path: &str) -> Result<Vec<AspaPathSegment>, CliError> {
    fn invalid() -> CliError {
        CliError::Argument(
            "AS_PATH requires nonzero decimal ASNs and nonempty, unnested {AS_SET} groups".into(),
        )
    }
    if path.len() > 65_536 {
        return Err(CliError::Argument(
            "AS_PATH text exceeds 65536 bytes".into(),
        ));
    }
    let separated = path.replace('{', " { ").replace('}', " } ");
    let mut segments = Vec::new();
    let mut asns = Vec::new();
    let mut in_set = false;
    let mut count = 0;
    for token in separated.split_whitespace() {
        match token {
            "{" if !in_set => {
                if !asns.is_empty() {
                    segments.push(AspaPathSegment {
                        kind: AspaSegmentKind::Sequence as i32,
                        asns: std::mem::take(&mut asns),
                    });
                }
                in_set = true;
            }
            "}" if in_set && !asns.is_empty() => {
                segments.push(AspaPathSegment {
                    kind: AspaSegmentKind::Set as i32,
                    asns: std::mem::take(&mut asns),
                });
                in_set = false;
            }
            "{" | "}" => return Err(invalid()),
            _ => {
                if !token.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid());
                }
                let asn = token.parse::<u32>().map_err(|_| invalid())?;
                if asn == 0 {
                    return Err(invalid());
                }
                count += 1;
                if count > 4096 {
                    return Err(CliError::Argument("AS_PATH exceeds 4096 ASNs".into()));
                }
                asns.push(asn);
            }
        }
    }
    if in_set {
        return Err(invalid());
    }
    if !asns.is_empty() {
        segments.push(AspaPathSegment {
            kind: AspaSegmentKind::Sequence as i32,
            asns,
        });
    }
    Ok(segments)
}

fn aspa_json(response: &LookupAspaResponse) -> serde_json::Value {
    serde_json::json!({
        "customer_asn": response.customer_asn,
        "found": response.found,
        "provider_asns": response.provider_asns,
        "complete": response.complete,
        "omitted": response.omitted,
    })
}

fn aspa_human(response: &LookupAspaResponse) -> String {
    let providers = if response.found {
        if response.provider_asns.is_empty() {
            "(empty provider set)".to_string()
        } else {
            response
                .provider_asns
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        }
    } else {
        "no attestation".to_string()
    };
    let listing = if response.complete {
        "complete".to_string()
    } else {
        format!("incomplete ({} omitted)", response.omitted)
    };
    format!(
        "Customer ASN: {}\nProviders: {providers}\nListing: {listing}\n",
        response.customer_asn
    )
}

fn aspa_validation_label(value: i32) -> &'static str {
    match RouteAspaValidation::try_from(value).unwrap_or(RouteAspaValidation::Unspecified) {
        RouteAspaValidation::Valid => "valid",
        RouteAspaValidation::Invalid => "invalid",
        RouteAspaValidation::Unknown => "unknown",
        RouteAspaValidation::Unspecified => "unspecified",
    }
}

impl Serialize for crate::proto::AspaInvalidHop {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut hop = serializer.serialize_struct("AspaInvalidHop", 2)?;
        hop.serialize_field("customer_asn", &self.customer_asn)?;
        hop.serialize_field("provider_asn", &self.provider_asn)?;
        hop.end()
    }
}

impl std::fmt::Display for crate::proto::AspaInvalidHop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "NotProviderPlus: customer {} / provider {}",
            self.customer_asn, self.provider_asn
        )
    }
}

fn path_json(response: &VerifyAsPathResponse) -> serde_json::Value {
    serde_json::json!({
        "validation": aspa_validation_label(response.validation),
        "invalid_hop": response.invalid_hop,
    })
}

fn path_human(response: &VerifyAsPathResponse) -> String {
    let mut rendered = format!(
        "Validation: {}\n",
        aspa_validation_label(response.validation)
    );
    if let Some(hop) = &response.invalid_hop {
        writeln!(rendered, "{hop}").unwrap();
    }
    rendered
}

pub async fn aspa(connection: Connection, customer_asn: u32, json: bool) -> Result<(), CliError> {
    let mut client =
        RpkiServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = read_rpc(
        "LookupAspa",
        client.lookup_aspa(LookupAspaRequest { customer_asn }),
    )
    .await?
    .into_inner();
    if json {
        output::print_json_pretty(&aspa_json(&response))?;
    } else {
        output::print_text(&aspa_human(&response))?;
    }
    Ok(())
}

pub async fn verify_path(
    connection: Connection,
    path: &str,
    neighbor_asn: u32,
    role: LocalRole,
    json: bool,
) -> Result<(), CliError> {
    let request = VerifyAsPathRequest {
        segments: parse_aspa_path(path)?,
        neighbor_asn,
        local_role: role.to_proto() as i32,
    };
    let mut client =
        RpkiServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = read_rpc("VerifyAsPath", client.verify_as_path(request))
        .await?
        .into_inner();
    if json {
        output::print_json_pretty(&path_json(&response))?;
    } else {
        output::print_text(&path_human(&response))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::transport::Server;
    use tonic::{Request, Response, Status};

    use crate::connection::connect;
    use rustbgpd_api::proto as server_proto;
    use rustbgpd_api::proto::rpki_service_server::{RpkiService, RpkiServiceServer};

    use super::*;

    #[test]
    fn aspa_literal_parser_preserves_sets_prepends_and_boundaries() {
        assert!(parse_aspa_path("  ").unwrap().is_empty());
        assert_eq!(
            parse_aspa_path("65001 65001 {65002 4294967295} 65003").unwrap(),
            vec![
                AspaPathSegment {
                    kind: AspaSegmentKind::Sequence as i32,
                    asns: vec![65001, 65001]
                },
                AspaPathSegment {
                    kind: AspaSegmentKind::Set as i32,
                    asns: vec![65002, u32::MAX]
                },
                AspaPathSegment {
                    kind: AspaSegmentKind::Sequence as i32,
                    asns: vec![65003]
                },
            ]
        );
        for invalid in [
            "0",
            "4294967296",
            "+1",
            "AS65001",
            "1.2",
            "{}",
            "{1",
            "1}",
            "{{1}}",
            "{1 {2}}",
            "{1,2}",
            "(1 2)",
        ] {
            assert!(parse_aspa_path(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            parse_aspa_path(&"1 ".repeat(4096)).unwrap()[0].asns.len(),
            4096
        );
        assert!(parse_aspa_path(&"1 ".repeat(4097)).is_err());
        assert!(parse_aspa_path(&" ".repeat(65_537)).is_err());
    }

    #[test]
    fn aspa_output_preserves_absence_truncation_and_optional_hop() {
        // Exhaustive construction makes future proto fields a compile-time
        // reminder to extend this complete JSON contract.
        let partial = LookupAspaResponse {
            customer_asn: 1,
            found: true,
            provider_asns: vec![0, 2],
            complete: false,
            omitted: 3,
        };
        assert_eq!(
            aspa_json(&partial),
            serde_json::json!({"customer_asn":1,"found":true,"provider_asns":[0,2],"complete":false,"omitted":3})
        );
        assert_eq!(
            aspa_human(&partial),
            "Customer ASN: 1\nProviders: 0 2\nListing: incomplete (3 omitted)\n"
        );
        let missing = LookupAspaResponse {
            found: false,
            provider_asns: vec![],
            complete: true,
            omitted: 0,
            ..partial
        };
        assert_eq!(
            aspa_json(&missing),
            serde_json::json!({"customer_asn":1,"found":false,"provider_asns":[],"complete":true,"omitted":0})
        );
        assert!(aspa_human(&missing).contains("no attestation"));
        let empty = LookupAspaResponse {
            found: true,
            ..missing
        };
        assert!(aspa_human(&empty).contains("empty provider set"));
        for (state, label) in [
            (RouteAspaValidation::Valid, "valid"),
            (RouteAspaValidation::Invalid, "invalid"),
            (RouteAspaValidation::Unknown, "unknown"),
        ] {
            let result = VerifyAsPathResponse {
                validation: state as i32,
                invalid_hop: None,
            };
            assert_eq!(
                path_json(&result),
                serde_json::json!({"validation":label,"invalid_hop":null})
            );
            assert_eq!(path_human(&result), format!("Validation: {label}\n"));
        }
        let future = VerifyAsPathResponse {
            validation: 99,
            invalid_hop: None,
        };
        assert_eq!(
            path_json(&future),
            serde_json::json!({"validation":"unspecified","invalid_hop":null})
        );
        let invalid = VerifyAsPathResponse {
            validation: RouteAspaValidation::Invalid as i32,
            invalid_hop: Some(crate::proto::AspaInvalidHop {
                customer_asn: 3,
                provider_asn: 2,
            }),
        };
        assert_eq!(
            path_json(&invalid),
            serde_json::json!({"validation":"invalid","invalid_hop":{"customer_asn":3,"provider_asn":2}})
        );
        assert_eq!(
            path_human(&invalid),
            "Validation: invalid\nNotProviderPlus: customer 3 / provider 2\n"
        );
    }

    fn response() -> ValidateRouteOriginResponse {
        ValidateRouteOriginResponse {
            prefix: "192.0.2.0/24".to_string(),
            origin_asn: 64_496,
            validation: RouteOriginValidation::Valid as i32,
            complete: false,
            omitted: 2,
            covering_vrps: vec![
                CoveringVrp {
                    prefix: "192.0.2.0".to_string(),
                    prefix_length: 24,
                    max_length: 24,
                    origin_asn: 64_496,
                    authorizes: true,
                },
                CoveringVrp {
                    prefix: "192.0.0.0".to_string(),
                    prefix_length: 16,
                    max_length: 24,
                    origin_asn: 0,
                    authorizes: false,
                },
            ],
        }
    }

    #[test]
    fn parser_requires_one_valid_cidr() {
        assert_eq!(
            split_prefix("192.0.2.129/24").unwrap(),
            ("192.0.2.129".to_string(), 24)
        );
        assert_eq!(
            split_prefix("2001:db8::1/0").unwrap(),
            ("2001:db8::1".to_string(), 0)
        );
        for invalid in [
            "192.0.2.0",
            "192.0.2.0/24/1",
            "192.0.2.0/nope",
            "192.0.2.0/33",
            "2001:db8::/129",
        ] {
            assert!(split_prefix(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn json_shape_is_exact_and_ordered() {
        assert_eq!(
            serde_json::to_string(&to_json(&response())).unwrap(),
            concat!(
                r#"{"prefix":"192.0.2.0/24","origin_asn":64496,"validation":"valid","complete":false,"omitted":2,"covering_vrps":["#,
                r#"{"prefix":"192.0.2.0/24","max_length":24,"origin_asn":64496,"authorizes":true},"#,
                r#"{"prefix":"192.0.0.0/16","max_length":24,"origin_asn":0,"authorizes":false}]}"#
            )
        );
    }

    #[test]
    fn human_output_is_exact_and_deterministic() {
        assert_eq!(
            render_human(&response()),
            concat!(
                "Prefix: 192.0.2.0/24\n",
                "Origin ASN: 64496\n",
                "Validation: valid\n",
                "Covering VRPs:\n",
                "Prefix                                       MaxLength   Origin ASN Authorizes\n",
                "192.0.2.0/24                                        24        64496        yes\n",
                "192.0.0.0/16                                        24            0         no\n",
                "Listing: incomplete (2 omitted)\n",
            )
        );
        let empty = ValidateRouteOriginResponse {
            prefix: "198.51.100.0/24".to_string(),
            origin_asn: 64_497,
            validation: RouteOriginValidation::NotFound as i32,
            complete: true,
            ..Default::default()
        };
        assert!(render_human(&empty).contains("Covering VRPs: none\nListing: complete\n"));
    }

    #[test]
    fn cache_inventory_human_and_json_are_presence_aware() {
        let response = ListRpkiCachesResponse {
            caches: vec![crate::proto::RpkiCacheState {
                address: "192.0.2.1:3323".to_string(),
                connected: false,
                accepted: Some(crate::proto::AcceptedRpkiCacheState {
                    protocol_version: Some(2),
                    session_id: Some(7),
                    serial: Some(11),
                    vrp_v4_count: 10,
                    vrp_v6_count: 20,
                    aspa_count: 3,
                    age_seconds: 4,
                    effective_expire_seconds: Some(7200),
                }),
                last_error: None,
            }],
            complete: false,
            omitted: 1,
        };
        let human = render_caches_human(&response);
        assert!(human.contains("192.0.2.1:3323"));
        assert!(human.contains("retained"));
        let column = |name: &str| {
            let mut lines = human.lines();
            let end = lines.next().unwrap().find(name).unwrap() + name.len();
            lines.next().unwrap()[..end]
                .rsplit(' ')
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(column("Age(s)"), "4");
        assert_eq!(column("Expire(s)"), "7200");
        assert!(human.ends_with("Listing: incomplete (1 omitted)\n"));
        assert_eq!(
            caches_json(&response),
            serde_json::json!({
                "caches": [{
                    "address": "192.0.2.1:3323", "connected": false,
                    "accepted": { "protocol_version": 2, "session_id": 7, "serial": 11,
                        "vrp_v4_count": 10, "vrp_v6_count": 20, "aspa_count": 3, "age_seconds": 4,
                        "effective_expire_seconds": 7200 },
                    "last_error": null
                }],
                "complete": false, "omitted": 1
            })
        );

        assert_eq!(
            render_caches_human(&ListRpkiCachesResponse::default()),
            "RPKI caches: none\nListing: incomplete (0 omitted)\n"
        );

        let unavailable = ListRpkiCachesResponse {
            caches: vec![crate::proto::RpkiCacheState {
                address: "[2001:db8::1]:3323".to_string(),
                connected: false,
                accepted: None,
                last_error: None,
            }],
            complete: true,
            omitted: 0,
        };
        assert_eq!(
            render_caches_human(&unavailable),
            concat!(
                "Address                                       State            VRP v4     VRP v6      ASPAs     Age(s)  Expire(s)\n",
                "[2001:db8::1]:3323                            disconnected          -          -          -          -          -\n",
                "Listing: complete\n",
            )
        );
    }

    #[test]
    fn cache_last_error_follows_its_row() {
        let response = ListRpkiCachesResponse {
            caches: vec![
                crate::proto::RpkiCacheState {
                    address: "rtr.example.net:3323".to_string(),
                    connected: false,
                    accepted: None,
                    last_error: Some("DNS lookup failed: no such host".to_string()),
                },
                crate::proto::RpkiCacheState {
                    address: "192.0.2.1:3323".to_string(),
                    connected: false,
                    accepted: None,
                    last_error: None,
                },
            ],
            complete: true,
            omitted: 0,
        };
        let human = render_caches_human(&response);
        let lines: Vec<_> = human.lines().collect();
        assert!(lines[1].starts_with("rtr.example.net:3323"));
        assert_eq!(lines[2], "  Last error: DNS lookup failed: no such host");
        assert!(lines[3].starts_with("192.0.2.1:3323"));
        assert_eq!(lines.len(), 5);
        let json = caches_json(&response);
        assert_eq!(
            json["caches"][0]["last_error"],
            "DNS lookup failed: no such host"
        );
        assert!(json["caches"][1]["last_error"].is_null());
    }

    #[derive(Clone)]
    struct MockRpki {
        request: Arc<Mutex<Option<server_proto::ValidateRouteOriginRequest>>>,
    }

    #[tonic::async_trait]
    impl RpkiService for MockRpki {
        async fn lookup_aspa(
            &self,
            _: Request<server_proto::LookupAspaRequest>,
        ) -> Result<Response<server_proto::LookupAspaResponse>, Status> {
            Err(Status::unimplemented("unused by this fixture"))
        }
        async fn verify_as_path(
            &self,
            _: Request<server_proto::VerifyAsPathRequest>,
        ) -> Result<Response<server_proto::VerifyAsPathResponse>, Status> {
            Err(Status::unimplemented("unused by this fixture"))
        }

        async fn list_vrps(
            &self,
            _request: Request<server_proto::ListVrpsRequest>,
        ) -> Result<Response<server_proto::ListVrpsResponse>, Status> {
            Err(Status::unimplemented("unused by this fixture"))
        }

        async fn list_caches(
            &self,
            _request: Request<server_proto::ListRpkiCachesRequest>,
        ) -> Result<Response<server_proto::ListRpkiCachesResponse>, Status> {
            Ok(Response::new(
                server_proto::ListRpkiCachesResponse::default(),
            ))
        }

        async fn validate_route_origin(
            &self,
            request: Request<server_proto::ValidateRouteOriginRequest>,
        ) -> Result<Response<server_proto::ValidateRouteOriginResponse>, Status> {
            *self.request.lock().await = Some(request.into_inner());
            Ok(Response::new(server_proto::ValidateRouteOriginResponse {
                prefix: "192.0.2.0/24".to_string(),
                origin_asn: 64_496,
                validation: server_proto::RouteOriginValidation::Valid as i32,
                complete: false,
                omitted: 2,
                covering_vrps: vec![
                    server_proto::CoveringVrp {
                        prefix: "192.0.2.0".to_string(),
                        prefix_length: 24,
                        max_length: 24,
                        origin_asn: 64_496,
                        authorizes: true,
                    },
                    server_proto::CoveringVrp {
                        prefix: "192.0.0.0".to_string(),
                        prefix_length: 16,
                        max_length: 24,
                        origin_asn: 0,
                        authorizes: false,
                    },
                ],
            }))
        }
    }

    #[tokio::test]
    async fn live_mock_rpc_sends_presence_aware_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(None));
        let server = tokio::spawn(
            Server::builder()
                .add_service(RpkiServiceServer::new(MockRpki {
                    request: Arc::clone(&captured),
                }))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let connection = connect(&format!("http://{address}"), None).await.unwrap();

        let actual = fetch(connection, "192.0.2.129/24", 64_496).await.unwrap();
        assert_eq!(actual, response());
        assert_eq!(
            *captured.lock().await,
            Some(server_proto::ValidateRouteOriginRequest {
                prefix: "192.0.2.129".to_string(),
                prefix_length: Some(24),
                origin_asn: 64_496,
            })
        );
        server.abort();
    }

    #[test]
    fn vrp_list_output_is_exact_in_text_and_json() {
        let rows = vec![
            ListedVrp {
                prefix: "10.0.0.0".to_string(),
                prefix_length: 8,
                max_length: 24,
                origin_asn: 0,
            },
            ListedVrp {
                prefix: "2001:db8::".to_string(),
                prefix_length: 32,
                max_length: 48,
                origin_asn: 64_496,
            },
        ];
        assert_eq!(
            render_vrps_human(&rows),
            concat!(
                "Prefix                                       MaxLength   Origin ASN\n",
                "10.0.0.0/8                                          24            0\n",
                "2001:db8::/32                                       48        64496\n",
            )
        );
        assert_eq!(
            serde_json::to_string(&vrps_json(&rows)).unwrap(),
            concat!(
                r#"{"vrps":["#,
                r#"{"prefix":"10.0.0.0/8","max_length":24,"origin_asn":0},"#,
                r#"{"prefix":"2001:db8::/32","max_length":48,"origin_asn":64496}]}"#
            )
        );
        assert_eq!(render_vrps_human(&[]), "VRPs: none\n");
        assert_eq!(
            serde_json::to_string(&vrps_json(&[])).unwrap(),
            r#"{"vrps":[]}"#
        );
    }
}
