//! Read-only Model Context Protocol server over rustbgpd's gRPC explain
//! surfaces.
//!
//! The server speaks MCP over stdio (newline-delimited JSON-RPC on stdin and
//! stdout) and is a plain gRPC client of a running daemon. An MCP host spawns
//! it as a subprocess on the operator's own workstation; adopting it adds no
//! process to the router.
//!
//! # Read-only by two independent controls
//!
//! 1. **No write tool exists in this binary.** Every tool is registered in
//!    [`TOOL_METHOD_PATHS`] with the gRPC method it calls, and a contract test
//!    fails the build if any entry names a method the daemon classifies as
//!    `mutating` or `operator_only`. There is no call-time gate to bypass and
//!    no hidden tool to enable.
//! 2. **The documented deployment** points the server at a listener capped at
//!    `max_tier = "sensitive_read"` whose principal maps to the `observer`
//!    role.
//!
//! Neither control is sufficient alone. Control 1 is a property of this source
//! tree, not of the daemon: a daemon serving an owner-only Unix socket with no
//! configured principal authorizes the reserved implicit principal
//! `local-operator` at Operator tier, so a colocated deployment hands this
//! process the daemon's highest credentials and only control 1 stands between
//! them and a write. Control 2 is a property of one daemon's configuration,
//! which this process cannot verify and does not attempt to.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::fmt::Write as _;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{ErrorData, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use rustbgpd_api::neighbor_observation::merge_rib_status;
use rustbgpd_api::proto;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tonic::metadata::AsciiMetadataValue;
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::{Request, Status};

/// Every tool this server registers, paired with the gRPC method it calls.
///
/// This is the tool surface's machine-checkable contract. `tests/inventory_contract.rs`
/// asserts each path exists in `docs/reference/grpc-method-inventory.json` and
/// carries a `read` or `sensitive_read` tier, so a write RPC cannot reach the
/// tool surface without failing the build.
pub const TOOL_METHOD_PATHS: &[(&str, &str)] = &[
    (
        "rbgp_explain_export",
        "/rustbgpd.v1.RibService/ExplainAdvertisedRoute",
    ),
    (
        "rbgp_explain_import",
        "/rustbgpd.v1.PolicyService/ExplainImportPolicy",
    ),
    (
        "rbgp_explain_best_path",
        "/rustbgpd.v1.RibService/ExplainBestPath",
    ),
    (
        "rbgp_list_rejected",
        "/rustbgpd.v1.PolicyService/ListRejectedRoutes",
    ),
    (
        "rbgp_list_peers",
        "/rustbgpd.v1.NeighborService/ListNeighbors",
    ),
    ("rbgp_get_health", "/rustbgpd.v1.ControlService/GetHealth"),
    (
        "rbgp_explain_evpn_route",
        "/rustbgpd.v1.RibService/ExplainEvpnRoute",
    ),
    (
        "rbgp_list_session_events",
        "/rustbgpd.v1.EventService/ListSessionEvents",
    ),
    (
        "rbgp_list_route_events",
        "/rustbgpd.v1.RibService/ListRouteEvents",
    ),
    (
        "rbgp_get_policy_stats",
        "/rustbgpd.v1.PolicyService/GetPolicyStats",
    ),
    ("rbgp_test_policy", "/rustbgpd.v1.PolicyService/TestPolicy"),
];

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// The two endpoint families the server accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonEndpoint {
    /// A complete `http://` or `https://` URI.
    Tcp(String),
    /// An absolute Unix-domain socket path.
    Uds(PathBuf),
}

impl DaemonEndpoint {
    /// The URI handed to tonic's channel builder.
    #[must_use]
    pub fn channel_uri(&self) -> String {
        match self {
            Self::Tcp(uri) => uri.clone(),
            Self::Uds(path) => format!("unix://{}", path.display()),
        }
    }
}

/// Parse a daemon endpoint, matching the `birdwatcher-adapter` contract:
/// complete HTTP(S) TCP URIs, or `unix:///absolute/path`.
///
/// # Errors
///
/// Returns [`std::io::ErrorKind::InvalidInput`] for a relative socket path, a
/// bare `unix:` prefix, a scheme this server does not speak, or a URI tonic
/// itself rejects.
pub fn parse_daemon_endpoint(addr: &str) -> Result<DaemonEndpoint, std::io::Error> {
    if let Some(path) = addr.strip_prefix("unix://") {
        if path.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid gRPC endpoint: unix:// path must not be empty",
            ));
        }
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "invalid gRPC endpoint: Unix socket path must be absolute: {}",
                    path.display()
                ),
            ));
        }
        return Ok(DaemonEndpoint::Uds(path));
    }

    if addr.starts_with("unix:") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid gRPC endpoint: use unix:///absolute/path",
        ));
    }

    if !(addr.starts_with("http://") || addr.starts_with("https://")) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid gRPC endpoint: expected http://, https://, or unix:///absolute/path",
        ));
    }

    Endpoint::from_shared(addr.to_string()).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid gRPC endpoint: {error}"),
        )
    })?;
    Ok(DaemonEndpoint::Tcp(addr.to_string()))
}

/// Client-side TLS credentials for the daemon's mutual-TLS listener.
#[derive(clap::Args, Debug, Default)]
pub struct TlsOptions {
    /// PEM CA certificate used to verify the daemon.
    #[arg(long = "grpc-tls-ca-file", env = "RUSTBGPD_GRPC_TLS_CA_FILE")]
    pub ca_file: Option<PathBuf>,
    /// PEM client certificate presented to the daemon.
    #[arg(long = "grpc-tls-cert-file", env = "RUSTBGPD_GRPC_TLS_CERT_FILE")]
    pub cert_file: Option<PathBuf>,
    /// PEM private key for the client certificate.
    #[arg(long = "grpc-tls-key-file", env = "RUSTBGPD_GRPC_TLS_KEY_FILE")]
    pub key_file: Option<PathBuf>,
    /// TLS verification name and SNI; defaults to the HTTPS URI host.
    #[arg(long = "grpc-tls-server-name", env = "RUSTBGPD_GRPC_TLS_SERVER_NAME")]
    pub server_name: Option<String>,
}

impl TlsOptions {
    /// Validate TLS options without reading credential files.
    ///
    /// # Errors
    /// Returns invalid input for incomplete HTTPS credentials or TLS options
    /// on a plaintext TCP or Unix endpoint.
    pub fn validate(&self, endpoint: &DaemonEndpoint) -> Result<(), std::io::Error> {
        let https = matches!(endpoint, DaemonEndpoint::Tcp(uri) if uri.starts_with("https://"));
        let any = self.ca_file.is_some()
            || self.cert_file.is_some()
            || self.key_file.is_some()
            || self.server_name.is_some();
        let message = if https
            && (self.ca_file.is_none() || self.cert_file.is_none() || self.key_file.is_none())
        {
            Some(
                "https:// requires --grpc-tls-ca-file, --grpc-tls-cert-file and --grpc-tls-key-file for mutual TLS",
            )
        } else if !https && any {
            Some("gRPC TLS options require an https:// endpoint")
        } else if self
            .server_name
            .as_ref()
            .is_some_and(|name| name.trim().is_empty())
        {
            Some("--grpc-tls-server-name must not be empty")
        } else {
            None
        };
        message.map_or(Ok(()), |message| {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                message,
            ))
        })
    }

    /// Build a lazy channel, verifying the server and presenting the client identity.
    ///
    /// # Errors
    /// Returns invalid options, unreadable credentials, or invalid TLS configuration.
    pub fn channel(
        &self,
        endpoint: &DaemonEndpoint,
    ) -> Result<Channel, Box<dyn std::error::Error>> {
        self.validate(endpoint)?;
        let mut builder =
            Endpoint::from_shared(endpoint.channel_uri())?.connect_timeout(Duration::from_secs(5));
        if let (Some(ca), Some(cert), Some(key)) = (&self.ca_file, &self.cert_file, &self.key_file)
        {
            let mut tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(std::fs::read(ca)?))
                .identity(Identity::from_pem(
                    std::fs::read(cert)?,
                    std::fs::read(key)?,
                ));
            if let Some(name) = &self.server_name {
                tls = tls.domain_name(name);
            }
            builder = builder.tls_config(tls)?;
        }
        Ok(builder.connect_lazy())
    }
}

/// Attaches a bearer token to every outbound request when one is configured.
#[derive(Clone)]
pub struct BearerInterceptor {
    authorization: Option<AsciiMetadataValue>,
}

impl BearerInterceptor {
    /// Build an interceptor that attaches `authorization` when a token was
    /// configured, and nothing otherwise.
    #[must_use]
    pub fn new(authorization: Option<AsciiMetadataValue>) -> Self {
        Self { authorization }
    }
}

impl Interceptor for BearerInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if let Some(value) = &self.authorization {
            request
                .metadata_mut()
                .insert("authorization", value.clone());
        }
        Ok(request)
    }
}

/// The authenticated channel every generated client is built over.
pub type Upstream = InterceptedService<Channel, BearerInterceptor>;

/// Read a bearer token from `token_file` and render it as an `authorization`
/// metadata value.
///
/// # Errors
///
/// Returns an error when the file cannot be read, is empty, or holds bytes
/// that are not valid ASCII gRPC metadata.
pub fn load_bearer_authorization(
    token_file: Option<&Path>,
) -> Result<Option<AsciiMetadataValue>, std::io::Error> {
    let Some(token_file) = token_file else {
        return Ok(None);
    };
    let raw = std::fs::read(token_file).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("cannot read token file {}: {error}", token_file.display()),
        )
    })?;
    let token = rustbgpd_api::credential_file::bearer_token_text(&raw).map_err(|error| {
        let message = match error {
            rustbgpd_api::credential_file::BearerTokenTextError::Empty => {
                format!("token file is empty: {}", token_file.display())
            }
            rustbgpd_api::credential_file::BearerTokenTextError::NotCarryable => format!(
                "invalid token file {}: the token must be one line of printable ASCII",
                token_file.display()
            ),
        };
        std::io::Error::new(std::io::ErrorKind::InvalidData, message)
    })?;
    let mut value = AsciiMetadataValue::try_from(format!("Bearer {token}")).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "invalid token file {}: the token must be one line of printable ASCII",
                token_file.display()
            ),
        )
    })?;
    value.set_sensitive(true);
    Ok(Some(value))
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

/// Map a `tonic::Status` onto an MCP error.
///
/// `InvalidArgument` and `NotFound` are caller mistakes and map to
/// `invalid_params`; everything else is `internal_error`. `PermissionDenied`
/// names the tier problem explicitly, because that is the failure an operator
/// hits after wiring this server to a listener capped below `sensitive_read`
/// or to a principal without the `observer` role.
#[must_use]
pub fn map_status(status: &Status) -> ErrorData {
    let detail = status.message().to_string();
    match status.code() {
        tonic::Code::InvalidArgument | tonic::Code::NotFound => {
            ErrorData::invalid_params(format!("{}: {detail}", status.code().description()), None)
        }
        tonic::Code::PermissionDenied => ErrorData::internal_error(
            format!(
                "daemon refused the call: {detail}. Every tool here calls a `sensitive_read` \
                 method, so the configured listener needs `max_tier = \"sensitive_read\"` and a \
                 principal mapped to a role that grants it (`observer`)."
            ),
            None,
        ),
        tonic::Code::Unauthenticated => ErrorData::internal_error(
            format!(
                "daemon rejected the credential: {detail}. Check `--grpc-token-file` against the \
                 listener's configured principal."
            ),
            None,
        ),
        code => ErrorData::internal_error(format!("{}: {detail}", code.description()), None),
    }
}

// ---------------------------------------------------------------------------
// Tool parameter and result types
// ---------------------------------------------------------------------------

/// Address family scope accepted by the explain tools.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// Let the daemon apply its own default for the request.
    #[default]
    Unspecified,
    /// IPv4 unicast.
    Ipv4Unicast,
    /// IPv6 unicast.
    Ipv6Unicast,
}

impl Family {
    fn as_proto(self) -> i32 {
        match self {
            Self::Unspecified => proto::AddressFamily::Unspecified as i32,
            Self::Ipv4Unicast => proto::AddressFamily::Ipv4Unicast as i32,
            Self::Ipv6Unicast => proto::AddressFamily::Ipv6Unicast as i32,
        }
    }
}

/// Render a generated enum name as the `snake_case` token the rest of the tool
/// surface uses: `ADDRESS_FAMILY_IPV4_UNICAST` becomes `ipv4_unicast`.
fn strip_enum_prefix(name: &str, prefix: &str) -> String {
    name.strip_prefix(prefix).unwrap_or(name).to_lowercase()
}

fn family_label(value: i32) -> String {
    proto::AddressFamily::try_from(value).map_or_else(
        |_| format!("unknown({value})"),
        |family| strip_enum_prefix(family.as_str_name(), "ADDRESS_FAMILY_"),
    )
}

/// "Why is this prefix not advertised to that peer?"
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct ExplainExportParams {
    /// Peer the route would be advertised to; link-local IPv6 uses `fe80::1%eth0`.
    pub peer_address: String,
    /// Prefix to explain, without the length (e.g. `203.0.113.0`).
    pub prefix: String,
    /// Prefix length in bits.
    pub prefix_length: u32,
}

/// One rung of the export decision ladder.
#[derive(Debug, Serialize, JsonSchema)]
pub struct GateStep {
    /// Position in live evaluation order, starting at 1.
    pub step: u32,
    /// Stable gate name (`split_horizon`, `rr_reflection`, `export_policy`, ...).
    pub gate: String,
    /// Reason code for this step.
    pub code: String,
    /// `pass`, `stop`, `not_applicable`, or `unspecified`.
    pub verdict: String,
    /// Human-readable detail; not a stable machine-parsable grammar.
    pub detail: String,
}

/// The export-gate ladder plus the decision it produced.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ExplainExportResult {
    /// `advertise`, `deny`, `no_best_route`, or `unsupported_family`.
    pub decision: String,
    /// Peer the explain was scoped to.
    pub peer_address: String,
    /// Prefix explained, in CIDR form.
    pub prefix: String,
    /// Next hop the route would carry.
    pub next_hop: String,
    /// Adj-RIB-In source peer of the explained route.
    pub route_peer_address: String,
    /// Full gate ladder in live evaluation order. A `stop` step names the gate
    /// that halted the route.
    pub gates: Vec<GateStep>,
    /// The gate that stopped the route, when one did.
    pub stopped_at_gate: Option<String>,
    /// Reason codes and messages attached to the decision.
    pub reasons: Vec<ReasonLine>,
    /// Attribute modifications export policy would apply, rendered as
    /// `field = value` lines. Empty when policy changes nothing.
    pub modifications: Vec<String>,
    /// True when the decision is `advertise` but an identical route already
    /// sits in the advertised state, so the live path suppresses
    /// re-announcement. Send-side state only — it never means the peer holds
    /// the route.
    pub already_advertised: bool,
}

/// A decision reason code with its message.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ReasonLine {
    /// Stable `snake_case` reason code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

/// "Why didn't this prefix come in?"
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct ExplainImportParams {
    /// Peer whose cache to consult; link-local IPv6 uses `fe80::1%eth0`.
    pub peer_address: String,
    /// Prefix to explain, without the length.
    pub prefix: String,
    /// Prefix length in bits.
    pub prefix_length: u32,
    /// Address family scope. Defaults to unspecified.
    #[serde(default)]
    pub family: Family,
    /// RFC 7911 path identifier. Omit to return every matching path.
    #[serde(default)]
    pub path_id: Option<u32>,
}

/// One cached import decision.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ImportMatch {
    /// `permit`, `deny`, `withdrawn`, `evicted`, `stale`, `not_seen`,
    /// `cache_disabled`, or `no_session`. The last three are configuration or
    /// session facts, not "the prefix was rejected".
    pub outcome: String,
    /// Prefix this match covers, in CIDR form.
    pub prefix: String,
    /// RFC 7911 path identifier.
    pub path_id: u32,
    /// Deciding chain member, or `chain_default_permit`. Empty for an inline
    /// deny or an absent chain.
    pub matched_policy: String,
    /// RPKI origin-validation state at evaluation time.
    pub rpki_validation: String,
    /// ASPA path-verification state at evaluation time.
    pub aspa_validation: String,
    /// Attribute modifications applied on import, as `field = value` lines.
    pub modifications: Vec<String>,
    /// Per-term rendered trace lines for an rpol member, in walk order. Empty
    /// for TOML members.
    pub statements: Vec<String>,
}

/// Cached import decisions for one prefix on one session.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ExplainImportResult {
    /// Peer whose cache was consulted.
    pub peer_address: String,
    /// Prefix explained, in CIDR form.
    pub prefix: String,
    /// Address family the request was scoped to.
    pub family: String,
    /// The session's current import-policy generation. A match recorded under
    /// an older generation reports the `stale` outcome.
    pub current_policy_generation: u64,
    /// One entry per cached `(peer, prefix, path_id)` the request resolves to.
    pub matches: Vec<ImportMatch>,
}

/// "Which path won for this prefix, and why?"
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct ExplainBestPathParams {
    /// Prefix to explain, without the length.
    pub prefix: String,
    /// Prefix length in bits.
    pub prefix_length: u32,
    /// Optional peer to scope the explanation to. Empty gives the global view.
    #[serde(default)]
    pub peer_address: String,
}

/// One non-winning path and the step that eliminated it.
#[derive(Debug, Serialize, JsonSchema)]
pub struct BestPathCandidateLine {
    /// Adj-RIB-In source peer of this candidate.
    pub peer_address: String,
    /// Candidate's next hop.
    pub next_hop: String,
    /// `AS_PATH` rendering.
    pub as_path: String,
    /// Decisive best-path step against the winner, in the stable `snake_case`
    /// step vocabulary.
    pub vs_best_reason: String,
    /// Compared values behind `vs_best_reason`, candidate's value first.
    /// Human-oriented text, not a stable grammar.
    pub vs_best_detail: String,
    /// Equal-cost multipath eligibility versus the best route.
    pub multipath: String,
}

/// Best-path selection and retained candidates, including ineligible paths.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ExplainBestPathResult {
    /// Prefix explained, in CIDR form.
    pub prefix: String,
    /// Peer the explanation was scoped to; empty for the global view.
    pub peer_address: String,
    /// Source peer of the winning path; empty when no retained path is eligible.
    pub best_peer_address: String,
    /// Next hop of the winning path; empty when no retained path is eligible.
    pub best_next_hop: String,
    /// `AS_PATH` of the winning path; empty when no retained path is eligible.
    pub best_as_path: String,
    /// The step at which the eligible runner-up was eliminated, or `only_path`.
    /// Empty when all retained candidates are ineligible.
    pub best_reason: String,
    /// Compared values behind `best_reason`, winner's value first.
    /// Empty when there is no eligible runner-up.
    pub best_reason_detail: String,
    /// Every non-best path the RIB knows for the prefix, in the daemon's order.
    pub candidates: Vec<BestPathCandidateLine>,
}

/// "What did this peer send that we threw away?"
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct ListRejectedParams {
    /// Peer whose retention store to list; link-local IPv6 uses `fe80::1%eth0`.
    pub peer_address: String,
    /// Maximum rejections to return. `0` or omitted returns everything the
    /// daemon retained; a smaller value sets `truncated` when it bites.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// One retained rejection.
#[derive(Debug, Serialize, JsonSchema)]
pub struct RejectedRouteLine {
    /// Prefix, in CIDR form.
    pub prefix: String,
    /// RFC 7911 path identifier.
    pub path_id: u32,
    /// Canonical `snake_case` reject-reason token.
    pub reason: String,
    /// Sub-mechanism detail: matched policy name, or the gate's sub-reason.
    pub reason_detail: String,
    /// Wire next hop the rejected announcement carried.
    pub next_hop: String,
    /// `AS_PATH` rendering; truncated with a trailing ellipsis at the retention
    /// byte budget.
    pub as_path: String,
    /// RPKI origin-validation state at rejection time.
    pub rpki_validation: String,
    /// ASPA path-verification state at rejection time.
    pub aspa_validation: String,
    /// Rejection wall-clock time as Unix nanoseconds.
    pub rejected_at_unix_ns: i64,
}

/// Retained rejections for one peer, with the retention state that gives an
/// empty listing its meaning.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ListRejectedResult {
    /// Peer whose store was listed.
    pub peer_address: String,
    /// Whether the session retains rejected routes at all. When this is false
    /// an empty `routes` list is a configuration fact and says nothing about
    /// whether routes were rejected.
    pub retention_enabled: bool,
    /// The session's retention cap; occupancy alone does not establish eviction.
    pub capacity: u32,
    /// Human-readable statement of what an empty or full listing means here.
    pub retention_note: String,
    /// Currently retained rejections, in the order the daemon returned them.
    pub routes: Vec<RejectedRouteLine>,
    /// Rejections the daemon returned that `limit` cut from `routes`. `0` means
    /// the list is complete with respect to what the daemon retained.
    pub truncated_by_limit: usize,
    /// Older retained rejections this session's bounded store displaced since
    /// its last reset. Absent when the daemon predates the field.
    pub evictions_since_reset: Option<u64>,
}

/// Exact EVPN route key, mirroring the `rbgp evpn explain` selector vocabulary.
///
/// Every variant is an exact key, not a filter. Type 2 with `ip` omitted
/// selects the MAC-only key rather than every host IP under that MAC.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "route_type", rename_all = "snake_case")]
pub enum EvpnKey {
    /// Type 2 MAC/IP. Omitting `ip` selects the MAC-only key.
    MacIp {
        /// Ethernet Tag; `0` for a single-tag EVI.
        #[serde(default)]
        ethernet_tag: u32,
        /// MAC address, colon-separated.
        mac: String,
        /// Exact host address. Omit for the MAC-only key.
        #[serde(default)]
        ip: Option<String>,
    },
    /// Type 3 inclusive multicast, by exact originator.
    Imet {
        /// Ethernet Tag; `0` for a single-tag EVI.
        #[serde(default)]
        ethernet_tag: u32,
        /// Originating VTEP address.
        originator_ip: String,
    },
    /// Type 4 Ethernet Segment route, by exact segment and originator.
    Es {
        /// Ethernet Segment Identifier.
        esi: String,
        /// Originating VTEP address.
        originator_ip: String,
    },
    /// Type 5 IP prefix. Host bits must be zero.
    IpPrefix {
        /// Ethernet Tag; `0` for a single-tag EVI.
        #[serde(default)]
        ethernet_tag: u32,
        /// Canonical CIDR prefix.
        prefix: String,
    },
    /// Type 1 per-ES Ethernet A-D. The Ethernet Tag is always `MAX_ET` and is
    /// not a caller parameter.
    EadPerEs {
        /// Ethernet Segment Identifier.
        esi: String,
    },
    /// Type 1 per-EVI Ethernet A-D. `MAX_ET` is not a per-EVI key.
    EadPerEvi {
        /// Ethernet Segment Identifier.
        esi: String,
        /// Ethernet Tag; must not be `MAX_ET`.
        ethernet_tag: u32,
    },
}

impl EvpnKey {
    fn into_selector(self, rd: String) -> proto::EvpnRouteSelector {
        use proto::evpn_route_selector::Route;
        let route = match self {
            Self::MacIp {
                ethernet_tag,
                mac,
                ip,
            } => Route::MacIp(proto::EvpnMacIpSelector {
                ethernet_tag,
                mac,
                ip: ip.unwrap_or_default(),
            }),
            Self::Imet {
                ethernet_tag,
                originator_ip,
            } => Route::Imet(proto::EvpnImetSelector {
                ethernet_tag,
                originator_ip,
            }),
            Self::Es { esi, originator_ip } => {
                Route::Es(proto::EvpnEsSelector { esi, originator_ip })
            }
            Self::IpPrefix {
                ethernet_tag,
                prefix,
            } => Route::IpPrefix(proto::EvpnIpPrefixSelector {
                ethernet_tag,
                prefix,
            }),
            // MAX_ET identifies the per-ES form; the caller does not supply it.
            Self::EadPerEs { esi } => Route::EadPerEs(proto::EvpnEadSelector {
                esi,
                ethernet_tag: u32::MAX,
            }),
            Self::EadPerEvi { esi, ethernet_tag } => {
                Route::EadPerEvi(proto::EvpnEadSelector { esi, ethernet_tag })
            }
        };
        proto::EvpnRouteSelector {
            rd,
            route: Some(route),
        }
    }
}

/// "What happened to this exact EVPN route?"
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct ExplainEvpnRouteParams {
    /// Route Distinguisher, `asn:nn` or `ip:nn`.
    pub rd: String,
    /// The exact route key.
    pub key: EvpnKey,
    /// Optional peer whose retained accepted state to look up. Absence of
    /// retained state is not an import-rejection explanation.
    #[serde(default)]
    pub received_from: Option<String>,
    /// Optional peer to evaluate current export eligibility toward.
    #[serde(default)]
    pub advertised_to: Option<String>,
}

/// One EVPN route as the daemon holds it.
#[derive(Debug, Serialize, JsonSchema)]
pub struct EvpnRouteLine {
    /// RFC 7432 route type (1-5).
    pub route_type: u32,
    /// Route Distinguisher.
    pub rd: String,
    /// Ethernet Segment Identifier; empty when the type carries none.
    pub esi: String,
    /// Ethernet Tag as the daemon renders it.
    pub ethernet_tag: String,
    /// MAC address; empty for types that carry none.
    pub mac: String,
    /// Host IP; empty for types that carry none.
    pub ip: String,
    /// Type 5 prefix; empty for other types.
    pub prefix: String,
    /// Next hop.
    pub next_hop: String,
    /// Peer this route came from; empty when locally originated.
    pub peer_address: String,
    /// `AS_PATH` rendering.
    pub as_path: String,
    /// MPLS label 1.
    pub label: u32,
}

/// Current export evaluation toward one peer.
#[derive(Debug, Serialize, JsonSchema)]
pub struct EvpnExportResult {
    /// Peer the export was evaluated toward.
    pub peer_address: String,
    /// `advertise`, `deny`, `no_best_route`, or `unsupported_family`.
    pub decision: String,
    /// Full gate ladder in live evaluation order.
    pub gates: Vec<GateStep>,
    /// The gate that stopped the route, when one did.
    pub stopped_at_gate: Option<String>,
    /// Reason codes and messages attached to the decision.
    pub reasons: Vec<ReasonLine>,
    /// Attribute modifications export policy would apply.
    pub modifications: Vec<String>,
    /// Dry-run staged result from the installed best. No state was changed.
    pub staged: Option<EvpnRouteLine>,
    /// Committed local Adj-RIB-Out entry. This is send-side state only: it is
    /// not proof the peer received or installed the route.
    pub advertised: Option<EvpnRouteLine>,
    /// True when an identical route already sits in the advertised state.
    pub already_advertised: bool,
    /// True when outbound state for this peer has pending work.
    pub outbound_dirty: bool,
}

/// Selection and export story for one exact EVPN route.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ExplainEvpnRouteResult {
    /// Installed Loc-RIB route. **Read `selection_note` before trusting this**
    /// — while selection is deferred it can differ from fresh selection.
    pub best: Option<EvpnRouteLine>,
    /// Fresh selection winner, recomputed for this query.
    pub selection_best: Option<EvpnRouteLine>,
    /// The requested source when it is not the fresh winner, otherwise the
    /// winner's runner-up.
    pub compared: Option<EvpnRouteLine>,
    /// How many candidates the selection considered.
    pub candidate_count: u64,
    /// Why `selection_best` beats `compared`. Absent when nothing was compared.
    pub selection_reason: Option<ReasonLine>,
    /// True when selection is deferred, so `best` may be stale.
    pub selection_deferred: bool,
    /// Plain statement of whether `best` is current. Always populated.
    pub selection_note: String,
    /// Peer whose retained accepted state was looked up; empty when none was
    /// requested.
    pub received_from: String,
    /// The retained accepted route from that peer, when one is retained.
    pub received: Option<EvpnRouteLine>,
    /// What the `received` field does and does not establish. Always populated.
    pub received_note: String,
    /// Current export evaluation, when `advertised_to` was supplied.
    pub export: Option<EvpnExportResult>,
}

/// No parameters.
#[derive(Debug, Default, Deserialize, Serialize, JsonSchema)]
pub struct NoParams {}

/// One configured neighbor.
#[derive(Debug, Serialize, JsonSchema)]
pub struct PeerLine {
    /// Neighbor address, scoped as `fe80::1%eth0` for a link-local neighbor.
    /// An interface-only neighbor reads as its learned
    /// address on its interface (`fe80::2%swp1`), or its interface until it
    /// learns one.
    pub address: String,
    /// Peer AS: the configured number, or the AS the session negotiated for
    /// `remote_asn = "external"`/`"internal"` (0 while it is down).
    pub peer_as: u32,
    /// BGP FSM state.
    pub state: String,
    /// Seconds in the current state.
    pub uptime_seconds: u64,
    /// Routes accepted from this peer.
    pub routes_received: u64,
    /// Routes advertised to this peer. `null` when the RIB summary was
    /// unavailable for this row; the sibling `rib_status` names the reason.
    pub routes_advertised: Option<u64>,
    /// RIB summary state for this row: `available`, `timeout`, `unavailable`
    /// or `unbound`. An older daemon is `available` for an ordinary row and
    /// `unbound` for an interface-only neighbor with no RIB identity.
    pub rib_status: String,
}

/// Keep empty/local sources empty and preserve already scoped responses.
fn scoped_peer_address(address: &str, interface: &str) -> String {
    if address.is_empty() || interface.is_empty() || address.contains('%') {
        address.to_owned()
    } else {
        format!("{address}%{interface}")
    }
}

/// See [`PeerLine::address`].
fn neighbor_address(neighbor: &proto::NeighborState) -> String {
    let Some(config) = neighbor.config.as_ref() else {
        return String::new();
    };
    match (
        config.address.is_empty(),
        neighbor.learned_peer_address.is_empty(),
    ) {
        (true, true) => config.interface.clone(),
        (true, false) => scoped_peer_address(&neighbor.learned_peer_address, &config.interface),
        (false, _) => scoped_peer_address(&config.address, &config.interface),
    }
}

/// See [`PeerLine::peer_as`].
fn neighbor_peer_as(neighbor: &proto::NeighborState) -> u32 {
    let Some(config) = neighbor.config.as_ref() else {
        return 0;
    };
    match proto::RemoteAsnMode::try_from(config.remote_asn_mode) {
        Ok(proto::RemoteAsnMode::External | proto::RemoteAsnMode::Internal) => neighbor
            .negotiated_session
            .as_ref()
            .and_then(|negotiated| negotiated.remote_asn)
            .unwrap_or(0),
        _ => config.remote_asn,
    }
}

fn peer_line(neighbor: &proto::NeighborState) -> PeerLine {
    PeerLine {
        address: neighbor_address(neighbor),
        peer_as: neighbor_peer_as(neighbor),
        state: session_state_label(neighbor.state),
        uptime_seconds: neighbor.uptime_seconds,
        routes_received: neighbor.prefixes_received,
        routes_advertised: neighbor.observed_prefixes_sent(),
        rib_status: neighbor.rib_status_label().to_owned(),
    }
}

/// The neighbor table.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ListPeersResult {
    /// Configured neighbors, ordered numerically by address.
    pub peers: Vec<PeerLine>,
    /// RIB summary state across the listing, using the same vocabulary as
    /// [`PeerLine::rib_status`]. Check this even when `peers` is empty:
    /// `timeout` or `unavailable` means retention-only neighbors may be
    /// missing and the empty list is not a complete inventory.
    pub rib_status: String,
}

/// Daemon liveness and headline counters.
#[derive(Debug, Serialize, JsonSchema)]
pub struct HealthResult {
    /// Whether the daemon reports itself healthy.
    pub healthy: bool,
    /// Seconds since daemon start.
    pub uptime_seconds: u64,
    /// Established sessions.
    pub active_peers: u32,
    /// Routes in the Loc-RIB.
    pub total_routes: u32,
    /// Daemon package version. Empty from a daemon predating the field.
    pub daemon_version: String,
}

const EVENT_LIMIT_MAX: u32 = 100;
const TEST_POLICY_LIMIT_MAX: u32 = 1_000;
const HISTORY_NOTE: &str = "History is bounded and process-local. An empty result does not prove no event occurred: matching events may be outside retained history, including after eviction or daemon restart.";

/// Query the most recent matching session events.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct SessionEventsParams {
    /// Peer address to filter; omit for all peers.
    #[serde(default)]
    pub neighbor_address: String,
    /// Maximum matching events, from 1 to 100.
    pub limit: u32,
}

/// A bounded session lifecycle history. Notification payloads are not retained by this RPC.
#[derive(Debug, Serialize, JsonSchema)]
pub struct SessionEventsResult {
    pub events: Vec<serde_json::Value>,
    pub retention_note: String,
}

/// Query the most recent matching route events.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct RouteEventsParams {
    /// Peer address to filter; omit for all peers.
    #[serde(default)]
    pub neighbor_address: String,
    /// IPv4 or IPv6 unicast scope; unspecified includes both.
    #[serde(default)]
    pub family: Family,
    /// Exact prefix address to filter; omit for all prefixes.
    #[serde(default)]
    pub prefix: String,
    /// Required when prefix is supplied; an explicit zero selects /0.
    #[serde(default)]
    pub prefix_length: Option<u32>,
    /// Maximum matching events, from 1 to 100.
    pub limit: u32,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RouteEventLine {
    pub event_type: String,
    pub event_id: u64,
    pub timestamp: String,
    pub prefix: String,
    pub peer_address: String,
    pub previous_peer_address: String,
    pub target_peer_address: String,
    pub family: String,
    pub path_id: u32,
    pub reason: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RouteEventsResult {
    pub events: Vec<RouteEventLine>,
    pub retention_note: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PolicyStatsParams {
    /// Peer address to filter; omit for all installed chains.
    #[serde(default)]
    pub peer_address: String,
    /// `export` (default), `import`, or `both`.
    #[serde(default)]
    pub direction: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyStatsResult {
    pub chains: Vec<PolicyChainLine>,
    pub datasets: Vec<PolicyDatasetLine>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyChainLine {
    pub peer_address: String,
    pub direction: String,
    pub routes_evaluated: u64,
    pub policy_generation: u64,
    pub eval_errors: u64,
    pub last_error: String,
    pub terms: Vec<PolicyTermLine>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyTermLine {
    pub policy_index: u32,
    pub policy: String,
    pub term_index: u32,
    pub term: String,
    pub hits: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyDatasetLine {
    pub name: String,
    pub kind: String,
    pub generation: u64,
    pub records: u64,
    pub path: String,
    pub last_error: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct TestPolicyParams {
    /// Complete candidate rpol source text.
    pub rpol_source: String,
    /// Policy name or call-form selection.
    pub policy: String,
    /// `import` or `export`.
    pub direction: String,
    /// Optional peer context/filter.
    #[serde(default)]
    pub peer: String,
    #[serde(default)]
    pub family: Family,
    /// Route evaluation ceiling; 0 is rejected and values above 1000 are clamped.
    pub limit: u32,
    /// Maximum changed-route samples, clamped to 100.
    #[serde(default)]
    pub show_changes: u32,
    /// Maximum rejected-route samples, clamped to 100.
    #[serde(default)]
    pub show_rejected: u32,
    /// Inline candidate dataset contents for declarations in `rpol_source`.
    #[serde(default)]
    pub datasets: Vec<PolicyDatasetInput>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct PolicyDatasetInput {
    pub name: String,
    pub entries: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct TestPolicyResult {
    pub compiled: bool,
    pub diagnostics: String,
    pub routes_evaluated: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub modified: u64,
    pub term_hits: Vec<PolicyHitLine>,
    pub diffs: Vec<PolicyDiffLine>,
    pub rejected_routes: Vec<PolicyRejectedLine>,
    /// Samples were cut to bound the response; the counts are complete.
    pub samples_truncated: bool,
    pub evaluated_limit: u32,
    pub scope_note: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyDiffLine {
    pub prefix: String,
    pub peer: String,
    pub changes: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyRejectedLine {
    pub prefix: String,
    pub peer: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyHitLine {
    pub term: String,
    pub hits: u64,
}

fn bounded_event_limit(limit: u32) -> Result<u32, ErrorData> {
    if limit == 0 || limit > EVENT_LIMIT_MAX {
        return Err(ErrorData::invalid_params(
            "limit must be between 1 and 100",
            None,
        ));
    }
    Ok(limit)
}

fn route_event_prefix_length(params: &RouteEventsParams) -> Result<u32, ErrorData> {
    if !params.prefix.is_empty() && params.prefix_length.is_none() {
        return Err(ErrorData::invalid_params(
            "prefix_length is required when prefix is supplied",
            None,
        ));
    }
    Ok(params.prefix_length.unwrap_or(0))
}

fn dry_run_limit(limit: u32) -> Result<u32, ErrorData> {
    if limit == 0 {
        return Err(ErrorData::invalid_params("limit must be nonzero", None));
    }
    Ok(limit.min(TEST_POLICY_LIMIT_MAX))
}

fn session_events_result(response: &proto::ListSessionEventsResponse) -> SessionEventsResult {
    let events = response
        .events
        .iter()
        .map(|event| {
            let mut line: serde_json::Value =
                serde_json::from_str(&rustbgpd_api::json_format::bgp_event_to_json_line(event))
                    .expect("shared event formatter emits JSON");
            // Only the payload carries the interface of a link-local neighbor.
            if let Some(proto::bgp_event::Payload::Session(session)) = &event.payload {
                let peer = scoped_peer_address(&session.peer_address, &session.peer_interface);
                line["payload"]["peer"] = peer.clone().into();
                line["peer"] = peer.into();
            }
            line
        })
        .collect();
    SessionEventsResult {
        events,
        retention_note: format!(
            "{HISTORY_NOTE} Session history records lifecycle events and reasons, not NOTIFICATION payloads."
        ),
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// The MCP server: a gRPC client of one daemon, exposing read-only tools.
#[derive(Clone)]
pub struct RustbgpdMcp {
    upstream: Upstream,
    tool_router: ToolRouter<Self>,
    read_timeout: Duration,
}

#[tool_router(router = tool_router)]
impl RustbgpdMcp {
    /// Build a server over an already-constructed upstream channel.
    #[must_use]
    pub fn new(upstream: Upstream) -> Self {
        Self {
            upstream,
            tool_router: Self::tool_router(),
            read_timeout: Duration::from_secs(30),
        }
    }

    // Wrap the generated unary future itself: readiness, response headers,
    // body and protobuf decoding all complete inside this deadline.
    async fn read<T>(
        &self,
        response: impl Future<Output = Result<tonic::Response<T>, Status>>,
    ) -> Result<T, ErrorData> {
        tokio::time::timeout(self.read_timeout, response)
            .await
            .map_err(|_| map_status(&Status::deadline_exceeded("daemon read response timed out")))?
            .map(tonic::Response::into_inner)
            .map_err(|status| map_status(&status))
    }

    /// Explain the export decision for one prefix toward one peer, as the full
    /// ordered gate ladder the live export path evaluates.
    #[tool(
        name = "rbgp_explain_export",
        description = "Explain why a prefix is or is not advertised to a peer, as the daemon's \
                       full ordered export-gate ladder (split horizon, RR reflection, family, \
                       LLGR, ORF, RT membership, export policy, Adj-RIB-Out). A `stop` verdict \
                       names the gate that halted the route."
    )]
    pub async fn explain_export(
        &self,
        Parameters(params): Parameters<ExplainExportParams>,
    ) -> Result<Json<ExplainExportResult>, ErrorData> {
        let mut client = proto::rib_service_client::RibServiceClient::new(self.upstream.clone());
        let response = self
            .read(
                client.explain_advertised_route(proto::ExplainAdvertisedRouteRequest {
                    peer_address: params.peer_address.clone(),
                    prefix: params.prefix.clone(),
                    prefix_length: params.prefix_length,
                    ..Default::default()
                }),
            )
            .await?;

        Ok(Json(explain_export_result(response)))
    }

    /// Explain the cached import decision for one prefix on one session.
    #[tool(
        name = "rbgp_explain_import",
        description = "Explain why a prefix from a peer was accepted or rejected on import, with \
                       the matched policy, RPKI and ASPA validation state, applied modifications, \
                       and the per-term policy trace. Outcomes `cache_disabled`, `no_session`, \
                       and `evicted` mean the question could not be answered — they are not \
                       rejections."
    )]
    pub async fn explain_import(
        &self,
        Parameters(params): Parameters<ExplainImportParams>,
    ) -> Result<Json<ExplainImportResult>, ErrorData> {
        let mut client =
            proto::policy_service_client::PolicyServiceClient::new(self.upstream.clone());
        let response = self
            .read(
                client.explain_import_policy(proto::ExplainImportPolicyRequest {
                    peer_address: params.peer_address,
                    afi_safi: params.family.as_proto(),
                    prefix: params.prefix,
                    prefix_length: params.prefix_length,
                    path_id: params.path_id,
                }),
            )
            .await?;

        Ok(Json(explain_import_result(response)))
    }

    /// Explain best-path selection and retained eligibility reasons for a prefix.
    #[tool(
        name = "rbgp_explain_best_path",
        description = "Explain best-path selection for a prefix and its retained candidates. \
                       When a path wins, identify the decisive step against eligible competitors. \
                       When all retained candidates are ineligible, best_* fields are empty and \
                       candidate reasons explain why. Optionally scoped to one peer."
    )]
    pub async fn explain_best_path(
        &self,
        Parameters(params): Parameters<ExplainBestPathParams>,
    ) -> Result<Json<ExplainBestPathResult>, ErrorData> {
        let mut client = proto::rib_service_client::RibServiceClient::new(self.upstream.clone());
        let response = self
            .read(client.explain_best_path(proto::ExplainBestPathRequest {
                prefix: params.prefix,
                prefix_length: params.prefix_length,
                peer_address: params.peer_address,
            }))
            .await?;

        Ok(Json(explain_best_path_result(response)))
    }

    /// List the rejections one peer's session retained.
    #[tool(
        name = "rbgp_list_rejected",
        description = "List the routes a peer announced that the daemon rejected and retained, \
                       with the reject-reason token and validation state. Always read \
                       `retention_enabled`: when it is false the list is empty because retention \
                       is off, not because nothing was rejected."
    )]
    pub async fn list_rejected(
        &self,
        Parameters(params): Parameters<ListRejectedParams>,
    ) -> Result<Json<ListRejectedResult>, ErrorData> {
        let mut client =
            proto::policy_service_client::PolicyServiceClient::new(self.upstream.clone());
        let mut combined: Option<proto::ListRejectedRoutesResponse> = None;
        let mut seen_tokens = std::collections::HashSet::new();
        let mut page_token = String::new();
        loop {
            let page = self
                .read(
                    client.list_rejected_routes(proto::ListRejectedRoutesRequest {
                        peer_address: params.peer_address.clone(),
                        page_size: 1000,
                        page_token,
                    }),
                )
                .await?;
            let next = page.next_page_token.clone();
            if !next.is_empty() && !seen_tokens.insert(next.clone()) {
                return Err(ErrorData::internal_error(
                    "ListRejectedRoutes returned a repeated page token",
                    None,
                ));
            }
            match &mut combined {
                None => combined = Some(page),
                Some(acc) => merge_rejected_routes_page(acc, page),
            }
            if next.is_empty() {
                break;
            }
            page_token = next;
        }
        let response = combined.unwrap_or_default();

        Ok(Json(list_rejected_result(response, params.limit)))
    }

    /// List configured neighbors and their session state.
    #[tool(
        name = "rbgp_list_peers",
        description = "List the daemon's configured BGP neighbors with session state, peer AS, \
                       uptime, and received/advertised route counts. `routes_advertised` is null \
                       with a non-available `rib_status` when the RIB summary was unavailable; \
                       check `rib_status` even for an empty list because retention-only peers \
                       may be missing."
    )]
    pub async fn list_peers(
        &self,
        Parameters(_): Parameters<NoParams>,
    ) -> Result<Json<ListPeersResult>, ErrorData> {
        let mut client =
            proto::neighbor_service_client::NeighborServiceClient::new(self.upstream.clone());
        let mut neighbors = Vec::new();
        let mut seen_tokens = std::collections::HashSet::new();
        let mut page_token = String::new();
        let mut rib_status = "available";
        loop {
            let page = self
                .read(client.list_neighbors(proto::ListNeighborsRequest {
                    page_size: 1000,
                    page_token,
                }))
                .await?;
            let next = page.next_page_token.clone();
            if !next.is_empty() && !seen_tokens.insert(next.clone()) {
                return Err(ErrorData::internal_error(
                    "ListNeighbors returned a repeated page token",
                    None,
                ));
            }
            rib_status = merge_rib_status(rib_status, page.rib_status);
            neighbors.extend(page.neighbors);
            if next.is_empty() {
                break;
            }
            page_token = next;
        }

        Ok(Json(ListPeersResult {
            peers: neighbors.iter().map(peer_line).collect(),
            rib_status: rib_status.to_owned(),
        }))
    }

    /// Report daemon liveness and headline counters.
    #[tool(
        name = "rbgp_get_health",
        description = "Report daemon liveness, uptime, established-peer count, Loc-RIB route \
                       count, and package version."
    )]
    pub async fn get_health(
        &self,
        Parameters(_): Parameters<NoParams>,
    ) -> Result<Json<HealthResult>, ErrorData> {
        let mut client =
            proto::control_service_client::ControlServiceClient::new(self.upstream.clone());
        let response = self
            .read(client.get_health(proto::HealthRequest {}))
            .await?;

        Ok(Json(HealthResult {
            healthy: response.healthy,
            uptime_seconds: response.uptime_seconds,
            active_peers: response.active_peers,
            total_routes: response.total_routes,
            daemon_version: response.daemon_version,
        }))
    }

    /// Read a bounded recent window of session lifecycle events.
    #[tool(
        name = "rbgp_list_session_events",
        description = "List recent retained session lifecycle events and recorded reasons for a peer. The bounded process-local history can evict older events; an empty result is not proof nothing happened. This RPC does not retain NOTIFICATION payloads."
    )]
    pub async fn list_session_events(
        &self,
        Parameters(params): Parameters<SessionEventsParams>,
    ) -> Result<Json<SessionEventsResult>, ErrorData> {
        let limit = bounded_event_limit(params.limit)?;
        let mut client =
            proto::event_service_client::EventServiceClient::new(self.upstream.clone());
        let response = self
            .read(client.list_session_events(proto::ListSessionEventsRequest {
                neighbor_address: params.neighbor_address,
                event_types: Vec::new(),
                limit,
            }))
            .await?;
        Ok(Json(session_events_result(&response)))
    }

    /// Read a bounded recent window of route events.
    #[tool(
        name = "rbgp_list_route_events",
        description = "List recent retained route events by peer, family or exact prefix. History is bounded and process-local; an empty result does not prove no route event happened."
    )]
    pub async fn list_route_events(
        &self,
        Parameters(params): Parameters<RouteEventsParams>,
    ) -> Result<Json<RouteEventsResult>, ErrorData> {
        let limit = bounded_event_limit(params.limit)?;
        let prefix_length = route_event_prefix_length(&params)?;
        let mut client = proto::rib_service_client::RibServiceClient::new(self.upstream.clone());
        let response = self
            .read(client.list_route_events(proto::ListRouteEventsRequest {
                neighbor_address: params.neighbor_address,
                afi_safi: params.family.as_proto(),
                limit,
                prefix: params.prefix,
                prefix_length,
            }))
            .await?;
        Ok(Json(route_events_result(response)))
    }

    /// Read installed policy chain counters.
    #[tool(
        name = "rbgp_get_policy_stats",
        description = "Read live policy term hits, evaluation errors, chain generation and dataset status. Import counters and denominator are sampled during collection, not atomically."
    )]
    pub async fn get_policy_stats(
        &self,
        Parameters(params): Parameters<PolicyStatsParams>,
    ) -> Result<Json<PolicyStatsResult>, ErrorData> {
        let mut client =
            proto::policy_service_client::PolicyServiceClient::new(self.upstream.clone());
        let response = self
            .read(client.get_policy_stats(proto::GetPolicyStatsRequest {
                allow_partial: false,
                peer_address: params.peer_address,
                direction: params.direction,
            }))
            .await?;
        Ok(Json(policy_stats_result(response)))
    }

    /// Dry-run a candidate policy over a bounded route snapshot.
    #[tool(
        name = "rbgp_test_policy",
        description = "Dry-run candidate rpol against at most 1000 retained routes. Import evaluates post-policy Adj-RIB-In, so routes previously rejected are absent and newly admissible routes cannot be discovered. No configuration is changed."
    )]
    pub async fn test_policy(
        &self,
        Parameters(params): Parameters<TestPolicyParams>,
    ) -> Result<Json<TestPolicyResult>, ErrorData> {
        let limit = dry_run_limit(params.limit)?;
        let mut client =
            proto::policy_service_client::PolicyServiceClient::new(self.upstream.clone());
        let response = self
            .read(
                client.test_policy(proto::TestPolicyRequest {
                    rpol_source: params.rpol_source,
                    policy: params.policy,
                    direction: params.direction,
                    peer: params.peer,
                    afi_safi: params.family.as_proto(),
                    limit,
                    show_changes: params.show_changes.min(100),
                    datasets: params
                        .datasets
                        .into_iter()
                        .map(|dataset| proto::TestPolicyDataset {
                            name: dataset.name,
                            entries: dataset.entries,
                        })
                        .collect(),
                    show_rejected: params.show_rejected.min(100),
                }),
            )
            .await?;
        Ok(Json(test_policy_result(response, limit)))
    }

    /// Explain one exact EVPN route: selection story plus current export.
    #[tool(
        name = "rbgp_explain_evpn_route",
        description = "Explain one exact EVPN route (RFC 7432 Types 1-5): the selection story \
                       (installed best, fresh selection, compared candidate, candidate count, \
                       deciding reason) and, when `advertised_to` is given, the current export \
                       gate ladder toward that peer. Every key is exact, not a filter. Two \
                       results must not be over-read, and the response states both in words: an \
                       empty `received` for a peer is NOT an import-rejection explanation and NOT \
                       proof the peer never sent the key — import rejection history is not \
                       retained, so it supports no conclusion about what the peer sent. And when \
                       `selection_deferred` is true, the installed `best` may differ from fresh \
                       selection, so reporting it as current state would be wrong. Read \
                       `received_note` and `selection_note`."
    )]
    pub async fn explain_evpn_route(
        &self,
        Parameters(params): Parameters<ExplainEvpnRouteParams>,
    ) -> Result<Json<ExplainEvpnRouteResult>, ErrorData> {
        let mut client = proto::rib_service_client::RibServiceClient::new(self.upstream.clone());
        let received_from = params.received_from.unwrap_or_default();
        let response = self
            .read(client.explain_evpn_route(proto::ExplainEvpnRouteRequest {
                key: Some(params.key.into_selector(params.rd)),
                received_from: received_from.clone(),
                advertised_to: params.advertised_to.unwrap_or_default(),
                srv6_argument_companion: None,
            }))
            .await?;
        Ok(Json(explain_evpn_route_result(response)))
    }
}

#[allow(
    unknown_lints,
    reason = "Clippy at the supported 1.95 MSRV predates this lint"
)]
#[allow(
    clippy::unused_async_trait_impl,
    reason = "the #[tool_handler] macro emits the async ServerHandler methods; get_info resolves \
              immediately and has no call to await"
)]
#[tool_handler(router = self.tool_router)]
impl ServerHandler for RustbgpdMcp {
    fn get_info(&self) -> ServerConfig {
        // `ServerConfig` and `Implementation` are `#[non_exhaustive]`, so this
        // starts from a default and assigns the fields it owns.
        let mut info = ServerConfig::default();
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.server_info = Implementation::new("rustbgpd-mcp", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(
            "Read-only view of a running rustbgpd daemon. Every tool calls a sensitive_read gRPC \
             method; this server registers no tool that can change daemon state. Start from \
             rbgp_explain_export for \"why is this prefix not advertised to that peer\" — it \
             returns the daemon's own ordered export-gate ladder, so the answer comes from live \
             evaluation rather than inference."
                .into(),
        );
        info
    }
}

// ---------------------------------------------------------------------------
// Host configuration
// ---------------------------------------------------------------------------

/// Render paste-ready `mcpServers` JSON for an MCP host.
///
/// The token argument is never echoed: the rendered config names a placeholder
/// path so a real token value cannot leak into a pasted snippet.
#[must_use]
pub fn print_config(command: &str, grpc_addr: &str, uses_token: bool, tls: &TlsOptions) -> String {
    let mut args = vec![
        serde_json::Value::from("--grpc-addr"),
        serde_json::Value::from(grpc_addr),
    ];
    if uses_token {
        args.push(serde_json::Value::from("--grpc-token-file"));
        args.push(serde_json::Value::from("/path/to/rustbgpd-observer.token"));
    }
    for (configured, flag, placeholder) in [
        (
            tls.ca_file.is_some(),
            "--grpc-tls-ca-file",
            "/path/to/ca.pem",
        ),
        (
            tls.cert_file.is_some(),
            "--grpc-tls-cert-file",
            "/path/to/client.crt",
        ),
        (
            tls.key_file.is_some(),
            "--grpc-tls-key-file",
            "/path/to/client.key",
        ),
    ] {
        if configured {
            args.extend([
                serde_json::Value::from(flag),
                serde_json::Value::from(placeholder),
            ]);
        }
    }
    if let Some(name) = &tls.server_name {
        args.extend([
            serde_json::Value::from("--grpc-tls-server-name"),
            serde_json::Value::from(name.as_str()),
        ]);
    }
    let config = serde_json::json!({
        "mcpServers": {
            "rustbgpd": {
                "command": command,
                "args": args,
            }
        }
    });
    serde_json::to_string_pretty(&config)
        .unwrap_or_else(|error| format!("{{\"error\": \"{error}\"}}"))
}

// ---------------------------------------------------------------------------
// Label helpers
// ---------------------------------------------------------------------------

fn decision_label(value: i32) -> String {
    match proto::ExplainDecision::try_from(value) {
        Ok(proto::ExplainDecision::Advertise) => "advertise".into(),
        Ok(proto::ExplainDecision::Deny) => "deny".into(),
        Ok(proto::ExplainDecision::NoBestRoute) => "no_best_route".into(),
        Ok(proto::ExplainDecision::UnsupportedFamily) => "unsupported_family".into(),
        Ok(proto::ExplainDecision::Unspecified) => "unspecified".into(),
        Err(_) => format!("unknown({value})"),
    }
}

fn verdict_label(value: i32) -> String {
    match proto::ExportGateVerdict::try_from(value) {
        Ok(proto::ExportGateVerdict::Pass) => "pass".into(),
        Ok(proto::ExportGateVerdict::Stop) => "stop".into(),
        Ok(proto::ExportGateVerdict::NotApplicable) => "not_applicable".into(),
        Ok(proto::ExportGateVerdict::Unspecified) => "unspecified".into(),
        Err(_) => format!("unknown({value})"),
    }
}

fn import_outcome_label(value: i32) -> String {
    match proto::ImportExplainOutcome::try_from(value) {
        Ok(proto::ImportExplainOutcome::Permit) => "permit".into(),
        Ok(proto::ImportExplainOutcome::Deny) => "deny".into(),
        Ok(proto::ImportExplainOutcome::Withdrawn) => "withdrawn".into(),
        Ok(proto::ImportExplainOutcome::Evicted) => "evicted".into(),
        Ok(proto::ImportExplainOutcome::Stale) => "stale".into(),
        Ok(proto::ImportExplainOutcome::NotSeen) => "not_seen".into(),
        Ok(proto::ImportExplainOutcome::CacheDisabled) => "cache_disabled".into(),
        Ok(proto::ImportExplainOutcome::NoSession) => "no_session".into(),
        Ok(proto::ImportExplainOutcome::Unspecified) => "unspecified".into(),
        Err(_) => format!("unknown({value})"),
    }
}

fn session_state_label(value: i32) -> String {
    proto::SessionState::try_from(value).map_or_else(
        |_| format!("unknown({value})"),
        |state| strip_enum_prefix(state.as_str_name(), "SESSION_STATE_"),
    )
}

fn retention_note(
    enabled: bool,
    at_capacity: bool,
    retained: usize,
    evictions: Option<u64>,
    truncated: usize,
) -> String {
    let mut note = if enabled {
        format!(
            "reject retention is enabled; {retained} entries are currently retained. {} ",
            if at_capacity {
                "The store is at capacity."
            } else {
                "The store is below capacity."
            }
        )
    } else {
        "reject retention is disabled on this session ([policy.reject_retention]). ".into()
    };
    match evictions {
        Some(0) => note.push_str("No capacity eviction has occurred since the session reset. "),
        Some(count) => {
            let _ = write!(
                note,
                "{count} capacity evictions have occurred since the session reset. "
            );
        }
        None => note.push_str("Capacity eviction history is unavailable. "),
    }
    if truncated > 0 {
        let _ = write!(
            note,
            "The output limit omits {truncated} currently retained entries. "
        );
    }
    note.push_str("This is current retained state, not a rejection history: acceptance or withdrawal can remove entries. An empty list does not mean nothing was rejected.");
    note
}

fn render_modifications(modifications: Option<&proto::ExplainModifications>) -> Vec<String> {
    let Some(modifications) = modifications else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if let Some(value) = modifications.set_local_pref {
        lines.push(format!("set_local_pref = {value}"));
    }
    if let Some(value) = modifications.set_med {
        lines.push(format!("set_med = {value}"));
    }
    if !modifications.set_next_hop.is_empty() {
        lines.push(format!("set_next_hop = {}", modifications.set_next_hop));
    }
    push_list(
        &mut lines,
        "communities_add",
        &texts(
            &modifications.communities_add,
            rustbgpd_policy::community::format,
        ),
    );
    push_list(
        &mut lines,
        "communities_remove",
        &texts(
            &modifications.communities_remove,
            rustbgpd_policy::community::format,
        ),
    );
    push_list(
        &mut lines,
        "extended_communities_add",
        &texts(
            &modifications.extended_communities_add,
            rustbgpd_policy::extcomm::format,
        ),
    );
    push_list(
        &mut lines,
        "extended_communities_remove",
        &texts(
            &modifications.extended_communities_remove,
            rustbgpd_policy::extcomm::format,
        ),
    );
    push_list(
        &mut lines,
        "large_communities_add",
        &modifications.large_communities_add,
    );
    push_list(
        &mut lines,
        "large_communities_remove",
        &modifications.large_communities_remove,
    );
    if !modifications.as_path_prepend.is_empty() {
        let asns: Vec<String> = modifications
            .as_path_prepend
            .iter()
            .map(u32::to_string)
            .collect();
        lines.push(format!("as_path_prepend = {}", asns.join(" ")));
    }
    lines
}

/// Number an export gate ladder in live evaluation order.
fn gate_ladder(gates: &[proto::ExportGateStep]) -> Vec<GateStep> {
    gates
        .iter()
        .enumerate()
        .map(|(index, step)| GateStep {
            step: u32::try_from(index + 1).unwrap_or(u32::MAX),
            gate: step.gate.clone(),
            code: step.code.clone(),
            verdict: verdict_label(step.verdict),
            detail: step.detail.clone(),
        })
        .collect()
}

/// Name the rung that halted the route, when one did.
fn stopped_at_gate(gates: &[GateStep]) -> Option<String> {
    gates
        .iter()
        .find(|step| step.verdict == "stop")
        .map(|step| step.gate.clone())
}

fn route_events_result(response: proto::ListRouteEventsResponse) -> RouteEventsResult {
    RouteEventsResult {
        events: response
            .events
            .into_iter()
            .map(|event| RouteEventLine {
                event_type: proto::RouteEventType::try_from(event.event_type).map_or_else(
                    |_| format!("unknown({})", event.event_type),
                    |kind| strip_enum_prefix(kind.as_str_name(), "ROUTE_EVENT_TYPE_"),
                ),
                event_id: event.event_id,
                timestamp: rustbgpd_api::json_format::unix_seconds_string(event.timestamp_unix_ms),
                prefix: format!("{}/{}", event.prefix, event.prefix_length),
                peer_address: scoped_peer_address(&event.peer_address, &event.peer_interface),
                previous_peer_address: scoped_peer_address(
                    &event.previous_peer_address,
                    &event.previous_peer_interface,
                ),
                target_peer_address: scoped_peer_address(
                    &event.target_peer_address,
                    &event.target_peer_interface,
                ),
                family: family_label(event.afi_safi),
                path_id: event.path_id,
                reason: event.reason,
            })
            .collect(),
        retention_note: HISTORY_NOTE.into(),
    }
}

fn policy_stats_result(response: proto::GetPolicyStatsResponse) -> PolicyStatsResult {
    PolicyStatsResult {
        chains: response
            .chains
            .into_iter()
            .map(|chain| PolicyChainLine {
                peer_address: scoped_peer_address(&chain.peer_address, &chain.peer_interface),
                direction: chain.direction,
                routes_evaluated: chain.routes_evaluated,
                policy_generation: chain.policy_generation,
                eval_errors: chain.eval_errors,
                last_error: chain.last_error,
                terms: chain
                    .terms
                    .into_iter()
                    .map(|term| PolicyTermLine {
                        policy_index: term.policy_index,
                        policy: term.policy,
                        term_index: term.term_index,
                        term: term.term,
                        hits: term.hits,
                    })
                    .collect(),
            })
            .collect(),
        datasets: response
            .datasets
            .into_iter()
            .map(|dataset| PolicyDatasetLine {
                name: dataset.name,
                kind: dataset.kind,
                generation: dataset.generation,
                records: dataset.records,
                path: dataset.path,
                last_error: dataset.last_error,
            })
            .collect(),
    }
}

fn test_policy_result(response: proto::TestPolicyResponse, limit: u32) -> TestPolicyResult {
    TestPolicyResult {
        compiled: response.compiled,
        diagnostics: response.diagnostics,
        routes_evaluated: response.routes_evaluated,
        accepted: response.accepted,
        rejected: response.rejected,
        modified: response.modified,
        term_hits: response.term_hits.into_iter().map(|term| PolicyHitLine {
            term: term.term,
            hits: term.hits,
        }).collect(),
        diffs: response.diffs.into_iter().map(|diff| PolicyDiffLine {
            prefix: format!("{}/{}", diff.prefix, diff.prefix_length),
            peer: scoped_peer_address(&diff.peer, &diff.peer_interface),
            changes: diff.changes,
        }).collect(),
        rejected_routes: response.rejected_routes.into_iter().map(|route| PolicyRejectedLine {
            prefix: format!("{}/{}", route.prefix, route.prefix_length),
            peer: scoped_peer_address(&route.peer, &route.peer_interface),
        }).collect(),
        samples_truncated: response.samples_truncated,
        evaluated_limit: limit,
        scope_note: "Import evaluates only retained post-policy Adj-RIB-In; routes previously rejected are absent, so a candidate that would newly admit them cannot be measured here. Export evaluates Loc-RIB best routes. Counts cover at most evaluated_limit routes.".into(),
    }
}

fn explain_export_result(response: proto::ExplainAdvertisedRouteResponse) -> ExplainExportResult {
    let gates = gate_ladder(&response.gates);

    ExplainExportResult {
        decision: decision_label(response.decision),
        peer_address: scoped_peer_address(&response.peer_address, &response.peer_interface),
        prefix: format!("{}/{}", response.prefix, response.prefix_length),
        next_hop: response.next_hop,
        route_peer_address: scoped_peer_address(
            &response.route_peer_address,
            &response.route_peer_interface,
        ),
        stopped_at_gate: stopped_at_gate(&gates),
        gates,
        reasons: response
            .reasons
            .into_iter()
            .map(|reason| ReasonLine {
                code: reason.code,
                message: reason.message,
            })
            .collect(),
        modifications: render_modifications(response.modifications.as_ref()),
        already_advertised: response.already_advertised,
    }
}

fn explain_import_result(response: proto::ExplainImportPolicyResponse) -> ExplainImportResult {
    ExplainImportResult {
        peer_address: scoped_peer_address(&response.peer_address, &response.peer_interface),
        prefix: format!("{}/{}", response.prefix, response.prefix_length),
        family: family_label(response.afi_safi),
        current_policy_generation: response.current_policy_generation,
        matches: response
            .matches
            .into_iter()
            .map(|entry| ImportMatch {
                outcome: import_outcome_label(entry.outcome),
                prefix: format!("{}/{}", entry.prefix, entry.prefix_length),
                path_id: entry.path_id,
                matched_policy: entry.matched_policy,
                rpki_validation: entry.rpki_validation,
                aspa_validation: entry.aspa_validation,
                modifications: render_modifications(entry.modifications.as_ref()),
                statements: render_statements(&entry.statements),
            })
            .collect(),
    }
}

fn explain_best_path_result(response: proto::ExplainBestPathResponse) -> ExplainBestPathResult {
    let best = response.best_route.unwrap_or_default();
    ExplainBestPathResult {
        prefix: format!("{}/{}", response.prefix, response.prefix_length),
        peer_address: scoped_peer_address(&response.peer_address, &response.peer_interface),
        best_as_path: render_as_path(&best.as_path),
        best_peer_address: scoped_peer_address(&best.peer_address, &best.peer_interface),
        best_next_hop: best.next_hop,
        best_reason: response.best_reason,
        best_reason_detail: response.best_reason_detail,
        candidates: response
            .candidates
            .into_iter()
            .map(|candidate| {
                let route = candidate.route.unwrap_or_default();
                BestPathCandidateLine {
                    as_path: render_as_path(&route.as_path),
                    peer_address: scoped_peer_address(&route.peer_address, &route.peer_interface),
                    next_hop: route.next_hop,
                    vs_best_reason: candidate.vs_best_reason,
                    vs_best_detail: candidate.vs_best_detail,
                    multipath: candidate.multipath,
                }
            })
            .collect(),
    }
}

fn list_rejected_result(
    response: proto::ListRejectedRoutesResponse,
    requested_limit: Option<u32>,
) -> ListRejectedResult {
    let retained = response.routes.len();
    let limit = requested_limit
        .filter(|limit| *limit > 0)
        .map_or(retained, |limit| limit as usize);
    let truncated_by_limit = retained.saturating_sub(limit);
    let at_capacity = response.capacity > 0 && retained >= response.capacity as usize;

    ListRejectedResult {
        retention_note: retention_note(
            response.retention_enabled,
            at_capacity,
            retained,
            response.evictions_since_reset,
            truncated_by_limit,
        ),
        peer_address: scoped_peer_address(&response.peer_address, &response.peer_interface),
        retention_enabled: response.retention_enabled,
        capacity: response.capacity,
        routes: response
            .routes
            .into_iter()
            .take(limit)
            .map(|route| RejectedRouteLine {
                prefix: format!("{}/{}", route.prefix, route.prefix_length),
                path_id: route.path_id,
                reason: route.reason,
                reason_detail: route.reason_detail,
                next_hop: route.next_hop,
                as_path: route.as_path,
                rpki_validation: route.rpki_validation,
                aspa_validation: route.aspa_validation,
                rejected_at_unix_ns: route.rejected_at_unix_ns,
            })
            .collect(),
        truncated_by_limit,
        evictions_since_reset: response.evictions_since_reset,
    }
}

fn explain_evpn_route_result(response: proto::ExplainEvpnRouteResponse) -> ExplainEvpnRouteResult {
    let received = response.received.as_ref().map(evpn_route_line);
    let received_from =
        scoped_peer_address(&response.received_from, &response.received_from_interface);
    ExplainEvpnRouteResult {
        selection_note: selection_note(
            response.selection_deferred,
            response.selection_best.is_some(),
        ),
        received_note: received_note(&received_from, received.is_some()),
        best: response.best.as_ref().map(evpn_route_line),
        selection_best: response.selection_best.as_ref().map(evpn_route_line),
        compared: response.compared.as_ref().map(evpn_route_line),
        candidate_count: response.candidate_count,
        selection_reason: response.selection_reason.map(|reason| ReasonLine {
            code: reason.code,
            message: reason.message,
        }),
        selection_deferred: response.selection_deferred,
        received_from,
        received,
        export: response.export.map(|export| {
            let gates = gate_ladder(&export.gates);
            EvpnExportResult {
                peer_address: scoped_peer_address(&export.peer_address, &export.peer_interface),
                decision: decision_label(export.decision),
                stopped_at_gate: stopped_at_gate(&gates),
                gates,
                reasons: export
                    .reasons
                    .into_iter()
                    .map(|reason| ReasonLine {
                        code: reason.code,
                        message: reason.message,
                    })
                    .collect(),
                modifications: render_modifications(export.modifications.as_ref()),
                staged: export.staged.as_ref().map(evpn_route_line),
                advertised: export.advertised.as_ref().map(evpn_route_line),
                already_advertised: export.already_advertised,
                outbound_dirty: export.outbound_dirty,
            }
        }),
    }
}

fn evpn_route_line(entry: &proto::EvpnRouteEntry) -> EvpnRouteLine {
    EvpnRouteLine {
        route_type: entry.route_type,
        rd: entry.rd.clone(),
        esi: entry.esi.clone(),
        ethernet_tag: entry.ethernet_tag.clone(),
        mac: entry.mac.clone(),
        ip: entry.ip.clone(),
        prefix: entry.prefix.clone(),
        next_hop: entry.next_hop.clone(),
        peer_address: scoped_peer_address(&entry.peer_address, &entry.peer_interface),
        as_path: render_as_path(&entry.as_path),
        label: entry.label,
    }
}

/// State in words whether the installed best is current.
///
/// A bare `selection_deferred: true` sitting beside `best` is easy to skim
/// past, and reporting a deferred `best` as current state is wrong. This says
/// so in the result itself.
fn selection_note(deferred: bool, has_fresh: bool) -> String {
    if deferred {
        return "SELECTION IS DEFERRED: the installed `best` may be stale and may differ from \
                `selection_best`. Do not report `best` as current state; `selection_best` is the \
                fresh winner for this query."
            .into();
    }
    if has_fresh {
        return "selection is not deferred, so the installed `best` reflects current selection"
            .into();
    }
    "selection is not deferred and no candidate was selected for this key".into()
}

/// State in words what an absent retained source does and does not establish.
fn received_note(received_from: &str, present: bool) -> String {
    if received_from.is_empty() {
        return "no accepted-source lookup was requested; `received` is empty for that reason \
                alone"
            .into();
    }
    if present {
        return format!("retained accepted state from {received_from}");
    }
    format!(
        "no retained accepted state from {received_from}. This is NOT an import-rejection \
         explanation and NOT proof that the peer never sent this key: import rejection history \
         is not retained for EVPN, so absence supports no conclusion about what the peer sent."
    )
}

/// Render an `AS_PATH` as the space-separated ASN list operators read.
fn render_as_path(as_path: &[u32]) -> String {
    as_path
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Flatten the per-term import trace into readable lines.
///
/// `.rpol` members carry rendered `term_traces` in walk order; TOML members
/// carry none, so those fall back to a line naming the deciding statement and
/// its action.
fn render_statements(statements: &[proto::ImportExplainStatementStep]) -> Vec<String> {
    let mut lines = Vec::new();
    for step in statements {
        if step.term_traces.is_empty() {
            let mut line = format!("{}: {}", step.policy_name, step.action);
            if step.default_action {
                line.push_str(" (default action)");
            }
            if !step.matched_conditions.is_empty() {
                let _ = write!(line, " [{}]", step.matched_conditions.join(", "));
            }
            lines.push(line);
        } else {
            lines.extend(
                step.term_traces
                    .iter()
                    .map(|trace| format!("{}: {trace}", step.policy_name)),
            );
        }
    }
    lines
}

fn texts<T: Copy>(values: &[T], format: fn(T) -> String) -> Vec<String> {
    values.iter().map(|value| format(*value)).collect()
}

fn push_list<T: std::fmt::Display>(lines: &mut Vec<String>, label: &str, values: &[T]) {
    if values.is_empty() {
        return;
    }
    let rendered: Vec<String> = values.iter().map(ToString::to_string).collect();
    lines.push(format!("{label} = [{}]", rendered.join(", ")));
}

fn merge_rejected_routes_page(
    acc: &mut proto::ListRejectedRoutesResponse,
    page: proto::ListRejectedRoutesResponse,
) {
    acc.retention_enabled = page.retention_enabled;
    acc.capacity = page.capacity;
    acc.total_count = page.total_count;
    acc.evictions_since_reset = match (acc.evictions_since_reset, page.evictions_since_reset) {
        (Some(prev), Some(next)) => Some(prev.max(next)),
        _ => None,
    };
    acc.routes.extend(page.routes);
    acc.next_page_token.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An interface-only neighbor reads as its learned endpoint, and a
    /// non-numeric remote ASN as the session's AS.
    #[test]
    fn list_peers_rows_follow_interface_only_and_asn_modes() {
        let mut bound = proto::NeighborState {
            config: Some(proto::NeighborConfig {
                interface: "swp1".into(),
                remote_asn_mode: proto::RemoteAsnMode::External as i32,
                ..Default::default()
            }),
            learned_peer_address: "fe80::2".into(),
            negotiated_session: Some(proto::NegotiatedSessionState {
                remote_asn: Some(65009),
                ..Default::default()
            }),
            ..Default::default()
        };
        // Mutation-red: reading the config fields gives "" and 0.
        assert_eq!(neighbor_address(&bound), "fe80::2%swp1");
        assert_eq!(neighbor_peer_as(&bound), 65009);
        bound.learned_peer_address.clear();
        bound.negotiated_session = None;
        assert_eq!(neighbor_address(&bound), "swp1");
        assert_eq!(neighbor_peer_as(&bound), 0);
        let numeric = proto::NeighborState {
            config: Some(proto::NeighborConfig {
                address: "192.0.2.1".into(),
                remote_asn: 65001,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(neighbor_address(&numeric), "192.0.2.1");
        assert_eq!(neighbor_peer_as(&numeric), 65001);
        for interface in ["eth0", "eth1"] {
            let scoped = proto::NeighborState {
                config: Some(proto::NeighborConfig {
                    address: "fe80::1".into(),
                    interface: interface.into(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert_eq!(neighbor_address(&scoped), format!("fe80::1%{interface}"));
        }
    }

    #[test]
    fn list_peers_exposes_missing_rib_observations_and_legacy_zero() {
        let neighbor = |status: proto::NeighborRibStatus, sent: Option<u64>| proto::NeighborState {
            config: Some(proto::NeighborConfig {
                address: "192.0.2.1".into(),
                remote_asn: 65001,
                ..Default::default()
            }),
            prefixes_sent: sent,
            rib_status: status as i32,
            ..Default::default()
        };
        let timeout = peer_line(&neighbor(proto::NeighborRibStatus::Timeout, None));
        assert_eq!(timeout.routes_advertised, None);
        assert_eq!(timeout.rib_status, "timeout");
        let json = serde_json::to_value(&timeout).unwrap();
        assert!(json["routes_advertised"].is_null());
        assert_eq!(json["rib_status"], "timeout");

        let unavailable = peer_line(&neighbor(proto::NeighborRibStatus::Unavailable, Some(0)));
        assert_eq!(unavailable.routes_advertised, None);
        assert_eq!(unavailable.rib_status, "unavailable");
        let available = peer_line(&neighbor(proto::NeighborRibStatus::Available, Some(7)));
        assert_eq!(available.routes_advertised, Some(7));
        assert_eq!(available.rib_status, "available");

        // Older daemons never sent the optional field: an absent count is
        // the legacy zero, except for an interface-only neighbor with no
        // RIB identity, which is unbound rather than a true zero.
        let legacy = peer_line(&neighbor(proto::NeighborRibStatus::Unspecified, None));
        assert_eq!(legacy.routes_advertised, Some(0));
        assert_eq!(legacy.rib_status, "available");
        let unbound = proto::NeighborState {
            config: Some(proto::NeighborConfig {
                interface: "swp1".into(),
                ..Default::default()
            }),
            rib_status: proto::NeighborRibStatus::Unspecified as i32,
            ..Default::default()
        };
        let unbound = peer_line(&unbound);
        assert_eq!(unbound.routes_advertised, None);
        assert_eq!(unbound.rib_status, "unbound");

        assert_eq!(
            merge_rib_status("available", proto::NeighborRibStatus::Timeout as i32),
            "timeout"
        );
        assert_eq!(
            merge_rib_status("timeout", proto::NeighborRibStatus::Unavailable as i32),
            "timeout"
        );
        assert_eq!(
            merge_rib_status("available", proto::NeighborRibStatus::Unspecified as i32),
            "available"
        );
    }

    #[test]
    fn explain_projections_keep_same_address_neighbors_distinct() {
        let export = explain_export_result(proto::ExplainAdvertisedRouteResponse {
            peer_address: "fe80::1".into(),
            peer_interface: "eth0".into(),
            route_peer_address: "fe80::1".into(),
            route_peer_interface: "eth1".into(),
            ..Default::default()
        });
        assert_eq!(export.peer_address, "fe80::1%eth0");
        assert_eq!(export.route_peer_address, "fe80::1%eth1");
        let import = explain_import_result(proto::ExplainImportPolicyResponse {
            peer_address: "fe80::1".into(),
            peer_interface: "eth1".into(),
            ..Default::default()
        });
        assert_eq!(import.peer_address, "fe80::1%eth1");
        let best = explain_best_path_result(proto::ExplainBestPathResponse {
            peer_address: "fe80::1".into(),
            peer_interface: "eth2".into(),
            best_route: Some(proto::Route {
                peer_address: "fe80::1".into(),
                peer_interface: "eth0".into(),
                ..Default::default()
            }),
            candidates: vec![proto::BestPathCandidate {
                route: Some(proto::Route {
                    peer_address: "fe80::1".into(),
                    peer_interface: "eth1".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(best.peer_address, "fe80::1%eth2");
        assert_eq!(best.best_peer_address, "fe80::1%eth0");
        assert_eq!(best.candidates[0].peer_address, "fe80::1%eth1");
        let dry_run = test_policy_result(
            proto::TestPolicyResponse {
                diffs: vec![proto::TestPolicyDiff {
                    peer: "fe80::1".into(),
                    peer_interface: "eth0".into(),
                    ..Default::default()
                }],
                rejected_routes: vec![proto::TestPolicyRejectedRoute {
                    peer: "fe80::1".into(),
                    peer_interface: "eth1".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            1,
        );
        assert_eq!(
            [&dry_run.diffs[0].peer, &dry_run.rejected_routes[0].peer],
            ["fe80::1%eth0", "fe80::1%eth1"]
        );
        for (peer, interface, expected) in [
            ("fe80::1", "eth0", "fe80::1%eth0"),
            ("fe80::1", "eth1", "fe80::1%eth1"),
            ("192.0.2.1", "", "192.0.2.1"),
            ("", "eth0", ""),
        ] {
            let rejected = list_rejected_result(
                proto::ListRejectedRoutesResponse {
                    peer_address: peer.into(),
                    peer_interface: interface.into(),
                    retention_enabled: false,
                    ..Default::default()
                },
                None,
            );
            assert_eq!(rejected.peer_address, expected);
            assert!(!rejected.retention_enabled);
            assert!(rejected.retention_note.contains("retention is disabled"));
            assert!(rejected.routes.is_empty());
        }
        assert_eq!(scoped_peer_address("192.0.2.1", ""), "192.0.2.1");
        assert_eq!(scoped_peer_address("", "eth0"), "");
        assert_eq!(scoped_peer_address("fe80::1%eth0", "eth0"), "fe80::1%eth0");
    }

    #[test]
    fn evpn_explain_keeps_same_address_neighbors_distinct() {
        // The daemon sends a bare address and its interface beside it.
        let source = |peer: &str, interface: &str| {
            Some(proto::EvpnRouteEntry {
                peer_address: peer.into(),
                peer_interface: interface.into(),
                ..Default::default()
            })
        };
        let evpn = explain_evpn_route_result(proto::ExplainEvpnRouteResponse {
            received_from: "fe80::1".into(),
            received_from_interface: "eth1".into(),
            received: source("fe80::1", "eth1"),
            best: source("fe80::1", "eth0"),
            compared: source("192.0.2.1", ""),
            export: Some(proto::ExplainEvpnExport {
                peer_address: "fe80::1".into(),
                peer_interface: "eth2".into(),
                advertised: source("fe80::1", "eth0"),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(evpn.received_from, "fe80::1%eth1");
        assert!(evpn.received_note.contains("fe80::1%eth1"));
        assert_eq!(evpn.received.unwrap().peer_address, "fe80::1%eth1");
        assert_eq!(evpn.best.unwrap().peer_address, "fe80::1%eth0");
        assert_eq!(evpn.compared.unwrap().peer_address, "192.0.2.1");
        let export = evpn.export.unwrap();
        assert_eq!(export.peer_address, "fe80::1%eth2");
        assert_eq!(export.advertised.unwrap().peer_address, "fe80::1%eth0");
    }

    #[test]
    fn policy_stats_name_the_interface_of_a_link_local_neighbor() {
        let row = |peer: &str, interface: &str| proto::PolicyChainStats {
            peer_address: peer.into(),
            peer_interface: interface.into(),
            ..Default::default()
        };
        let stats = policy_stats_result(proto::GetPolicyStatsResponse {
            chains: vec![
                row("fe80::1", "eth0"),
                row("fe80::1", "eth1"),
                row("global", ""),
            ],
            ..Default::default()
        });
        let peers: Vec<_> = stats.chains.iter().map(|c| &c.peer_address).collect();
        assert_eq!(peers, ["fe80::1%eth0", "fe80::1%eth1", "global"]);
    }

    #[test]
    fn route_events_name_the_interface_of_each_link_local_neighbor() {
        let events = route_events_result(proto::ListRouteEventsResponse {
            events: vec![proto::RouteEvent {
                peer_address: "fe80::1".into(),
                peer_interface: "eth0".into(),
                previous_peer_address: "fe80::1".into(),
                previous_peer_interface: "eth1".into(),
                target_peer_address: "fe80::1".into(),
                target_peer_interface: "eth2".into(),
                ..Default::default()
            }],
        });
        let event = &events.events[0];
        assert_eq!(
            [
                &event.peer_address,
                &event.previous_peer_address,
                &event.target_peer_address
            ],
            ["fe80::1%eth0", "fe80::1%eth1", "fe80::1%eth2"]
        );
    }

    #[test]
    fn session_events_name_the_interface_of_a_link_local_neighbor() {
        let event = |interface: &str| proto::BgpEvent {
            peer_address: "fe80::1".into(),
            payload: Some(proto::bgp_event::Payload::Session(proto::SessionEvent {
                peer_address: "fe80::1".into(),
                peer_interface: interface.into(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let result = session_events_result(&proto::ListSessionEventsResponse {
            events: vec![event("eth0"), event("eth1")],
            ..Default::default()
        });
        for (event, expected) in result.events.iter().zip(["fe80::1%eth0", "fe80::1%eth1"]) {
            assert_eq!(event["peer"], expected);
            assert_eq!(event["payload"]["peer"], expected);
        }
    }

    #[tokio::test]
    async fn listed_scoped_peers_pass_the_upstream_explain_parser() {
        use proto::rib_service_server::RibService as _;
        let (rib_tx, rib_rx) = tokio::sync::mpsc::channel(1);
        drop(rib_rx);
        let service = rustbgpd_api::rib_service::RibService::with_status_snapshots(
            rib_tx,
            std::sync::Arc::new(Vec::new),
            rustbgpd_api::rib_service::FibRouteSnapshotReader::default(),
        );
        for (address, learned, interface) in [
            ("fe80::1", "", "eth0"),
            ("fe80::1", "", "eth1"),
            ("", "fe80::1", "swp1"),
            ("192.0.2.1", "", ""),
        ] {
            let selector = neighbor_address(&proto::NeighborState {
                config: Some(proto::NeighborConfig {
                    address: address.into(),
                    interface: interface.into(),
                    ..Default::default()
                }),
                learned_peer_address: learned.into(),
                ..Default::default()
            });
            let error = service
                .explain_best_path(Request::new(proto::ExplainBestPathRequest {
                    peer_address: selector.clone(),
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                }))
                .await
                .unwrap_err();
            // The closed backend is reached only after the upstream parser accepts it.
            assert_eq!(
                error.code(),
                tonic::Code::Unavailable,
                "{selector}: {error}"
            );
        }
    }

    #[test]
    fn bearer_file_value_and_sensitivity_survive_interceptor_cloning() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("observer.token");
        std::fs::write(&path, "dummy-mcp-token\n").unwrap();
        let authorization = load_bearer_authorization(Some(&path)).unwrap().unwrap();
        assert_eq!(authorization, "Bearer dummy-mcp-token");
        assert!(authorization.is_sensitive());
        let interceptor = BearerInterceptor::new(Some(authorization));
        let request = interceptor.clone().call(Request::new(())).unwrap();
        let inserted = request.metadata().get("authorization").unwrap();
        assert_eq!(inserted, "Bearer dummy-mcp-token");
        assert!(inserted.is_sensitive());
    }

    #[test]
    fn bearer_authorization_rejects_text_a_listener_refuses() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("token");
        for token in ["sécret\n", "two\nlines\n"] {
            std::fs::write(&path, token).unwrap();
            let error = load_bearer_authorization(Some(&path)).unwrap_err();
            assert!(
                error.to_string().contains("one line of printable ASCII"),
                "{error}"
            );
        }
        let absent = directory.path().join("absent");
        let error = load_bearer_authorization(Some(&absent)).unwrap_err();
        assert!(
            error.to_string().contains(absent.to_str().unwrap()),
            "{error}"
        );
    }

    #[test]
    fn endpoint_parsing_accepts_the_two_supported_families() {
        assert_eq!(
            parse_daemon_endpoint("http://127.0.0.1:50051").unwrap(),
            DaemonEndpoint::Tcp("http://127.0.0.1:50051".into())
        );
        assert_eq!(
            parse_daemon_endpoint("unix:///run/rustbgpd/api.sock").unwrap(),
            DaemonEndpoint::Uds(PathBuf::from("/run/rustbgpd/api.sock"))
        );
        assert_eq!(
            parse_daemon_endpoint("unix:///run/rustbgpd/api.sock")
                .unwrap()
                .channel_uri(),
            "unix:///run/rustbgpd/api.sock"
        );
    }

    #[test]
    fn endpoint_parsing_rejects_malformed_input() {
        for addr in [
            "unix://",
            "unix://relative/path",
            "unix:/run/rustbgpd/api.sock",
            "127.0.0.1:50051",
            "grpc://127.0.0.1:50051",
        ] {
            assert!(
                parse_daemon_endpoint(addr).is_err(),
                "{addr} must not parse as an endpoint"
            );
        }
    }

    #[test]
    fn caller_mistakes_map_to_invalid_params_and_the_rest_to_internal_error() {
        assert_eq!(
            map_status(&Status::invalid_argument("bad prefix")).code,
            rmcp::model::ErrorCode::INVALID_PARAMS
        );
        assert_eq!(
            map_status(&Status::not_found("no such peer")).code,
            rmcp::model::ErrorCode::INVALID_PARAMS
        );
        assert_eq!(
            map_status(&Status::unavailable("daemon down")).code,
            rmcp::model::ErrorCode::INTERNAL_ERROR
        );
    }

    #[test]
    fn permission_denied_names_the_tier_problem() {
        let error = map_status(&Status::permission_denied("tier"));
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            error.message.contains("sensitive_read") && error.message.contains("observer"),
            "operators hitting this need the tier and role named: {}",
            error.message
        );
    }

    #[test]
    fn merge_rejected_routes_page_refreshes_evictions_and_metadata() {
        let mut combined = proto::ListRejectedRoutesResponse {
            retention_enabled: true,
            capacity: 1024,
            evictions_since_reset: Some(0),
            total_count: 2,
            routes: vec![proto::RejectedRoute {
                prefix: "203.0.113.1".into(),
                ..Default::default()
            }],
            next_page_token: "tok".into(),
            ..Default::default()
        };
        merge_rejected_routes_page(
            &mut combined,
            proto::ListRejectedRoutesResponse {
                retention_enabled: true,
                capacity: 2048,
                evictions_since_reset: Some(1),
                total_count: 3,
                routes: vec![proto::RejectedRoute {
                    prefix: "203.0.113.2".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        assert_eq!(combined.evictions_since_reset, Some(1));
        assert_eq!(combined.capacity, 2048);
        assert_eq!(combined.total_count, 3);
        assert_eq!(combined.routes.len(), 2);
        assert_eq!(combined.next_page_token, "");

        // Session reset mid-walk keeps the observed eviction warning.
        merge_rejected_routes_page(
            &mut combined,
            proto::ListRejectedRoutesResponse {
                retention_enabled: true,
                capacity: 2048,
                evictions_since_reset: Some(0),
                total_count: 3,
                ..Default::default()
            },
        );
        assert_eq!(combined.evictions_since_reset, Some(1));

        // Unknown eviction count on a later page keeps completeness unknown.
        merge_rejected_routes_page(
            &mut combined,
            proto::ListRejectedRoutesResponse {
                retention_enabled: true,
                capacity: 2048,
                evictions_since_reset: None,
                total_count: 3,
                ..Default::default()
            },
        );
        assert_eq!(combined.evictions_since_reset, None);
    }

    #[test]
    fn retention_notes_do_not_infer_history_from_occupancy() {
        for (enabled, full, retained) in [
            (false, false, 0),
            (true, false, 0),
            (true, false, 3),
            (true, true, 32),
        ] {
            for evictions in [None, Some(0), Some(7)] {
                for truncated in [0, 2] {
                    let note = retention_note(enabled, full, retained, evictions, truncated);
                    assert!(
                        note.contains("An empty list does not mean nothing was rejected"),
                        "{note}"
                    );
                    assert!(
                        note.contains("acceptance or withdrawal can remove entries"),
                        "{note}"
                    );
                    assert_eq!(note.contains("output limit omits"), truncated > 0, "{note}");
                    let expected = match evictions {
                        None => "history is unavailable",
                        Some(0) => "No capacity eviction has occurred",
                        Some(_) => "7 capacity evictions have occurred",
                    };
                    assert!(note.contains(expected), "{note}");
                    assert!(!note.contains("listing is complete"), "{note}");
                }
            }
        }
    }

    #[test]
    fn empty_event_history_cannot_claim_no_matching_event() {
        // The RPC has no eviction counter: an evicted matching event and a
        // never-recorded one both return this same empty shape.
        let session = session_events_result(&proto::ListSessionEventsResponse {
            events: Vec::new(),
            ..Default::default()
        });
        let route = RouteEventsResult {
            events: Vec::new(),
            retention_note: HISTORY_NOTE.into(),
        };
        for note in [&session.retention_note, &route.retention_note] {
            assert!(note.contains("outside retained history"), "{note}");
            assert!(note.contains("eviction"), "{note}");
            assert!(!note.contains("no events"), "{note}");
        }
    }

    #[test]
    fn limits_are_bounded_before_rpc() {
        assert!(bounded_event_limit(0).is_err());
        assert_eq!(bounded_event_limit(100).unwrap(), 100);
        assert!(bounded_event_limit(101).is_err());
        assert!(dry_run_limit(0).is_err());
        assert_eq!(dry_run_limit(1).unwrap(), 1);
        assert_eq!(dry_run_limit(u32::MAX).unwrap(), 1_000);
    }

    #[test]
    fn route_event_prefix_length_requires_presence_without_losing_zero() {
        let parse = |value| serde_json::from_value::<RouteEventsParams>(value).unwrap();
        let missing = parse(serde_json::json!({"prefix":"0.0.0.0", "limit":1}));
        let error = route_event_prefix_length(&missing).unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(error.message.contains("prefix_length is required"));

        let default_route =
            parse(serde_json::json!({"prefix":"0.0.0.0", "prefix_length":0, "limit":1}));
        assert_eq!(route_event_prefix_length(&default_route).unwrap(), 0);
        let ordinary =
            parse(serde_json::json!({"prefix":"203.0.113.0", "prefix_length":24, "limit":1}));
        assert_eq!(route_event_prefix_length(&ordinary).unwrap(), 24);
        let unfiltered = parse(serde_json::json!({"limit":1}));
        assert_eq!(route_event_prefix_length(&unfiltered).unwrap(), 0);
    }

    #[test]
    fn modifications_render_only_the_fields_policy_set() {
        assert_eq!(render_modifications(None), [] as [std::string::String; 0]);
        assert!(
            render_modifications(Some(&proto::ExplainModifications::default())).is_empty(),
            "an all-default modifications message means policy changed nothing"
        );

        let lines = render_modifications(Some(&proto::ExplainModifications {
            set_local_pref: Some(200),
            communities_add: vec![(65000 << 16) | 1, 0xffff_ff01],
            communities_remove: vec![0xffff_0000],
            extended_communities_add: vec![0x0002_fde8_0000_0064],
            extended_communities_remove: vec![0x030c_0000_0000_0008],
            large_communities_add: vec!["64500:1:2".into()],
            as_path_prepend: vec![64500; 3],
            ..Default::default()
        }));
        assert_eq!(
            lines,
            vec![
                "set_local_pref = 200".to_string(),
                "communities_add = [65000:1, NO_EXPORT]".to_string(),
                "communities_remove = [GRACEFUL_SHUTDOWN]".to_string(),
                "extended_communities_add = [RT:65000:100]".to_string(),
                "extended_communities_remove = [0x030c000000000008]".to_string(),
                "large_communities_add = [64500:1:2]".to_string(),
                "as_path_prepend = 64500 64500 64500".to_string(),
            ]
        );
    }

    #[test]
    fn enum_labels_are_stable_snake_case_and_survive_unknown_values() {
        assert_eq!(decision_label(proto::ExplainDecision::Deny as i32), "deny");
        assert_eq!(verdict_label(proto::ExportGateVerdict::Stop as i32), "stop");
        assert_eq!(
            import_outcome_label(proto::ImportExplainOutcome::CacheDisabled as i32),
            "cache_disabled"
        );
        assert_eq!(decision_label(9999), "unknown(9999)");
        assert_eq!(verdict_label(9999), "unknown(9999)");
        assert_eq!(import_outcome_label(9999), "unknown(9999)");
        assert_eq!(session_state_label(9999), "unknown(9999)");
        assert_eq!(family_label(9999), "unknown(9999)");
        assert_eq!(
            session_state_label(proto::SessionState::Established as i32),
            "established"
        );
        assert_eq!(
            family_label(proto::AddressFamily::Ipv4Unicast as i32),
            "ipv4_unicast"
        );
    }

    #[test]
    fn families_map_onto_the_v1_unicast_scope() {
        assert_eq!(
            Family::Ipv4Unicast.as_proto(),
            proto::AddressFamily::Ipv4Unicast as i32
        );
        assert_eq!(
            Family::default().as_proto(),
            proto::AddressFamily::Unspecified as i32
        );
    }

    #[test]
    fn printed_host_config_carries_a_placeholder_not_a_token() {
        let rendered = print_config(
            "/usr/local/bin/rustbgpd-mcp",
            "http://rr1.example.net:50051",
            true,
            &TlsOptions::default(),
        );
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(
            parsed["mcpServers"]["rustbgpd"]["command"],
            "/usr/local/bin/rustbgpd-mcp"
        );
        assert_eq!(
            parsed["mcpServers"]["rustbgpd"]["args"],
            serde_json::json!([
                "--grpc-addr",
                "http://rr1.example.net:50051",
                "--grpc-token-file",
                "/path/to/rustbgpd-observer.token"
            ])
        );

        let without = print_config(
            "/usr/local/bin/rustbgpd-mcp",
            "http://127.0.0.1:50051",
            false,
            &TlsOptions::default(),
        );
        assert!(!without.contains("token"), "{without}");
    }

    #[test]
    fn a_deferred_selection_says_the_installed_best_may_be_stale() {
        let deferred = selection_note(true, true);
        assert!(deferred.contains("DEFERRED"), "{deferred}");
        assert!(
            deferred.contains("may be stale") && deferred.contains("Do not report `best`"),
            "a bare boolean is skimmable; the note must say what not to conclude: {deferred}"
        );

        let settled = selection_note(false, true);
        assert!(settled.contains("reflects current selection"), "{settled}");
        assert!(!settled.contains("DEFERRED"), "{settled}");
    }

    #[test]
    fn an_absent_retained_source_is_not_an_import_rejection() {
        let absent = received_note("192.0.2.1", false);
        assert!(
            absent.contains("NOT an import-rejection explanation")
                && absent.contains("NOT proof that the peer never sent"),
            "absence must not read as evidence: {absent}"
        );

        let present = received_note("192.0.2.1", true);
        assert!(present.contains("retained accepted state"), "{present}");
        assert!(!present.contains("NOT proof"), "{present}");

        let unrequested = received_note("", false);
        assert!(
            unrequested.contains("no accepted-source lookup was requested"),
            "an unrequested lookup must not read as an absent one: {unrequested}"
        );
    }

    #[test]
    fn evpn_keys_map_onto_the_exact_selector_forms() {
        use proto::evpn_route_selector::Route;

        // Omitting `ip` selects the MAC-only key, not every host IP.
        let mac_only = EvpnKey::MacIp {
            ethernet_tag: 0,
            mac: "aa:bb:cc:dd:ee:01".into(),
            ip: None,
        }
        .into_selector("65001:100".into());
        assert_eq!(mac_only.rd, "65001:100");
        match mac_only.route {
            Some(Route::MacIp(selector)) => assert_eq!(selector.ip, ""),
            other => panic!("expected a MAC/IP selector, got {other:?}"),
        }

        // MAX_ET identifies the per-ES form and is not a caller parameter.
        match (EvpnKey::EadPerEs { esi: "es-1".into() })
            .into_selector("65001:100".into())
            .route
        {
            Some(Route::EadPerEs(selector)) => assert_eq!(selector.ethernet_tag, u32::MAX),
            other => panic!("expected a per-ES A-D selector, got {other:?}"),
        }

        match (EvpnKey::EadPerEvi {
            esi: "es-1".into(),
            ethernet_tag: 7,
        })
        .into_selector("65001:100".into())
        .route
        {
            Some(Route::EadPerEvi(selector)) => assert_eq!(selector.ethernet_tag, 7),
            other => panic!("expected a per-EVI A-D selector, got {other:?}"),
        }
    }

    #[test]
    fn the_gate_ladder_is_numbered_and_names_its_stop() {
        let gates = gate_ladder(&[
            proto::ExportGateStep {
                gate: "split_horizon".into(),
                code: "split_horizon".into(),
                verdict: proto::ExportGateVerdict::Pass as i32,
                detail: String::new(),
            },
            proto::ExportGateStep {
                gate: "export_policy".into(),
                code: "policy_denied".into(),
                verdict: proto::ExportGateVerdict::Stop as i32,
                detail: String::new(),
            },
        ]);
        assert_eq!(gates.iter().map(|g| g.step).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(stopped_at_gate(&gates).as_deref(), Some("export_policy"));
        assert_eq!(stopped_at_gate(&gates[..1]), None);
    }

    #[tokio::test]
    async fn every_registered_tool_declares_a_grpc_method() {
        let server = RustbgpdMcp::new(InterceptedService::new(
            Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            BearerInterceptor::new(None),
        ));
        let mut registered: Vec<String> = server
            .tool_router
            .list_all()
            .iter()
            .map(|tool| tool.name.to_string())
            .collect();
        registered.sort();

        let mut declared: Vec<String> = TOOL_METHOD_PATHS
            .iter()
            .map(|(name, _)| (*name).to_string())
            .collect();
        declared.sort();

        assert_eq!(
            registered, declared,
            "TOOL_METHOD_PATHS must name exactly the tools the router registers — \
             an unlisted tool would escape the inventory contract test"
        );
    }
}

#[cfg(test)]
mod backend_tests;
